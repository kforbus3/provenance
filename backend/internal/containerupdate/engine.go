package containerupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/composefile"
	"github.com/kforbus3/provenance/backend/internal/hostexec"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/monitor"
	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/pacing"
	"github.com/kforbus3/provenance/backend/internal/stateful"
	"github.com/kforbus3/provenance/backend/internal/store"
	"github.com/kforbus3/provenance/backend/internal/transienterr"
)

// Store is the slice of the store the engine needs.
type Store interface {
	ActiveUpdateRollouts(ctx context.Context) ([]store.UpdateRollout, error)
	UpdateRolloutHosts(ctx context.Context, id uuid.UUID) ([]store.UpdateRolloutHost, error)
	ClaimUpdateRolloutHost(ctx context.Context, rollout, host uuid.UUID) (bool, error)
	SetUpdateRolloutHostState(ctx context.Context, rollout, host uuid.UUID, state, errMsg string) error
	SetUpdateRolloutState(ctx context.Context, id uuid.UUID, state, reason string) error
	StampUpdateRolloutCanaryDone(ctx context.Context, id uuid.UUID, at time.Time) error
	StampRolloutImageCanaryDone(ctx context.Context, rollout uuid.UUID, repository, fromTag string, at time.Time) error
	MarkRolloutImageSoakChecked(ctx context.Context, rollout uuid.UUID, repository, fromTag string, at time.Time) error
	ListStacks(ctx context.Context, hostID *uuid.UUID) ([]store.ContainerStack, error)
	UpsertStack(ctx context.Context, in store.StackInput) (*store.ContainerStack, error)
	GetHost(ctx context.Context, id uuid.UUID) (*models.Host, error)
	HostContainers(ctx context.Context, hostID uuid.UUID) ([]models.Container, error)
	UpdateHostContainers(ctx context.Context, hostID uuid.UUID, inv models.HostInventory) error
	RolloutImages(ctx context.Context, id uuid.UUID) ([]store.RolloutImage, error)
	InvalidateImageCheck(ctx context.Context, repository, tag string) error
	GetSetting(ctx context.Context, key string) (json.RawMessage, error)
	// Post-rollout log watches. See watch.
	CreateRolloutWatches(ctx context.Context, rollout, host uuid.UUID, images []store.RolloutImage,
		from time.Time, window time.Duration) error
	DueRolloutWatches(ctx context.Context, now time.Time, every time.Duration) ([]store.RolloutWatch, error)
	SetRolloutWatchChecked(ctx context.Context, id uuid.UUID, at time.Time, regression string) error
	// Records what the post-rollout image cleanup removed. See pruneOldImages.
	AppendAudit(ctx context.Context, e models.AuditEvent) (*models.AuditEvent, error)
}

// Deployer applies a stack to its host, pulling images first.
type Deployer interface {
	DeployPulling(ctx context.Context, stackID uuid.UUID) (*store.ContainerStack, string, error)
	DeployPullingService(ctx context.Context, stackID uuid.UUID, services ...string) (*store.ContainerStack, string, error)
	// WriteOnly writes a stack's compose file to its host and starts nothing.
	WriteOnly(ctx context.Context, stackID uuid.UUID) (*store.ContainerStack, string, error)
}

// Runner executes a script on a host, for the verification read-back.
type Runner interface {
	RunScript(ctx context.Context, script string, h *models.Host) (output string, exitCode int, failed bool)
}

// errSuperseded means the host is running this repository at some other tag, so
// the rollout's premise has expired for it.
//
// Distinguished from a failure because it is not one. A host that has been
// re-pinned since the rollout was created has moved past the image, and treating
// that as a failure halts the whole operation on its budget for something nobody
// did wrong.
var errSuperseded = errors.New("the host is running this repository at another tag")

// errUnmanageable means the rollout cannot act on this container at all: it is
// an orphan, or its compose directory is gone or unreadable. Distinct from
// errSuperseded, which means the host has genuinely moved ON to a newer tag.
//
// Both are non-fatal -- halting a fleet-wide rollout over one stale container
// stops every other host for no gain -- but they are opposite facts about the
// world, and collapsing them into one told operators the update had landed when
// nothing had happened. keith ran a rebuild of caddy:2-alpine, was told "this
// host was already past every image in this rollout", and then quite reasonably
// asked why the Updates page still offered it. The Updates page was right.
var errUnmanageable = errors.New("this container is not managed by any compose file the rollout can use")

// MaxAttempts is how many times one host may be started before it counts as
// failed. A host that takes the work and does not finish three times is not
// going to.
const MaxAttempts = 3

// retryDelay is how long a host waits after a transient failure before its
// next attempt: five minutes after the first, fifteen after the second.
//
// The gap used to be one tick, a minute. With the deploy script's own three
// pulls ten and fifteen seconds apart, a host's whole retry budget -- nine pulls
// -- was spent inside about three minutes. A registry rate limit that asks to
// be called back in microseconds does clear in microseconds; a registry having
// a bad quarter of an hour does not, and ghcr.io had one on 2026-10-10: every
// one of the nine pulls of faster-whisper came back "toomanyrequests", the host
// failed, and the fleet was left on the old tag until somebody noticed. Spacing
// the three attempts across twenty minutes covers the episode that was seen
// while still ending a host whose registry is genuinely gone within the hour.
//
// The first-attempt pause is also the floor under what a retry message
// promises: "tried again in about five minutes" is a sentence an operator can
// act on, where "next tick" was not.
func retryDelay(attempts int) time.Duration {
	if attempts <= 1 {
		return 5 * time.Minute
	}
	return 15 * time.Minute
}

type Engine struct {
	store Store
	dep   Deployer
	run   Runner
	log   *slog.Logger
	now   func() time.Time
	// sleep waits between read-backs while an updated container settles (see
	// settle). A field so the tests do not wait in real time.
	sleep func(context.Context, time.Duration) error
	// nfy is optional: an engine with no notifier still runs rollouts, it just
	// tells nobody when one stops. Nil in the tests that do not care.
	nfy Notifier
	// pruneOld removes the old image versions a verified rollout leaves on a
	// host. See prune.go and SetPruneOldImages.
	pruneOld atomic.Bool
}

// Notifier is the part of the notification service this engine uses. An
// interface, so the engine's tests do not need one.
type Notifier interface {
	Notify(ctx context.Context, ev notify.Event)
}

func New(st Store, dep Deployer, run Runner, log *slog.Logger) *Engine {
	return &Engine{store: st, dep: dep, run: run, log: log, now: time.Now, sleep: sleepCtx}
}

// SetNotifier attaches the notification service.
//
// Separate from New because a halted rollout went unannounced for the whole life
// of this feature while the OS-image rollout beside it has notified since the day
// it shipped -- and adding a parameter to New would have meant touching every
// test that constructs an engine, which is how a thing like this gets deferred
// again.
func (e *Engine) SetNotifier(n Notifier) { e.nfy = n }

// Run drives rollouts forward on a tick.
//
// leader gates the loop the same way the monitor sweep is gated: in a
// multi-instance deployment only one instance should be reaching out, or every
// host gets N simultaneous deploys writing the same compose file.
//
// Nothing runs at all unless a rollout is live. This is not a periodic sweep of
// the fleet; it is a response to an operator having started something.
func (e *Engine) Run(ctx context.Context, leader func() bool) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if leader == nil || leader() {
				e.Tick(ctx)
			}
		}
	}
}

// Tick advances every running rollout by as much as its rules allow, then reads
// the logs of whatever recent rollouts left behind.
func (e *Engine) Tick(ctx context.Context) {
	rollouts, err := e.store.ActiveUpdateRollouts(ctx)
	if err != nil {
		e.log.Warn("update rollouts: listing", "err", err)
		return
	}
	for _, r := range rollouts {
		if ctx.Err() != nil {
			return
		}
		e.advance(ctx, r)
	}
	e.watch(ctx)
}

func (e *Engine) advance(ctx context.Context, r store.UpdateRollout) {
	now := e.now()
	hosts, err := e.store.UpdateRolloutHosts(ctx, r.ID)
	if err != nil {
		e.log.Warn("update rollout: listing hosts", "rollout", r.ID, "err", err)
		return
	}

	var flying, verified, failed, pending int
	for _, h := range hosts {
		switch h.State {
		case store.UpdateHostApplying:
			flying++
		case store.UpdateHostVerified:
			verified++
		case store.UpdateHostFailed:
			// Forgiven failures are ones an operator has already looked at and
			// resumed past. Counting them again re-halts the rollout immediately.
			if !h.Forgiven {
				failed++
			}
		case store.UpdateHostPending:
			pending++
		}
	}

	// The moment the canary phase finished, stamped once. The soak runs from
	// here; see StampUpdateRolloutCanaryDone.
	if r.Canary > 0 && r.CanaryDoneAt == nil && verified >= r.Canary {
		if err := e.store.StampUpdateRolloutCanaryDone(ctx, r.ID, now); err != nil {
			e.log.Warn("update rollout: stamping canary", "rollout", r.ID, "err", err)
		}
		at := now
		r.CanaryDoneAt = &at
	}

	strategy := pacing.Strategy{
		Canary: r.Canary, BatchSize: r.BatchSize,
		SoakSeconds: r.SoakSeconds, MaxFailures: r.MaxFailures,
	}

	// The budget is checked before anything else starts. Checking after would
	// send this tick's batch to hosts under a rollout that has already failed.
	if pacing.BudgetExceeded(strategy, failed) {
		// WHY it stopped, in the sentence an operator reads first.
		//
		// "1 host(s) failed; the rollout stopped on its own." was the whole of it,
		// and a rollout covering three images is displayed under the name of the
		// first one -- so a halt caused by faster-whisper was read, correctly and
		// uselessly, as a llama.cpp failure. The operator had to open the host rows
		// to find which image had actually failed.
		reason := fmt.Sprintf("%d host(s) failed; the rollout stopped on its own.", failed)
		if why := firstFailure(hosts); why != "" {
			reason += " First failure: " + why
		}
		e.halt(ctx, r, hosts, reason)
		return
	}

	if pending == 0 && flying == 0 {
		if err := e.store.SetUpdateRolloutState(ctx, r.ID, store.UpdateRolloutCompleted, ""); err != nil {
			e.log.Warn("update rollout: completing", "rollout", r.ID, "err", err)
		}
		return
	}

	// The images this rollout covers, read once for the whole tick rather than per
	// host: they do not change while it runs, and a rollout over a hundred hosts
	// would otherwise ask a hundred times for the same answer.
	images, err := e.store.RolloutImages(ctx, r.ID)
	if err != nil {
		e.log.Warn("update rollout: listing images", "rollout", r.ID, "err", err)
		return
	}
	if len(images) == 0 {
		// A rollout created before images were recorded. Its own columns are the
		// single image it covers.
		images = []store.RolloutImage{{
			Repository: r.Repository, FromTag: r.FromTag,
			ToTag: r.ToTag, TargetDigest: r.TargetDigest,
		}}
	}

	// Canary and soak are per IMAGE. A rollout of every available update used to
	// prove the first host's images and then hold every other host back for the
	// soak -- including hosts running images that canary never touched, which went
	// out unproven anyway once the soak ran out. Now each image has its own
	// canaries and its own soak, a host waits only on the images it is about to
	// receive, and an image running on a single host waits on nothing.
	hostImgs, progress := e.imageProgress(ctx, hosts, images)
	for i := range images {
		p := &progress[i]
		if c := pacing.ImageCanaries(strategy, *p); c > 0 && p.Verified >= c && p.CanaryDoneAt == nil {
			if err := e.store.StampRolloutImageCanaryDone(ctx, r.ID, images[i].Repository, images[i].FromTag, now); err != nil {
				e.log.Warn("update rollout: stamping image canary", "rollout", r.ID,
					"repository", images[i].Repository, "err", err)
			}
			at := now
			p.CanaryDoneAt = &at
		}
	}

	// The soak earns its wait here. When an image's soak runs out, its canaries are
	// read again: still on the target, still running, not unhealthy, not restarted
	// since the deploy. A container that came up and then died -- a migration that
	// fails on first real traffic, a crash a few minutes in -- passes the deploy-time
	// check and fails this one, and the rest of that image's hosts never get it.
	for i := range images {
		if !pacing.SoakDue(strategy, progress[i], now) {
			continue
		}
		if why := e.soakCheck(ctx, r, images[i], hosts, hostImgs, i); why != "" {
			e.halt(ctx, r, hosts, why)
			return
		}
		if err := e.store.MarkRolloutImageSoakChecked(ctx, r.ID, images[i].Repository, images[i].FromTag, now); err != nil {
			e.log.Warn("update rollout: recording soak check", "rollout", r.ID,
				"repository", images[i].Repository, "err", err)
			continue
		}
		progress[i].SoakChecked = true
	}

	var window *pacing.Window
	if r.WindowStart != nil && r.WindowEnd != nil {
		days := make([]int, 0, len(r.WindowDays))
		for _, d := range r.WindowDays {
			days = append(days, int(d))
		}
		window = &pacing.Window{Start: *r.WindowStart, End: *r.WindowEnd, Days: days}
	}
	if !pacing.InWindow(window, now) {
		return
	}

	// At most BatchSize hosts in flight at once, canaries included.
	batch := r.BatchSize
	if batch < 1 {
		batch = 1
	}
	capacity := batch - flying
	if capacity <= 0 {
		return
	}

	// Claim first, then apply concurrently. A batch size of five means five hosts
	// moving at once -- applied one after another it would be an ordinary
	// sequence with a cap, and a fleet of any size would take hours of wall clock
	// to do what the operator asked to happen in one batch.
	//
	// Claiming is still serial and still conditional, so two overlapping ticks
	// cannot both take the same host: for a compose file that means two writers
	// racing on one path.
	//
	// The attempt count is carried along with the host, because a failure that
	// looks transient is retried by leaving the host pending -- and whether there
	// is another attempt left to leave it for is exactly this number. Read here,
	// where the claim happens, rather than re-read later from a row another tick
	// may have moved.
	type claim struct {
		host     uuid.UUID
		attempts int
	}
	claimed := make([]claim, 0, capacity)
	for _, h := range hosts {
		if capacity <= 0 || ctx.Err() != nil {
			break
		}
		if h.State != store.UpdateHostPending {
			continue
		}
		if h.Attempts >= MaxAttempts {
			e.fail(ctx, r.ID, h.HostID, fmt.Sprintf("gave up after %d attempts", h.Attempts))
			continue
		}
		// A host that has been tried already is pending because its last attempt
		// failed in a way that looked transient (failOrRetry). It waits out the
		// pause before it is claimed again; retrying on the next tick spent the
		// whole budget inside a registry's bad few minutes. changed_at is stamped
		// when the host went back to pending, so this is time since the failure.
		// A resume resets attempts to zero and so is never held here.
		if h.Attempts > 0 && now.Sub(h.ChangedAt) < retryDelay(h.Attempts) {
			continue
		}
		mine := make([]pacing.ImageProgress, 0, len(hostImgs[h.HostID]))
		for _, i := range hostImgs[h.HostID] {
			mine = append(mine, progress[i])
		}
		if !pacing.HostAdmits(strategy, mine, now) {
			continue // one of its images is still proving itself
		}
		got, err := e.store.ClaimUpdateRolloutHost(ctx, r.ID, h.HostID)
		if err != nil {
			e.log.Warn("update rollout: claiming host", "host", h.HostID, "err", err)
			continue
		}
		if !got {
			continue // somebody else took it
		}
		capacity--
		// This host now holds a slot for each of its images, so the next host in
		// this same tick sees the canary slots it has taken.
		for _, i := range hostImgs[h.HostID] {
			progress[i].Flying++
		}
		// The claim itself incremented attempts, so this is the number of attempts
		// including the one about to run.
		claimed = append(claimed, claim{host: h.HostID, attempts: h.Attempts + 1})
	}

	var wg sync.WaitGroup
	for _, c := range claimed {
		wg.Add(1)
		go func(c claim) {
			defer wg.Done()
			e.applyAll(ctx, r, images, c.host, c.attempts)
		}(c)
	}
	wg.Wait()
}

// halt stops a rollout with a reason an operator reads first, closes out the hosts
// that never got a turn, and tells somebody. Shared by the failure budget and the
// end-of-soak re-check, so both stop a rollout the same way.
func (e *Engine) halt(ctx context.Context, r store.UpdateRollout, hosts []store.UpdateRolloutHost, reason string) {
	if err := e.store.SetUpdateRolloutState(ctx, r.ID, store.UpdateRolloutHalted, reason); err != nil {
		e.log.Warn("update rollout: halting", "rollout", r.ID, "err", err)
	}
	// Hosts that never got a turn are closed out rather than left pending.
	//
	// A halted rollout is never advanced again, so a pending row is a host
	// waiting for something that will not happen -- and it reads as "queued,
	// any moment now" on a page whose rollout stopped hours ago. One sat like
	// that in production while the rollout beside it said halted.
	//
	// Skipped, not failed: nothing was attempted on them, and counting them as
	// failures would misreport the blast radius of the thing that went wrong.
	for _, h := range hosts {
		if h.State != store.UpdateHostPending {
			continue
		}
		if err := e.store.SetUpdateRolloutHostState(ctx, r.ID, h.HostID, store.UpdateHostSkipped,
			"the rollout halted before this host's turn; nothing was changed here"); err != nil {
			e.log.Warn("update rollout: closing out a pending host", "host", h.HostID, "err", err)
		}
	}
	e.log.Warn("update rollout halted", "rollout", r.ID,
		"repository", r.Repository, "reason", reason)
	// Somebody is told. A halted rollout is a fleet-wide update that has
	// stopped partway with hosts on two different versions, and until now the
	// only way to learn about it was to open the page: one sat halted in
	// production for hours with its second host pending, and was found by
	// eye. The OS-image rollout has raised this event since imaging shipped.
	if e.nfy != nil {
		e.nfy.Notify(context.WithoutCancel(ctx), notify.Event{
			Type:     notify.EventContainerRolloutHalted,
			Severity: notify.SeverityError,
			Title:    fmt.Sprintf("Container rollout halted: %s → %s", r.Repository, r.ToTag),
			Body:     reason,
		})
	}
}

// imageProgress works out which of the rollout's images each host runs, and where
// each image stands: how many hosts run it, how many have verified, how many are
// in flight, and its per-image canary and soak stamps.
//
// "Runs" is by repository, from what the host's inventory says it is running. A
// verified host is running the TARGET tag by now, so matching the from-tag would
// stop counting a canary the moment it succeeded. A skipped host does not count:
// it either ran none of the images or had already moved past them.
func (e *Engine) imageProgress(ctx context.Context, hosts []store.UpdateRolloutHost,
	images []store.RolloutImage) (map[uuid.UUID][]int, []pacing.ImageProgress) {
	byRepo := map[string][]int{}
	for i, im := range images {
		byRepo[im.Repository] = append(byRepo[im.Repository], i)
	}
	progress := make([]pacing.ImageProgress, len(images))
	for i, im := range images {
		progress[i].CanaryDoneAt = im.CanaryDoneAt
		progress[i].SoakChecked = im.SoakCheckedAt != nil
	}
	hostImgs := map[uuid.UUID][]int{}
	for _, h := range hosts {
		if h.State == store.UpdateHostSkipped {
			continue
		}
		containers, err := e.store.HostContainers(ctx, h.HostID)
		if err != nil {
			// Unknown: the host is admitted on no images and applyAll records why
			// it cannot read the host, rather than the pacing guessing.
			continue
		}
		seen := map[int]bool{}
		for _, c := range containers {
			for _, i := range byRepo[c.Repository] {
				if !seen[i] {
					seen[i] = true
					hostImgs[h.HostID] = append(hostImgs[h.HostID], i)
				}
			}
		}
		for _, i := range hostImgs[h.HostID] {
			p := &progress[i]
			p.Hosts++
			switch h.State {
			case store.UpdateHostApplying:
				p.Flying++
			case store.UpdateHostVerified:
				p.Verified++
			}
		}
	}
	return hostImgs, progress
}

// soakCheck re-reads one image on each of its canary hosts once its soak has run
// out. It returns why the rollout must stop, or "" when the canaries held up.
//
// The canaries are the image's verified hosts. On each, every container on the
// target tag must still be running, not unhealthy, and not restarted since the
// deploy recreated it. A canary that no longer runs the target at all -- re-pinned
// or removed by hand during the soak -- is passed over rather than failed: that is
// somebody's decision, not the update misbehaving.
func (e *Engine) soakCheck(ctx context.Context, r store.UpdateRollout, im store.RolloutImage,
	hosts []store.UpdateRolloutHost, hostImgs map[uuid.UUID][]int, idx int) string {
	want := im.Repository + ":" + im.ToTag
	soak := time.Duration(r.SoakSeconds) * time.Second
	for _, h := range hosts {
		if h.State != store.UpdateHostVerified || !containsInt(hostImgs[h.HostID], idx) {
			continue
		}
		host, err := e.store.GetHost(ctx, h.HostID)
		if err != nil {
			e.log.Warn("update rollout: soak check could not read host", "host", h.HostID, "err", err)
			continue
		}
		out, _, failed := e.run.RunScript(ctx, hostexec.Privileged(verifyScript(im.Repository)), host)
		if failed || !strings.Contains(out, "::OK::") {
			return fmt.Sprintf("%s did not hold up through its %s soak on %s: could not read back what "+
				"the host is running (%s)", want, soak, host.Hostname, trimOutput(out))
		}
		for _, c := range parseVerifyOutput(out) {
			if c.ref != want {
				continue
			}
			switch {
			case !c.isRunning():
				return fmt.Sprintf("%s did not hold up through its %s soak on %s: container %s is %s",
					want, soak, host.Hostname, c.name, c.state)
			case c.health == "unhealthy":
				return fmt.Sprintf("%s did not hold up through its %s soak on %s: container %s is failing "+
					"its healthcheck", want, soak, host.Hostname, c.name)
			case c.restarts > 0:
				return fmt.Sprintf("%s did not hold up through its %s soak on %s: container %s has restarted "+
					"%d time(s) since it was deployed", want, soak, host.Hostname, c.name, c.restarts)
			case c.traces > 0:
				return fmt.Sprintf("%s did not hold up through its %s soak on %s: container %s has logged "+
					"%d error trace(s) since it was deployed; the first: %s",
					want, soak, host.Hostname, c.name, c.traces, c.trace)
			}
		}
		// Then the operator's own proof, if they gave one. After the read-back, so
		// a container that is down is reported as down rather than as a failed curl.
		if why := e.runVerifyCommands(ctx, host, h.HostID, im.Repository); why != "" {
			return fmt.Sprintf("%s did not hold up through its %s soak: %s", want, soak, why)
		}
	}
	return ""
}

func containsInt(v []int, x int) bool {
	for _, y := range v {
		if y == x {
			return true
		}
	}
	return false
}

// applyAll moves one host onto every image in the rollout that it runs.
//
// A host is the unit, not an image: it is either current or it is not, and a
// fleet half-updated per image is harder to reason about than one updated host
// at a time. An image the host does not run is not a failure — a rollout covering
// ten images rarely has all ten on every host.
//
// The first failure stops this host. Continuing would apply later updates on top
// of a host already known to be in a state nobody intended, and the failure
// budget is about hosts.
func (e *Engine) applyAll(ctx context.Context, r store.UpdateRollout, images []store.RolloutImage,
	hostID uuid.UUID, attempts int) {
	containers, err := e.store.HostContainers(ctx, hostID)
	if err != nil {
		e.fail(ctx, r.ID, hostID, "could not read what this host is running: "+err.Error())
		return
	}
	// What this host's compose files currently say. A rollout is created from a
	// snapshot of what the fleet was running; by the time it reaches a given host
	// that host may have been re-pinned, and an image it has moved past should be
	// skipped rather than attempted and failed.
	stacks, _ := e.store.ListStacks(ctx, &hostID)

	// Never this application's own containers. Checked here as well as when a
	// rollout is created, because a rollout created before this rule existed --
	// or one whose targets changed -- must not be applied by a later tick.
	self := selfProject(ctx, e.store)
	runs := map[string]bool{}
	protected := map[string]string{}
	runsRepo := map[string]bool{}
	// What is actually RUNNING, kept separate from what `runs` grows to mean once
	// compose files widen it. See applies.
	containerRuns := map[string]bool{}
	for _, c := range containers {
		key := c.Repository + ":" + c.Tag
		runs[key] = true
		containerRuns[key] = true
		runsRepo[c.Repository] = true
		if isSelfContainer(self, c.ComposeProject, c.Image) {
			protected[key] = c.Name
		}
	}
	// A tag this host's compose file NAMES counts as one it runs.
	//
	// Pinning a compose file to the version a container is already on recreates
	// nothing, so between the pin and the next deploy the file says
	// bazarr:v1.6.0-ls356 while the container is still on :latest. The registry
	// check follows the file -- that is the version an operator chose, and the
	// only one a newer version can be found against -- so a rollout built from it
	// arrives here naming a from-tag no container is running. Matching only the
	// running tag would skip every host and offer an update that can never be
	// applied.
	//
	// Restricted to repositories this host actually runs: a compose file may name
	// a service that is not up, and deploying one because a rollout mentioned it
	// would start something nobody asked to start.
	declared := map[string]bool{}
	for i := range stacks {
		st := &stacks[i]
		if !st.Enabled {
			continue
		}
		for _, ref := range composefile.Images(st.Compose) {
			if runsRepo[ref.Repository] {
				runs[ref.Repository+":"+ref.Tag] = true
				declared[ref.Repository+":"+ref.Tag] = true
			}
		}
	}

	// applies reports whether this rollout still has work to do on this host.
	//
	// The from-tag is the ordinary answer. The second case is a rollout whose own
	// first half already landed: it rewrote the compose file to the target and
	// then failed before deploying, so the file names the TARGET, no container
	// runs either tag, and the from-tag it is looking for exists nowhere. Seven
	// rollouts resumed into that state and reported "this host was not running
	// any of the images by the time its turn came" — about a host where every one
	// of them still had a container to recreate.
	//
	// Only while no container is running the target yet: once one is, the work is
	// genuinely done and re-deploying would restart a service for nothing.
	applies := func(im store.RolloutImage) bool {
		if runs[im.Repository+":"+im.FromTag] {
			return true
		}
		to := im.Repository + ":" + im.ToTag
		return declared[to] && !containerRuns[to]
	}

	applied, ran, past := 0, 0, 0
	var stuck []string
	// The images that actually moved on this host: what the post-rollout watch
	// reads the logs of. Not the stuck ones, and not the ones it was already past.
	var landed []store.RolloutImage
	// A database before the application that depends_on it. See dependencyOrder.
	ordered := dependencyOrder(images, stacks, containers)
	// Whether another image is still to come on this host after position i, and so
	// whether the one at i has to finish starting first. See settle.
	moreAfter := func(i int) bool {
		for _, im := range ordered[i+1:] {
			if applies(im) {
				return true
			}
		}
		return false
	}
	for idx, im := range ordered {
		if ctx.Err() != nil {
			return
		}
		key := im.Repository + ":" + im.FromTag
		if !applies(im) {
			continue
		}
		ran++
		if superseded(stacks, containers, im) {
			past++
			e.log.Info("update rollout: host has moved past this image",
				"host", hostID, "repository", im.Repository, "from", im.FromTag)
			continue
		}
		if name, ok := protected[key]; ok {
			e.fail(ctx, r.ID, hostID, fmt.Sprintf(
				"%s runs %s as part of Provenance itself. This application is upgraded "+
					"by signed bundle — which verifies the signature, backs up the database, "+
					"applies migrations and keeps a rollback — not by replacing its "+
					"containers underneath it.", name, key))
			return
		}
		// Refused here as well as when the rollout is created, for the same reason
		// the rule above is: a rollout created before this existed must not be
		// applied by a later tick.
		if how, yes := stateful.MajorBump(im.Repository, im.FromTag, im.ToTag); yes {
			e.fail(ctx, r.ID, hostID, fmt.Sprintf(
				"%s %s → %s crosses a major version. This image owns its on-disk format: "+
					"the new version refuses the existing data directory and the container "+
					"restarts forever with the service down. It needs %s first, with both "+
					"versions available — which a container rollout cannot do.",
				im.Repository, im.FromTag, im.ToTag, how))
			return
		}
		// Each image is applied as its own single-image operation, so one code
		// path serves both a one-image rollout and a fleet-wide one.
		one := r
		one.Repository, one.FromTag, one.ToTag, one.TargetDigest =
			im.Repository, im.FromTag, im.ToTag, im.TargetDigest
		if err := e.applyOne(ctx, one, hostID); err != nil {
			if errors.Is(err, errUnmanageable) {
				// Kept verbatim, because the message names the project, the
				// missing service and the command that resolves it. Summarising
				// it away is what made this invisible.
				stuck = append(stuck, fmt.Sprintf("%s:%s — %s",
					im.Repository, im.FromTag, strings.TrimPrefix(err.Error(),
						errUnmanageable.Error()+": ")))
				e.log.Info("update rollout: nothing here for the rollout to act on",
					"host", hostID, "repository", im.Repository, "from", im.FromTag,
					"detail", err.Error())
				continue
			}
			if errors.Is(err, errSuperseded) {
				past++
				e.log.Info("update rollout: host has moved past this image",
					"host", hostID, "repository", im.Repository, "from", im.FromTag,
					"detail", err.Error())
				continue
			}
			e.failOrRetry(ctx, r.ID, hostID, attempts,
				fmt.Sprintf("%s:%s → %s: %s", im.Repository, im.FromTag, im.ToTag, err.Error()))
			return
		}
		applied++
		landed = append(landed, im)
		if moreAfter(idx) {
			if err := e.settle(ctx, one, hostID); err != nil {
				e.fail(ctx, r.ID, hostID, fmt.Sprintf("%s:%s → %s: %s",
					im.Repository, im.FromTag, im.ToTag, err.Error()))
				return
			}
		}
	}

	if applied == 0 {
		// Two different things end here, and telling an operator the wrong one
		// sends them to look in the wrong place. "Running none of them" points at
		// the host; "already past them" points at the rollout being stale. Both
		// are skips, neither is a failure.
		detail := "this host was not running any of the images by the time its turn came"
		if len(stuck) > 0 {
			// Say what could not be applied and why. This is NOT "already past":
			// the image is still outdated, the Updates page will still offer it,
			// and it will keep being offered until somebody changes the compose
			// file -- which is exactly what the message explains how to do.
			detail = "nothing was updated here, and a rollout cannot fix it: " +
				strings.Join(stuck, " | ")
		} else if ran > 0 && past == ran {
			detail = fmt.Sprintf(
				"this host was already past every image in this rollout that it runs "+
					"(%d of %d) — its compose files name newer tags than this rollout's target",
				past, len(images))
		} else if past > 0 {
			detail = fmt.Sprintf(
				"nothing left to apply: of the %d image(s) this host runs, %d were already "+
					"past this rollout's target", ran, past)
		}
		if err := e.store.SetUpdateRolloutHostState(ctx, r.ID, hostID,
			store.UpdateHostSkipped, detail); err != nil {
			e.log.Warn("update rollout: recording skip", "host", hostID, "err", err)
		}
		return
	}
	verifiedNote := ""
	if len(stuck) > 0 {
		// Some images landed and some could not. Reporting only the success would
		// leave the operator believing the whole rollout applied.
		verifiedNote = fmt.Sprintf("%d image(s) updated; %d could not be: %s",
			applied, len(stuck), strings.Join(stuck, " | "))
	}
	if err := e.store.SetUpdateRolloutHostState(ctx, r.ID, hostID, store.UpdateHostVerified, verifiedNote); err != nil {
		e.log.Warn("update rollout: recording success", "host", hostID, "err", err)
	}
	// Verified is where a rollout stops looking at a host. The watch is what
	// keeps looking: see watch.
	if err := e.store.CreateRolloutWatches(ctx, r.ID, hostID, landed, e.now(), WatchWindow); err != nil {
		e.log.Warn("update rollout: opening the post-rollout watch", "host", hostID, "err", err)
	}
	// After verified is recorded, so nothing here can change the host's outcome;
	// and only for what actually landed, so a host that skipped an image keeps
	// every version of it.
	if e.pruneOld.Load() {
		e.pruneOldImages(ctx, r, hostID, landed)
	}
	// The cached registry answers now describe what this host was running BEFORE
	// the rollout. Dropped here, where every path that succeeds converges, rather
	// than beside one of the deploys.
	for _, im := range images {
		one := r
		one.Repository, one.FromTag, one.ToTag = im.Repository, im.FromTag, im.ToTag
		e.invalidateChecks(ctx, one)
	}
}

// reconcileStackPath corrects a stack whose recorded directory has drifted from
// where its project actually runs.
//
// A wrong path is not cosmetic. The deploy creates the directory, writes the
// compose file into it, and leaves behind every file the project needs but that
// Provenance does not manage -- in the case that produced this function, the
// .env holding WIREGUARD_PRIVATE_KEY, so the deploy failed to interpolate and
// the operator was told their compose file was bad when it was fine. The
// running container's own compose labels are the authority on where a project
// lives, and they are already collected.
//
// Scoped to a container whose compose PROJECT is this stack: a different project
// in a different directory is somebody else's stack, not this one moved.
func (e *Engine) reconcileStackPath(ctx context.Context, st *store.ContainerStack, r store.UpdateRollout) {
	containers, err := e.store.HostContainers(ctx, st.HostID)
	if err != nil {
		return
	}
	for i := range containers {
		c := &containers[i]
		if c.Repository != r.Repository || c.ComposeDir == "" {
			continue
		}
		if c.ComposeProject != st.Name || c.ComposeDir == st.Path {
			continue
		}
		if _, err := e.store.UpsertStack(ctx, store.StackInput{
			HostID: st.HostID, Name: st.Name, Path: c.ComposeDir, Compose: st.Compose,
			AuthorName: "container update rollout",
		}); err != nil {
			e.log.Warn("update rollout: correcting a stack path",
				"stack", st.Name, "err", err)
			return
		}
		e.log.Info("corrected a stack path from the host's compose labels",
			"stack", st.Name, "was", st.Path, "now", c.ComposeDir)
		st.Path = c.ComposeDir
		return
	}
}

// unmanagedRunning names the containers on a host running repo:tag that no compose
// project owns.
func unmanagedRunning(ctx context.Context, st Store, hostID uuid.UUID, repo, tag string) []string {
	containers, err := st.HostContainers(ctx, hostID)
	if err != nil {
		return nil
	}
	var names []string
	for _, c := range containers {
		if c.Repository == repo && c.Tag == tag && c.ComposeDir == "" {
			names = append(names, c.Name)
		}
	}
	return names
}

// superseded reports that a host's own compose files name this repository at some
// other tag, so the rollout's premise has expired for it.
//
// Only a stack the rolled-out container belongs to can say that. A rebuild of
// nginx:alpine on `repo` was reported as "already past every image in this
// rollout" because an unrelated stack on the same host -- aptlywebui, pinning
// nginx:1.31-alpine for its own repo server -- names nginx at another tag. The
// container actually running nginx:alpine (prov-releases, started with docker run)
// belonged to no stack at all, and was left on the old image while the rollout said
// completed. So while a container is running the from-tag, only stacks whose
// directory is that container's compose directory count; with none running it (a
// rollout arriving after the service was re-pinned), any stack still does.
func superseded(stacks []store.ContainerStack, containers []models.Container, im store.RolloutImage) bool {
	owners := map[string]bool{}
	running := false
	for _, c := range containers {
		if c.Repository == im.Repository && c.Tag == im.FromTag {
			running = true
			if c.ComposeDir != "" {
				owners[strings.TrimRight(c.ComposeDir, "/")] = true
			}
		}
	}
	for i := range stacks {
		st := &stacks[i]
		if !st.Enabled || strings.TrimSpace(st.Compose) == "" {
			continue
		}
		if running && !owners[strings.TrimRight(st.Path, "/")] {
			continue
		}
		if composeSupersedes(st.Compose, im.Repository, im.FromTag, im.ToTag) {
			return true
		}
	}
	return false
}

// applyOne moves one host onto one target image, and reports what went wrong.
//
// Recording the host's state is the CALLER's job: a host in a multi-image
// rollout is not verified until every image that applies to it is.
func (e *Engine) applyOne(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID) error {
	targets, err := e.targetStacks(ctx, r, hostID)
	if err != nil {
		// No stack holds this image. For an update that does not need the compose
		// file CHANGED -- a moved tag, the same version rebuilt -- the container's
		// own compose project is enough, and asking an operator to adopt a file
		// just to pull a rebuilt image is work for nothing.
		applied, ierr := e.applyInPlace(ctx, r, hostID)
		if applied {
			if ierr != nil {
				return ierr
			}
			return e.verifyInPlace(ctx, r, hostID)
		}
		// A rebuild of a container no compose project started. There is nothing to
		// recreate it FROM: `docker run` keeps no file of its options. Said
		// precisely, because the message this reached before -- "this is a version
		// change rather than a rebuild" -- was false about a rebuild, and told the
		// operator to adopt a compose file that does not exist.
		if r.FromTag == r.ToTag {
			if names := unmanagedRunning(ctx, e.store, hostID, r.Repository, r.FromTag); len(names) > 0 {
				return fmt.Errorf("%w: %s runs %s:%s but was not started by docker compose, so a "+
					"rollout has no project to recreate it from. Pull the rebuilt image and re-create "+
					"the container by hand with its original options, or move it into a compose file "+
					"so rollouts can update it", errUnmanageable, strings.Join(names, ", "),
					r.Repository, r.FromTag)
			}
		}

		// A version bump. The new version has to be written into the compose file,
		// so adopt the host's own file and carry on as a stack — the edit then has
		// an author, a note, a revision and a rollback, which an edit made to a
		// file nobody owns would not.
		adopted, aerr := e.adopt(ctx, r, hostID)
		if aerr != nil {
			return aerr
		}
		if !adopted {
			return err
		}
		targets, err = e.targetStacks(ctx, r, hostID)
		if err != nil {
			return err
		}
	}

	// What this deploy is about to APPLY, not what the rollout intended to
	// change. `compose up` brings up a service's depends_on as well, so a
	// stateful image pinned in this file across a major version from the data on
	// disk goes down with it -- which is how a Keycloak rollout took its Postgres
	// out, the file having pinned 18 against a version-17 data directory.
	//
	// Every file checked before any is deployed: refusing the second project
	// after the first has moved would leave the host split for a reason that was
	// knowable up front.
	if running, cerr := e.store.HostContainers(ctx, hostID); cerr == nil {
		for _, t := range targets {
			if why, bad := dangerousPin(t.compose, running); bad {
				return fmt.Errorf("%s", why)
			}
		}
	}

	var deployed []readbackGroup
	for _, t := range targets {
		services, err := e.deployStack(ctx, r, hostID, t.stack, t.compose)
		if err != nil {
			return err
		}
		deployed = append(deployed, readbackGroup{dir: t.stack.Path, services: services})
	}

	// Verified means the host is RUNNING the target, not that the deploy command
	// exited zero. A compose file that applies perfectly and leaves the container
	// on the old image is the exact failure this rollout exists to catch, and a
	// rollout that counted the exit code would march a no-op across the fleet
	// while reporting every host as updated.
	//
	// Once, after every project has moved: the check is host-wide, and run
	// between projects it fails on the ones not yet reached.
	return e.verifyDeployed(ctx, r, hostID, deployed)
}

// deployStack writes one stack's rewritten compose and deploys it, narrowed to
// the services on the image. It returns the services it named, for the readback.
func (e *Engine) deployStack(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID,
	stack *store.ContainerStack, compose string) ([]string, error) {
	// The path is where a deploy WRITES, so check it against the host before
	// writing anything.
	e.reconcileStackPath(ctx, stack, r)

	// Which services to bring up, decided before anything is recorded: a failure
	// to tell must not leave the stored compose describing a file the host never
	// got.
	services, serr := e.composeServicesFor(ctx, r, hostID, stack.Path, stack.Name, compose)
	if serr != nil {
		return nil, serr
	}
	upToDate := compose == stack.Compose && stack.Deployed != nil &&
		*stack.Deployed == stack.Revision && stack.DeployState == "deployed"
	if len(services) == 0 && upToDate {
		// Nothing of this project is running and its host already has this file:
		// there is nothing to write and nothing that may be started.
		return nil, nil
	}

	// Only save a new revision when the text actually changed. A digest-only
	// update -- the same tag rebuilt -- rewrites nothing, and writing an
	// identical revision would fill the history with entries that record no
	// change while claiming one.
	wasCompose, rewrote := stack.Compose, compose != stack.Compose
	if compose != stack.Compose {
		_, err := e.store.UpsertStack(ctx, store.StackInput{
			HostID: stack.HostID, Name: stack.Name, Path: stack.Path, Compose: compose,
			Note: fmt.Sprintf("%s:%s → %s (rollout)", r.Repository, r.FromTag, r.ToTag),
			// No AuthorID: the rollout wrote this revision, not a person. Naming
			// the operator who started the rollout as the author of a file they
			// never saw would make the history say something untrue.
			AuthorName: "container update rollout",
		})
		if err != nil {
			return nil, fmt.Errorf("could not record the new compose: %w", err)
		}
	}

	// Narrowed to the services that run this image. Bringing up the whole project
	// would restart everything beside it — on a host running a model server and a
	// vector database, updating curl would have restarted both.
	//
	// And when none of them is up, the file is written and nothing is started. The
	// project was switched off by somebody -- a GPU host's idle mode, a service
	// stopped on purpose -- and the update belongs in its file so it comes up on
	// the new version whenever it is next started, but starting it is not the
	// rollout's decision.
	deploy := func() (string, error) {
		_, out, err := e.dep.DeployPullingService(ctx, stack.ID, services...)
		return out, err
	}
	if len(services) == 0 {
		deploy = func() (string, error) {
			_, out, err := e.dep.WriteOnly(ctx, stack.ID)
			return out, err
		}
	}
	if out, err := deploy(); err != nil {
		// The rollout wrote this revision, so the rollout takes it back when the
		// host would not have it.
		//
		// Leaving it stored is what turned one failed pull into a lasting
		// disagreement: the deploy script put the host's compose file back to
		// ls66, while the stack record went on holding the ls67 text the rollout
		// had written. Nothing was wrong on the host and nothing was wrong in the
		// database -- they simply described different stacks, and the next deploy
		// of that project for any reason at all would have resolved it by applying
		// a version nobody had chosen.
		//
		// Only when the host actually went back. A person's failed edit stays
		// stored, because they meant it and will want to retry it; an automated
		// one that the host rejected has no author to come back to it. And if the
		// host kept the new file (a deploy that ran but did not produce the
		// expected container) reverting here would CREATE the disagreement it
		// exists to prevent, so the script's own report is what decides.
		if rewrote && hostWentBack(out) {
			e.revertStack(ctx, stack, wasCompose, r)
		}
		// Cause first. The last 600 characters of a pull transcript is as likely
		// to be progress bars as the reason anything failed.
		return nil, fmt.Errorf("%s", explainCompose(err.Error()+"\n"+out))
	}
	if len(services) == 0 {
		e.log.Info("update rollout: wrote a stack's compose file and started nothing, "+
			"because none of its services is running",
			"stack", stack.Name, "path", stack.Path,
			"image", fmt.Sprintf("%s:%s → %s", r.Repository, r.FromTag, r.ToTag))
	}
	return services, nil
}

// composeServicesFor returns every compose service in this project that uses the
// image AND is running -- the services the deploy may name. Empty means none is
// up, and the caller writes the file without starting anything.
//
// It never returns "the whole project". That used to be the fallback when no
// service could be established, on the reasoning that touching too much is
// recoverable and touching nothing reports an update that never happened. The
// second half is still true and is covered elsewhere: the readback fails a host
// that still runs the from-tag. The first half was not: a whole-project `up -d`
// starts every stopped service that has no profile, and a project somebody had
// switched off came back on as a side effect of an image update.
//
// ALL of them, not the first. One image backing several services in a project is
// ordinary, and the tag rewrite is file-wide -- RewriteImageTag changes every
// matching image: line. Narrowing the deploy to the first match therefore left
// the compose file claiming the new tag for services still running the old one:
// state that disagrees with itself, and that the next unrelated `up -d` in that
// project resolves by silently recreating them. Found on a host running a
// llama.cpp model router and a separate embedding server from one image, where
// only the embedding server was recreated.
// Confined to the project being deployed. A host can run the same image from two
// different compose projects, and a service name from the other one is not a
// service here: passing it would fail the deploy outright with "no such
// service". Scoped by the stack's own path, with an unscoped fallback for the
// hosts where the recorded paths do not line up, which is how this behaved when
// it only ever returned one name.
func (e *Engine) composeServicesFor(ctx context.Context, r store.UpdateRollout,
	hostID uuid.UUID, stackPath, stackName, compose string) ([]string, error) {
	var fromContainers []string
	containers, err := e.store.HostContainers(ctx, hostID)
	if err != nil {
		// Which services are running is the one thing this must know: guessing
		// either way either leaves a running service on the old image or starts a
		// stopped one. Retried with the host.
		return nil, fmt.Errorf("could not read which containers are running on this host, "+
			"so which services to bring up cannot be known: %w", err)
	}
	var here, anywhere []string
	seenHere, seenAny := map[string]bool{}, map[string]bool{}
	for _, c := range containers {
		if c.Repository != r.Repository || c.Tag != r.FromTag || c.ComposeService == "" {
			continue
		}
		if !seenAny[c.ComposeService] {
			seenAny[c.ComposeService] = true
			anywhere = append(anywhere, c.ComposeService)
		}
		if stackPath != "" && c.ComposeDir == stackPath && !seenHere[c.ComposeService] {
			seenHere[c.ComposeService] = true
			here = append(here, c.ComposeService)
		}
	}
	if len(here) > 0 {
		fromContainers = here
	} else {
		fromContainers = anywhere
	}

	// No container is running the from-tag. That is not an edge case: it is the
	// state every pinned-but-not-yet-recreated service is in, where the compose
	// file names v1.6.0-ls356 and the container still carries :latest. Matching
	// only on the running tag returned "" for all seven of them, and "" means the
	// WHOLE project -- which on a media stack would have recreated gluetun and
	// everything sharing its network namespace in order to update one service.
	//
	// The compose file being deployed is the better authority anyway: it is the
	// thing about to be applied, and it names the tag this rollout is moving to
	// or from.
	// UNION with the file, not a fallback to it.
	//
	// Matching containers is not enough on its own: a container recreated from an
	// image referenced by digest records its repository as "sha256", so it never
	// matches the rollout's repository at all. On the Nextcloud stack the cron
	// container matched and the APP container did not -- and because the match
	// list was non-empty, the file was never consulted, so only cron was
	// recreated. The app stayed on 34 while cron went to 35, against one data
	// directory, and the verification could not see it either for the same
	// reason.
	//
	// The compose file is the authority on which services USE an image; the
	// containers only say what is running. Take both.
	out := fromContainers
	seen := map[string]bool{}
	for _, s := range out {
		seen[s] = true
	}
	for _, tag := range []string{r.ToTag, r.FromTag} {
		for _, svc := range composefile.ServicesFor(compose, r.Repository, tag) {
			if !seen[svc] {
				seen[svc] = true
				out = append(out, svc)
			}
		}
	}

	// Except a service that is not up. Naming a service starts it -- past its
	// compose profile, and whether or not anybody wanted it running -- so the union
	// above, which is right about which services USE the image, was starting
	// services their own project had switched off. On a GPU host that selects its
	// model server by profile, a llama.cpp rollout in one mode started the other
	// mode's server onto cards already in use. Its file is still rewritten, so the
	// service comes up on the new tag whenever it is next started; it is only not
	// STARTED here.
	//
	// Up is read from the containers, scoped to this project: by its directory, or
	// by its project name where the recorded path has drifted from the labels.
	//
	// One gap: a container on this repository that carries no compose service
	// label, which the inventory can then not place -- a file pinned ahead of a
	// container still on :latest, a runtime that does not label. Something IS
	// running, and nothing says which service it is, so the file's services on the
	// image are taken as up, except the profile-gated ones: that is the only
	// evidence there is, and dropping them all would leave the running container
	// on the old image.
	inProject := func(c models.Container) bool {
		return (stackPath != "" && strings.TrimRight(c.ComposeDir, "/") == strings.TrimRight(stackPath, "/")) ||
			(stackName != "" && c.ComposeProject == stackName)
	}
	up := map[string]bool{}
	unplaced := false
	for _, c := range containers {
		if c.ComposeService == "" {
			if c.Repository == r.Repository && (c.ComposeDir == "" || inProject(c)) {
				unplaced = true
			}
			continue
		}
		if inProject(c) {
			up[c.ComposeService] = true
		}
	}
	profiled := composefile.Profiled(compose)
	kept := []string{}
	for _, svc := range out {
		if up[svc] || (unplaced && !profiled[svc]) {
			kept = append(kept, svc)
		}
	}
	return kept, nil
}

// adopt reads the host's compose file for this image and records it as a stack.
//
// Reports whether adoption applies at all, and if so whether it worked. It
// applies only when the container names a compose project — a plain `docker run`
// container has no file to adopt, and reproducing its arguments is the guessing
// this product does not do.
func (e *Engine) adopt(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID) (bool, error) {
	containers, err := e.store.HostContainers(ctx, hostID)
	if err != nil {
		return false, nil
	}
	var match *models.Container
	for i := range containers {
		c := &containers[i]
		if c.Repository == r.Repository && c.Tag == r.FromTag && c.ComposeDir != "" {
			match = c
			break
		}
	}
	if match == nil {
		return false, nil
	}
	h, err := e.store.GetHost(ctx, hostID)
	if err != nil {
		return true, fmt.Errorf("could not read the host: %w", err)
	}
	out, _, failed := e.run.RunScript(ctx, hostexec.Privileged(adoptScript(match.ComposeDir)), h)
	if failed {
		return true, fmt.Errorf("could not read the compose file at %s: %s",
			match.ComposeDir, trimOutput(out))
	}
	compose, perr := parseAdopt(match.ComposeDir, out)
	if perr != nil {
		return true, perr
	}
	// The file has to name the image this rollout is about. If it does not, the
	// project at that path is not the one this container came from, and rewriting
	// it would edit somebody else's stack.
	if !composeOwnsImage(compose, r.Repository, r.FromTag, r.ToTag) {
		return true, fmt.Errorf(
			"the compose file at %s/%s names neither %s:%s nor %s:%s, so it is not "+
				"the project this container came from", match.ComposeDir, composeFilename,
			r.Repository, r.FromTag, r.Repository, r.ToTag)
	}

	name := match.ComposeProject
	if name == "" {
		name = match.ComposeService
	}
	if _, err := e.store.UpsertStack(ctx, store.StackInput{
		HostID: hostID, Name: name, Path: match.ComposeDir, Compose: compose,
		Note: fmt.Sprintf("adopted from the host to apply %s:%s → %s",
			r.Repository, r.FromTag, r.ToTag),
		AuthorName: "container update rollout",
	}); err != nil {
		return true, fmt.Errorf("could not adopt the compose file: %w", err)
	}
	e.log.Info("adopted a compose file from the host",
		"host", h.Hostname, "project", name, "dir", match.ComposeDir,
		"reason", fmt.Sprintf("%s:%s → %s", r.Repository, r.FromTag, r.ToTag))
	return true, nil
}

// applyInPlace updates a container through its own compose project.
//
// Returns whether this path applies at all, and if so whether it worked. It
// applies only when the compose file does not need to change: a version bump is
// written INTO that file, and editing a file Provenance does not own is a
// different decision -- on a host whose compose files are deployed from a git
// repo or an rsync target, the edit is reverted on the next deploy, silently.
func (e *Engine) applyInPlace(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID) (bool, error) {
	if r.FromTag != r.ToTag {
		return false, nil // a version bump needs the file changed; not this path
	}
	containers, err := e.store.HostContainers(ctx, hostID)
	if err != nil {
		return false, nil // fall back to the stack message rather than invent one
	}
	// Every container on this image, not the first. See composeServicesFor: the
	// first-match-wins version recreated one service and left its siblings on the
	// old image.
	//
	// Scoped to the FIRST match's compose directory, because a script runs in one
	// directory. Two projects on one host both running this image are two updates,
	// and the second is picked up on the next pass rather than deployed from the
	// wrong working directory.
	var match *models.Container
	var services []string
	seen := map[string]bool{}
	for i := range containers {
		c := &containers[i]
		if c.Repository != r.Repository || c.Tag != r.FromTag ||
			c.ComposeDir == "" || c.ComposeService == "" {
			continue
		}
		if match == nil {
			match = c
		} else if c.ComposeDir != match.ComposeDir {
			continue
		}
		if !seen[c.ComposeService] {
			seen[c.ComposeService] = true
			services = append(services, c.ComposeService)
		}
	}
	if match == nil {
		return false, nil
	}

	h, err := e.store.GetHost(ctx, hostID)
	if err != nil {
		return true, fmt.Errorf("could not read the host: %w", err)
	}
	out, code, failed := e.run.RunScript(ctx, hostexec.Privileged(
		inPlaceScript(match.ComposeDir, match.ComposeProject, match.ComposeFiles, services)), h)
	if failed || code != 0 {
		msg := inPlaceFailure(match.ComposeDir, services, out)
		if unreachableProject(out) {
			// Nothing will make this work from here, so halting a fleet-wide
			// rollout on it stops every other host for no gain, every time.
			// Reported as unmanageable rather than superseded so the host's row
			// carries THIS message -- which says what is wrong and what to do --
			// instead of a summary claiming the host was already ahead.
			return true, fmt.Errorf("%w: %s", errUnmanageable, msg)
		}
		return true, fmt.Errorf("%s", msg)
	}
	e.log.Info("container updated in place",
		"host", h.Hostname, "project", match.ComposeProject,
		"services", strings.Join(services, ","), "dir", match.ComposeDir)
	e.refreshContainers(ctx, h)
	return true, nil
}

// targetStack is one stack a rollout deploys, with its rewritten compose.
type targetStack struct {
	stack   *store.ContainerStack
	compose string
}

// targetStacks finds the managed stacks on a host that name the image, each with
// its rewritten compose.
//
// EVERY stack running the image, not the first. One image in several compose
// projects on one host is ordinary: a GPU host that switches between model
// servers by mode keeps one project per mode, and each carries a small guard
// service on the same llama.cpp image so `up -d` always has something to start.
// Deploying only the first project (by name: `coding`) moved its guard and left
// the others on the old tag -- and the host-wide check that follows, which
// rightly fails a host still running the tag the rollout moves away from, halted
// the rollout on its own half-finished work. Every llama.cpp release did it.
//
// Every one that NAMES the image, whether or not anything in it is running. A
// first version took only the stacks with a container up on the from-tag, so on
// that same host the idle modes' files kept the old tag and the next mode switch
// started a server on the version the rollout had moved away from. What a stack
// may have STARTED is decided per stack, by deployStack: only services already
// running are brought up, and a stack with none gets its file written and nothing
// started.
func (e *Engine) targetStacks(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID) ([]targetStack, error) {
	stacks, err := e.store.ListStacks(ctx, &hostID)
	if err != nil {
		return nil, fmt.Errorf("could not list this host's stacks: %w", err)
	}
	var candidates []targetStack
	for i := range stacks {
		st := &stacks[i]
		if !st.Enabled || strings.TrimSpace(st.Compose) == "" {
			continue
		}
		out, n := RewriteImageTag(st.Compose, r.Repository, r.FromTag, r.ToTag)
		if n > 0 {
			candidates = append(candidates, targetStack{st, out})
			continue
		}
		// Nothing to rewrite does not mean nothing to do.
		//
		// A digest-only update (the same tag rebuilt) changes no text. So does a
		// file already edited ahead of its containers — which is the state every
		// partially-applied change is in, including one this rollout wrote itself
		// before failing at a later step. In both cases the file is right and the
		// deploy is the remaining work.
		if composeOwnsImage(st.Compose, r.Repository, r.FromTag, r.ToTag) {
			candidates = append(candidates, targetStack{st, st.Compose})
		}
	}
	if len(candidates) == 0 {
		// Not an error in the host's behaviour, and worth saying precisely: an
		// operator reading "no managed stack" knows the fix is to adopt the compose
		// file, whereas "deploy failed" sends them to look at docker.
		return nil, fmt.Errorf(
			"no Provenance-managed stack on this host names %s:%s, and this is a version "+
				"change rather than a rebuild — the new version has to be written into a "+
				"compose file, so adopt this host's compose file as a stack to make it "+
				"updatable. Rebuilds of the same tag do not need that",
			r.Repository, r.FromTag)
	}
	return candidates, nil
}

// verifyScript reports, for one repository, every container using it: its image
// reference, its name, whether it is actually RUNNING, and the image's digest.
//
// `ps` is listed per CONTAINER rather than deduplicated per image, and carries
// the container's state, because two things a rollout must catch are invisible
// otherwise:
//
//   - `docker ps` lists a container that is crash-looping (state "restarting")
//     exactly like a healthy one. A postgres image bumped across a major version
//     never starts -- it exits on the old data directory and is restarted
//     forever -- yet it reports the new image and the new digest, so a check
//     that only reads the image passes on a container that has never once come
//     up. That is not a hypothetical: it left a Keycloak database down for
//     twenty hours while the rollout recorded the host as verified.
//
//   - a repository can be running in SEVERAL containers on one host. Reading a
//     deduplicated image list cannot tell "every container moved" from "one of
//     them moved and the others are untouched".
func verifyScript(repo string) string { return verifyScriptSince(repo, "") }

// logTracePattern is what counts as an error trace in a container's logs: the
// signatures of a crashed request or thread, not of a logged error.
//
// Deliberately NOT "ERROR" or "level=error": a reverse proxy logs an error line
// for every 404, and a database logs one for every failed login probe, and a
// watch that fired on those would be muted within a week. A Python traceback, a
// Go panic, an unhandled exception or a segfault is something broken in the
// program, whatever the program's log level calls it.
const logTracePattern = `^Traceback \(most recent call last\)|^panic: |Unhandled exception|` +
	`Exception in thread|Task exception was never retrieved|fatal error: |Segmentation fault`

// verifyScriptSince is verifyScript with a log cursor: the error-trace columns
// cover the container's logs from `since` (RFC 3339) onward, or from the moment
// the container started when since is empty.
//
// The log columns exist because of a container that passed the whole soak and
// failed every request it was given. Running, no healthcheck failure, zero
// restarts: the healthcheck was a port probe, and the new image's library had
// dropped an argument the application still passed. The traceback was in the
// log the whole time.
func verifyScriptSince(repo, since string) string {
	return `
_since=` + shellQuote(since) + `
_rt=""
if command -v docker >/dev/null 2>&1; then _rt=docker
elif command -v podman >/dev/null 2>&1; then _rt=podman
fi
if [ -z "$_rt" ]; then echo "::NORUNTIME::"; exit 0; fi
echo "::OK::"
$_rt ps --no-trunc --format '{{.Image}}	{{.Names}}	{{.State}}' 2>/dev/null | while IFS="	" read -r _i _n _s; do
  case "$_i" in
    ` + shellCase(repo) + `) ;;
    *) continue ;;
  esac
  _d=$($_rt image inspect --format '{{range .RepoDigests}}{{.}},{{end}}' "$_i" 2>/dev/null)
  _h=$($_rt inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$_n" 2>/dev/null)
  _r=$($_rt inspect --format '{{.RestartCount}}' "$_n" 2>/dev/null)
  _from="$_since"
  if [ -z "$_from" ]; then _from=$($_rt inspect --format '{{.State.StartedAt}}' "$_n" 2>/dev/null); fi
  _tl=$($_rt logs --since "$_from" --tail 5000 "$_n" 2>&1 | grep -E '` + logTracePattern + `' | tr '\t' ' ' | cut -c1-240)
  _tc=$(printf '%s\n' "$_tl" | grep -c .)
  _t=$(printf '%s\n' "$_tl" | head -n 1)
  echo "$_i	$_n	$_s	$_d	$_h	$_r	$_tc	$_t"
done
`
}

// shellCase renders a repository as a `case` pattern matching it at any tag.
//
// Glob metacharacters are stripped rather than escaped: a repository name cannot
// contain them, so anything that does is not a repository this should match, and
// a pattern built from it would match more than intended.
func shellCase(repo string) string {
	clean := strings.Map(func(r rune) rune {
		if strings.ContainsRune("*?[]\\'\"`$();|&<>\n", r) {
			return -1
		}
		return r
	}, repo)
	return "'" + clean + ":'*"
}

// runningContainer is one line of verifyScript's output: a container using the
// repository under test.
type runningContainer struct {
	ref   string // repository:tag
	name  string // container name
	state string // docker/podman container state, e.g. "running", "restarting"
	// health is the healthcheck verdict ("healthy", "unhealthy", "starting"), empty
	// when the image defines none. restarts is how many times the runtime has
	// restarted it, -1 when unknown. Neither is judged at deploy time -- a fresh
	// container is still "starting" -- only at the end of a soak.
	health   string
	restarts int
	// traces is how many error traces the container has logged since the script's
	// cursor (see verifyScriptSince), -1 when the script could not say; trace is
	// the first of them. Judged at the end of a soak and by the post-rollout watch.
	traces int
	trace  string
	// Every digest this image answers to, not the first one.
	//
	// RepoDigests is a LIST, and an image legitimately carries more than one entry:
	// a registry that republishes a multi-arch index -- a platform added, an
	// attestation changed -- gives the same unchanged amd64 image a second index
	// digest, and a host that has pulled the tag both before and after holds both.
	// Docker does not order them by recency, so taking [0] picks one arbitrarily.
	//
	// Reading index 0 is why a python:3.14 rollout could never pass: the image the
	// host was running WAS the target, byte for byte, and answered to
	// sha256:be8ccd... as its second digest while [0] was the older sha256:a2e978...
	// The rollout halted on a host that had done exactly what was asked of it.
	digests []string // each "repo@sha256:..."
}

// matches reports whether this container's image answers to the digest a rollout
// is aiming at. ANY of them is a match: they all name the same image.
func (c runningContainer) matches(target string) bool {
	if target == "" {
		return false
	}
	for _, d := range c.digests {
		if _, got, ok := strings.Cut(d, "@"); ok && got == target {
			return true
		}
	}
	return false
}

// digestForDisplay is what to show an operator when no digest matched.
func (c runningContainer) digestForDisplay() string {
	if len(c.digests) == 0 {
		return ""
	}
	return c.digests[0]
}

// isRunning reports whether the container is actually up.
//
// Anything that is not "running" is treated as not running, rather than listing
// the states that are bad. A state this does not recognise -- a newer runtime, a
// podman-only value -- must not read as success: the whole point of this check
// is that a container which is not up cannot count as a completed update.
//
// An empty state is the exception. A runtime whose `ps` does not carry the field
// leaves it blank, and refusing every host there would turn "we cannot tell"
// into "the rollout failed" on runtimes where nothing is actually wrong.
func (c runningContainer) isRunning() bool {
	return c.state == "" || c.state == "running"
}

// parseVerifyOutput reads verifyScript's tab-separated lines.
//
// Lines that do not carry the expected field count are skipped rather than
// guessed at: the marker line and any runtime chatter share this stream.
func parseVerifyOutput(out string) []runningContainer {
	var got []runningContainer
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "::") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		c := runningContainer{
			ref:      strings.TrimSpace(parts[0]),
			name:     strings.TrimSpace(parts[1]),
			state:    strings.ToLower(strings.TrimSpace(parts[2])),
			restarts: -1,
			traces:   -1,
		}
		if len(parts) > 6 {
			if n, err := strconv.Atoi(strings.TrimSpace(parts[6])); err == nil {
				c.traces = n
			}
		}
		if len(parts) > 7 {
			c.trace = strings.TrimSpace(parts[7])
		}
		if len(parts) > 4 {
			c.health = strings.ToLower(strings.TrimSpace(parts[4]))
		}
		if len(parts) > 5 {
			if n, err := strconv.Atoi(strings.TrimSpace(parts[5])); err == nil {
				c.restarts = n
			}
		}
		if len(parts) > 3 {
			// Comma-separated, and trailing-comma terminated by the template that
			// produced it. An image with no registry digest at all (built locally)
			// leaves this empty, which is not the same as not matching.
			for _, d := range strings.Split(parts[3], ",") {
				if d = strings.TrimSpace(d); d != "" {
					c.digests = append(c.digests, d)
				}
			}
		}
		if c.ref == "" {
			continue
		}
		got = append(got, c)
	}
	return got
}

// verifyDeployed reads back what the host is actually running, plus the services
// this deploy actually named, which
// is the only way to see a container whose image names no repository. See
// verifyservices.go.
func (e *Engine) verifyDeployed(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID,
	deployed []readbackGroup) error {
	return e.verifyRunning(ctx, r, hostID, false, deployed)
}

// verifyInPlace is the same check for a deploy that honoured the HOST's compose
// file rather than one this rollout wrote.
//
// The distinction matters at exactly one point; see verifyRunning.
func (e *Engine) verifyInPlace(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID) error {
	return e.verifyRunning(ctx, r, hostID, true, nil)
}

func (e *Engine) verifyRunning(ctx context.Context, r store.UpdateRollout, hostID uuid.UUID,
	inPlace bool, deployed []readbackGroup) error {
	h, err := e.store.GetHost(ctx, hostID)
	if err != nil {
		return fmt.Errorf("could not read the host back: %w", err)
	}
	script := verifyScript(r.Repository)
	for _, g := range deployed {
		script += serviceReadback(g.dir, g.services)
	}
	out, _, failed := e.run.RunScript(ctx, hostexec.Privileged(script), h)
	if failed || !strings.Contains(out, "::OK::") {
		return fmt.Errorf("deployed, but could not read back what the host is running: %s",
			trimOutput(out))
	}
	want := r.Repository + ":" + r.ToTag
	from := r.Repository + ":" + r.FromTag
	seen := parseVerifyOutput(out)

	// The services this deploy NAMED, checked first. This is the stronger
	// statement -- it asks about the things that had to change, by name -- and it
	// is the only check that can see a container whose image names no repository
	// and is therefore skipped by everything below.
	if why := checkServices(out, r.Repository, r.FromTag, r.ToTag); why != "" {
		return fmt.Errorf("%s", why)
	}

	// A container still on the tag we are moving AWAY from means this host did
	// not take the update, whatever else on it did. Checked BEFORE looking for a
	// success, because a repository can run in several containers: on one host
	// `llamacpp-embed` was already on the target tag while `llamacpp` sat on the
	// old one, and a check satisfied by the first match called that verified and
	// left the container the rollout existed to move completely untouched.
	//
	// Only when the tags actually differ. A rebuild republishes the SAME tag, so
	// from == want and every container legitimately sits on it; there the digest
	// comparison below is what separates old bytes from new.
	if r.FromTag != r.ToTag {
		for _, c := range seen {
			if c.ref == from {
				return fmt.Errorf("deployed, but %s is still running %s, the tag this rollout moves away from",
					c.name, from)
			}
		}
	}

	for _, c := range seen {
		if c.ref != want {
			continue
		}
		// Running the right image is not the same as running. A container that
		// cannot start reports its new image and its new digest from `ps` while
		// restarting forever, so without this a rollout that BREAKS a service
		// records the host as verified.
		if !c.isRunning() {
			return fmt.Errorf("deployed %s, but the container %s is %s rather than running — the update did not come up",
				want, c.name, c.state)
		}
		if r.TargetDigest == "" {
			return nil // nothing to compare against; running the tag is the answer
		}
		if c.matches(r.TargetDigest) {
			return nil
		}
		return fmt.Errorf("deployed, but %s is running %s rather than the %s this rollout targets",
			want, shortDigest(c.digestForDisplay()), shortDigest(r.TargetDigest))
	}
	// Nothing running the tag we wanted. If the repository is running at some
	// OTHER tag, the host has moved past this image rather than failed to take it
	// — somebody re-pinned the service between the rollout being created and it
	// reaching this host, which is ordinary on a fleet anybody is working on.
	//
	// Checked HERE, from what is actually running, rather than only from an
	// adopted stack: a host with no stack has no copy for the engine to compare
	// against, and that is exactly the host this kept failing on.
	for _, c := range seen {
		ref := c.ref
		if !strings.HasPrefix(ref, r.Repository+":") || ref == want {
			continue
		}
		// Still on the tag we were moving AWAY from is a failure, not a
		// supersession: that is a deploy which reported success and changed
		// nothing, which is the exact failure this whole feature exists to catch.
		if ref == from {
			continue
		}
		// An in-place deploy applies the HOST's compose file, so landing on a tag
		// that file names is the job done, not the rollout arriving too late.
		//
		// Rolling out a rebuild of wyoming-piper:latest against a host whose
		// compose pins 2.2.2 recreated the container onto 2.2.2 -- pulled,
		// restarted, healthy, drift resolved, which is the outcome that was
		// wanted. It was then reported as "this host was already past every image
		// in this rollout that it runs", which says nothing happened. An action
		// reported as inaction is as misleading as the reverse, and it sends an
		// operator to look for the change somewhere else.
		if inPlace {
			e.log.Info("container updated in place to the tag its compose file names",
				"host", hostID, "repository", r.Repository, "ran", ref)
			return nil
		}
		return fmt.Errorf("%w: %s", errSuperseded, ref)
	}
	return fmt.Errorf("deployed, but no container on this host is running %s", want)
}

// failOrRetry records a host's failure -- unless the failure reads like weather,
// in which case the host goes back to pending and is tried again once
// retryDelay has passed.
//
// This is the second half of the rollout that a registry rate limit ended. The
// deploy script now retries a transient pull within one deploy (see
// stacks.RenderScript), which covers a limit that clears in milliseconds. It does
// not cover a registry having a bad ten minutes: those retries all happen inside
// the same SSH session, seconds apart. So the same judgement is applied again at
// this level, where the gap between attempts is minutes (retryDelay) rather than
// seconds.
//
// A retry leaves the state pending, NOT failed, which matters beyond this host:
// the failure budget counts failed hosts, so recording a transient error as a
// failure is what halted a three-image rollout over a limit the registry asked
// to have retried in half a millisecond.
//
// Bounded by MaxAttempts, the same ceiling the claim loop enforces, so a
// genuinely unreachable registry still ends the host rather than looping until
// somebody notices.
// hostWentBack reports whether the deploy script put the previous compose file
// back on the host. Its own markers, because only the script knows: a deploy can
// fail before it writes, after it writes, or after it has brought something up.
func hostWentBack(out string) bool {
	for _, marker := range []string{"::REVERTEDTO::", "::RESTORED::", "::RESTOREFAILED::"} {
		if strings.Contains(out, marker) {
			return true
		}
	}
	return false
}

// revertStack puts the stack record back to the compose text the host is on.
//
// A new revision rather than an edit of the failed one: the history is the record
// of what was attempted, and quietly rewriting the entry that failed would erase
// the attempt. The note says what happened, so the next person to read the
// history sees the bump and the revert as two events.
func (e *Engine) revertStack(ctx context.Context, stack *store.ContainerStack, was string, r store.UpdateRollout) {
	if _, err := e.store.UpsertStack(ctx, store.StackInput{
		HostID: stack.HostID, Name: stack.Name, Path: stack.Path, Compose: was,
		Note: fmt.Sprintf("reverted: %s:%s → %s did not apply, and the host was put back "+
			"on the previous compose file", r.Repository, r.FromTag, r.ToTag),
		AuthorName: "container update rollout",
	}); err != nil {
		// Reported loudly: the consequence of failing here is a stack record that
		// disagrees with its host, which is the condition this exists to clear.
		e.log.Error("update rollout: could not put the stack record back after a failed apply; "+
			"the stored compose now names a version the host is not running",
			"stack", stack.ID, "path", stack.Path, "err", err)
		return
	}
	e.log.Info("update rollout: stack record put back to match the host",
		"stack", stack.ID, "repository", r.Repository)
}

// firstFailure is the earliest recorded host failure, reduced to its first line.
//
// The first line is where the useful part is: host errors carry a whole pull
// transcript after it, and a halt reason is read in a table cell.
func firstFailure(hosts []store.UpdateRolloutHost) string {
	var best *store.UpdateRolloutHost
	for i := range hosts {
		h := &hosts[i]
		if h.State != store.UpdateHostFailed || h.Forgiven || strings.TrimSpace(h.Error) == "" {
			continue
		}
		if best == nil || h.ChangedAt.Before(best.ChangedAt) {
			best = h
		}
	}
	if best == nil {
		return ""
	}
	line := strings.TrimSpace(best.Error)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	const max = 200
	if len(line) > max {
		line = line[:max] + "…"
	}
	return line
}

func (e *Engine) failOrRetry(ctx context.Context, rollout, host uuid.UUID, attempts int, msg string) {
	if attempts < MaxAttempts && transienterr.Is(msg) {
		wait := retryDelay(attempts)
		if err := e.store.SetUpdateRolloutHostState(ctx, rollout, host, store.UpdateHostPending,
			fmt.Sprintf("attempt %d of %d did not get through, and the reason looks temporary; "+
				"this host will be tried again in about %d minutes: %s",
				attempts, MaxAttempts, int(wait.Minutes()), msg)); err != nil {
			e.log.Warn("update rollout: recording a retry", "host", host, "err", err)
			return
		}
		e.log.Info("update rollout: transient failure, will retry",
			"rollout", rollout, "host", host, "attempt", attempts, "in", wait, "detail", msg)
		return
	}
	e.fail(ctx, rollout, host, msg)
}

func (e *Engine) fail(ctx context.Context, rollout, host uuid.UUID, msg string) {
	if err := e.store.SetUpdateRolloutHostState(ctx, rollout, host, store.UpdateHostFailed, msg); err != nil {
		e.log.Warn("update rollout: recording failure", "host", host, "err", err)
	}
	e.log.Warn("update rollout: host failed", "rollout", rollout, "host", host, "detail", msg)
}

func trimOutput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		return "…" + s[len(s)-600:]
	}
	return s
}

func shortDigest(d string) string {
	if i := strings.Index(d, "sha256:"); i >= 0 {
		d = d[i:]
	}
	if len(d) > 19 {
		return d[:19] + "…"
	}
	if d == "" {
		return "(unknown)"
	}
	return d
}

// invalidateChecks drops the cached registry answers for an image a rollout has
// just changed, so a successful update stops reading as still pending.
//
// Both tags: the one moved away from carried the "update available" row, and the
// one moved to carries a rebuild's "rebuilt" row -- for a rebuild they are the
// same tag, which is the case that could not clear itself.
//
// Best effort, like the container refresh beside it: the deploy has happened and
// been recorded, so a failure here costs freshness and nothing else.
func (e *Engine) invalidateChecks(ctx context.Context, r store.UpdateRollout) {
	for _, tag := range []string{r.FromTag, r.ToTag} {
		if tag == "" {
			continue
		}
		if err := e.store.InvalidateImageCheck(ctx, r.Repository, tag); err != nil {
			e.log.Warn("update rollout: could not invalidate the image check",
				"repository", r.Repository, "tag", tag, "err", err)
			return
		}
	}
}

// refreshContainers re-reads what a host is running, right after changing it.
//
// The same script and parser the monitor uses; see monitor.ContainersScript.
// Containers are otherwise collected on a ten-minute cadence, so for up to ten
// minutes after a rollout the updates screen still described what was there
// BEFORE it -- an update that had just been applied went on reading "update
// available", which is indistinguishable from one that failed.
//
// Best effort, and after the fact: the deploy has happened and been recorded, so
// a failure here costs freshness and nothing else.
func (e *Engine) refreshContainers(ctx context.Context, h *models.Host) {
	out, _, failed := e.run.RunScript(ctx, hostexec.Privileged(monitor.ContainersScript), h)
	if failed {
		e.log.Warn("refreshing containers after an update", "host", h.Hostname)
		return
	}
	containers, status, detail := monitor.ParseContainers(out)
	// Only a collection that actually ASKED and got an answer may replace the
	// list. A script that died, or a host whose runtime is unreachable, parses to
	// an empty list with a reason -- and writing that would blank the host's
	// containers, turning a momentary hiccup into "this host runs nothing" across
	// every screen. The monitor's own sweep records those cases deliberately; a
	// best-effort refresh after a deploy has no business doing it.
	if status != monitor.ContainersOK {
		e.log.Warn("containers unreadable straight after a deploy; leaving the "+
			"previous list for the next sweep", "host", h.Hostname, "status", status)
		return
	}
	now := e.now()
	inv := models.HostInventory{
		Containers: containers, ContainersCheckedAt: &now,
		ContainersStatus: status, ContainersDetail: detail,
	}
	if err := e.store.UpdateHostContainers(ctx, h.ID, inv); err != nil {
		e.log.Warn("recording containers after an update", "host", h.Hostname, "err", err)
	}
}
