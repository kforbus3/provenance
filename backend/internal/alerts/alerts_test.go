package alerts

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/backup"
	"github.com/kforbus3/provenance/backend/internal/backupcopy"
	"github.com/kforbus3/provenance/backend/internal/insights"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/proxmox"
	"github.com/kforbus3/provenance/backend/internal/store"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

func src(min time.Duration) Source {
	return Source{Name: "disk", EventType: notify.EventHostDisk, MinDuration: min}
}

func cond(sub, level string) Condition {
	return Condition{Subject: sub, Level: level, Title: sub + " " + level, Body: "detail"}
}

// apply folds a plan into the stored rows, the way the evaluator's writes would.
func apply(prev map[string]store.AlertState, p Plan) map[string]store.AlertState {
	next := map[string]store.AlertState{}
	for k, v := range prev {
		next[k] = v
	}
	for _, a := range p.Saves {
		next[a.Key] = a
	}
	for _, k := range p.Deletes {
		delete(next, k)
	}
	return next
}

func kinds(p Plan) string {
	var out []string
	for _, s := range p.Sends {
		out = append(out, s.Kind)
	}
	return strings.Join(out, ",")
}

func TestANewConditionIsAnnouncedOnceAndNotAgain(t *testing.T) {
	s := src(0)
	p := Step(t0, DefaultPolicy, s, nil, Report{Conditions: []Condition{cond("h1", LevelWarning)}})
	if kinds(p) != "new" {
		t.Fatalf("first sighting: sends = %q, want new", kinds(p))
	}
	if p.Sends[0].Event.Type != notify.EventHostDisk || p.Sends[0].Event.Severity != notify.SeverityWarning {
		t.Fatalf("event = %+v", p.Sends[0].Event)
	}
	st := apply(nil, p)
	for i := 1; i <= 12; i++ {
		p = Step(t0.Add(time.Duration(i)*5*time.Minute), DefaultPolicy, s, st,
			Report{Conditions: []Condition{cond("h1", LevelWarning)}})
		if len(p.Sends) != 0 {
			t.Fatalf("evaluation %d re-sent a condition that had not changed: %q", i, kinds(p))
		}
		st = apply(st, p)
	}
}

func TestMinDurationDebouncesAConditionThatClearsItself(t *testing.T) {
	s := src(10 * time.Minute)
	rep := Report{Conditions: []Condition{cond("c1", LevelCritical)}}
	p := Step(t0, DefaultPolicy, s, nil, rep)
	if len(p.Sends) != 0 {
		t.Fatalf("announced before its minimum duration: %q", kinds(p))
	}
	st := apply(nil, p)
	p = Step(t0.Add(5*time.Minute), DefaultPolicy, s, st, rep)
	if len(p.Sends) != 0 {
		t.Fatalf("announced at 5 of 10 minutes: %q", kinds(p))
	}
	st = apply(st, p)
	p = Step(t0.Add(10*time.Minute), DefaultPolicy, s, st, rep)
	if kinds(p) != "new" {
		t.Fatalf("at the minimum duration: sends = %q, want new", kinds(p))
	}

	// One that clears before then is never mentioned, not even as resolved.
	st = apply(nil, Step(t0, DefaultPolicy, s, nil, rep))
	st = apply(st, Step(t0.Add(5*time.Minute), DefaultPolicy, s, st, Report{}))
	p = Step(t0.Add(30*time.Minute), DefaultPolicy, s, st, Report{})
	if len(p.Sends) != 0 || len(p.Deletes) != 1 {
		t.Fatalf("an unannounced condition resolved with sends=%q deletes=%v", kinds(p), p.Deletes)
	}
}

func TestEscalationIsAnnouncedButAWobbleAcrossTheThresholdIsNot(t *testing.T) {
	s := src(0)
	st := apply(nil, Step(t0, DefaultPolicy, s, nil, Report{Conditions: []Condition{cond("h1", LevelWarning)}}))
	p := Step(t0.Add(5*time.Minute), DefaultPolicy, s, st, Report{Conditions: []Condition{cond("h1", LevelCritical)}})
	if kinds(p) != "escalated" || !strings.HasPrefix(p.Sends[0].Event.Title, "Now critical") ||
		p.Sends[0].Event.Severity != notify.SeverityError {
		t.Fatalf("escalation: %q %+v", kinds(p), p.Sends)
	}
	st = apply(st, p)
	// 5% free, then 6%, then 5% again: one announcement, not three.
	for i, lv := range []string{LevelWarning, LevelCritical, LevelWarning, LevelCritical} {
		p = Step(t0.Add(time.Duration(10+5*i)*time.Minute), DefaultPolicy, s, st,
			Report{Conditions: []Condition{cond("h1", lv)}})
		if len(p.Sends) != 0 {
			t.Fatalf("wobble %d (%s) sent %q", i, lv, kinds(p))
		}
		st = apply(st, p)
	}
}

func TestOnlyACriticalConditionIsRepeatedAfterADay(t *testing.T) {
	s := src(0)
	for _, tc := range []struct {
		level string
		want  string
	}{{LevelCritical, "reminder"}, {LevelWarning, ""}} {
		rep := Report{Conditions: []Condition{cond("h1", tc.level)}}
		st := apply(nil, Step(t0, DefaultPolicy, s, nil, rep))
		p := Step(t0.Add(23*time.Hour), DefaultPolicy, s, st, rep)
		if len(p.Sends) != 0 {
			t.Fatalf("%s: reminded before a day: %q", tc.level, kinds(p))
		}
		st = apply(st, p)
		p = Step(t0.Add(24*time.Hour), DefaultPolicy, s, st, rep)
		if kinds(p) != tc.want {
			t.Fatalf("%s after a day: sends = %q, want %q", tc.level, kinds(p), tc.want)
		}
		if tc.want != "" {
			st = apply(st, p)
			if p2 := Step(t0.Add(25*time.Hour), DefaultPolicy, s, st, rep); len(p2.Sends) != 0 {
				t.Fatalf("reminded again an hour after the reminder: %q", kinds(p2))
			}
		}
	}
}

func TestAResolutionWaitsOutTheGraceAndAReturnWithinItIsSilent(t *testing.T) {
	s := src(0)
	rep := Report{Conditions: []Condition{cond("h1", LevelWarning)}}
	st := apply(nil, Step(t0, DefaultPolicy, s, nil, rep))

	p := Step(t0.Add(5*time.Minute), DefaultPolicy, s, st, Report{})
	if len(p.Sends) != 0 || len(p.Deletes) != 0 || st == nil {
		t.Fatalf("first absence acted at once: sends=%q deletes=%v", kinds(p), p.Deletes)
	}
	st = apply(st, p)
	if st["disk:h1"].AbsentSince == nil {
		t.Fatalf("first absence was not recorded")
	}
	// Back within the grace: nothing said, absence forgotten.
	p = Step(t0.Add(10*time.Minute), DefaultPolicy, s, st, rep)
	if len(p.Sends) != 0 {
		t.Fatalf("a return within the grace was announced: %q", kinds(p))
	}
	st = apply(st, p)
	if st["disk:h1"].AbsentSince != nil {
		t.Fatalf("a return did not clear the absence")
	}
	// Gone for good: resolved once the grace has passed.
	st = apply(st, Step(t0.Add(15*time.Minute), DefaultPolicy, s, st, Report{}))
	p = Step(t0.Add(25*time.Minute), DefaultPolicy, s, st, Report{})
	if len(p.Sends) != 0 {
		t.Fatalf("resolved inside the grace: %q", kinds(p))
	}
	st = apply(st, p)
	p = Step(t0.Add(30*time.Minute), DefaultPolicy, s, st, Report{})
	if kinds(p) != "resolved" || len(p.Deletes) != 1 || p.Sends[0].Event.Severity != notify.SeverityInfo ||
		!strings.HasPrefix(p.Sends[0].Event.Title, "Resolved: ") {
		t.Fatalf("resolution: sends=%q deletes=%v %+v", kinds(p), p.Deletes, p.Sends)
	}
}

// A maintenance window is how an operator says "I am patching this, be quiet". It
// must not read as a recovery: the full disk would be "resolved" when the window
// opened and announced again, as new, when it closed.
func TestASuppressedSubjectNeitherResolvesNorReannounces(t *testing.T) {
	s := src(0)
	rep := Report{Conditions: []Condition{cond("h1", LevelCritical), cond("h2/web", LevelWarning)}}
	st := apply(nil, Step(t0, DefaultPolicy, s, nil, rep))
	for i := 1; i <= 10; i++ {
		p := Step(t0.Add(time.Duration(i)*10*time.Minute), DefaultPolicy, s, st,
			Report{Suppressed: []string{"h1", "h2/*"}})
		if len(p.Sends) != 0 || len(p.Deletes) != 0 || len(p.Saves) != 0 {
			t.Fatalf("suppressed evaluation %d changed state: sends=%q deletes=%v saves=%d",
				i, kinds(p), p.Deletes, len(p.Saves))
		}
	}
	p := Step(t0.Add(3*time.Hour), DefaultPolicy, s, st, rep)
	if len(p.Sends) != 0 {
		t.Fatalf("the window closing re-announced conditions: %q", kinds(p))
	}
}

// --- the evaluator around Step ---

type memStore struct{ rows map[string]store.AlertState }

func (m *memStore) ListAlertStates(context.Context) ([]store.AlertState, error) {
	out := []store.AlertState{}
	for _, v := range m.rows {
		out = append(out, v)
	}
	return out, nil
}
func (m *memStore) SaveAlertState(_ context.Context, a store.AlertState) error {
	m.rows[a.Key] = a
	return nil
}
func (m *memStore) DeleteAlertState(_ context.Context, k string) error {
	delete(m.rows, k)
	return nil
}

type fakeNotifier struct {
	routed bool
	sent   []notify.Event
}

func (f *fakeNotifier) Notify(_ context.Context, ev notify.Event) { f.sent = append(f.sent, ev) }
func (f *fakeNotifier) WouldDeliver(context.Context, notify.Event) bool {
	return f.routed
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Routing an event after the disk filled must still produce an alert about that
// disk. Recording "announced" when nothing could hear it made the first
// notification a condition ever got the one nobody was routed to receive.
func TestAConditionIsAnnouncedOnceARouteExists(t *testing.T) {
	ms := &memStore{rows: map[string]store.AlertState{}}
	fn := &fakeNotifier{}
	rep := Report{Conditions: []Condition{cond("h1", LevelWarning)}}
	s := src(0)
	s.Evaluate = func(context.Context) (Report, error) { return rep, nil }
	ev := New(ms, fn, quiet(), DefaultPolicy, s)
	now := t0
	ev.now = func() time.Time { return now }

	if err := ev.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := ms.rows["disk:h1"]; got.NotifiedLevel != "" || got.LastNotifiedAt != nil {
		t.Fatalf("recorded as announced with no route: %+v", got)
	}
	fn.routed = true
	now = now.Add(5 * time.Minute)
	if err := ev.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fn.sent) != 1 || ms.rows["disk:h1"].NotifiedLevel != LevelWarning {
		t.Fatalf("after routing: sent=%d state=%+v", len(fn.sent), ms.rows["disk:h1"])
	}
	// A restart (a new evaluator over the same rows) does not announce it again.
	ev2 := New(ms, fn, quiet(), DefaultPolicy, s)
	ev2.now = func() time.Time { return now.Add(5 * time.Minute) }
	if err := ev2.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fn.sent) != 1 {
		t.Fatalf("a restarted evaluator re-sent a known condition: %d sends", len(fn.sent))
	}
}

// A source whose read fails says nothing about its subjects -- it must not be
// taken as "everything is fine", which would resolve every condition it owns.
func TestAFailedSourceResolvesNothing(t *testing.T) {
	ms := &memStore{rows: map[string]store.AlertState{}}
	fn := &fakeNotifier{routed: true}
	failing := false
	s := src(0)
	s.Evaluate = func(context.Context) (Report, error) {
		if failing {
			return Report{}, errors.New("database unavailable")
		}
		return Report{Conditions: []Condition{cond("h1", LevelCritical)}}, nil
	}
	ev := New(ms, fn, quiet(), DefaultPolicy, s)
	now := t0
	ev.now = func() time.Time { return now }
	if err := ev.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	failing = true
	for i := 0; i < 6; i++ {
		now = now.Add(10 * time.Minute)
		if err := ev.Evaluate(context.Background()); err == nil || !strings.Contains(err.Error(), "disk: database unavailable") {
			t.Fatalf("evaluation %d: err = %v, want the source named", i, err)
		}
	}
	if len(fn.sent) != 1 || ms.rows["disk:h1"].AbsentSince != nil {
		t.Fatalf("a failing source changed state: sent=%d row=%+v", len(fn.sent), ms.rows["disk:h1"])
	}
}

// --- the sources' judgements ---

func f64(v float64) *float64 { return &v }

func TestDiskReportMergesFreeSpaceAndRunwayAndSkipsHostsNotJudged(t *testing.T) {
	ok, maint, off := uuid.New(), uuid.New(), uuid.New()
	future := time.Now().Add(time.Hour)
	hosts := []models.Host{
		{ID: ok, Hostname: "devbox", Status: &models.HostStatus{Status: "online"}},
		{ID: maint, Hostname: "nas", MaintenanceUntil: &future},
		{ID: off, Hostname: "ai", Status: &models.HostStatus{Status: "offline"}},
	}
	items := []insights.Insight{
		{Severity: insights.SeverityWarning, Category: "disk", HostID: ok.String(), Hostname: "devbox",
			Detail: "12% free on the tightest filesystem.", FreePct: f64(12)},
		{Severity: insights.SeverityCritical, Category: "disk-runway", HostID: ok.String(), Hostname: "devbox",
			Detail: "fills in ~2 day(s).", RunwayDays: f64(2)},
		{Severity: insights.SeverityWarning, Category: "memory", HostID: ok.String(), Hostname: "devbox"},
	}
	rep := diskReport(hosts, items)
	if len(rep.Conditions) != 1 {
		t.Fatalf("conditions = %+v, want one merged per host", rep.Conditions)
	}
	c := rep.Conditions[0]
	if c.Level != LevelCritical || c.Title != "devbox: disk 12% free, full in ~2 day(s)" ||
		!strings.Contains(c.Body, "12% free") || !strings.Contains(c.Body, "2 day") {
		t.Fatalf("merged condition = %+v", c)
	}
	if strings.Join(rep.Suppressed, ",") != maint.String()+","+off.String() {
		t.Fatalf("suppressed = %v, want the maintenance and offline hosts", rep.Suppressed)
	}
}

func TestContainerReportAlertsOnActiveFailuresOnly(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-5 * time.Minute)
	old := now.Add(-3 * time.Hour)
	h1, h2 := uuid.New(), uuid.New()
	hosts := []models.Host{
		{ID: h1, Hostname: "docker", Inventory: &models.HostInventory{ContainersCheckedAt: &fresh}},
		{ID: h2, Hostname: "ai", Inventory: &models.HostInventory{ContainersCheckedAt: &old}},
	}
	list := []store.UnhealthyContainer{
		{HostID: h1, Hostname: "docker", Name: "sonarr", State: "restarting", Status: "Restarting (1) 3 seconds ago"},
		{HostID: h1, Hostname: "docker", Name: "jellyfin", State: "running", Status: "Up 2 days (unhealthy)"},
		{HostID: h1, Hostname: "docker", Name: "creative", State: "exited", Status: "Exited (137) 1 hour ago"},
		{HostID: h2, Hostname: "ai", Name: "llama", State: "restarting", Status: "Restarting (1)"},
	}
	rep := containerReport(now, hosts, list)
	got := map[string]string{}
	for _, c := range rep.Conditions {
		got[c.Subject] = c.Level
	}
	want := map[string]string{h1.String() + "/sonarr": LevelCritical, h1.String() + "/jellyfin": LevelWarning}
	if len(got) != len(want) || got[h1.String()+"/sonarr"] != LevelCritical || got[h1.String()+"/jellyfin"] != LevelWarning {
		t.Fatalf("conditions = %v, want %v (an exited container and a stale host's list are not alerts)", got, want)
	}
	if strings.Join(rep.Suppressed, ",") != h2.String()+"/*" {
		t.Fatalf("suppressed = %v, want the stale host's containers", rep.Suppressed)
	}
}

func TestARebootAlertWaitsAWeekAndRespectsMaintenance(t *testing.T) {
	now := time.Now()
	yes := true
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	week, fresh, maint, undated := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	future := now.Add(time.Hour)
	hosts := []models.Host{
		{ID: week, Hostname: "ai", Inventory: &models.HostInventory{RebootRequired: &yes,
			RebootReason:        "kernel 6.12.121+deb13-amd64 installed, running 6.12.118+deb13-amd64",
			RebootRequiredSince: ago(8 * 24 * time.Hour)}},
		{ID: fresh, Hostname: "devbox", Inventory: &models.HostInventory{RebootRequired: &yes,
			RebootRequiredSince: ago(2 * 24 * time.Hour)}},
		{ID: maint, Hostname: "nas", MaintenanceUntil: &future, Inventory: &models.HostInventory{
			RebootRequired: &yes, RebootRequiredSince: ago(30 * 24 * time.Hour)}},
		{ID: undated, Hostname: "repo", Inventory: &models.HostInventory{RebootRequired: &yes}},
	}
	rep := rebootReport(now, hosts)
	if len(rep.Conditions) != 1 || rep.Conditions[0].Subject != week.String() ||
		rep.Conditions[0].Level != LevelWarning ||
		rep.Conditions[0].Title != "ai: reboot pending for 8 days" ||
		!strings.Contains(rep.Conditions[0].Body, "kernel 6.12.121") {
		t.Fatalf("conditions = %+v", rep.Conditions)
	}
	if strings.Join(rep.Suppressed, ",") != maint.String() {
		t.Fatalf("suppressed = %v", rep.Suppressed)
	}
}

func TestAMirrorAlertWaitsOutANormalSync(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	behind := []store.AptBehind{{Package: "openssl", Mirror: "3.5.1-1", Upstream: "3.5.4-1"}}
	list := []store.AptMirrorCheck{
		{MirrorURI: "http://repo.example.com/", Suite: "trixie-security", Outdated: 1, Behind: behind, BehindSince: ago(2 * time.Hour)},
		{MirrorURI: "http://repo.example.com/", Suite: "trixie-updates", Outdated: 1, Behind: behind, BehindSince: ago(31 * time.Hour)},
		{MirrorURI: "http://repo.example.com/", Suite: "trixie", Outdated: 4, Behind: behind, BehindSince: ago(80 * time.Hour)},
		{MirrorURI: "http://other.lan/", Suite: "bookworm-security", Error: "mirror: GET …: 502", ErrorSince: ago(13 * time.Hour)},
		{MirrorURI: "http://other.lan/", Suite: "bookworm", Error: "mirror: timeout", ErrorSince: ago(time.Hour)},
	}
	got := map[string]Condition{}
	for _, c := range aptMirrorReport(now, list).Conditions {
		got[c.Subject] = c
	}
	if len(got) != 3 {
		t.Fatalf("conditions = %+v", got)
	}
	if c := got["http://repo.example.com/|trixie-updates"]; c.Level != LevelWarning ||
		c.Title != "repo.example.com trixie-updates: mirror behind upstream" || !strings.Contains(c.Body, "openssl 3.5.1-1 < 3.5.4-1") {
		t.Errorf("31h behind: %+v", c)
	}
	if c := got["http://repo.example.com/|trixie"]; c.Level != LevelCritical || !strings.Contains(c.Body, "and 3 more") {
		t.Errorf("80h behind: %+v", c)
	}
	if c := got["http://other.lan/|bookworm-security"]; c.Level != LevelWarning || !strings.Contains(c.Title, "check failing") {
		t.Errorf("failing 13h: %+v", c)
	}
}

func TestBackupCopyAlertsOnlyWhenCopiesAreOnAndFailing(t *testing.T) {
	now := time.Now()
	on := backup.Policy{IntervalHours: 24, Offsite: backup.OffsitePolicy{Enabled: true, Path: "/mnt/x"}}
	if rep := backupCopyReport(now, backup.Policy{}, backupcopy.Status{}, nil); len(rep.Conditions) != 0 {
		t.Fatalf("copies switched off raised %+v", rep.Conditions)
	}
	rep := backupCopyReport(now, on, backupcopy.Status{LastError: "reaching nas: timeout"}, nil)
	if len(rep.Conditions) != 1 || rep.Conditions[0].Level != LevelCritical || !strings.Contains(rep.Conditions[0].Body, "timeout") {
		t.Fatalf("never copied: %+v", rep.Conditions)
	}
}

func TestProxmoxAlertsCoverWhatEnrolmentCannot(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	hid := uuid.New()
	snap := proxmox.Snapshot{Guests: []proxmox.Guest{
		// Home Assistant OS: no shell, so only the hypervisor can see its disk.
		{VMID: 109, Name: "HomeAssistant", Node: "hypervisor", Status: "running", Agent: true,
			Filesystems: []proxmox.Filesystem{{Mount: "/mnt/data", Total: 100 << 30, Used: 96 << 30}},
			BackupJob:   "sun 01:00", LastBackupAt: ago(3 * 24 * time.Hour)},
		// Enrolled: DiskSource covers it, with history; not raised twice.
		{VMID: 124, Name: "devbox", Status: "running", HostID: &hid,
			Filesystems: []proxmox.Filesystem{{Mount: "/", Total: 100 << 30, Used: 99 << 30}},
			BackupJob:   "sun 01:00", LastBackupAt: ago(17 * 24 * time.Hour)},
		{VMID: 107, Name: "Docker", Status: "running"},                                                         // no job: not overdue
		{VMID: 125, Name: "IDS", Status: "running", BackupJob: "sun 01:00"},                                    // in a job, never backed up
		{VMID: 113, Name: "Grafana", Status: "running", BackupJob: "01:00", LastBackupAt: ago(26 * time.Hour)}, // daily, fine
	}, BackupHistory: true}
	disk := proxmoxDiskReport(snap)
	if len(disk.Conditions) != 1 || disk.Conditions[0].Subject != "109" || disk.Conditions[0].Level != LevelCritical ||
		!strings.Contains(disk.Conditions[0].Title, "/mnt/data 4% free") {
		t.Fatalf("disk conditions = %+v", disk.Conditions)
	}
	bk := map[string]Condition{}
	for _, c := range proxmoxBackupReport(now, snap).Conditions {
		bk[c.Subject] = c
	}
	if len(bk) != 2 || !strings.Contains(bk["124"].Title, "last backup 17 days ago") ||
		!strings.Contains(bk["125"].Title, "no backup found") {
		t.Fatalf("backup conditions = %+v", bk)
	}
	// A failed backup newer than the last good one is its own alert.
	failed := snap
	failed.Guests = append([]proxmox.Guest(nil), snap.Guests...)
	failed.Guests[0].BackupFailedAt, failed.Guests[0].BackupError = ago(2*24*time.Hour), "vma_queue_write: write error - No space left on device"
	bk = map[string]Condition{}
	for _, c := range proxmoxBackupReport(now, failed).Conditions {
		bk[c.Subject] = c
	}
	if !strings.Contains(bk["109"].Title, "last backup failed") || !strings.Contains(bk["109"].Body, "No space left") {
		t.Fatalf("a failed backup was not raised: %+v", bk["109"])
	}

	// What a read-only token sees: archives hidden and no task logs read. Nothing
	// is known, and every VM once read "no backup found" from exactly this.
	blind := snap
	blind.BackupHistory, blind.ArchivesVisible = false, false
	for i := range blind.Guests {
		blind.Guests[i].LastBackupAt = nil
	}
	if rep := proxmoxBackupReport(now, blind); len(rep.Conditions) != 0 || len(rep.Suppressed) != 5 {
		t.Fatalf("backups judged with nothing readable: %+v", rep)
	}

	// Stale data: every guest suppressed, nothing judged.
	snap.Error = "connection refused"
	if rep := proxmoxDiskReport(snap); len(rep.Conditions) != 0 || len(rep.Suppressed) != 5 {
		t.Fatalf("a failed sync judged stale numbers: %+v", rep)
	}
}
