package pqc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/controlplane"
	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/overlay"
	"github.com/kforbus3/provenance/backend/internal/secretbox"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Service applies post-quantum policy to hosts and the jump host.
type Service struct {
	st   *store.Store
	cfg  *config.Config
	gw   *sshgw.Gateway
	log  *slog.Logger
	ovpn *overlay.OpenVPN

	// Window is how long a staged change waits to be confirmed before the host
	// undoes it. Long enough to reconnect through a tunnel that was just re-keyed,
	// short enough that a host cut off by a bad change is back within minutes.
	Window time.Duration

	mu   sync.Mutex
	busy map[uuid.UUID]bool
	last map[uuid.UUID]*Outcome

	jumpMu     sync.Mutex
	jumpStatus JumpStatus
}

// New builds the service. ovpn may be nil on a deployment without the OpenVPN
// overlay wired.
func New(st *store.Store, cfg *config.Config, gw *sshgw.Gateway, log *slog.Logger, ovpn *overlay.OpenVPN) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{st: st, cfg: cfg, gw: gw, log: log, ovpn: ovpn, Window: 3 * time.Minute,
		busy: map[uuid.UUID]bool{}, last: map[uuid.UUID]*Outcome{}}
	if ovpn != nil {
		ovpn.HostPQCMode = s.EffectiveMode
	}
	return s
}

// Mode is Provenance's own mode, read live.
func (s *Service) Mode() cryptoprofile.PQCMode {
	return cryptoprofile.ModeOrOff(s.cfg.Live().PQCMode)
}

// EffectiveMode is the policy that applies to a host: its own, or Provenance's mode
// when it has none.
func (s *Service) EffectiveMode(ctx context.Context, hostID uuid.UUID) cryptoprofile.PQCMode {
	if p, err := s.st.GetHostPQC(ctx, hostID); err == nil && p.Policy != "" {
		return cryptoprofile.ModeOrOff(p.Policy)
	}
	return s.Mode()
}

// ApplyOptions says what to apply.
type ApplyOptions struct {
	// Policy is the host's policy: off | prefer | require, or "" to follow
	// Provenance's mode. Recorded as the host's policy before anything is changed.
	Policy string `json:"policy"`
	// ConfirmControlPlane is required to change a host Provenance's own access
	// depends on (the same guard as a login-account migration).
	ConfirmControlPlane bool `json:"confirmControlPlane"`
	// SkipOverlay leaves the overlay tunnel alone (enrollment sets the key itself).
	SkipOverlay bool `json:"-"`
	// KeepPolicy applies the host's recorded policy without changing it (Policy is
	// ignored). Enrollment uses it.
	KeepPolicy bool `json:"-"`
}

// ApplyResult reports what an apply did and what proved it.
type ApplyResult struct {
	Host      string   `json:"host"`
	Policy    string   `json:"policy"`    // as asked ('' = follow Provenance)
	Effective string   `json:"effective"` // what was applied
	SSHKex    string   `json:"sshKex"`    // negotiated by the verification connection
	SSHDKex   string   `json:"sshdKex"`   // sshd's effective list afterwards
	Overlay   string   `json:"overlay"`   // what the overlay step ended in
	Steps     []string `json:"steps"`
	Warnings  []string `json:"warnings"`
}

// Eligible reports whether a host's own sshd and overlay can be managed: an
// enrolled Linux host Provenance logs into with its certificate and sudo.
func Eligible(h *models.Host) error {
	switch {
	case h == nil:
		return errors.New("no host")
	case h.Protocol == "rdp":
		return fmt.Errorf("%s is an RDP host; post-quantum policy is set on Linux hosts' sshd", h.Hostname)
	case h.IsRouterOS():
		return fmt.Errorf("%s is a RouterOS device; its SSH server is not OpenSSH and cannot take this policy", h.Hostname)
	case h.AuthMethod != "" && h.AuthMethod != "prov_cert":
		return fmt.Errorf("%s is reached with a vaulted credential, not Provenance's certificate; "+
			"the policy needs an enrolled host Provenance can sudo on", h.Hostname)
	case !h.Enrolled:
		return fmt.Errorf("%s is not enrolled", h.Hostname)
	case h.Inventory != nil && strings.Contains(strings.ToLower(h.Inventory.OSName), "windows"):
		return fmt.Errorf("%s runs Windows; post-quantum policy is set on Linux hosts' OpenSSH", h.Hostname)
	}
	return nil
}

func newToken(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + time.Now().UTC().Format("20060102t150405") + "-" + hex.EncodeToString(b)
}

// privileged runs a script as root over an established connection: directly for a
// root login, otherwise through non-interactive sudo (enrolled hosts have it
// passwordless for the Provenance account; -n makes a missing grant fail rather
// than hang on a prompt).
func privileged(c *ssh.Client, asRoot bool, script string) (string, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	cmd := "sudo -n sh -c " + shq(script)
	if asRoot {
		cmd = "sh -c " + shq(script)
	}
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

// deliverSecret puts secret at dest as root without it touching a command line.
func deliverSecret(c *ssh.Client, asRoot bool, dest, secret string) error {
	unpriv, priv := SecretDeliveryScripts(dest)
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	sess.Stdin = strings.NewReader(secret)
	out, err := sess.CombinedOutput(unpriv)
	sess.Close()
	if err != nil {
		return fmt.Errorf("stage secret: %v: %s", err, oneLine(string(out)))
	}
	tmp := Marker(string(out), "PQC_TMP")
	if tmp == "" {
		return fmt.Errorf("stage secret: no temporary path")
	}
	out2, err := privileged(c, asRoot, priv(tmp))
	if err != nil || !HasMarker(out2, "PQC_DELIVERED") {
		return fmt.Errorf("move secret into place: %v: %s", err, oneLine(out2))
	}
	return nil
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// target is one machine a change is made on, with a way to (re)connect to it.
// Reconnecting is part of the job: a change to the overlay can take down the very
// connection that made it, and the change is only proved by a NEW connection.
type target struct {
	name   string
	asRoot bool
	dial   func(ctx context.Context) (*ssh.Client, func(), error)
	cur    *ssh.Client
	close  func()
}

func (t *target) client(ctx context.Context) (*ssh.Client, error) {
	if t.cur != nil {
		return t.cur, nil
	}
	c, cl, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	t.cur, t.close = c, cl
	return c, nil
}

// drop forgets the current connection (closing it), so the next use reconnects.
func (t *target) drop() {
	if t.close != nil {
		t.close()
	}
	t.cur, t.close = nil, nil
}

func (t *target) run(ctx context.Context, script string) (string, error) {
	c, err := t.client(ctx)
	if err != nil {
		return "", err
	}
	out, err := privileged(c, t.asRoot, script)
	if err != nil && isConnErr(err) {
		t.drop()
	}
	return out, err
}

// isConnErr reports a dead connection rather than a script that exited non-zero.
func isConnErr(err error) bool {
	var exit *ssh.ExitError
	return err != nil && !errors.As(err, &exit)
}

// stage runs a change's backup, delivers its secret if any, and starts it.
func (t *target) stage(ctx context.Context, backup string, c Change, secret string) error {
	if backup != "" {
		if out, err := t.run(ctx, backup); err != nil || !HasMarker(out, "PQC_BACKED_UP") {
			return fmt.Errorf("%s: back up current config: %v: %s", t.name, err, oneLine(out))
		}
	}
	if secret != "" {
		cl, err := t.client(ctx)
		if err != nil {
			return err
		}
		if err := deliverSecret(cl, t.asRoot, PSKPath(c.Token), secret); err != nil {
			return fmt.Errorf("%s: %w", t.name, err)
		}
	}
	stage, err := StageScript(c)
	if err != nil {
		return err
	}
	if out, err := t.run(ctx, stage); err != nil || !HasMarker(out, "PQC_STAGED") {
		return fmt.Errorf("%s: stage change: %v: %s", t.name, err, oneLine(out))
	}
	return nil
}

// await polls a staged change until it settles (applied, committed or reverted),
// reconnecting as needed, for up to the change's window plus a margin.
func (t *target) await(ctx context.Context, token string, window time.Duration) (Status, error) {
	ss, err := StatusScript(token)
	if err != nil {
		return Status{}, err
	}
	deadline := time.Now().Add(window + 30*time.Second)
	var last Status
	var lastErr error
	for time.Now().Before(deadline) {
		out, err := t.run(ctx, ss)
		if err == nil {
			last = ParseStatus(out)
			switch last.State {
			case StateApplied, StateCommitted, StateReverted:
				return last, nil
			}
		} else {
			lastErr = err
			t.drop()
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if lastErr != nil {
		return last, fmt.Errorf("%s: lost contact while the change was pending: %w", t.name, lastErr)
	}
	return last, fmt.Errorf("%s: change still %q after %s", t.name, last.State, window)
}

func (t *target) commit(ctx context.Context, token string) (string, error) {
	cs, err := CommitScript(token)
	if err != nil {
		return "", err
	}
	out, err := t.run(ctx, cs)
	if err != nil {
		return "", err
	}
	st := ParseStatus(out).State
	if st == StateCommitted {
		if cl, cerr := CleanupScript(token); cerr == nil {
			_, _ = t.run(ctx, cl)
		}
	}
	return st, nil
}

func (t *target) revertNow(ctx context.Context, token string) string {
	rs, err := RevertNowScript(token)
	if err != nil {
		return ""
	}
	out, err := t.run(ctx, rs)
	if err != nil {
		return ""
	}
	if cl, cerr := CleanupScript(token); cerr == nil {
		_, _ = t.run(ctx, cl)
	}
	return ParseStatus(out).State
}

// hostTarget connects to a managed host as background work does: a short-lived
// system certificate carrying the host's principals, through the jump host, over
// its candidate addresses (overlay first).
func (s *Service) hostTarget(h *models.Host) *target {
	user := h.SSHUser
	if user == "" {
		user = "prov"
	}
	addrs := dedupe(h.WGAddress, h.Address, h.Hostname)
	return &target{
		name:   h.Hostname,
		asRoot: user == "root",
		dial: func(ctx context.Context) (*ssh.Client, func(), error) {
			var lastErr error
			for _, a := range addrs {
				dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				c, err := s.gw.DialSystemForHost(dctx, h.ID, a, h.SSHPort, user)
				cancel()
				if err == nil {
					return c.Client, c.Close, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no address to try")
			}
			return nil, nil, lastErr
		},
	}
}

func (s *Service) jumpTarget() *target {
	return &target{
		name: "jump host",
		dial: func(ctx context.Context) (*ssh.Client, func(), error) {
			c, err := s.gw.DialJumpSystem(ctx)
			if err != nil {
				return nil, nil, err
			}
			return c, func() { _ = c.Close() }, nil
		},
	}
}

func dedupe(addrs ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// classicalKex is what a client with no post-quantum exchange offers: what
// verifying "require" has to see refused.
var classicalKex = []string{"curve25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"}

// Outcome is the result of the most recent apply on a host, kept for the UI to
// poll: an apply outlives the request that started it.
type Outcome struct {
	Running    bool         `json:"running"`
	StartedAt  time.Time    `json:"startedAt"`
	FinishedAt *time.Time   `json:"finishedAt,omitempty"`
	Result     *ApplyResult `json:"result,omitempty"`
	Error      string       `json:"error,omitempty"`
}

// Outcome returns the most recent apply's outcome on a host (nil if none since
// this process started; the stored state still has the last one's steps).
func (s *Service) Outcome(hostID uuid.UUID) *Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.last[hostID]; o != nil {
		c := *o
		return &c
	}
	return nil
}

// precheck refuses what can be refused without touching the host.
func (s *Service) precheck(h *models.Host, opts ApplyOptions) error {
	if err := Eligible(h); err != nil {
		return err
	}
	if opts.Policy != "" && !opts.KeepPolicy {
		if _, err := cryptoprofile.ParsePQCMode(opts.Policy); err != nil {
			return err
		}
	}
	if controlplane.Is(h, s.cfg) && !opts.ConfirmControlPlane {
		return fmt.Errorf("%s is part of Provenance's own control plane; changing its sshd key exchange "+
			"can cut Provenance off from it. Confirm explicitly for this host, one at a time, with a way "+
			"back in that does not depend on Provenance", h.Hostname)
	}
	return nil
}

func (s *Service) claim(h *models.Host) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[h.ID] {
		return fmt.Errorf("a post-quantum change is already in progress on %s", h.Hostname)
	}
	s.busy[h.ID] = true
	s.last[h.ID] = &Outcome{Running: true, StartedAt: time.Now()}
	return nil
}

func (s *Service) release(h *models.Host, res *ApplyResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, h.ID)
	now := time.Now()
	o := s.last[h.ID]
	if o == nil {
		o = &Outcome{StartedAt: now}
		s.last[h.ID] = o
	}
	o.Running, o.FinishedAt, o.Result = false, &now, res
	o.Error = ""
	if err != nil {
		o.Error = err.Error()
	}
}

// Start runs Apply in the background and returns at once, after the checks that
// need no connection. An apply can take minutes on its failure paths (a change
// that has to time out and undo itself), far past what an HTTP request may wait,
// so the caller polls Outcome. done, if not nil, is called with the result.
func (s *Service) Start(ctx context.Context, h *models.Host, opts ApplyOptions, done func(*ApplyResult, error)) error {
	if err := s.precheck(h, opts); err != nil {
		return err
	}
	if err := s.claim(h); err != nil {
		return err
	}
	go func() {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
		defer cancel()
		res, err := s.apply(actx, h, opts)
		s.release(h, res, err)
		if done != nil {
			done(res, err)
		}
	}()
	return nil
}

// Apply sets a host's post-quantum policy and applies it, synchronously: its sshd's
// key exchange, then its overlay key. Each half is a commit-confirm change proved
// from a new connection before it is kept.
func (s *Service) Apply(ctx context.Context, h *models.Host, opts ApplyOptions) (*ApplyResult, error) {
	if err := s.precheck(h, opts); err != nil {
		return nil, err
	}
	if err := s.claim(h); err != nil {
		return nil, err
	}
	res, err := s.apply(ctx, h, opts)
	s.release(h, res, err)
	return res, err
}

func (s *Service) apply(ctx context.Context, h *models.Host, opts ApplyOptions) (*ApplyResult, error) {

	// The policy asked for is recorded only once it has been applied. A refused one
	// (a host whose OpenSSH cannot do it, a change that could not be verified) must
	// not stick: it would leave the host's recorded policy something it does not
	// have, and every later enrollment and overlay render would follow it.
	policy := strings.ToLower(strings.TrimSpace(opts.Policy))
	mode := s.Mode()
	switch {
	case opts.KeepPolicy:
		mode = s.EffectiveMode(ctx, h.ID)
	case policy != "":
		mode = cryptoprofile.ModeOrOff(policy)
	}
	res := &ApplyResult{Host: h.Hostname, Policy: opts.Policy, Effective: string(mode), Steps: []string{}, Warnings: []string{}}
	step := func(f string, a ...any) { res.Steps = append(res.Steps, fmt.Sprintf(f, a...)) }
	fail := func(err error) (*ApplyResult, error) {
		res.Steps = append(res.Steps, "FAILED: "+err.Error())
		_ = s.st.RecordHostPQCApply(context.WithoutCancel(ctx), h.ID, store.PQCApplyRecord{Err: err.Error(), Steps: res.Steps})
		return res, err
	}

	host := s.hostTarget(h)
	defer host.drop()
	cl, err := host.client(ctx)
	if err != nil {
		return fail(fmt.Errorf("connect to %s: %w", h.Hostname, err))
	}
	sessionKex := sshgw.ClientKEX(cl)
	step("connected (%s)", kexLabel(sessionKex))
	_ = s.st.RecordHostSSHKex(ctx, h.ID, sessionKex)

	probeOut, err := host.run(ctx, ProbeScript(s.cfg.WGInterface))
	probe := ParseProbe(probeOut)
	if err != nil || !probe.OK {
		return fail(fmt.Errorf("probe %s: %v: %s", h.Hostname, err, oneLine(probeOut)))
	}
	capable := probe.MLKEMCapable()
	_ = s.st.RecordHostPQCProbe(ctx, h.ID, store.PQCProbe{
		OpenSSHVersion: probe.OpenSSH, OpenSSLVersion: probe.OpenSSL,
		SSHDKex: strings.Join(probe.SSHDKex, ","), MLKEMCapable: &capable,
	})
	step("probed: %s; ML-KEM %s", probe.OpenSSH, yesNo(capable, "supported", "NOT supported"))
	if mode == cryptoprofile.PQCRequire && !capable {
		return fail(fmt.Errorf("%s runs %s, which has no ML-KEM key exchange (OpenSSH 9.9 or newer is needed; "+
			"Debian 13 ships 10.0). Nothing was changed", h.Hostname, firstWord(probe.OpenSSH)))
	}
	if mode == cryptoprofile.PQCPrefer && !capable {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s cannot offer ML-KEM (%s); its SSH stays classical until OpenSSH is upgraded",
			h.Hostname, firstWord(probe.OpenSSH)))
	}

	// 1) sshd.
	if err := s.applySSHD(ctx, h, host, mode, capable, probe.Ours, res); err != nil {
		return fail(err)
	}
	if res.SSHDKex != "" {
		_ = s.st.RecordHostPQCProbe(ctx, h.ID, store.PQCProbe{
			OpenSSHVersion: probe.OpenSSH, OpenSSLVersion: probe.OpenSSL, SSHDKex: res.SSHDKex, MLKEMCapable: &capable,
		})
	}

	// 2) The overlay.
	overlayState := ""
	if !opts.SkipOverlay {
		st, err := s.applyOverlay(ctx, h, host, mode, probe, res)
		if err != nil {
			// sshd's half is already committed and stays (it was verified on its own);
			// say so, rather than leaving the record implying nothing changed.
			return fail(fmt.Errorf("sshd was set to %s, but the overlay was left as it was: %w", mode, err))
		}
		overlayState = st
		res.Overlay = st
	}

	if !opts.KeepPolicy {
		if err := s.st.SetHostPQCPolicy(ctx, h.ID, policy); err != nil {
			res.Warnings = append(res.Warnings, "applied, but recording the policy failed: "+err.Error())
		}
	}
	if err := s.st.RecordHostPQCApply(ctx, h.ID, store.PQCApplyRecord{
		Applied: string(mode), Steps: res.Steps, OverlayState: overlayState,
	}); err != nil {
		res.Warnings = append(res.Warnings, "applied, but recording it failed: "+err.Error())
	}
	return res, nil
}

func (s *Service) applySSHD(ctx context.Context, h *models.Host, host *target, mode cryptoprofile.PQCMode, capable, hadOurs bool, res *ApplyResult) error {
	step := func(f string, a ...any) { res.Steps = append(res.Steps, fmt.Sprintf(f, a...)) }
	token := newToken("sshd")
	backup, change := SSHDChange(token, mode, s.Window)
	if err := host.stage(ctx, backup, change, ""); err != nil {
		return err
	}
	st, err := host.await(ctx, token, s.Window)
	if err != nil {
		host.revertNow(ctx, token)
		return fmt.Errorf("sshd change on %s: %w", h.Hostname, err)
	}
	if st.State != StateApplied {
		return fmt.Errorf("sshd on %s did not take the change, and was left as it was: %s", h.Hostname, sshdWhy(st.ApplyLog))
	}
	eff := Marker(st.ApplyLog, "PQC_SSHD_EFFECTIVE")
	res.SSHDKex = eff
	switch {
	case HasMarker(st.ApplyLog, "PQC_SSHD_DEFAULT_OFFERS") && hadOurs:
		step("sshd: Provenance's earlier directive removed; sshd's own default already offers ML-KEM")
	case HasMarker(st.ApplyLog, "PQC_SSHD_DEFAULT_OFFERS"):
		step("sshd: already offers ML-KEM by default; nothing to change")
	case mode == cryptoprofile.PQCOff:
		step("sshd: Provenance's key-exchange directive removed")
	default:
		step("sshd: key exchange set to %s", eff)
	}

	// Prove it from NEW connections, while the original session is still there to
	// undo it with.
	user := h.SSHUser
	if user == "" {
		user = "prov"
	}
	addrs := dedupe(h.WGAddress, h.Address, h.Hostname)
	probeKex := func(kex []string) (string, error) {
		var lastErr error
		for _, a := range addrs {
			dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			got, err := s.gw.ProbeHostKEX(dctx, h.ID, a, h.SSHPort, user, kex)
			cancel()
			if err == nil {
				return got, nil
			}
			lastErr = err
			if strings.Contains(err.Error(), "no common algorithm") {
				return "", err // an answer from sshd, not an unreachable address
			}
		}
		return "", lastErr
	}
	verifyErr := func() error {
		if !capable {
			// Nothing PQ to prove; prove only that the host still answers.
			if _, err := probeKex(nil); err != nil {
				return fmt.Errorf("a new connection after the change failed: %w", err)
			}
			return nil
		}
		got, err := probeKex([]string{cryptoprofile.KexMLKEM768X25519})
		if err != nil {
			if mode == cryptoprofile.PQCOff {
				return nil // off does not promise ML-KEM
			}
			return fmt.Errorf("a new ML-KEM connection was refused after the change: %w", err)
		}
		res.SSHKex = got
		step("verified: a new connection negotiated %s", got)
		if mode == cryptoprofile.PQCRequire {
			if got, err := probeKex(classicalKex); err == nil {
				return fmt.Errorf("sshd still accepted a classical key exchange (%s) after require", got)
			} else if !strings.Contains(err.Error(), "no common algorithm") {
				return fmt.Errorf("could not check that classical key exchange is refused: %w", err)
			}
			step("verified: a classical-only connection is refused")
		}
		return nil
	}()
	if verifyErr != nil {
		state := host.revertNow(ctx, token)
		return fmt.Errorf("sshd change on %s undone (%s): %w", h.Hostname, orUnknown(state), verifyErr)
	}
	state, err := host.commit(ctx, token)
	if err != nil {
		return fmt.Errorf("commit sshd change on %s: %w (it will undo itself)", h.Hostname, err)
	}
	if state != StateCommitted {
		return fmt.Errorf("sshd change on %s ended %q before it could be confirmed", h.Hostname, state)
	}
	return nil
}

// applyOverlay sets the overlay half for the host's transport.
func (s *Service) applyOverlay(ctx context.Context, h *models.Host, host *target, mode cryptoprofile.PQCMode, probe Probe, res *ApplyResult) (string, error) {
	switch {
	case strings.TrimSpace(h.WGAddress) == "":
		res.Steps = append(res.Steps, "overlay: none (host is reached directly)")
		return "", nil
	case overlay.IsCertOverlay(h.Overlay):
		return s.applyOpenVPN(ctx, h, host, mode, probe, res)
	case probe.HasWG:
		return s.applyWireGuard(ctx, h, host, mode, probe, res)
	default:
		res.Warnings = append(res.Warnings, "the host has an overlay address but no WireGuard config Provenance wrote; overlay left alone")
		return "", nil
	}
}

func (s *Service) applyWireGuard(ctx context.Context, h *models.Host, host *target, mode cryptoprofile.PQCMode, probe Probe, res *ApplyResult) (string, error) {
	step := func(f string, a ...any) { res.Steps = append(res.Steps, fmt.Sprintf(f, a...)) }
	want := mode != cryptoprofile.PQCOff
	if !want && !probe.HasWGPSK {
		step("overlay: no WireGuard pre-shared key, as asked")
		_ = s.st.SetHostWGPSK(ctx, h.ID, "", "")
		return "none", nil
	}
	recorded, _ := s.st.GetHostWGPublicKey(ctx, h.ID)
	hostPub, learned, err := wgHostKey(recorded, probe.WGPublicKey)
	if err != nil {
		return "", fmt.Errorf("%w for %s, and the host did not report one; re-enroll it", err, h.Hostname)
	}
	if learned {
		step("overlay: no WireGuard public key on record (enrolled before Provenance kept them); "+
			"the host reports %s, used only if the jump host's peer for %s carries the same key", shortKey(hostPub), h.Hostname)
	}
	psk := ""
	if want {
		if psk, err = GeneratePSK(); err != nil {
			return "", err
		}
	}
	jump := s.jumpTarget()
	defer jump.drop()
	jToken, hToken := newToken("wgjump"), newToken("wghost")
	jBackup, jChange, err := JumpPSKChange(jToken, s.cfg.WGInterface, peerName(h.Hostname), hostPub, s.Window+time.Minute)
	if err != nil {
		return "", err
	}
	hBackup, hChange, err := HostPSKChange(hToken, s.cfg.WGInterface, s.cfg.WGJumpIP, s.Window)
	if err != nil {
		return "", err
	}

	// Hub first. From here only the new key completes a NEW handshake; the session
	// in progress carries on, so nothing drops until the host re-keys.
	if err := jump.stage(ctx, jBackup, jChange, psk); err != nil {
		if learned && strings.Contains(err.Error(), "PQC_JUMP_PEER_KEY_MISMATCH") {
			return "", fmt.Errorf("%s reports WireGuard key %s but the jump host's peer for it has a different one; "+
				"nothing was changed: re-enroll it", h.Hostname, shortKey(hostPub))
		}
		return "", err
	}
	if learned {
		// The jump host's backup step has just checked its peer file names this key,
		// so two independent sources agree: the host's own private key and the
		// hub's peer. That is a fact worth keeping whatever happens next.
		if err := s.st.SetHostWGPublicKey(ctx, h.ID, hostPub); err != nil {
			res.Warnings = append(res.Warnings, "could not record the host's WireGuard public key: "+err.Error())
		} else {
			step("overlay: recorded the host's WireGuard public key; the jump host's peer matches it")
		}
	}
	if st, err := jump.await(ctx, jToken, jChange.Window); err != nil || st.State != StateApplied {
		jump.revertNow(ctx, jToken)
		return "", fmt.Errorf("jump host did not take the key for %s: %v %s", h.Hostname, err, oneLine(st.ApplyLog))
	}
	deliveredOver := sshgw.ClientKEX(host.cur)
	if err := host.stage(ctx, hBackup, hChange, psk); err != nil {
		jump.revertNow(ctx, jToken)
		return "", err
	}
	// The host re-keys its tunnel now; if this session travels through it, it may
	// drop. await reconnects -- and a reconnection over the overlay is itself proof.
	st, err := host.await(ctx, hToken, hChange.Window)
	if err != nil || st.State != StateApplied {
		jState := jump.revertNow(ctx, jToken)
		why := oneLine(st.ApplyLog)
		if err != nil {
			why = err.Error()
		}
		return "", fmt.Errorf("WireGuard key change on %s undone on both ends (jump: %s): %s", h.Hostname, orUnknown(jState), why)
	}
	// Prove it from a fresh connection before keeping it.
	host.drop()
	if _, err := host.client(ctx); err != nil {
		host.drop()
		jump.revertNow(ctx, jToken)
		return "", fmt.Errorf("could not reach %s after its WireGuard key change (it will undo itself): %w", h.Hostname, err)
	}
	if state, err := host.commit(ctx, hToken); err != nil || state != StateCommitted {
		jump.revertNow(ctx, jToken)
		return "", fmt.Errorf("host-side WireGuard change on %s ended %q (%v)", h.Hostname, state, err)
	}
	// The host keeps the new key now, so the hub must too. A hub commit that did
	// not stick is rolled forward, not reported and left: the host would be cut off.
	if state, err := jump.commit(ctx, jToken); err != nil || state != StateCommitted {
		if ferr := s.rollForwardJump(ctx, jump, h, hostPub, psk); ferr != nil {
			return "", fmt.Errorf("the host has its new WireGuard key but the jump host did not keep it (%s); "+
				"rolling forward failed: %w", orUnknown(state), ferr)
		}
		res.Warnings = append(res.Warnings, "the jump host's first commit did not stick; rolled forward")
	}

	sealed := ""
	if psk != "" {
		if sealed, err = secretbox.Seal(s.cfg.CAKeyPassphrase, []byte(psk)); err != nil {
			return "", fmt.Errorf("seal the key (it IS on both ends): %w", err)
		}
	}
	if err := s.st.SetHostWGPSK(ctx, h.ID, sealed, deliveredOver); err != nil {
		return "", fmt.Errorf("record the key (it IS on both ends; a standby jump host could not rebuild this peer): %w", err)
	}
	if psk == "" {
		step("overlay: WireGuard pre-shared key removed on both ends")
		return "none", nil
	}
	step("overlay: WireGuard pre-shared key set on both ends; fresh handshake verified (%s)", Marker(st.ApplyLog, "PQC_WG_HANDSHAKE"))
	if !cryptoprofile.IsPQKex(deliveredOver) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("the key was delivered over a classical SSH session (%s), so it "+
			"protects the tunnel only as well as that session's key exchange", kexLabel(deliveredOver)))
	}
	return "psk", nil
}

func (s *Service) rollForwardJump(ctx context.Context, jump *target, h *models.Host, hostPub, psk string) error {
	token := newToken("wgjump")
	b, c, err := JumpPSKChange(token, s.cfg.WGInterface, peerName(h.Hostname), hostPub, s.Window)
	if err != nil {
		return err
	}
	jump.drop()
	if err := jump.stage(ctx, b, c, psk); err != nil {
		return err
	}
	if st, err := jump.await(ctx, token, c.Window); err != nil || st.State != StateApplied {
		return fmt.Errorf("roll-forward did not apply: %v", err)
	}
	state, err := jump.commit(ctx, token)
	if err != nil || state != StateCommitted {
		return fmt.Errorf("roll-forward commit ended %q: %v", state, err)
	}
	return nil
}

func (s *Service) applyOpenVPN(ctx context.Context, h *models.Host, host *target, mode cryptoprofile.PQCMode, probe Probe, res *ApplyResult) (string, error) {
	step := func(f string, a ...any) { res.Steps = append(res.Steps, fmt.Sprintf(f, a...)) }
	if s.ovpn == nil {
		return "", errors.New("the OpenVPN overlay is not available on this deployment")
	}
	vmin, groups := s.ovpn.TLSLines(mode)
	if strings.TrimSpace(probe.OVPNGroups) == groups {
		step("overlay: OpenVPN client already uses %s", groups)
		return groupState(groups), nil
	}
	if mode == cryptoprofile.PQCRequire {
		// A host that will speak only hybrid groups needs a server that offers them,
		// and the server follows Provenance's own mode, not this host's.
		if !s.Mode().Stronger(cryptoprofile.PQCOff) {
			return "", fmt.Errorf("%s cannot require post-quantum OpenVPN while Provenance's own mode is off: the jump "+
				"host's OpenVPN server offers classical groups only. Set Provenance's mode to prefer first", h.Hostname)
		}
	}
	token := newToken("ovpn")
	backup, change, err := OpenVPNClientChange(token, vmin, groups, h.WGAddress, s.Window)
	if err != nil {
		return "", err
	}
	if err := host.stage(ctx, backup, change, ""); err != nil {
		return "", err
	}
	st, err := host.await(ctx, token, change.Window)
	if err != nil || st.State != StateApplied {
		why := oneLine(st.ApplyLog)
		if err != nil {
			why = err.Error()
		}
		return "", fmt.Errorf("OpenVPN change on %s undone: %s", h.Hostname, why)
	}
	host.drop()
	if _, err := host.client(ctx); err != nil {
		host.drop()
		return "", fmt.Errorf("could not reach %s after its OpenVPN change (it will undo itself): %w", h.Hostname, err)
	}
	if state, err := host.commit(ctx, token); err != nil || state != StateCommitted {
		return "", fmt.Errorf("OpenVPN change on %s ended %q (%v)", h.Hostname, state, err)
	}
	if HasMarker(st.ApplyLog, "OVPN_PQ_FALLBACK") {
		res.Warnings = append(res.Warnings, "the host's OpenSSL predates 3.5, so its OpenVPN uses classical groups ("+
			Marker(st.ApplyLog, "OVPN_PQ_FALLBACK")+")")
		step("overlay: OpenVPN reconnected with classical groups (OpenSSL too old for hybrids)")
		return "classical-groups", nil
	}
	g := Marker(st.ApplyLog, "PQC_OVPN_GROUP")
	if g == "" {
		g = s.ovpnServerSawGroup(ctx, h)
	}
	step("overlay: OpenVPN reconnected with %s; negotiated %s", groups, orUnknown(g))
	return groupState(groups), nil
}

// ovpnServerSawGroup reads which key-exchange group the jump host's OpenVPN server
// last logged for this host's connection. OpenVPN logs the PEER's temporary key, so
// it is the server's log, not the client's, that names the group the client used.
// Best effort: matched by the address the host connects from, which for a host
// behind NAT is not one Provenance knows, and then this says nothing.
func (s *Service) ovpnServerSawGroup(ctx context.Context, h *models.Host) string {
	addr := strings.TrimSpace(h.Address)
	if addr == "" || strings.ContainsAny(addr, "'\"$`\\ ") {
		return ""
	}
	jump := s.jumpTarget()
	defer jump.drop()
	out, err := jump.run(ctx, fmt.Sprintf(`grep 'Control Channel' /etc/openvpn/prov/server.log 2>/dev/null | grep -F '%s:' | tail -1 | sed -n 's/.*peer temporary key: [0-9]* bits \([A-Za-z0-9]*\).*/\1/p'`, addr))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func groupState(groups string) string {
	if strings.Contains(groups, "MLKEM") {
		return "hybrid-groups"
	}
	return "classical-groups"
}

// peerName is the jump host's fragment name for a host, as enrollment writes it.
func peerName(hostname string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, hostname)
}

func sshdWhy(log string) string {
	switch {
	case HasMarker(log, "PQC_UNSUPPORTED"):
		return "its OpenSSH has no ML-KEM (" + Marker(log, "PQC_UNSUPPORTED") + ")"
	case HasMarker(log, "PQC_SSHD_OVERRIDDEN"):
		return "another KexAlgorithms line is read first and wins: " + Marker(log, "PQC_SSHD_OVERRIDDEN")
	case HasMarker(log, "PQC_SSHD_REJECTED"):
		return "sshd -t rejected the config: " + oneLine(log)
	case HasMarker(log, "PQC_SSHD_UNREADABLE"):
		return "sshd -T could not report its configuration: " + oneLine(log)
	}
	return oneLine(log)
}

func kexLabel(k string) string {
	switch {
	case k == "":
		return "key exchange unknown"
	case cryptoprofile.IsPQKex(k):
		return k + ", post-quantum"
	default:
		return k + ", classical"
	}
}

func yesNo(b bool, y, n string) string {
	if b {
		return y
	}
	return n
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return strings.TrimSuffix(f[0], ",")
	}
	return s
}
