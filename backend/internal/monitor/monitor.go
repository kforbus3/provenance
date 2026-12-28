// Package monitor performs authenticated SSH health checks (no ICMP) against
// enrolled hosts through the jump host, updates host_status, and pushes live
// updates to dashboards over the WebSocket hub.
package monitor

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/credinject"
	"github.com/kforbus3/provenance/backend/internal/detections"
	"github.com/kforbus3/provenance/backend/internal/identity"
	"github.com/kforbus3/provenance/backend/internal/jobs"
	"github.com/kforbus3/provenance/backend/internal/metrics"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/overlay"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
	"github.com/kforbus3/provenance/backend/internal/winrm"
	"github.com/kforbus3/provenance/backend/internal/ws"
)

// Monitor periodically probes hosts and reports their health.
type Monitor struct {
	store  *store.Store
	cfg    *config.Config
	log    *slog.Logger
	gw     *sshgw.Gateway
	issuer *identity.Issuer
	hub    *ws.Hub
	jobs   *jobs.Registry
	nfy    *notify.Service

	interval time.Duration

	// unresolvable remembers hostnames that definitely do not resolve; see
	// probeCandidates. Zero value is ready to use.
	unresolvable unresolvableNames

	// overlayHeadStart overrides defaultOverlayHeadStart: zero means the
	// default, negative turns the head start off (every address dialled at once).
	overlayHeadStart time.Duration
}

// Sweep cadence and worker-pool tuning.
const (
	// targetCadence is the desired gap between sweep STARTS on a fleet small
	// enough to finish within it. Larger fleets whose sweep already exceeds this
	// simply re-sweep as soon as they can (down to minSweepGap), so status never
	// falls further behind than the sweep itself takes.
	targetCadence = 30 * time.Second

	// minSweepGap floors the idle time after a sweep so an empty or instantly
	// completing sweep can't busy-loop the probe pool and the jump host.
	minSweepGap = 2 * time.Second

	// defaultMonitorConcurrency is the worker-pool size when unconfigured. Each
	// probe opens one pre-auth SSH connection to the jump host -- one, however many
	// addresses it races, because they share it (see probe; until v2.0.12 each
	// address opened its own, which is what made this arithmetic wrong); OpenSSH's default
	// MaxStartups is 10:30:100 (random pre-auth drops begin at 10 concurrent), so
	// 6 leaves headroom for interactive terminals and KRL pushes that also transit
	// the jump host.
	defaultMonitorConcurrency = 6

	// maxMonitorConcurrency is the documented safe ceiling for
	// PROV_MONITOR_CONCURRENCY. It sits just above the OpenSSH default
	// MaxStartups hard limit so an operator can raise throughput for a large fleet
	// WITHOUT silently exceeding what the jump host will accept — going higher only
	// helps if sshd MaxStartups on the jump host is raised to match, otherwise a
	// rotating subset of probes is refused and hosts flap offline. The value is
	// clamped here so a fat-fingered config can't melt the jump host.
	maxMonitorConcurrency = 16

	// defaultOverlayHeadStart is how long a probe lets the overlay address answer on
	// its own before it also dials the host's LAN address and hostname; see
	// raceCandidates. On the production fleet (2026-12-24) an overlay login took
	// 90-244 ms, so a working overlay settles well inside it, and a host whose
	// overlay is broken pays at most this much extra before the LAN address is
	// tried.
	defaultOverlayHeadStart = time.Second
)

// headStart is the overlay head start this monitor uses.
func (m *Monitor) headStart() time.Duration {
	switch {
	case m.overlayHeadStart < 0:
		return 0
	case m.overlayHeadStart > 0:
		return m.overlayHeadStart
	}
	return defaultOverlayHeadStart
}

// New constructs a Monitor.
func New(st *store.Store, cfg *config.Config, log *slog.Logger, gw *sshgw.Gateway, issuer *identity.Issuer, hub *ws.Hub, reg *jobs.Registry, nfy *notify.Service) *Monitor {
	return &Monitor{store: st, cfg: cfg, log: log, gw: gw, issuer: issuer, hub: hub, jobs: reg, nfy: nfy, interval: targetCadence}
}

// hasVaultedCredential reports whether a host authenticates with a vaulted
// username/password or SSH key rather than Provenance's ephemeral certificates. Such
// hosts (routers, switches, appliances) are directly reachable but never "enrolled"
// — the monitor probes them with the credential injected in a system context.
func hasVaultedCredential(h *models.Host) bool {
	return h.CredentialID != nil && (h.AuthMethod == "vault_password" || h.AuthMethod == "vault_ssh_key")
}

// systemInjection resolves a host's vaulted credential into an SSH auth method for
// an unattended probe. It only succeeds for open-policy credentials (see
// credinject.ForSystem).
func (m *Monitor) systemInjection(ctx context.Context, h *models.Host) (*credinject.Injection, error) {
	key, err := m.cfg.VaultKey()
	if err != nil {
		return nil, err
	}
	return credinject.ForSystem(ctx, m.store, key, m.cfg.ExtSecret(), h)
}

// recordTransition persists an availability transition to the history table and
// then emits the alert. Persisting is factual and happens even inside a
// maintenance window (which only suppresses the alert), so downtime is always
// answerable after the fact. The first observation (prev == "") is skipped, and
// only definite online<->offline flips are recorded — "unknown" (a probe that
// could not run, e.g. a signer error) is not a reachability change.
func (m *Monitor) recordTransition(ctx context.Context, h models.Host, prev, now, lastErr string) {
	if prev != "" && prev != now &&
		(prev == "online" || prev == "offline") && (now == "online" || now == "offline") {
		if err := m.store.RecordStatusEvent(ctx, h.ID, prev, now, lastErr, time.Now()); err != nil {
			m.log.Warn("monitor record status event", "host", h.Hostname, "err", err)
		}
	}
	m.notifyTransition(ctx, h, prev, now)
}

// notifyTransition emits an alert when a host crosses the online/offline
// boundary. The first observation (no prior status) is skipped to avoid a burst
// of spurious alerts on startup.
func (m *Monitor) notifyTransition(ctx context.Context, h models.Host, prev, now string) {
	if m.nfy == nil || prev == "" || prev == now {
		return
	}
	// Suppress offline/recovered alerts while the host is in a maintenance window
	// (e.g. an operator patching or rebooting it).
	if h.InMaintenance() {
		return
	}
	switch {
	case prev == "online" && now == "offline":
		m.nfy.Notify(ctx, notify.Event{
			Type: notify.EventHostOffline, Severity: notify.SeverityError,
			Title:     "Host offline: " + h.Hostname,
			Body:      fmt.Sprintf("Provenance can no longer reach %s (%s). It was last seen online.", h.Hostname, h.Environment),
			DedupeKey: h.ID.String(),
		})
	case prev != "online" && now == "online":
		m.nfy.Notify(ctx, notify.Event{
			Type: notify.EventHostRecovered, Severity: notify.SeverityInfo,
			Title:     "Host recovered: " + h.Hostname,
			Body:      fmt.Sprintf("%s (%s) is reachable again.", h.Hostname, h.Environment),
			DedupeKey: h.ID.String(),
		})
	}
}

// Run drives the monitoring loop until ctx is cancelled.
// Run drives the host-monitor sweep loop. leader gates the sweep so that in a
// multi-instance (HA) deployment only the leader probes hosts and writes status
// (avoiding N× SSH probes and status races); pass nil for a single-instance
// deployment. Status changes still reach every instance's clients via the event
// backplane.
func (m *Monitor) Run(ctx context.Context, leader func() bool) {
	// Initial probe shortly after startup, then on the interval.
	t := time.NewTimer(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if leader != nil && !leader() {
				// Not leader yet (e.g. still acquiring leadership after a restart):
				// poll frequently so the first sweep happens within seconds of taking
				// over, instead of waiting up to a full interval (which would keep
				// hosts showing offline long after leadership is settled).
				t.Reset(5 * time.Second)
				continue
			}
			start := time.Now()
			m.sweep(ctx)
			// Adaptive cadence: idle the remainder of the target window on small
			// fleets (whose sweep finished quickly) and re-sweep promptly on large
			// fleets (whose sweep already consumed the window under the bounded,
			// jump-host-friendly worker pool). Since AllHosts is now batched, the
			// cost of a sweep is the probes themselves — not host enumeration.
			t.Reset(nextSweepGap(m.interval, time.Since(start)))
		}
	}
}

// monitorConcurrency returns how many hosts to probe at once. Each probe opens a
// fresh SSH connection to the jump host, so this stays near the jump host's sshd
// MaxStartups pre-auth limit (OpenSSH default 10), leaving headroom for user
// terminals and KRL pushes: too high and a rotating subset of probes is refused,
// flapping hosts offline; a small pool still keeps a few unreachable hosts from
// stalling the whole sweep. The configured value is clamped to
// [1, maxMonitorConcurrency] so throughput can be raised for a large fleet up to a
// documented safe ceiling without a fat-fingered config melting the jump host.
func (m *Monitor) monitorConcurrency() int {
	n := m.cfg.Live().MonitorConcurrency
	if n < 1 {
		n = defaultMonitorConcurrency
	}
	if n > maxMonitorConcurrency {
		n = maxMonitorConcurrency
	}
	return n
}

// nextSweepGap returns how long to idle after a sweep that took `elapsed`, so
// sweeps start about `target` apart on small fleets while large fleets — whose
// sweep already meets or exceeds the target under the bounded, jump-host-friendly
// worker pool — re-probe promptly instead of waiting a fixed extra interval. The
// gap never drops below minSweepGap, so an empty or instantaneous sweep can't spin
// the worker pool or the jump host.
func nextSweepGap(target, elapsed time.Duration) time.Duration {
	if remaining := target - elapsed; remaining > minSweepGap {
		return remaining
	}
	return minSweepGap
}

// sweep probes every enrolled host once, in parallel with a bounded worker pool.
func (m *Monitor) sweep(ctx context.Context) {
	hosts, err := m.store.AllHosts(ctx)
	if err != nil {
		m.log.Warn("monitor list hosts", "err", err)
		if m.jobs != nil {
			m.jobs.Record("host-monitor", err)
		}
		return
	}
	sem := make(chan struct{}, m.monitorConcurrency())
	var wg sync.WaitGroup
	for i := range hosts {
		h := hosts[i]
		// SSH hosts are probed once enrolled; RDP hosts are never "enrolled" (Windows
		// can't run the enrollment script) but are still reachable through the jump
		// host, so probe them via a TCP check on the RDP port. A host that
		// authenticates with a vaulted credential is likewise never "enrolled" (no
		// overlay, no Provenance CA trust) but is directly reachable and fully usable — an
		// appliance like a router or switch — so probe it too, with that credential
		// injected in a system context.
		if !h.Enrolled && h.Protocol != "rdp" && !hasVaultedCredential(&h) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			m.probeHost(ctx, h)
		}()
	}
	wg.Wait()
	m.refreshGauges(ctx)
	if m.jobs != nil {
		m.jobs.Record("host-monitor", nil)
	}
}

// probeHost checks one host and persists its status/inventory/metrics. Safe to
// run concurrently across hosts: every write targets that host's own rows and
// pgxpool, the hub, and the notifier are all concurrency-safe.
func (m *Monitor) probeHost(ctx context.Context, h models.Host) {
	signer, err := m.issuer.SystemSigner(ctx, m.issuer.SystemHostPrincipals(h.ID), 24*time.Hour)
	if err != nil {
		m.log.Warn("monitor system signer", "host", h.Hostname, "err", err)
		return
	}
	prev := ""
	prevWG := false
	if h.Status != nil {
		prev = h.Status.Status
		prevWG = h.Status.WGOK
	}

	// RDP hosts have no SSH: probe TCP reachability of the RDP port, and (best-effort)
	// collect Windows facts over WinRM instead of the SSH inventory path. Both use a
	// single jump-host connection per probe — same jump-connection cost as an SSH host,
	// so RDP hosts scale under the shared worker pool identically.
	var run func() (models.HostStatus, *models.HostInventory, *models.HostMetrics)
	if h.Protocol == "rdp" {
		run = func() (models.HostStatus, *models.HostInventory, *models.HostMetrics) {
			jump, jerr := m.gw.DialJumpWithSigner(ctx, signer)
			if jerr != nil {
				now := time.Now()
				return models.HostStatus{Status: "offline", CheckedAt: &now, LastError: trunc(errStr(jerr), 240), LastFailureAt: &now}, nil, nil
			}
			defer jump.Close()
			st := m.probeRDPOver(ctx, jump, &h)
			var inv *models.HostInventory
			var metrics *models.HostMetrics
			// Collect over WinRM every sweep while online: inventory changes rarely but
			// resource metrics (disk, memory, network) are live, and it's a single call
			// reusing the jump connection we already opened.
			if m.cfg.Live().RDPCollectFacts && st.Status == "online" {
				if f := m.collectWindowsFactsOver(ctx, jump, &h); f != nil {
					inv = f.inv
					metrics = f.metrics
					if f.uptime > 0 {
						up := f.uptime
						st.UptimeSeconds = &up
					}
				}
			}
			return st, inv, metrics
		}
	} else {
		// A vaulted host (no Provenance CA trust) is probed with its credential injected in a
		// system context. If the credential can't be resolved unattended (missing, or
		// check-out-gated), leave the host's status untouched rather than flapping it
		// offline — mirrors the best-effort RDP/WinRM fact path.
		var inj *credinject.Injection
		if hasVaultedCredential(&h) {
			resolved, ierr := m.systemInjection(ctx, &h)
			if ierr != nil {
				m.log.Debug("monitor: vaulted host not probeable", "host", h.Hostname, "err", ierr)
				return
			}
			inj = resolved
		}
		run = func() (models.HostStatus, *models.HostInventory, *models.HostMetrics) {
			return m.probe(ctx, signer, inj, &h)
		}
	}

	st, inv, metrics := m.probeConfirmed(ctx, &h, prev, prevWG, run)
	if err := m.store.UpdateStatus(ctx, h.ID, st); err != nil {
		m.log.Warn("monitor update status", "host", h.Hostname, "err", err)
		return
	}
	m.recordTransition(ctx, h, prev, st.Status, st.LastError)
	m.notifyOverlayTransition(ctx, h, prev, prevWG, st)
	if inv != nil {
		if err := m.store.UpsertInventory(ctx, h.ID, *inv); err != nil {
			m.log.Warn("monitor update inventory", "host", h.Hostname, "err", err)
		}
	}
	if metrics != nil {
		if err := m.store.UpsertMetrics(ctx, h.ID, *metrics); err != nil {
			m.log.Warn("monitor update metrics", "host", h.Hostname, "err", err)
		}
		// Append to the metric history time series (throttled to the configured
		// sample cadence in the store). Skipped when history is disabled.
		if m.cfg.Live().MetricHistoryRetention > 0 {
			if err := m.store.RecordMetricHistory(ctx, h.ID, *metrics, m.cfg.Live().MetricHistorySample); err != nil {
				m.log.Warn("monitor record metric history", "host", h.Hostname, "err", err)
			}
		}
	}
	m.broadcastStatus(h, st)
}

// probeConfirmed runs a probe, and when the result is an alert-worthy
// degradation from the previous sweep (host was online and now probes offline,
// or its overlay tunnel was up and now probes down), re-probes up to
// offlineConfirmations() total attempts (spaced MonitorConfirmDelay apart)
// before letting the result stand — so a transient hiccup (a jump-host sshd
// connection reset, a DNS blip, one lost keepalive) doesn't flap the host and
// fire an alert. A non-degraded result returns immediately, and hosts that were
// already offline / overlay-down are not re-probed, so a real outage costs the
// extra attempts exactly once.
func (m *Monitor) probeConfirmed(ctx context.Context, h *models.Host, prev string, prevWG bool, run func() (models.HostStatus, *models.HostInventory, *models.HostMetrics)) (models.HostStatus, *models.HostInventory, *models.HostMetrics) {
	st, inv, metrics := run()
	reason := confirmNeeded(h, prev, prevWG, &st)
	if reason == "" {
		return st, inv, metrics
	}
	for attempt := 2; attempt <= m.offlineConfirmations(); attempt++ {
		m.log.Info("monitor: probe degraded ("+reason+"), re-checking before recording it",
			"host", h.Hostname, "attempt", attempt, "of", m.offlineConfirmations(), "err", st.LastError)
		select {
		case <-ctx.Done():
			return st, inv, metrics
		case <-time.After(m.cfg.Live().MonitorConfirmDelay):
		}
		st, inv, metrics = run()
		if reason = confirmNeeded(h, prev, prevWG, &st); reason == "" {
			return st, inv, metrics
		}
	}
	return st, inv, metrics
}

// confirmNeeded reports why a fresh probe result is an alert-worthy degradation
// from the previous sweep and therefore worth re-checking before it is recorded
// ("" when it isn't): the host was online and now probes offline, or the host is
// still online but its previously-up overlay tunnel now probes down.
func confirmNeeded(h *models.Host, prev string, prevWG bool, st *models.HostStatus) string {
	if prev == "online" && st.Status == "offline" {
		return "offline"
	}
	if h.WGAddress != "" && prevWG && st.Status == "online" && !st.WGOK {
		return "overlay down"
	}
	return ""
}

// notifyOverlayTransition alerts when an online host's overlay tunnel changes state — down (still reachable via the direct address) or
// restored. Offline hosts are excluded: the tunnel is trivially down then and
// the offline alert already covers it. The first observation is skipped, and
// maintenance windows suppress it, both matching the offline alerts.
func (m *Monitor) notifyOverlayTransition(ctx context.Context, h models.Host, prev string, prevWG bool, st models.HostStatus) {
	if m.nfy == nil || h.WGAddress == "" || prev != "online" || st.Status != "online" ||
		prevWG == st.WGOK || h.InMaintenance() {
		return
	}
	if prevWG {
		m.nfy.Notify(ctx, notify.Event{
			Type: notify.EventHostOverlayDown, Severity: notify.SeverityWarning,
			Title: "Overlay tunnel down: " + h.Hostname,
			Body: fmt.Sprintf("%s (%s) is still reachable, but its %s tunnel (%s) is down — Provenance is falling back to the direct address. %s",
				h.Hostname, h.Environment, overlayLabel(h.Overlay), h.WGAddress, overlayWhereToLook(h.Overlay)),
			DedupeKey: h.ID.String() + ":overlay",
		})
		return
	}
	m.nfy.Notify(ctx, notify.Event{
		Type: notify.EventHostOverlayRestored, Severity: notify.SeverityInfo,
		Title: "Overlay tunnel restored: " + h.Hostname,
		Body: fmt.Sprintf("%s (%s) is reachable over its %s tunnel (%s) again.",
			h.Hostname, h.Environment, overlayLabel(h.Overlay), h.WGAddress),
		DedupeKey: h.ID.String() + ":overlay",
	})
}

// offlineConfirmations is the total consecutive failed probes required to flip an
// online host offline (minimum 1 = the old single-check behavior).
func (m *Monitor) offlineConfirmations() int {
	if n := m.cfg.Live().MonitorOfflineConfirmations; n >= 1 {
		return n
	}
	return 3
}

// broadcastStatus pushes a host's freshly-probed status to connected dashboards.
func (m *Monitor) broadcastStatus(h models.Host, st models.HostStatus) {
	m.hub.Broadcast("host.status", map[string]any{
		"hostId": h.ID, "hostname": h.Hostname, "status": st.Status,
		"latencyMs": st.LatencyMS, "sshOk": st.SSHOK, "wgOk": st.WGOK,
		"uptimeSeconds": st.UptimeSeconds, "checkedAt": time.Now(),
	})
}

// probeRDPOver health-checks an RDP host by testing TCP reachability to its RDP port
// over an already-open jump-host connection. Windows hosts expose no SSH, so the
// standard authenticated probe (and its inventory/metrics) does not apply — this only
// reports online/offline plus connect latency.
func (m *Monitor) probeRDPOver(ctx context.Context, jump *ssh.Client, h *models.Host) models.HostStatus {
	now := time.Now()
	st := models.HostStatus{Status: "unknown", CheckedAt: &now}
	port := h.RDPPort
	if port <= 0 {
		port = 3389
	}
	var dialErr error
	for _, addr := range dedupe([]string{h.WGAddress, h.Address, h.Hostname}) {
		start := time.Now()
		conn, err := jump.DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
		if err == nil {
			_ = conn.Close()
			lat := int(time.Since(start).Milliseconds())
			st.LatencyMS = &lat
			st.Status = "online"
			st.LastSuccessAt = &now
			// If we reached the RDP port over the WireGuard address, the overlay is up.
			st.WGOK = addr == h.WGAddress && h.WGAddress != ""
			return st
		}
		dialErr = err
	}
	st.Status = "offline"
	st.LastError = trunc(errStr(dialErr), 240)
	st.LastFailureAt = &now
	return st
}

type winFacts struct {
	inv     *models.HostInventory
	metrics *models.HostMetrics
	uptime  int64
}

// collectWindowsFactsOver gathers OS/CPU/memory/disk/network facts from a Windows RDP
// host over WinRM, authenticated with the host's open-policy vault credential and
// tunneled through the supplied (already-open) jump-host connection. Best-effort: any
// failure (no credential, WinRM unreachable, auth) returns nil and is logged at debug —
// the host's status is unaffected.
func (m *Monitor) collectWindowsFactsOver(ctx context.Context, jump *ssh.Client, h *models.Host) *winFacts {
	key, err := m.cfg.VaultKey()
	if err != nil {
		return nil
	}
	user, pass, err := credinject.PasswordForSystem(ctx, m.store, key, m.cfg.ExtSecret(), h)
	if err != nil {
		m.log.Debug("rdp facts: no usable credential", "host", h.Hostname, "err", err)
		return nil
	}
	// See winrm.ManagementAddrs: an enrollment script assigns an overlay address
	// before the host has joined the overlay, and this path uses cands[0].
	cands := winrm.ManagementAddrs(h.WGAddress, h.Address, h.Hostname, h.Enrolled)
	if len(cands) == 0 {
		return nil
	}
	dial := func(_ /*network*/, addr string) (net.Conn, error) { return jump.DialContext(ctx, "tcp", addr) }
	// The pending-updates search (Windows Update Agent) is heavier than the WMI
	// facts, so run it only when the last check is stale (hourly) rather than every
	// sweep — the counts are preserved by UpsertInventory's COALESCE in between.
	dueUpdates := updatesStale(h.Inventory)
	f, err := winrm.Collect(ctx, dial, cands[0], user, pass, m.cfg.Live().RDPWinRMPorts, dueUpdates)
	if err != nil {
		m.log.Debug("rdp facts: winrm collect", "host", h.Hostname, "err", err)
		return nil
	}
	// Refresh the installed-software inventory on the same (hourly) cadence as the
	// updates search, so the software-inventory view stays current without scanning.
	if dueUpdates {
		if sw, serr := winrm.CollectSoftware(ctx, dial, cands[0], user, pass, m.cfg.Live().RDPWinRMPorts, 3*time.Minute); serr == nil {
			items := make([]models.WindowsSoftware, 0, len(sw))
			for _, s := range sw {
				items = append(items, models.WindowsSoftware{Name: s.Name, Version: s.Version, Publisher: s.Publisher})
			}
			if perr := m.store.ReplaceWindowsSoftware(ctx, h.ID, items); perr != nil {
				m.log.Warn("rdp software inventory persist", "host", h.Hostname, "err", perr)
			}
		} else {
			m.log.Debug("rdp software inventory", "host", h.Hostname, "err", serr)
		}
	}
	now := time.Now()
	inv := &models.HostInventory{
		OSName: f.OS, OSVersion: f.OSVersion, Architecture: f.Architecture,
		CPUCount: f.CPUCount, MemoryMB: f.MemoryMB, CollectedAt: &now,
	}
	// Pending Windows Update counts (nil unless the search ran this call) — same
	// inventory fields the Linux apt/dnf path fills, so the assistant and dashboard
	// surface Windows update posture with no further changes.
	if f.UpdatesAvailable != nil {
		inv.UpdatesAvailable = f.UpdatesAvailable
		inv.SecurityUpdates = f.SecurityUpdates
		inv.UpdatesCheckedAt = &now
	}

	// Resource metrics — same HostMetrics shape as the Linux path so the UI renders
	// them identically. Load average is a Unix concept and is left nil for Windows.
	var disks []models.DiskFS
	var minFreePct *float64
	for _, d := range f.Disks {
		used := d.SizeBytes - d.FreeBytes
		usePct := float64(used) / float64(d.SizeBytes) * 100
		disks = append(disks, models.DiskFS{
			Mount: d.Mount, SizeBytes: d.SizeBytes, UsedBytes: used,
			AvailBytes: d.FreeBytes, UsePct: usePct,
		})
		if freePct := 100 - usePct; minFreePct == nil || freePct < *minFreePct {
			fp := freePct
			minFreePct = &fp
		}
	}
	var net *models.HostNetwork
	if len(f.Interfaces) > 0 || f.Gateway != "" {
		net = &models.HostNetwork{DefaultGateway: f.Gateway}
		for _, ni := range f.Interfaces {
			net.Interfaces = append(net.Interfaces, models.NetInterface{Name: ni.Name, Addrs: ni.Addrs})
		}
	}
	primaryIP := windowsPrimaryIP(f.Interfaces, h.WGAddress)
	metrics := &models.HostMetrics{
		Disk: disks, MinDiskFreePct: minFreePct,
		MemTotalMB: f.MemoryMB, MemAvailableMB: f.MemFreeMB,
		Network: net, PrimaryIP: primaryIP, CollectedAt: &now,
	}
	if f.MemoryMB > 0 {
		usedPct := float64(f.MemoryMB-f.MemFreeMB) / float64(f.MemoryMB) * 100
		metrics.MemUsedPct = &usedPct
	}
	if net != nil {
		net.PrimaryIP = primaryIP
	}

	return &winFacts{inv: inv, metrics: metrics, uptime: f.UptimeSeconds}
}

// windowsPrimaryIP picks the host's main IPv4 from its interfaces: the first address
// that isn't loopback, link-local, or the WireGuard overlay address.
func windowsPrimaryIP(ifaces []winrm.Iface, wgAddr string) string {
	for _, ni := range ifaces {
		for _, a := range ni.Addrs {
			if !strings.Contains(a, ".") { // skip IPv6
				continue
			}
			if a == wgAddr || strings.HasPrefix(a, "127.") || strings.HasPrefix(a, "169.254.") {
				continue
			}
			return a
		}
	}
	return ""
}

// probe runs a lightweight authenticated SSH command through the jump host and
// records latency, uptime, and SSH/WireGuard health. When the host is online and
// its inventory is missing or stale, it also re-collects host facts (distro,
// kernel, etc.) over the same connection and returns them for persistence.
// probeTimeout bounds a single host's probe: three concurrent dials plus the
// commands that follow. Generous enough for a slow link, short enough that one
// wedged host costs a slot for seconds rather than for ever.
const probeTimeout = 45 * time.Second

// probesWithoutLogin reports whether this host's liveness should be checked by
// reading the SSH banner instead of logging in.
//
// True exactly where a login buys nothing: a device the probe collects no facts
// from, because every fact command returns a syntax error. Authenticating there
// only writes "admin logged in"/"admin logged out" into the device's own log
// twice a minute forever.
func probesWithoutLogin(h *models.Host) bool {
	return h.IsRouterOS()
}

// bannerProbe reports whether sshd on this address is answering, WITHOUT logging
// in. It opens a TCP tunnel through the jump host, reads the SSH identification
// string the server sends first, and hangs up.
//
// Used for devices where a successful login proves nothing we do not already
// know. A RouterOS switch returns a syntax error for every fact command, so the
// probe collected nothing from it and the login existed only to prove
// reachability -- while writing two log lines on the device every 30 seconds:
// "admin logged in", "admin logged out", around 5,700 a day per device, all of
// them Provenance. keith saw them arriving in the log collector and asked why
// something was logging into his access point constantly. Nothing was; this was.
//
// Measured on the real hardware: three banner reads produced no log entry at
// all, while the authenticated probes either side of them produced the usual
// pair. What this gives up is the credential check -- a device with a rotated
// password now reads as online, because it IS online. That is what this field
// claims, and the terminal, a command run or a playbook will say otherwise the
// moment anyone actually uses the credential.
//
// It runs over the probe's jump connection rather than opening its own: see probe.
func bannerProbe(ctx context.Context, jump *ssh.Client, h *models.Host, addr string) (int, error) {
	start := time.Now()
	tunnel, _, err := sshgw.TunnelOverJump(ctx, jump, addr, h.SSHPort)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tunnel.Close() }()
	// The server speaks first in SSH, so there is nothing to send. A short
	// deadline: a device that completes the handshake and then says nothing is
	// not healthy, and must not hold a worker slot waiting.
	_ = tunnel.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	n, rerr := tunnel.Read(buf)
	if rerr != nil && n == 0 {
		return 0, fmt.Errorf("no SSH identification from %s: %w", addr, rerr)
	}
	if !bytes.HasPrefix(buf[:n], []byte("SSH-")) {
		return 0, fmt.Errorf("%s answered on port %d but is not speaking SSH", addr, h.SSHPort)
	}
	return int(time.Since(start).Milliseconds()), nil
}

func (m *Monitor) probe(ctx context.Context, signer ssh.Signer, inj *credinject.Injection, h *models.Host) (models.HostStatus, *models.HostInventory, *models.HostMetrics) {
	// A ceiling on one host, because the sweep's own context is the server's and
	// has no deadline at all. A host that completes its TCP handshake and then
	// stops responding -- a wedged sshd, a silently-dropping firewall -- otherwise
	// holds one of sixteen worker slots indefinitely, and the sweep degrades a
	// slot at a time with nothing logged to say so.
	ctx, cancelProbe := context.WithTimeout(ctx, probeTimeout)
	defer cancelProbe()

	now := time.Now()
	st := models.HostStatus{Status: "unknown", CheckedAt: &now}

	// The login user is the host's SSH user for a cert probe, or the vaulted
	// credential's own username when a credential is injected.
	loginUser := h.SSHUser
	if inj != nil {
		loginUser = inj.LoginUser
	}

	// All three addresses at once, first success wins.
	//
	// This used to try them in turn, and each dial waits the full SSH timeout
	// before the next is attempted -- so an unreachable host held a worker slot
	// for three timeouts rather than one. The sweep runs at most 16 workers
	// (deliberately: a larger fan-out trips the jump host's MaxStartups), so on a
	// fleet of a thousand with a handful unreachable, a "30-second" sweep took
	// minutes and nothing in the configuration could help.
	//
	// Racing them costs at most two extra dials for a host that is up, which is
	// the cheap case, and turns the expensive case from the SUM of the timeouts
	// into the MAX of them.
	//
	// The overlay address gets a head start (defaultOverlayHeadStart) before the
	// others are dialled. When every address was dialled at once, a host whose
	// overlay works was logged into twice per sweep -- over the overlay and over
	// the LAN -- and the LAN login was dropped straight after authenticating. Half
	// of the monitor's logins in every host's auth log were that discarded second
	// one, and about 0.3% of them landed while sshd was still sending its
	// post-login notices, which it logs as "fatal: ssh_packet_send_debug: send
	// DEBUG: Broken pipe" (13-18 a day on each host). A working overlay now
	// answers inside the head start and is the only login.
	//
	// The race runs inside ONE jump-host connection. It used to open a jump
	// connection per address, so each probe cost two or three pre-auth handshakes
	// at the jump host, and six probes at a time put up to twelve in flight
	// against an sshd that starts refusing at ten (MaxStartups 10:30:100). On
	// 2026-09-24 the jump host was dropping about forty connections an hour, all
	// of them the monitor's, every one inside a 30-second sweep. Over a shared
	// connection an extra address costs a channel, not a handshake -- and the
	// bare hostname the jump host cannot resolve costs nothing but a refusal.
	//
	// The jump hop presents the same system certificate every path already used
	// for it; only the host hop differs between a CA host and a vaulted one.
	candidates := m.probeCandidates(ctx, h)
	var conn *sshgw.Conn
	var dialErr error
	var usedAddr string
	// Tracked apart from conn because a banner probe succeeds without one.
	reached := false
	jump, jerr := m.gw.DialJumpWithSigner(ctx, signer)
	if jerr != nil {
		dialErr = jerr
	} else {
		// Closed when the probe returns, after the chosen session (deferred later,
		// so closed first). Also closed if the probe's deadline passes first: that
		// is what bounds a host that accepts the tunnel and then stalls its SSH
		// handshake, which no per-dial timeout covers.
		defer func() { _ = jump.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = jump.Close() })
		defer stop()
	}
	if jerr == nil {
		type result = probeResult
		// Cancelled when the probe returns, so a dial still running then stops
		// rather than holding a jump-host channel.
		dctx, cancel := context.WithCancel(ctx)
		defer cancel()
		dial := func(dctx context.Context, addr string) result {
			start := time.Now()
			var c *sshgw.Conn
			var err error
			switch {
			case probesWithoutLogin(h):
				// Liveness without a login; see bannerProbe. No connection to
				// hand back, because there is nothing this probe would run.
				lat, berr := bannerProbe(dctx, jump, h, addr)
				return result{nil, addr, lat, berr}
			case inj != nil:
				c, err = m.gw.DialOverJump(dctx, jump, addr, h.SSHPort, loginUser, inj.Auth)
			default:
				c, err = m.gw.DialOverJump(dctx, jump, addr, h.SSHPort, loginUser, ssh.PublicKeys(signer))
			}
			return result{c, addr, int(time.Since(start).Milliseconds()), err}
		}
		// The overlay address is preferred when more than one answers, because
		// reaching a host over the overlay is also what proves the overlay works
		// -- so a race won by the LAN address must not report wgOk=false for a
		// host whose tunnel is fine. Every dial that was started settles before
		// deciding; they are concurrent, so that costs the slowest, not the sum.
		all := raceCandidates(dctx, candidates, h.WGAddress, m.headStart(), dial)
		chosen, firstErr := settleProbe(all, h.WGAddress)
		dialErr = firstErr
		if chosen != nil {
			reached = true
			conn, usedAddr = chosen.conn, chosen.addr
			lat := chosen.lat
			st.LatencyMS = &lat
			dialErr = nil
			// What the session actually negotiated, for the post-quantum readiness
			// report: the one fact about a host's key exchange no config file can give.
			if conn != nil && m.store != nil {
				if kex := sshgw.ClientKEX(conn.Client); kex != "" {
					if kerr := m.store.RecordHostSSHKex(ctx, h.ID, kex); kerr != nil {
						m.log.Debug("record negotiated key exchange", "host", h.Hostname, "err", kerr)
					}
				}
			}
		}
		// Everything not chosen is closed, including a second success.
		for i := range all {
			if all[i].conn != nil && (chosen == nil || all[i].addr != chosen.addr) {
				all[i].conn.Close()
			}
		}
		// If we reached it via the WireGuard address, the overlay is healthy.
		st.WGOK = usedAddr == h.WGAddress && h.WGAddress != ""
	}
	// `reached` decides, not dialErr. This used to be `dialErr != nil || ...`, and
	// dialErr was whatever the LAST failing candidate left behind -- so a host that
	// answered on one address was reported offline because another address failed,
	// depending purely on which reply arrived last.
	//
	// keith was getting "wap disconnected"/"wap recovered" emails in pairs minutes
	// apart. Nothing was wrong with the access point: it is probed at three
	// candidate addresses, one of which is the bare hostname, and the jump host
	// cannot resolve "wap" -- so that dial always failed and roughly half the time
	// its failure landed after the success that had already cleared the error.
	if !reached {
		st.Status = "offline"
		st.SSHOK = false
		st.LastError = trunc(errStr(dialErr), 240)
		st.LastFailureAt = &now
		return st, nil, nil
	}
	st.SSHOK = true
	st.Status = "online"
	st.LastSuccessAt = &now

	// Returned BEFORE touching conn: the RouterOS path proved reachability with a
	// banner read and has no connection to close or run anything on.
	if h.IsRouterOS() {
		return st, &models.HostInventory{OSName: "MikroTik RouterOS", CollectedAt: &now}, nil
	}
	defer conn.Close()

	if out, err := runCmd(conn, "cat /proc/uptime 2>/dev/null"); err == nil {
		st.UptimeSeconds = parseUptime(out)
	}
	// Overlay tunnel health (best-effort; requires sudo on the host). WGOK is the
	// generic "this host's overlay is up" flag whichever transport carries it — the
	// name is the DB column's and the API's, kept for compatibility. Probing only
	// WireGuard here reported every OpenVPN host as permanently degraded, which is
	// how a transport nobody could see the health of got flagged as broken forever.
	if !st.WGOK {
		st.WGOK = m.overlayUp(conn, h)
	}

	// Refresh host facts at most once per inventoryTTL — they change rarely
	// (reboots, package upgrades), so there's no need to re-collect every probe.
	var inv *models.HostInventory
	if inventoryStale(h.Inventory) {
		if collected, ok := collectInventory(conn); ok {
			inv = &collected
		}
	}

	// Containers on their own cadence, and written through a narrow UPDATE rather
	// than folded into the inventory row: UpsertInventory pushes collected_at
	// forward, so carrying containers through it would keep the inventory refresh
	// perpetually not-due.
	if containersStale(h.Inventory) {
		// Stack files on the same cadence; see checkStackFiles.
		m.checkStackFiles(ctx, conn, h)
		var c models.HostInventory
		collectContainers(conn, &c)
		if err := m.store.UpdateHostContainers(ctx, h.ID, c); err != nil {
			m.log.Warn("monitor: recording containers", "host", h.Hostname, "err", err)
		}
		if inv != nil {
			// The full-inventory write is about to happen too; carry what was just
			// read so the two do not disagree for a sweep.
			inv.Containers = c.Containers
			inv.ContainersCheckedAt = c.ContainersCheckedAt
			inv.ContainersStatus = c.ContainersStatus
		}
	}

	// Whether the host is waiting for a reboot, on its own cadence (see rebootTTL)
	// and through its own narrow write, which reports a host deleted mid-sweep
	// (no inventory row left) instead of succeeding at nothing.
	if rebootStale(h.Inventory) {
		if c, ok := collectReboot(conn); ok {
			if err := m.store.UpdateHostReboot(ctx, h.ID, c); err != nil {
				m.log.Debug("monitor: recording reboot check", "host", h.Hostname, "err", err)
			}
		}
	}

	// Which package indexes apt reads, for the mirror-freshness check. Own cadence
	// and narrow write, like the reboot check above.
	if aptSourcesStale(h.Inventory) {
		if src, ok := collectAptSources(conn); ok {
			if err := m.store.UpdateHostAptSources(ctx, h.ID, src, time.Now()); err != nil {
				m.log.Debug("monitor: recording apt sources", "host", h.Hostname, "err", err)
			}
		}
	}

	// What security tools on the host reported, on every sweep: a honeypot that was
	// just touched is worth knowing about now. An unchanged report costs one query.
	if out, err := runCmd(conn, detections.CollectScript); err == nil {
		// Announced even in a maintenance window: patching a host explains it going
		// offline, not malware on it.
		var nfy detections.Notifier
		if m.nfy != nil {
			nfy = m.nfy
		}
		detections.Ingest(ctx, m.store, nfy, m.hub, m.log, h.ID, h.Hostname, out)
	}

	// Resource metrics (disk/memory/load/network) change continuously, so collect
	// them every probe. CPU count (for load-per-core) comes from inventory.
	cpu := 0
	if h.Inventory != nil {
		cpu = h.Inventory.CPUCount
	}
	if inv != nil && inv.CPUCount > 0 {
		cpu = inv.CPUCount
	}
	metrics := collectMetrics(conn, cpu)

	return st, inv, metrics
}

// inventoryTTL bounds how often the monitor re-collects host facts.
const inventoryTTL = time.Hour

func inventoryStale(inv *models.HostInventory) bool {
	return inv == nil || inv.CollectedAt == nil || time.Since(*inv.CollectedAt) > inventoryTTL
}

// containersTTL bounds how often the running-container list is re-collected.
//
// Much shorter than inventoryTTL because containers are not a fact of the same
// kind. A kernel version changes at a reboot; what a host is running changes
// whenever somebody deploys — and an update rollout decides what to send from
// this list, so a stale one is worse than a slower sweep.
//
// Keeping it inside collectInventory is also what made the container feature
// look broken on the release that introduced it: every host whose facts were
// already fresh skipped collection entirely, so a fleet showed one host's
// containers and nothing else, for up to an hour, with nothing saying why.
// A collector added to a gate designed for things that rarely change inherits a
// cadence nobody chose for it.
const containersTTL = 10 * time.Minute

func containersStale(inv *models.HostInventory) bool {
	return inv == nil || inv.ContainersCheckedAt == nil ||
		time.Since(*inv.ContainersCheckedAt) > containersTTL
}

// updatesStale bounds how often the pending-updates search runs (heavier than the
// rest of fact collection), independent of the live per-sweep metrics.
func updatesStale(inv *models.HostInventory) bool {
	return inv == nil || inv.UpdatesCheckedAt == nil || time.Since(*inv.UpdatesCheckedAt) > inventoryTTL
}

// collectInventory gathers host facts over an open connection: kernel, arch,
// distro + version, SSH version, CPU count, and total memory. Best-effort — a
// missing field is left zero rather than failing the whole probe.
func collectInventory(conn *sshgw.Conn) (models.HostInventory, bool) {
	const cmd = `uname -s; uname -r; uname -m; ` +
		`(. /etc/os-release 2>/dev/null; echo "$NAME $VERSION_ID"); ` +
		`ssh -V 2>&1 | head -1; nproc 2>/dev/null; ` +
		`awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null`
	out, err := runCmd(conn, cmd)
	if err != nil {
		return models.HostInventory{}, false
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	field := func(i int) string {
		if i < len(lines) {
			return strings.TrimSpace(lines[i])
		}
		return ""
	}
	now := time.Now()
	inv := models.HostInventory{
		OSName:        field(0), // uname -s; overridden by /etc/os-release below when present
		KernelVersion: field(1),
		Architecture:  field(2),
		SSHVersion:    field(4),
		CollectedAt:   &now,
	}
	if os := field(3); os != "" {
		inv.OSName = os
	}
	if n, perr := strconv.Atoi(field(5)); perr == nil {
		inv.CPUCount = n
	}
	if kb, perr := strconv.ParseInt(field(6), 10, 64); perr == nil {
		inv.MemoryMB = kb / 1024
	}
	collectUpdates(conn, &inv)
	collectObsolete(conn, &inv)
	collectListeningPorts(conn, &inv)
	collectNetworkMounts(conn, &inv)
	// Containers are deliberately NOT collected here. See containersTTL.
	return inv, true
}

// obsoletePackagesCap bounds how many orphaned package names we store per host.
const obsoletePackagesCap = 500

// obsoleteScript lists the host's "obsolete" packages: installed but offered by no
// configured repository (apt's [installed,local] tag / dnf-yum "extras"). These are
// orphaned leftovers from in-place distribution upgrades. Cache-only (no network),
// best-effort across apt/dnf/yum.
const obsoleteScript = `
if command -v apt >/dev/null 2>&1; then
  apt list --installed 2>/dev/null | awk -F/ '/\[installed,local\]/ {print $1}'
elif command -v dnf >/dev/null 2>&1; then
  dnf -q -C repoquery --extras --qf '%{name}\n' 2>/dev/null
elif command -v yum >/dev/null 2>&1; then
  yum -q -C list extras 2>/dev/null | awk 'NR>1 && $1 ~ /\./ {sub(/\.[^.]+$/,"",$1); print $1}'
fi`

// collectObsolete populates inv.ObsoletePackages. A failed collection leaves the
// field nil so the last-known list is preserved (UpsertInventory COALESCEs nil).
func collectObsolete(conn *sshgw.Conn, inv *models.HostInventory) {
	out, err := runCmd(conn, obsoleteScript)
	if err != nil {
		return
	}
	inv.ObsoletePackages = parseObsolete(out)
}

// parseObsolete extracts a bounded, de-duplicated package-name list from the
// obsoleteScript output. Returns a non-nil (possibly empty) slice so a successful
// check that found nothing is stored as "checked, none obsolete".
func parseObsolete(out string) []string {
	pkgs := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimSpace(line)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if len(pkgs) < obsoletePackagesCap {
			pkgs = append(pkgs, name)
		}
	}
	return pkgs
}

// updatePackagesCap bounds how many pending-update package rows we store per host, so
// a badly-out-of-date host can't bloat the inventory row (the counts are still exact).
const updatePackagesCap = 500

// collectUpdates gathers pending package updates from the host's *cached* package
// metadata (no network refresh, so it's cheap and reflects the host's own update
// cadence). It emits a `COUNTS|total|security` line plus one `PKG|name|version|sec`
// line per upgradable package (best-effort across apt/dnf/yum). A failure leaves the
// fields nil so the last-known values are preserved.
func collectUpdates(conn *sshgw.Conn, inv *models.HostInventory) {
	const cmd = `
if command -v apt-get >/dev/null 2>&1; then
  # 'apt list --upgradable' enumerates EVERY upgradable package from the cached
  # metadata — matching what 'apt update' reports as "N can be upgraded", including
  # packages that 'apt-get upgrade' holds back (ones needing new dependencies and
  # Ubuntu phased updates). The old 'apt-get -s upgrade' simulation silently
  # undercounted those to zero, so hosts with only kept-back/phased updates showed
  # nothing pending here even though 'apt update' listed them.
  list=$(apt list --upgradable 2>/dev/null | grep '/')
  up=$(printf '%s\n' "$list" | grep -c '/')
  sec=$(printf '%s\n' "$list" | grep -Eci '/[^ ]*security')
  printf 'COUNTS|%s|%s\n' "$up" "$sec"
  printf '%s\n' "$list" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    name=${line%%/*}
    ver=$(printf '%s' "$line" | awk '{print $2}')
    s=0; printf '%s' "$line" | grep -Eqi '/[^ ]*security' && s=1
    printf 'PKG|%s|%s|%s\n' "$name" "$ver" "$s"
  done
elif command -v dnf >/dev/null 2>&1; then
  # dnf repoquery gives clean machine-readable rows (no header/wrapping); --latest-limit 1
  # yields one row per package (matching 'dnf check-update'), and --security narrows to
  # security-relevant updates so EACH package is correctly flagged (the previous code
  # hard-coded every dnf package to non-security). dnf doesn't hold updates back the way
  # 'apt-get upgrade' does. Cache-only (-C) stays cheap; dnf-makecache.timer keeps it fresh.
  all=$(dnf -q -C repoquery --upgrades --latest-limit 1 --qf '%{name}.%{arch}|%{evr}\n' 2>/dev/null | sort -u)
  secset=$(dnf -q -C repoquery --upgrades --latest-limit 1 --security --qf '%{name}.%{arch}\n' 2>/dev/null | sort -u)
  if [ -z "$all" ]; then
    # Minimal install without repoquery: fall back to parsing check-update columns.
    all=$(dnf -q -C check-update 2>/dev/null | awk '$1 ~ /\.[a-z0-9_]+$/ && NF>=3 {print $1"|"$2}')
    secset=$(dnf -q -C --security check-update 2>/dev/null | awk '$1 ~ /\.[a-z0-9_]+$/ && NF>=3 {print $1}')
  fi
  up=$(printf '%s\n' "$all" | grep -c '|')
  sec=$(printf '%s\n' "$secset" | grep -c .)
  printf 'COUNTS|%s|%s\n' "$up" "$sec"
  printf '%s\n' "$all" | while IFS='|' read -r name ver; do
    [ -n "$name" ] || continue
    s=0; printf '%s\n' "$secset" | grep -qxF "$name" && s=1
    printf 'PKG|%s|%s|%s\n' "$name" "$ver" "$s"
  done
elif command -v yum >/dev/null 2>&1; then
  # RHEL 7 / older: yum has no built-in repoquery, so parse check-update columns
  # (name.arch version repo); flag security via yum-plugin-security when installed.
  all=$(yum -q -C check-update 2>/dev/null | awk '$1 ~ /\.[a-z0-9_]+$/ && NF>=3 {print $1"|"$2}')
  secset=$(yum -q -C --security check-update 2>/dev/null | awk '$1 ~ /\.[a-z0-9_]+$/ && NF>=3 {print $1}')
  up=$(printf '%s\n' "$all" | grep -c '|')
  sec=$(printf '%s\n' "$secset" | grep -c .)
  printf 'COUNTS|%s|%s\n' "$up" "$sec"
  printf '%s\n' "$all" | while IFS='|' read -r name ver; do
    [ -n "$name" ] || continue
    s=0; printf '%s\n' "$secset" | grep -qxF "$name" && s=1
    printf 'PKG|%s|%s|%s\n' "$name" "$ver" "$s"
  done
fi`
	out, err := runCmd(conn, cmd)
	if err != nil {
		return
	}
	var gotCounts bool
	pkgs := []models.PendingUpdate{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "COUNTS|"):
			f := strings.Split(line, "|")
			if len(f) < 3 {
				continue
			}
			if t, terr := strconv.Atoi(strings.TrimSpace(f[1])); terr == nil {
				inv.UpdatesAvailable = &t
				gotCounts = true
			}
			if s, serr := strconv.Atoi(strings.TrimSpace(f[2])); serr == nil {
				inv.SecurityUpdates = &s
			}
		case strings.HasPrefix(line, "PKG|"):
			f := strings.Split(line, "|")
			if len(f) < 4 || f[1] == "" {
				continue
			}
			if len(pkgs) < updatePackagesCap {
				pkgs = append(pkgs, models.PendingUpdate{
					Package: f[1], NewVersion: f[2], Security: strings.TrimSpace(f[3]) == "1",
				})
			}
		}
	}
	if !gotCounts {
		return // package manager not found / no parseable output — preserve last known
	}
	now := time.Now()
	inv.UpdatesCheckedAt = &now
	inv.UpdatePackages = pkgs
}

func runCmd(conn *sshgw.Conn, cmd string) (string, error) {
	sess, err := conn.Client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (m *Monitor) refreshGauges(ctx context.Context) {
	counts, err := m.store.CountHostsByStatus(ctx)
	if err != nil {
		return
	}
	for status, n := range counts {
		metrics.HostsByStatus.WithLabelValues(status).Set(float64(n))
	}
}

// parseUptime extracts seconds from the contents of /proc/uptime.
func parseUptime(s string) *int64 {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return nil
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return nil
	}
	v := int64(f)
	return &v
}

// overlayUp probes the host end of whichever overlay carries this host.
//
// The two transports expose health differently and there is no shared primitive:
// WireGuard has a handshake timestamp per peer, which is a true liveness signal;
// OpenVPN's client has no equivalent the host can be asked for cheaply, so the
// closest honest question is whether the tunnel device still holds the address the
// server assigned. Both are best-effort — a host that refuses sudo simply reports
// nothing, exactly as before.
func (m *Monitor) overlayUp(conn *sshgw.Conn, h *models.Host) bool {
	if overlay.IsCertOverlay(strings.TrimSpace(h.Overlay)) {
		addr := strings.TrimSpace(h.WGAddress)
		if addr == "" {
			return false
		}
		// The address has to be on a tun device, not merely configured somewhere: a
		// stale entry in the client config proves nothing about a live tunnel.
		out, err := runCmd(conn, "ip -4 -br addr show 2>/dev/null | awk '$1 ~ /^tun/ {print $3}'")
		if err != nil {
			return false
		}
		for _, line := range strings.Fields(out) {
			if strings.SplitN(strings.TrimSpace(line), "/", 2)[0] == addr {
				return true
			}
		}
		return false
	}
	out, err := runCmd(conn, "sudo wg show "+m.cfg.WGInterface+" latest-handshakes 2>/dev/null | awk '{print $2}' | sort -rn | head -1")
	if err != nil {
		return false
	}
	hs := strings.TrimSpace(out)
	if hs == "" || hs == "0" {
		return false
	}
	v, perr := strconv.ParseInt(hs, 10, 64)
	return perr == nil && time.Now().Unix()-v < 180
}

// overlayLabel names a host's transport for operator-facing text. An empty overlay
// is WireGuard — what a host enrolled before per-host overlays existed looks like.
func overlayLabel(name string) string {
	if strings.TrimSpace(name) == "openvpn" {
		return "OpenVPN"
	}
	return "WireGuard"
}

// overlayWhereToLook points at the two ends of the transport that is actually down.
// Sending an operator to inspect WireGuard on an OpenVPN host costs them the whole
// investigation before they discover the alert named the wrong thing.
func overlayWhereToLook(name string) string {
	if strings.TrimSpace(name) == "openvpn" {
		return "Check the openvpn client on the host and the openvpn server on the jump host."
	}
	return "Check the WireGuard service on the host and the peer entry on the jump host."
}

// probeResult is one candidate address's answer.
type probeResult struct {
	conn *sshgw.Conn
	addr string
	lat  int
	err  error
}

// raceCandidates dials the candidate addresses concurrently and returns the result
// of every dial it started, in the order they settled.
//
// When the first candidate is the overlay address and there is something else to
// try, the overlay is dialled alone for headStart first. If it succeeds in that
// time nothing else is dialled at all: one login, not one per address. If it fails
// in that time, or headStart passes, the remaining addresses are dialled at once
// and the race carries on as before, so a broken overlay costs at most headStart.
// A cancelled ctx during the head start dials nothing further. A host with no
// overlay address, or headStart <= 0, races every address from the start.
func raceCandidates(ctx context.Context, candidates []string, wgAddr string, headStart time.Duration,
	dial func(ctx context.Context, addr string) probeResult) []probeResult {
	results := make(chan probeResult, len(candidates))
	launch := func(addrs []string) {
		for _, addr := range addrs {
			go func(addr string) { results <- dial(ctx, addr) }(addr)
		}
	}
	all := make([]probeResult, 0, len(candidates))
	rest := candidates
	started := 0
	if headStart > 0 && wgAddr != "" && len(candidates) > 1 && candidates[0] == wgAddr {
		launch(candidates[:1])
		started, rest = 1, candidates[1:]
		timer := time.NewTimer(headStart)
		select {
		case r := <-results:
			all = append(all, r)
			if r.err == nil {
				timer.Stop()
				return all
			}
		case <-timer.C:
		case <-ctx.Done():
			rest = nil
		}
		timer.Stop()
	}
	launch(rest)
	started += len(rest)
	for len(all) < started {
		all = append(all, <-results)
	}
	return all
}

// settleProbe picks which candidate address to believe, and returns the first
// error only as the reason for a host where NOTHING answered.
//
// Order-independent on purpose. The previous version folded this into the receive
// loop and let each failing candidate overwrite a cleared error, so the verdict
// depended on which goroutine replied last: a host answering on its management
// address was reported offline because the bare hostname did not resolve, then
// online again on the next sweep, producing pairs of disconnect/recover
// notifications for a device that never went anywhere.
//
// The overlay address wins when more than one answers, because reaching a host
// over the overlay is also what proves the overlay works.
func settleProbe(all []probeResult, wgAddr string) (chosen *probeResult, firstErr error) {
	for i := range all {
		r := &all[i]
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		if chosen == nil || (wgAddr != "" && r.addr == wgAddr) {
			chosen = r
		}
	}
	return chosen, firstErr
}
