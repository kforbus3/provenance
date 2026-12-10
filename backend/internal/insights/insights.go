// Package insights derives explainable, at-a-glance fleet-health observations
// from the data the monitor already collects — current host status/metrics plus
// the metric-history time series — and, when a log collector is configured, from
// how much each host is logging compared with its own recent history. No ML
// dependency. It powers the Ask-AI
// "what's wrong?" story and the dashboard insight cards. Everything is scoped to
// the hosts the caller can access.
package insights

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/logsbroker"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Severity levels, ordered most-urgent first for ranking.
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Thresholds. Deliberately simple and explainable — an operator can predict
// exactly when a card appears.
const (
	diskCriticalPct   = 5   // free % at/under which disk is critical
	diskWarningPct    = 15  // free % at/under which disk is a warning
	diskRunwayScanPct = 50  // only project runway for hosts below this free %
	memWarningPct     = 92  // used % over which memory is a warning
	loadWarningPerCPU = 2.0 // load-per-core over which CPU is a warning
	runwayWarnDays    = 14  // project-full horizon that warrants a warning
	runwayCritDays    = 3   // ...and a critical
	minDailyDecline   = 0.1 // %/day of disk decline below which trend is noise
	cleanupRisePct    = 5   // free-% rise between samples that starts a new fit
	minFitSpanDays    = 0.5 // history a fit needs before it may project anything
	maxRunwayAnalyses = 50  // cap per-host history queries per computation
)

// RebootWarnAfter is how long a pending reboot waits before it becomes a warning
// (and, through package alerts, a host.reboot_pending notification). A week covers
// a weekly patch cycle with a reboot window at the end of it; past that, the host
// has missed one.
const RebootWarnAfter = 7 * 24 * time.Hour

// RunwayHorizonDays is the furthest ahead a "Disk filling up" insight looks: a host
// projected to fill later than this gets no runway insight at all. Anything that
// answers "will a host run out within N days" for N beyond this must say so rather
// than read the absence of an insight as "no".
const RunwayHorizonDays = runwayWarnDays

// Disk trends recorded on a low-disk insight, so "low on space now" is never
// mistaken for "about to run out".
const (
	TrendFilling = "filling" // free space falling at a measurable rate (see RunwayDays)
	TrendSteady  = "steady"  // flat or rising: low, but not heading toward full
	TrendUnknown = "unknown" // not enough history to fit a trend
)

// Insight is one surfaced observation about a host.
type Insight struct {
	Severity string `json:"severity"` // critical|warning|info
	Category string `json:"category"` // offline|overlay|disk|disk-runway|memory|load|updates|reboot|logs
	HostID   string `json:"hostId"`
	Hostname string `json:"hostname"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`

	// Structured facts behind disk insights, so a consumer never has to parse them
	// back out of Detail. FreePct is set on "disk"; RunwayDays and Confidence on
	// "disk-runway", and on "disk" when that host's trend is filling; Trend on
	// "disk" once its history has been analysed.
	FreePct    *float64 `json:"freePct,omitempty"`
	RunwayDays *float64 `json:"runwayDays,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Trend      string   `json:"trend,omitempty"`
}

// Service computes insights from the store.
type Service struct {
	store           *store.Store
	log             *slog.Logger
	metricRetention time.Duration // 0 = history disabled → runway projection skipped
	// retentionFn, when set, is read instead of metricRetention, so a retention
	// changed in Settings applies without a restart.
	retentionFn func() time.Duration
	logs        logRates // nil = no log collector configured → no log insights
	logsFn      func() *logsbroker.Client
}

func New(st *store.Store, log *slog.Logger, metricRetention time.Duration) *Service {
	return &Service{store: st, log: log, metricRetention: metricRetention}
}

// Compute returns the current insights for the hosts the user can access, ranked
// most-urgent first.
func (s *Service) Compute(ctx context.Context, userID uuid.UUID, isSuperAdmin bool) ([]Insight, error) {
	hosts, err := s.store.ListAccessibleHosts(ctx, userID, isSuperAdmin)
	if err != nil {
		return nil, err
	}
	return s.compute(ctx, hosts, isSuperAdmin, true), nil
}

// ComputeForAlerts returns the insights for every host, for the condition-alert
// evaluator (package alerts). It is Compute without the log-volume source: that
// one leaves the database for the log collector on every call, and nothing it
// says is routed as an alert, so a background sweep every few minutes would pay
// for an answer it throws away.
func (s *Service) ComputeForAlerts(ctx context.Context) ([]Insight, error) {
	hosts, err := s.store.AllHosts(ctx)
	if err != nil {
		return nil, err
	}
	return s.compute(ctx, hosts, true, false), nil
}

func (s *Service) compute(ctx context.Context, hosts []models.Host, isSuperAdmin, includeLogs bool) []Insight {
	out := []Insight{}
	type ref struct {
		id       uuid.UUID
		hostname string
		freePct  float64
	}
	var runwayCandidates []ref
	lowDisk := map[uuid.UUID]int{} // host -> index of its "disk" insight in out

	for i := range hosts {
		h := hosts[i]
		// Hosts in a maintenance window are intentionally silenced (patching/reboot).
		if h.InMaintenance() {
			continue
		}
		// Offline hosts: one clear card; skip stale metric checks on them.
		if h.Status != nil && h.Status.Status == "offline" {
			detail := "Provenance can no longer reach this host over SSH."
			if h.Status.LastSuccessAt != nil {
				detail = "Last reachable " + h.Status.LastSuccessAt.Format("Jan 2 15:04") + "."
			}
			out = append(out, Insight{
				Severity: SeverityWarning, Category: "offline",
				HostID: h.ID.String(), Hostname: h.Hostname,
				Title: "Host offline", Detail: detail,
			})
			continue
		}
		// An overlay-enrolled host that is only reachable because the monitor fell
		// back to its direct address: the host looks "online" but its overlay tunnel
		// is down, which would otherwise go completely unnoticed. Name the transport
		// the host actually uses — pointing an operator at WireGuard while an OpenVPN
		// client is the thing that is down costs them the whole investigation.
		if h.WGAddress != "" && h.Status != nil && h.Status.Status == "online" && !h.Status.WGOK {
			out = append(out, insight(SeverityWarning, "overlay", h.ID, h.Hostname,
				"Overlay tunnel down", overlayDownDetail(h.Overlay, h.WGAddress)))
		}
		// Pending security updates come from inventory, not metrics, so report them
		// even for a host whose metrics haven't been collected yet — a fresh enrollment
		// or a lagging/failed metric probe must not hide pending security fixes.
		if h.Inventory != nil && h.Inventory.SecurityUpdates != nil && *h.Inventory.SecurityUpdates > 0 {
			out = append(out, insight(SeverityWarning, "updates", h.ID, h.Hostname,
				"Security updates pending", fmt.Sprintf("%d security update(s) available.", *h.Inventory.SecurityUpdates)))
		}
		// A host that installed a kernel or core library and has not rebooted is
		// still running the old code. Info at first -- a reboot is planned work, not
		// an incident -- and a warning once it has waited a week (RebootWarnAfter).
		if inv := h.Inventory; inv != nil && inv.RebootRequired != nil && *inv.RebootRequired {
			sev, title := SeverityInfo, "Reboot pending"
			if inv.RebootRequiredSince != nil && time.Since(*inv.RebootRequiredSince) >= RebootWarnAfter {
				sev = SeverityWarning
				title = fmt.Sprintf("Reboot pending for %d days", int(time.Since(*inv.RebootRequiredSince).Hours()/24))
			}
			detail := "Installed updates take effect at the next boot"
			if inv.RebootReason != "" {
				detail += ": " + inv.RebootReason
			}
			out = append(out, insight(sev, "reboot", h.ID, h.Hostname, title, detail+"."))
		}
		m := h.Metrics
		if m == nil {
			continue
		}
		if m.MinDiskFreePct != nil {
			free := *m.MinDiskFreePct
			switch {
			case free <= diskCriticalPct:
				lowDisk[h.ID] = len(out)
				it := insight(SeverityCritical, "disk", h.ID, h.Hostname,
					"Disk almost full", fmt.Sprintf("Only %.0f%% free on the tightest filesystem.", free))
				it.FreePct = &free
				out = append(out, it)
			case free <= diskWarningPct:
				lowDisk[h.ID] = len(out)
				it := insight(SeverityWarning, "disk", h.ID, h.Hostname,
					"Low disk space", fmt.Sprintf("%.0f%% free on the tightest filesystem.", free))
				it.FreePct = &free
				out = append(out, it)
			}
			if free <= diskRunwayScanPct {
				runwayCandidates = append(runwayCandidates, ref{h.ID, h.Hostname, free})
			}
		}
		if m.MemUsedPct != nil && *m.MemUsedPct >= memWarningPct {
			out = append(out, insight(SeverityWarning, "memory", h.ID, h.Hostname,
				"High memory use", fmt.Sprintf("%.0f%% of memory in use.", *m.MemUsedPct)))
		}
		if m.LoadPerCore != nil && *m.LoadPerCore >= loadWarningPerCPU {
			out = append(out, insight(SeverityWarning, "load", h.ID, h.Hostname,
				"High CPU load", fmt.Sprintf("Load per core is %.2f (>= %.1f).", *m.LoadPerCore, loadWarningPerCPU)))
		}
	}

	// Disk-runway projection for at-risk hosts (bounded), only when history exists.
	if s.retention() > 0 && len(runwayCandidates) > 0 {
		// Analyze the lowest-disk hosts first, capped, so this stays cheap.
		sort.Slice(runwayCandidates, func(a, b int) bool {
			return runwayCandidates[a].freePct < runwayCandidates[b].freePct
		})
		if len(runwayCandidates) > maxRunwayAnalyses {
			runwayCandidates = runwayCandidates[:maxRunwayAnalyses]
		}
		for _, c := range runwayCandidates {
			days, conf, trend := s.diskRunwayDays(ctx, c.id)
			if i, low := lowDisk[c.id]; low {
				out[i].Trend = trend
				if trend == TrendFilling {
					d := days
					out[i].RunwayDays, out[i].Confidence = &d, conf
				}
			}
			if trend != TrendFilling || days > runwayWarnDays {
				continue
			}
			sev := SeverityWarning
			if days <= runwayCritDays {
				sev = SeverityCritical
			}
			it := insight(sev, "disk-runway", c.id, c.hostname,
				"Disk filling up", fmt.Sprintf("At the recent rate, the tightest filesystem fills in ~%.0f day(s) (%s confidence).", days, conf))
			d := days
			it.RunwayDays, it.Confidence = &d, conf
			out = append(out, it)
		}
	}

	// Hosts whose error logging has jumped above their own baseline. Last, because
	// this is the only source that leaves the database, and a collector that is slow
	// or down must cost the dashboard nothing but these cards.
	if src := s.logSource(); includeLogs && src != nil {
		out = append(out, s.logInsights(ctx, src, hosts, isSuperAdmin)...)
	}

	sort.SliceStable(out, func(a, b int) bool {
		return severityRank(out[a].Severity) < severityRank(out[b].Severity)
	})
	return out
}

func insight(sev, cat string, id uuid.UUID, hostname, title, detail string) Insight {
	return Insight{Severity: sev, Category: cat, HostID: id.String(), Hostname: hostname, Title: title, Detail: detail}
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityWarning:
		return 1
	default:
		return 2
	}
}

// diskRunwayDays estimates days until the tightest filesystem fills, by fitting a
// least-squares line to the last week of disk-free samples. See projectRunway.
func (s *Service) diskRunwayDays(ctx context.Context, hostID uuid.UUID) (days float64, confidence, trend string) {
	since := time.Now().Add(-7 * 24 * time.Hour)
	pts, err := s.store.MetricHistory(ctx, hostID, since, time.Hour)
	if err != nil {
		return 0, "", TrendUnknown
	}
	var xs, ys []float64
	var t0 time.Time
	for _, p := range pts {
		if p.DiskFreePctAvg == nil {
			continue
		}
		if len(xs) == 0 {
			t0 = p.Time
		}
		xs = append(xs, p.Time.Sub(t0).Hours()/24)
		ys = append(ys, *p.DiskFreePctAvg)
	}
	return projectRunway(xs, ys)
}

// projectRunway fits disk-free % (ys) over days (xs). It returns the trend --
// TrendFilling, TrendSteady (flat or rising), or TrendUnknown (too few samples to
// fit) -- and, when filling, the days until full and a confidence label derived
// from how well the line fits (R²: a steady decline reads high, a noisy one low).
//
// The fit starts after the last cleanup (see sinceLastCleanup). Space that was used
// and then freed again says nothing about how fast the disk fills now, and a line
// drawn across the sawtooth said "full in ~10 days" for a week after each cleanup:
// devbox filled to 3.5% free, was cleaned to 32%, sat flat there for two days, and
// still alerted, because the week's fit ran from the 40% before the build to the
// 31% after the cleanup.
func projectRunway(xs, ys []float64) (days float64, confidence, trend string) {
	start := sinceLastCleanup(ys)
	xs, ys = xs[start:], ys[start:]
	if len(xs) < 4 || xs[len(xs)-1]-xs[0] < minFitSpanDays {
		return 0, "", TrendUnknown
	}
	slope, intercept, r2, fit := linreg(xs, ys)
	if !fit {
		return 0, "", TrendUnknown
	}
	dailyDecline := -slope // positive when disk free is falling
	if dailyDecline < minDailyDecline {
		return 0, "", TrendSteady
	}
	conf := "low"
	switch {
	case r2 >= 0.75:
		conf = "high"
	case r2 >= 0.4:
		conf = "medium"
	}
	lastX := xs[len(xs)-1]
	projectedFree := slope*lastX + intercept
	if projectedFree <= 0 {
		return 0, conf, TrendFilling // already effectively full
	}
	return projectedFree / dailyDecline, conf, TrendFilling
}

// sinceLastCleanup returns the index of the first sample after the most recent rise
// in free space of at least cleanupRisePct points from one sample to the next, or 0
// when there was none.
//
// The threshold is a cleanup's size, not routine churn's: a nightly backup rotation
// or a log rotation frees a little and is part of the steady rate the line should
// see, while deleting a build tree or pruning images frees a step at once.
func sinceLastCleanup(ys []float64) int {
	for i := len(ys) - 1; i > 0; i-- {
		if ys[i]-ys[i-1] >= cleanupRisePct {
			return i
		}
	}
	return 0
}

// linreg returns the least-squares slope, intercept, and coefficient of
// determination (R², 0..1) of y over x. ok is false when x has no variance (a
// vertical fit is undefined).
func linreg(xs, ys []float64) (slope, intercept, r2 float64, ok bool) {
	n := float64(len(xs))
	var sx, sy, sxx, sxy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
		sxx += xs[i] * xs[i]
		sxy += xs[i] * ys[i]
	}
	denom := n*sxx - sx*sx
	if denom == 0 {
		return 0, 0, 0, false
	}
	slope = (n*sxy - sx*sy) / denom
	intercept = (sy - slope*sx) / n
	// R² = 1 - SS_res/SS_tot.
	mean := sy / n
	var ssRes, ssTot float64
	for i := range xs {
		pred := slope*xs[i] + intercept
		ssRes += (ys[i] - pred) * (ys[i] - pred)
		ssTot += (ys[i] - mean) * (ys[i] - mean)
	}
	if ssTot > 0 {
		r2 = 1 - ssRes/ssTot
	} else {
		r2 = 1 // perfectly flat y that still passed the variance check
	}
	return slope, intercept, r2, true
}

// overlayDownDetail explains a down tunnel in terms of the transport that is
// actually carrying the host, including where to look on each end.
func overlayDownDetail(overlayName, addr string) string {
	switch strings.TrimSpace(overlayName) {
	case "openvpn":
		return fmt.Sprintf("The OpenVPN tunnel (%s) is down; Provenance is reaching this host over its direct address. "+
			"Check the openvpn client on the host and the openvpn server on the jump host.", addr)
	default:
		return fmt.Sprintf("The WireGuard tunnel (%s) is down; Provenance is reaching this host over its direct address. "+
			"Check the WireGuard service on the host and the peer entry on the jump host.", addr)
	}
}

// SetMetricRetentionFunc makes the service read the metric-history retention from
// f each time, instead of the value New was given.
func (s *Service) SetMetricRetentionFunc(f func() time.Duration) { s.retentionFn = f }

func (s *Service) retention() time.Duration {
	if s.retentionFn != nil {
		return s.retentionFn()
	}
	return s.metricRetention
}
