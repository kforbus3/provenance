package alerts

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/aptmirror"
	"github.com/kforbus3/provenance/backend/internal/backup"
	"github.com/kforbus3/provenance/backend/internal/backupcopy"
	"github.com/kforbus3/provenance/backend/internal/insights"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// HostLister is the store call the host-scoped sources use to learn which hosts
// are in a maintenance window or offline.
type HostLister interface {
	AllHosts(ctx context.Context) ([]models.Host, error)
}

// notJudged reports whether a host's conditions should be left alone: in a
// maintenance window (deliberately silenced while it is patched or rebooted), or
// offline (its last metrics and container list are stale, and "offline" has its
// own notification). Either way its stored state must neither notify nor resolve.
func notJudged(h *models.Host) bool {
	if h.InMaintenance() {
		return true
	}
	return h.Status != nil && h.Status.Status == "offline"
}

// DiskSource raises host.disk from the same judgement the dashboard's disk cards
// use: free space on the tightest filesystem (critical at 5%, warning at 15%) and
// the projected days until it fills (critical within 3 days, warning within 14).
// One condition per host, at the worse of the two.
func DiskSource(ins *insights.Service, hosts HostLister) Source {
	return Source{
		Name:      "disk",
		EventType: notify.EventHostDisk,
		Evaluate: func(ctx context.Context) (Report, error) {
			all, err := hosts.AllHosts(ctx)
			if err != nil {
				return Report{}, err
			}
			items, err := ins.ComputeForAlerts(ctx)
			if err != nil {
				return Report{}, err
			}
			return diskReport(all, items), nil
		},
	}
}

func diskReport(all []models.Host, items []insights.Insight) Report {
	var rep Report
	for i := range all {
		if notJudged(&all[i]) {
			rep.Suppressed = append(rep.Suppressed, all[i].ID.String())
		}
	}
	type acc struct {
		hostname string
		level    string
		low      *insights.Insight
		runway   *insights.Insight
	}
	byHost := map[string]*acc{}
	var order []string
	for i := range items {
		it := items[i]
		if it.Category != "disk" && it.Category != "disk-runway" {
			continue
		}
		a := byHost[it.HostID]
		if a == nil {
			a = &acc{hostname: it.Hostname}
			byHost[it.HostID] = a
			order = append(order, it.HostID)
		}
		lv := LevelWarning
		if it.Severity == insights.SeverityCritical {
			lv = LevelCritical
		}
		if rank(lv) > rank(a.level) {
			a.level = lv
		}
		if it.Category == "disk" {
			a.low = &items[i]
		} else {
			a.runway = &items[i]
		}
	}
	for _, id := range order {
		a := byHost[id]
		var title string
		var body []string
		switch {
		case a.low != nil && a.low.FreePct != nil:
			title = fmt.Sprintf("%s: disk %.0f%% free", a.hostname, *a.low.FreePct)
			if a.runway != nil && a.runway.RunwayDays != nil {
				title += fmt.Sprintf(", full in ~%.0f day(s)", *a.runway.RunwayDays)
			}
		case a.runway != nil && a.runway.RunwayDays != nil:
			title = fmt.Sprintf("%s: disk full in ~%.0f day(s)", a.hostname, *a.runway.RunwayDays)
		default:
			title = a.hostname + ": disk space"
		}
		if a.low != nil {
			body = append(body, a.low.Detail)
		}
		if a.runway != nil {
			body = append(body, a.runway.Detail)
		}
		var hid *uuid.UUID
		if u, err := uuid.Parse(id); err == nil {
			hid = &u
		}
		rep.Conditions = append(rep.Conditions, Condition{
			Subject: id, Level: a.level, Title: title, Body: strings.Join(body, " "), HostID: hid,
		})
	}
	return rep
}

// UnhealthyContainerLister is the store call ContainerSource reads.
type UnhealthyContainerLister interface {
	UnhealthyContainers(ctx context.Context) ([]store.UnhealthyContainer, error)
}

// containerStale is how old a host's container list may be before its
// containers are not judged: a crash loop read from yesterday's inventory is not
// news, and a list that stopped updating is not a recovery either.
const containerStale = time.Hour

// containerMinDuration debounces restarts that happen during an ordinary deploy:
// a container recreated by `compose up` passes through "restarting" for seconds.
const containerMinDuration = 10 * time.Minute

// ContainerSource raises container.unhealthy for containers that are actively
// broken: in a restart loop, failing their own healthcheck, or dead. A container
// that EXITED is deliberately not alerted on, though the Containers page lists
// it: a stack stopped on purpose -- one of two that share a GPU, say -- exits
// with SIGTERM's 143 or SIGKILL's 137, which a single reading cannot tell apart
// from a crash, and an alert that fires for every intentional stop gets muted.
func ContainerSource(st UnhealthyContainerLister, hosts HostLister) Source {
	return Source{
		Name:        "container",
		EventType:   notify.EventContainerUnhealthy,
		MinDuration: containerMinDuration,
		Evaluate: func(ctx context.Context) (Report, error) {
			all, err := hosts.AllHosts(ctx)
			if err != nil {
				return Report{}, err
			}
			list, err := st.UnhealthyContainers(ctx)
			if err != nil {
				return Report{}, err
			}
			return containerReport(time.Now(), all, list), nil
		},
	}
}

func containerReport(now time.Time, all []models.Host, list []store.UnhealthyContainer) Report {
	var rep Report
	skip := map[uuid.UUID]bool{}
	for i := range all {
		h := &all[i]
		stale := h.Inventory == nil || h.Inventory.ContainersCheckedAt == nil ||
			now.Sub(*h.Inventory.ContainersCheckedAt) > containerStale
		if notJudged(h) || stale {
			skip[h.ID] = true
		}
	}
	for _, c := range list {
		if skip[c.HostID] {
			continue
		}
		var lv string
		low := strings.ToLower(c.Status)
		switch {
		case c.State == "restarting":
			lv = LevelCritical
		case c.State == "dead", strings.Contains(low, "(unhealthy)"):
			lv = LevelWarning
		default:
			continue // exited, paused: see ContainerSource
		}
		hid := c.HostID
		body := fmt.Sprintf("%s on %s is %s. Docker reports: %q.", c.Name, c.Hostname, c.Why, c.Status)
		if c.Image != "" {
			body += " Image " + c.Image + "."
		}
		if c.Project != "" {
			body += fmt.Sprintf(" Compose project %s (%s).", c.Project, c.Dir)
		}
		rep.Conditions = append(rep.Conditions, Condition{
			Subject: c.HostID.String() + "/" + c.Name,
			Level:   lv,
			Title:   fmt.Sprintf("%s: container %s %s", c.Hostname, c.Name, shortWhy(c)),
			Body:    body,
			HostID:  &hid,
		})
	}
	// Containers on skipped hosts keep whatever state they had. Their subjects are
	// not known from here without the list, so suppress by host prefix instead.
	for id := range skip {
		rep.Suppressed = append(rep.Suppressed, id.String()+"/*")
	}
	return rep
}

func shortWhy(c store.UnhealthyContainer) string {
	switch {
	case c.State == "restarting":
		return "is crash-looping"
	case c.State == "dead":
		return "is dead"
	default:
		return "is failing its healthcheck"
	}
}

// RebootSource raises host.reboot_pending for a host that has waited longer than
// insights.RebootWarnAfter to boot into an installed kernel or core library. A
// warning, never critical: it is planned work, and the point is that a weekly
// patch cycle's reboot did not happen. It resolves on the first check after the
// reboot. A host whose pending reboot cannot be dated is judged from when it was
// first noticed, which the store keeps.
func RebootSource(hosts HostLister) Source {
	return Source{
		Name:      "reboot",
		EventType: notify.EventHostRebootPending,
		Evaluate: func(ctx context.Context) (Report, error) {
			all, err := hosts.AllHosts(ctx)
			if err != nil {
				return Report{}, err
			}
			return rebootReport(time.Now(), all), nil
		},
	}
}

func rebootReport(now time.Time, all []models.Host) Report {
	var rep Report
	for i := range all {
		h := &all[i]
		if notJudged(h) {
			rep.Suppressed = append(rep.Suppressed, h.ID.String())
			continue
		}
		inv := h.Inventory
		if inv == nil || inv.RebootRequired == nil || !*inv.RebootRequired || inv.RebootRequiredSince == nil {
			continue
		}
		waited := now.Sub(*inv.RebootRequiredSince)
		if waited < insights.RebootWarnAfter {
			continue
		}
		id := h.ID
		days := int(waited.Hours() / 24)
		rep.Conditions = append(rep.Conditions, Condition{
			Subject: id.String(),
			Level:   LevelWarning,
			Title:   fmt.Sprintf("%s: reboot pending for %d days", h.Hostname, days),
			Body: fmt.Sprintf("%s installed updates that take effect only at the next boot (%s) on %s, "+
				"and is still running the old code.", h.Hostname, inv.RebootReason,
				inv.RebootRequiredSince.UTC().Format("2006-01-02")),
			HostID: &id,
		})
	}
	return rep
}

// AptMirrorLister is the store call AptMirrorSource reads.
type AptMirrorLister interface {
	ListAptMirrorChecks(ctx context.Context) ([]store.AptMirrorCheck, error)
}

// AptMirrorSource raises apt.mirror_stale from the mirror-freshness check
// (package aptmirror): a warning once packages have been behind upstream for 30
// hours, critical at 72, and a warning when comparisons have failed for 12.
func AptMirrorSource(st AptMirrorLister) Source {
	return Source{
		Name:      "aptmirror",
		EventType: notify.EventAptMirrorStale,
		Evaluate: func(ctx context.Context) (Report, error) {
			list, err := st.ListAptMirrorChecks(ctx)
			if err != nil {
				return Report{}, err
			}
			return aptMirrorReport(time.Now(), list), nil
		},
	}
}

func aptMirrorReport(now time.Time, list []store.AptMirrorCheck) Report {
	var rep Report
	for _, c := range list {
		lv, detail := aptmirror.Status(now, c)
		if lv == "ok" {
			continue
		}
		title := detail
		if i := strings.Index(detail, ": "); i > 0 {
			title = detail[:i] + ": mirror behind upstream"
			if c.Error != "" && (c.Outdated == 0 || strings.Contains(detail, "has failed")) {
				title = detail[:i] + ": mirror check failing"
			}
		}
		rep.Conditions = append(rep.Conditions, Condition{
			Subject: c.MirrorURI + "|" + c.Suite,
			Level:   lv,
			Title:   title,
			Body: detail + " Pending-update counts on the hosts that read this mirror cannot " +
				"include what it has not picked up.",
		})
	}
	return rep
}

// BackupPolicy and BackupCopyStatus are what BackupCopySource reads.
type BackupPolicy interface {
	LoadPolicy(ctx context.Context) backup.Policy
	List(ctx context.Context) ([]backup.Info, error)
}

// BackupCopyStatus is the copier's last recorded outcome.
type BackupCopyStatus interface {
	LoadStatus(ctx context.Context) backupcopy.Status
}

// BackupCopySource raises backup.offsite_failed from backupcopy.Verdict: a
// warning when the last copy failed or the newest backup is two hours old and
// not copied, critical when nothing has been copied for three backup intervals.
// Nothing while copies are switched off: that is a choice, shown on the Health
// page, not an incident.
func BackupCopySource(b BackupPolicy, c BackupCopyStatus) Source {
	return Source{
		Name:      "backupcopy",
		EventType: notify.EventBackupCopyFailed,
		Evaluate: func(ctx context.Context) (Report, error) {
			items, err := b.List(ctx)
			if err != nil {
				return Report{}, err
			}
			var newest *backup.Info
			if len(items) > 0 {
				newest = &items[0]
			}
			return backupCopyReport(time.Now(), b.LoadPolicy(ctx), c.LoadStatus(ctx), newest), nil
		},
	}
}

func backupCopyReport(now time.Time, pol backup.Policy, st backupcopy.Status, newest *backup.Info) Report {
	lv, detail := backupcopy.Verdict(now, pol, st, newest)
	if lv != LevelWarning && lv != LevelCritical {
		return Report{}
	}
	return Report{Conditions: []Condition{{
		Subject: "offsite",
		Level:   lv,
		Title:   "Provenance backups are not reaching their off-box copy",
		Body: detail + ". Until they do, the only backups share a disk with the database " +
			"they would be needed to restore.",
	}}}
}
