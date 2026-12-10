package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/kforbus3/provenance/backend/internal/aptmirror"
	"github.com/kforbus3/provenance/backend/internal/backup"
	"github.com/kforbus3/provenance/backend/internal/backupcopy"
	"github.com/kforbus3/provenance/backend/internal/httpx"
)

// healthComponent is one checked subsystem.
type healthComponent struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | error
	Detail string `json:"detail"`
}

// handleHealth aggregates a live status report of Provenance's subsystems for the
// admin System Health page. Each check is bounded so one slow dependency can't
// stall the whole report.
func (s *Server) handleSystemHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	var comps []healthComponent
	add := func(name, status, detail string) {
		comps = append(comps, healthComponent{Name: name, Status: status, Detail: detail})
	}

	// Database
	if err := s.DB.Ping(ctx); err != nil {
		add("Database", "error", "ping failed: "+err.Error())
	} else {
		add("Database", "ok", "connected")
	}

	// Certificate authority (loaded + key age vs the rotation threshold)
	if id := s.CA.ActiveID(); id == "" {
		add("Certificate authority", "error", "no active CA key loaded")
	} else if created, err := s.Store.ActiveCACreatedAt(ctx, "user"); err == nil {
		days := int(time.Since(created).Hours() / 24)
		st := "ok"
		if s.Cfg.Live().CARotateAfter > 0 && time.Since(created) >= s.Cfg.Live().CARotateAfter {
			st = "warn"
		}
		add("Certificate authority", st, fmt.Sprintf("active CA loaded (%s), key is %d days old", shortID(id), days))
	} else {
		add("Certificate authority", "ok", "active CA loaded ("+shortID(id)+")")
	}

	// Jump host reachability (TCP)
	jh := s.Cfg.JumpHost
	if jh == "" {
		add("Jump host", "warn", "no jump host configured")
	} else if c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", jh); err != nil {
		add("Jump host", "error", fmt.Sprintf("cannot reach %s: %v", jh, err))
	} else {
		_ = c.Close()
		add("Jump host", "ok", "reachable at "+jh)
	}

	// Ansible runner sidecar
	if s.Cfg.AnsibleRunnerURL == "" {
		add("Ansible runner", "warn", "not configured")
	} else if s.playbookSvc.Healthy(ctx) {
		add("Ansible runner", "ok", "reachable")
	} else {
		add("Ansible runner", "warn", "not reachable (playbook validate/run unavailable)")
	}

	// Backups
	policy := s.backups.LoadPolicy(ctx)
	backups, _ := s.backups.List(ctx)
	switch {
	case len(backups) > 0:
		age := time.Since(backups[0].CreatedAt).Round(time.Hour)
		st := "ok"
		// Warn if scheduled backups are on but the latest is much older than the interval.
		if policy.Enabled && age > 2*time.Duration(policy.IntervalHours)*time.Hour {
			st = "warn"
		}
		add("Backups", st, fmt.Sprintf("%d stored; latest %s ago%s", len(backups), age,
			map[bool]string{true: " (scheduled on)", false: " (manual only)"}[policy.Enabled]))
	case policy.Enabled:
		add("Backups", "warn", "scheduled but none produced yet")
	default:
		add("Backups", "warn", "no backups yet — enable scheduled backups in Settings")
	}

	// Off-box copies: whether the backups exist anywhere but beside the database.
	{
		var newest *backup.Info
		if len(backups) > 0 {
			newest = &backups[0]
		}
		lv, detail := backupcopy.Verdict(time.Now(), policy, s.backupCopy.LoadStatus(ctx), newest)
		st := map[string]string{"ok": "ok", "warning": "warn", "critical": "error", "off": "warn"}[lv]
		add("Backup copies", st, detail)
	}

	// Proxmox, when configured: whether the hypervisor can be read.
	if set := s.proxmox.LoadSettings(ctx); set.Enabled {
		snap := s.proxmox.LoadSnapshot(ctx)
		switch {
		case snap.Error != "":
			add("Proxmox", "error", "cannot sync: "+snap.Error)
		case snap.SyncedAt == nil:
			add("Proxmox", "warn", "configured; waiting for the first sync")
		default:
			add("Proxmox", "ok", fmt.Sprintf("%d guests on %d node(s), synced %s ago (PVE %s)",
				len(snap.Guests), len(snap.Nodes), time.Since(*snap.SyncedAt).Round(time.Minute), snap.Version))
		}
	}

	// Package mirrors the fleet installs from, against the official archive. A
	// stale mirror makes every host's pending-update count wrong in the same
	// direction -- toward "nothing to do" -- so it belongs with the subsystems.
	if checks, err := s.Store.ListAptMirrorChecks(ctx); err == nil {
		for _, c := range checks {
			lv, detail := aptmirror.Status(time.Now(), c)
			st := map[string]string{"ok": "ok", "warning": "warn", "critical": "error"}[lv]
			add("Apt mirror "+c.Suite, st, detail)
		}
	}

	// Background jobs (monitor, renewal, reaper, retention, KRL, etc.)
	for _, j := range s.Jobs.Snapshot() {
		st, detail := "ok", "no runs yet"
		if j.LastRunAt != nil {
			detail = fmt.Sprintf("last run %s ago, %d total", time.Since(*j.LastRunAt).Round(time.Second), j.Runs)
		}
		if !j.OK {
			st, detail = "error", "last error: "+j.LastError
		}
		add("Job: "+j.Name, st, detail)
	}

	overall := "ok"
	for _, c := range comps {
		if c.Status == "error" {
			overall = "error"
			break
		}
		if c.Status == "warn" {
			overall = "warn"
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"overall":    overall,
		"components": comps,
		"checkedAt":  time.Now(),
		"version":    s.Version,
	})
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// handleActiveAlerts lists the conditions the condition-alert evaluator is
// tracking -- what has been (or is about to be) notified and since when -- so the
// Health page can show what the alerts are about without anyone opening an inbox.
func (s *Server) handleActiveAlerts(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListAlertStates(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list alerts")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"alerts": items})
}
