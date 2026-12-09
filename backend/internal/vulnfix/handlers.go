package vulnfix

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/accesspolicy"
	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Runner is the ad-hoc command runner (command.Service): Apply hands it the
// plan's script so the run is recorded, streamed and audited like any other.
type Runner interface {
	Run(parent context.Context, runID uuid.UUID, command string, hosts []*models.Host, userID uuid.UUID, username string, sudo bool)
}

// Rescanner starts a vulnerability scan of a host (vulnscan.Service).
type Rescanner interface {
	Run(parent context.Context, scanID uuid.UUID, h *models.Host)
}

// Mount attaches the fix-plan routes. Reading a plan needs Host.Scan, like the
// findings it is built from. Applying it runs a root script on the host, so it
// needs Command.Run AND the sudo tier (Host.Sudo or super administrator) -- the
// same pair the ad-hoc runner requires to land in the privileged account -- plus
// access to the host and a pass from the access policies.
func Mount(r chi.Router, d *app.Deps, runner Runner, rescan Rescanner) {
	h := &handler{d: d, runner: runner, rescan: rescan}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("Host.Scan")).Get("/vuln-scans/{id}/fix-plan", h.plan)
		pr.With(d.Auth.RequirePermission("Command.Run")).Post("/vuln-scans/{id}/fix-plan/apply", h.apply)
	})
}

type handler struct {
	d      *app.Deps
	runner Runner
	rescan Rescanner
}

// load builds the current plan for a scan's host, checking the caller can reach it.
func (h *handler) load(w http.ResponseWriter, r *http.Request) (*Plan, *models.Host, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid scan id")
		return nil, nil, false
	}
	scan, err := h.d.Store.GetVulnScan(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, http.StatusNotFound, "no such scan")
		return nil, nil, false
	}
	p := auth.MustPrincipal(r)
	if !auth.CanAccessHost(r.Context(), h.d.Store, p, scan.HostID) {
		httpx.WriteError(w, http.StatusForbidden, "not authorized for this host")
		return nil, nil, false
	}
	host, err := h.d.Store.GetHost(r.Context(), scan.HostID)
	if err != nil {
		httpx.WriteError(w, http.StatusNotFound, "the scanned host no longer exists")
		return nil, nil, false
	}
	findings, err := h.d.Store.GetVulnFindings(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not load findings")
		return nil, nil, false
	}
	plan := Build(*scan, host, findings)
	return &plan, host, true
}

func (h *handler) plan(w http.ResponseWriter, r *http.Request) {
	plan, _, ok := h.load(w, r)
	if !ok {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, plan)
}

type applyReq struct {
	// Packages is the list the operator confirmed. When given it must match the
	// plan as it stands now: the pending list can change between looking and
	// clicking, and installing something nobody reviewed is the one thing this
	// endpoint must not do.
	Packages []string `json:"packages"`
}

func (h *handler) apply(w http.ResponseWriter, r *http.Request) {
	var rq applyReq
	if r.ContentLength != 0 && !httpx.Decode(w, r, &rq) {
		return
	}
	p := auth.MustPrincipal(r)
	if !p.IsSuperAdmin && !p.Has("Host.Sudo") {
		httpx.WriteError(w, http.StatusForbidden,
			"installing updates runs as root on the host, which needs the Host.Sudo permission")
		return
	}
	plan, host, ok := h.load(w, r)
	if !ok {
		return
	}
	if host.Protocol == "rdp" {
		httpx.WriteError(w, http.StatusBadRequest, host.Hostname+" is a Windows host")
		return
	}
	if dec := h.d.AccessPolicy.Authorize(r.Context(), accesspolicy.ConnCtx{
		UserID: p.UserID, Username: p.Username, IsSuper: p.IsSuperAdmin,
		HostID: host.ID, HostName: host.Hostname, Environment: host.Environment,
		Tags: host.Tags, Protocol: host.Protocol, Surface: "command", IP: httpx.ClientIP(r),
	}); dec.Denied {
		httpx.WriteError(w, http.StatusForbidden, dec.Reason)
		return
	}
	if plan.Command == "" {
		httpx.WriteError(w, http.StatusConflict, plan.Note)
		return
	}
	names := make([]string, 0, len(plan.Packages))
	for _, pk := range plan.Packages {
		names = append(names, pk.Name)
	}
	if len(rq.Packages) > 0 && !sameSet(rq.Packages, names) {
		httpx.WriteJSON(w, http.StatusConflict, map[string]any{
			"error": "the plan has changed since it was shown (the host's pending updates moved); review it again",
			"plan":  plan,
		})
		return
	}

	rec, err := h.d.Store.CreateCommandRun(r.Context(), store.CommandRun{
		Command:    plan.Command,
		Requester:  p.Username,
		TargetKind: "host",
		TargetID:   &host.ID,
		TargetName: host.Hostname,
		HostCount:  1,
	}, &p.UserID)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not create the run")
		return
	}
	bg := h.d.Auth.TenantScope(context.Background(), p)
	go h.runAndRefresh(bg, rec.ID, plan, host, p.UserID, p.Username)

	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "vuln.fix_apply",
		TargetKind: "host", TargetID: host.ID.String(),
		Detail: map[string]any{
			"host": host.Hostname, "scan": plan.ScanID.String(), "run": rec.ID.String(),
			"packages": names, "fixesCves": plan.FixedByUpdates, "rebootAfter": plan.RebootAfter,
		},
	})
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"runId": rec.ID, "plan": plan})
}

// runAndRefresh runs the plan, then makes the evidence catch up with it: the
// host's facts are marked stale so the next monitor sweep re-reads its pending
// updates and reboot state, and a fresh vulnerability scan is started so the
// findings reflect what is installed now rather than what was installed before.
func (h *handler) runAndRefresh(ctx context.Context, runID uuid.UUID, plan *Plan, host *models.Host, userID uuid.UUID, username string) {
	h.runner.Run(ctx, runID, plan.Command, []*models.Host{host}, userID, username, true)
	if err := h.d.Store.MarkInventoryStale(ctx, host.ID); err != nil {
		h.d.Log.Warn("vulnfix: marking inventory stale", "host", host.Hostname, "err", err)
	}
	if h.rescan == nil {
		return
	}
	scanID, err := h.d.Store.CreateVulnScan(ctx, host.ID, &userID, username, false)
	if err != nil {
		h.d.Log.Warn("vulnfix: starting the follow-up scan", "host", host.Hostname, "err", err)
		return
	}
	h.rescan.Run(ctx, scanID, host)
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if strings.TrimSpace(x[i]) != y[i] {
			return false
		}
	}
	return true
}
