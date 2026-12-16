package pqc

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Mount attaches the post-quantum routes.
//
//	GET  /system/pqc                 the readiness report          System.Configure
//	POST /system/pqc/reconcile-jump  bring the jump host to mode   System.Configure
//	GET  /hosts/{id}/pqc             one host's state + last apply  Host.View
//	POST /hosts/{id}/pqc             set + apply a host's policy    Host.Enroll
//
// Applying is gated on Host.Enroll like a login-account migration: it is the
// enrollment machinery, rewriting the host's sshd and its overlay key.
func Mount(r chi.Router, d *app.Deps, svc *Service) {
	h := &handler{d: d, svc: svc}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/system/pqc", h.readiness)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/system/pqc/reconcile-jump", h.reconcileJump)
		pr.With(d.Auth.RequirePermission("Host.View")).Get("/hosts/{id}/pqc", h.hostState)
		pr.With(d.Auth.RequirePermission("Host.Enroll")).Post("/hosts/{id}/pqc", h.apply)
	})
}

type handler struct {
	d   *app.Deps
	svc *Service
}

func (h *handler) readiness(w http.ResponseWriter, r *http.Request) {
	rep, err := h.svc.Readiness(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, rep)
}

func (h *handler) reconcileJump(w http.ResponseWriter, r *http.Request) {
	st := h.svc.ReconcileJump(r.Context())
	p := auth.MustPrincipal(r)
	actor := p.UserID
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &actor, Action: "system.pqc_jump_reconciled", TargetKind: "system", TargetID: "jump-host",
		Detail: map[string]any{"mode": st.Mode, "changed": st.Changed, "error": st.Error, "sshdKex": st.SSHDKex},
	})
	httpx.WriteJSON(w, http.StatusOK, st)
}

type hostStateResp struct {
	*store.HostPQC
	Effective string   `json:"effective"`
	Eligible  bool     `json:"eligible"`
	Reason    string   `json:"reason,omitempty"`
	Outcome   *Outcome `json:"outcome,omitempty"`
}

func (h *handler) hostState(w http.ResponseWriter, r *http.Request) {
	host, ok := h.host(w, r)
	if !ok {
		return
	}
	st, err := h.d.Store.GetHostPQC(r.Context(), host.ID)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := hostStateResp{HostPQC: st, Effective: string(h.svc.EffectiveMode(r.Context(), host.ID)),
		Outcome: h.svc.Outcome(host.ID)}
	if err := Eligible(host); err != nil {
		resp.Reason = err.Error()
	} else {
		resp.Eligible = true
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// apply starts an apply and returns 202 at once; the caller polls GET. An apply's
// failure paths include waiting out a change that has to undo itself, which is
// minutes, far past what the router and any proxy in front of it will wait.
func (h *handler) apply(w http.ResponseWriter, r *http.Request) {
	host, ok := h.host(w, r)
	if !ok {
		return
	}
	var req ApplyOptions
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid body")
		return
	}
	p := auth.MustPrincipal(r)
	actor := p.UserID
	hostID := host.ID.String()
	err := h.svc.Start(r.Context(), host, req, func(res *ApplyResult, err error) {
		// The request is long gone; audit on the apply's own context's parent.
		ctx := r.Context()
		detail := map[string]any{"policy": req.Policy}
		action := "host.pqc_applied"
		if res != nil {
			detail["effective"] = res.Effective
			detail["sshKex"] = res.SSHKex
			detail["sshdKex"] = res.SSHDKex
			detail["overlay"] = res.Overlay
			detail["steps"] = res.Steps
		}
		if err != nil {
			action = "host.pqc_apply_failed"
			detail["error"] = err.Error()
		}
		_, _ = h.d.Store.AppendAudit(contextWithoutCancel(ctx), models.AuditEvent{
			ActorID: &actor, Action: action, TargetKind: "host", TargetID: hostID, Detail: detail,
		})
	})
	if err != nil {
		httpx.WriteError(w, http.StatusConflict, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"started": true, "host": host.Hostname})
}

func (h *handler) host(w http.ResponseWriter, r *http.Request) (*models.Host, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid host id")
		return nil, false
	}
	host, err := h.d.Store.GetHost(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, http.StatusNotFound, "host not found")
		return nil, false
	}
	return host, true
}

// contextWithoutCancel keeps the request's values (its tenant above all: a
// background write without it lands in no tenant) without its deadline.
func contextWithoutCancel(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }
