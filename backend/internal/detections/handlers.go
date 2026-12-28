package detections

import (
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

type handler struct{ d *app.Deps }

// Mount attaches the detections routes. They need Host.Scan, like every other
// finding about a host.
func Mount(r chi.Router, d *app.Deps) {
	h := &handler{d: d}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		scan := pr.With(d.Auth.RequirePermission("Host.Scan"))
		scan.Get("/detections", h.list)
		scan.Get("/detections/summary", h.summary)
		scan.Post("/detections/state", h.setState)
	})
}

var states = map[string]bool{
	store.DetectionOpen: true, store.DetectionAcknowledged: true,
	store.DetectionResolved: true, store.DetectionIgnored: true,
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state != "" && !states[state] {
		httpx.WriteError(w, http.StatusBadRequest, "unknown state")
		return
	}
	list, err := h.d.Store.ListDetections(r.Context(), state, 0)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list detections")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"detections": list})
}

func (h *handler) summary(w http.ResponseWriter, r *http.Request) {
	counts, err := h.d.Store.CountDetections(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not count detections")
		return
	}
	reporters, err := h.d.Store.ListDetectionReporters(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list the tools reporting")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"counts": counts, "reporters": reporters})
}

type stateReq struct {
	IDs   []uuid.UUID `json:"ids"`
	State string      `json:"state"`
	Note  string      `json:"note"`
}

func (h *handler) setState(w http.ResponseWriter, r *http.Request) {
	var rq stateReq
	if err := json.NewDecoder(r.Body).Decode(&rq); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !states[rq.State] || len(rq.IDs) == 0 || len(rq.IDs) > 5000 {
		httpx.WriteError(w, http.StatusBadRequest, "name a state and between 1 and 5000 detections")
		return
	}
	note := clean(rq.Note, 1000)
	p := auth.MustPrincipal(r)
	n, err := h.d.Store.SetDetectionState(r.Context(), rq.IDs, rq.State, note, p.Username)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not update the detections")
		return
	}
	if n == 0 {
		httpx.WriteError(w, http.StatusNotFound, "none of those detections exist any more")
		return
	}
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "detection." + rq.State, TargetKind: "detection",
		Detail: map[string]any{"count": n, "ids": rq.IDs, "note": note},
	})
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"updated": n})
}
