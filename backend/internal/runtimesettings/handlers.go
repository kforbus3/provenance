package runtimesettings

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// Mount attaches the routes. System.Configure, like every other Settings card:
// these include the log collector's passwords and the session limits.
func Mount(r chi.Router, d *app.Deps, s *Service) {
	h := &handler{d: d, s: s}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/settings/runtime", h.list)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/settings/runtime", h.save)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/settings/runtime/copy-from-environment", h.copyFromEnv)
	})
}

type handler struct {
	d *app.Deps
	s *Service
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	views, err := h.s.List(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not load settings")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"settings": views})
}

// saveRequest maps a key to its new text, or to null to go back to the
// environment's value or the default.
type saveRequest struct {
	Changes map[string]json.RawMessage `json:"changes"`
}

func (h *handler) save(w http.ResponseWriter, r *http.Request) {
	var in saveRequest
	if !httpx.Decode(w, r, &in) {
		return
	}
	changes := map[string]*string{}
	for k, raw := range in.Changes {
		if string(raw) == "null" {
			changes[k] = nil
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, k+": send the value as a string, or null to reset it")
			return
		}
		changes[k] = &v
	}
	applied, err := h.s.Save(r.Context(), changes)
	if err != nil {
		if errors.Is(err, ErrInvalid) {
			httpx.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		if applied == nil {
			httpx.WriteError(w, http.StatusInternalServerError, "could not save settings")
			return
		}
		// Stored, but the reload after it failed: say so rather than claim success.
		h.audit(r, "settings.runtime", map[string]any{"changes": applied, "reloadError": err.Error()})
		httpx.WriteError(w, http.StatusInternalServerError, "saved, but applying failed: "+err.Error())
		return
	}
	if len(applied) > 0 {
		h.audit(r, "settings.runtime", map[string]any{"changes": applied})
	}
	h.list(w, r)
}

func (h *handler) copyFromEnv(w http.ResponseWriter, r *http.Request) {
	envs, err := h.s.CopyFromEnvironment(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not copy: "+err.Error())
		return
	}
	if len(envs) > 0 {
		h.audit(r, "settings.runtime.copy_from_environment", map[string]any{"variables": envs})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"copied": envs})
}

func (h *handler) audit(r *http.Request, action string, detail map[string]any) {
	p := auth.MustPrincipal(r)
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: action,
		TargetKind: "setting", TargetID: "runtime", Detail: detail,
	})
}
