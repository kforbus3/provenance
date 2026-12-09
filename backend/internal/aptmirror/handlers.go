package aptmirror

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/ssrf"
)

// Mount attaches the mirror-freshness routes (System.Configure, like the rest of
// the instance's infrastructure settings).
func Mount(r chi.Router, d *app.Deps, c *Checker) {
	h := &handler{d: d, c: c}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/system/apt-mirrors", h.status)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/system/apt-mirrors/settings", h.save)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/system/apt-mirrors/check", h.checkNow)
	})
}

type handler struct {
	d *app.Deps
	c *Checker
}

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	suites, err := h.c.Suites(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list the mirrors in use")
		return
	}
	checks, err := h.d.Store.ListAptMirrorChecks(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not read mirror checks")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"settings": h.c.LoadSettings(r.Context()), "suites": suites, "checks": checks,
		"running": h.c.Running(),
	})
}

func (h *handler) save(w http.ResponseWriter, r *http.Request) {
	var s Settings
	if !httpx.Decode(w, r, &s) {
		return
	}
	for k, v := range s.Upstreams {
		v = strings.TrimSpace(v)
		if v == "" {
			continue // an empty override skips the suite
		}
		if err := ssrf.ValidateURL(v); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, "upstream for "+k+": "+err.Error())
			return
		}
	}
	if err := h.d.Store.SetSetting(r.Context(), SettingKey, s); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not save")
		return
	}
	p := auth.MustPrincipal(r)
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "settings.apt_mirror_check",
		TargetKind: "setting", TargetID: SettingKey,
		Detail: map[string]any{"disabled": s.Disabled, "overrides": len(s.Upstreams)},
	})
	httpx.WriteJSON(w, http.StatusOK, s)
}

// checkNow starts a check in the background; the page polls status.
func (h *handler) checkNow(w http.ResponseWriter, r *http.Request) {
	if h.c.Running() {
		httpx.WriteError(w, http.StatusConflict, "a check is already running")
		return
	}
	bg := h.d.Auth.TenantScope(context.Background(), auth.MustPrincipal(r))
	go func() {
		if err := h.c.Check(bg); err != nil {
			h.d.Log.Warn("apt mirror check (manual)", "err", err)
		}
	}()
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"started": true})
}
