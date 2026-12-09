package proxmox

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/ssrf"
)

// Mount attaches the Proxmox routes (System.Configure: the page shows the whole
// hypervisor's inventory, and the settings hold an API token).
func Mount(r chi.Router, d *app.Deps, s *Syncer) {
	h := &handler{d: d, s: s}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/proxmox", h.status)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/proxmox/settings", h.save)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/proxmox/fingerprint", h.fingerprint)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/proxmox/sync", h.syncNow)
	})
}

type handler struct {
	d *app.Deps
	s *Syncer
}

type settingsView struct {
	Enabled     bool   `json:"enabled"`
	APIURL      string `json:"apiUrl"`
	TokenID     string `json:"tokenId"`
	Fingerprint string `json:"fingerprint,omitempty"`
	SecretSet   bool   `json:"secretSet"`
}

func view(s Settings) settingsView {
	return settingsView{Enabled: s.Enabled, APIURL: s.APIURL, TokenID: s.TokenID,
		Fingerprint: s.Fingerprint, SecretSet: s.SecretEnc != ""}
}

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"settings": view(h.s.LoadSettings(r.Context())),
		"snapshot": h.s.LoadSnapshot(r.Context()),
		"running":  h.s.Running(),
	})
}

func (h *handler) save(w http.ResponseWriter, r *http.Request) {
	var in Settings
	if !httpx.Decode(w, r, &in) {
		return
	}
	if in.Enabled {
		if err := ssrf.ValidateURL(in.APIURL); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, "API URL: "+err.Error())
			return
		}
	}
	saved, err := h.s.SaveSettings(r.Context(), in)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	p := auth.MustPrincipal(r)
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "settings.proxmox",
		TargetKind: "setting", TargetID: SettingKey,
		Detail: map[string]any{"enabled": saved.Enabled, "apiUrl": saved.APIURL, "tokenId": saved.TokenID,
			"secretChanged": in.TokenSecret != "", "pinned": saved.Fingerprint != ""},
	})
	if saved.Enabled {
		h.kick(r)
	}
	httpx.WriteJSON(w, http.StatusOK, view(saved))
}

func (h *handler) fingerprint(w http.ResponseWriter, r *http.Request) {
	var in struct {
		APIURL string `json:"apiUrl"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	if err := ssrf.ValidateURL(in.APIURL); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "API URL: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	fp, err := FetchFingerprint(ctx, in.APIURL)
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"fingerprint": fp})
}

func (h *handler) syncNow(w http.ResponseWriter, r *http.Request) {
	if !h.s.LoadSettings(r.Context()).Enabled {
		httpx.WriteError(w, http.StatusConflict, "Proxmox is not configured")
		return
	}
	h.kick(r)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

func (h *handler) kick(r *http.Request) {
	bg := h.d.Auth.TenantScope(context.Background(), auth.MustPrincipal(r))
	go func() {
		if err := h.s.Sync(bg); err != nil {
			h.d.Log.Warn("proxmox sync (manual)", "err", err)
		}
	}()
}
