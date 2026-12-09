package backupcopy

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
)

// Mount attaches the off-box copy routes (System.Configure, like the backups).
func Mount(r chi.Router, d *app.Deps, c *Copier) {
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/system/backups/offsite", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, c.LoadStatus(r.Context()))
		})
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/system/backups/offsite/copy", func(w http.ResponseWriter, r *http.Request) {
			if !c.backups.LoadPolicy(r.Context()).Offsite.Enabled {
				httpx.WriteError(w, http.StatusConflict, "off-box copies are switched off")
				return
			}
			bg := d.Auth.TenantScope(context.Background(), auth.MustPrincipal(r))
			go func() {
				if err := c.CopyLatest(bg); err != nil {
					d.Log.Warn("off-box backup copy (manual) failed", "err", err)
				}
			}()
			httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"started": true})
		})
	})
}
