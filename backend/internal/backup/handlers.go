package backup

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// Mount attaches backup routes (System.Configure only). The encrypted download
// uses a token query param so the browser can fetch it directly.
func Mount(r chi.Router, d *app.Deps, svc *Service) {
	h := &handler{d: d, svc: svc}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/system/backups", h.list)
		pr.With(d.Auth.RequirePermission("System.Configure")).Post("/system/backups", h.create)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/system/backup-policy", h.getPolicy)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/system/backup-policy", h.putPolicy)
	})
	// Download authenticates via token query param (browser navigation).
	r.Get("/system/backups/{name}", h.download)
}

type handler struct {
	d   *app.Deps
	svc *Service
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.List(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list backups")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"backups": items, "dir": h.d.Cfg.BackupDir, "count": len(items),
	})
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	info, err := h.svc.Create(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(r, "system.backup", map[string]any{"name": info.Name, "size": info.Size})
	httpx.WriteJSON(w, http.StatusCreated, info)
}

func (h *handler) getPolicy(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, h.svc.LoadPolicy(r.Context()))
}

// policyInput is Policy with the off-box section optional: a client that does
// not send it (an older settings page, a script that only toggles scheduling)
// leaves the stored copy target as it is rather than switching it off.
type policyInput struct {
	Enabled        bool           `json:"enabled"`
	IntervalHours  int            `json:"intervalHours"`
	RetentionCount int            `json:"retentionCount"`
	Offsite        *OffsitePolicy `json:"offsite"`
}

func (h *handler) putPolicy(w http.ResponseWriter, r *http.Request) {
	var in policyInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p := mergePolicy(h.svc.LoadPolicy(r.Context()), in)
	if p.Offsite.Enabled {
		if err := ValidateOffsitePath(p.Offsite.Path); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		if p.Offsite.HostID == "" {
			httpx.WriteError(w, http.StatusBadRequest, "choose the host to copy backups to")
			return
		}
	}
	if err := h.svc.SavePolicy(r.Context(), p); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not save policy")
		return
	}
	h.audit(r, "system.backup_policy", map[string]any{"enabled": p.Enabled, "intervalHours": p.IntervalHours,
		"offsite": p.Offsite.Enabled, "offsiteHost": p.Offsite.HostID, "offsitePath": p.Offsite.Path})
	httpx.WriteJSON(w, http.StatusOK, p)
}

func (h *handler) download(w http.ResponseWriter, r *http.Request) {
	principal, err := h.d.Auth.AuthenticateToken(r.Context(), r.URL.Query().Get("token"))
	if err != nil || !principal.Has("System.Configure") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	name := chi.URLParam(r, "name")
	rc, size, err := h.svc.Open(name)
	if err != nil {
		http.Error(w, "backup not found", http.StatusNotFound)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	_, _ = io.Copy(w, rc)
}

func (h *handler) audit(r *http.Request, action string, detail map[string]any) {
	p := auth.MustPrincipal(r)
	if p == nil {
		return
	}
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: action, Detail: detail,
	})
}

// ValidateOffsitePath accepts an absolute directory made of plain path
// characters. It goes into a root shell on the target host, so it is checked
// against what a path needs rather than quoted and hoped for; "/" and anything
// with ".." are refused because pruning deletes old backups inside it.
func ValidateOffsitePath(p string) error {
	if !strings.HasPrefix(p, "/") || p == "/" || len(p) > 255 {
		return fmt.Errorf("the off-box path must be an absolute directory other than /")
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("the off-box path must not contain empty, . or .. segments")
		}
	}
	for _, c := range p {
		ok := c == '/' || c == '.' || c == '_' || c == '-' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return fmt.Errorf("the off-box path may contain only letters, digits, '/', '.', '_' and '-'")
		}
	}
	return nil
}

// mergePolicy applies a policy update, keeping the stored off-box target when the
// update does not mention one. An absent field is not a choice to switch it off.
func mergePolicy(stored Policy, in policyInput) Policy {
	p := Policy{Enabled: in.Enabled, IntervalHours: in.IntervalHours, RetentionCount: in.RetentionCount,
		Offsite: stored.Offsite}
	if in.Offsite != nil {
		p.Offsite = *in.Offsite
	}
	return p
}
