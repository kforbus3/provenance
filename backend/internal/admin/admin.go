// Package admin provides user, role, group, and system-settings management. It
// follows the canonical Provenance HTTP module shape: construct from
// *app.Deps, gate every route with auth + RBAC middleware, and audit state
// changes through the tamper-evident audit chain.
package admin

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// Mount attaches admin routes to r, gated by authentication and permissions.
func Mount(r chi.Router, d *app.Deps) {
	h := &handler{d: d}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)

		// Users
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users", h.listUsers)
		pr.With(d.Auth.RequirePermission("User.Create")).Post("/users", h.createUser)
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users/{id}", h.getUser)
		pr.With(d.Auth.RequirePermission("User.Edit")).Put("/users/{id}", h.updateUser)
		pr.With(d.Auth.RequirePermission("User.Delete")).Delete("/users/{id}", h.deleteUser)
		pr.With(d.Auth.RequirePermission("User.Edit")).Post("/users/{id}/disable", h.disableUser)
		pr.With(d.Auth.RequirePermission("User.Edit")).Put("/users/{id}/super-admin", h.setSuperAdmin)
		pr.With(d.Auth.RequirePermission("User.Edit")).Post("/users/{id}/unlock", h.unlockUser)
		pr.With(d.Auth.RequirePermission("User.Edit")).Post("/users/{id}/require-mfa", h.setRequireMFA)
		pr.With(d.Auth.RequirePermission("User.ResetPassword")).Post("/users/{id}/reset-password", h.resetPassword)
		pr.With(d.Auth.RequirePermission("User.ResetPassword")).Post("/users/{id}/reset-mfa", h.resetMFA)
		pr.With(d.Auth.RequirePermission("Session.Terminate")).Post("/users/{id}/terminate-sessions", h.terminateSessions)
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users/{id}/login-history", h.loginHistory)

		// Browser sign-ins, at /active-sessions rather than /sessions.
		//
		// /sessions was already taken by the SSH session RECORDINGS api
		// (sessionsapi), and registering a second GET for it did not fail: chi
		// took one and the other never ran. The recordings route won, so this
		// screen rendered SSH recordings as browser sign-ins -- dozens of rows
		// for one user, every device "unknown" because a recording has no user
		// agent, and every row badged "no MFA" because it has no mfaPassed
		// either. It reached production looking like a bug in the data.
		//
		// Two things share the word "session" in this product and they are not
		// the same thing. The path now says which one it means.
		//
		// Gated on Session.Terminate for the list as well as the revoke: "who is
		// signed in right now" is an oversight capability, it is the same
		// audience, and the alternative was inventing a Session.View permission
		// that no role is seeded with -- which ships a screen nobody can open
		// until somebody edits a role.
		pr.With(d.Auth.RequirePermission("Session.Terminate")).Get("/active-sessions", h.listActiveSessions)
		pr.With(d.Auth.RequirePermission("Session.Terminate")).Delete("/active-sessions/{id}", h.terminateSession)
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users/{id}/session-policy", h.getUserSessionPolicy)
		pr.With(d.Auth.RequirePermission("User.Edit")).Put("/users/{id}/session-policy", h.setUserSessionPolicy)
		pr.With(d.Auth.RequirePermission("User.Edit")).Delete("/users/{id}/session-policy", h.clearUserSessionPolicy)
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users/{id}/hosts", h.userHosts)
		pr.With(d.Auth.RequirePermission("User.Edit")).Get("/users/{id}/host-access", h.hostAccess)
		pr.With(d.Auth.RequirePermission("User.Edit")).Post("/users/{id}/host-access/{hostId}/revoke", h.revokeHostAccess)
		pr.With(d.Auth.RequirePermission("User.Edit")).Post("/users/{id}/host-access/{hostId}/restore", h.restoreHostAccess)
		pr.With(d.Auth.RequirePermission("Role.Edit")).Post("/users/{id}/roles/{roleId}", h.assignRole)
		pr.With(d.Auth.RequirePermission("Role.Edit")).Delete("/users/{id}/roles/{roleId}", h.removeRole)
		pr.With(d.Auth.RequirePermission("Group.Edit")).Post("/users/{id}/groups/{groupId}", h.addUserGroup)
		pr.With(d.Auth.RequirePermission("Group.Edit")).Delete("/users/{id}/groups/{groupId}", h.removeUserGroup)

		// Roles & permissions
		pr.With(d.Auth.RequirePermission("Role.Edit")).Get("/roles", h.listRoles)
		pr.With(d.Auth.RequirePermission("Role.Create")).Post("/roles", h.createRole)
		pr.With(d.Auth.RequirePermission("Role.Delete")).Delete("/roles/{id}", h.deleteRole)
		pr.With(d.Auth.RequirePermission("Role.Edit")).Put("/roles/{id}/permissions", h.setRolePermissions)
		pr.With(d.Auth.RequirePermission("Role.Edit")).Get("/permissions", h.listPermissions)

		// Groups
		pr.With(d.Auth.RequirePermission("Group.Edit")).Get("/groups", h.listGroups)
		pr.With(d.Auth.RequirePermission("Group.Create")).Post("/groups", h.createGroup)
		pr.With(d.Auth.RequirePermission("Group.Edit")).Put("/groups/{id}", h.updateGroup)
		pr.With(d.Auth.RequirePermission("Group.Delete")).Delete("/groups/{id}", h.deleteGroup)
		// Host membership, viewed and edited from the group's side. The mutations
		// carry the same Host.Edit gate as their /hosts/{id}/groups/{groupId}
		// counterparts so neither side is a cheaper way to change host access.
		pr.With(d.Auth.RequirePermission("Group.Edit")).Get("/groups/{id}/hosts", h.listGroupHosts)
		pr.With(d.Auth.RequirePermission("Host.Edit")).Post("/groups/{id}/hosts/{hostId}", h.addGroupHost)
		pr.With(d.Auth.RequirePermission("Host.Edit")).Delete("/groups/{id}/hosts/{hostId}", h.removeGroupHost)

		// System settings
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/settings", h.listSettings)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/settings/menu", h.getMenu)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/settings/menu", h.putMenu)
		pr.With(d.Auth.RequirePermission("System.Configure")).Get("/settings/{key}", h.getSetting)
		pr.With(d.Auth.RequirePermission("System.Configure")).Put("/settings/{key}", h.setSetting)
	})
}

type handler struct{ d *app.Deps }

// actorSuper reports whether the caller is a super administrator.
func actorSuper(r *http.Request) bool {
	p := auth.MustPrincipal(r)
	return p != nil && p.IsSuperAdmin
}

// validEmail rejects an email that is empty-or-single-address-safe. It refuses
// the delimiters the notifier splits recipient lists on (comma/semicolon/space)
// and control characters, so a profile email can't smuggle in extra recipients
// or inject headers. Email is optional, so "" is allowed.
func validEmail(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 320 {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == ',' || r == ';' {
			return false
		}
	}
	at := strings.IndexByte(s, '@')
	return at > 0 && at < len(s)-1
}

// validUsername rejects control characters, whitespace, and shell/quote
// metacharacters in a username. The username is namespaced before it becomes a
// certificate principal (principals.User), so this is defense-in-depth: it keeps
// usernames out of audit/log injection and off any future path that might treat
// them literally. Kept permissive enough for real login names (letters, digits,
// and .  _  -  @  +).
func validUsername(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == '@' || r == '+':
		default:
			return false
		}
	}
	return true
}

// guardGrantable blocks a non-super-admin from granting a permission they do not
// themselves hold — otherwise a holder of Role.Edit could escalate by writing any
// permission into a role (and assigning it to themselves). Super admins pass, and
// Admin.All is covered because Principal.Has requires it explicitly. Returns true
// — and writes 403 — when the request must not proceed.
func (h *handler) guardGrantable(w http.ResponseWriter, r *http.Request, perms []string) bool {
	p := auth.MustPrincipal(r)
	if p == nil {
		httpx.WriteError(w, http.StatusForbidden, "authentication required")
		return true
	}
	for _, perm := range perms {
		if !p.Has(perm) {
			httpx.WriteError(w, http.StatusForbidden, "you cannot grant a permission you do not hold: "+perm)
			return true
		}
	}
	return false
}

// guardSuperTarget blocks a non-super-admin from mutating a super-administrator
// account (reset password/MFA, disable, delete). Returns true — and writes 403 —
// when the request must not proceed.
func (h *handler) guardSuperTarget(w http.ResponseWriter, r *http.Request, targetID uuid.UUID) bool {
	if actorSuper(r) {
		return false
	}
	if t, err := h.d.Store.GetUserByID(r.Context(), targetID); err == nil && t.IsSuperAdmin {
		httpx.WriteError(w, http.StatusForbidden, "only a super administrator may modify a super-administrator account")
		return true
	}
	return false
}

// superAdminRoleName is the seeded built-in role that mirrors real super-admin
// status (the users.is_super_admin column). Assigning/removing it goes through
// promote/demote so the role and the column cannot drift apart.
const superAdminRoleName = "Super Administrator"

// guardLastSuper refuses an operation that would leave the platform without any
// enabled super administrator: deleting, disabling, or demoting the last active
// one. Returns true — and writes 400 — when the request must not proceed.
func (h *handler) guardLastSuper(w http.ResponseWriter, r *http.Request, targetID uuid.UUID, verb string) bool {
	t, err := h.d.Store.GetUserByID(r.Context(), targetID)
	if err != nil || !t.IsSuperAdmin || t.IsDisabled {
		return false
	}
	if n, err := h.d.Store.CountActiveSuperAdmins(r.Context()); err == nil && n <= 1 {
		httpx.WriteError(w, http.StatusBadRequest,
			"cannot "+verb+" the last active super administrator — promote another account first")
		return true
	}
	return false
}

func (h *handler) audit(r *http.Request, action, targetKind, targetID string, detail map[string]any) {
	p := auth.MustPrincipal(r)
	var actorID *uuid.UUID
	var name string
	if p != nil {
		actorID = &p.UserID
		name = p.Username
	}
	_, _ = h.d.Store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: actorID, ActorName: name, Action: action,
		TargetKind: targetKind, TargetID: targetID, Detail: detail,
	})
}
