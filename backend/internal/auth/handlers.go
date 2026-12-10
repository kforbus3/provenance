package auth

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Handler exposes auth HTTP endpoints.
type Handler struct{ svc *Service }

// NewHandler builds the auth Handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Mount attaches auth routes under the given router.
func (h *Handler) Mount(r chi.Router) {
	// Pre-authentication endpoints look up (or provision) accounts across tenants
	// before the caller's tenant is known, so they run with RLS bypassed.
	r.Group(func(gr chi.Router) {
		gr.Use(TenantBypass)
		gr.Post("/auth/login", h.login)
		gr.Post("/auth/refresh", h.refresh)
		gr.Post("/auth/mfa/verify", h.mfaVerify) // login step 2 (uses challenge token)
		// Forced MFA enrollment (gated by the login setup token, not a session).
		gr.Post("/auth/mfa/setup/begin", h.mfaSetupBegin)
		gr.Post("/auth/mfa/setup/confirm", h.mfaSetupConfirm)
		// OIDC SSO (public: browser redirects + the login-page status probe).
		gr.Get("/auth/oidc/status", h.oidcStatus)
		gr.Get("/auth/oidc/login", h.oidcLogin)
		gr.Get("/auth/oidc/callback", h.oidcCallback)
		// RP-initiated logout: clears the Provenance session and, when the IdP advertises
		// an end_session_endpoint, bounces the browser through it.
		gr.Get("/auth/oidc/logout", h.oidcLogout)
		// SAML SSO (public: SP-initiated redirect, IdP-initiated ACS POST, SP metadata,
		// and the login-page status probe). The ACS handles both flows.
		gr.Get("/auth/saml/status", h.samlStatus)
		gr.Get("/auth/saml/login", h.samlLogin)
		gr.Post("/auth/saml/acs", h.samlACS)
		gr.Get("/auth/saml/metadata", h.samlMetadata)
		// SP-initiated Single Logout: ends the local session and (when an SP key +
		// IdP SLO endpoint are configured) redirects through the IdP's SLO service.
		gr.Get("/auth/saml/logout", h.samlLogout)
		// SP SLO service: receives the IdP's LogoutResponse (redirect binding) and
		// IdP-initiated LogoutRequests (redirect or POST binding).
		gr.Get("/auth/saml/slo", h.samlSLO)
		gr.Post("/auth/saml/slo", h.samlSLO)
	})
	r.Group(func(pr chi.Router) {
		pr.Use(h.svc.RequireAuth)
		pr.Post("/auth/logout", h.logout)
		pr.Get("/auth/me", h.me)
		pr.Post("/auth/change-password", h.changePassword)
		pr.Get("/auth/mfa", h.mfaList)
		pr.Post("/auth/mfa/totp/enroll", h.mfaEnroll)
		pr.Post("/auth/mfa/totp/confirm", h.mfaConfirm)
		pr.Get("/auth/mfa/recovery-codes", h.mfaRecoveryStatus)
		pr.Post("/auth/mfa/recovery-codes", h.mfaRecoveryGenerate)
		pr.Delete("/auth/mfa/{id}", h.mfaDelete)
		// OIDC SSO admin config.
		pr.With(h.svc.RequirePermission("System.Configure")).Get("/auth/oidc/config", h.oidcConfigGet)
		pr.With(h.svc.RequirePermission("System.Configure")).Put("/auth/oidc/config", h.oidcConfigPut)
		pr.With(h.svc.RequirePermission("System.Configure")).Get("/auth/ldap/config", h.ldapConfigGet)
		pr.With(h.svc.RequirePermission("System.Configure")).Put("/auth/ldap/config", h.ldapConfigPut)
		pr.With(h.svc.RequirePermission("System.Configure")).Get("/auth/saml/config", h.samlConfigGet)
		pr.With(h.svc.RequirePermission("System.Configure")).Put("/auth/saml/config", h.samlConfigPut)
	})
	h.mountWebAuthn(r)
}

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ip, ua := clientMeta(r)
	u, err := h.svc.Authenticate(r.Context(), req.Username, req.Password)
	// Fall back to LDAP/AD when local auth fails and a directory is configured.
	if err != nil && h.svc.ldapEnabled(r.Context()) {
		if lu, lerr := h.svc.authenticateLDAP(r.Context(), req.Username, req.Password); lerr == nil {
			u, err = lu, nil
		}
	}
	if err != nil {
		_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
			Username: req.Username, Event: "login_failure", IP: ip, UserAgent: ua,
			Detail: map[string]any{"reason": err.Error()},
		})
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	// If the account has a confirmed second factor, require it before issuing a
	// session: return a short-lived challenge the client exchanges at /auth/mfa/verify.
	if hasMFA, _ := h.svc.store.HasConfirmedMFA(r.Context(), u.ID); hasMFA {
		challenge, cerr := h.svc.IssueMFAChallenge(u.ID)
		if cerr != nil {
			writeError(w, http.StatusInternalServerError, "could not start mfa")
			return
		}
		_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
			UserID: &u.ID, Username: u.Username, Event: "mfa_challenge", IP: ip, UserAgent: ua,
		})
		writeJSON(w, http.StatusOK, map[string]any{"mfaRequired": true, "challenge": challenge})
		return
	}
	// No confirmed factor. If MFA is mandatory for this user (per-user flag or the
	// global require_mfa setting), do NOT issue a session — return a setup token
	// that authorizes one-time enrollment, which then completes login.
	if h.svc.MFARequiredFor(r.Context(), u) {
		setup, serr := h.svc.IssueMFASetupToken(u.ID)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "could not start mfa enrollment")
			return
		}
		_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
			UserID: &u.ID, Username: u.Username, Event: "mfa_enrollment_required", IP: ip, UserAgent: ua,
		})
		writeJSON(w, http.StatusOK, map[string]any{"mfaEnrollmentRequired": true, "setupToken": setup})
		return
	}
	h.completeLogin(w, r, u, ip, ua)
}

// mfaSetupBegin starts forced MFA enrollment for a user who must have a second
// factor but has none. It is gated by the setup token from login (not a
// session) and returns a fresh TOTP secret + otpauth URL to confirm.
func (h *Handler) mfaSetupBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken string `json:"setupToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userID, err := h.svc.ParseMFASetupToken(req.SetupToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "enrollment session expired; sign in again")
		return
	}
	u, err := h.svc.store.GetUserByID(r.Context(), userID)
	if err != nil || u.IsDisabled {
		writeError(w, http.StatusUnauthorized, "account unavailable")
		return
	}
	secret, url, err := GenerateTOTP("Provenance", u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate secret")
		return
	}
	enc, err := h.svc.EncryptSecret(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not protect secret")
		return
	}
	if _, err := h.svc.store.CreateTOTPPending(r.Context(), userID, "Authenticator app", enc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not store method")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauthUrl": url})
}

// mfaSetupConfirm verifies the enrollment code, marks the factor confirmed, and
// completes login (issuing a session). Gated by the login setup token.
func (h *Handler) mfaSetupConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken string `json:"setupToken"`
		Code       string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userID, err := h.svc.ParseMFASetupToken(req.SetupToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "enrollment session expired; sign in again")
		return
	}
	enc, id, err := h.svc.store.PendingTOTPSecret(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "no pending enrollment; start again")
		return
	}
	secret, err := h.svc.DecryptSecret(enc)
	if err != nil || !ValidateTOTP(secret, req.Code) {
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return
	}
	if err := h.svc.store.ConfirmMFA(r.Context(), userID, id); err != nil {
		writeError(w, http.StatusInternalServerError, "could not confirm")
		return
	}
	u, err := h.svc.store.GetUserByID(r.Context(), userID)
	if err != nil || u.IsDisabled {
		writeError(w, http.StatusUnauthorized, "account unavailable")
		return
	}
	ip, ua := clientMeta(r)
	_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &userID, ActorName: u.Username, Action: "auth.mfa_enroll", TargetKind: "user",
		TargetID: userID.String(), Detail: map[string]any{"kind": "totp", "forced": true},
	})
	h.completeLogin(w, r, u, ip, ua)
}

// completeLogin issues a session + tokens and writes the login response. Shared
// by the password-only path and the post-MFA path.
func (h *Handler) completeLogin(w http.ResponseWriter, r *http.Request, u *models.User, ip, ua string) {
	// End the session this browser is replacing, if it is holding one. Before
	// creating the new one, so a concurrent-session limit counts the seat being
	// vacated rather than refusing the login that vacates it.
	h.svc.RevokeSupersededSession(r.Context(), r, u.ID)

	tokens, err := h.svc.CreateSession(r.Context(), u, ip, ua, true)
	if err != nil {
		if PolicyDenied(err) {
			_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
				UserID: &u.ID, Username: u.Username, Event: "login_blocked", IP: ip, UserAgent: ua,
			})
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
		UserID: &u.ID, Username: u.Username, Event: "login_success", IP: ip, UserAgent: ua,
	})
	_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &u.ID, ActorName: u.Username, Action: "auth.login", IP: ip,
	})
	h.setAuthCookies(w, tokens)
	u.Roles, _ = h.svc.store.UserRoleNames(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"accessToken":        tokens.Access,
		"accessExpiresAt":    tokens.AccessExpiry,
		"csrfToken":          tokens.CSRF,
		"user":               u,
		"mustChangePassword": u.MustChangePw,
	})
}

// mfaVerify is login step 2: validate the TOTP code against the challenge.
func (h *Handler) mfaVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userID, err := h.svc.ParseMFAChallenge(req.Challenge)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "mfa challenge expired; sign in again")
		return
	}
	// Enforce the account lockout on the MFA step too, so failed codes can't be
	// brute-forced against a still-valid challenge after the account is locked.
	u, err := h.svc.store.GetUserByID(r.Context(), userID)
	if err != nil || u.IsDisabled {
		writeError(w, http.StatusUnauthorized, "account unavailable")
		return
	}
	if u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		writeError(w, http.StatusUnauthorized, "account is locked")
		return
	}
	secrets, err := h.svc.store.ConfirmedTOTPSecrets(r.Context(), userID)
	ok := err == nil && h.svc.VerifyUserTOTPNoReplay(r.Context(), userID, secrets, req.Code)
	if !ok {
		// Fall back to a one-time recovery code (lost-authenticator path).
		ok = h.svc.ConsumeRecoveryCode(r.Context(), userID, req.Code)
	}
	if !ok {
		// Count MFA failures toward the same lockout policy as password failures.
		h.svc.applyFailure(r.Context(), userID)
		ip, ua := clientMeta(r)
		_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
			UserID: &userID, Event: "mfa_failure", IP: ip, UserAgent: ua,
		})
		writeError(w, http.StatusUnauthorized, "invalid verification code")
		return
	}
	ip, ua := clientMeta(r)
	h.completeLogin(w, r, u, ip, ua)
}

// mfaRecoveryStatus reports how many unused recovery codes the caller has.
func (h *Handler) mfaRecoveryStatus(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	n, err := h.svc.store.RemainingRecoveryCodes(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load recovery codes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remaining": n})
}

// mfaRecoveryGenerate issues a fresh set of one-time recovery codes (invalidating
// any previous set), returned once. Only meaningful with a confirmed second
// factor, so it is refused otherwise.
func (h *Handler) mfaRecoveryGenerate(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	has, err := h.svc.store.HasConfirmedMFA(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not check MFA status")
		return
	}
	if !has {
		writeError(w, http.StatusBadRequest, "enroll a second factor before generating recovery codes")
		return
	}
	codes, err := h.svc.GenerateRecoveryCodes(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate recovery codes")
		return
	}
	ip, ua := clientMeta(r)
	_ = h.svc.store.RecordAuthEvent(r.Context(), models.AuthEvent{
		UserID: &p.UserID, Username: p.Username, Event: "mfa_recovery_generated", IP: ip, UserAgent: ua,
	})
	writeJSON(w, http.StatusOK, map[string]any{"codes": codes})
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	rc, err := r.Cookie(RefreshCookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "no refresh token")
		return
	}
	// The session id is conveyed via a companion cookie set at login.
	sc, err := r.Cookie("prov_sid")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "no session")
		return
	}
	sid, err := uuid.Parse(sc.Value)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "bad session")
		return
	}
	tokens, err := h.svc.Refresh(r.Context(), sid, rc.Value)
	if err != nil {
		h.clearAuthCookies(w)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	h.setAuthCookies(w, tokens)
	writeJSON(w, http.StatusOK, map[string]any{
		"accessToken":     tokens.Access,
		"accessExpiresAt": tokens.AccessExpiry,
		"csrfToken":       tokens.CSRF,
	})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	if p != nil {
		_ = h.svc.Logout(r.Context(), p.SessionID)
		// Tokens Provenance minted to drive a UI on this user's behalf die with
		// the session that caused them. The embedded Kubernetes console is one:
		// it runs as a scoped token held in a browser cookie, and left alive it
		// would give whoever sits down at this browser next working cluster
		// access long after the session they inherited it from ended.
		//
		// Best effort, and after Logout: failing to retire a token must not
		// leave the caller signed in.
		// Both consoles. Each has its own name prefix so a token list reads
		// truthfully, which means signing out has to ask for both -- a single
		// prefix check here would leave the other console's cookie working for
		// whoever sits down at this browser next.
		consoles := 0
		for _, prefix := range []string{
			models.ConsoleTokenNamePrefix,
			models.LogConsoleTokenNamePrefix,
		} {
			n, err := h.svc.store.RevokeAPITokensByNamePrefix(r.Context(), p.UserID, prefix)
			if err != nil {
				continue
			}
			consoles += n
		}
		detail := map[string]any{}
		if consoles > 0 {
			detail["consoleTokensRevoked"] = consoles
		}
		_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
			ActorID: &p.UserID, ActorName: p.Username, Action: "auth.logout", Detail: detail,
		})
	}
	h.clearAuthCookies(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	u, err := h.svc.store.GetUserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	u.Roles, _ = h.svc.store.UserRoleNames(r.Context(), u.ID)
	u.Groups, _ = h.svc.store.UserGroupNames(r.Context(), u.ID)
	perms := make([]string, 0, len(p.Permissions))
	for k := range p.Permissions {
		perms = append(perms, k)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": u, "permissions": perms, "isSuperAdmin": u.IsSuperAdmin,
		// Multi-tenancy: whether the mode is on, and whether this caller is a provider
		// admin (may manage tenants + switch tenant context). The frontend uses these to
		// show the Tenants console + the tenant switcher.
		"multiTenancy":    h.svc.cfg.MultiTenancy,
		"isProviderAdmin": p.IsProviderAdmin(),
		"tenantId":        p.TenantID,
		// Which optional subsystems this deployment actually has. The sidebar hides the
		// entries that cannot work, because a permanent link to a page whose only
		// content explains that nobody deployed the thing is clutter with a permission
		// check on it.
		//
		// Only DEPLOYMENT-level absence belongs here. "Configured but empty" is not the
		// same as "not available": hiding Databases because none are registered would
		// remove the only route to registering the first one.
		"features": map[string]bool{
			// Imaging needs the builder-runner sidecar (the imaging compose profile).
			// Without it there is nothing that can build an image or serve PXE.
			"imaging": h.svc.cfg.BuilderRunnerURL != "",
			// The Logs page searches an Aldgate collector. config.go already says
			// "Empty disables the Logs page"; this is what makes that true in the UI.
			"logs": h.svc.cfg.Live().AldgateURL != "",
		},
	})
}

type changePwReq struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	var req changePwReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	hash, err := h.svc.store.GetPasswordHash(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if ok, _ := VerifyPassword(req.CurrentPassword, hash); !ok {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if err := h.svc.PasswordPolicy(r.Context()).Validate(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hash failed")
		return
	}
	if err := h.svc.store.SetPasswordHash(r.Context(), p.UserID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "update failed")
		return
	}
	// Invalidate every other session for this user (a changed password should not
	// leave a previously-stolen token valid), keeping the caller's current session.
	h.svc.DestroyUserSessionsExcept(r.Context(), p.UserID, p.SessionID)
	_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "auth.password_change",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
}

// mfaList returns the caller's registered factors.
func (h *Handler) mfaList(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	methods, err := h.svc.store.ListMFA(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list mfa")
		return
	}
	if methods == nil {
		methods = []store.MFAMethod{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"methods": methods})
}

// mfaEnroll generates a new TOTP secret and stores it as pending (unconfirmed).
func (h *Handler) mfaEnroll(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	secret, url, err := GenerateTOTP("Provenance", p.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate secret")
		return
	}
	enc, err := h.svc.EncryptSecret(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not protect secret")
		return
	}
	if _, err := h.svc.store.CreateTOTPPending(r.Context(), p.UserID, "Authenticator app", enc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not store method")
		return
	}
	// The plaintext secret + otpauth URL are returned ONCE so the user can scan
	// the QR / record the key; they are not retrievable afterward.
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauthUrl": url})
}

// mfaConfirm validates a code against the pending secret and activates the factor.
func (h *Handler) mfaConfirm(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	enc, id, err := h.svc.store.PendingTOTPSecret(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "no pending enrollment; start again")
		return
	}
	secret, err := h.svc.DecryptSecret(enc)
	if err != nil || !ValidateTOTP(secret, req.Code) {
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return
	}
	if err := h.svc.store.ConfirmMFA(r.Context(), p.UserID, id); err != nil {
		writeError(w, http.StatusInternalServerError, "could not confirm")
		return
	}
	_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "auth.mfa_enroll", TargetKind: "user",
		TargetID: p.UserID.String(), Detail: map[string]any{"kind": "totp"},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "confirmed"})
}

// mfaDelete removes one of the caller's factors.
func (h *Handler) mfaDelete(w http.ResponseWriter, r *http.Request) {
	p := MustPrincipal(r)
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := h.svc.store.DeleteMFA(r.Context(), p.UserID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no such factor on this account; nothing was removed")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not remove")
		return
	}
	_, _ = h.svc.store.AppendAudit(r.Context(), models.AuditEvent{
		ActorID: &p.UserID, ActorName: p.Username, Action: "auth.mfa_remove", TargetKind: "user",
		TargetID: p.UserID.String(),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// --- cookie + helper plumbing ---

func (h *Handler) setAuthCookies(w http.ResponseWriter, t *Tokens) {
	secure := h.svc.cfg.CookieSecure
	domain := h.svc.cfg.CookieDomain
	//nolint:gosec // Secure is deployment-controlled (cfg.CookieSecure); disabled only for local HTTP dev. HttpOnly+SameSiteStrict are set.
	http.SetCookie(w, &http.Cookie{
		Name: RefreshCookie, Value: t.Refresh, Path: "/api/v1/auth", Domain: domain,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
		Expires: time.Now().Add(h.svc.cfg.Live().RefreshTokenTTL),
	})
	//nolint:gosec // Secure is deployment-controlled (cfg.CookieSecure); disabled only for local HTTP dev. HttpOnly+SameSiteStrict are set.
	http.SetCookie(w, &http.Cookie{
		Name: "prov_sid", Value: t.Session.ID.String(), Path: "/api/v1/auth", Domain: domain,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
		Expires: time.Now().Add(h.svc.cfg.Live().RefreshTokenTTL),
	})
	// CSRF cookie is readable by JS (double-submit), so HttpOnly is false.
	//nolint:gosec // CSRF double-submit token is intentionally JS-readable (HttpOnly=false); Secure+SameSiteStrict still enforced.
	http.SetCookie(w, &http.Cookie{
		Name: CSRFCookie, Value: t.CSRF, Path: "/", Domain: domain,
		HttpOnly: false, Secure: secure, SameSite: http.SameSiteStrictMode,
		Expires: time.Now().Add(h.svc.cfg.Live().RefreshTokenTTL),
	})
}

func (h *Handler) clearAuthCookies(w http.ResponseWriter) {
	secure := h.svc.cfg.CookieSecure
	domain := h.svc.cfg.CookieDomain
	for _, c := range []struct{ name, path string }{
		{RefreshCookie, "/api/v1/auth"}, {"prov_sid", "/api/v1/auth"}, {CSRFCookie, "/"},
	} {
		//nolint:gosec // Secure is deployment-controlled (cfg.CookieSecure); this is a deletion cookie (MaxAge<0) carrying matching flags.
		http.SetCookie(w, &http.Cookie{
			Name: c.name, Value: "", Path: c.path, Domain: domain, MaxAge: -1,
			HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
		})
	}
}

func clientMeta(r *http.Request) (ip, ua string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host, r.UserAgent()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
