package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Common authentication errors surfaced to handlers.
var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrAccountDisabled    = errors.New("account is disabled")
	ErrAccountLocked      = errors.New("account is locked")
	ErrSessionInvalid     = errors.New("session invalid or expired")
	// Conditional-access denials (surfaced as 403 at login).
	ErrIPNotAllowed = errors.New("sign-in from your network is not permitted")
	ErrSessionLimit = errors.New("maximum concurrent sessions reached")
)

// PolicyDenied reports whether err is a conditional-access denial (IP allowlist
// or concurrent-session limit) — the login handlers surface these to the user
// as a 403 rather than a generic session error.
func PolicyDenied(err error) bool {
	return errors.Is(err, ErrIPNotAllowed) || errors.Is(err, ErrSessionLimit)
}

// SessionHook is invoked after a session is created (login) or destroyed
// (logout), letting the SSH identity layer mint/zeroize ephemeral credentials
// without auth importing that layer (avoids an import cycle).
type SessionHook func(ctx context.Context, userID, sessionID uuid.UUID, username string)

// Service holds auth dependencies and orchestrates login/session lifecycle.
type Service struct {
	store *store.Store
	cfg   *config.Config
	log   *slog.Logger

	onSessionCreated   SessionHook
	onSessionDestroyed SessionHook
	ensureCredential   SessionHook

	// WebAuthn relying-party instance (lazily initialized) + ceremony sessions.
	waOnce  sync.Once
	wa      *webauthn.WebAuthn
	waErr   error
	waStore waStore

	// tokenTouch throttles api_tokens.last_used_at writes: tokenID -> last write
	// (unix nanos), so a busy token isn't a DB write per request.
	tokenTouch sync.Map
}

// SetSessionHooks registers identity lifecycle callbacks.
func (s *Service) SetSessionHooks(created, destroyed SessionHook) {
	s.onSessionCreated = created
	s.onSessionDestroyed = destroyed
}

// SetEnsureCredential registers a callback invoked on each authenticated request
// to guarantee the session has a live ephemeral SSH credential, re-issuing one
// if it is missing (e.g. after a backend restart wiped the in-RAM vault).
func (s *Service) SetEnsureCredential(fn SessionHook) { s.ensureCredential = fn }

// NewService constructs the auth Service.
func NewService(st *store.Store, cfg *config.Config, log *slog.Logger) *Service {
	return &Service{store: st, cfg: cfg, log: log}
}

// Tokens bundles freshly issued credentials returned to the transport layer.
type Tokens struct {
	Access       string
	Refresh      string
	CSRF         string
	RefreshHash  string
	AccessExpiry time.Time
	Session      *models.Session
}

// Authenticate verifies credentials and returns the user on success, applying
// lockout policy. It does not create a session (the handler does, after MFA).
// dummyHashArgon2 / dummyHashPBKDF2 are fixed hashes with the SAME parameters real
// hashes use in each mode, so a dummy verify costs the same as a real one.
const (
	dummyHashArgon2 = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	dummyHashPBKDF2 = "$pbkdf2-sha256$i=600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// dummyVerify runs a password verify against a fixed dummy hash so that failed logins
// take the same time whether or not the account exists (anti-enumeration). It MUST use
// the same KDF real accounts use — otherwise, in FIPS mode (real accounts = PBKDF2), an
// Argon2id dummy would take measurably different time and reopen the enumeration oracle.
func dummyVerify(password string) {
	if passwordFIPS {
		_, _ = VerifyPassword(password, dummyHashPBKDF2)
		return
	}
	_, _ = VerifyPassword(password, dummyHashArgon2)
}

func (s *Service) Authenticate(ctx context.Context, username, password string) (*models.User, error) {
	u, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		dummyVerify(password)
		return nil, ErrInvalidCredentials
	}
	// Run the dummy verify on every pre-password early return so response time
	// doesn't reveal whether an account exists or its state. Unknown, disabled, and
	// external (SSO) accounts all return the same generic error to prevent user
	// enumeration; a locked account keeps its distinct message (the state is
	// self-inflicted and operationally useful to surface).
	if u.IsDisabled {
		dummyVerify(password)
		return nil, ErrInvalidCredentials
	}
	if u.AuthSource != "" && u.AuthSource != "local" {
		dummyVerify(password)
		return nil, ErrInvalidCredentials
	}
	if u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		dummyVerify(password)
		return nil, ErrAccountLocked
	}
	hash, err := s.store.GetPasswordHash(ctx, u.ID)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, hash)
	if err != nil || !ok {
		s.applyFailure(ctx, u.ID)
		return nil, ErrInvalidCredentials
	}
	// Verify-then-upgrade-on-login (FIPS M5): if the stored hash uses a non-active KDF
	// (an Argon2id hash under FIPS), transparently re-hash the just-verified plaintext
	// to the active algorithm and persist it. Best-effort — a failure here must never
	// block an otherwise-valid login; the next login simply retries.
	if PasswordNeedsRehash(hash) {
		if newHash, herr := HashPassword(password); herr == nil {
			if serr := s.store.SetPasswordHash(ctx, u.ID, newHash); serr != nil {
				s.log.Warn("rehash password on login", "user", u.Username, "err", serr)
			}
		}
	}
	return u, nil
}

func (s *Service) applyFailure(ctx context.Context, userID uuid.UUID) {
	max, lockMin := s.lockoutPolicy(ctx)
	if _, err := s.store.RecordLoginFailure(ctx, userID, max, time.Duration(lockMin)*time.Minute); err != nil {
		s.log.Warn("record login failure", "err", err)
	}
}

// PasswordPolicy returns the active password policy from the settings store,
// falling back to DefaultPolicy when unset. Read fresh on every call so changes
// in Settings take effect immediately (no restart).
func (s *Service) PasswordPolicy(ctx context.Context) PasswordPolicy {
	p := DefaultPolicy
	var raw json.RawMessage
	if err := s.store.Pool().QueryRow(ctx,
		`SELECT value FROM settings WHERE key='password_policy'`).Scan(&raw); err == nil {
		_ = json.Unmarshal(raw, &p) // overlays only the fields present in the setting
	}
	return p
}

func (s *Service) lockoutPolicy(ctx context.Context) (maxFailed, lockoutMinutes int) {
	maxFailed, lockoutMinutes = 5, 15
	var raw json.RawMessage
	if err := s.store.Pool().QueryRow(ctx,
		`SELECT value FROM settings WHERE key='lockout_policy'`).Scan(&raw); err == nil {
		var p struct {
			Max  int `json:"max_failed"`
			Lock int `json:"lockout_minutes"`
		}
		if json.Unmarshal(raw, &p) == nil {
			if p.Max > 0 {
				maxFailed = p.Max
			}
			if p.Lock > 0 {
				lockoutMinutes = p.Lock
			}
		}
	}
	return
}

// CreateSession issues a session plus access/refresh/CSRF tokens for a user.
// Conditional-access policy (IP allowlist + concurrent-session limit) is enforced
// here — the single choke point every login path (local, LDAP, OIDC, SAML) funnels
// through — so a denial cannot be bypassed via one particular IdP.
func (s *Service) CreateSession(ctx context.Context, u *models.User, ip, ua string, mfaPassed bool) (*Tokens, error) {
	if err := s.enforceSessionPolicy(ctx, u.ID, ip); err != nil {
		return nil, err
	}
	refresh, refreshHash, err := NewRefreshToken()
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(s.cfg.Live().RefreshTokenTTL)
	sess, err := s.store.CreateSession(ctx, u.ID, refreshHash, ip, ua, mfaPassed, expires)
	if err != nil {
		return nil, err
	}
	access, err := IssueAccessToken(s.cfg.JWTSecret, u.ID, sess.ID, u.Username, s.cfg.Live().AccessTokenTTL)
	if err != nil {
		return nil, err
	}
	csrf, err := NewCSRFToken()
	if err != nil {
		return nil, err
	}
	if err := s.store.RecordLoginSuccess(ctx, u.ID); err != nil {
		s.log.Warn("record login success", "err", err)
	}
	if s.onSessionCreated != nil {
		s.onSessionCreated(ctx, u.ID, sess.ID, u.Username)
	}
	return &Tokens{
		Access: access, Refresh: refresh, CSRF: csrf, RefreshHash: refreshHash,
		AccessExpiry: time.Now().Add(s.cfg.Live().AccessTokenTTL), Session: sess,
	}, nil
}

// enforceSessionPolicy applies the effective conditional-access policy (per-user
// override falling back to the global policy) for a login. It returns
// ErrIPNotAllowed / ErrSessionLimit on denial, nil otherwise. Any store error is
// treated as "no restriction from that dimension" so a transient DB hiccup can't
// lock every user out — the policy is a guardrail, not a second auth factor.
func (s *Service) enforceSessionPolicy(ctx context.Context, userID uuid.UUID, ip string) error {
	global := s.store.SessionPolicy(ctx)
	override, _ := s.store.GetUserSessionPolicy(ctx, userID)

	allow := global.IPAllowlist
	if override != nil && override.IPAllowlist != nil {
		allow = *override.IPAllowlist
	}
	if len(allow) > 0 && !IPAllowed(ip, allow) {
		return ErrIPNotAllowed
	}

	max := global.MaxConcurrentSessions
	if override != nil && override.MaxConcurrentSessions != nil {
		max = *override.MaxConcurrentSessions
	}
	if max > 0 {
		if n, err := s.store.CountActiveSessions(ctx, userID); err == nil && n >= max {
			return ErrSessionLimit
		}
	}
	return nil
}

// IPAllowed reports whether client IP `ip` is covered by any entry in the
// allowlist. Entries may be CIDRs (10.0.0.0/8) or bare IPs (matched exactly). An
// unparseable client IP is never allowed when a non-empty list is configured.
//
// Exported because admin/sessionpolicy.go carried a byte-identical copy under
// the name ipInAllowlist. Two implementations of one security check is one
// implementation more than can be kept correct: only this one had a test, so a
// fix to the tested copy would have left the untested one deciding whether a
// session is allowed from an address.
func IPAllowed(ip string, cidrs []string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if strings.Contains(c, "/") {
			if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(addr) {
				return true
			}
			continue
		}
		if p := net.ParseIP(c); p != nil && p.Equal(addr) {
			return true
		}
	}
	return false
}

// Refresh rotates a refresh token and issues a new access token. The old refresh
// token is invalidated (rotation) to detect token theft/replay.
func (s *Service) Refresh(ctx context.Context, sessionID uuid.UUID, presentedRefresh string) (*Tokens, error) {
	sess, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	if sess.RevokedAt != nil || sess.ExpiresAt.Before(time.Now()) {
		return nil, ErrSessionInvalid
	}
	storedHash, err := s.store.GetSessionRefreshHash(ctx, sessionID)
	if err != nil || storedHash != HashToken(presentedRefresh) {
		// Possible replay of a rotated token: revoke the session defensively.
		//
		// Already-revoked is the common case here (that is often WHY the refresh
		// hash no longer matches), so a missing row is expected. Any other error
		// means the defensive revoke did not happen and is worth a log line
		// rather than silence.
		if err := s.store.RevokeSession(ctx, sessionID); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("could not revoke a session on suspected refresh replay",
				"session", sessionID, "err", err)
		}
		return nil, ErrSessionInvalid
	}
	u, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil || u.IsDisabled {
		return nil, ErrSessionInvalid
	}
	newRefresh, newHash, err := NewRefreshToken()
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(s.cfg.Live().RefreshTokenTTL)
	if err := s.store.RotateRefresh(ctx, sessionID, newHash, expires); err != nil {
		return nil, err
	}
	access, err := IssueAccessToken(s.cfg.JWTSecret, u.ID, sessionID, u.Username, s.cfg.Live().AccessTokenTTL)
	if err != nil {
		return nil, err
	}
	// Propagated, not discarded: a crypto/rand failure here produced an EMPTY token
	// that was then set as the prov_csrf cookie, so the double-submit check would
	// compare "" against "" and pass for anyone. CreateSession already treats this as
	// fatal; refresh has to as well.
	csrf, err := NewCSRFToken()
	if err != nil {
		return nil, fmt.Errorf("generate CSRF token: %w", err)
	}
	return &Tokens{
		Access: access, Refresh: newRefresh, CSRF: csrf, RefreshHash: newHash,
		AccessExpiry: time.Now().Add(s.cfg.Live().AccessTokenTTL), Session: sess,
	}, nil
}

// Logout revokes a session and triggers ephemeral credential destruction.
func (s *Service) Logout(ctx context.Context, sessionID uuid.UUID) error {
	return s.endSession(ctx, sessionID)
}

// endSession revokes a session AND destroys its in-RAM private key and revokes
// its certificates (KRL). Used by logout, idle/absolute timeout, and account
// disable/delete so credentials never outlive the session.
func (s *Service) endSession(ctx context.Context, sessionID uuid.UUID) error {
	if s.onSessionDestroyed != nil {
		s.onSessionDestroyed(ctx, uuid.Nil, sessionID, "")
	}
	// Already revoked is the expected outcome here, not a failure: this runs on
	// logout, on idle and absolute timeout, and on account disable, so the same
	// session is legitimately ended twice (a timeout fires, then the user clicks
	// log out). Tolerated EXPLICITLY rather than by the store staying silent, so
	// that a caller who does care -- an operator revoking one named session --
	// still learns that it matched nothing.
	if err := s.store.RevokeSession(ctx, sessionID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// DestroySession ends ONE session: zeroizes its private key, revokes its
// certificates, closes any live terminal or SFTP channel on it, and marks the
// row revoked.
//
// Exported so an operator can cut off a single sign-in rather than all of a
// user's. The distinction matters for the case this exists for -- a laptop left
// logged in somewhere, or one suspicious session among several -- where ending
// every session is a blunter answer than the situation calls for.
//
// It has to be this and not store.RevokeSession. That marks the row and nothing
// else: the terminal stays open, the certificate stays valid until it expires,
// and the key stays in memory. An operator who clicked "terminate" would be told
// it worked while the session they were worried about carried on.
func (s *Service) DestroySession(ctx context.Context, sessionID uuid.UUID) error {
	return s.endSession(ctx, sessionID)
}

// DestroyUserSessions ends every active session for a user — zeroizing each
// session's private key and revoking its certificates. Call before disabling or
// deleting an account so the user's credentials are immediately useless.
func (s *Service) DestroyUserSessions(ctx context.Context, userID uuid.UUID) {
	s.destroyUserSessions(ctx, userID, uuid.Nil)
}

// DestroyUserSessionsExcept ends all of a user's sessions except one (typically
// the caller's own), used on a self-service password change so the user stays
// logged in on the current device while every other session is invalidated.
func (s *Service) DestroyUserSessionsExcept(ctx context.Context, userID, keep uuid.UUID) {
	s.destroyUserSessions(ctx, userID, keep)
}

func (s *Service) destroyUserSessions(ctx context.Context, userID, keep uuid.UUID) {
	sessions, err := s.store.ListUserSessions(ctx, userID)
	if err != nil {
		s.log.Warn("destroy user sessions: list", "err", err)
		return
	}
	for _, sess := range sessions {
		if keep != uuid.Nil && sess.ID == keep {
			continue
		}
		_ = s.endSession(ctx, sess.ID)
	}
}

// ReapStaleSessions ends sessions that have gone idle past SessionIdleTTL or
// exceeded SessionAbsoluteTTL, applying the SAME bounds as loadPrincipal. Unlike
// the lazy per-request check, this runs from a background loop so a live but
// idle terminal/SFTP connection — which issues no further HTTP requests — is
// still force-closed (via endSession → onSessionDestroyed → Live.Close) once it
// goes idle. Returns the number of sessions ended.
func (s *Service) ReapStaleSessions(ctx context.Context) int {
	if s.cfg.Live().SessionIdleTTL <= 0 && s.cfg.Live().SessionAbsoluteTTL <= 0 {
		return 0
	}
	stale, err := s.store.ListStaleSessions(ctx, s.cfg.Live().SessionIdleTTL, s.cfg.Live().SessionAbsoluteTTL)
	if err != nil {
		s.log.Warn("reap stale sessions: list", "err", err)
		return 0
	}
	for _, sess := range stale {
		if err := s.endSession(ctx, sess.ID); err != nil {
			s.log.Warn("reap stale sessions: end", "session", sess.ID, "err", err)
		}
	}
	if len(stale) > 0 {
		s.log.Info("reaped stale sessions", "count", len(stale))
	}
	return len(stale)
}

// loadPrincipal builds a Principal from a validated session, resolving permissions.
// authenticateAPIToken resolves a service-account API token to a Principal. The
// token authenticates AS the service account (its user id), so host access and
// audit attribution flow through the existing user machinery. Tokens are never
// implicitly super-admin — broad access must be granted via an assigned role.
func (s *Service) authenticateAPIToken(ctx context.Context, tokenStr string) (*Principal, error) {
	rec, err := s.store.GetAPITokenByHash(ctx, HashToken(tokenStr))
	if err != nil {
		return nil, ErrSessionInvalid
	}
	if rec.RevokedAt != nil || rec.Disabled ||
		(rec.ExpiresAt != nil && !rec.ExpiresAt.After(time.Now())) {
		return nil, ErrSessionInvalid
	}
	perms, err := s.store.UserPermissions(ctx, rec.ServiceAccountID)
	if err != nil {
		return nil, err
	}
	s.touchToken(ctx, rec.TokenID)
	return &Principal{
		UserID:       rec.ServiceAccountID,
		SessionID:    uuid.Nil, // no browser session: token auth can't open terminals/SFTP (those need session SSH creds)
		Username:     rec.Username,
		IsSuperAdmin: false,
		Permissions:  perms,
		TenantID:     rec.TenantID,
		// Carried so the middleware can confine a scoped token to the job it was
		// minted for. A token owned by a PERSON has that person's whole permission
		// set behind it with no MFA and no session, so the scope is the only thing
		// standing between "kubectl works" and "this file is the account".
		TokenScope: rec.Scope,
	}, nil
}

// touchToken records a token's use at most once per minute to avoid a DB write
// on every request.
func (s *Service) touchToken(ctx context.Context, id uuid.UUID) {
	const interval = int64(time.Minute)
	now := time.Now().UnixNano()
	if v, ok := s.tokenTouch.Load(id); ok && now-v.(int64) < interval {
		return
	}
	s.tokenTouch.Store(id, now)
	_ = s.store.TouchAPIToken(ctx, id)
}

func (s *Service) loadPrincipal(ctx context.Context, claims *Claims) (*Principal, error) {
	sess, err := s.store.GetSession(ctx, claims.SessionID)
	if err != nil || sess.RevokedAt != nil || sess.ExpiresAt.Before(time.Now()) {
		return nil, ErrSessionInvalid
	}
	// End the session — AND destroy its ephemeral SSH credentials — when it goes
	// idle, or when it exceeds the absolute maximum lifetime (a hard cap that
	// rolling token refresh cannot extend).
	if s.cfg.Live().SessionIdleTTL > 0 && time.Since(sess.LastSeenAt) > s.cfg.Live().SessionIdleTTL {
		if err := s.endSession(ctx, sess.ID); err != nil {
			s.log.Warn("end idle session", "session", sess.ID, "err", err)
		}
		return nil, ErrSessionInvalid
	}
	if s.cfg.Live().SessionAbsoluteTTL > 0 && time.Since(sess.CreatedAt) > s.cfg.Live().SessionAbsoluteTTL {
		if err := s.endSession(ctx, sess.ID); err != nil {
			s.log.Warn("end session past absolute TTL", "session", sess.ID, "err", err)
		}
		return nil, ErrSessionInvalid
	}
	u, err := s.store.GetUserByID(ctx, claims.UserID)
	if err != nil || u.IsDisabled {
		// Disabled/removed account: tear down credentials too.
		if derr := s.endSession(ctx, sess.ID); derr != nil {
			s.log.Warn("end session for disabled account", "session", sess.ID, "err", derr)
		}
		return nil, ErrSessionInvalid
	}
	perms, err := s.store.UserPermissions(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	_ = s.store.TouchSession(ctx, sess.ID)
	// Guarantee the session has a live ephemeral SSH credential (re-issued if the
	// in-RAM vault was cleared by a restart), so SSH/SFTP keep working.
	if s.ensureCredential != nil {
		s.ensureCredential(ctx, u.ID, sess.ID, u.Username)
	}
	return &Principal{
		UserID: u.ID, SessionID: sess.ID, Username: u.Username,
		IsSuperAdmin: u.IsSuperAdmin, Permissions: perms,
		MustChangePw: u.MustChangePw, TenantID: u.TenantID,
	}, nil
}
