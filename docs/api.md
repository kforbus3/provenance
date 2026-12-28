# Provenance — REST API Reference

All application endpoints are served under the versioned prefix **`/api/v1`**.
Operational endpoints (`/health`, `/ready`, `/version`, `/metrics`) are served at
the root.

## Conventions

- **Format:** request and response bodies are JSON (`Content-Type: application/json`).
- **Authentication:** authenticated endpoints require a bearer access token:
  `Authorization: Bearer <accessToken>`. The token is obtained from
  `POST /api/v1/auth/login` and refreshed via `POST /api/v1/auth/refresh`.
- **Service-account tokens:** a `flt_`-prefixed bearer
  (`Authorization: Bearer flt_...`) authenticates the REST API as a service
  account. `RequireAuth` routes any `flt_`-prefixed bearer to token auth (JWT
  session tokens are unaffected); the token carries its service account's roles
  and group access and is never implicitly super-admin. Tokens are for automation
  over the REST API only — they cannot open the terminal/SFTP WebSocket, which
  needs a session-bound SSH credential. See [Service accounts](#service-accounts).
- **Authorization:** authorization is enforced server-side. Each route below
  lists its **Required permission**. The holder of `Admin.All` (Super
  Administrator) passes every permission check. Missing permission → `403`.
- **CSRF:** cookie-authenticated, state-changing calls (`refresh`, `logout`)
  require the double-submit header `X-CSRF-Token: <csrfToken>` matching the
  `prov_csrf` cookie.
- **Errors:** failures return `{"error": "<message>"}` with an appropriate HTTP
  status (`400`, `401`, `403`, `404`, `409`, `500`).
- **Pagination:** list endpoints accept `?limit=&offset=` query parameters.
- **Compatibility:** from 1.0 onward, what `v1` guarantees — and what may change
  without a major release — is set out in
  [Compatibility, versioning and support](compatibility.md). In short: paths,
  methods, permissions and response shapes are stable; fields are added, never
  removed or retyped; a client that ignores unknown fields keeps working.

> Note on mounting: every module is wired in `registerRoutes` (`server.go`).
> `bootstrap`, `auth`, `hosts`, and `certificates` are mounted there directly; the
> `terminal`, `enrollment`, `ws`, `sftp`, `scan`, `assistant`, `playbook`,
> `notify`, `scheduler`, `backup`, `admin`, `auditapi`, `sessionsapi`,
> `approvals`, and `system` modules each expose a `Mount` function that attaches
> at the same `/api/v1` seam. Paths and permissions below are taken directly from
> each module's `Mount`.

---

## Operational (unauthenticated)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness. `{"status":"ok"}` |
| GET | `/ready` | Readiness; pings the DB. `200 {"status":"ready"}` or `503 {"status":"db_unavailable"}` |
| GET | `/version` | `{"version":"<build>","environment":"production","appName":"Provenance"}` |
| GET | `/metrics` | Prometheus metrics (text exposition format) |
| GET | `/api/v1/ping` | `{"pong":"ok"}` |

---

## Bootstrap

First-run wizard. Intentionally unauthenticated — self-gated on the absence of
any user account and on `PROV_ALLOW_BOOTSTRAP`.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/bootstrap/status` | none |
| POST | `/api/v1/bootstrap/init` | none (only works while zero users exist) |

**`GET /bootstrap/status`** → `{"bootstrapAvailable": true}`

**`POST /bootstrap/init`**
```json
{ "username": "admin", "email": "admin@example.com",
  "displayName": "Site Admin", "password": "correct horse battery staple 9!" }
```
→ `201 Created`
```json
{ "status": "bootstrapped",
  "user": { "id": "…", "username": "admin", "isSuperAdmin": true } }
```
Returns `409` once any user exists, `400` on weak password.

---

## Auth

| Method | Path | Required permission |
|--------|------|---------------------|
| POST | `/api/v1/auth/login` | none |
| POST | `/api/v1/auth/refresh` | none (uses refresh cookie) |
| POST | `/api/v1/auth/mfa/verify` | none (uses challenge) |
| POST | `/api/v1/auth/mfa/setup/begin` | none (uses setup token) |
| POST | `/api/v1/auth/mfa/setup/confirm` | none (uses setup token) |
| POST | `/api/v1/auth/logout` | authenticated |
| GET | `/api/v1/auth/me` | authenticated |
| POST | `/api/v1/auth/change-password` | authenticated |
| GET/POST | `/api/v1/auth/mfa[/totp/...]` | authenticated |
| GET | `/api/v1/auth/mfa/recovery-codes` | authenticated |
| POST | `/api/v1/auth/mfa/recovery-codes` | authenticated |
| GET | `/api/v1/auth/oidc/status` | none (login-page probe) |
| GET | `/api/v1/auth/oidc/login` | none (redirects to the IdP) |
| GET | `/api/v1/auth/oidc/callback` | none (completes the auth-code flow) |
| GET | `/api/v1/auth/oidc/config` | `System.Configure` |
| PUT | `/api/v1/auth/oidc/config` | `System.Configure` |
| GET | `/api/v1/auth/ldap/config` | `System.Configure` |
| PUT | `/api/v1/auth/ldap/config` | `System.Configure` |

**`POST /auth/login`**
```json
{ "username": "admin", "password": "…" }
```
→ `200 OK` (also sets `prov_refresh`, `prov_sid`, `prov_csrf` cookies)
```json
{ "accessToken": "eyJ…", "accessExpiresAt": "2026-06-26T12:15:00Z",
  "csrfToken": "…", "user": { "id": "…", "username": "admin", "roles": ["Super Administrator"] },
  "mustChangePassword": false }
```

If the account has a confirmed factor, login returns `{ "mfaRequired": true,
"challenge": "…" }` — exchange it at `POST /auth/mfa/verify` `{ challenge, code }`.
If MFA is **required but not enrolled**, login returns `{ "mfaEnrollmentRequired":
true, "setupToken": "…" }`; enroll via `POST /auth/mfa/setup/begin` `{ setupToken }`
(returns a TOTP secret) then `POST /auth/mfa/setup/confirm` `{ setupToken, code }`,
which completes login. No session is issued until a factor is confirmed.

When local authentication fails and an LDAP/Active Directory directory is
configured and enabled, login falls back to verifying the credentials against
the directory (finding or provisioning the matching Provenance account) before
returning `401`.

**`POST /auth/refresh`** → rotates tokens using the `prov_refresh` + `prov_sid`
cookies; returns a fresh `accessToken`, `accessExpiresAt`, and `csrfToken`.

**`GET /auth/me`** →
```json
{ "user": { "id": "…", "username": "admin", "roles": [...], "groups": [...] },
  "permissions": ["Admin.All"], "isSuperAdmin": true }
```

**`POST /auth/change-password`**
```json
{ "currentPassword": "…", "newPassword": "…" }
```
→ `{"status":"password_changed"}`

### MFA recovery codes

One-time backup codes that substitute for TOTP/WebAuthn at the MFA prompt when
the authenticator is lost. Ten codes are generated at once, shown **once**, and
stored only as SHA-256 hashes; generating a new set invalidates the old one.
Generation is refused until a second factor (TOTP or passkey) is confirmed.

**`GET /auth/mfa/recovery-codes`** → `{ "remaining": 7 }` — how many unused codes
are left.

**`POST /auth/mfa/recovery-codes`** → `{ "codes": ["xxxx-xxxx-xxxx", … ] }` —
generates and returns a fresh set of 10 codes (the only time they are shown).

### OIDC single sign-on

The three browser-facing OIDC routes are public (a WebSocket-style redirect flow
cannot carry a bearer token); the config routes require `System.Configure`.

**`GET /auth/oidc/status`** → the login page polls this to decide whether to show
the SSO button → `{ "enabled": true, "buttonText": "Sign in with SSO" }`
(`enabled` is true only when SSO is configured with an issuer and client id).

**`GET /auth/oidc/login`** → stores short-lived `state`/`nonce`/PKCE cookies and
`302`-redirects to the identity provider's authorization endpoint. Redirects to
`/login?sso=disabled|error` if SSO is off or provider discovery fails.

**`GET /auth/oidc/callback`** → the IdP redirects here with `code`/`state`. The
backend validates state, exchanges the code, verifies the ID token
(signature/issuer/audience/nonce), finds-or-provisions the user, issues a Provenance
session (sets the auth cookies), and `302`-redirects into the app (`/`). On
failure it redirects to `/login?sso=…`.

**`GET /auth/oidc/config`** → `{ "config": { … }, "secretSet": true }` — the
current OIDC config with the client secret redacted (`secretSet` reports whether
one is stored). **`PUT /auth/oidc/config`** saves the config (stored under the
`oidc` setting); a newly-supplied `clientSecret` is sealed at rest and otherwise
the stored secret is preserved → `{ "saved": true }`.

### LDAP / Active Directory

**`GET /auth/ldap/config`** / **`PUT /auth/ldap/config`** (`System.Configure`) —
read/write the LDAP/AD directory config (stored under the `ldap` setting). As
with OIDC, the bind password is write-only on input and sealed at rest; the read
path redacts it. When enabled, this directory backs the `POST /auth/login`
fallback described above.

---

## Hosts

Inventory CRUD. The list endpoint shows all hosts to holders of `Host.Enroll` /
`Admin.All`; otherwise it is restricted to hosts the principal can access.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/hosts` | `Host.View` |
| GET | `/api/v1/hosts/{id}` | `Host.View` |
| GET | `/api/v1/hosts/stats/status` | `Host.View` |
| POST | `/api/v1/hosts` | `Host.Enroll` |
| PUT | `/api/v1/hosts/{id}` | `Host.Edit` |
| DELETE | `/api/v1/hosts/{id}` | `Host.Delete` |
| POST | `/api/v1/hosts/{id}/groups/{groupId}` | `Host.Edit` |
| DELETE | `/api/v1/hosts/{id}/groups/{groupId}` | `Host.Edit` |
| GET | `/api/v1/hosts/{id}/access` | `Host.Edit` |
| POST | `/api/v1/hosts/{id}/users/{userId}` | `Host.Edit` |
| DELETE | `/api/v1/hosts/{id}/users/{userId}` | `Host.Edit` |
| POST | `/api/v1/hosts/{id}/enroll` | `Host.Enroll` |
| GET | `/api/v1/hosts/{id}/enroll/script` | `Host.Enroll` |
| POST | `/api/v1/hosts/{id}/enroll/finish` | `Host.Enroll` |
| GET (WS) | `/api/v1/hosts/{id}/enroll/agent` | `Host.Enroll` (token) |
| GET | `/api/v1/hosts/{id}/host-key` | `Host.View` |
| DELETE | `/api/v1/hosts/{id}/host-key` | `Host.Enroll` |

**`GET /hosts/{id}/host-key`** → the SSH host-key pins held for this host, one per
address it is dialed as:
```json
{ "pins": [ { "host": "10.100.0.26", "keyType": "ecdsa-sha2-nistp256",
             "source": "tofu", "fingerprint": "SHA256:…" } ] }
```

**`DELETE /hosts/{id}/host-key`** (`Host.Enroll`) → `{ "cleared": 2, "identities": [ … ] }`.
Clears the pin for **every** identity the host can be dialed as (overlay address,
management address, hostname) and drops the gateway's in-process pin cache, so the
next connection re-pins the key the host now presents. This is the remedy after a
legitimate rebuild — it re-opens the trust-on-first-use window for that host, and is
audited as `host.host_key_cleared` with the fingerprints that were dropped.

**Enrollment methods** — `POST /hosts/{id}/enroll` body selects `method`:
`"password"` (`+ bootstrapUser, password`), `"key"` (`+ privateKey, keyPassphrase`),
`"trusted"`, or omit for trusted. The body also accepts `sudoPassword`,
`wgEndpoint` (the jump host's public WireGuard endpoint), `viaJump` (route the
bootstrap through the jump host), `skipWireGuard` (boolean — enroll a host
that is directly reachable from the jump host, skipping WireGuard tunnel
provisioning), and `overlay` (`""` for the deployment default, `"wireguard"`, or
`"openvpn"` — the VPN transport this host uses to reach the jump host).
`agent` uses the WebSocket (`prov-enroll-agent` bridge); the
no-install flow uses `GET …/enroll/script` (pipe through your own ssh) then
`POST …/enroll/finish` `{ "hostPublicKey": "…" }`. See the
[Host Enrollment Guide](./host-enrollment-guide.md).

**`GET /hosts/{id}/enroll/script`** takes the same two choices as query parameters,
because the operator fetches the script themselves and there is no request body to
carry them: `?wgEndpoint=vpn.example.com:51820&overlay=openvpn`. The script is built
for that overlay — under `openvpn` it embeds the host's client certificate and there
is no key to paste back, so `POST …/enroll/finish` takes `{}` (an empty or omitted
`hostPublicKey`). Under WireGuard the key is still required. `overlay=openvpn` is
rejected for Windows/RDP hosts, whose enrollment script is WireGuard-only.

**`GET /hosts/{id}/access`** → `{ "groups": ["ops"], "users": [ … ] }`

**`POST /hosts`**
```json
{ "hostname": "web-01", "description": "frontend node", "environment": "production",
  "owner": "platform", "address": "10.0.1.5", "wgAddress": "10.9.0.5",
  "sshPort": 22, "sshUser": "prov", "tags": ["web","edge"] }
```
→ `201` with the created host object.

**`GET /hosts`** → `{ "hosts": [ … ], "count": 12 }`

**`GET /hosts/stats/status`** → counts by status, e.g. `{"online":9,"offline":2,"unknown":1}`

---

## Users, Roles, Groups, Settings (admin module)

### Users

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/users` | `User.Edit` |
| POST | `/api/v1/users` | `User.Create` |
| GET | `/api/v1/users/{id}` | `User.Edit` |
| PUT | `/api/v1/users/{id}` | `User.Edit` |
| DELETE | `/api/v1/users/{id}` | `User.Delete` |
| POST | `/api/v1/users/{id}/disable` | `User.Edit` |
| POST | `/api/v1/users/{id}/unlock` | `User.Edit` |
| POST | `/api/v1/users/{id}/require-mfa` | `User.Edit` |
| GET | `/api/v1/users/{id}/hosts` | `User.Edit` |
| POST | `/api/v1/users/{id}/reset-password` | `User.ResetPassword` |
| POST | `/api/v1/users/{id}/roles/{roleId}` | `Role.Edit` |
| DELETE | `/api/v1/users/{id}/roles/{roleId}` | `Role.Edit` |
| POST | `/api/v1/users/{id}/groups/{groupId}` | `Group.Edit` |
| DELETE | `/api/v1/users/{id}/groups/{groupId}` | `Group.Edit` |

**`POST /users`**
```json
{ "username": "alice", "email": "alice@example.com", "displayName": "Alice",
  "password": "…", "isSuperAdmin": false, "mustChangePassword": true }
```

**`POST /users/{id}/disable`** → `{ "disabled": true }`

**`POST /users/{id}/reset-password`** → `{ "newPassword": "…", "mustChangePassword": true }`

### Roles & permissions

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/roles` | `Role.Edit` |
| POST | `/api/v1/roles` | `Role.Create` |
| DELETE | `/api/v1/roles/{id}` | `Role.Delete` |
| PUT | `/api/v1/roles/{id}/permissions` | `Role.Edit` |
| GET | `/api/v1/permissions` | `Role.Edit` |

**`POST /roles`** → `{ "name": "Deployer", "description": "CI/CD operators" }`

**`PUT /roles/{id}/permissions`** → `{ "permissions": ["Host.View","Host.Connect","Session.Start"] }`

### Groups

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/groups` | `Group.Edit` |
| POST | `/api/v1/groups` | `Group.Create` |
| PUT | `/api/v1/groups/{id}` | `Group.Edit` |
| DELETE | `/api/v1/groups/{id}` | `Group.Delete` |
| GET | `/api/v1/groups/{id}/hosts` | `Group.Edit` |
| POST | `/api/v1/groups/{id}/hosts/{hostId}` | `Host.Edit` |
| DELETE | `/api/v1/groups/{id}/hosts/{hostId}` | `Host.Edit` |

**`POST /groups`** → `{ "name": "web-team", "description": "Owns the web tier" }`.
Optionally accepts a `rule` to create a **dynamic group** (see below).

**`GET /groups`** annotates each group with `hostCount`.

**`GET /groups/{id}/hosts`** → `{ "hosts": [ … ], "count": 2, "dynamic": false }` —
the group's host members with identity fields only (`id`, `hostname`,
`description`, `environment`, `owner`, `tags`, `enrolled`); connection details stay
behind the host module. **`POST`/`DELETE /groups/{id}/hosts/{hostId}`** edit that
membership; they require `Host.Edit` (the same gate as the equivalent
`/hosts/{id}/groups/{groupId}` routes) and return `409` on a rule-managed group.

**Dynamic host groups** — a group may carry a `rule` over stable host attributes;
matching hosts join automatically (materialized into `host_groups`, recomputed on
save and by a reconcile loop). Manual host add/remove is refused (`409`) on a
rule-managed group; a rule-less group stays static/manual. An empty rule matches
nothing. **`PUT /groups/{id}`** (`Group.Edit`) sets or clears the rule
(clear-to-manual by omitting `rule`).
```json
{ "rule": { "environment": "production", "tagsAll": ["web"], "tagsAny": ["edge","cdn"],
            "osContains": "ubuntu", "hostnameContains": "web-" } }
```
Rule fields: `environment` (exact), `tagsAll` (host has all), `tagsAny` (host has
≥1), `osContains`, `hostnameContains`. Live metrics are deliberately excluded so
membership never flaps.

### System settings

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/settings` | `System.Configure` |
| GET | `/api/v1/settings/{key}` | `System.Configure` |
| PUT | `/api/v1/settings/{key}` | `System.Configure` |
| GET | `/api/v1/settings/runtime` | `System.Configure` |
| PUT | `/api/v1/settings/runtime` | `System.Configure` |
| POST | `/api/v1/settings/runtime/copy-from-environment` | `System.Configure` |
| GET | `/api/v1/settings/menu` | `System.Configure` |
| PUT | `/api/v1/settings/menu` | `System.Configure` |

Known setting keys (seeded): `password_policy`, `lockout_policy`,
`session_policy`, `require_mfa`, `branding`, `assistant`. Additional keys written
on first use: `notifications`, `backup_policy`, `timezone`, `scan_policy`,
`oidc`, `ldap`, `audit_forward`. Several of these have dedicated endpoints (e.g.
notifications, backups, timezone, OIDC/LDAP config, audit forwarding) but are
also readable/writable through this generic settings interface.

The settings that used to be environment variables (session lengths, rate limits,
scan and playbook time limits, the log collector, retention and more) are the
exception: they live under `runtime:` keys, which the generic interface neither
lists nor writes. Use `/settings/runtime`: `GET` returns every one with its value
in effect, its source (`settings`, `environment` or `default`), its bounds and its
default, never a secret's value; `PUT` takes `{"changes": {"<key>": "<value>"}}`,
with `null` to remove a saved value, checks every change before writing any, and
answers 400 with the reason for a refused one; `copy-from-environment` stores the
values the environment sets and returns the variables copied. See the
[admin guide](./admin-guide.md#settings-and-the-environment).

`/settings/menu` is the side menu's optional sections ([The side
menu](./admin-guide.md#the-side-menu)): `GET` returns the core entries and every
section with whether it is shown; `PUT` takes `{"sections": {"<key>": true|false}}`
and changes only the sections named, refusing an unknown key. `/auth/me` returns
the same choices as `features`, one boolean per section.

---

## Service accounts

Non-human identities for automation. A service account is a `users` row flagged
`is_service_account` with **no password** (it cannot log in interactively or via
SSO); it carries roles and group memberships exactly like a human user and
survives employee turnover. It authenticates the REST API with an **API token**
(`Authorization: Bearer flt_...`) — see [Conventions](#conventions).

API tokens are `flt_<random>`, stored only as a SHA-256 hash (the plaintext is
shown **once** at creation), optionally expiring (30/90/365 days or never),
revocable, with a throttled `last_used_at`. A token is never implicitly
super-admin and cannot open the terminal/SFTP WebSocket.

All routes require **`ServiceAccount.Manage`** (seeded to Super Administrator +
Administrator). A manager may only assign a service account roles whose
permissions the manager themselves holds (super admins unrestricted).

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/service-accounts` | `ServiceAccount.Manage` |
| POST | `/api/v1/service-accounts` | `ServiceAccount.Manage` |
| PATCH | `/api/v1/service-accounts/{id}` | `ServiceAccount.Manage` |
| DELETE | `/api/v1/service-accounts/{id}` | `ServiceAccount.Manage` |
| GET | `/api/v1/service-accounts/{id}/tokens` | `ServiceAccount.Manage` |
| POST | `/api/v1/service-accounts/{id}/tokens` | `ServiceAccount.Manage` |
| DELETE | `/api/v1/service-accounts/{id}/tokens/{tokenId}` | `ServiceAccount.Manage` |

**`GET /service-accounts`** → each account with its roles, groups, token count,
and last-used timestamp.

**`POST /service-accounts`**
```json
{ "username": "ci-deployer", "displayName": "CI Deployer",
  "roleIds": ["…"], "groupIds": ["…"] }
```

**`PATCH /service-accounts/{id}`** → `{ "displayName"?, "disabled"?, "roleIds"?, "groupIds"? }`
(enable/disable, rename, or replace role/group sets).

**`POST /service-accounts/{id}/tokens`**
```json
{ "name": "gitlab-ci", "expiresInDays": 90 }
```
→ returns the plaintext `secret` **once**:
```json
{ "secret": "flt_…", "token": { "id": "…", "name": "gitlab-ci", "prefix": "flt_…", "expiresAt": "…" } }
```

**`DELETE /service-accounts/{id}/tokens/{tokenId}`** → revokes the token.

---

## Audit

Hash-chained, tamper-evident audit log.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/audit` | `Audit.View` |
| GET | `/api/v1/audit/verify` | `Audit.View` |
| GET | `/api/v1/audit/export` | `Audit.Export` |

**`GET /audit?action=host.create&actor=<uuid>&limit=50&offset=0`** →
```json
{ "events": [
    { "seq": 42, "id": "…", "actorName": "admin", "action": "host.create",
      "targetKind": "host", "targetId": "…", "prevHash": "…", "hash": "…",
      "createdAt": "2026-06-26T11:00:00Z" }
  ], "count": 1 }
```

**`GET /audit/verify`** → `{ "intact": true, "brokenAtSeq": 0 }` (a non-zero
`brokenAtSeq` identifies the first tampered/broken row).

**`GET /audit/export`** → streams the entire chain as a JSON array with
`Content-Disposition: attachment; filename="audit-export.json"`.

### Audit forwarding

Forwarding of audit events to an external SIEM/collector. All routes require
`System.Configure`.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/audit/forwarding` | `System.Configure` |
| PUT | `/api/v1/audit/forwarding` | `System.Configure` |
| POST | `/api/v1/audit/forwarding/test` | `System.Configure` |

**`GET /audit/forwarding`** → the current forwarding config (`{ enabled, type, … }`,
stored under the `audit_forward` setting). **`PUT /audit/forwarding`** saves it and
echoes the saved config. **`POST /audit/forwarding/test`** sends a test event using
the posted config → `{ "ok": true }` or `{ "ok": false, "error": "…" }`.

---

## Reports (CSV export)

On-demand, org-wide CSV exports over a date range (auditor evidence) plus a
scheduled-delivery configuration. All export routes require `Audit.View`.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/reports/access.csv` | `Audit.View` |
| GET | `/api/v1/reports/audit.csv` | `Audit.View` |
| GET | `/api/v1/reports/certificates.csv` | `Audit.View` |
| GET | `/api/v1/reports/scans.csv` | `Audit.View` |
| GET | `/api/v1/reports/vulnerabilities.csv` | `Audit.View` |
| GET | `/api/v1/report-schedule` | `System.Configure` |
| PUT | `/api/v1/report-schedule` | `System.Configure` |
| POST | `/api/v1/report-schedule/send` | `System.Configure` |

Each export streams `text/csv`. Query: `?from=YYYY-MM-DD&to=YYYY-MM-DD` (dates or
RFC3339); default is the last 30 days and `to` is an exclusive end-of-day.

- **`access.csv`** — SSH sessions: user, host, client IP, start/end, status, bytes.
- **`audit.csv`** — audit events with full (untruncated) detail.
- **`certificates.csv`** — SSH cert issuance: serial, kind, subject, principals, validity, revocation.
- **`scans.csv`** — OpenSCAP scan posture over time.
- **`vulnerabilities.csv`** — CVE findings: host, package, installed/fixed version, severity, CVSS.

**Scheduled report delivery** — weekly or monthly, at a chosen day + hour, over a
lookback window, delivered as **CSV email attachments** through the notification
channels (via the `report.scheduled` event). **`GET`/`PUT /report-schedule`**
read/write the schedule config; **`POST /report-schedule/send`** delivers
immediately. (The webhook channel ignores attachments and sends the summary body
only.)

---

## Sessions (replay)

Read-only access to recorded SSH sessions and their `asciicast-v2` recordings.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/sessions` | `Session.Replay` |
| GET | `/api/v1/sessions/{id}` | `Session.Replay` |
| GET | `/api/v1/sessions/{id}/recording` | `Session.Replay` |
| GET (WS) | `/api/v1/sessions/{id}/watch?token=<accessToken>` | `Session.Watch` |

**`GET /sessions?user=<uuid>&host=<uuid>&limit=&offset=`** →
`{ "sessions": [ … ], "count": n }`

**`GET /sessions/{id}/recording`** →
```json
{ "recording": { "format": "asciicast-v2", "durationMs": 84200, "sha256": "…" },
  "cast": "{\"version\":2,...}\n[0.1,\"o\",\"...\"]\n…" }
```

### Live session shadowing (WebSocket)

**`GET /sessions/{id}/watch?token=<accessToken>`** (`Session.Watch`) — a
read-only, real-time view of an **active** terminal session for four-eyes
oversight. `{id}` is the SSH-session id; the WebSocket authenticates via the
`token` query param (a WebSocket cannot carry an `Authorization` header). The
watcher receives the operator's exact output and terminal size but **sends no
input** (one-way). Watching is itself audited (`session.watch`). This is distinct
from recording/replay, which is after-the-fact. `Session.Watch` is seeded to
Super Administrator, Administrator, and Auditor.

---

## Approvals (just-in-time access)

| Method | Path | Required permission |
|--------|------|---------------------|
| POST | `/api/v1/approvals` | `Approval.Request` |
| GET | `/api/v1/approvals/targets` | `Approval.Request` |
| GET | `/api/v1/approvals` | `Approval.Request` (deciders see all; requesters see their own) |
| GET | `/api/v1/approvals/mine` | `Approval.Request` |
| GET | `/api/v1/approvals/grants/mine` | `Approval.Request` |
| POST | `/api/v1/approvals/{id}/decide` | `Approval.Decide` |

**`GET /approvals/targets?kind=host|group&q=<text>`** → server-side search for
the access-request picker. Matches hosts (or groups) by name, case-insensitive
substring, capped at 50 results so it scales to large fleets. Targets the
requester can already reach (membership, direct/temporary grant, or super admin)
are excluded — so a super admin's picker is empty. `kind` defaults to `host`;
`q` empty returns the first matches.
```json
{ "targets": [ { "id": "…", "name": "web-01", "environment": "prod" } ] }
```

**`POST /approvals`**
```json
{ "targetKind": "host", "hostId": "…", "reason": "incident #4821",
  "ticketRef": "INC-4821", "requestedSecs": 3600 }
```
(`targetKind` is `host` or `group`; supply `hostId` or `groupId` accordingly.)

**`POST /approvals/{id}/decide`**
```json
{ "decision": "approve", "note": "approved for 30m", "grantedSecs": 1800 }
```
An approval mints a `temporary_permissions` grant that expires automatically.
Resolving a request emits an `approval.resolved` notification (admin channel +
the requester's profile email); when the grant later expires the reaper emits
`access.expired` to the requester. Listed requests include `decidedByName` (the
approver's username) alongside `decidedBy`/`decidedAt`/`decisionNote`.

**`GET /approvals/grants/mine`** → `{ "grants": [ … ], "count": n }`

---

## SFTP (audited file transfer)

Audited file transfer to managed hosts, brokered through the SSH gateway — the
browser never speaks SFTP. All routes require `File.Transfer` **and** access to
the target host (group / direct / temporary grant; super admins bypass), the same
gate as terminals. Sudo-tier callers (`Host.Sudo` or super admin) land in the
host's privileged account; everyone else in its login-only account.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/hosts/{id}/sftp/list` | `File.Transfer` |
| GET | `/api/v1/hosts/{id}/sftp/download` | `File.Transfer` |
| GET | `/api/v1/hosts/{id}/sftp/download-dir` | `File.Transfer` |
| POST | `/api/v1/hosts/{id}/sftp/upload` | `File.Transfer` |
| GET | `/api/v1/hosts/{id}/sftp/transfers` | `File.Transfer` |

- **`GET …/sftp/list?path=`** → `{ "path": "<abs>", "entries": [ { name, size, isDir, mode, modTime } ] }` (defaults to `.`).
- **`GET …/sftp/download?path=`** → streams the file (`application/octet-stream`, `Content-Disposition: attachment`).
- **`GET …/sftp/download-dir?path=`** → streams the directory recursively as a `.tar` archive (`application/x-tar`).
- **`POST …/sftp/upload?path=<dir>&name=<file>`** → request body is the raw file bytes; honours the configured upload cap (oversized → `413`). `name` may contain a relative subpath for folder uploads (traversal rejected). → `{ "path": "…", "size": n }`.
- **`GET …/sftp/transfers`** → recent transfer audit records for the host (`{ "transfers": [ … ] }`).

Every transfer is recorded in `sftp_transfers` and written to the audit log.

---

## Security scans (OpenSCAP)

All require `Host.Scan` **and** access to the target host (group / direct /
temporary grant; super admins bypass) — the same gate as terminals/SFTP. The
report route authenticates via a `token` query param so it can be
embedded/downloaded by the browser.

| Method | Path | Notes |
|--------|------|-------|
| GET | `/api/v1/hosts/{id}/scan/profiles` | Discover profiles (no install); `{ installed, installing, datastream, profiles }` |
| POST | `/api/v1/hosts/{id}/scan/prepare` | Install the scanner + content in the background so profiles populate |
| POST | `/api/v1/hosts/{id}/scan` | Start a scan; body `{ "profile": "<id>" }` (empty = standard) |
| GET | `/api/v1/hosts/{id}/scans` | List recent scans for the host |
| GET | `/api/v1/scans/{id}` | One scan's status + summary (poll while running) |
| GET | `/api/v1/scans/{id}/report?token=<jwt>[&download=1]` | Stored HTML report (sandboxed view / download) |
| GET | `/api/v1/scans/{id}/findings` | `Host.Scan` — `{findings: [id, title, severity, accessImpacting], controlPlane}` (controlPlane=host is part of Provenance's control plane) |
| POST | `/api/v1/scans/{id}/remediation/preview` | `Host.Remediate` — `{ruleIds}` → `{script}` (no changes) |
| POST | `/api/v1/scans/{id}/remediate` | `Host.Remediate` — `{ruleIds, confirmAccessImpacting, confirmControlPlane}` → run id (async); 409 if access-impacting rules or a control-plane host are targeted without the matching confirmation |
| GET | `/api/v1/remediations/{id}` | `Host.Remediate` — run status/output/exit + verification re-scan id |
| GET | `/api/v1/hosts/{id}/support-bundle` | `Host.Scan` + host access — streams a `.tar.gz` of host diagnostics + recent logs (collected over SSH; nothing stored) |

Remediation applies `oscap`-generated bash fixes for the **selected** failed rules
over the gateway (sudo), then re-scans to verify. All scan/remediation routes also
require host access. Rules touching SSH/firewall/lockout are flagged
`accessImpacting` and need an explicit confirmation.

The backend runs `oscap` over the gateway as the privileged host account
(installing `openscap-scanner` + SCAP content if missing), stores the HTML report
under `PROV_SCAN_DIR`, and records a parsed summary:
```json
{ "id":"…","status":"completed","profile":"xccdf_org.ssgproject.content_profile_standard",
  "score":86.7,"passCount":210,"failCount":32,"otherCount":40,"totalRules":282 }
```

---

## Vulnerability scans (Grype)

CVE scanning, distinct from OpenSCAP compliance: a host's installed packages are
matched against a CVE database and reported with **CVSS scores**. The backend
tars the host's package databases over SSH (through the jump host) and posts them
to a **grype-scanner sidecar** (`PROV_GRYPE_SCANNER_URL`, default
`http://grype-scanner:8000`) — nothing is installed on managed hosts. Running and
viewing scans require `Host.Scan`; CVE-database management requires
`System.Configure`.

| Method | Path | Required permission |
|--------|------|---------------------|
| POST | `/api/v1/vuln-scans` | `Host.Scan` |
| GET | `/api/v1/vuln-scans?hostId=` | `Host.Scan` |
| GET | `/api/v1/vuln-scans/latest` | `Host.Scan` |
| GET | `/api/v1/vuln-scans/{id}` | `Host.Scan` |
| GET | `/api/v1/vuln-scans/{id}/sbom` | `Host.Scan` |
| GET | `/api/v1/vuln-scans/{id}/fix-plan` | `Host.Scan` |
| POST | `/api/v1/vuln-scans/{id}/fix-plan/apply` | `Command.Run` + `Host.Sudo` |
| GET | `/api/v1/vuln-scans/latest/sbom?hostId=` | `Host.Scan` |
| GET | `/api/v1/vuln-scans/db` | `Host.Scan` |
| POST | `/api/v1/vuln-scans/db/update` | `System.Configure` |
| POST | `/api/v1/vuln-scans/db/import` | `System.Configure` |

- **`POST /vuln-scans`** — `{ "hostId": "…" }` or `{ "groupId": "…" }` → `{ "scanIds": ["…"] }`; scan one host or a whole group (on demand, or via a `vulnscan` schedule).
- **`GET /vuln-scans?hostId=`** — recent scans for a host.
- **`GET /vuln-scans/latest`** — fleet roll-up: latest completed scan per host (max CVSS + critical/high/medium counts).
- **`GET /vuln-scans/{id}`** — one scan plus its findings. Each finding: CVE id, package, installed vs. fixed version, severity, CVSS score, vector, data source, description.
- **`GET /vuln-scans/{id}/fix-plan`** — which of the host's pending updates fix which of this scan's findings: `{ fixable, fixedByUpdates, kernelCves, notOffered, orphaned, packages: [{ name, toVersion, security, cves, critical, high, kernel, companion }], rebootAfter, rebootPending, packageManager, command, note }`. `command` is the exact script Apply runs; empty (with `note`) when there is nothing to apply or the host's package manager is unknown.
- **`POST /vuln-scans/{id}/fix-plan/apply`** — `{ "packages": [ … ] }` (the list the operator confirmed) → `202 { runId, plan }`; poll `GET /command-runs/{runId}`. `409` with the current `plan` when the confirmed list no longer matches it; `403` without `Host.Sudo`.
- **`GET /vuln-scans/{id}/sbom`** — the software bill of materials that scan collected, as a CycloneDX 1.5 JSON download (`application/vnd.cyclonedx+json`). `404` when the scan predates inventory capture or the host has neither dpkg nor rpm.
- **`GET /vuln-scans/latest/sbom?hostId=`** — the host's most recent SBOM, same format. This is the one to use for "give me a bill of materials for this system".

  Linux components carry a **purl** (`pkg:deb/debian/curl@7.88.1-10?arch=amd64`), which names a distribution package unambiguously. Windows components carry a **CPE** instead, because Windows software names only become identifiers through the curated mapping. The document's `metadata.component` identifies the host, so several SBOMs can be ingested together without losing which machine each describes.

  The Linux document lists **every** installed package, not only the ones a scanner can match — a bill of materials answers "what is on this machine", which is a different question from "what is vulnerable".
- **`GET /vuln-scans/db`** — CVE database status (build date).
- **`POST /vuln-scans/db/update`** — online update (needs backend/sidecar internet).
- **`POST /vuln-scans/db/import`** — upload a pre-downloaded Grype DB archive (air-gapped).

---

## Network scans

What hosts expose on the network, scanned by the **net-scanner** sidecar
(`PROV_NETSCAN_URL`, authenticated with `PROV_NETSCAN_TOKEN`). Each managed host is
scanned on one path: `overlay` (its overlay address) when it has one, otherwise `lan`
(its address or resolved hostname); range scans produce `range` rows. Scan `status` is `pending`, `running`,
`completed`, `unreachable` (did not answer: **not assessed**) or `failed`. See the
admin guide, "Network scanning (exposure)".

| Method | Path | Required permission |
|--------|------|---------------------|
| POST | `/api/v1/net-scans` | `Host.Scan` |
| GET | `/api/v1/net-scans?hostId=&rangeId=` | `Host.Scan` |
| GET | `/api/v1/net-scans/latest` | `Host.Scan` |
| GET | `/api/v1/net-scans/exposed` | `Host.Scan` |
| GET | `/api/v1/net-scans/hosts/{hostId}` | `Host.Scan` |
| GET | `/api/v1/net-scans/status` | `Host.Scan` |
| GET | `/api/v1/net-scans/{id}` | `Host.Scan` |
| DELETE | `/api/v1/net-scans/failed` | `Host.Scan` |
| POST | `/api/v1/net-scans/templates/update` | `System.Configure` |
| POST | `/api/v1/net-scans/templates/import?version=` | `System.Configure` |
| GET | `/api/v1/net-scan-ranges` | `Host.Scan` |
| POST | `/api/v1/net-scan-ranges` | `System.Configure` |
| PUT | `/api/v1/net-scan-ranges/{id}` | `System.Configure` |
| DELETE | `/api/v1/net-scan-ranges/{id}` | `System.Configure` |
| POST | `/api/v1/net-scan-ranges/{id}/scan` | `Host.Scan` |

- **`POST /net-scans`** — `{ "hostId" }`, `{ "hostIds": [] }` or `{ "groupId" }` → `202 { "started": [{hostId, hostname, runId, scanIds}], "skipped": [{hostId, hostname, reason}] }`. The jump host is skipped unless `PROV_NETSCAN_INCLUDE_JUMPHOST`. `503` when the token is not configured.
- **`GET /net-scans/latest`** — each host's latest finished scan (whichever path), and the latest scan of each range address, worst first.
- **`GET /net-scans/exposed`** — every service that answered on those same scans: host, address, path, port, service, product/version, TLS, owning process, `unexpected`, finding count and worst severity.
- **`GET /net-scans/hosts/{hostId}`** and **`GET /net-scans/{id}`** — scans with `services`, `findings` and the host's `listeners` (`listenersKnown: false` when they could not be collected). Findings carrying CVEs have `corroboration`: `confirmed` (the host's package scan reports the same CVE) or `banner-only` (it does not — likely a false positive).
- **`GET /vuln-scans/{id}`** findings carry `exposure` when a network scan reached a port served by a process the package owns (`via: binary`) or is loaded into (`via: library`), or a network check reported the same CVE (`networkConfirmed`).
- **Ranges** — `{ "name", "cidr", "note", "enabled", "exclude": [] }`. The CIDR is stored as its network address; at most 1,024 addresses; loopback, link-local and multicast are refused. `enabled` is required on `PUT`. `exclude` holds addresses or CIDRs inside the range that are never contacted; leaving it out of a `PUT` keeps the stored list.
- **Detections** (`Host.Scan`) — `GET /detections?state=` lists what tools on the hosts found (`open`, `acknowledged`, `resolved`, `ignored`, or every state); `GET /detections/summary` gives the count per state and each tool's last report; `POST /detections/state` with `{ "ids": [], "state", "note" }` records a decision. An empty note keeps the previous one. See [Detections](./detections.md).
- **Reports** — `GET /reports/network-exposure.csv?from=&to=` (`Audit.View`): one row per finding, plus one per unreachable address with the reason.

## Imaging and OS updates

OS images, signed update bundles and staged rollouts, driven from a
imaging is **in this process**, not a separate deployment proxied to. There is no
external service to configure and no external imaging URL to configure; one codebase, one
database, one permission model and one audit log cover both halves.

Two actions are worth understanding, because they are how the server reaches a
machine that structurally cannot be reached:

- **`/nudge`** makes a machine check in *now* rather than on its own timer. The
  agent then does exactly what it would have done minutes later, and the rollout
  applies its canary, soak, batching and failure budget unchanged. The nudge
  removes waiting and decides nothing. A failed nudge costs latency, not the
  update — the agent still polls.
- **`/install`** writes a bundle over SSH, for a machine that cannot reach this
  server at all, and reports what it observed on the host. It bypasses the
  rollout's pacing entirely, which is why it is a separate action rather than a
  faster path to the same one.

Note the key each route takes. A **machine** is keyed by what the imager saw —
normally a MAC address — and exists before it is a host. `register` is the
exception: it takes a **host** id, because the whole point is that no machine
record exists yet.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/imaging/images` | `Imaging.View` |
| GET | `/api/v1/imaging/bundles` | `Imaging.View` |
| GET | `/api/v1/imaging/machines` | `Imaging.View` |
| GET | `/api/v1/imaging/now` | `Imaging.View` |
| DELETE | `/api/v1/imaging/now/{id}` | `Imaging.Manage` |
| GET | `/api/v1/imaging/rollouts` | `Imaging.View` |
| GET | `/api/v1/imaging/rollouts/{id}` | `Imaging.View` |
| POST | `/api/v1/imaging/rollouts` | `Imaging.Manage` |
| POST | `/api/v1/imaging/rollouts/{id}/{pause\|resume\|cancel}` | `Imaging.Manage` |
| DELETE | `/api/v1/imaging/rollouts/{id}` | `Imaging.Manage` |
| PUT | `/api/v1/imaging/machines/{id}` | `Imaging.Manage` |
| DELETE | `/api/v1/imaging/machines/{id}` | `Imaging.Manage` |
| POST | `/api/v1/imaging/machines/{id}/nudge` | `Imaging.Manage` |
| POST | `/api/v1/imaging/machines/{id}/install` | `Imaging.Manage` |
| POST | `/api/v1/imaging/hosts/{hostId}/register` | `Imaging.Manage` |

Building images, bundles and the netboot imager, and the provisioning server
itself, are separate surfaces gated by **`Imaging.Build`** and
**`Imaging.Provision`** — see the [Imaging guide](./imaging.md).

`POST /imaging/rollouts` takes a bundle and a target. The target is one of three
shapes, and exactly one must be given:

```json
{ "bundle": "almalinux-ab-1.0.2.raucb", "all": true }
{ "bundle": "almalinux-ab-1.0.2.raucb", "groups": ["<group-uuid>"] }
{ "bundle": "almalinux-ab-1.0.2.raucb", "hosts": ["<host-uuid>"] }
```

plus the optional pacing controls `canary`, `batchSize`, `soakSeconds`,
`maxFailures`, `windowStart`, `windowEnd` and `windowDays`.

A rollout resolves to **machines**, not hosts. `all` means every A/B machine, not
every host — an ordinary server that was never imaged is not in the set and
cannot be reached by one. A host with no machine record is invisible to every
rollout including a fleet-wide one, which is what
`/imaging/hosts/{hostId}/register` exists to fix.

`/imaging/machines` returns one row per machine with the host it is paired with,
if any. A machine the imager saw but nobody enrolled appears too, without a host
id — usually one that was imaged and never came back, which is worth seeing
rather than hiding. Host-access rules apply: a machine paired to a host the
caller may not see does not appear.

`POST /imaging/hosts/{hostId}/register` reads an enrolled host's A/B state over
SSH — its machine id, running slot and version — and records it as a machine so
rollouts can reach it. It refuses a host with no `/usr/local/sbin/ab-update`
rather than creating a record that could only ever fail.

## AI assistant (Ollama or OpenAI-compatible)

Read-only natural-language queries over fleet data via a local model server — Ollama
(`/api`) or any OpenAI-compatible server (`/v1`), selected by the `provider` setting.
The model only calls a curated set of read-only tools (no SQL, no actions); all
results are scoped to what the caller can access and every question is audited.

| Method | Path | Gate |
|--------|------|------|
| GET | `/api/v1/assistant/status` | `Assistant.Use` — `{enabled, model, reachable, ready, contextWindow, promptFloorTokens, modelContextLimit?, contextWarning?}` |
| GET | `/api/v1/assistant/models?url=` | `System.Configure` — list the server's models (for setup) |
| POST | `/api/v1/assistant/ask` | `Assistant.Use` — `{question, conversationId?}` → `202 {id}` (async) |
| GET | `/api/v1/assistant/ask/{id}` | `Assistant.Use` — poll → `{status, answer, hosts[]}` |
| GET | `/api/v1/insights` | `Assistant.Use` — fleet insights scoped to accessible hosts |
| GET | `/api/v1/digest` | `System.Configure` — scheduled health-digest config |
| PUT | `/api/v1/digest` | `System.Configure` — save digest config |
| GET | `/api/v1/digest/preview` | `System.Configure` — render the digest without sending |
| POST | `/api/v1/digest/send` | `System.Configure` — deliver the digest now |

The model is offered these tools (each scoped to the caller's access, several
additionally gated by the caller's permissions):

- **`query_hosts`** — find managed hosts by structured filters. Returns, per host:
  hostname, environment, status, IP, OS/kernel/architecture, CPU/memory, SSH
  version, uptime, disk/memory/load metrics, latency, WireGuard health, last-seen,
  groups, tags, owner, enrolled state, and pending-update counts
  `updatesAvailable` / `securityUpdates`. Filters include
  `updatesAvailableMin` and `securityUpdatesMin` (e.g. `1` = hosts that have any
  updates / security updates available).
- **`list_sessions`** — currently-connected SSH sessions (gated by `Session.Replay`).
- **`host_detail`** — full detail for one host by exact hostname (filesystems, NICs).
- **`compliance_scans`** — OpenSCAP COMPLIANCE posture: the latest scan **per host**
  with profile, XCCDF score and pass/fail counts, plus a `neverScanned` marker for
  hosts with no scan at all; with a hostname, that host's scan history (gated by
  `Host.Scan`).
- **`scan_findings`** — the individual benchmark rules a host is failing, with
  severity and an access-impacting flag (gated by `Host.Scan`).
- **`recent_scans`** — the chronological scan run log, scheduled or manual (gated by
  `Host.Scan`). For per-host *results* use `compliance_scans`; this list is capped by
  recency and can omit hosts.
- **`vulnerabilities`** — CVE findings and the fleet CVE roll-up. Distinct from
  `compliance_scans`: hardening rules versus package CVEs, and operators call both
  "the security scan".
- **`recent_playbook_runs`** — recent Ansible playbook runs, scheduled or manual
  (gated by `Playbook.Run`).
- **`access_control`** — governance records by `topic`: `groups` (and their hosts),
  `roles` (and their permissions), `service_accounts` (and their API tokens),
  `access_reviews`. Each topic is gated by the permission that guards its page.
- **`expiring_credentials`** — API tokens, vault credentials, passwords, CA keys and
  SSH certificates that are expired, expiring, stale or overdue for rotation
  (`System.Configure` or `Certificate.Manage`). Metadata only.
- **`platform_status`** — control-plane health: HA cluster roster and leader,
  enrollment jobs, federation site link state, and database replication role/lag.
- **`security_events`** — failed logins, lockouts and MFA failures, with a per-IP
  tally and behavioural (UEBA) anomalies.
- **`prov_insights`** — the explainable-issues engine (below): offline hosts,
  low/critical disk, high memory/load, pending security updates, and disk-runway
  projections. Additional tools: `host_metric_history`, `session_history`,
  `audit_log`, `list_schedules`, `recent_file_transfers`, `list_users`,
  `list_approvals`, `windows_software`, `search_commands`, `recent_commands`,
  `host_availability`, `search_docs` — each RBAC-gated to the caller.

Configured via the `assistant` setting (`{enabled, ollamaUrl, model, numCtx}`). Asks
run in the background (local inference can exceed the request timeout); poll the `id`.

**Context window** — the system prompt plus the tool schemas cost ~10k tokens before
any fleet data. Ollama's 4096-token default silently discards the oldest tokens (the
system prompt) rather than erroring, so Provenance always sends an explicit `num_ctx`
(`numCtx`, default 32768, floored at 16384) and reports the effective window plus a
warning in `GET /assistant/status`. Individual tool results are capped before they
enter the transcript, with the true row total preserved.

**Multi-turn memory** — `POST /assistant/ask` accepts and returns a
`conversationId`; history is bounded, owner-scoped, and TTL-pruned, so follow-up
questions ("and db-02?") resolve against earlier context.

**Provenance insights** — **`GET /insights`** returns explainable issues derived (no
ML) from host status + metric history: offline hosts, low/critically-low disk,
high memory/load, pending security updates, and a disk-runway projection
(days-to-full with a confidence level from the trend fit). Results are scoped to
the caller's accessible hosts; the same engine powers the Dashboard "Needs
attention" card and the `prov_insights` assistant tool. Disk insights also carry
their facts as fields: `freePct` (on `disk`), `runwayDays` + `confidence` (on
`disk-runway`, and on `disk` when that host is filling), and `trend` on `disk` —
`filling`, `steady` (low but flat or recovering) or `unknown` (too little history).
A runway insight appears only for hosts projected to fill within 14 days. The trend is
fitted to the last week of samples after the most recent cleanup (a rise in free space
of 5 points or more between samples) and needs at least half a day of them, so the
first hours after a cleanup read `unknown`.

**Scheduled health digests** — a daily/weekly fleet-health digest built from the
same insights and delivered via notify (the `fleet.digest` event).
**`GET`/`PUT /digest`** read/write the digest config, **`GET /digest/preview`**
renders it without sending, and **`POST /digest/send`** delivers it immediately
(all `System.Configure`).

---

## Playbooks (Ansible)

Author, validate, and run Ansible playbooks. Authoring/validation requires
`Playbook.Edit`; execution requires `Playbook.Run` (both Administrator-only by
default). Run routes additionally enforce host access (group / direct / temporary
grant; super admins bypass) for every targeted host.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/playbooks` | `Playbook.Edit` |
| POST | `/api/v1/playbooks` | `Playbook.Edit` |
| GET | `/api/v1/playbooks/runner` | `Playbook.Edit` |
| POST | `/api/v1/playbooks/validate` | `Playbook.Edit` |
| POST | `/api/v1/playbooks/lint` | `Playbook.Edit` |
| GET | `/api/v1/playbooks/{id}` | `Playbook.Edit` |
| PUT | `/api/v1/playbooks/{id}` | `Playbook.Edit` |
| DELETE | `/api/v1/playbooks/{id}` | `Playbook.Edit` |
| GET | `/api/v1/playbooks/{id}/versions` | `Playbook.Edit` |
| GET | `/api/v1/playbooks/{id}/versions/{version}` | `Playbook.Edit` |
| POST | `/api/v1/playbooks/{id}/run` | `Playbook.Run` |
| GET | `/api/v1/playbooks/{id}/runs` | `Playbook.Run` |
| GET | `/api/v1/playbook-runs/{runId}` | `Playbook.Run` |

**`POST /playbooks`** / **`PUT /playbooks/{id}`** → `{ "name": "…", "description": "…", "content": "<yaml>" }`.
Saving new content bumps `version` and snapshots the prior content into the
version history.

**`POST /playbooks/validate`** / **`POST /playbooks/lint`** → `{ "content": "<yaml>" }`
→ syntax-check / `ansible-lint` results. `GET /playbooks/runner` →
`{ "available": true|false }` (whether the runner tooling is installed).

**`POST /playbooks/{id}/run`**
```json
{ "targetKind": "host", "hostIds": ["…"], "checkMode": false }
```
`targetKind` is `host` (supply `hostIds`, or `targetId` for a single host) or
`group` (supply `groupId`; only hosts the caller can reach are targeted).
`checkMode` runs `ansible --check` (dry run). → `202` with the run record. Poll
`GET /playbook-runs/{runId}` for streaming status/output;
`GET /playbooks/{id}/runs` lists recent runs.

---

## Schedules (recurring scans & playbook runs)

Recurring scans and playbook runs. `Schedule.Manage` (Administrator-only by
default) is required for all schedule routes. Schedules are disabled by default; a
background engine fires due, enabled schedules through the normal scan/playbook
paths. The display timezone is readable by any signed-in user but only writable
with `System.Configure`.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/timezone` | authenticated |
| PUT | `/api/v1/timezone` | `System.Configure` |
| GET | `/api/v1/schedules` | `Schedule.Manage` |
| POST | `/api/v1/schedules` | `Schedule.Manage` |
| PUT | `/api/v1/schedules/{id}` | `Schedule.Manage` |
| DELETE | `/api/v1/schedules/{id}` | `Schedule.Manage` |
| POST | `/api/v1/schedules/{id}/enable` | `Schedule.Manage` |
| POST | `/api/v1/schedules/{id}/run` | `Schedule.Manage` |

**`POST /schedules`** / **`PUT /schedules/{id}`**
```json
{ "name": "Nightly scan", "kind": "scan", "enabled": true,
  "targetKind": "host", "targetId": "…",
  "recurrence": { "type": "daily", "timeOfDay": "02:00", "weekday": 0, "everyMinutes": 0 },
  "payload": { } }
```
`kind` is `scan` or `playbook`; `payload` carries the scan/playbook parameters.

**`POST /schedules/{id}/enable`** → `{ "enabled": true|false }`.
**`POST /schedules/{id}/run`** → fires the schedule immediately → `202 { "status": "…" }`.

**`GET /timezone`** → `{ "timezone": "America/New_York" }`. **`PUT /timezone`**
`{ "timezone": "<IANA name>" }` (empty = server default; validated against the
IANA database) recomputes enabled schedules' next-run times.

---

## Notifications

Notification channel and event configuration (`System.Configure` only).

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/notifications` | `System.Configure` |
| PUT | `/api/v1/notifications` | `System.Configure` |
| POST | `/api/v1/notifications/test` | `System.Configure` |
| GET | `/api/v1/notifications/events` | `System.Configure` |

**`GET /notifications`** → the current config with secrets redacted.
**`PUT /notifications`** → saves the config (stored under the `notifications`
setting) and returns the redacted result. **`POST /notifications/test`**
`{ "channel": "…" }` → sends a test message → `{ "ok": true }` or
`{ "ok": false, "error": "…" }`. **`GET /notifications/events`** → the event-type
catalogue (`{ "events": [ { "key", "label" } ] }`) for the UI matrix.

Channels include Email, generic Webhook (Slack/Discord/generic JSON and a
Microsoft **Teams** MessageCard format), and two **incident channels** —
**PagerDuty** (Events API v2) and **Opsgenie** (Alerts API, US/EU region). Their
keys are stored encrypted and write-only. Incident channels are severity-gated
(fire at/above a configurable minimum severity) rather than per-event, keeping
info-level events like digests and reports from paging. These are all configured
through the `notifications` setting — there are no dedicated endpoints.

---

## Backups & system

Encrypted database backups, the on-demand `pg_dump` download, and background-job
status. All require `System.Configure`. The encrypted backup download
authenticates via a `token` query param so the browser can fetch it directly.

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/system/backups` | `System.Configure` |
| POST | `/api/v1/system/backups` | `System.Configure` |
| GET | `/api/v1/system/backups/{name}?token=<accessToken>` | `System.Configure` (token) |
| GET | `/api/v1/system/backup-policy` | `System.Configure` |
| PUT | `/api/v1/system/backup-policy` | `System.Configure` |
| GET | `/api/v1/system/backups/offsite` | `System.Configure` |
| POST | `/api/v1/system/backups/offsite/copy` | `System.Configure` |
| GET | `/api/v1/system/jobs` | `System.Configure` |
| GET | `/api/v1/system/backup` | `System.Configure` |
| GET | `/api/v1/system/health` | `System.Configure` |
| GET | `/api/v1/system/alerts` | `System.Configure` |
| GET | `/api/v1/proxmox` | `System.Configure` |
| PUT | `/api/v1/proxmox/settings` | `System.Configure` |
| POST | `/api/v1/proxmox/sync` | `System.Configure` |
| GET | `/api/v1/system/apt-mirrors` | `System.Configure` |
| PUT | `/api/v1/system/apt-mirrors/settings` | `System.Configure` |
| POST | `/api/v1/system/apt-mirrors/check` | `System.Configure` |

**`GET /system/backups`** → `{ "backups": [ … ], "dir": "<BackupDir>", "count": n }`.
**`POST /system/backups`** → creates an encrypted backup → `201` with its info.
**`GET /system/backups/{name}`** → streams the encrypted backup file
(`application/octet-stream`, token-authenticated).

**`GET /system/backup-policy`** / **`PUT /system/backup-policy`** → the automatic
backup schedule (`{ enabled, intervalHours, retentionCount, offsite: { enabled,
hostId, path, keep } }`, stored under the `backup_policy` setting). A `PUT` without
`offsite` keeps the stored off-box target.

**`GET /system/backups/offsite`** → the last off-box copy's outcome: `{ lastAttemptAt,
lastSuccessAt, lastCopied, lastSha256, host, path, copies, lastError, errorSince }`.
**`POST /system/backups/offsite/copy`** copies the newest backup now (`202`; `409`
when off-box copies are off).

**`GET /system/jobs`** → `{ "schedulers": [ … ], "enrollmentJobs": [ … ] }`
(background-scheduler snapshot + recent enrollment jobs). **`GET /system/backup`**
streams a logical `pg_dump` of the database as a download
(`application/sql`; `501` if `pg_dump` is unavailable). Restore is an out-of-band
operation and is intentionally not exposed over the web UI.

**`GET /system/health`** → a live status report of Provenance's subsystems for the
admin System Health page. Each component (database, certificate authority, jump
host, Ansible runner, backups, and each background job) is checked with a bounded
timeout so one slow dependency can't stall the report.
```json
{ "overall": "ok",
  "components": [ { "name": "Database", "status": "ok", "detail": "connected" } ],
  "checkedAt": "2026-06-26T11:00:00Z", "version": "<build>" }
```
`status` is `ok`, `warn`, or `error`; `overall` is the worst component status.

**`GET /system/alerts`** → the conditions the condition-alert evaluator is tracking
(a disk filling up, a container in a restart loop):
```json
{ "alerts": [ { "key": "disk:<host uuid>", "source": "disk", "eventType": "host.disk",
                "level": "critical", "title": "devbox: disk 4% free", "body": "…",
                "hostId": "<uuid>", "since": "…", "lastSeenAt": "…",
                "absentSince": null, "notifiedLevel": "critical", "lastNotifiedAt": "…" } ] }
```
`notifiedLevel` is `""` until a notification has actually gone to a channel;
`absentSince` is set while a condition is clearing (it resolves after 15 minutes).

**`GET /proxmox`** → `{ settings: { enabled, apiUrl, tokenId, caCert, secretSet }, snapshot: {
syncedAt, error, errorSince, version, nodes, guests: [ { vmid, node, name, type, status, template,
hostId, hostname, matchBy, agent, agentError, filesystems: [ { mount, type, total, used } ], ips,
lastBackupAt, backups, backupBytes, backupJob } ], orphans: [ { kind, storage, volid, vmid, size,
created, note } ] }, running }`. **`PUT /proxmox/settings`** saves `{ enabled, apiUrl, tokenId,
caCert, tokenSecret }` — `caCert` is the cluster CA (PEM) the node's certificate is verified
against; `tokenSecret` is write-only and kept when omitted. **`POST /proxmox/sync`** syncs now (`202`).

**`GET /system/apt-mirrors`** → `{ settings: { disabled, upstreams }, suites: [ { mirrorUri, suite,
components, archs, hosts, upstream, upstreamOverridden, skip } ], checks: [ { mirrorUri, suite,
upstreamUri, checkedAt, mirrorDate, upstreamDate, compared, outdated, behind: [ { package, mirror,
upstream, firstSeen } ], behindSince, error, errorSince } ], running }` — the mirror suites the hosts
read and the last comparison of each with the official archive. **`PUT /system/apt-mirrors/settings`**
saves `{ disabled, upstreams: { "<mirror uri>|<suite>": "<upstream base URL or empty to skip>" } }`.
**`POST /system/apt-mirrors/check`** starts a comparison now (`202`; `409` while one is running).

---

## Certificates (CA lifecycle)

| Method | Path | Required permission |
|--------|------|---------------------|
| GET | `/api/v1/certificates/ca/pub` | **none** (public key) |
| GET | `/api/v1/certificates` | `Certificate.Manage` |
| GET | `/api/v1/certificates/ca` | `Certificate.Manage` |
| POST | `/api/v1/certificates/ca/rotate` | `Certificate.Manage` |
| GET | `/api/v1/certificates/ca/rotation` | `Certificate.Manage` |
| POST | `/api/v1/certificates/ca/promote` | `Certificate.Manage` |
| POST | `/api/v1/certificates/ca/{id}/retire` | `Certificate.Manage` |
| GET | `/api/v1/certificates/krl` | `Certificate.Manage` |
| POST | `/api/v1/certificates/{serial}/revoke` | `Certificate.Manage` |

**`GET /certificates/ca/pub`** → `text/plain`, the active user CA public key(s) in
`authorized_keys` format (one per line) for use as `TrustedUserCAKeys`.
Unauthenticated by design — the CA *public* key is not secret. The co-located
jump host polls this to self-trust the CA.

**`GET /certificates/ca`** →
```json
{ "cas": [ { "kind": "user", "fingerprint": "SHA256:…", "active": true } ],
  "activeUserCA": "ssh-ed25519 AAAA… fleet-user-ca" }
```

**`POST /certificates/ca/rotate`**, **`GET /certificates/ca/rotation`**,
**`POST /certificates/ca/promote[?force=true]`**, **`POST /certificates/ca/{id}/retire`**
→ the rotation status:
```json
{ "signingId": "<id>", "pendingId": "<id>", "jumpTrustsPending": false,
  "hosts": [ { "hostname": "hypervisor", "inSync": true } ], "outOfSync": 0,
  "promoted": false, "note": "…" }
```
`rotate` returns `409` while a rotation is pending; `retire` returns `409` for the
signing key, while a rotation is pending, or while a host does not confirm the signing
key. See [certificate-lifecycle.md](./certificate-lifecycle.md) §6.

**`POST /certificates/{serial}/revoke`** → `{ "reason": "compromised" }` →
`{ "status": "revoked" }`

**`GET /certificates/krl`** → `{ "revokedSerials": [12, 87, 145] }`

See [certificate-lifecycle.md](./certificate-lifecycle.md) for the full lifecycle.

---

## Terminal (WebSocket)

| Method | Path | Required permission |
|--------|------|---------------------|
| GET (Upgrade) | `/api/v1/terminal/{hostId}?token=<accessToken>` | `Host.Connect` + host authorization |

The browser authenticates by passing the short-lived access token as the `token`
query parameter (a WebSocket cannot carry an `Authorization` header). The backend
additionally enforces host authorization (group membership or an active temporary
grant; super admins bypass).

**Client → server** control frames (text):
```json
{ "type": "resize", "cols": 120, "rows": 32 }
{ "type": "data", "data": "ls -la\n" }
```
Binary frames carry raw terminal input. **Server → client** binary frames carry
terminal output; a `{"type":"error","data":"…"}` text frame reports failures.

## Live events (WebSocket)

| Method | Path | Auth |
|--------|------|------|
| GET (Upgrade) | `/api/v1/events/ws?token=<accessToken>` | authenticated |

A fan-out stream the dashboard subscribes to. Server pushes JSON frames:

```json
{ "type": "host.status",   "data": { "hostId": "…", "status": "online", "latencyMs": 12 } }
{ "type": "session.start", "data": { "sshSessionId": "…", "username": "alice", "hostname": "web-01" } }
{ "type": "session.end",   "data": { "sshSessionId": "…", "username": "alice", "hostname": "web-01" } }
```

`host.status` is emitted by the monitor; `session.start`/`session.end` by the
terminal as users connect/disconnect (drives the dashboard's live-sessions panel).

---

## Health & metrics summary

- `GET /health` — process liveness.
- `GET /ready` — DB-backed readiness (used by orchestrators).
- `GET /version` — build version string, runtime environment (`PROV_ENV`), and the
  customizable application name (public, so the login screen can render it).
- `GET /metrics` — Prometheus counters/histograms (`prov_http_requests_total`,
  `prov_http_request_duration_seconds`, plus session/gateway metrics).
