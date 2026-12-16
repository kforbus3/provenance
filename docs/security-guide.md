# Provenance — Security Guide

Provenance is a Privileged Access Management platform; its security posture is
central to its purpose. This guide documents the controls, their configuration,
and operational recommendations.

## Threat model (summary)

- **No standing SSH keys.** Compromise of a single managed host must not yield
  reusable credentials for the rest of the fleet.
- **Tamper-evident accountability.** An attacker (including an insider with DB
  access) must not be able to silently alter the record of what happened.
- **Backend-authoritative authorization.** A malicious or buggy client must not be
  able to bypass access control.
- **Network isolation.** Managed hosts must not be directly reachable.

## Host access paths, and what each one gives up

Provenance offers several ways to make a host reachable. They exist for real reasons —
a host on the jump host's LAN does not need an overlay, and a box that cannot be made to
trust the CA still needs a vaulted password — but they are **not equally strong**, and
the choice is made once at enrollment and then easy to forget.

Every host record therefore carries a derived `accessPosture`: its tier, what it
guarantees, and what it gives up. It is computed from the host's own `authMethod`,
`protocol` and overlay address on every read, so it cannot describe how a host used to
be configured. Compliance evidence packs report the fleet broken down by tier.

| Tier | Credential to the host | Reachability | Per-session credential | Revoke by certificate | Confined to overlay |
|---|---|---|---|---|---|
| `brokered-overlay` | certificate minted per session, per host | overlay only | yes | yes | yes |
| `brokered-direct` | certificate minted per session, per host | management address | yes | yes | **no** |
| `vaulted-overlay` | standing credential from the vault | overlay only | **no** | **no** | yes |
| `vaulted-direct` | standing credential from the vault | management address | **no** | **no** | **no** |

**What "vaulted" costs.** The hop to the jump host still uses the session's ephemeral
certificate; the final hop to the managed host presents a stored secret shared by every
user and every session. Ending one person's access means **rotating that credential**,
which affects everyone, rather than revoking one certificate serial into the KRL. The
operator still never sees the secret — injection happens inside the gateway — but the
revocation story is different, and that difference is what this table exists to make
visible.

**What "direct" costs.** The host has no overlay address, so strict overlay mode cannot
hold connections to a tunnel: anything that can route to the management address can
reach the host, and Provenance is not what stops it. A session that falls back from an
overlay address to a direct one logs at WARN (see above).

**Windows hosts are always vaulted.** There is no SSH certificate for a desktop session:
RDP authenticates with the vaulted credential and WinRM with NTLM. A Windows host row
may still carry `authMethod: prov_cert` — that is the column default — so the posture is
derived from the protocol, not from that column.

### Which to allow in production

This is a policy decision, and Provenance does not make it for you. As a starting point:

- **`brokered-overlay`** — the design the product is built around. Prefer it.
- **`brokered-direct`** — reasonable where the network already segments the host
  (the jump host's own LAN, or the machine running Provenance itself). Enrolled with
  `skipWireGuard`.
- **`vaulted-overlay`** — necessary for Windows, and for appliances that cannot trust
  the CA. Accept it deliberately, and rotate the credential on operator departure.
- **`vaulted-direct`** — both compromises at once. Worth justifying per host rather than
  accepting as a default.

Enabling **strict overlay mode** (Settings → overlay) refuses the direct fallback for any
host that has an overlay address, which converts a silent `*-direct` session into a
refused one.

## RDP tunnel: who may claim a session

Each RDP session opens an ephemeral TCP listener on the backend and has guacd connect
back to it (`PROV_RDP_PROXY_HOST`). The listener must bind all interfaces, because guacd
runs in its own container and reaches the backend across the Docker network.

**The backend accepts that connection only from the address `PROV_GUACD_ADDR` resolves
to.** Anything else is refused and logged at ERROR, and the listener keeps waiting for
the real guacd until its deadline — so a rogue connection can neither take the session
nor deny it.

This matters because the alternative is severe: the connection that claims the tunnel
receives a live RDP session to a managed host with the brokered credential already
injected. Whoever wins the race sees the password and the desktop.

The check is by source address, so it is defence in depth rather than authentication.
It stops any other workload on the network from racing for the session; it does not stop
something that has already compromised guacd itself, or that can spoof guacd's address
on the bridge.

**The shipped compose puts every service on one `prov` bridge network**, so the backend's
ephemeral listener currently shares a network with the runner, scanner, builder and proxy
sidecars. For a deployment where those workloads are less trusted than guacd, put guacd
and the backend on a network of their own:

```yaml
networks:
  prov:
    driver: bridge
  guac:            # backend <-> guacd only
    driver: bridge

services:
  backend:
    networks: [prov, guac]
  guacd:
    networks: [guac]
```

Changing an existing deployment's network topology recreates containers, so apply it
during a maintenance window rather than as part of an in-place upgrade.

## 1. Ephemeral, in-RAM SSH identities

- On login, the **Issuer** generates a fresh `ssh-ed25519` keypair in an
  in-process **Identity Vault** and signs a short-lived user certificate
  (default TTL 12 hours, `PROV_USER_CERT_TTL`), bound to the browser session with
  principals `fleet` + username.
- **Private keys never touch disk or the database.** Only certificate *metadata*
  is persisted in `ssh_certificates` (serial, principals, public key, validity,
  `key_id`). On logout the key is zeroized and its certificates revoked.
- A background loop renews certificates ~24h before expiry
  (`PROV_CERT_RENEW_BEFORE`) so active sessions don't break.
- **Unique per-host certificates.** Connecting to a host mints a credential scoped
  to that specific `(session, host)` pair — distinct key material and serial per
  host. The blast radius of any single credential is one host. The vault zeroizes a
  session's session-level **and** all per-host keys together on teardown.
- **Host-scoped principals.** Each certificate is stamped with a principal unique
  to its target host, `prov-h-<hostID>` (or `prov-login-h-<hostID>` for the
  login-only tier), alongside the fleet-wide `fleet` used only for the jump-host
  hop. Under lockdown each managed host trusts **only its own** scoped principal, so
  a certificate — even if its private key were somehow extracted — is **rejected by
  every host except the one it was minted for**, and cannot be replayed to reach a
  host the user was never granted. This also bounds the Ansible playbook runner: its
  run credential carries only the scoped principals of that run's target hosts, so a
  playbook that reads the key off the runner still can't escape to the rest of the
  fleet. Rollout is backwards compatible and gated by `PROV_HOST_SCOPED_ONLY` —
  see [§13](#13-migrating-to-host-scoped-principals).

## 2. Certificate authority hardening

- The CA private key is stored **encrypted at rest** in `ca_keys.private_enc`,
  encrypted with `PROV_CA_PASSPHRASE` (≥16 bytes, required in production). It
  never leaves the backend process. The CA **public** key is served unauthenticated
  at `GET /api/v1/certificates/ca/pub` — it is not secret (it is installed as
  `TrustedUserCAKeys` on every host); a co-located jump host uses it to self-trust.
- Every issued certificate has a unique, **never-reused serial** from
  `ssh_cert_serial_seq`, enabling precise revocation.
- **Revocation** is recorded in `cert_revocations` and published as a Key
  Revocation List via `GET /api/v1/certificates/krl`.
- **CA rotation** is trusted first, signing second, retired last: the new key signs
  only once every host and the jump host confirm it, and the previous key is retired
  explicitly (`POST /api/v1/certificates/ca/{id}/retire`) once nothing depends on it.
  Until retired, a key stays trusted — so after a rotation for a suspected compromise,
  **retire the old key**. See [certificate-lifecycle.md](./certificate-lifecycle.md).

## 3. HMAC-keyed, tamper-evident audit

- Every state change appends a row to `audit_events` where
  `hash = HMAC(PROV_AUDIT_HMAC_KEY, prev_hash || canonical(event))`, forming an
  append-only chain ordered by `seq`. The canonical event binds the row's
  **sequence, timestamp, and tenant** so none can be altered or reordered without
  breaking the chain.
- **The chain is keyed.** `PROV_AUDIT_HMAC_KEY` (≥32 bytes, **required in
  production** — the backend fails closed at boot without it) is what makes the
  chain *tamper-evident* rather than merely tamper-detecting: an attacker with
  write access to the database cannot forge a self-consistent chain without the
  key. Generate it with `openssl rand -hex 32` and keep it off-host with the other
  secrets. Without the key the chain would be unauthenticated. See
  [deployment.md](./deployment.md).
- `actor_name` is denormalized so accountability survives user deletion.
- **Verify integrity** with `GET /api/v1/audit/verify` →
  `{"intact": true, "brokenAtSeq": 0}`. A non-zero `brokenAtSeq` pinpoints the
  first altered/missing row. Run this on a schedule and alert on failure.
- **Export** the full chain with `GET /api/v1/audit/export` (streamed JSON) for
  off-box archival; archive to write-once/immutable storage for strongest
  guarantees.
- **Audit forwarding (SIEM).** Every audit event can additionally be streamed to
  an external collector — **syslog** (RFC 5424, UDP or TCP) or **HTTP JSON**.
  Forwarding is **off by default**, configured in the UI, and **best-effort**: the
  in-app hash-chained log remains the **system of record**, so a SIEM outage never
  blocks operations or breaks the chain. Use it to centralize/correlate events,
  not as a substitute for the tamper-evident chain.

## 4. Authentication & sessions

- **Passwords:** Argon2id hashing, stored separately from the user row in
  `user_credentials` (least privilege on reads). A configurable `password_policy`
  enforces length/complexity and a no-reuse `pw_history`. `must_change_pw` forces
  rotation; resets can require a change at next login.
- **Lockout:** `lockout_policy` (default 5 failed attempts → 15-minute lockout)
  via `failed_logins` / `locked_until`. Admins can unlock with
  `POST /users/{id}/unlock`.
- **Tokens:** short-lived **access JWTs** (HMAC, `PROV_JWT_SECRET`, default 15m)
  carried as `Authorization: Bearer`. Rotating **refresh tokens** (default 30d)
  are stored only as hashes (`sessions.refresh_hash`).
- **Cookies:** refresh (`prov_refresh`) and session-id (`prov_sid`) cookies are
  HttpOnly, `Secure` (when `PROV_COOKIE_SECURE=true`), and SameSite=Strict,
  scoped to `/api/v1/auth`. The CSRF cookie (`prov_csrf`) is JS-readable by
  design (double-submit).
- **MFA:** `mfa_methods` supports TOTP and WebAuthn (passkeys). MFA is optional by
  default and can be **enforced**: globally via the `require_mfa` setting (Users →
  *Require MFA for all*) or per user via the `require_mfa` flag. When required and
  no factor is enrolled, login issues **no session** until the user completes
  forced TOTP enrollment. Prefer passkeys (phishing-resistant) for internet
  exposure.
- **External identity providers (SSO).** In addition to local accounts, Provenance can
  delegate sign-on to an external IdP; each user carries an `auth_source`
  (`local` | `oidc` | `ldap`), and **external accounts cannot use a local
  password**. Both providers are configured in **Settings** (`System.Configure`)
  and support **find-or-provision** with **group→role mapping**:
  - **OIDC single sign-on** (Okta, Azure AD, Google, Keycloak, Authentik) over
    the authorization-code flow with **PKCE**. ID tokens are **JWKS-verified**
    (signature, issuer, audience, and nonce). The OIDC **client secret is sealed
    at rest** (`secretbox`, keyed by `PROV_CA_PASSPHRASE`) and never returned by
    the API.
  - **LDAP / Active Directory** sign-on via a service-account lookup followed by a
    user-bind password verification, with group→role mapping by **CN**. Supports
    `ldap://` / `ldaps://` and **StartTLS**; the **bind password is sealed at
    rest** (`secretbox`, keyed by `PROV_CA_PASSPHRASE`).
  - **Trade-off:** SSO **bypasses Provenance's local password and MFA** — the IdP is
    the authenticator, so enforce strong authentication (MFA, conditional access)
    at the IdP. Local-account controls (lockout, password policy, Provenance MFA) apply
    only to `auth_source=local` users.
- **Session reaping:** a background loop enforces idle (`PROV_SESSION_IDLE_TTL`)
  and absolute (`PROV_SESSION_ABSOLUTE_TTL`) limits even for connections that
  make no further HTTP requests. Logout, idle/absolute timeout, and account
  disable/terminate all **force-close live terminals and in-flight SFTP
  transfers** and revoke the session's certificates.

## 5. Authorization (RBAC)

- Authorization is enforced **server-side only**. Frontend permission checks are
  advisory. Every protected route is wrapped with `RequireAuth` +
  `RequirePermission("<Perm>")`.
- `Admin.All` (held by Super Administrators) is a wildcard that satisfies any
  check. Use it sparingly.
- **Host access** is a separate gate from the RBAC permission: even with
  `Host.Connect`, a user must reach the host via a **shared group**, a **direct
  user→host grant** (`host_users`), or an active **temporary grant** — super
  admins bypass. Enforced on every terminal, SFTP, and **OpenSCAP scan**
  (`UserCanAccessHost`). Users have no host access by default.
- **Root vs. login-only on the host** is gated by `Host.Sudo`. Each enrolled host
  has two shared accounts: a privileged one (`fleet`, NOPASSWD sudo) and a
  login-only one (`prov-login`, no sudo). The backend issues a certificate whose
  principal maps to the privileged account only when the user has `Host.Sudo` (or
  is a super admin); otherwise it maps to the login-only account. The split is
  enforced by sshd via `AuthorizedPrincipalsFile` (distinct principals per
  account), so a login-only certificate cannot open the sudo account. The
  principals are **host-scoped** (`prov-h-<hostID>` / `prov-login-h-<hostID>`),
  so the account split holds and the certificate is only valid on its own host.
  Both tiers still use unique per-user certs and are recorded and audited.
  - **What `Host.Sudo` covers.** The terminal, SFTP, and the **ad-hoc command
    runner** all honour the tier: without it you land in the login-only account and
    a `sudo` in your own command fails. The paths that have **no unprivileged
    mode** — Ansible playbook runs, applying OpenSCAP remediation, and
    support-bundle collection — instead **require `Host.Sudo` in addition to** their
    own permission, so withholding it is never silently ineffective. Background
    workers (health monitoring, scans, CVE collection, KRL distribution) run under a
    system identity and are not user-scoped at all.
  - **The certificate carries the tier, not the connection.** A login-only
    certificate deliberately omits the fleet-wide `fleet`, which is exactly why sshd
    refuses it the sudo account. That also means it cannot authenticate the
    jump-host hop, which trusts only `fleet` — so the two hops present **different**
    certificates: the session (or system) certificate for the jump host, the
    tier's certificate for the managed host.

  - **Deleting a host does not remove the grant by default.** The accounts and the
    `NOPASSWD` sudoers file survive removal from Provenance's inventory unless the delete
    asks for teardown (`?teardown=true`, or the checkbox in the delete dialog). For a
    host that is genuinely leaving, tear it down — otherwise a machine Provenance no longer
    manages or audits keeps a standing root account. See
    [host-enrollment-guide.md](./host-enrollment-guide.md#removing-provenance-from-the-machine-opt-in),
    and `scripts/prov-unenroll.sh` for hosts Provenance can no longer reach.

  > **Defaults are permissive.** `Host.Sudo` is seeded to **Administrator and
  > Operator**, so every builtin role that can open a terminal has root on hosts it
  > can reach. That preserved the pre-`Host.Sudo` behaviour (connect == root) on
  > upgrade; it is not a least-privilege default. To grant shell access without
  > root, create a custom role with `Host.Connect` and **without** `Host.Sudo`, or
  > remove `Host.Sudo` from Operator.
- **Automation permissions (admin-only by default).** Three permissions gate the
  Ansible/scheduling features and are granted to the Administrator role only:
  - **`Playbook.Run`** is effectively **arbitrary root-level command execution
    across hosts** — running a playbook applies changes on the targets through
    Provenance's SSH path. It is therefore admin-only by default and granted
    *separately* from `Playbook.Edit`. It is still **access-scoped** (the runner
    can only target hosts the user can reach, via `UserCanAccessHost`) and every
    run is **audited**. Treat granting it like granting root on the fleet.
  - **`Playbook.Edit`** — author, upload, edit, delete, validate/lint playbooks
    (no execution).
  - **`Schedule.Manage`** — create and manage scheduled scans and playbook runs.
    Note this is **not** currently paired with `Playbook.Run`: a schedule that runs
    a playbook is authorized by `Schedule.Manage` alone. It is admin-only by
    default; treat it as equivalent to `Playbook.Run` when composing custom roles.
- Prefer **least privilege**: narrow custom roles plus just-in-time approvals
  over broad standing access.
- **Attribute-based access control (ABAC).** Contextual **deny** policies layer on top of RBAC:
  block a connection RBAC would allow, by host environment/tags/protocol and time-of-day window,
  with role exemptions. Policies only restrict (never grant), super admins are always exempt, and
  denials are audited. Enforced at the terminal, RDP, SFTP, and command-runner. See
  [access-policies.md](./access-policies.md).

## 6. CSRF & transport

- State-changing, **cookie-authenticated** requests (`refresh`, `logout`) require
  the double-submit header `X-CSRF-Token` to match the `prov_csrf` cookie.
  Bearer-only API calls don't rely on cookies and are exempt.
- CORS is restricted to `PROV_PUBLIC_URL` (plus localhost dev origins) with
  credentials. Terminate TLS at the edge and set `PROV_COOKIE_SECURE=true`.

## 7. WebSocket terminal

- Browsers can't set `Authorization` on a WebSocket, so the **short-lived access
  token** is passed as the `?token=` query parameter and validated with
  `AuthenticateToken`. Because it is short-lived, exposure window is minimal —
  still, terminate TLS so the URL isn't observable on the wire.
- The endpoint re-checks `Host.Connect` and host authorization before opening the
  PTY.

## 8. SQL & input handling

- **All** database access uses parameterized SQL via the store layer — no string
  concatenation of user input.
- UUIDs and serials are parsed/validated before use; invalid input returns `400`.

## 9. Network isolation

- Managed hosts are reachable only through the **jump host** over a **WireGuard**
  overlay (OpenVPN in FIPS mode). The only inbound surface a managed host needs is
  the overlay endpoint; SSH is not exposed publicly.
- **Peer isolation** (`PROV_OVERLAY_PEER_ISOLATION`, on by default) makes that
  overlay strict **hub-and-spoke, not a mesh**: the jump host refuses to forward
  overlay traffic between two managed hosts, so each host can reach the jump host
  and nothing else. Without it, a single compromised host has direct L3 reach to
  every other host's SSH/RDP/WinRM port — an unbrokered, unaudited path around
  every other control in this document, and the natural route for lateral
  movement. It also keeps one tenant's or environment's hosts off another's at the
  network layer, behind the row-level separation multi-tenancy enforces in the
  database.
  - Nothing in Provenance needs host-to-host reachability: terminal sessions, SFTP, the
    health monitor, Ansible playbook runs (via `ProxyJump`), and the database and
    Kubernetes brokers all dial **from** the jump host, so none of them is a
    forwarded flow. Turn it off only for a deployment that genuinely needs managed
    hosts to talk to each other over the overlay.
  - Enforced at **both ends**, so neither has to be trusted alone:
    - **On the jump host**, a forwarding deny applied when the WireGuard hub comes
      up and when the OpenVPN server is provisioned. A jump host with no usable
      `iptables` backend logs the failure and keeps running — check for
      `overlay peer isolation ON` in its log, or `iptables -L FORWARD -v -n` for
      the rule and its drop counters.
    - **On each managed host**, so a host stays isolated even if the jump-host
      rule is removed, fails to apply, or a jump host outside Provenance's control
      never had it:
      - **WireGuard** — `AllowedIPs = <jump host>/32`. That one value does two
        jobs: the host cannot *address* a sibling, and it **drops a decrypted
        packet claiming to come from one**.
      - **OpenVPN** — the client protocol has no `AllowedIPs`, so enrollment
        installs `/etc/openvpn/prov/peer-isolation.sh` and hooks it as the
        config's `up` script. It drops anything entering or leaving the tunnel
        that is not the jump host. Running on `up` is what makes it survive a
        reboot (a bare `iptables` rule does not) and what gives it the tun device
        name, which OpenVPN assigns at runtime. The rules are scoped to that
        device, not the overlay subnet — a subnet-scoped rule would also match
        the host reaching its **own** overlay address over loopback and break any
        local service bound to it. Requires `script-security 2`, which the
        generated client config sets.
  - The hub's peer entries pin each host to a single `/32`, so a host also cannot
    forge another host's overlay source address toward the hub.
- **Migrating an existing fleet.** The host-side half only reaches hosts enrolled
  after the change; already-enrolled hosts keep the wide `AllowedIPs` they were
  given. A mixed fleet is fine — the two settings interoperate, and the jump-host
  deny covers everything meanwhile. To close the gap, either **re-enroll** each
  host (as with `PROV_HOST_SCOPED_ONLY`), or narrow it **in place with no tunnel
  downtime** — the live `wg set` takes effect without a new handshake, and the
  `sed` makes it survive a reboot:

  ```sh
  IF=wgprov                       # PROV_WG_INTERFACE
  JUMP=10.100.0.1                  # PROV_WG_JUMP_IP
  CONF=/etc/wireguard/$IF.conf
  JPUB=$(awk '/^PublicKey/{print $3; exit}' "$CONF")
  wg set "$IF" peer "$JPUB" allowed-ips "$JUMP/32"
  sed -i "s|^AllowedIPs *=.*|AllowedIPs = $JUMP/32|" "$CONF"
  ```

  To do it fleet-wide, `deploy/playbooks/overlay-peer-isolation.yml` is the same
  change as a playbook — paste it into **Playbooks → New**, set
  `prov_wg_interface`/`prov_wg_jump_ip` to match the deployment, and run it
  against every enrolled host. It is idempotent (a host already narrowed reports
  "nothing to do"), it changes the live interface before it touches disk and
  reverts if the jump host stops answering, and it refuses any config that is not
  a single-peer spoke — which is also what makes it safe to point at the whole
  inventory. Do **not** run either form against the jump host: the hub's peer
  entries are per-host `/32`s managed by enrollment, not this config.
- Host SSH host keys are pinned (`host_fingerprints`, `SHA256:…`) to detect MITM.

## 10. Secrets & configuration

- In `production`, the backend **refuses to start** without strong
  `PROV_JWT_SECRET` (≥32B), `PROV_CSRF_SECRET` (≥16B), and
  `PROV_CA_PASSPHRASE` (≥16B). In `development` it falls back to **insecure
  deterministic defaults** — never run production that way.
- Generate secrets with `openssl rand -hex 32`. Inject via your secret manager
  (`deploy/k8s/11-secret.yaml` for Kubernetes), not committed files.
- **`PROV_BACKUP_PASSPHRASE`** encrypts database backups (`openssl` AES-256-CBC,
  PBKDF2). If unset it **falls back to `PROV_CA_PASSPHRASE`**. Like the CA
  passphrase it is deliberately **not** stored in any backup — keep an offline
  copy in a password manager. See [break-glass.md](./break-glass.md) and
  [disaster-recovery.md](./disaster-recovery.md).
- **Other secrets encrypted at rest in the DB.** The SMTP / notification password
  is sealed (`secretbox`, keyed by `PROV_CA_PASSPHRASE`) and never returned by
  the API — like the CA private key, it is stored only as ciphertext.
- **External KMS / HSM (optional).** The CA and credential-vault master passphrases can be
  wrapped by an external KMS (HashiCorp Vault Transit, AWS KMS, Azure Key Vault, or GCP Cloud KMS)
  instead of living in the environment as plaintext — Provenance unwraps them once at boot, so a stolen
  disk or backup can't be decrypted without live KMS access. See [kms.md](./kms.md).
- **External secrets manager (optional).** A vault credential can be *external-backed*: instead of
  Provenance storing the material, it references a secret in an external manager (HashiCorp Vault KV) and
  fetches it on demand at point of use — no local copy is kept. See
  [external-secrets.md](./external-secrets.md).

## 11. Rate limiting & abuse resistance

- A per-IP **token-bucket rate limiter** throttles abusive clients, with a
  stricter budget on `/auth` and `/bootstrap` than the rest of the API
  (`PROV_AUTH_RATE_LIMIT_*` vs `PROV_RATE_LIMIT_*`; `0` disables). Over-limit
  requests get `429`. This complements — does not replace — per-account lockout.
- The client IP is taken from `X-Forwarded-For`, so it is only trustworthy when
  the app sits **behind a reverse proxy** that sets it. Never expose the backend
  directly to the internet. For internet-facing deployments add edge defenses
  (WAF, fail2ban, CAPTCHA) — see [internet-exposure.md](./internet-exposure.md).

## 12. Monitoring & response

- Scrape `GET /metrics` (Prometheus): HTTP request counts/latency plus session and
  gateway metrics. Alert on auth-failure spikes and audit-verify failures.
- `auth_events` provides a fast, queryable security event stream
  (`login_failure`, `lockout`, `mfa_*`, `pw_change`) independent of the audit
  chain.
- On suspected compromise: revoke affected certificates (or rotate the CA),
  disable/lock the user, verify the audit chain, and review `auth_events` and
  `ssh_sessions`. See [Disaster Recovery](./disaster-recovery.md).
- **Behavior analytics (UEBA).** The **Behavior** page surfaces access patterns that deviate from a
  user's baseline — off-hours access, first access to a host, a new source IP, and activity spikes —
  as advisory leads for investigation. See [behavior-analytics.md](./behavior-analytics.md).
- **Multi-site federation (optional).** A hub manages autonomous site instances over site-initiated,
  key-verified tunnels; each site enforces its own RBAC/policies and keeps its own authoritative audit
  chain (the hub is an authorization initiator, never a bypass). Off by default. See [federation.md](./federation.md).

## 13. Migrating to host-scoped principals

The model: **`fleet` is the jump-host principal; `prov-h-<hostID>` is the
managed-host principal.** Every SSH connection traverses the jump host, so every
certificate keeps `fleet` (to authenticate that hop) and also carries its target's
`prov-h-<hostID>`. Locking down means a **managed host stops trusting `fleet`** and
accepts only its own scoped principal — so a certificate minted for host A, even
though it carries `fleet`, is rejected by host B (which trusts only `prov-h-B`).
The jump host always keeps trusting `fleet` and is never locked down.

Because certificates always carry `fleet`, **there is no lockout window and no
required ordering** — a cert works on hosts whether or not they have been
re-enrolled under lockdown.

**Steps:**
1. Deploy the release (`git pull` → rebuild/restart). Nothing changes yet — hosts
   still trust `fleet`.
2. Set `PROV_HOST_SCOPED_ONLY=true` in `.env` and restart the backend
   (`make up-single`). Enrollment will now write scoped-only principal files, and
   system/playbook credentials include each target's scoped principal.
3. **Re-enroll every managed host** (Hosts → the host → *Re-enroll*, or the
   pipe/"no-install" script — that path always reinstalls the principal files).
   Each re-enrolled host rewrites `/etc/ssh/auth_principals/*` to trust only its
   `prov-h-<hostID>`, immediately refusing any other host's certificate. Terminal,
   SFTP, monitoring, scans, and playbook runs keep working throughout.
4. **Do NOT re-enroll the jump host** under lockdown — it must keep trusting
   `fleet`, or the first hop of every connection fails.

> Order is not load-bearing (certs always carry `fleet`), but the "no-install"
> re-enroll is the low-friction way to refresh a host — it always reinstalls the CA
> trust and principal files, whereas the "host already trusts CA" method skips that
> step and will not update the principals. If a host ever does become unreachable,
> re-enroll it (its bootstrap credentials, or the no-install script) to rewrite its
> principal files.

## 14. Service accounts & API tokens

Automation (CI/CD, IaC, monitoring) needs a non-human identity. A **service
account** is a `users` row flagged `is_service_account` with **no password** — it
cannot log in interactively or via SSO. It carries roles and group memberships
exactly like a human user, so it is subject to the same RBAC and host-access gates,
and audit records its username as the actor. Requires `ServiceAccount.Manage`
(seeded to Super Administrator + Administrator).

**API tokens** are a new standing-credential class that authenticates a service
account to the **REST API only**:

- Format `flt_<random>`, sent as `Authorization: Bearer flt_...`. `RequireAuth`
  routes any `flt_`-prefixed bearer to token auth; JWT session tokens are
  unaffected.
- **Hashed at rest.** Only a SHA-256 hash (`api_tokens.token_hash`) is stored; the
  plaintext secret is shown **once** at creation and is unrecoverable thereafter.
- **Optional expiry** (30/90/365 days or never) and **revocable** at any time
  (`revoked_at`); `last_used_at` is tracked (throttled) so stale tokens are
  identifiable.
- **Never implicitly super-admin.** A token only carries the roles/groups assigned
  to its service account. It **cannot open the terminal/SFTP WebSocket** — those
  require a session-bound SSH credential — so a leaked token cannot itself reach a
  managed host's shell.
- **Privilege-escalation guard.** A manager may only assign a service account roles
  whose permissions the manager themselves holds (super admins unrestricted), so
  `ServiceAccount.Manage` cannot be used to mint an identity more powerful than its
  creator.

> **Recommendation:** scope service accounts tightly (only the roles/groups the
> automation actually needs), prefer a bounded expiry over "never", and **rotate**
> tokens periodically — create the replacement, cut over, then revoke the old one.
> Treat the one-time secret like any other high-value credential (inject via a
> secret manager, never commit it).

## 15. MFA recovery codes

One-time backup codes let a user complete MFA when their TOTP/WebAuthn factor is
lost. They are a genuine second-factor bypass path, so they are handled like the
factors themselves:

- **Hashed storage.** 10 codes are generated at once, shown **once**, and stored
  only as SHA-256 hashes (`mfa_recovery_codes`) — never decryptable.
- **Single-use.** Each code is consumed on first successful use via the existing
  MFA verify path; a used code cannot be replayed.
- **Regeneration invalidates the old set.** Generating a new batch discards all
  previously issued codes. Self-service generation is refused until a second factor
  (TOTP or passkey) is already confirmed.
- **Lockout still applies.** Recovery codes are entered at the normal MFA prompt,
  so failed attempts feed the same `lockout_policy` as any other MFA failure — a
  code cannot be brute-forced around the lockout.

## 16. Live session shadowing

Provenance supports **read-only, real-time viewing of an active terminal session** for
four-eyes oversight of privileged access. It is an observation control, not a
control channel:

- **One-way / read-only.** The watcher sees the operator's exact output at the
  operator's terminal dimensions but **sends no input** — shadowing can never
  inject commands into the watched session.
- **Watching is itself audited.** Every observation writes a `session.watch` event
  (who watched which session, when). Silent oversight is therefore impossible; the
  act of watching is on the tamper-evident record like any other privileged action,
  which matters for consent and accountability.
- Requires `Session.Watch` (seeded to Super Administrator, Administrator, Auditor).
  It is distinct from — and complements — after-the-fact recording/replay.

## 17. Session-recording encryption at rest

Terminal and desktop sessions are recorded for after-the-fact replay. Set
**`PROV_RECORDING_KEY`** (≥32 bytes, `openssl rand -hex 32`) to encrypt those
recordings **at rest with AES-256-GCM**. One key covers **both** recording types:

- **SSH sessions** — the asciicast stream the backend writes.
- **RDP / Windows desktop sessions** — the Guacamole recording. Because **guacd
  owns the live write path**, an RDP recording is written by guacd during the
  session and **finalized-encrypted at session end** by the backend (rather than
  streamed encrypted). SSH recordings are encrypted as they are written.

Notes:

- The key is **optional but recommended**; the backend **logs a warning at boot
  when it is unset** and stores recordings in plaintext.
- Enabling the key encrypts only **new** recordings. **Existing plaintext
  recordings still play** — replay transparently handles both encrypted and
  plaintext files, so you can turn encryption on without a migration.
- Losing the key makes encrypted recordings **unrecoverable**. Keep it off-host
  with the other production secrets, and include it in your backup/DR material.

## 18. Post-quantum key exchange

Provenance can make every connection it opens, and every overlay tunnel it runs, use
**hybrid post-quantum key exchange** (ML-KEM-768 with X25519 or a NIST curve), against
traffic recorded now and decrypted later. Off by default; Settings → Infrastructure →
Post-quantum cryptography. **Prefer** uses it wherever the other end can and falls back to
classical; **Require** refuses classical key exchange outright and takes hosts older than
OpenSSH 9.9 offline — the card lists them before it is saved. Each host's own sshd and
overlay key are set per host, through a change the host undoes by itself unless Provenance
proves from a new connection that it is still reachable. Signatures (certificates, host
keys) stay classical: one cannot be forged after the fact. See
[post-quantum.md](./post-quantum.md).

## Security checklist (production)

- [ ] Strong `PROV_JWT_SECRET`, `PROV_CSRF_SECRET`, `PROV_CA_PASSPHRASE` set.
- [ ] `PROV_AUDIT_HMAC_KEY` and `PROV_ANSIBLE_RUNNER_TOKEN` set (both required in
      production; backend fails closed without them). `PROV_RECORDING_KEY` set to
      encrypt session recordings at rest.
- [ ] `PROV_ENV=production`, `PROV_COOKIE_SECURE=true`, TLS at the edge.
- [ ] `PROV_ALLOW_BOOTSTRAP=false` after initial setup.
- [ ] **Require MFA** globally (or per user); prefer passkeys.
- [ ] Per-IP rate limits set; app only reachable behind a reverse proxy.
- [ ] Scheduled `audit/verify` with alerting; audit exports archived immutably.
- [ ] Least-privilege roles; `Admin.All` limited to break-glass accounts.
- [ ] Service-account API tokens scoped tightly, given a bounded expiry, and rotated.
- [ ] CA public key distributed; rotation and revocation procedures rehearsed.
- [ ] Managed hosts reachable only via jump host + WireGuard.
- [ ] Overlay peer isolation left on (`PROV_OVERLAY_PEER_ISOLATION=1`); confirmed
      with `overlay peer isolation ON` in the jump host's log.
- [ ] `PROV_HOST_SCOPED_ONLY=true`, then re-enroll each managed host (not the jump host).
- [ ] Database and recordings backed up and restore-tested.
