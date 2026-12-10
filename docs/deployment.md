# Provenance — Deployment Guide

How to stand up the **entire system**: the application stack (backend, frontend,
PostgreSQL, Redis), the SSH egress path (jump host + WireGuard), and the
production hardening. For putting the UI on the public internet behind a reverse
proxy, see [internet-exposure.md](./internet-exposure.md).

---

## 1. Architecture recap

```
Operators ──HTTPS/WSS──> Reverse proxy ──> frontend (nginx) ──/api──> backend (Go)
                                                                         │ sole SSH client
                                                              ┌──────────┴───────────┐
                                                              │ Postgres   Redis      │
                                                              └──────────┬───────────┘
                                                                         │ SSH (ephemeral cert)
                                                                  Jump host (WireGuard server)
                                                                         │ WireGuard overlay
                                                                  Managed Linux hosts
```

- The **browser never speaks SSH** and never holds a key. The backend is the only
  SSH client; it dials each host through the jump host over WireGuard using a
  short-lived, per-(user,host) certificate.
- The compose stack also starts an **`ansible-runner` sidecar** — an internal-only
  container (not published on the host) that validates/lints and runs Ansible
  playbooks so the lean Go backend never needs a Python toolchain. The backend
  reaches it at `PROV_ANSIBLE_RUNNER_URL` (default `http://ansible-runner:8000`).
- It also starts a **`grype-scanner` sidecar** (built from `deploy/grype-scanner`)
  — another internal-only container that runs Anchore Grype for CVE vulnerability
  scanning. The backend posts each host's package databases to it and reaches it at
  `PROV_GRYPE_SCANNER_URL` (default `http://grype-scanner:8000`). Building the
  image needs **internet at build time** to install grype; the CVE database is
  **not** baked in — it is loaded at runtime via **Update online** or **Import
  offline** and persists in the `grype-db` volume.
- **You provide:** a host for the app stack (Docker), a **jump host** reachable
  from your managed hosts on a UDP WireGuard port, and the managed hosts
  themselves. The bundled test fabric provides all of this locally for evaluation.

---

## 2. Prerequisites

- Docker + Docker Compose (the only hard requirement for the app stack — no local
  Go/Node/Postgres toolchain needed).
- A **jump host** running WireGuard + OpenSSH that the backend can SSH to and that
  your managed hosts can reach on UDP (default 51820). You can **co-locate it as a
  container** on the same Docker server (single-server deployment, §5a) or run it
  on a separate box (§5b).
- TLS termination for production (a reverse proxy such as Nginx Proxy Manager,
  Caddy, or an ingress controller) with a certificate (e.g. Let's Encrypt).

---

## 3. Configuration (environment)

All configuration is environment variables, so the same image runs everywhere.
Start from a template:

```sh
cp .env.example .env                 # local / evaluation
cp .env.production.example .env      # production starting point
```

Keep `.env` at the **repo root** and always use the `make` targets (or pass
`--env-file .env` to `docker compose` yourself). Compose otherwise loads `.env`
from the compose file's directory (`deploy/compose/`), silently ignoring your
settings and falling back to defaults.

Generate strong secrets (required in production):

```sh
openssl rand -hex 32   # PROV_JWT_SECRET
openssl rand -hex 32   # PROV_CSRF_SECRET
openssl rand -hex 32   # PROV_CA_PASSPHRASE          (encrypts the SSH CA key at rest)
openssl rand -hex 32   # PROV_AUDIT_HMAC_KEY         (keys the tamper-evident audit chain)
openssl rand -hex 32   # PROV_ANSIBLE_RUNNER_TOKEN   (backend ⇄ ansible-runner shared secret; ≥16 bytes suffices)
openssl rand -hex 32   # PROV_RECORDING_KEY          (optional: encrypts session recordings at rest)
```

> **Required in production.** In addition to `PROV_JWT_SECRET`, `PROV_CSRF_SECRET`,
> and `PROV_CA_PASSPHRASE`, a production backend (`PROV_ENV=production`) **fails
> closed at boot** unless **`PROV_AUDIT_HMAC_KEY`** and **`PROV_ANSIBLE_RUNNER_TOKEN`**
> are also set (see the table below). Set all of them before the first production
> start.

> Many rows below (session lengths, time limits, monitoring, retention) are **Settings values** now (Settings → Authentication,
> Infrastructure, Maintenance; the [admin guide](./admin-guide.md#settings-and-the-environment)
> lists each with its card). Their variables still work as starting values, and
> a value saved in Settings wins. `make env` generates every secret.


Key variables (full list in `.env.example`):

| Variable | Purpose |
|---|---|
| `PROV_ENV` | `development` or `production` |
| `PROV_PUBLIC_URL` | Public HTTPS URL; drives CORS, cookies, WebAuthn |
| `PROV_JWT_SECRET` | Access-token signing (**≥32 bytes** — production refuses to start below this) |
| `PROV_CSRF_SECRET` | CSRF signing (≥16 bytes) |
| `PROV_CA_PASSPHRASE` | Encrypts the internal SSH CA private key at rest |
| `PROV_AUDIT_HMAC_KEY` | **Required in production** (≥32 bytes). Keys the HMAC that chains the tamper-evident audit log, binding each event's sequence, timestamp, and tenant. Without it the chain is unauthenticated (anyone who can write the table can forge a consistent chain). Generate with `openssl rand -hex 32`; the backend **fails closed at boot** if unset in production. See [security-guide.md](./security-guide.md) |
| `PROV_ANSIBLE_RUNNER_TOKEN` | **Required in production** (≥16 bytes). Shared secret the backend presents to the `ansible-runner` sidecar; the sidecar rejects unauthenticated calls. **Must match on both** the backend and the `ansible-runner` container. Generate with `openssl rand -hex 32`; the backend **fails closed at boot** if unset in production |
| `PROV_RECORDING_KEY` | *(optional, ≥32 bytes)* AES-256-GCM at-rest encryption of session recordings — **both** SSH (asciicast) **and** RDP/Guacamole streams. The backend **warns if unset** and stores recordings in plaintext. Generate with `openssl rand -hex 32`. Enabling it later encrypts only new recordings; existing plaintext recordings still play. Losing the key makes encrypted recordings unrecoverable — keep it off-host with the other secrets |
| `POSTGRES_PASSWORD` | Database password |
| `PROV_COOKIE_SECURE` | Defaults to `true` when `PROV_PUBLIC_URL` is https, `false` otherwise |
| `PROV_SESSION_IDLE_TTL` / `_ABSOLUTE_TTL` | Session inactivity / hard-cap lifetimes |
| `PROV_REFRESH_TOKEN_TTL` | Refresh-cookie lifetime (shorten for internet exposure) |
| `PROV_USER_CERT_TTL` | Ephemeral user-cert lifetime (default 12h, auto-renewed) |
| `PROV_CA_ROTATE_AFTER` | Age at which the active SSH CA key triggers a rotation reminder (default `8760h` = 365d) |
| `PROV_RATE_LIMIT_*` / `PROV_AUTH_RATE_LIMIT_*` | Per-IP rate limits (0 disables) |
| `PROV_JUMP_HOST` / `PROV_JUMP_USER` | Jump host `host:port` + login user |
| `PROV_WG_SUBNET` / `PROV_WG_JUMP_IP` / `PROV_WG_PORT` | WireGuard overlay |
| `PROV_WG_JUMP_ENDPOINT` | Public `host:port` managed hosts dial to reach the jump |
| `PROV_OVERLAY_PEER_ISOLATION` | Keep the overlay strict hub-and-spoke — a forwarding deny on the jump host, plus `AllowedIPs = <jump>/32` in each newly enrolled host's WireGuard config (default `1`; **leave it on** unless the deployment genuinely needs host-to-host overlay traffic). Set on the jump host as well as the backend, so the WireGuard hub applies it at start-up |
| `PROV_ALLOW_BOOTSTRAP` | `false` after the first admin exists (also self-seals) |
| `PROV_BACKUP_DIR` | Where encrypted DB backups are written (default `/var/lib/prov/backups`, the `backups` volume) |
| `PROV_BACKUP_PASSPHRASE` | Encrypts DB backups (`openssl` AES-256); falls back to `PROV_CA_PASSPHRASE` if empty — in **production set a distinct value** (must differ from `PROV_CA_PASSPHRASE`) and keep it **off-host** |
| `PROV_VAULT_PASSPHRASE` | Encrypts stored credentials (the secrets vault) at rest (secretbox). **Required in production** to use the credential vault, and **must differ from `PROV_CA_PASSPHRASE`**; falls back to it in development only. Losing it makes stored credentials unrecoverable |
| `PROV_ANSIBLE_RUNNER_URL` | Base URL of the `ansible-runner` sidecar (default `http://ansible-runner:8000`) |
| `PROV_GRYPE_SCANNER_URL` | Base URL of the `grype-scanner` sidecar for CVE scans (default `http://grype-scanner:8000`) |
| `PROV_NETSCAN_URL` | Base URL of the `net-scanner` sidecar for network scans (default `http://net-scanner:8001`; the single-server layout sets `http://jumphost:8001`, the scanner sharing the jump host's network namespace) |
| `PROV_NETSCAN_TOKEN` | Shared secret sent to the net-scanner (`X-Netscan-Token`); the sidecar's `NETSCAN_TOKEN` must match. Network scans are unavailable until set; nothing else depends on it. Upgrade bundles generate it. `openssl rand -hex 32` |
| `PROV_NETSCAN_TIMEOUT` | Per-address network-scan request timeout (default `12h`). Keep it larger than the net-scanner's `NETSCAN_TIMEOUT` (seconds, default `21600` = 6 h), which caps one address end to end; this one also counts time queued at the sidecar |
| `PROV_NETSCAN_INCLUDE_JUMPHOST` | Let network scans target the jump host (default `false`) |
| `PROV_NETSCAN_HOST_RATE` | nuclei requests/second when network-scanning an **enrolled** host (default `300`). Range scans and hosts that are not enrolled — typically switches, routers and access points — use the scanner's own, lower `NETSCAN_NUCLEI_RATE` (default `100`). Capped by `NETSCAN_NUCLEI_RATE_MAX` (default `500`) |
| `PROV_ACTIVITY_RETENTION` / `PROV_AUDIT_RETENTION` | Operational-history retention windows (`0` = keep forever) |
| `PROV_MONITOR_CONCURRENCY` | Parallel host health checks (default `6`; keep under the jump host's sshd `MaxStartups`) |
| `PROV_MONITOR_OFFLINE_CONFIRMATIONS` | Consecutive failed probes before an online host is marked offline and alerted — also applies to marking an online host's overlay tunnel down (default `3`; `1` = flip on a single failure) |
| `PROV_MONITOR_CONFIRM_DELAY` | Wait between the confirming re-probes (default `10s`) |
| `PROV_METRIC_HISTORY_SAMPLE` / `PROV_METRIC_HISTORY_RETENTION` | Host-metric time-series sample interval / retention (default `5m` / `720h`) |
| `TZ` | *(optional)* server timezone for the backend; schedules compute next-run in this zone (default `UTC`) |

> **Backups** are produced under **Settings → Backup & Restore** (encrypted,
> schedulable, with retention) and written to `PROV_BACKUP_DIR`. See
> [break-glass.md](./break-glass.md) and [disaster-recovery.md](./disaster-recovery.md).
> The `TZ` env sets the server timezone, but the **in-app Time zone setting is
> preferred** for schedule display/computation.
>
> **Notifications** (SMTP email + webhooks) are configured **in the UI**
> (Settings → Notifications) — no environment variables needed; the SMTP password
> is encrypted at rest.
>
> **Single sign-on** (OIDC and LDAP/Active Directory) and **audit forwarding** to a
> SIEM (syslog or HTTP JSON) are likewise configured **in the UI** (Settings) — no
> environment variables needed. The OIDC client secret and LDAP bind password are
> encrypted at rest. See [security-guide.md](./security-guide.md).

### Scale & capacity

The default configuration comfortably manages **hundreds of hosts** on a single
app-stack server. Scaling to **thousands** requires two changes:

- **A wider overlay subnet.** The default `PROV_WG_SUBNET` sizes the WireGuard
  address pool; a few hundred hosts exhaust a `/24`. For thousands, use a larger
  block (e.g. a **`/16`**, giving ~65k addresses) *before* enrolling at scale —
  the subnet is fixed at the pool's creation. Set it consistently on the backend
  and the jump host.
- **Tuned monitor concurrency.** Raise `PROV_MONITOR_CONCURRENCY` (default `6`)
  so health checks keep up across a large fleet, but keep it **under the jump
  host's sshd `MaxStartups`** so probes aren't throttled or dropped.

See [architecture.md](./architecture.md) for the underlying model.

---

## 4. Local / evaluation stack

The fastest way to see the whole system working end-to-end:

```sh
make up        # Postgres, Redis, backend, frontend + SSH test fabric (jump + 2 hosts)
make trust     # seed the test-fabric hosts with the backend's CA (run once per `make up`)
```

Open <http://localhost:5173>, complete the **bootstrap wizard** to create the
first Super Administrator, then enroll a fabric host and connect a terminal. See
[operations.md](./operations.md). `make down` stops; `make clean` removes volumes
(destroys data).

---

## 5. Production stack (Docker Compose)

Common to both layouts:

1. **Configure** `.env` from `.env.production.example`: real secrets, your
   `PROV_PUBLIC_URL`, `PROV_COOKIE_SECURE=true`, `PROV_ALLOW_BOOTSTRAP=false`
   (after first run), and `PROV_WG_JUMP_ENDPOINT` set to the jump host's
   **publicly routable** `host:port` (not an internal name) — this is what your
   managed hosts dial over UDP.
2. **Persist data.** PostgreSQL data, recordings, and encrypted backups live in
   named volumes (`pgdata`, `recordings`, `backups`); back them up and store the
   backup files off-host (see [disaster-recovery.md](./disaster-recovery.md) and
   [break-glass.md](./break-glass.md)). Point the DB at a managed Postgres in
   production by overriding `PROV_DATABASE_URL`.
3. **Front it with TLS.** Put a reverse proxy in front, terminate HTTPS, and
   forward to the `frontend` container (which proxies `/api` to the backend).
   Only the proxy should be internet-reachable. Reverse-proxy, rate-limit, and
   WAF guidance is in [internet-exposure.md](./internet-exposure.md).
4. **Bootstrap.** Browse to the URL, create the Super Administrator, then set
   `PROV_ALLOW_BOOTSTRAP=false` and restart the backend.
5. **Load the CVE database.** The `grype-scanner` sidecar starts with an **empty**
   CVE DB. Before running vulnerability scans, load it once from **Vulnerabilities
   → CVE database → Update online** (needs the backend/sidecar to reach the
   internet) or **Import offline** a pre-downloaded Grype DB archive (air-gapped).
   The DB persists in the `grype-db` volume.

> **Building the `grype-scanner` image** (part of `make build` / `up-*`) fetches
> grype and therefore needs **internet at build time**; the CVE DB itself is loaded
> at runtime, not baked in. On restart, the backend reconciles any scans left
> in-flight.

### 5a. Single server (co-located jump host)

Run **everything on one Docker host** — database, cache, backend, frontend, and
the WireGuard jump host:

```sh
make up-single   # app stack + deploy/compose/docker-compose.jumphost.yml
```

The bundled jump host:

- **publishes** the WireGuard UDP port (`PROV_WG_PORT`, default 51820) so remote
  managed hosts can reach it — **open that UDP port on the host firewall**;
- **auto-trusts the Provenance CA** by polling the backend's public CA endpoint
  (`GET /api/v1/certificates/ca/pub`) — no manual trust step, and it tracks CA
  rotation automatically;
- **persists** its WireGuard keypair + peers (`jump_wg`) and SSH host key
  (`jump_ssh`) on volumes, so restarts/upgrades don't break enrolled hosts or
  `known_hosts` pinning.

Set `PROV_WG_JUMP_ENDPOINT=<server-public-host>:51820` in `.env` so enrolled
hosts dial the right address. The backend reaches the jump host internally at its
default `jumphost:22`.

> Co-locating is ideal for small/single-server deployments. For larger or
> higher-security setups, keep the jump host on a separate minimal box (§5b) so
> public WireGuard ingress isn't on the control-plane server.

To manage the Provenance server itself as a host, enroll it with the **Directly
reachable / skip WireGuard** option: a host co-located with the jump host can't run
a second WireGuard endpoint on the jump's port, so enrollment skips the overlay and
the gateway reaches it at its management address through the jump host (see the
[Host Enrollment Guide](./host-enrollment-guide.md)).

### 5b. External jump host (separate box)

Run only the app stack and point it at a jump host you operate elsewhere:

```sh
make up-app      # or: docker compose --env-file .env -f deploy/compose/docker-compose.yml up -d
```

Set `PROV_JUMP_HOST` / `PROV_JUMP_USER` to your jump host, ensure it trusts the
Provenance CA (`GET /api/v1/certificates/ca/pub`) and runs WireGuard on
`PROV_WG_JUMP_ENDPOINT`. See §6.

### Other deployment targets

`deploy/` also contains Kubernetes manifests (`deploy/k8s`), a **Helm chart
(`deploy/helm/provenance`)**, and systemd units (`deploy/systemd`) for non-Compose
environments. They consume the same environment variables described above.

#### Kubernetes / Helm

Install the chart at **`deploy/helm/provenance`**:

```sh
helm install provenance deploy/helm/provenance \
  --namespace provenance --create-namespace \
  -f my-values.yaml
```

The default chart deploys the **backend**, **frontend**, and an **in-chart
PostgreSQL** primary. The two sidecars — **`ansibleRunner`** (playbook lint/run)
and **`grypeScanner`** (CVE scans) — are **toggleable** via `ansibleRunner.enabled`
and `grypeScanner.enabled` (both default `true`; disable either if you don't use the
feature). Point at an external database with `postgres.enabled=false` +
`postgres.externalDatabaseUrl` for real HA.

Provide the same secrets as Compose through the chart's **`secrets.*`** values
(rendered into a Kubernetes `Secret`, or supply your own with
`secrets.create=false` + `secrets.existingSecret`). In production the backend
**fails closed at boot** unless these are real values (generate each with
`openssl rand -hex 32`; **never commit them** — use `--set`, a sealed Secret, or an
External Secret):

| Value | Maps to | Required |
|---|---|---|
| `secrets.jwtSecret` | `PROV_JWT_SECRET` | yes |
| `secrets.csrfSecret` | `PROV_CSRF_SECRET` | yes |
| `secrets.caPassphrase` | `PROV_CA_PASSPHRASE` | yes |
| `secrets.auditHmacKey` | `PROV_AUDIT_HMAC_KEY` | yes |
| `secrets.ansibleRunnerToken` | `PROV_ANSIBLE_RUNNER_TOKEN` (also read by the `ansible-runner` Deployment) | yes |
| `secrets.vaultPassphrase` | `PROV_VAULT_PASSPHRASE` (must **differ** from `caPassphrase`) | for the credential vault |
| `secrets.backupPassphrase` | `PROV_BACKUP_PASSPHRASE` (must **differ** from `caPassphrase`) | for encrypted backups |
| `secrets.recordingKey` | `PROV_RECORDING_KEY` | optional (recording encryption) |

##### The image builder is not in the chart, deliberately

Everything else here ships a manifest; the builder (`deploy/builder-runner`)
does not. It drives builds through a node's Docker socket, and a privileged pod
holding that socket is **node-level root, reachable by anything that can reach
the pod** — a materially different proposition in a shared cluster than on a
single Docker host, and useless on a containerd-only node. Doing it properly
means BuildKit or Kaniko in a pod, with its own cache and registry story: a
different design, not a translated compose file. Shipping a privileged
translation of one would be offering an option that had not actually been
thought through.

Run the builder on a Docker host instead and point the cluster at what it
produces. `PROV_BUILDER_RUNNER_URL` is a URL precisely so the builder need not
live where the backend does; leave it unset and the build routes answer `501`
and say why. **The rest of imaging — rollouts, machines, heartbeats, the
artefact library — runs on Kubernetes unchanged.** Only building is affected.
See [imaging.md](imaging.md).

---

## 6. The jump host & WireGuard

The jump host is the single egress point. It must:

- run OpenSSH and **trust the Provenance CA** (so the backend can SSH in with its
  system certificate) — `PROV_JUMP_USER` maps to the `fleet` principal;
- run WireGuard as the overlay server on `PROV_WG_PORT`, with its public key
  readable at `/etc/wireguard/publickey`;
- be reachable from managed hosts at `PROV_WG_JUMP_ENDPOINT` (UDP).

Enrollment adds each managed host as a WireGuard **peer** on the jump host
automatically, retiring any stale peer that still claims the same overlay
address (a re-enrollment's previous key, or a deleted host's leftover); host
deletion removes the peer again. The container uses userspace `wireguard-go`,
so it needs no kernel module — it runs on any Linux Docker host with
`NET_ADMIN` + `/dev/net/tun` (already set in the overlay).

The **co-located** jump host (§5a) satisfies all three requirements automatically:
it self-trusts the CA on boot, generates and persists its WireGuard keypair, and
re-applies persisted peers on restart. For an **external** jump host you establish
CA trust once (install `GET /api/v1/certificates/ca/pub` as `TrustedUserCAKeys`,
principal `fleet`) and run WireGuard yourself.

---

## 7. Post-deploy hardening checklist

- [ ] `PROV_ENV=production`, `PROV_COOKIE_SECURE=true`, HTTPS + HSTS at the proxy.
- [ ] Strong `PROV_JWT_SECRET`, `PROV_CSRF_SECRET`, `PROV_CA_PASSPHRASE`.
- [ ] `PROV_AUDIT_HMAC_KEY` and `PROV_ANSIBLE_RUNNER_TOKEN` set (both **required**;
      backend fails closed without them). `PROV_RECORDING_KEY` set to encrypt
      recordings at rest.
- [ ] `PROV_ALLOW_BOOTSTRAP=false` once the first admin exists.
- [ ] **Require MFA** for all users (Users → *Require MFA for all*) or per user.
- [ ] Per-IP rate limits set; `lockout_policy` tuned (Settings/Security).
- [ ] Only the reverse proxy is internet-reachable; DB/Redis/jump/WireGuard stay
      internal.
- [ ] `PROV_JUMP_KNOWN_HOSTS` set so the gateway pins the jump host key.
- [ ] **Encrypted, scheduled backups** enabled (Settings → Backup & Restore) with
      retention, written to `PROV_BACKUP_DIR` and copied **off-host**; recordings
      backed up; `PROV_BACKUP_PASSPHRASE` (and `PROV_CA_PASSPHRASE`) stored
      off-server. Restore-tested — see [break-glass.md](./break-glass.md).
- [ ] Review the **System Health** admin page — it surfaces component status and
      flags when the active SSH CA key exceeds `PROV_CA_ROTATE_AFTER` (default
      365d) so rotation can be scheduled. Use it to verify the stack after deploy
      and upgrades.

---

## 8. Upgrades

> **Set the new required secrets before restarting.** The 2.0.0 release adds two
> production-required variables — **`PROV_AUDIT_HMAC_KEY`** and
> **`PROV_ANSIBLE_RUNNER_TOKEN`** (§3). An existing production deployment **must
> set both in `.env` before the next restart**, or the backend **fails closed at
> boot** and will not come back up. Generate each with `openssl rand -hex 32`, and
> make `PROV_ANSIBLE_RUNNER_TOKEN` identical on the backend and the
> `ansible-runner` container. Optionally set `PROV_RECORDING_KEY` at the same time
> to encrypt new recordings at rest.

**Database migrations apply automatically on backend start**
(`PROV_MIGRATE_ON_START=true`), in order, and are logged (`migrations applied …
versions=[…]`). Recordings and certificates survive restarts; ephemeral in-RAM keys
are re-issued on the next authenticated request.

### In-app (signed `.provup` bundle) upgrades — read this first

The in-app updater (Settings → Maintenance → Updates → Install) loads the bundle's
container images and then recreates the stack **using the compose files
bind-mounted from your on-disk checkout** — *not* files carried in the bundle. That
has one consequence that matters on every release which changes compose structure
(a new **required** env var, a new or removed service, changed mounts/ports):

> **⚠️ When a release changes compose structure, sync your checkout to the new tag
> *before* clicking Install.** Otherwise the updater recreates the new images against
> your *old* service definitions — the new backend never receives the new env
> wiring, fails closed, and the update rolls back (the health-gate reports
> `lookup backend … no such host` as the crash-looping container's DNS alias flaps).

The correct order for such a release (2.0.0 is one — it adds the two required
secrets above, removes the Redis service, and adds resource limits):

```bash
# 1. Sync the checkout to the release tag so the bind-mounted compose has the new
#    wiring. (The GitHub remote is 'origin' on the deployment host.)
cd <checkout>
sudo git fetch origin --tags
sudo git checkout vX.Y.Z            # detached HEAD at the tag is expected
sudo chown -R <owner>:<owner> .     # if git left root-owned files

# 2. Set any newly-required secrets in .env (the updater's config migration will
#    also generate absent ones, but setting them here removes any doubt):
printf '\nPROV_AUDIT_HMAC_KEY=%s\nPROV_ANSIBLE_RUNNER_TOKEN=%s\nPROV_RECORDING_KEY=%s\n' \
  "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" >> .env

# 3. Now upload the .provup bundle in the UI and Install. Verify afterwards:
curl -fsS http://localhost:8080/version   # -> the new version
docker compose ps                         # all services healthy
```

A rollback is non-disruptive: the previous version keeps running until an install
succeeds, so a failed attempt leaves you exactly where you started.

### Plain `docker compose` upgrades

If you upgrade by pulling/rebuilding images and running `docker compose up -d`
directly (rather than the in-app bundle), your working tree already carries the new
compose, so only the secrets step above applies. **After adding vulnerability
scanning**, rebuild so the new `grype-scanner` service is present, then **load the
CVE database once** (Vulnerabilities → CVE database → Update online or Import
offline). It persists in the `grype-db` volume across subsequent upgrades.

---

## 9. Recovery & operations

- Out-of-band admin recovery (locked out, reset MFA, rotate CA) uses the
  `provctl` CLI baked into the backend image — see
  [disaster-recovery.md](./disaster-recovery.md).
- Day-to-day flows (enroll, connect, transfer, approvals, MFA) are in
  [operations.md](./operations.md); end-user usage in [user-guide.md](./user-guide.md).
