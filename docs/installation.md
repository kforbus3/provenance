# Installation Guide

This guide takes you from nothing to a running Provenance you can sign in to.
It covers the common **single-server** deployment (the application stack plus a
co-located jump host, all via Docker Compose). For production topologies, Kubernetes/
Helm, an external jump host, and the full hardening checklist, see the
[Deployment Guide](./deployment.md); to put the UI on the public internet, see
[Internet Exposure](./internet-exposure.md).

- **Audience:** whoever is standing the system up for the first time.
- **Result:** a running stack, a first administrator account, and a verified sign-in.
- **Time:** ~15 minutes on a prepared host.

---

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| A Linux host | 2 vCPU / 4 GB RAM is comfortable to start; more for large fleets. |
| Docker + Docker Compose v2 | `docker --version` and `docker compose version` should both work. |
| `git` and `make` | Used to fetch the source and drive the stack. |
| Outbound network | For pulling images and (optionally) the CVE database. Air-gapped installs are supported — see §7. |

Optional, enabled later:

- **A domain name + TLS** for production (terminate TLS at a reverse proxy — see the Deployment and Internet-Exposure guides).
- **A local Ollama instance** if you want the "Ask Provenance" AI assistant (configured in the UI, not required to run).

> Provenance is the SSH control plane for your fleet. Install it on a host you
> trust and can lock down — it holds the SSH certificate authority.

---

## 2. Get the code

```bash
git clone https://github.com/kforbus3/provenance.git
cd provenance
```

---

## 3. Configure

Create `.env` with every secret already generated:

```bash
make env
```

For a production server, start from the production profile instead:

```bash
make env-production
```

Either way the file is created mode `0600` with all twelve secrets filled in, and
an existing `.env` is never touched (regenerating a secret an install already uses
would lock it out of its own CA key, audit chain and backups). Then edit two lines,
three on a single-server install:

| Setting | Set it to |
|---|---|
| `PROV_ENV` | `production` for any real deployment (it refuses to start with missing or weak secrets) |
| `PROV_PUBLIC_URL` | The URL users reach, e.g. `https://provenance.example.com`. Secure cookies, passkeys and single sign-on all follow from it |
| `PROV_WG_JUMP_ENDPOINT` | `make up-single` only: the address:port managed hosts dial to reach the jump host (public or LAN IP/DNS + UDP port) |

That is everything Provenance needs to start. Session lengths, rate limits, scan
and playbook time limits, the log collector, retention, the update channel, and
which sections the menu shows are all set in **Settings** after you sign in, and
apply without a restart ([Settings and the
environment](./admin-guide.md#settings-and-the-environment)).

**Keep a copy of `PROV_BACKUP_PASSPHRASE` somewhere other than this server.** A
backup cannot be restored without it, and it is not inside the backups. The other
generated secrets, and what changing one later does, are described in
`.env.example`.

> **In production the backend refuses to start on several checks.** Failing fast
> here is deliberate: each of these is a setting that would otherwise let the
> server run and break something later, somewhere else.
>
> - **Weak or missing secrets** — `PROV_JWT_SECRET` (≥32 bytes),
>   `PROV_CSRF_SECRET`, `PROV_CA_PASSPHRASE`, `PROV_AUDIT_HMAC_KEY`,
>   `PROV_ANSIBLE_RUNNER_TOKEN`. `make env` generates all of them.
> - **`PROV_PUBLIC_URL` still pointing at localhost.** This is the address
>   browsers and identity providers are told to use, so a wrong one boots cleanly
>   and then breaks single sign-on, passkeys and every terminal WebSocket
>   separately, none of them saying why.
> - **`PROV_COOKIE_SECURE=false` while `PROV_PUBLIC_URL` is `https://`.** Leave
>   `PROV_COOKIE_SECURE` unset: it follows the URL (https gives secure cookies;
>   plain `http://` on a trusted private network does not, or nobody could log in).
>
> **`.env.example` is set up for a laptop** (`PROV_ENV=development`,
> `PROV_PUBLIC_URL=http://localhost:8080`). Change both for a server, or start
> from `.env.production.example`. Do not reuse the CA passphrase as the backup
> passphrase: one leak would then decrypt both.

The variables that remain (sidecar wiring, overlay addressing, proxies,
multi-tenancy, federation) are documented in `.env.example` and the [Deployment
Guide](./deployment.md#3-configuration-environment).

---

## 4. Deploy the stack

For the standard single-server install (app stack + co-located jump host / VPN
server):

```bash
make up-single
```

This builds and starts PostgreSQL, Redis, the Go backend, the React frontend, the
Ansible sidecar, the Grype vulnerability-scanner sidecar, and the jump host. The
version stamped into the build is derived from the nearest git tag.

- To bring up only the base application stack (no co-located jump host — you supply
  an external one): `make up-app`.
- `make up` adds the **local test fabric** (a jump host and two sample managed hosts)
  for trying the product without touching real machines. It requires
  `PROV_ENV=development`: the fabric's containers get new SSH host keys on every
  rebuild, so it turns on `PROV_SSH_INSECURE_HOST_KEYS`, which a production
  environment refuses outright — the backend will exit on start and say so. Run
  `make trust` once afterwards to make the fabric trust your CA, then enroll the two
  hosts from the UI.
- Check status any time: `make ps-single` (or `docker compose ps`).
- Tail logs: `make logs-single`.

> The Grype sidecar image is built here; its build needs internet access to install
> the scanner. The CVE database itself is **not** baked into the image — you load it
> after install (§6, and for air-gapped hosts §7).

---

> **The UI is on port 5173.** `make up-single` publishes the frontend there; the
> backend listens on 8080 bound to loopback and is reached *through* it. So with
> the example `.env` the browser wants `http://<host>:5173`, not
> `PROV_PUBLIC_URL`. For production, put your TLS reverse proxy in front of 5173
> and set `PROV_PUBLIC_URL` to the address that proxy serves — they must match,
> or sign-on and WebSockets break.

## 5. Create the first administrator (bootstrap)

Open `PROV_PUBLIC_URL` in a browser. On first run — while **no** user account exists
— Provenance shows a one-time **bootstrap** page. Create your first account there;
it becomes the super administrator.

> Bootstrap self-gates: once any user exists, the bootstrap endpoint is closed. If you
> ever need to recover from losing all administrators, see
> [Disaster Recovery](./disaster-recovery.md#recovery-scenarios).

**No bootstrap page?** It is disabled when `PROV_ALLOW_BOOTSTRAP=false`. Either set it
to `true` and restart the backend, or create the first account from the command line:

```bash
docker compose exec backend provctl create-admin <username> <password> [email]
```

Both produce the same super administrator. The endpoint closes itself either way once
an account exists.

Sign in with the account you just created. You'll be prompted to set up two-factor
authentication if your policy requires it (see the [User Guide](./user-guide.md#1-sign-in)).

---

## 6. Verify

From the host:

```bash
# Version and readiness (bound to loopback; front the API through the frontend/nginx)
curl -fsS http://localhost:8080/version   # -> {"version":"vX.Y.Z", ...}
curl -fsS http://localhost:8080/ready      # -> ok
docker compose ps                          # all services healthy/running
```

You should see your release version (not `dev`) and every service up, including
`grype-scanner`.

**Then, before your first vulnerability scan,** load the CVE database once: open the
**Vulnerabilities** page and click **Update online** (the scanner needs outbound
internet for this). The page shows the database's build date once it's loaded.

---

## 7. Air-gapped installs (offline CVE database)

If the server has no outbound internet, you can still run vulnerability scans:

1. On an internet-connected machine, download an Anchore Grype database archive.
2. On the Provenance **Vulnerabilities** page, use **Import offline** to upload that archive.

Everything else (the application, compliance scans, enrollment) works offline. See the
Administration Guide's vulnerability-scanning section for details.

---

## 8. Make it useful — the order to do things in

A running Provenance manages nothing until hosts are in it. This is the sequence,
shortest first, with what each step buys you. Nothing here is optional in the sense
of "nice to have" — until step 3 there is no history to look at when something
breaks.

| # | Step | Time | You get |
|---|---|---|---|
| 1 | **Enroll your hosts** — [Host Enrollment Guide](./host-enrollment-guide.md) | 2 min each, or one bulk action | Terminal, SFTP, commands, inventory, patch status, container updates |
| 2 | **Users, roles and groups** — [Administration Guide](./admin-guide.md) | 10 min | Everyone signs in as themselves, and every action is recorded against a person |
| 3 | **Stand up log collection** — [Logs](./aldgate.md#deploying-a-collector) | 10 min | Every host's logs searchable in one place, with the SIEM console one click away |
| 4 | **Sign-on, notifications and backups** — [Administration Guide](./admin-guide.md) | 20 min | SSO, alerts that reach you, and a database you can restore |
| 5 | **Harden it** — [Deployment Guide](./deployment.md#7-post-deploy-hardening-checklist), [Internet Exposure](./internet-exposure.md) | 30 min | Safe to expose, and safe to leave running |
| 6 | **Learn the recovery paths before you need them** — [Break-Glass](./break-glass.md), [Disaster Recovery](./disaster-recovery.md) | read once | A way back in when the usual way is gone |

**The menu starts small.** It shows the entries every install needs (Dashboard,
Hosts, Containers, Terminals, Automation, Vulnerabilities, Users, Audit, Health,
Settings). Turn on the sections you use in **Settings → General → Side menu**:
Logs once the collector from step 3 is up, Schedules, Credentials, Proxmox,
Kubernetes and the rest ([The side menu](./admin-guide.md#the-side-menu)). An
install upgraded from an earlier version keeps every section it already had data in.

Steps 1–3 are the ones that change what the product *is*: after them you can reach
any machine, see what it is running, and read what it said. Everything later is
about running it safely for other people.

### Beyond the basics

Once that is in place, these are independent and can be added whenever the need
appears (each has a section to turn on in Settings → General → Side menu): [container updates](./containers.md), [image building and A/B
rollouts](./imaging.md), [Kubernetes](./kubernetes.md),
[databases](./database.md), [vulnerability scanning](./security-guide.md),
[access policies](./access-policies.md) and [automation](./automation.md).

For everything the platform can do, start at the [documentation index](./README.md).
See the [CHANGELOG](./CHANGELOG.md) for what's new in each release.
