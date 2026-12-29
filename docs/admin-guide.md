# Provenance — Administrator Guide

This guide is for operators who deploy and administer Provenance: bootstrap,
users, roles, groups, hosts, settings, and day-to-day operations.

## 1. Deploy the stack

Provenance runs entirely in Docker. From the repository root:

```sh
make env      # create .env from .env.example, with every secret generated
# edit .env: set PROV_PUBLIC_URL (and PROV_ENV=production for a real deployment)
make up       # build & start the full stack (+ local test fabric)
make ps       # confirm services are healthy
make logs     # tail logs
```

`make up` starts PostgreSQL, Redis, the backend, the frontend, and a local test
fabric (jump host + sample managed hosts). For a production-style stack without
the test fabric, use `make up-app`. Kubernetes manifests are in `deploy/k8s/`.

Check health any time:

```sh
curl -s http://localhost:8080/health   # {"status":"ok"}
curl -s http://localhost:8080/ready    # {"status":"ready"} once the DB is up
```

### Production secrets

`make env` generates every one of these in a new `.env`
(`deploy/scripts/gen-env.sh`; it never touches an existing file, because
re-generating a secret an install already uses would lock it out of its own CA
key, audit chain and backups). To make one by hand: `openssl rand -hex 32`. In
`production` (`PROV_ENV=production`) the backend refuses to start without them:

| Variable | Requirement |
|----------|-------------|
| `PROV_JWT_SECRET` | ≥ 32 bytes — signs access tokens |
| `PROV_CSRF_SECRET` | ≥ 16 bytes — CSRF double-submit |
| `PROV_CA_PASSPHRASE` | ≥ 16 bytes — encrypts the CA private key at rest |
| `PROV_AUDIT_HMAC_KEY` | ≥ 32 bytes — keys the tamper-evident audit chain |
| `PROV_RECORDING_KEY` | ≥ 32 bytes — encrypts session recordings at rest. Required unless `PROV_RECORDING_ALLOW_PLAINTEXT=true`; upgrade bundles generate one automatically |
| `PROV_ANSIBLE_RUNNER_TOKEN` | ≥ 16 bytes — backend ⇄ `ansible-runner` shared secret (**must match** on the sidecar) |
| `PROV_COOKIE_SECURE` | optional: defaults to `true` when `PROV_PUBLIC_URL` is `https://`, `false` otherwise; an explicit `false` with an https URL is refused |
| `PROV_PUBLIC_URL` | your external base URL (cookies/CORS, **and the `server:` in every generated kubeconfig**) |
| `PROV_HEADLAMP_KUBECONFIG` | where to write the embedded console's cluster list; unset disables it (default `/headlamp/clusters/kubeconfig`) |

`PROV_RECORDING_KEY` (≥ 32 bytes, **optional**) additionally encrypts session
recordings at rest — see [§18c](#18c-windows-desktops-rdp) and the
[Security Guide](./security-guide.md).

### What a host is listening on

Vulnerability scanning reads the package database and reports which installed
packages have CVEs. It has no way to say whether any of it is *reachable* — a
vulnerable library nothing has bound and one serving on `0.0.0.0` produce the
same finding.

Host details now shows the bound sockets, collected over the connection the
monitor already holds and refreshed hourly rather than on every sweep. Each is
marked **exposed** or **local**:

- **local** — bound to loopback. Running, but nothing off the host can reach it.
- **exposed** — bound to a wildcard or to a specific interface address. Something
  can reach it; which something depends on your network.

Binding to one interface rather than all of them is still *exposed*. Treating it
as safe is how a database ends up served to a network somebody forgot was
attached.

The owning process is shown where the host will say. It is hidden for sockets the
monitor's login user does not own, because this is collected without `sudo` —
a partly-attributed list is worth having, and a sudo prompt inside a monitor
sweep is not.

### Software the package manager cannot see

The SBOM sent to the vulnerability scanner is built from `dpkg` or `rpm`, so it
describes what the *distribution* installed. Anything else — a `pip install`, an
`npm install`, a vendored application dependency — was invisible, and that is
where a large share of real vulnerabilities live. A host could be reported clean
while serving a Django with a published RCE, because Django came from pip.

Scans now also enumerate Python (`dist-info`/`egg-info`) and Node
(`node_modules/package.json`) packages in the locations those ecosystems install
into, and add them to the same SBOM. The search is deliberately bounded — fixed
directories, shallow depth, a result cap — because it runs on every scanned host
and must not become a filesystem walk. On a real host it completes in well under
a second.

Two things it does not do: it will not find an application's dependencies inside
a project directory under `/home` or `/srv` that is not on the list, and it does
not inspect container images. If you need either, that is the point at which a
full filesystem SBOM tool belongs on the host itself.


## 2. Bootstrap the first administrator

On first run, no users exist and the **bootstrap wizard** is open. This is a
one-time flow that creates the initial **Super Administrator**.

1. Open the frontend; it detects `GET /api/v1/bootstrap/status` →
   `{"bootstrapAvailable": true}` and shows the wizard.
2. Enter a username, email, display name, and a password that satisfies the
   password policy (default: ≥12 chars, upper/lower/digit/symbol).
3. Submit. The backend creates the user with `is_super_admin = true`, grants the
   built-in **Super Administrator** role, and writes a `bootstrap.init` audit
   event.

The wizard **permanently closes** as soon as any user exists — subsequent calls
to `/api/v1/bootstrap/init` return `409`. It can only be reopened through the
offline recovery procedure (see [Disaster Recovery](./disaster-recovery.md)).

> You can also disable bootstrap entirely with `PROV_ALLOW_BOOTSTRAP=false`.

CLI equivalent (useful for headless setup):

```sh
curl -s http://localhost:8080/api/v1/bootstrap/init \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","email":"admin@example.com","displayName":"Admin","password":"<strong>"}'
```

## 3. Built-in roles & permissions

RBAC is backend-authoritative. The following roles are seeded:

| Role | Capabilities |
|------|--------------|
| **Super Administrator** | `Admin.All` — wildcard, unrestricted |
| **Administrator** | every permission except the `Admin.All` wildcard |
| **Operator** | `Host.View`, `Host.Connect`, `Host.Sudo`, `Host.Scan`, `Session.Start`, `Session.Replay`, `File.Transfer`, `Approval.Request`, `Assistant.Use` |
| **Auditor** | `Host.View`, `Host.Scan`, `Audit.View`, `Audit.Export`, `Session.Replay` |
| **Read-Only** | `Host.View` |

The full permission catalog is in [database.md](./database.md#permissions). You
can create custom roles and assign any subset of permissions.

> **Super Administrator is more than a role.** Real super-admin status is a flag
> on the account itself; it exempts the account from ABAC access policies and
> host-access grants, and only super admins may modify other super-admin
> accounts. The built-in **Super Administrator** role mirrors that flag:
> assigning or removing the role promotes or demotes the account (super admins
> only), as does the **Super admin** switch when creating or editing a user.
> Provenance refuses to delete, disable, or demote the **last active super
> administrator** so the platform can never be left without one.

> `Host.Connect`, `Host.Scan`, `Host.Remediate`, and `File.Transfer` are **also**
> gated by host access — the permission lets a user *attempt* the action, but they
> still need a group / direct / temporary grant to the specific host (super admins
> bypass). So granting `Host.Scan` to Auditors only lets them scan hosts they can reach.

> **`Host.Remediate`** lets a user **apply OpenSCAP fixes**, which *modify host
> configuration* and are not automatically reversible. It is granted to
> **Administrator only** by default. Fixes for SSH/firewall/lockout rules,
> networking sysctls such as `ip_forward`/`rp_filter`/`route_localnet`, and
> Provenance's privilege path (`sudo_*` such as `noexec`/`requiretty`, and root-login
> lockout) are flagged "access-impacting" in the UI and require an extra
> confirmation, since they can sever Provenance's own access to — or automation of —
> the host. Remediating a **control-plane
> host** (the jump host, a host tagged `control-plane`/`protected`, or one listed
> in `PROV_CONTROL_PLANE_HOSTS`) requires a second, distinct confirmation because
> hardening the box that runs Provenance can lock Provenance out of the entire fleet.

Three permissions gate the automation features, all granted to **Administrator**
(and Super Administrator) by default:

- **`Playbook.Edit`** — author, validate, and lint Ansible playbooks (§7).
- **`Playbook.Run`** — execute a playbook against hosts (§7). Also gated by host
  access.
- **`Schedule.Manage`** — create and manage recurring scans / playbook runs (§8).

> **`Playbook.Run` is effectively arbitrary root-level change across every
> targeted host** — it runs Ansible as the privileged `fleet` account over the
> same certificate-auth path as scans. Treat it like (in fact, more broadly than)
> `Host.Remediate` and grant it sparingly; it is **not** part of the Operator
> role by default.

### Root vs. login-only access (`Host.Sudo`)

Enrolled hosts have **two shared login accounts**, and a connecting user lands in
one of them based on the **`Host.Sudo`** permission:

- **With `Host.Sudo`** (or a Super Administrator) → the privileged account
  (`fleet`) with **passwordless sudo** — full root.
- **Without `Host.Sudo`** → the **login-only** account (`prov-login`) — a normal
  shell with **no sudo**.

This lets you grant a user terminal/SFTP access to a host **without** giving them
root: assign them a role that has `Host.Connect` but **not** `Host.Sudo` (e.g.
clone Operator and clear `Host.Sudo`). Either way, every session still uses a
unique per-user certificate and is fully recorded and audited.

> `Host.Sudo` is granted to **Administrator** and **Operator** by default, so
> upgrades preserve the previous "connect = root" behavior. The login-only
> account is created **at enrollment** — hosts enrolled before this feature must
> be **re-enrolled** (Hosts → Enroll → *Already trusts the Provenance CA*) before
> login-only users can connect to them.

## 4. Manage users

(Requires `User.*` / `Role.Edit` / `Group.Edit` permissions; the admin module
endpoints are under `/api/v1/users`, `/roles`, `/groups`.)

- **Create:** `POST /users` with `username`, `email`, `displayName`, `password`,
  optional `isSuperAdmin`, `mustChangePassword`.
- **Edit / disable / unlock:** `PUT /users/{id}`, `POST /users/{id}/disable`,
  `POST /users/{id}/unlock` (clears lockout from failed logins).
- **Reset password:** `POST /users/{id}/reset-password` (set `mustChangePassword`
  to force a change at next login).
- **Assign roles:** in the UI, **Users → Manage roles** (shield icon) toggles a
  user's roles; via API `POST/DELETE /users/{id}/roles/{roleId}`.
- **Group membership:** assign users to groups in the UI from **Groups → Manage
  members** (people icon), or per user via `POST/DELETE /users/{id}/groups/{groupId}`.
- **Require MFA (per user):** `POST /users/{id}/require-mfa` `{"require": true}` —
  forces TOTP enrollment at the user's next sign-in before a session is issued.
- **View accessible hosts:** `GET /users/{id}/hosts` lists every host a user can
  currently reach (the at-a-glance access view).
- **Service accounts (automation):** non-human identities that authenticate to the
  REST API with tokens are managed separately — see §18.

### MFA recovery codes

Users generate **one-time backup codes** that stand in for their authenticator
(TOTP or passkey) when it is lost. This is **self-service** under **Security**
settings, so admins never hold the codes:

- **10 codes** are issued at once and shown **once**; Provenance stores only their
  SHA-256 hashes and can never redisplay them.
- Format `xxxx-xxxx-xxxx`; a user types one at the **normal MFA prompt** — the same
  field as a TOTP code (dashes, spacing, and case are normalized).
- Generation is **refused until a second factor (TOTP or passkey) is confirmed**,
  and generating a fresh set **invalidates the previous set**. Each code is
  single-use; failed attempts feed the same lockout policy as TOTP.

| Action | Endpoint (authenticated, self) |
|--------|--------------------------------|
| Remaining count | `GET /api/v1/auth/mfa/recovery-codes` → `{remaining}` |
| Generate a new set | `POST /api/v1/auth/mfa/recovery-codes` → `{codes:[…]}` (once) |

> A locked-out user with **no** authenticator and **no** remaining codes needs an
> admin to reset their factors. Encourage users to store the codes offline.

## 5. Manage roles & groups

> **Roles** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)), as is **Groups**. Both are turned on automatically for an install that already had a custom role or a group.

- **Roles:** `POST /roles`, `DELETE /roles/{id}` (built-in roles are protected),
  `PUT /roles/{id}/permissions` with `{"permissions": ["Host.View", …]}`.
- **Permissions catalog:** `GET /permissions`.
- **Groups:** `POST /groups`, `DELETE /groups/{id}`. Group membership is one way
  host access is granted — a user can connect to a host when they share a group
  with it. Manage a group's **user members** from **Groups → Manage members**, and
  its **host members** from **Groups → Manage hosts** (or the host count in the
  group's row). The same host membership can also be edited from a host's **Manage
  access** dialog. So: put users in a group, add hosts to it, and every member can
  reach every host in it.

#### Host membership from the Groups page

The Groups table shows each group's **host count**; opening **Manage hosts** lists
the member hosts (hostname, environment, owner, tags, enrollment) and lets you add
or remove them in place.

| Action | Endpoint | Permission |
|--------|----------|------------|
| List a group's host members | `GET /groups/{id}/hosts` | `Group.Edit` |
| Add a host to a group | `POST /groups/{id}/hosts/{hostId}` | `Host.Edit` |
| Remove a host from a group | `DELETE /groups/{id}/hosts/{hostId}` | `Host.Edit` |

The mutations carry the same `Host.Edit` gate as the host-side
`/hosts/{id}/groups/{groupId}` routes — neither side is a cheaper path to changing
host access — and they are refused (`409`) on a **dynamic** group, whose membership
the rule owns. Viewing membership needs only `Group.Edit`, so the listing returns
identity fields (no addresses, overlay, or credential references).

### Dynamic host groups

A group can carry a **membership rule** over stable host attributes; every host that
matches **joins automatically**, and — because group membership grants host access —
its members immediately gain access to those hosts. Rule fields:

| Field | Match |
|-------|-------|
| `environment` | exact match on the host's environment |
| `tagsAll` | host carries **all** listed tags |
| `tagsAny` | host carries **at least one** listed tag |
| `osContains` | substring of the host's OS string |
| `hostnameContains` | substring of the hostname |

- Only **stable** attributes are used — live metrics are deliberately excluded so
  membership never flaps. An **empty rule matches nothing** (never "all hosts").
- Membership is **materialized** into `host_groups` (the access-check path is
  unchanged) and **auto-reconciles**: recomputed on rule save and by a background
  loop roughly every 3 minutes.
- On a rule-managed (**Dynamic**) group, **manual add/remove is refused** (`409`) —
  edit the rule instead. A rule-less group stays **static/manual** as before.
- The **Groups** page shows a **Dynamic / Manual** badge plus a rule summary, with a
  rule editor to create, edit, or **clear the rule back to manual**. **Manage hosts**
  still shows a dynamic group's current members (read-only) so you can check what
  the rule actually matched.

| Action | Endpoint |
|--------|----------|
| Create a group with an optional rule | `POST /groups` (accepts `rule`) |
| Set / clear a group's rule | `PUT /groups/{id}` (`Group.Edit`) |

## 6. Manage hosts & access

Add hosts to the inventory (`POST /hosts`, requires `Host.Enroll`), then enroll
them so they trust the Provenance user CA — see the
[Host Enrollment Guide](./host-enrollment-guide.md).

**Authorize users** (no host is reachable by default). A user can reach a host via:

- a **shared group** (above), or
- a **direct grant** — `POST /hosts/{id}/users/{userId}` (host's *Manage access*
  dialog → *Individual users*), or
- a **just-in-time** approval grant.

`GET /hosts/{id}/access` returns a host's groups + directly-granted users.

`GET /hosts/stats/status` returns live counts (online / offline / unknown) for
dashboards.

### Direct-host enrollment (skip WireGuard)

When enrolling a host you can tick **"Directly reachable from the jump host —
skip WireGuard"**. Use it for hosts that already sit on the jump host's LAN (or
for the host that runs Provenance itself). The host is then reached at its
**management address** through the jump host instead of over the WireGuard
overlay; everything else (CA trust, login accounts, scans, sessions) is
unchanged. See the [Host Enrollment Guide](./host-enrollment-guide.md) for the
full enrollment method list.

### Pending package updates

The monitor counts each host's **available package updates** (apt/dnf) during its
hourly facts refresh. They show in a host's **Details** dialog as
`Updates available: N (M security)`, and the AI assistant can answer questions
like "which hosts have security updates" from the same data.

## 7. Ansible playbooks

The **Automation** page (gated by `Playbook.Edit`) lets authors write a
single YAML playbook in an in-browser editor and check it before it ever touches
a host:

- **Validate** — `ansible-playbook --syntax-check`.
- **Lint** — `ansible-lint`.

Both run in a dedicated **`ansible-runner` sidecar** container, configured by
`PROV_ANSIBLE_RUNNER_URL` (default `http://ansible-runner:8000`). Each save keeps
a version history.

**Running** a playbook requires the separate **`Playbook.Run`** permission
(admin-only by default) **plus** access to the target host(s). Runs go against one
or more hosts or a whole **group**, through the Provenance jump host as the privileged
`fleet` account via certificate auth — the same path scans use. **Dry-run
(Ansible check mode) is on by default**; clear it to make real changes. Output
streams live and is retained in a per-playbook **run history**.

Write plays that target `hosts: all` — Provenance supplies the inventory for the hosts
you select.

> **Security:** `Playbook.Run` is effectively **arbitrary root-level change across
> every targeted host**. Restrict it to trusted administrators, and keep the
> check-mode default on while developing a playbook.

| Action | Endpoint |
|--------|----------|
| List / create / edit / delete playbooks | `GET/POST/PUT/DELETE /api/v1/playbooks[/{id}]` (`Playbook.Edit`) |
| Validate / lint | `POST /api/v1/playbooks/{validate,lint}` (`Playbook.Edit`) |
| Run | `POST /api/v1/playbooks/{id}/run` (`Playbook.Run` + host access) |
| Run history / status | `GET /api/v1/playbooks/{id}/runs`, `GET /api/v1/playbook-runs/{runId}` |

## 8. Schedules

The **Schedules** page (gated by `Schedule.Manage`, admin-only) creates recurring
**scans** or **playbook runs**. A schedule has a **target** (a host or a group), a
**recurrence** — `interval` (every N minutes), `daily`, or `weekly` (with a
time-of-day, in the app's configured time zone) — and shows **next** / **last**
run.

- **New schedules are disabled by default**; an operator flips the **enable**
  toggle to activate them.
- **Run now** triggers an immediate run without changing the schedule.
- Scheduled runs reuse the normal scan / playbook paths, so they appear in the
  usual run history, tagged **scheduled** vs **manual**.

The engine wakes once a minute to evaluate due schedules. Clock times are
interpreted in the time zone set under **Settings → Time zone** (§9).

| Action | Endpoint |
|--------|----------|
| List / create / edit / delete | `GET/POST/PUT/DELETE /api/v1/schedules[/{id}]` |
| Enable / disable | `POST /api/v1/schedules/{id}/enable` |
| Run now | `POST /api/v1/schedules/{id}/run` |

## 9. System settings

`System.Configure` holders manage settings via `/api/v1/settings`:

| Key | Default | Controls |
|-----|---------|----------|
| `password_policy` | min 12, upper/lower/digit/symbol, history 5 | password complexity + reuse |
| `lockout_policy` | max 5 failed, 15 min lockout | account lockout |
| `session_policy` | no allowlist, no session cap | sign-in IP allowlist and concurrent-session cap (session *lengths* are the runtime settings below) |
| `require_mfa` | `{"enabled": false}` | when on, **all** users must enroll a second factor (Users → *Require MFA for all*) |
| `branding` | `{"app_name": "Provenance"}` | application name shown on the login screen, top bar, dashboard, and browser tab |
| `assistant` | `{"enabled": false, "provider": "ollama", "baseUrl": "", "model": "", "numCtx": 0}` | AI assistant — natural-language queries over fleet data + product docs, and (with `Assistant.Act`) actions the user confirms; edit via **Settings → AI assistant**. Off by default. Answering a question sends the data it reads to `baseUrl`, so run the model on your own network; a public URL raises a warning on the settings page. `provider` selects the wire protocol (see below); `apiKey` is sent as a bearer token by the OpenAI provider; `numCtx` applies to Ollama only (0 = 32768, floored at 16384) |
| `assistant_actions` | `{"requireApprovalForAll": false, "disabledKinds": []}` | assistant-action policy: force approval for every action, or disable specific action kinds; edit via **Settings → Assistant actions** |
| `scan_policy` | `{"timeoutMinutes": …}` | scan / remediation timeout budget (overrides `PROV_SCAN_TIMEOUT`, clamped to a sane range) |
| `timezone` | browser-detected IANA zone | display zone for all timestamps + schedule clock-times (§9, Time zone) |
| `notifications` | both channels off | outbound alert channels + event routing (§10) |
| `backup_policy` | `{"enabled": false, "intervalHours": 24, "retentionCount": 7}` | scheduled encrypted backups (§11) |
| `oidc` | disabled | OIDC single sign-on — issuer, client, claims, role mapping (§15); secret encrypted at rest |
| `ldap` | disabled | LDAP / Active Directory sign-in — server, bind account, filter, role mapping (§15); bind password encrypted at rest |
| `audit_forward` | disabled | forward audit events to a syslog or HTTP SIEM endpoint (§16) |
| `extsecret` | unset | external secrets-manager connection — HashiCorp Vault, OpenBao or AWS Secrets Manager; edit via **Settings → Infrastructure → External secrets manager**. Token and AWS secret key encrypted at rest and never returned to the browser. Layered **over** `PROV_EXTSECRET_*` field by field, so an environment-configured deployment keeps working with no row at all |

### The side menu

The menu shows what every install needs, and nothing it does not use. **Always
shown** (each still behind its permission): Dashboard, Hosts, Containers,
Terminals, Automation, Vulnerabilities, Detections, Users, Audit, Health, Settings,
My Account and Help. Ask appears once the AI assistant is configured, Tenants in
multi-tenant mode and Sites on a federation hub, as before.

Every other entry is an **optional section**, turned on in **Settings → General →
Side menu**. Hiding a section removes its menu entry and nothing else: the page
still opens from a link (an alert email, a bookmark), its permission check is
unchanged, and its background work (scans, syncs, backups) keeps running. Saving
updates the menu at once, for everyone, on their next page load.

The first choices are made once, when an install starts without any saved: a
**new install** starts with every optional section hidden, and an **upgraded
install** keeps each section it already has data in, so nobody loses a page they
use. After that only the switches decide; turning a section on or off is audited
as `settings.menu`.

| Section | Menu heading | What it is | On after an upgrade when |
|---|---|---|---|
| Proxmox | Access | The hypervisor's view of every VM, its disks and backups, including VMs that cannot be enrolled. | Proxmox is configured |
| Databases | Access | Brokered database connections with recorded queries. | a database is registered |
| Kubernetes | Access | Clusters, the embedded cluster console and kubeconfig downloads. | a cluster is registered |
| Logs | Access | Search the logs the fleet sends to the Aldgate collector. | a log collector is configured |
| Session Replay | Access | Play back recorded terminal and desktop sessions. | a session recording exists |
| Schedules | Automation | Run playbooks, scans and updates on a timetable. | a schedule exists |
| Jobs | Automation | The history of background jobs. System Health already shows their state. | — (starts hidden) |
| Imaging | Provisioning | Build OS images, provision machines over PXE and roll out image updates. Needs the image builder. | a machine has been provisioned with it |
| Enrollment | Provisioning | The history of host enrollments, step by step. Hosts are enrolled from the Hosts page. | a host has been enrolled |
| Network exposure | Security | Port and vulnerability scans of addresses and ranges, enrolled or not. | a network scan has run |
| Credentials | Security | The credential vault: stored passwords, keys and their rotation. | a credential is stored |
| Certificates | Security | The SSH certificate authority, issued certificates and rotation. | — (starts hidden) |
| Expiry & Rotation | Security | Everything that expires or is due to rotate, in one list. | — (starts hidden) |
| Roles | Identity & Policy | Custom roles beyond the four built-in ones. | a custom role exists |
| Groups | Identity & Policy | Groups of users, for host access and role mapping. | a group exists |
| Service Accounts | Identity & Policy | Non-human accounts and their API tokens. | a service account exists |
| Access Policies | Identity & Policy | Conditions on access: approvals, time windows, just-in-time access. | an access policy exists |
| Command Control | Identity & Policy | Commands that are flagged, blocked or need approval in terminals. | a command policy exists |
| Reports | Compliance | Compliance and access reports, on demand or on a schedule. | scheduled reports are on |
| Behavior | Compliance | Unusual user behaviour, compared with each user's own history. | — (starts hidden) |
| Access Reviews | Compliance | Periodic reviews of who can reach what. | an access review exists |
| Disaster Recovery | System | A standby instance and failover. | — (starts hidden) |
| Approvals | (personal, at the bottom) | Access requests and commands waiting for someone to approve them. | an access request or command approval exists |

The choices are the `features` setting (`{"kubernetes": true, ...}`), served to
the browser in `/api/v1/auth/me` as `features`. API: `GET`/`PUT
/api/v1/settings/menu` (`{"sections": {"<key>": true|false}}`, only the sections
named change), `System.Configure`. A raw write of `features` through the generic
settings endpoint is checked the same way, so a misspelt section is refused
rather than silently hiding nothing.

### Settings and the environment

Provenance used to take most of its tunables from environment variables. Now
`.env` holds only what the process needs before it can reach its database — the
public URL, the master secrets, and how its own containers find each other — and
the settings below are edited on their **Settings** cards. A change applies at
once, on every instance (others pick it up within a minute), without a restart.

Each still has its environment variable, so nothing an existing `.env` says is
lost. The value in effect is:

1. the value saved in Settings, if there is one; otherwise
2. the environment variable, if it is set; otherwise
3. the built-in default.

Each field shows which of the three it is (*Set here*, *From PROV_…*, *Default*);
**Reset** removes the saved value, going back to the variable or the default.
Secrets (the log collector's passwords) are sealed with `PROV_CA_PASSPHRASE`,
like the Proxmox token, and are never returned to the browser. Every save is
checked against its bounds and against related values (the certificate renewal
window must be shorter than the certificate lifetime) before anything is
written, and is audited as `settings.runtime` with the old and new values
(secrets as *set*/*none*).

To move a deployment off its environment variables: **Settings → Maintenance →
Settings from the environment** lists the settings still coming from `.env`, and
**Copy environment values into Settings** stores their current values (the server
copies them; they never pass through the browser). The listed lines can then be
deleted from `.env` and the backend restarted with nothing changing.

What stays in the environment, on purpose:

- what the process needs before it can read the database (`PROV_DATABASE_URL`,
  `PROV_HTTP_ADDR`, `PROV_PUBLIC_URL`, `PROV_ENV`);
- the master secrets, and every value shared with a sidecar container (URLs,
  tokens, and `PROV_CONTROL_URL`, which the image builder bakes into images; a
  test refuses a Settings value that compose hands to any other container);
- `PROV_RELEASE_TRUST_KEYS`, which decides what code the server will install;
- switches that turn a protection off (`PROV_SSH_INSECURE_HOST_KEYS`,
  `PROV_RECORDING_ALLOW_PLAINTEXT`, `PROV_ALLOW_UNRECORDED_SESSIONS`,
  `PROV_HOST_SCOPED_ONLY`, `PROV_OVERLAY_PEER_ISOLATION`) and audit-log retention
  (`PROV_AUDIT_RETENTION`): a stolen administrator session must not be able to
  flip them.

The rows are stored in the settings table under `runtime:` keys and are left out
of the raw-settings list and its generic endpoints, which would otherwise skip
the validation, sealing and audit above. API: `GET`/`PUT /api/v1/settings/runtime`
(`{"changes": {"<key>": "<value>" | null}}`) and
`POST /api/v1/settings/runtime/copy-from-environment`, all `System.Configure`.

| Card | Setting | Variable | Default |
|------|---------|----------|---------|
| Authentication → Sessions and sign-in limits | Access token lifetime | `PROV_ACCESS_TOKEN_TTL` | `15m` |
|  | Refresh token lifetime | `PROV_REFRESH_TOKEN_TTL` | `720h` |
|  | Idle sign-out | `PROV_SESSION_IDLE_TTL` | `30m` |
|  | Maximum session length | `PROV_SESSION_ABSOLUTE_TTL` | `12h` |
|  | Requests per minute, per address | `PROV_RATE_LIMIT_PER_MIN` | `600` |
|  | Request burst, per address | `PROV_RATE_LIMIT_BURST` | `120` |
|  | Sign-in attempts per minute, per address | `PROV_AUTH_RATE_LIMIT_PER_MIN` | `20` |
|  | Sign-in burst, per address | `PROV_AUTH_RATE_LIMIT_BURST` | `10` |
| Authentication → SSH certificates | User certificate lifetime | `PROV_USER_CERT_TTL` | `12h` |
|  | Renew certificates this early | `PROV_CERT_RENEW_BEFORE` | `3h` |
|  | Remind to rotate the CA after | `PROV_CA_ROTATE_AFTER` | `8760h` |
| Integrations → Log collector (Aldgate) | Collector URL | `PROV_ALDGATE_URL` | — |
|  | Collector user | `PROV_ALDGATE_USER` | `admin` |
|  | Collector password | `PROV_ALDGATE_PASSWORD` | — (secret) |
|  | Console viewer user | `PROV_ALDGATE_CONSOLE_VIEWER_USER` | `prov_viewer` |
|  | Console viewer password | `PROV_ALDGATE_CONSOLE_VIEWER_PASSWORD` | — (secret) |
|  | Console admin user | `PROV_ALDGATE_CONSOLE_ADMIN_USER` | `prov_admin` |
|  | Console admin password | `PROV_ALDGATE_CONSOLE_ADMIN_PASSWORD` | — (secret) |
| Integrations → Microsoft security updates | MSRC API URL | `PROV_MSRC_API_URL` | `https://api.msrc.microsoft.com` |
|  | Months of updates to load | `PROV_MSRC_MONTHS` | `12` |
| Infrastructure → Monitoring | Hosts checked at once | `PROV_MONITOR_CONCURRENCY` | `6` |
|  | Failed checks before offline | `PROV_MONITOR_OFFLINE_CONFIRMATIONS` | `3` |
|  | Delay between offline re-checks | `PROV_MONITOR_CONFIRM_DELAY` | `10s` |
|  | Metric history interval | `PROV_METRIC_HISTORY_SAMPLE` | `5m` |
|  | Keep metric history for | `PROV_METRIC_HISTORY_RETENTION` | `720h` |
|  | Collect Windows facts over WinRM | `PROV_RDP_COLLECT_FACTS` | `true` |
|  | WinRM ports | `PROV_RDP_WINRM_PORTS` | `5986,5985` |
| Infrastructure → Jobs and scans | Vulnerability scan time limit | `PROV_VULN_SCAN_TIMEOUT` | `20m` |
|  | Playbook run time limit | `PROV_PLAYBOOK_TIMEOUT` | `30m` |
|  | Network scan time limit | `PROV_NETSCAN_TIMEOUT` | `12h` |
|  | Network scan rate for managed hosts | `PROV_NETSCAN_HOST_RATE` | `300` |
|  | Include the jump host in network scans | `PROV_NETSCAN_INCLUDE_JUMPHOST` | `false` |
|  | SCAP content version | `PROV_SCAP_CONTENT_VERSION` | — |
|  | Largest file upload | `PROV_MAX_UPLOAD_BYTES` | `5368709120` |
|  | Check for credentials due rotation every | `PROV_VAULT_ROTATION_CHECK` | `30m` |
| Infrastructure → Containers and the control plane | Remove replaced image versions after a rollout | `PROV_ROLLOUT_PRUNE_OLD_IMAGES` | `true` |
|  | Control-plane hosts | `PROV_CONTROL_PLANE_HOSTS` | — |
|  | Agent check-in interval | `PROV_AGENT_INTERVAL` | `300` |
|  | Nudge agents when there is work | `PROV_IMAGING_NUDGE` | `true` |
|  | Image passphrase path | `PROV_IMAGING_SECRET_PREFIX` | `secret/provenance/images` |
| Infrastructure → Post-quantum cryptography | Post-quantum key exchange | `PROV_PQC_MODE` | `off` |
| Maintenance → History retention | Keep activity history for | `PROV_ACTIVITY_RETENTION` | `0s` |
| Maintenance → Update channel | Update channel URL | `PROV_UPDATE_CHANNEL_URL` | — |
| Maintenance → Diagnostics | Log level | `PROV_LOG_LEVEL` | `info` |

The scanners keep their own caps, and the settings are bounded to match: the
vulnerability-scan limit is sent to the grype scanner with each scan, up to its
`GRYPE_SCAN_TIMEOUT_MAX` (6 h); the network-scan limit is the backend's total
wait and should stay above the scanner's per-address `NETSCAN_TIMEOUT` (6 h);
the managed-host scan rate is capped by `NETSCAN_NUCLEI_RATE_MAX` (500); the
monitor never runs more than 16 checks at once.

### AI assistant — which server, and which protocol

The assistant talks to a local model server over one of two protocols, and they are
not interchangeable:

| `provider` | Endpoints | Servers |
|---|---|---|
| `ollama` (default) | `/api/tags`, `/api/chat` | Ollama |
| `openai` | `/v1/models`, `/v1/chat/completions` | llama.cpp, vLLM, LocalAI, and hosted OpenAI-compatible endpoints |

**llama.cpp serves no `/api/*` routes at all**, so a deployment moving from Ollama
to llama.cpp cannot be repointed by changing the URL — the protocol has to change
with it. Select **OpenAI-compatible (/v1)** in **Settings → AI assistant**.

A setting saved before `provider` existed has no value for it. That is not a choice
to run OpenAI, so it resolves to `ollama` — which is necessarily what such a
deployment was talking to. The protocol is never guessed from the URL or the port:
an OpenAI-compatible server on `:11434` is perfectly legal, and guessing wrong fails
as a connection error that names the wrong cause. **Settings → AI assistant** shows
the protocol actually in effect.

`baseUrl` replaces `ollamaUrl`. Both are read and `baseUrl` wins, so an existing
install keeps working untouched; the settings page writes both, so rolling back to a
release that only knows `ollamaUrl` still finds its server. A `/v1` suffix on the URL
is optional — both spellings are accepted.

### AI assistant — the context window

The assistant's system prompt and its tool definitions cost roughly **10,000 tokens
before any fleet data is added**. Ollama's default context window is 4096 tokens and
it does **not** return an error when a prompt exceeds it — it silently discards the
*oldest* tokens, which are the system prompt. An assistant running that way has no
tool-selection guidance and no answer rules at all, which shows up as wrong tool
choices ("security scan" answered with CVEs), chatty preambles, and confident
"I do not have a tool for that" replies about data Provenance actually holds.

**On an OpenAI-compatible server this is not Provenance's to set.** The window is
fixed when the server starts — llama.cpp's `--ctx-size`, or `ctx-size` in the model's
preset — and no request can ask for more, so the **Context window** field does not
apply and is disabled. What matters instead is that the server is serving *at least*
the prompt floor: if it is not, the assistant cannot work at all, and the settings
page says so with the number the server reported and the number required. Raise
`ctx-size` for that model, or serve a model that already has room.

On Ollama, Provenance therefore always sends an explicit `num_ctx`. Leave **Context window** blank to
use the default (32768); any value you set is floored at 16384. Check
`GET /api/v1/assistant/status` for the effective `contextWindow`, the
`promptFloorTokens` the instructions cost, and a `contextWarning` when the chosen
model was trained for a shorter context than Provenance requests. Prefer a model with a
32k context; a bigger window also needs more VRAM for the KV cache.

The **Settings → Branding** card edits the application name in the UI; the change
takes effect immediately (no rebuild) and is served publicly so the login screen
reflects it.

Per-IP rate limits and session/cert TTLs are environment variables
(`PROV_RATE_LIMIT_*`, `PROV_SESSION_*`, `PROV_*_TTL`) — see
[deployment.md](./deployment.md).

### Time zone

**Settings → Time zone** (`System.Configure`) is an IANA time-zone picker that
drives **how all timestamps are displayed** *and* **how schedule clock-times are
interpreted**. It pre-fills the browser's detected zone. Saving recomputes the
**next-run** time of every enabled schedule (§8).

## 10. Notifications

**Settings → Notifications** (`System.Configure`) delivers outbound alerts. Both
channels are **off until enabled**:

- **Email** — a generic SMTP relay: host, port, security (`STARTTLS` / `TLS` /
  `none`), username, password, from, and to addresses. The SMTP **password is
  encrypted at rest** and never returned by the API.
- **Webhook** — posts JSON to a URL; **format** shapes the body for generic JSON,
  Slack/Mattermost, Discord, or **Microsoft Teams** (a MessageCard payload).

A per-event **routing matrix** decides which events go to which channel. Events:

- Host went offline
- Host recovered
- Access request pending approval
- Security scan found failures
- Playbook run failed
- Vulnerability (CVE) findings (§21)
- Scheduled compliance report ready (`report.scheduled`, §20)
- Provenance-health digest (`fleet.digest`, §22)
- CA key due for rotation (§13)
- Host disk low or filling up (`host.disk`) — a condition alert, see below
- Container crash-looping or failing its healthcheck (`container.unhealthy`) — a
  condition alert, see below
- Host has waited over a week for a reboot to apply installed updates
  (`host.reboot_pending`) — a condition alert, see below
- Package mirror behind the official archive, or failing to compare
  (`apt.mirror_stale`) — a condition alert, see below
- Backups not reaching their off-box copy target (`backup.offsite_failed`) — a
  condition alert, see below and §11
- Proxmox VM backup overdue (`proxmox.backup_overdue`) and Proxmox unreachable
  (`proxmox.unreachable`) — condition alerts; a non-enrolled VM's full disk arrives as
  `host.disk` (see the Proxmox section of the operations guide)

A **throttle** (minutes) suppresses repeats of the same event (e.g. a flapping
host). Each channel has a **Send test** button.

### Condition alerts

Some of what is worth an alert is a **state**, not an event: a disk that is nearly
full, a container stuck in a restart loop. A background evaluator checks these
every five minutes and notifies only when something **changes**:

- **New** — the condition appeared (container alerts wait 10 minutes first, so a
  restart during an ordinary `compose up` is not reported).
- **Escalated** — it went from warning to critical.
- **Reminder** — a critical condition is still there a day after the last notice.
- **Resolved** — it has been gone for 15 minutes (an info-level notice).

What counts:

| Event | Warning | Critical |
| --- | --- | --- |
| `host.disk` | tightest filesystem ≤ 15% free, or projected full within 14 days | ≤ 5% free, or full within 3 days |
| `container.unhealthy` | failing its healthcheck, or dead | in a restart loop |
| `host.reboot_pending` | an installed kernel or core library has waited 7 days for a reboot | — |
| `apt.mirror_stale` | a package behind upstream for 30 h, or comparisons failing for 12 h | behind for 72 h |
| `backup.offsite_failed` | the last copy failed, or the newest backup is 2 h old and not copied | no copy for three backup intervals |
| `host.disk` (Proxmox guest) | a non-enrolled VM's filesystem ≤ 15% free | ≤ 5% free |
| `proxmox.backup_overdue` | a guest in a backup job has no backup within the job's interval + 1 day | — |
| `proxmox.unreachable` | syncing from Proxmox has failed for an hour | — |

A container that has **exited** is not alerted on, even though the Containers page
lists it: a stack stopped on purpose exits with 137 or 143, which one reading
cannot tell apart from a crash. Hosts in a **maintenance window** or **offline**
keep whatever state they had — the window neither resolves an alert nor causes
it to be announced again when it ends.

A condition is only recorded as announced when its event is **routed** to a
channel, so routing `host.disk` after a disk filled still produces an alert for
that disk. **System → Health → Active alerts** lists everything being tracked,
with "not sent" against conditions whose event has no route.

### Incident channels (PagerDuty & Opsgenie)

Two integrations **page on-call** instead of posting per event:

- **PagerDuty** (Events API v2) — a **routing/integration key** (stored
  **encrypted**, write-only).
- **Opsgenie** (Alerts API) — an **API key** (encrypted, write-only) and a **US or
  EU** region.

Unlike the per-event routing matrix, these are **severity-gated**: each fires on
**any** event at or above a configurable **minimum severity** — *errors only*,
*warnings + errors*, or *everything* — which keeps info-level traffic (digests,
scheduled reports) from paging. Severity maps: `error` → PagerDuty **critical** /
Opsgenie **P1**, `warning` → **warning** / **P3**, `info` → **info** / **P5**.
Configure enable, key, region, and minimum severity under **Settings →
Notifications**; each has its own **Send test**. (No new endpoints — they are part
of the `notifications` settings.)

## 11. Backup & restore

**Settings → Backup & Restore** (`System.Configure`) produces **encrypted logical
database backups**: `pg_dump` (gzip-compressed) piped through `openssl`
(AES-256-CBC, PBKDF2) into the backup directory.

- **Back up now**, then **list** and **download** stored backups (encrypted, or a
  **plaintext** download).
- Optional **scheduled backups**: enable, set the **interval (hours)** and a
  **retention count** (older backups are pruned).
- **Restore** is an offline one-liner shown in the UI:
  `openssl enc -d … | gzip -dcf | psql` (backups are gzip-compressed inside the
  encryption; `-f` passes an older, uncompressed one through as it is).
- **Off-box copies** (same page): pick an enrolled Linux host and a directory, and
  every new backup is also copied there over Provenance's own SSH — no new
  credential. The file is streamed to a temporary name, renamed, and its SHA-256
  computed on the target and compared with the local one; a mismatch removes the
  copy and fails. The HMAC tag travels with it, the directory is created mode
  0700, and the target keeps its own retention (**Keep there**, default the local
  count; only files named exactly like backups are ever pruned). A failed copy is
  retried hourly, **Copy latest now** copies on demand, and the outcome is shown on
  the card, on **System → Health** ("Backup copies"), audited
  (`backup.offsite_copy` / `backup.offsite_copy_failed`), and notified as
  `backup.offsite_failed` — a warning when a copy fails or the newest backup is two
  hours old and not copied, critical after three backup intervals with none.
  While copies are off, Health shows a warning: the only backups share a disk with
  the database.

| Variable | Default / behavior |
|----------|--------------------|
| `PROV_BACKUP_DIR` | `/var/lib/prov/backups` — local; turn on **off-box copies** (or map it to off-host storage) |
| `PROV_BACKUP_PASSPHRASE` | encrypts backups; **falls back to `PROV_CA_PASSPHRASE`**. Keep a copy **OFF the server** — without it, backups are unrecoverable |

> The authoritative recovery + break-glass runbook is
> [break-glass.md](./break-glass.md). Read it before you need it.

## 12. Audit & monitoring

- **Audit log:** `GET /api/v1/audit` (filter by `action`, `actor`). Every state
  change is recorded in a hash-chained log.
- **Integrity check:** `GET /api/v1/audit/verify` → `{"intact":true,"brokenAtSeq":0}`.
  Run this periodically; a non-zero `brokenAtSeq` indicates tampering.
- **Export:** `GET /api/v1/audit/export` streams the full chain for archival.
- **Metrics:** scrape `GET /metrics` (Prometheus). See [Security Guide](./security-guide.md).

## 13. Certificates

Manage the CA and certificate lifecycle (`Certificate.Manage`) under
`/api/v1/certificates`: list issued certs, rotate the CA, revoke a serial, and
fetch the KRL. Details in [certificate-lifecycle.md](./certificate-lifecycle.md).

### CA key rotation reminder

The SSH CA key never auto-expires. To nudge you to rotate it, the certificate
renewal loop checks the active CA key's age **hourly**; once it exceeds
`PROV_CA_ROTATE_AFTER` (default **365 days**) it raises a **"CA key due for
rotation"** notification — a routable event in **Settings → Notifications**
(§10), throttled to roughly weekly so it nudges rather than spams. Rotate the CA
with `provctl rotate-ca` or from the **Certificates** page. Set
`PROV_CA_ROTATE_AFTER=0` to disable the reminder. The CA key's age is also shown
on the **System Health** page (§17).

## 14. Routine operations

| Task | Command / endpoint |
|------|--------------------|
| Tail logs | `make logs` |
| Restart stack | `make down && make up` |
| Stop (keep data) | `make down` |
| Wipe everything | `make clean` (**destroys volumes**) |
| Health / readiness | `GET /health`, `GET /ready` |
| System Health (components + jobs) | `GET /api/v1/system/health` (`System.Configure`) — the **Health** page (§17) |
| Verify audit chain | `GET /api/v1/audit/verify` |
| Enumerate every break in the chain | `GET /api/v1/audit/verify/scan` |
| Acknowledge one break | `POST /api/v1/audit/verify/acknowledge` |
| Acknowledge a span of breaks with one cause | `POST /api/v1/audit/verify/acknowledge-range` |

For backups see §11; for restore, recovery, and break-glass procedures see
[break-glass.md](./break-glass.md) and [Disaster Recovery](./disaster-recovery.md).

## 15. Single sign-on (SSO)

Provenance can authenticate users against an external identity provider via
**OIDC**, **SAML 2.0**, or **LDAP / Active Directory**, in addition to local
accounts, and can accept **SCIM 2.0** provisioning. Every user carries an
**`auth_source`** (`local` | `oidc` | `saml` | `ldap`); accounts backed by an
external directory **cannot use a local password**. All integrations are
configured by `System.Configure` holders.

### OIDC (Okta, Azure AD, Google Workspace, Keycloak, Authentik, …)

**Settings → Single sign-on (OIDC)**. Configure:

- **Issuer URL**, **Client ID**, and **Client secret** (write-only — **encrypted
  at rest** and never returned by the API).
- **Scopes** (default `openid` / `profile` / `email`).
- **Username / email / groups claims** (defaults `preferred_username`, `email`,
  `groups`).
- **Default role** for newly provisioned users, an **auto-provision** toggle,
  **group → role mappings** (one per line, `idpGroup=ProvRole`), and the login
  **button text**.

Set your IdP's redirect / callback URL to **`<PublicURL>/api/v1/auth/oidc/callback`**.
Provenance uses the **authorization-code flow with PKCE** and verifies the ID token
against the provider's **JWKS**. On first login it finds the user by **username,
then email**; if not found and auto-provision is on, it creates the account
(`auth_source = oidc`) with the default role. **Group → role mappings are applied
additively** on top of the default role, then a normal Provenance session is issued.
When OIDC is enabled the login page shows a **"Sign in with SSO"** button.

| Action | Endpoint |
|--------|----------|
| Read / save OIDC config | `GET/PUT /api/v1/auth/oidc/config` (`System.Configure`) |
| Provider status (drives the button) | `GET /api/v1/auth/oidc/status` |
| Begin login / callback | `GET /api/v1/auth/oidc/login`, `GET /api/v1/auth/oidc/callback` |

### SAML 2.0 (Okta, Azure AD / Entra ID, OneLogin, ADFS, …)

**Settings → Single sign-on (SAML)**. The card shows the three values your IdP
needs to register Provenance as a Service Provider:

- **ACS (Reply) URL** — `<PublicURL>/api/v1/auth/saml/acs`
- **SP Entity ID / Audience** — defaults to `<PublicURL>/api/v1/auth/saml/metadata`
- **SP metadata** — `<PublicURL>/api/v1/auth/saml/metadata` (importable by most IdPs)

Then configure the IdP side in Provenance:

- **IdP Entity ID (issuer)**, **IdP SSO URL** (HTTP-Redirect binding), and the
  **IdP signing certificate** (PEM or base64 — public, used to verify assertion
  signatures).
- **IdP SLO URL** (optional) — the IdP's Single Logout endpoint, needed for SLO
  (below).
- **SP signing key** (optional) — an **SP certificate** + **private key** (PEM).
  When set, Provenance signs its SLO `LogoutRequest`/`LogoutResponse` messages (and
  can sign AuthnRequests) with it, and publishes the certificate in its SP
  metadata so the IdP can verify them. Leave blank to run without an SP key
  (unsigned AuthnRequests / local-only logout).
- **Attribute mapping**: username (blank = use the assertion **NameID**), email,
  display-name, and groups attributes.
- **Default role**, the **auto-provision** toggle, **group → role mappings**, and
  the login **button text**.

Provenance validates the IdP-signed assertion's **signature, audience, and time
bounds** before trusting it, then finds the user by **username, then email**;
if not found and auto-provision is on, it creates the account
(`auth_source = saml`) with the default role — **group → role mappings apply
additively**. Both **SP-initiated** (the "Sign in with SAML" button) and
**IdP-initiated** (an Okta/Azure app tile that POSTs to the ACS) flows work.
Because the assertion is signed by the trusted IdP, its attributes are
authoritative — no separate email-verification gate is needed. AuthnRequests are
sent **unsigned** (baseline); the IdP must sign its assertions.

> **Auto-provision off?** Users can still sign in via SAML, but only if the
> account already exists (created by an admin or by **SCIM**, below). This is the
> tighter posture: no account exists until the IdP explicitly provisions it.

#### Single Logout (SLO)

SAML Single Logout ends the session at the IdP as well as in Provenance, so a logout
propagates across all apps federated to that IdP. Both directions are supported:

- **SP-initiated** — the user logs out of Provenance; Provenance sends a signed
  `LogoutRequest` to the IdP's **SLO URL** and processes the returned
  `LogoutResponse`.
- **IdP-initiated** — the IdP (or another SP) POSTs a `LogoutRequest` to Provenance's
  SLO endpoint; Provenance ends the local session and replies with a signed
  `LogoutResponse`.

SLO requires an **SP signing key** (the SP certificate + private key above) so
Provenance can sign its logout messages, and the **IdP SLO URL** so it knows where
to send them. Configure both on the IdP side too (register Provenance's SP metadata,
which now advertises the SLO endpoint and the SP certificate).

**Local logout is always guaranteed.** Clearing the Provenance session never depends
on the IdP: if **no SP signing key** is configured, or the IdP exposes **no SLO
endpoint**, or the SLO exchange fails, Provenance **falls back to a local-only
logout** — the user is signed out of Provenance immediately, and only the IdP-side
global logout is skipped.

| Action | Endpoint |
|--------|----------|
| Read / save SAML config | `GET/PUT /api/v1/auth/saml/config` (`System.Configure`) |
| Provider status (drives the button) | `GET /api/v1/auth/saml/status` |
| Begin login / ACS / metadata | `GET /api/v1/auth/saml/login`, `POST /api/v1/auth/saml/acs`, `GET /api/v1/auth/saml/metadata` |
| Single Logout (SP- and IdP-initiated) | `GET/POST /api/v1/auth/saml/slo` |

### SCIM 2.0 provisioning (lifecycle automation)

**Settings → Provisioning (SCIM 2.0)**. SCIM lets your IdP **create, update, and
deprovision** Provenance accounts automatically — most importantly, it **disables an
account the moment a user is removed in the IdP**, before they would ever attempt
to sign in. It pairs with SAML: SCIM manages the account lifecycle, SAML
authenticates the login.

- **Issue token** generates a bearer token (prefix `scim_`) shown **exactly
  once** — store it in your IdP's SCIM connector. Only its hash is kept.
- Point the IdP's SCIM **base URL** at `<PublicURL>/api/v1/scim/v2`.
- **Default role** for provisioned users and the **sign-in method**
  (`auth_source`) new accounts receive — set this to **SAML** (default) when
  pairing with SAML SSO, or OIDC/LDAP to match your login method.
- **Revoke token** stops provisioning immediately.

Supported: **Users** create / read / replace / **PATCH** (the `active=false`
deprovision signal) / delete, and the `userName eq` filter; plus the
ServiceProviderConfig / ResourceTypes / Schemas discovery endpoints. Disabling or
deprovisioning a user **immediately ends their live sessions and destroys their
SSH credentials**. All provisioning actions are **audited**.

| Action | Endpoint |
|--------|----------|
| Read / save SCIM config | `GET/PUT /api/v1/scim/config` (`System.Configure`) |
| Issue / revoke provisioning token | `POST/DELETE /api/v1/scim/token` (`System.Configure`) |
| SCIM 2.0 protocol (Users, discovery) | `/api/v1/scim/v2/*` (SCIM bearer token) |

### LDAP / Active Directory

**Settings → LDAP / Active Directory**. Configure:

- **Server URL** (`ldap://` or `ldaps://`) and an optional **StartTLS** toggle.
- **Bind DN** + **bind password** — a read-only **service account** (the bind
  password is **encrypted at rest**).
- **Base DN** and a **user filter** (`%s` = the entered username, e.g.
  `(sAMAccountName=%s)`).
- **Username / email / display-name / groups** attributes.
- **Default role**, an **auto-provision** toggle, and **group → role mappings**
  (`GroupCN=ProvRole`).

Directory users sign in on the **normal sign-in form** with their directory
credentials — the login flow **falls back to LDAP when local auth fails**. The
service account looks the user up, then the password is verified by **binding as
the user's own DN**; the account is found-or-provisioned (`auth_source = ldap`)
and **group → role mappings are matched on each group's CN**.

| Action | Endpoint |
|--------|----------|
| Read / save LDAP config | `GET/PUT /api/v1/auth/ldap/config` (`System.Configure`) |

## 16. Audit forwarding (SIEM)

**Settings → Audit forwarding (SIEM)** (`System.Configure`) forwards **every**
audit event to an external collector. It is **best-effort and off by default** —
the in-app **hash-chained audit log remains the system of record** (§12); a failed
forward is logged and never blocks the action.

| Field | Values |
|-------|--------|
| `enabled` | on / off |
| `type` | `syslog` or `http` |
| `address` | `host:port` for syslog, a full URL for HTTP |
| `protocol` | `udp` or `tcp` (syslog only) |

- **syslog** emits **RFC 5424** messages over UDP or TCP.
- **http** POSTs each event as a **JSON** body to the endpoint.

Use the **Send test event** button to confirm connectivity.

| Action | Endpoint |
|--------|----------|
| Read / save config | `GET/PUT /api/v1/audit/forwarding` (`System.Configure`) |
| Send a test event | `POST /api/v1/audit/forwarding/test` (`System.Configure`) |

## 17. System Health page

The **Health** sidebar page (`System.Configure`) shows the **live status** of the
deployment and **auto-refreshes**. Each component reports **ok / warn / error**,
and the page rolls them up into an overall status. It covers:

- **Database** connectivity.
- **Certificate authority** — whether an active CA key is loaded, and its **age**
  (flagged once past `PROV_CA_ROTATE_AFTER`; see §13).
- **Jump host** reachability.
- **Ansible runner** sidecar reachability (§7).
- **Backups** — count stored and the **age of the latest** (§11).
- **Every background job** — monitor, certificate renewal, the approval reaper,
  retention, and KRL distribution — with each job's last run, run count, and last
  error.

It is served by `GET /api/v1/system/health`.

## 18. Service accounts & API tokens

> **Service Accounts** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

A **service account** is a non-human identity for automation (CI/CD, IaC,
monitoring): a user record flagged `is_service_account` with **no password**, so it
**cannot log in interactively or via SSO**. It carries **roles** (permissions) and
**group memberships** (host access) exactly like a human user, survives employee
turnover, and appears in the audit log under its own username as the actor.

Manage them from the **Service Accounts** page (left nav, gated
**`ServiceAccount.Manage`** — seeded to Super Administrator and Administrator).
Create one with a name plus its **roles** and **groups**; enable/disable or delete
it; and manage its tokens.

> **Privilege-escalation guard:** a manager may only assign a service account roles
> whose permissions the manager **themselves holds** (super admins are
> unrestricted). You cannot mint an account more powerful than yourself.

### API tokens

A token authenticates a service account to the **REST API**:

- Format `flt_<random>`, sent as `Authorization: Bearer flt_…`. `RequireAuth` routes
  any `flt_`-prefixed bearer to token auth; JWT session tokens are unaffected.
- Stored **only as a SHA-256 hash** — the plaintext **secret is shown once** at
  creation (copy it then). Optional **expiry** (30 / 90 / 365 days or never),
  **revocable**, with a throttled `last_used_at` (≤ 1/min).
- A token is **never implicitly super-admin** — it carries exactly its account's
  roles and groups.
- **REST-only:** a token **cannot open the terminal / SFTP WebSocket** (those need a
  session-bound SSH credential). Use it for API automation, not interactive
  sessions.

| Action | Endpoint (all `ServiceAccount.Manage`) |
|--------|----------------------------------------|
| List service accounts | `GET /service-accounts` (roles, groups, token count, last used) |
| Create | `POST /service-accounts` `{username, displayName, roleIds[], groupIds[]}` |
| Edit / enable / disable | `PATCH /service-accounts/{id}` `{displayName?, disabled?, roleIds?, groupIds?}` |
| Delete | `DELETE /service-accounts/{id}` |
| List tokens | `GET /service-accounts/{id}/tokens` |
| Issue a token | `POST /service-accounts/{id}/tokens` `{name, expiresInDays}` → `secret` (once) |
| Revoke a token | `DELETE /service-accounts/{id}/tokens/{tokenId}` |

> Scope service accounts **least-privilege** — only the roles and groups the
> automation needs. Revoke a token immediately if it may be exposed; revocation is
> instant.

## 18b. Credential vault

> **Credentials** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

The **Credentials** page (a `Credential.View` or `Credential.Manage` holder sees it)
stores static credentials — **passwords, SSH keys, API keys** — for systems that
can't use Provenance's ephemeral certificates (network gear, appliances, databases,
legacy hosts). Secret material is **encrypted at rest** with secretbox under a
dedicated **`PROV_VAULT_PASSPHRASE`** (required in production, must differ from the
CA passphrase — see the Deployment guide).

- **Store** a credential with a name, folder, type, username, and target; the secret
  value is sealed server-side and never stored in plaintext.
- **Reveal** returns the plaintext — gated by `Credential.View` (or `Credential.Manage`)
  plus access to that secret, and **always written to the audit log**.
- **Grants** delegate access to a specific credential to a user or group at
  **view** (reveal), **use** (inject — see below), or **manage** level, without
  giving them the vault-wide `Credential.Manage` permission. Administrators hold
  `Credential.Manage` (all credentials); Operators get view/use/rotate; **Auditors
  are deliberately excluded from reveal**.
- **Versioning:** editing a credential's value stores a new version (rotation
  history) while keeping the metadata.

**Rotation.** Editing a credential's value always stores a new **version** (history).
For a **password** credential attached to a host, the **Rotate** action (needs
`Credential.Rotate`) rotates it automatically: Provenance connects to the host with the
current password, sets a new random one via `chpasswd`, verifies the new login, and
stores it — the operator never sees either value. The vault is kept consistent with
the host: if the host change fails, the stored value is reverted. This requires the
login account to have **passwordless `sudo chpasswd`** on the host, and it runs
on-demand (a user's live session authenticates the path). Validate it against a test
host before relying on it in production. (Automated password change over SSH is
inherently environment-specific; SSH-key and scheduled rotation are future work.)

**Check-out & approval.** Each credential has an **access policy**:

- **Open** (default): reveal / inject directly per grants.
- **Check-out required:** the credential can't be revealed or injected until the
  caller **checks it out** for a time-boxed window (self-service; tracked and audited).
- **Approval required:** checking out first needs a **`Credential.Approve` holder**
  (not the requester) to approve — the classic four-eyes control for high-value
  credentials. Approvers see a "Check-outs awaiting your approval" inbox on the
  Credentials page.

While a check-out is active the credential works normally (reveal on the page, or
injection when connecting to a host that uses it); once it expires or is checked in,
access ends and a fresh check-out (or approval) is required. Every request, approval,
denial, and check-in is audited.

**Credential injection (connect without seeing the secret).** On a host's edit form,
set **Authentication** to **Vault credential — password** or **— SSH key** and pick a
credential. When anyone connects (terminal or SFTP) to that host, Provenance resolves the
credential, decrypts it **in memory**, and authenticates the SSH connection with it —
the operator **never sees the secret**, and it never reaches the browser. Sessions
opened this way are audited (`session.credential_injected`). Attaching a credential to
a host requires `Host.Edit` plus access to that credential (`Credential.Manage`, or a
`use`/`manage` grant), so a host editor can't bind a secret they couldn't use. Hosts
default to Provenance certificate authentication; use vaulted auth for appliances, network
gear, and legacy systems that can't accept Provenance's ephemeral certificates.

## 18c. Windows desktops (RDP)

Provenance brokers **RDP (Windows desktop)** sessions to the browser through the bundled
**guacd** sidecar (Apache Guacamole daemon), so operators reach a full remote desktop
from the same UI as SSH — no local RDP client, no direct network route to the host.

**How it reaches the host.** The backend tunnels the target's RDP port **through the
jump host** (the same path as SSH) and exposes it to guacd as an ephemeral local
proxy. guacd therefore only ever connects back to the backend — it needs **no route to
managed hosts**, and RDP traffic still rides the WireGuard overlay / jump hop. Two
settings wire the pair (defaults match the bundled compose file):
`PROV_GUACD_ADDR` (where the backend reaches guacd, default `guacd:4822`) and
`PROV_RDP_PROXY_HOST` (how guacd reaches the backend, default `backend`). In the
bundled compose file guacd also mounts the shared `recordings` volume and runs as the
backend's `fleet` user so recordings it writes are readable by the backend (see below).

**Configure an RDP host.** On the host form set **Protocol** to **RDP (Windows
desktop)** and the **RDP Port** (default `3389`). RDP has no Provenance-certificate mode:
**Authentication** must be a **Vault credential — password**, so the Windows account
password is stored in the vault and **injected into guacd in memory** — the operator
never sees it and it never reaches the browser. Attaching the credential enforces the
same `Host.Edit` + credential-access checks as SSH injection, and if the credential
has a check-out policy the operator must hold an active check-out to connect.

**Display & security options.** The host form exposes per-host RDP settings passed to
guacd: **security mode** (Any / NLA / TLS / RDP / Hyper-V — match the host, e.g. NLA
for locked-down Windows), **color depth**, fixed **resolution/DPI** (leave `0` to fit
the browser window), an AD **domain**, and toggles for **audio** and
**wallpaper/theming**. The live viewer also resizes the remote desktop to follow the
browser window.

**Clipboard (opt-in, per direction).** Copy/paste between the browser and the desktop
is **off by default** — it is a data-transfer surface. Enable it per host and per
direction: **Allow copy** (desktop → browser) and **Allow paste** (browser → desktop).
guacd enforces each gate; the enabled directions are recorded in the session-start
audit event. (Browser clipboard access requires an HTTPS origin.)

**Drive redirection / file transfer (opt-in).** Enabling **Enable drive** on the host
mounts a **Provenance** drive inside the RDP session and adds a **Files** button to the
desktop viewer for browsing, downloading, and uploading files — each direction gated
by **Allow upload** (browser → desktop) and **Allow download** (desktop → browser),
both off by default. Each session gets its **own isolated exchange directory** on the
shared `rdp-drive` volume (`PROV_RDP_DRIVE_DIR`, default `/var/lib/prov/rdp-drive`);
the backend **removes it when the session ends**, so transferred files are scratch
space, not durable storage. guacd runs as the backend's `fleet` user so the backend
can clean up. `driveEnabled` is recorded in the session-start audit. *Multi-monitor
is not supported* — Guacamole's web client cannot drive multiple RDP displays.

**Connect.** An RDP host shows a **desktop** action (instead of terminal/SFTP) that
opens the live desktop in a new tab, gated by `Host.Connect` and the usual per-host
access checks. Each connection is audited (`session.rdp_start`, and `session.rdp_end`
with its duration on close).

**Recording & replay.** RDP sessions are recorded automatically. guacd writes a
Guacamole recording to the shared `recordings` volume (under
`<PROV_RECORDING_DIR>/rdp`); the backend stores the metadata and serves the stream
back for replay. Watch recordings under **Session Replay → Desktop (RDP)** — a
built-in player with play/pause and a seek bar, gated by `Session.Replay`. Deleting or
pruning RDP recordings needs `System.Configure`; they share the same retention window
as SSH recordings (Settings → retention, or the retention job). Like SSH recordings,
RDP recordings are **encrypted at rest when `PROV_RECORDING_KEY` is set** — because
guacd owns the live write path, an RDP recording is **finalized-encrypted when the
session ends** (SSH recordings are encrypted as they are written). See the
[Security Guide](./security-guide.md).

**Host facts (WinRM).** Windows hosts have no SSH, so their OS/CPU/memory/uptime are
collected over **WinRM (PowerShell remoting)** instead — the monitor authenticates with
the host's attached **open-policy** vault credential and tunnels to WinRM through the
jump host (best-effort, refreshed like other inventory). Requires WinRM enabled on the
host **with an HTTPS listener on 5986** (the enrollment script sets one up; see the
[Host Enrollment Guide](./host-enrollment-guide.md)) and the firewall open to the jump
host, plus reachability on `PROV_RDP_WINRM_PORTS` (default `5986` then `5985`).

> **`Enable-PSRemoting` alone is not enough, and 5985 is not a working fallback.** A
> plain `Enable-PSRemoting` creates only an HTTP listener on 5985, and Windows defaults
> the WinRM service's `AllowUnencrypted` to **false** — it then refuses an NTLM session
> that carries no message encryption, which is what this client speaks. Fact collection
> fails with `http response error: 401 - invalid content type`, which names neither the
> cause nor the fix (Provenance now adds an explanation to that error). Measured on a
> stock Windows Server 2025 host: with `AllowUnencrypted=false` port 5985 returns that
> 401; set it to true and the identical call succeeds. **Do not set it to true** — it
> sends every command and its output across the network in clear text. Configure the
> HTTPS listener instead; a self-signed certificate is accepted.

Toggle with
`PROV_RDP_COLLECT_FACTS` (default on). SSH-only fields (kernel, SSH version, WireGuard,
apt/dnf updates) are hidden for RDP hosts.

**Remote Windows hosts (overlay enrollment).** By default a Windows host is only
reachable if the jump host can already route to it (same LAN). To reach a Windows host
**anywhere** — like Linux hosts — enroll it onto the WireGuard overlay: on the host row
click **Enroll**, set the jump host's WireGuard endpoint, and **download the PowerShell
script**. Run it once in an **elevated PowerShell** on the Windows host; it installs
WireGuard, brings up a dial-out tunnel to the jump host (auto-reconnecting service, no
inbound firewall rules), and prints a public key. Paste that key back and **Finish** —
Provenance adds it as an overlay peer. From then on the host's RDP session and WinRM fact
collection ride the tunnel, reachable from anywhere with internet. (WireGuard on Windows
is for non-FIPS deployments; FIPS environments use OpenVPN — see the FIPS plan.)

## 19. Live session shadowing

**Session shadowing** is read-only, real-time viewing of an **active** terminal
session — four-eyes oversight of privileged access. The watcher sees the operator's
exact output at the operator's terminal size but **sends no input** (strictly
one-way). It is distinct from recording/replay, which is after-the-fact.

- Permission: **`Session.Watch`** (seeded to Super Administrator, Administrator, and
  Auditor).
- From **Session Replay**, active sessions expose a **Watch live** action that opens
  a full-screen, read-only xterm viewer rendered at the operator's dimensions.
- Watching is **itself audited** (`session.watch` — who watched which session, and
  when), so oversight is accountable.

| Action | Endpoint |
|--------|----------|
| Watch a live session | `GET /sessions/{id}/watch` — WebSocket, auth via `?token=` (like the terminal WS); `{id}` is the SSH-session id |

## 20. Compliance reports

> **Reports** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

The **Reports** page (left nav, gated **`Audit.View`**) produces **on-demand CSV
exports** over a `from`/`to` date range — org-wide auditor evidence:

| Export | Contents |
|--------|----------|
| `GET /reports/access.csv` | SSH sessions — user, host, client IP, start/end, status, bytes |
| `GET /reports/audit.csv` | audit events with full (untruncated) detail |
| `GET /reports/certificates.csv` | SSH cert issuance — serial, kind, subject, principals, validity, revocation |
| `GET /reports/scans.csv` | OpenSCAP scan posture over time |
| `GET /reports/vulnerabilities.csv` | CVE findings — host, package, installed/fixed, severity, CVSS |

Query with `?from=YYYY-MM-DD&to=YYYY-MM-DD` (or RFC3339); default is the last 30
days, and `to` is an **exclusive** end-of-day. All are gated `Audit.View`.

### Scheduled report delivery

Provenance can deliver reports automatically — **weekly or monthly**, at a chosen day and
hour, covering a lookback window — as **CSV email attachments** through the
notification channels. Configure it on the **Scheduled compliance reports** settings
card; delivery emits a `report.scheduled` event, so **route that event to Email**
under Notifications (§10) to receive the attachments.

| Action | Endpoint |
|--------|----------|
| Read / save the schedule | `GET/PUT /report-schedule` (`System.Configure`) |
| Send one now | `POST /report-schedule/send` (`System.Configure`) |

> Email attachments are multipart; the **webhook channel ignores attachments** and
> sends only the summary body, so scheduled reports must go to **Email**.

## 21. Vulnerability scanning (CVE)

CVE scanning is **distinct from OpenSCAP compliance scans**: it matches a host's
**installed packages** against a CVE database and reports findings with **CVSS
scores**.

**Architecture.** A **grype-scanner sidecar** (Anchore Grype + the CVE database, its
own container — compose service `grype-scanner`, `PROV_GRYPE_SCANNER_URL` default
`http://grype-scanner:8000`) does the matching. The backend dials the host through
the jump host, **tars its package databases** (`/etc/os-release` +
`/var/lib/dpkg/status` or `/var/lib/rpm`) over SSH, and posts them to the sidecar —
**nothing is installed on the managed hosts**. CVSS is enriched from Grype's related
NVD records, so distro sources (Debian/Ubuntu) that carry severity but not scores
still get a numeric CVSS.

Each finding records the CVE id, package, **source package**, installed vs. fixed
version, severity, CVSS score and vector, data source, and description; each scan row
records per-severity counts, the same counts scoped to the **fixable** subset, and
both the max and max-fixable CVSS.

### Reading the numbers

A fully-patched Linux host still reports **thousands of CVEs**, hundreds of them
rated Critical. This is normal and is not a sign the host is behind. Grype records
what the distribution's security tracker says about each CVE:

| Fix state | Meaning | Actionable? |
|---|---|---|
| `fixed` | A fixed version exists and this host is behind it | **Yes — this is the work** |
| `not-fixed` | Acknowledged upstream; no fix has shipped yet | No, not today |
| `wont-fix` | Assessed upstream and deliberately not fixed (Debian no-DSA) | Never |
| `unknown` | No fix data | Undetermined |

On a patched Debian host the split is roughly 60% `not-fixed` / 40% `wont-fix` with
**zero** `fixed`. So:

- **Read the "Actionable now" columns**, not the raw Critical/High counts. `Fixable
  = 0` means there is nothing to patch; the criticals beside it have no fix
  available. The raw counts measure *exposure*, which is real but is not work.
- **Severity is NVD's, not the distribution's.** A CVE that Debian rates
  "unimportant" and will never fix can still carry an NVD score of 9.8. That
  combination — Critical severity, `wont-fix` state — is common and expected.
- **Counts are distinct CVEs.** One source package builds many binaries and each
  repeats the CVE; the roll-up counts the CVE once, and the findings drill-down
  groups on the source package by default.

### Fix plan: from findings to installed updates

Opening a host's findings shows a **Fix plan** above the list: which of the host's
pending updates fix how many of the fixable CVEs, and an **Apply** button that
installs exactly those packages.

- A finding counts as fixed by an update only when the pending build **reaches the
  fixed version** (compared in dpkg order on apt hosts) — a mirror a day behind can
  offer a newer build that is still older than the fix.
- **Kernel CVEs are attributed to the kernel image** (`linux-image-amd64`, or
  `kernel`/`kernel-core`), not to the helper they are filed under (see below). The
  helper is updated alongside so the finding clears, and the matching
  **`linux-headers-*`** package is included so DKMS modules (the NVIDIA driver, for
  one) are rebuilt for the new kernel. The kernel takes effect only after a reboot,
  which Apply does **not** do; the host's *reboot* chip shows it until then.
- CVEs no pending update reaches are counted as **not offered** (held, no-DSA, not on
  the mirror yet, or a release upgrade away); orphaned packages as **orphaned**.
- **Apply** needs `Command.Run` and `Host.Sudo` (or super administrator), host
  access, and a pass from the access policies. It refreshes the package lists, skips
  anything on hold, installs only the listed packages (`apt-get install --only-upgrade`
  or `dnf upgrade` — never a full upgrade), and runs through the ad-hoc command runner,
  so the output is in **Automation → Ad-hoc command** history and the audit log
  records `vuln.fix_apply`. If the pending list changed after the plan was shown, the
  request is refused and the new plan is displayed instead.
- Afterwards the host's facts are marked stale (re-read on the next sweep) and a new
  vulnerability scan starts.

### Kernel CVEs and source-package attribution

Distribution CVE trackers key on the **source** package, so grype resolves each
binary to its source before matching — and every binary built from that source
inherits the source's whole CVE list.

This is most visible with the kernel. Debian builds the kernel's userspace helpers
(`cpupower`, `linux-headers-*`, `linux-kbuild-*`, `linux-libc-dev`) from the same
`linux` source package its tracker files kernel CVEs under, so **the entire kernel
CVE list is matched against those helpers** — on one sampled host, 227 of 547
critical+high CVEs arrived attributed to a CPU-frequency utility. Meanwhile the
installed `linux-image-*` packages match *nothing*, because Debian's signed images
build from `linux-signed-amd64`, which the tracker does not key on.

The findings are real — the kernel genuinely is affected — but the attribution is
misleading, and the version matched is the helper's, not necessarily the kernel the
host booted. The findings view therefore:

- **groups on the source package** (toggle off to see per-binary rows),
- **labels these findings `kernel`** with the packages they were matched through, and
- **shows the host's running kernel** (from its inventory) alongside the version
  grype actually matched, so the two can be compared.

Patch and **reboot** the kernel to clear them; a kernel upgrade that has not been
booted still reports the old kernel's CVEs.

- Scan a **host** or a **whole group**, **on demand** or on a **schedule** (the
  `vulnscan` schedule kind, alongside scan/playbook — §8). Findings are
  **severity-gated notified** (§10) and audited; stale scans are reconciled on
  restart.
- The **Vulnerabilities** page (nav, gated **`Host.Scan`**) shows a **fleet roll-up**
  split into **Actionable now** (fixable CVEs, fixable critical/high, worst fixable
  CVSS) and **Exposure** (unfixed critical/high, won't-fix, total), above a drill-in
  findings table and live progress. A headline banner states whether anything is
  outstanding at all. CSV export is on **Reports** (§20).

| Action | Endpoint |
|--------|----------|
| Start a scan | `POST /vuln-scans` `{hostId}` or `{groupId}` → `{scanIds:[…]}` (`Host.Scan`) |
| Recent scans for a host | `GET /vuln-scans?hostId=` |
| Provenance roll-up | `GET /vuln-scans/latest` (latest completed per host) |
| Scan + findings | `GET /vuln-scans/{id}` |

### CVE database management

The scanner needs a CVE database, managed on the Vulnerabilities page (gated
**`System.Configure`**). The current **DB build date** is shown, and the DB persists
in the **`grype-db`** volume; Grype's DB age-validation is disabled, so a
self-managed DB of any age is usable.

- **Update online** — pulls a fresh Grype DB (needs the backend/sidecar to have
  **internet access**).
- **Import offline** — upload a **pre-downloaded Grype DB archive** for
  **air-gapped** deployments. Download the archive on a connected machine, then
  import it here.

| Action | Endpoint |
|--------|----------|
| DB status | `GET /vuln-scans/db` |
| Online update | `POST /vuln-scans/db/update` (`System.Configure`) |
| Offline import | `POST /vuln-scans/db/import` (`System.Configure`) — archive upload |

### Network scanning (exposure)

Package scanning answers *what is installed and vulnerable*. **Network scanning**
answers what it cannot see: *what each host exposes* — which ports answer from the
network, what is serving on them, and whether that service is vulnerable or
misconfigured (deprecated TLS, weak SSH algorithms, an unauthenticated Redis, an
exposed admin panel, a CVE in a network-facing service). It is the Nessus-style
half of vulnerability management, on the **Network exposure** page.

**Architecture.** A **net-scanner sidecar** (compose service `net-scanner`,
`PROV_NETSCAN_URL`) runs three MIT/Apache-licensed tools against the addresses the
backend gives it: **naabu** (a TCP connect sweep of all 65,535 ports — no raw
sockets, no added capabilities), **fingerprintx** (service identification), and
**nuclei** (vulnerability and misconfiguration checks from the community
templates), plus IPMI/BMC and SSDP UDP probes. The backend authenticates to it with
**`PROV_NETSCAN_TOKEN`**, which must be the same value for both; without it the
feature reports itself unconfigured and nothing else is affected. Upgrade bundles
generate the token automatically.

**One address per host: the overlay first.** Each managed host is scanned on its
**overlay address** — the path Provenance itself reaches it on, and often the only
one for a roaming host behind NAT. A host with no overlay address (not enrolled, or
never given one) is scanned on its **LAN address**, or its hostname resolved. Scanning
both mostly listed the same results twice. In the single-server layout
(`docker-compose.jumphost.yml`) the scanner runs **inside the jump host's network
namespace** so overlay addresses are reachable; elsewhere (Kubernetes, an external
jump host) hosts are scanned on their LAN address and each scan carries a note
saying so. If the scanner should reach the overlay and cannot, the scan is recorded
**unreachable** on the overlay rather than quietly replaced with a LAN scan.

**One entry per device.** The page lists each device once, merging the latest scan
from every source that reached it: the host's own scan (whichever path it used) and
the latest range scan of each of its addresses. A range scan records only an IP, and
most hosts have no address configured, so addresses are matched to hosts by
everything Provenance knows: the configured address and overlay address, the primary
IP and **every interface address the monitor collected** (how the gateway's LAN
address is recognised), and the address the host's own latest LAN or overlay scan
used (the only record for unmonitored switches and access points). An address two
hosts claim — Docker's `172.17.0.1`, a stale DHCP lease — is matched to neither and
stays its own entry. Each port and finding appears once with the scans that saw it,
so a port reachable on the LAN but not over the overlay shows as exactly that. New
range scans attach their rows to the matched host when they are written, and a
host's own page includes range scans of its addresses.

**Unreachable is not clean.** An address that does not answer is recorded as
**unreachable** with a reason, never as "0 findings". In a scheduled scan it counts
as a failed host. Before the full sweep, the scanner checks that the address answers
at all — on the host's own ports (its SSH, RDP or WinRM port) or the 100 most common
ports, where a refused connection counts as an answer. An address silent on all of
those is reported unreachable in seconds rather than after a sweep of 65,535 ports
that would take ten minutes to say the same. The cost: a host that drops everything
except one uncommon port reads as unreachable.

**The host's own view.** At scan time Provenance reads the host's listening sockets
(`ss` over SSH, under `sudo -n` where allowed; `Get-NetTCPConnection` over WinRM on
Windows), with the package that owns each listening binary and the packages of the
libraries it has loaded. Comparing that with what the network reached gives:

- **Unexpected** — a port that answered but that no socket on the host is bound to:
  a port forward, a NAT rule (Docker with `userland-proxy` off publishes this way),
  or something not showing in `ss`.
- **Listening but not reachable** — the firewall doing its job; shown so that absence
  from the exposure list is not mistaken for "not listening".

Neither is possible for a host whose listener list could not be collected (not
enrolled, no SSH), and the scan says so.

**Correlation with package scans.** On the Vulnerabilities page, a CVE in a package
that **owns or is loaded by** a process listening on a reachable port is marked
**reachable** (with every endpoint and path), and a "Reachable only" filter reduces
thousands of package CVEs to the ones an attacker can get to. In the other
direction, a network finding whose CVE the package scan also reports is
**confirmed**; one the package scan — which knows the real, possibly backported,
version — does not report is **banner-only**, most likely a false positive.

**Safety policy (not configurable).** Nothing that guesses credentials is ever run:
the `bruteforce` and `default-login` tags, the default-login template directories,
and any template that iterates a username or password wordlist (found by reading
the templates, so new ones are excluded the day they arrive) are all excluded.
Nothing tagged `dos`, `fuzz` or `intrusive` runs; nothing that executes code,
drives a browser, reads files or queries third parties (`code`, `headless`, `file`,
`dns`, `whois`) runs; out-of-band callbacks are off. Traffic identifies itself as
`Provenance-NetScan/1`. Several configuration weaknesses nuclei grades `info`
(deprecated TLS, insecure ciphers, obsolete SSH) are raised to findings by a
reviewable policy table in `deploy/net-scanner/app.py`.

**The jump host** is excluded by default (`PROV_NETSCAN_INCLUDE_JUMPHOST`): its sshd
drops connections past `MaxStartups`, and a scan's SSH checks compete with the
fleet's own connections.

**Network ranges** cover devices Provenance does not manage — switches, printers,
appliances, the gateway. Define them on the Network exposure page (`System.Configure`;
at most 1,024 addresses, loopback/link-local/multicast refused). A range scan finds
live addresses with the common ports, then scans each like a host (without a
listener list), one at a time. An address that matches a managed host is attached to
it; any other is scanned at a slower rate (`NETSCAN_GENTLE_PORT_RATE`, 100 a second, and
`NETSCAN_GENTLE_NUCLEI_RATE`, 50), because it may be a small device. Any scan stops when
the device stops answering ping, and two such devices in a row end the range. **Never scan**
lists addresses or networks inside the range that are left alone completely, during
discovery too: use it for a [honeypot](./detections.md), where every connection is an
alert, or a device that misbehaves when scanned. It applies to range scans only; a
managed host is still scanned when its own scan is started.

**Templates** are fetched at runtime and persisted in the `netscan-templates`
volume: **Update templates** (needs internet) or **Import offline** (a `.tar.gz` of
the nuclei-templates repository) on the Network exposure page. An online update
always downloads the current nuclei-templates release in full and reports whether
it changed anything; the templates being current already is a success, not a
failure. The nightly **CVE-database refresh** schedule (`vulndb`) refreshes them
too when network scanning is configured; templates older than 36 hours are flagged
stale.

**Scheduling and alerts.** Schedule kinds `netscan` (a host or group) and
`netrange` (every enabled range). The `netscan.exposure` notification fires when a
port answers that did not on the previous scan of the same address and path, or on
a critical/high network finding. Network findings are in the **Network exposure**
CSV report and the PDF evidence pack, and the Ask assistant answers network
questions through its `network_exposure` tool.

**Limits, stated plainly.** nuclei's community templates cover the common,
high-signal checks — far fewer than a commercial scanner's plugin set, with
weaker coverage of vendor appliances and Windows/SMB internals. Checks are
unauthenticated by design (the package scan is the authenticated half). A full
scan takes a few minutes per address and path on a server. A device that
rate-limits SYNs takes far longer: OpenWrt's default `synflood_protect` allows
25 a second, so the 65,535-port sweep alone runs about 45 minutes. A range scan
shows no rows until its discovery sweep finishes (about 20 minutes for a /24),
then scans two addresses at a time.

**Timeouts are guards, not budgets.** The net-scanner caps one address at
`NETSCAN_TIMEOUT` (seconds, default 6 h) and the backend caps the request at
`PROV_NETSCAN_TIMEOUT` (default 12 h). Keep the backend's larger: its clock also
runs while a request waits for a scanner slot. A port sweep that hits the cap
returns nothing for that address (`network scanner error (504): scan timed out`),
so raise the caps rather than let a slow device time out.

| Action | Endpoint |
|--------|----------|
| Scan hosts / a group | `POST /net-scans` (`Host.Scan`) |
| One entry per device, merged (the page) | `GET /net-scans/exposure` (`Host.Scan`) |
| Per-scan roll-up / exposed services (older, one row per scan or port) | `GET /net-scans/latest`, `GET /net-scans/exposed` (`Host.Scan`) |
| A host's latest host scan and range scans of its addresses | `GET /net-scans/hosts/{hostId}` (`Host.Scan`) |
| Scanner status | `GET /net-scans/status` (`Host.Scan`) |
| Update / import templates | `POST /net-scans/templates/update`, `/templates/import` (`System.Configure`) |
| Ranges | `GET /net-scan-ranges` (`Host.Scan`); `POST/PUT/DELETE` (`System.Configure`); `POST /net-scan-ranges/{id}/scan` (`Host.Scan`) |

## 22. Provenance insights & health digests

The local-LLM **Ask AI** assistant (§9, `assistant` setting) is backed by two
admin-facing features:

- **Provenance insights** — an explainable engine (no ML) derives issues from host status
  and metric history: offline hosts, low / critically-low disk, high memory/load,
  pending security updates, and a **disk-runway projection** (days-to-full with a
  confidence level from the trend fit). The fit covers the last week of disk-free
  samples, starting again after a cleanup (free space rising 5 points or more at
  once), so space that was used and then reclaimed does not keep a host "filling";
  it needs half a day of history before it projects anything. It surfaces as the Dashboard **"Needs
  attention"** card and a `GET /insights` endpoint (scoped to the caller's
  accessible hosts).
- **Scheduled health digests** — a **daily or weekly** fleet-health digest built from
  the same insights and delivered via notifications (a `fleet.digest` event — route
  it to a channel under §10). Configure it on the **Provenance-health digest** settings
  card.

| Action | Endpoint |
|--------|----------|
| Read / save the digest schedule | `GET/PUT /digest` (`System.Configure`) |
| Preview the current digest | `GET /digest/preview` (`System.Configure`) |
| Send one now | `POST /digest/send` (`System.Configure`) |

## 23. High Availability (multi-instance)

Provenance can run as multiple backend instances behind a load balancer for
redundancy and rolling upgrades. It is **safe by default** — a single-instance
deployment needs no configuration and is simply always the leader. The control plane
(auth, inventory, management APIs, and starting new sessions) survives instance loss;
in-flight interactive sessions on a failed instance drop and reconnect.

Cluster membership is visible on **Background Jobs → Cluster** (instances, which one
is the leader, liveness). For the model, deployment topology, shared-storage
requirements, Postgres-HA and load-balancer notes, jump-host/WireGuard failover
(`provctl wg-peers`), and the rolling-upgrade procedure, see the dedicated
**[High Availability guide](high-availability.md)**.

## 24. Brokered access, access policies & encryption

Beyond SSH/RDP, Provenance brokers other privileged access the same way — through the jump host with a
**vaulted credential injected** and every action audited, so operators never hold the credential:

- **Databases** — register PostgreSQL, MySQL, MariaDB, or SQL Server targets and run audited SQL
  from the Databases page (`Database.Manage` / `Database.Connect`). See
  **[Database access](./database-broker.md)**.
- **Kubernetes** — register clusters and reach them via Provenance's authenticating proxy:
  browse resources, open the **embedded console** (Headlamp, framed inside Provenance or in a new
  tab — signed in either way, with no token to paste), download a **kubeconfig** for
  `kubectl`/`k9s`, or generate the **cluster RBAC** a cluster needs before it can be joined.
  `Kubernetes.Access` is what gates the console, because it gates minting the per-user token the
  console runs as; signing out revokes it. `Kubernetes.Manage` covers registering and removing
  clusters. The console is an opt-in compose profile —
  `docker compose --profile kubernetes up -d`. See **[Kubernetes access](./kubernetes.md)**.

Two more controls tighten the platform:

- **Access policies (ABAC)** — contextual *deny* rules on top of RBAC, by host environment/tags/
  protocol and time of day, with role exemptions (`AccessPolicy.Manage`). Enforced at every
  interactive connect surface. See **[Access policies](./access-policies.md)**.
- **Encryption at rest / KMS** — optionally wrap the CA and vault master passphrases with an
  external KMS/HSM (HashiCorp Vault Transit, AWS KMS, Azure Key Vault, GCP Cloud KMS) via
  `PROV_KMS_*` and `provctl kms`. Status is shown in Settings → Infrastructure → *Encryption at
  rest*. See **[Encryption at rest (KMS)](./kms.md)**.
- **Behavior analytics (UEBA)** — advisory anomaly detection over session records on the Behavior
  page (`Audit.View`). See **[Behavior analytics](./behavior-analytics.md)**.
- **External secrets manager** — back a vault credential with an external manager (HashiCorp Vault
  KV) that Provenance reads on demand instead of storing the material. See
  **[External secrets](./external-secrets.md)**.
- **ITSM (ServiceNow / Jira)** — open a change/incident ticket for each just-in-time access request
  and attach its reference to the approval (Settings → Integrations, `System.Configure`). See
  **[ITSM integration](./itsm.md)**.
- **Multi-site federation** — turn one instance into a **hub** aggregating many autonomous
  **site** instances into a single pane of glass (site-initiated tunnels, Ed25519 acting-user
  assertions, a global site selector). Opt-in via `PROV_MODE=hub|site`; off by default. See
  **[Multi-site federation](./federation.md)**.

## 25. Support bundles

Two kinds, for two different questions.

**A host support bundle** answers "what is wrong with that machine": system,
CPU/memory, disk and filesystems, network, processes, services, updates, security
posture, and recent logs, collected over the SSH gateway. It is on a host's detail
page.

**A Provenance support bundle** answers "what is wrong with this application", and
is on **Settings → Support bundle**. Reporting a problem should not require
knowing which container to exec into, which log to tail, or which table to query.

It contains:

| file | what it answers |
|---|---|
| `manifest.json` | what this bundle is, when and by whom, and what was redacted |
| `instances.json` | versions and cluster members, and which is leader |
| `migrations.txt` | which schema migrations have been applied |
| `settings.json` | non-secret configuration, and whether each secret is *set* |
| `jobs.json` | every scheduled job, when it last ran, and its last error |
| `health.json` | database and updater reachability |
| `upgrade-status.json` | the last upgrade and how it ended |
| `fleet-summary.json` | host counts by status, containers, stacks, running rollouts |
| `containers.txt` | every Provenance container and its state |
| `logs/*.log` | recent logs from each, timestamped |

Nothing is stored on the server — the file is built as it downloads.

### What is redacted, and what is not

A bundle exists to be **sent** somewhere, so this is the part worth reading before
you send one.

**Credentials are always removed**, whatever else you choose. Free text is
scrubbed for the shapes they take: passwords and tokens in `key=value` form,
`Authorization` headers, connection strings with inline credentials, private-key
blocks, and JWTs. That is not part of any option — a password has no audience.

**Hostnames and IP addresses are included as they are, unless you ask otherwise.**
There is a checkbox when you generate a bundle, and `--anonymise` on the command
line. It is off by default because a bundle usually goes to somebody who already
knows the estate, and real names make it far easier to read; masking is for when
it is going further afield.

With masking on:

- hostnames become `host-1`, `host-2` and so on, and IP addresses are replaced
  with placeholders from the ranges reserved for documentation (RFC 5737, RFC
  3849), so a reader can tell at a glance that an address is not real
- the **same name and the same address become the same placeholder throughout** —
  without that, "this host talked to the same peer twice" and "these forty lines
  are one client" are lost, which is most of what an address is diagnostically for
- the mapping is unique to each bundle, so two bundles from the same instance
  cannot be lined up against each other into a longer-lived picture of the network
- loopback and unspecified addresses are left alone: replacing `127.0.0.1` turns
  "the backend cannot reach its own database" into a puzzle and identifies nobody

One cost worth knowing about. A hostname that is also an ordinary word — `docker`,
`repo`, `ai`, `python` are all plausible — is replaced **wherever it appears**,
including where it did not refer to the host. A line about the docker daemon will
read as a line about `host-4`. That is the price of masking rather than a defect
in it, and `manifest.json` lists which names were ambiguous so a reader can allow
for it.

Only hostnames this instance manages are masked. Matching hostname-shaped words
generally would catch every domain in every log line, and most of those belong to
other people.

**Configuration comes from a fixed list of non-secret fields**, never from the
environment. Deny by default: a newly added setting is absent from a bundle until
somebody decides it is safe to include. Secrets are reported as `set` or
`not set`, which is the diagnostic half — an audit HMAC key that is empty explains
a whole class of symptom and its bytes explain nothing.

**Free text is scrubbed** for the shapes credentials take: passwords and tokens in
`key=value` form, `Authorization` headers, connection strings with inline
credentials, private-key blocks, and JWTs. Scrubbing is the second line, not the
first — a value that does not *look* like a secret survives it, which is why
configuration goes through the allowlist instead.

`manifest.json` repeats all of this — including whether masking was used and how
many addresses were replaced — so somebody opening the bundle months later can
tell what they are holding.

### When the interface is unavailable

A diagnostic tool that needs the thing being diagnosed to be healthy is not much
of one. The same bundle can be produced from the host:

```
provctl support-bundle --out provenance-support.tar.gz [--anonymise]
```

It needs only the database and, if it is running, the updater — not the backend.
Scheduled job history lives in the running backend's memory, so that section is
reported as unavailable rather than omitted: "no jobs have run" and "this bundle
could not ask" are different answers.

Generating a bundle is recorded in the audit log, because it leaves the instance
carrying configuration and logs.
