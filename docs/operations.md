# Operations Guide

Day-to-day operator flows for Provenance. Assumes the stack is up via `make up`.

## First run

1. `make up` — starts Postgres, Redis, backend, frontend, and the local SSH test fabric
   (jump host + Ubuntu/Rocky managed hosts with userspace WireGuard).
2. Open the frontend (http://localhost:5173). The **bootstrap wizard** appears on first run;
   create the initial Super Administrator. The wizard then permanently self-disables.
3. `make trust` — seeds the test-fabric nodes with the backend's SSH CA public key so they
   trust issued certificates. In production this trust is established during enrollment over a
   bootstrap credential; in the local fabric we seed it directly. Re-run after any fresh `make up`.

> **`make redeploy-single` does not touch the jump host.** That is deliberate — it
> avoids the overlay re-establish that briefly shows hosts offline. But it also means
> a change to the jump host's **ports, volumes or entrypoint** (for example publishing
> the OpenVPN overlay's UDP port) is not applied, and the symptom is a feature that
> silently does not work rather than an error. Use **`make up-single`** for those.
> `redeploy-single` warns when the running jump host predates its compose file.

> **Each `redeploy-single` clears up after itself:** the images the rebuild replaced
> (untagged ones only; `:rollback` and the imaging builders' images are tagged and
> kept) and build cache past the newest 5 GB. Without that every deploy left about
> 2 GB behind, and a busy evening of deploys was enough to raise a disk alert. An
> install deployed before v2.2.21 can reclaim what has piled up with
> `docker image prune -f && docker builder prune -f --keep-storage 5GB`.

## Orphaned SSH host-key pins

`ssh_host_keys` records the key first seen for each address a host is dialled as.
It is keyed by that text rather than by host id, so before v1.0.2 deleting a host
left its pins behind.

A stale pin is not harmless. Overlay addresses are allocated by scanning which
are in use, so a deleted host's address returns to the pool — and the next host
handed it is compared against the dead host's key and refused with "possible
MITM, or the host was rebuilt".

Find them:

```sql
SELECT k.host, k.first_seen::date
  FROM ssh_host_keys k
 WHERE k.host <> 'jumphost'
   AND NOT EXISTS (
     SELECT 1 FROM hosts h
      WHERE host(h.wg_address)::text = k.host
         OR h.address = k.host
         OR h.hostname = k.host)
 ORDER BY k.host;
```

`jumphost` is excluded deliberately: it is dialled by `PROV_JUMP_HOST` on every
connection and is not a managed host, so it has no row in `hosts` and its pin is
live.

Review the list before deleting. A pin with no host is usually a deleted host —
but it is indistinguishable from one for a host that is about to be added back
under the same name, and removing it means the next connection trusts whatever
answers. Delete with the same `WHERE` clause once you are satisfied.


## Upgrading Provenance (in-UI)

Provenance upgrades itself from a single signed **`.provup`** bundle — no SSH, no
`docker compose` — under **Settings → Maintenance → Updates**. Upload a bundle (or, with a
release channel configured, click **Check for updates**), review its manifest (version,
additive vs. breaking migrations, components), and **Install**. A privileged
`prov-updater` sidecar — the only component with Docker-socket access — independently
re-verifies the bundle's Ed25519 signature against the trusted release key, snapshots the
DB, loads the images, recreates each component, health-gates the backend, and **rolls back
automatically** if the new version doesn't come up. On a cluster, an additive release rolls
one replica at a time; a breaking one replaces them together (a brief window).

A bundle can update **every** component, including the two that used to need a host-side
redeploy:

- **The updater itself.** A bundle may include the `prov-updater` component. Because the
  updater can't recreate its own container inline (that would kill the in-flight upgrade),
  it applies everything else first, records success, then hands its own replacement to a
  short-lived detached helper. The upgrade is already "done" from your side; the updater
  refreshes in the background.
- **Config / `.env`.** A signed manifest can declare **additive** environment keys
  (`configAdditions`) — new settings with defaults, or generated secrets like
  `PROV_UPDATER_TOKEN`. The updater merges them into your `.env` before recreating
  containers. It is strictly additive: a key you already set is never overwritten.

So in practice every release installs from a package. The only thing still done by hand is
the **one-time bootstrap** of a brand-new deployment (first `make up`, seed the release
trust key). See [CHANGELOG](CHANGELOG.md) for the in-UI upgrade epic (v0.61.0–v0.68.0).

### Building a bundle (publisher side)

```
# one-time: generate an offline signing keypair; keep the private key secret
provctl release keygen                     # prints the PUBLIC key -> PROV_RELEASE_TRUST_KEYS

# per release: build + sign. Include prov-updater only when it changed; declare any new config.
make bundle BUNDLE_VERSION=0.68.0 BUNDLE_FROM=0.67.0 \
  BUNDLE_COMPONENTS=backend,frontend,prov-updater \
  BUNDLE_KEY=~/prov-release/release.key
# provctl release build … --config-secret PROV_UPDATER_TOKEN --config-add PROV_X=default
```

`BUNDLE_FROM` sets the minimum running version the bundle may upgrade from; migration
compatibility (additive/breaking, `--breaking`) drives the cluster/federation ordering.

## Adding & enrolling a host

1. **Hosts → New Host**. Provide:
   - **Hostname** (required)
   - **Address** — the management address used to reach the host during enrollment
     (test fabric: `172.30.0.21` for `host-ubuntu`, `172.30.0.22` for `host-rocky`)
   - **WireGuard Address** — leave blank to **auto-assign** the next free overlay address, or
     type a specific one (validated to be in the overlay subnet and not already used)
   - **SSH user** — leave blank to use the default `prov` account
2. Click the **Enroll** (cable) icon on the host row and choose how to reach the host for the
   one-time bootstrap (all install CA trust + WireGuard; full detail in the
   [Host Enrollment Guide](./host-enrollment-guide.md)):
   - **SSH password** — brand-new/existing host with no prior setup (root or a sudoer + password).
   - **SSH private key** — host with password auth disabled; paste a key already in `authorized_keys`.
   - **SSH agent** — run the `prov-enroll-agent` bridge from your laptop; the key never leaves it.
   - **No install (ssh-pipe)** — run a copyable command in your own terminal (it sends the script
     over your ssh, then runs it with `ssh -t … sudo sh` so sudo can prompt), then paste the printed
     host public key into the Finish step. No install, no key upload. Under a certificate overlay
     (OpenVPN) the script carries the host's client certificate and prints no key — just Finish.
   - **Already trusts the Provenance CA** — re-provision a previously-enrolled host with the session cert.
   The password / pasted key is used once and never stored.
3. Enrollment, over SSH:
   - reads the jump host's WireGuard key,
   - (password bootstrap) installs `/etc/ssh/prov_ca.pub`, the login user + sudo + principal
     mapping, and the sshd drop-in, then reloads sshd,
   - installs WireGuard tooling if missing (apt/dnf/yum/apk),
   - generates the host's WireGuard keypair **on the host** (private key never leaves it),
   - brings up `wg0` (kernel module, or userspace `wireguard-go` fallback) and writes
     `/etc/wireguard/wg0.conf`,
   - registers the host as a peer on the jump host (the VPN server),
   - **verifies per-user certificate login** through the jump host.
   A dialog streams each step and shows the assigned overlay address.

> WireGuard address pool and endpoints are configured via `PROV_WG_SUBNET`,
> `PROV_WG_JUMP_IP`, `PROV_WG_JUMP_ENDPOINT`, and `PROV_WG_PORT`.

## Granting host access

Users have no host access by default. Grant it via the host row's **Manage access** (lock)
icon:

- **Groups** — add the host to a group; any member of that group can reach it.
- **Individual users** — grant a single user direct access to this host.

The same host-to-group membership can be edited from the other side: **Groups →
Manage hosts** lists a group's member hosts and adds or removes them there, which
is the quicker path when you are setting up one group across many hosts.

Access grants control *whether* a user can reach a host; the **`Host.Sudo`**
permission (on their role) controls *what they get on it* — root via sudo, or a
**login-only** shell with no sudo. See the Administrator Guide for the two-account
model. (Hosts enrolled before this feature need a re-enroll to gain the
login-only account.)

Review access at a glance: **Manage access** lists a host's groups + direct users, and a
user's **View accessible hosts** action (Users page) lists every host they can reach. Users
without standing access can request **Just-in-time** access (below).

## Connecting a terminal

Use the **Terminals** page for a quick-connect launcher: search your accessible hosts and click
**Terminal** (or **Files**). You can also click the **terminal** icon on a host row, or navigate
to `/terminals/<hostId>`. The browser opens a WebSocket to the backend — the only SSH client —
which dials the host through the jump host using a **certificate unique to that (user, host)
pair**. The session is recorded (replay under **Session Replay**) and audited.

## Watching a live session

For four-eyes oversight of privileged access you can **shadow** an active session —
read-only, in real time.

1. Open **Session Replay** and find an **active** session.
2. Click **Watch live** — a full-screen, read-only terminal opens and renders at the
   operator's exact size, mirroring their output as it happens.
3. Close the viewer to stop watching.

You need the **`Session.Watch`** permission (Super Admin, Administrator, Auditor by
default). Watching sends **no keystrokes** — it is strictly one-way — and is
**itself audited** (`session.watch`), so oversight is accountable. This is live
shadowing; recorded **replay** of finished sessions is on the same page.

## Transferring files (SFTP)

Click the **folder** icon on a host row (or `/files/<hostId>`). Browse directories, download
files, and upload (button or drag-and-drop). Every transfer is brokered by the backend and
recorded in the audit log.

## Dashboard

The home page is an at-a-glance, actionable overview (each panel shown only if you have
permission for its data): stat cards (hosts + online, active sessions, pending approvals)
that link to the full page, **quick connect** to your hosts, **recent audit activity**, and
hosts that **need attention** (offline). A **Live sessions** panel shows, in real time, which
users are connected to which hosts — the terminal broadcasts session start/end over the
WebSocket hub, so it updates as people connect and disconnect (needs `Session.Replay`).

## Live monitoring

The monitor runs authenticated SSH health checks (no ICMP) every 30s, updating status
(online/offline/unknown), latency, uptime, and WireGuard handshake freshness. The dashboard
subscribes to a WebSocket and updates in real time. Enrolled hosts are probed with Provenance's
system certificate; **directly-managed hosts that authenticate with a vaulted credential**
(`vault_password` / `vault_ssh_key` — routers, switches, appliances that skip WireGuard
enrollment) are probed with that credential injected in a system context, so they report
status like any other host instead of sitting at "unknown". Only credentials with an "open"
access policy are used for the unattended probe; a check-out-gated credential is never resolved
by the background monitor, so such a host keeps its last-known status.

During the same check it also re-collects **host facts** — distro + version, kernel,
architecture, CPU count, memory, and SSH version — but at most once an hour per host (over the
already-open connection, so it adds no extra SSH dials). Every probe also captures **resource
metrics**: disk usage per filesystem, memory used, load average, and network facts (interfaces,
primary IP, default gateway). View them per host via the **Details** (ⓘ) button on the **Hosts**
page (a "Resources" section), which fetches that single host on demand.

The hourly fact collection also records two package sets used to make vulnerability findings
actionable: **pending updates** (upgradable packages, with the security subset flagged) and
**obsolete packages** — installed but offered by no configured repository (apt's
`[installed,local]` / dnf "extras"), which are almost always orphaned leftovers from in-place
distribution upgrades. A vulnerability whose package is obsolete cannot be fixed by an update, so
the scan findings label it **Remove (orphaned)** — purge the package — instead of a misleading
"fixable". Findings the package manager can patch are labelled **Update**, and a fix that exists
upstream but isn't offered on this host (held, Debian no-DSA, or needs an OS release upgrade) is
labelled **No apt fix**.

## Pending package updates

During the hourly facts pass the monitor also collects each host's count of **available package
updates** — apt or dnf, with the **security-only** subset broken out — read from the host's
cached package metadata (no extra SSH dials, no network refresh on the host). View it per host
via the **Details** (ⓘ) button on the **Hosts** page ("Updates available", shown as
`N (M security)`). The AI assistant can answer about it too (below).

## Proxmox

> **Proxmox** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

**Proxmox** (`System.Configure`) reads a Proxmox VE cluster through its API: every VM
and container, how full each guest's filesystems are, when each was last backed up, which
Provenance host each guest is, and which disks and backups no guest owns. The point is the
machines Provenance cannot enroll — an appliance such as **Home Assistant OS** has no shell to
SSH into — whose disks fill with nothing watching. The **QEMU guest agent** reports a VM's
filesystems to the hypervisor without any access to the guest.

It is **read-only** by design. Create a token with the `PVEAuditor` role on a node:

```sh
pveum user add provenance@pve
pveum acl modify / --users provenance@pve --roles PVEAuditor
pveum user token add provenance@pve audit --privsep 0
```

then enter the API URL (`https://<node>:8006`), the token ID (`provenance@pve!audit`) and its
secret on the page. A node's certificate is issued by the cluster's own CA, which no system
trusts: paste `/etc/pve/pve-root-ca.pem` into **Cluster CA certificate**, and the connection is
verified against it — chain and host name, so use a name the certificate carries (`hypervisor`,
`hypervisor.example.com`, or its address). Certificate verification is never switched off. The secret
is stored sealed and is never returned.

Every ten minutes Provenance reads:

- `/cluster/resources` (guests), each guest's configuration (which volumes it owns), and for
  running VMs with the agent enabled `agent/get-fsinfo` and `agent/network-get-interfaces`
  (filesystems under 256 MiB, tmpfs and read-only images such as erofs/squashfs are ignored);
- the backup jobs' **task logs** (`/nodes/<node>/tasks`, the newest runs until every covered guest
  has a success): when each guest's last backup finished, and the error when its newest attempt
  failed. Times are read in the node's time zone. `/cluster/backup` says which guests a job covers
  and how often (weekly when the schedule names a day, daily otherwise);
- `/access/permissions`, to know which listings below the token is allowed to see;
- when allowed, the backup archives on every backup storage (counts and sizes) and the disk images
  on every image storage, to list **orphans**: images no guest's configuration names (VM deleted),
  images a guest has **detached** (`unusedN`) but still pays for, and backups of VMs that no
  longer exist (vzdump retention never prunes those). Orphans are listed, never deleted.

**What a read-only token cannot see.** Proxmox lists a backup archive only to a caller holding
`Datastore.AllocateSpace` on its storage *and* `VM.Backup` on its VM, and a VM's disk volume only
with `VM.Config.Disk` (`PVE::Storage::check_volume_access`). Those are write privileges, and
`PVEAuditor` has none of them, so for this token the listings come back **empty, not refused**.
That is why last backups come from the task logs, which `PVEAuditor` can read (`Sys.Audit`), and
why the page says so and lists no orphans with a read-only token. To see archive sizes and orphans,
grant those privileges to the token on the node; it is then no longer read-only. A guest shows
**unknown**, never "never backed up", when neither the logs nor the archives could be read.

Guests are matched to Provenance hosts by an address the guest agent reports, then by name.
Alerts (Settings → Integrations → Notifications):

- **`host.disk`** for a guest that is **not** an enrolled host with a filesystem ≤ 15% free
  (critical ≤ 5%) — enrolled hosts already have their own disk alert, with history;
- **`proxmox.backup_overdue`** when a guest a backup job covers has no backup newer than the job's
  interval plus a day, none at all, or its newest backup **failed** (with the error). Nothing is
  raised while backups cannot be read at all: unknown is not "none";
- **`proxmox.unreachable`** when syncing has failed for an hour (the other Proxmox alerts pause,
  rather than resolving, while it does).

**System → Health** shows the sync status. Backups and images are listed from the first node,
which covers shared storage; node-local storage on other nodes of a multi-node cluster is not
read yet.

## Package mirror freshness

Every host's pending-update count is read from the indexes its apt mirror serves. A mirror that
stops refreshing makes the whole fleet look patched — nothing is pending because nothing new ever
arrives — and its own sync job can go on reporting success while it happens.

So Provenance checks the mirrors themselves. Every six hours the monitor records which package
indexes each host reads (`apt-get indextargets`); every three hours the backend fetches each mirror
suite's `Packages` indexes and the **official archive's** (over HTTPS) and lists the packages the
mirror serves at an older version, each with when it was first seen behind:

- the official archive is chosen from the suite name — `<codename>`, `-updates`, `-backports` →
  `deb.debian.org/debian`, `-security` → `security.debian.org/debian-security`, and the Ubuntu
  equivalents — and can be overridden per suite (or set to empty to skip it) under
  **Settings → Infrastructure → Package mirror freshness**;
- only mirrors whose `Release` file says `Origin: Debian` / `Ubuntu` are compared, so a vendor
  repository that reuses a codename (Docker's `trixie`) is skipped, with the reason shown;
- packages the mirror does not carry at all are ignored — a filtered mirror is not a stale one;
- when neither side has republished since the last comparison, only the two `Release` files are
  fetched.

**System → Health** shows one row per suite ("current with upstream (2,598 packages compared)" or
"3 package(s) behind upstream for 31 h: openssl 3.5.1-1 < 3.5.4-1, …"), and the
**`apt.mirror_stale`** notification fires once a package has been behind for **30 hours** (a missed
nightly sync; critical at 72) or comparisons have failed for 12. The settings card has **Check now**
and an off switch.

## Pending reboots

A kernel or C-library update takes effect only at the next boot, so a host that installed one
and has not rebooted is still running the old code — with every vulnerability the update fixed —
while its pending-update count says zero. Every 15 minutes (its own cadence, not the hourly facts
pass) the monitor asks each Linux host three things:

- whether **`/var/run/reboot-required`** exists (Debian/Ubuntu package hooks write it, with the
  packages that asked in `reboot-required.pkgs`; plain Debian without `unattended-upgrades` or
  `update-notifier` never does, so its absence proves nothing);
- whether the **newest kernel in `/boot`** is newer than the running one — or, on a Proxmox host
  with a pinned kernel (`proxmox-boot-tool kernel pin`), whether it is running the pin;
- on RHEL-family hosts, what **`needs-restarting -r`** says.

A pending reboot shows as a **reboot** chip in the Hosts list and a **Reboot** row in the host's
details (with the reason and when the change was installed). The dashboard lists it under
*Needs attention* — as information at first, and as a warning once it has waited **7 days**, when
the **`host.reboot_pending`** notification fires (route it under Settings → Integrations →
Notifications). It clears on the first check after the reboot. The AI assistant answers "which
hosts need a reboot?" from the same data.

## Filtering by group

The **Hosts** and **Terminals** pages have a **Filter by group** multi-select — pick one or more
groups to narrow the list to their member hosts.

## Dynamic groups

Instead of adding hosts to a group by hand, give the group a **rule** and matching hosts join
automatically (and their members' access follows):

1. **Groups → New/Edit group → rule editor**. Set any of: **environment** (exact), **tags — all
   of** / **tags — any of**, **OS contains**, **hostname contains**.
2. Save. Matching hosts populate immediately, and membership **auto-reconciles** as hosts change
   or new ones enroll (recomputed on save and every ~3 minutes).
3. To go back to hand-picked membership, **clear the rule** — the group becomes **Manual** again.

The Groups page badges each group **Dynamic** or **Manual** and summarizes the rule.

> On a **Dynamic** group, **manual add/remove is disabled** — Provenance refuses it so membership
> always reflects the rule. An **empty rule matches no hosts** (it is not "all hosts"). Live
> metrics are intentionally not rule inputs, so membership won't flap.

## AI assistant (Ask Provenance)

An optional assistant answers natural-language questions about the fleet —
"which hosts have less than 20% disk free?", "offline debian hosts", "prod hosts under heavy
load", "hosts with pending security updates". It's **read-only**: an Ollama model
translates the question into a curated query, the backend runs it (scoped to data *you* can
access) and shows the **actual matching results** beside the answer, and every question is
audited.

> **Where your data goes.** Answering a question sends what it reads — host inventory,
> sessions, audit entries, whatever your permissions reach — to whichever Ollama instance is
> configured. That is why the intended deployment is an Ollama on your own network, and why
> Provenance checks: if the configured URL resolves to a public address, the settings page says so
> plainly rather than claiming the data stayed home. Point it at a host you control. Beyond host data and active sessions, it can also report
**pending package updates** and **recent security scans and playbook runs** — including whether
each was **scheduled or run manually** (recent runs need `Playbook.Run`).

**Enable it (admin):** **Settings → AI assistant** — turn it on, enter your Ollama URL
(e.g. `http://ollama.internal:11434`), click **Load models**, pick a model, **Save**. Then users with
the `Assistant.Use` permission get an **Ask** item in the sidebar. The assistant never runs
commands or changes anything; treat answers as a starting point and verify before acting.

## Two-factor authentication (TOTP / passkeys)

1. **Security → Set up authenticator**. **Scan the QR code** (generated in the browser, so the
   secret never leaves the machine) or enter the secret key manually, then enter the current
   6-digit code to confirm. Passkeys (WebAuthn) can be registered from the same page.
2. Subsequent sign-ins prompt for the code after the password step.
3. Remove a factor from the same page. (Admins can reset a locked-out user's factors.)

**Recovery codes.** From the same **Security** page, once a second factor is confirmed, generate
**10 one-time backup codes** for when your authenticator is lost. They are shown **once** — save
them offline. Type one (format `xxxx-xxxx-xxxx`) at the normal MFA prompt in place of a code.
Generating a new set invalidates the old one, and each code works once.

**Requiring MFA.** MFA is optional by default. Admins can enforce it globally
(**Users → Require MFA for all**) or per user (Users → Edit → *Require MFA*). When required and
a user has no factor, their next sign-in walks them through enrollment before any session is
issued — no separate setup step needed.

## Single sign-on (SSO)

Provenance can authenticate users against an external identity provider as well as
local accounts. Every user has an **`auth_source`** (`local`, `oidc`, or `ldap`);
externally-backed accounts can't use a local password. Configure either under
**Settings** (admin / `System.Configure`).

**OIDC (Okta, Azure AD, Google Workspace, Keycloak, Authentik):** **Settings →
Single sign-on (OIDC)**. Enter the **issuer URL**, **client ID**, **client
secret** (stored encrypted), and — usually leaving the defaults — the scopes
(`openid`/`profile`/`email`) and username/email/groups claims
(`preferred_username`/`email`/`groups`). Set a **default role** for new users,
optionally turn on **auto-provision**, add **group → role mappings** (one
`idpGroup=ProvRole` per line), and set the **button text**. In your IdP, set the
redirect/callback URL to **`<PublicURL>/api/v1/auth/oidc/callback`**. Once enabled,
the login page shows a **"Sign in with SSO"** button; clicking it runs the
auth-code + PKCE flow, and first-time users are matched by username then email (and
auto-provisioned if enabled), with group mappings applied on top of the default
role.

**LDAP / Active Directory:** **Settings → LDAP / Active Directory**. Enter the
**server URL** (`ldap://` or `ldaps://`), optional **StartTLS**, a **bind DN** +
**bind password** for a read-only service account (stored encrypted), the **base
DN**, and a **user filter** (`%s` = username, e.g. `(sAMAccountName=%s)`). Map the
**username/email/display-name/groups** attributes, pick a **default role**, and
add **group → role mappings** (`GroupCN=ProvRole`). Directory users sign in on the
**normal sign-in form** — Provenance **falls back to LDAP when local auth fails**,
looks the user up with the service account, then verifies the password by binding
as the user's own DN, provisioning the account (and applying group mappings by CN)
as needed.

See the Administrator Guide for full field details and endpoints.

## Service accounts & API tokens (automation)

For CI/CD, IaC, or monitoring that calls the **REST API**, use a **service account** — a
non-human identity with **no password** (it can't log in interactively or via SSO) that carries
roles and groups like a user and shows up in the audit log as the actor.

1. **Service Accounts** page (needs `ServiceAccount.Manage`). **Create** an account with a name,
   the **roles** it needs, and the **groups** for its host access — least-privilege. (You can
   only grant roles whose permissions you hold yourself.)
2. Open its **token manager** and **create a token**: name it, pick an **expiry** (30/90/365 days
   or never), and **copy the secret now** — it is shown **once** and stored only as a hash.
3. Use it as `Authorization: Bearer flt_…` against the API. **Revoke** a token any time from the
   same panel (effective immediately); disable or delete the account to retire it.

> A token is **REST-only** — it **cannot** open the terminal or SFTP WebSocket (those need an
> interactive session). It is never implicitly super-admin; it has exactly the account's roles
> and groups. Store secrets in your automation's secret manager, not in source.

## Security scans (OpenSCAP)

Click the **shield** (ⓗ) icon on a host row to run an OpenSCAP compliance scan. It needs
`Host.Scan` **and** access to that host (the same group/direct/temporary gate as terminals;
super admins bypass). Pick a **profile** — the dialog discovers the profiles available on the
host (CIS, STIG, PCI-DSS, …) and defaults to the standard baseline — then **Run scan**.

- The profile list only populates once the scanner is installed on the host. On a host that's
  never been scanned, click **Install scanner** (or just run the default profile, which installs
  it) — the list fills in once it's ready.
- The backend runs `oscap` over the gateway as the privileged host account, **auto-installing
  the scanner + SCAP content** if missing (so the first scan on a host can take a few minutes).
- Strict profiles (e.g. **ANSSI High**) run many filesystem-walking checks and can take **tens of
  minutes** on a busy host (the cost is the number of files in users' home directories, not bytes).
  Provenance caps a scan at the **scan timeout** — adjust it in **Settings → Security scans** (5–480 min;
  overrides the `PROV_SCAN_TIMEOUT` default of 60m). Raise it for hosts with very large
  filesystems, or use a lighter profile for routine checks.
- Alternatively, tick **"Skip slow filesystem rules"** in the scan dialog to exclude the
  filesystem-walking rules (home-dir ownership/permissions, world-writable/SUID/SGID/unowned-file
  audits) — High then finishes in minutes. An advanced field accepts additional rule IDs to skip.
  Skipped rules are excluded from the scan and its score (`oscap --skip-rule`).
- Scans run in the background; the history list updates as they finish, showing the **score**
  and pass/fail counts.
- **View** opens the full HTML report in a sandboxed in-app viewer; **Download** saves it for
  offline viewing. Reports are stored under `PROV_SCAN_DIR` (`/var/lib/prov/scans`).

### Remediating failures

On a completed scan with failures, **Remediate** (needs `Host.Remediate`, admin-only by default)
lists the failed rules so you can **select which to fix**:

- **Preview** shows the exact bash `oscap` would run for the selected rules — review before applying.
- **Apply** generates the fixes on the host, runs them under sudo, then **re-scans** to verify; the
  new score appears as the latest scan in the history. The run's output is shown in the dialog and
  audited (`host.remediate`).
- Rules that touch SSH, the firewall, account lockout, networking sysctls (`ip_forward`,
  `rp_filter`, `route_localnet`, `send_redirects`, `ip_local_port_range`), or Provenance's privilege path
  (`sudo_*` such as `noexec`/`requiretty`, and direct/root-login lockout) are flagged **⚠
  access-impacting** because their fixes can sever Provenance's own access to or automation of the host —
  enrollment and remediation run non-interactive `sudo bash`, which `Defaults noexec`/`requiretty`
  breaks. Applying any of them requires an explicit extra confirmation. **Remediation changes host
  configuration and is not automatically reversible — test on non-critical hosts first.**
- Remediating a **control-plane host** — the jump host, a host tagged `control-plane`/`protected`, or
  one listed in `PROV_CONTROL_PLANE_HOSTS` — requires a second, distinct confirmation. Hardening the
  box that runs Provenance (e.g. an `ip_forward=0` sysctl that breaks Docker's bridge networking) can lock
  Provenance out of the entire fleet; only proceed with out-of-band console access to recover. If it does
  get locked out, see the recovery runbook: [break-glass §5](break-glass.md#5-recovering-after-hardening-locked-provenance-out-of-its-own-host).
- The scan needs SCAP content matching the host's **OS version** (e.g. `ssg-debian13-ds.xml`
  for Debian 13). If a host's distro is newer than its packaged `scap-security-guide`, Provenance
  **auto-provisions** the right datastream: the backend downloads the ComplianceAsCode release
  **once** (cached under `PROV_SCAP_CONTENT_DIR`) and pushes the matching `ssg-*-ds.xml` to the
  host over SSH during prepare/scan — so hosts never need internet access to GitHub. Pin a
  release with `PROV_SCAP_CONTENT_VERSION` (default: latest); set `PROV_SCAP_CONTENT_DIR=`
  empty to disable auto-provisioning. The scan row shows which `ssg-*-ds.xml` was used.
- Debian/Ubuntu have **no DISA STIG** profile; the closest hardening baseline is
  **ANSSI-BP-028 (High / Enforced)**.

## Vulnerability scans (CVE)

CVE scanning is separate from OpenSCAP compliance (above): it matches a host's
**installed packages** against a CVE database and scores findings by **CVSS**.
Nothing is installed on the host — the backend tars the package databases over SSH
and a **grype-scanner sidecar** does the matching.

1. Open the **Vulnerabilities** page (sidebar; needs `Host.Scan`).
2. **Scan a host** or **a whole group** — on demand here, or on a recurring basis
   with a `vulnscan` **schedule** (Schedules page). Progress streams live.
3. Read the **fleet roll-up**: per host, the **max CVSS** and counts of
   **critical / high / medium** findings. Sort to triage worst-first.
4. **Drill in** to a host for the findings table — CVE id, package, **installed vs.
   fixed** version, severity, CVSS score and vector, data source, and description.
   The *fixed* column tells you which package upgrade closes the finding.
5. Export evidence from **Reports → `vulnerabilities.csv`** (see Compliance reports).

Findings are **severity-gated notified** (route them under Notifications) and
audited. If a host shows no data, confirm the sidecar is up and the **CVE database
is loaded** (below).

## Network scans

> **Network exposure** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

- **Not configured?** Set `PROV_NETSCAN_TOKEN` in `.env` (the compose file hands the
  same value to the backend and the `net-scanner`), then `make redeploy-single`.
- **Templates** — Network exposure page → *Update templates* (online) or *Import
  offline* (a `.tar.gz` of the nuclei-templates repo). The `vulndb` schedule also
  refreshes them nightly when network scanning is configured.
- **"No route to the overlay"** — in the single-server layout the scanner shares the
  jump host's network namespace. If the jump host was recreated without it, restart
  it: `docker compose ... up -d --no-deps net-scanner` (`make redeploy-single` does
  this). Its `/healthz` fails while the route is missing.
- **Verify the scanner end to end** — `make netscan-e2e` scans a deliberately weak
  target on a private Docker network and fails unless every planted weakness is
  found.
- A full scan is a few minutes per address and path; scheduled group scans are
  bounded (4 hosts at once in the backend, `NETSCAN_CONCURRENCY` addresses at once
  in the sidecar).

## CVE database (online & offline)

The scanner needs a CVE database, persisted in the `grype-db` volume. Manage it from
the **Vulnerabilities** page (needs `System.Configure`); the current **build date**
is shown.

- **Online:** click **Update** to pull a fresh Grype DB — the backend/sidecar must
  have **internet access**.
- **Air-gapped:** on an internet-connected machine, download a **Grype DB archive**,
  copy it in, then **Import** it here. Grype's DB age-validation is disabled, so a
  self-managed DB of any age is accepted — but refresh it regularly so new CVEs are
  caught.

> Load or import the database **before** the first scan; a scan against an empty DB
> returns no findings rather than an error.

## Ansible playbooks

The **Playbooks** page (needs `Playbook.Edit`) is an authoring and run console for Ansible.
Write a YAML playbook in the editor, then:

- **Validate** — syntax-check (`ansible-playbook --syntax-check`).
- **Lint** — `ansible-lint` style/correctness checks.

Both run in the **ansible-runner sidecar** (a separate container, `PROV_ANSIBLE_RUNNER_URL`);
if it's unreachable the dialog says so and Validate/Lint are unavailable. Every save keeps a
**version** history.

**Run** (needs `Playbook.Run`, admin-only by default) executes the playbook against one or more
**hosts** or a **group**. **Dry run (check mode)** is on by default — it reports what *would*
change without applying anything; clear it to apply for real. Output **streams live**
(auto-scrolling) and each playbook keeps its own **run history**.

Runs go through the jump host over certificate auth (the same path as scans) and execute under
sudo, so your plays should target **`hosts: all`** — Provenance supplies the inventory and limits it
to the hosts/group you selected. The default new-playbook template is already set up this way.

A run is bounded end to end by the playbook time limit (Settings → Infrastructure → Jobs and
scans, or `PROV_PLAYBOOK_TIMEOUT`; default **30m**, a change applies to the next run). The run is
**sequential across its inventory**, and every host that takes a new kernel adds a reboot and a
`wait_for_connection` on top of its own upgrade — so the budget scales with host **count**, not
with per-host work. A fleet-wide `apt dist-upgrade` outgrows 30m well before any individual host
is slow. A run killed at the deadline reports **exit 124 with zero failed and zero unreachable
hosts**; if you see that recap, raise the timeout rather than splitting the fleet into batches.
The run's ephemeral SSH credential is minted to outlive the bound automatically.

> **Rebooting a host Provenance runs on top of** (a hypervisor, or the Provenance VM itself) kills the run
> that asked for it — Provenance dies mid-flight and the run is later reconciled as `interrupted`,
> even though the upgrade succeeded. For those hosts, schedule the reboot to land *after* the
> play ends (`shutdown -r +10`) and skip the `wait_for_connection`: there is nothing left alive
> on Provenance's side to wait with.

**Hosts with a vaulted credential** (routers, switches, appliances that don't trust the Provenance
CA) are supported: the runner injects the host's **vaulted SSH key or password** for the final
hop — the same credential the terminal uses — while the jump-host hop still uses the Provenance
certificate. Cert-trusting and vaulted hosts can be mixed in one run. Only *open-policy* vaulted
credentials are used (a check-out-gated secret is skipped). **Privilege escalation defaults per
host:** enrolled Linux hosts run under sudo as before, but vaulted hosts default to `become:
false` — network devices (routers, switches) have no sudo, and forcing it breaks every task
("timeout waiting for privilege escalation prompt"). A playbook can still opt a host in with an
explicit `become: true`. Note that network devices aren't POSIX shells, so shell modules won't
work either — use `raw:` commands or the network modules below.

### MikroTik / RouterOS (API)

RouterOS 7's SSH doesn't cleanly close command sessions, so `raw`/`network_cli` playbooks hang. The
reliable path is the **RouterOS binary API** (port 8728), which Provenance tunnels through the jump host.

Setup:
1. On the router, enable the `api` service (`/ip service enable api`) and create/keep an admin
   **user + password** (the API can't use SSH keys).
2. In Provenance, add the router as a host, attach an **open-policy password credential**
   (`Auth Method = vault_password`), and set **Device type = MikroTik RouterOS (API)** (default
   port 8728). Marking it RouterOS also stops the monitor from running Linux fact commands
   against it (which a RouterOS device rejects).
3. Save a RouterOS playbook (below) in the Playbooks library, then create a **playbook schedule**
   (Schedules → Kind: Playbook) targeting the host — updates now run on your cadence.

When a playbook runs against a RouterOS-API host, the runner opens a port-forward to the device's
API through the jump host and exposes it to the play as `prov_api_host` / `prov_api_port`. A
`community.routeros.api` task (`connection: local`) points at those:

```yaml
---
- name: Update RouterOS
  hosts: all
  gather_facts: false
  connection: local
  tasks:
    - name: Check for updates
      community.routeros.api:
        hostname: "{{ prov_api_host }}"
        port: "{{ prov_api_port | int }}"
        username: "{{ ansible_user }}"
        password: "{{ ansible_password }}"
        path: system package update
        cmd: check-for-updates
      register: upd
    - debug: { var: upd }
    - name: Install if a new version is available
      community.routeros.api:
        hostname: "{{ prov_api_host }}"
        port: "{{ prov_api_port | int }}"
        username: "{{ ansible_user }}"
        password: "{{ ansible_password }}"
        path: system package update
        cmd: install
      when: "'status' in (upd.msg | default([]) | join(' ')) and 'available' in (upd.msg | default([]) | join(' '))"
```

The exact RouterOS API command mapping varies by version — verify against your device and the
[`community.routeros.api` docs](https://docs.ansible.com/projects/ansible/latest/collections/community/routeros/api_module.html).
(Historical note: the SSH `raw`/`network_cli` routes are unreliable for RouterOS 7 — the API tunnel
supersedes them.)

> **`Playbook.Run` is effectively arbitrary root-level change on the selected hosts.** Keep it
> admin-only, dry-run first, and test on non-critical hosts.

## Schedules

> **Schedules** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

The **Schedules** page (needs `Schedule.Manage`) runs scans or playbook runs on a recurring
basis. Create a schedule (**interval**, **daily**, or **weekly**), pick its target, and it's
**disabled until you enable it**. Each row shows the **enable toggle**, **next run**, **last
run** with the **outcome of what that run produced** — `completed`, `failed` or
`running`, derived from the scans or playbook runs the firing created — and a **Run now**
action. Hover the outcome for the firing status itself (`started`, `skipped: no hosts`,
`error: …`); a firing that produced no run at all, like a CVE-database refresh, shows
that status instead of a verdict it cannot have. Results land in the normal scan / playbook **run
history**, tagged **scheduled** so you can tell automated runs from manual ones. Daily/weekly
clock times are interpreted in the configured **app time zone**.

## Time zone

**Settings → Time zone** sets the app-wide **IANA** zone (e.g. `America/Chicago`). It drives
**all displayed timestamps** and how schedule clock-times are interpreted — changing it
recomputes upcoming schedule runs.

## Notifications

**Settings → Notifications** (admin) routes events to **Email** (generic SMTP) and/or a
**Webhook** (raw **JSON**, **Slack**, **Discord**, or **Microsoft Teams**). For each channel,
choose which events go to it:

- **Host went offline / recovered**
- **Access request pending approval**
- **Access request approved or denied**
- **Just-in-time access expired**
- **Security scan found failures**
- **Failed playbook run**
- **Vulnerability (CVE) findings**
- **Scheduled compliance report** (`report.scheduled`) — deliver to **Email** for the CSV
- **Provenance-health digest** (`fleet.digest`)
- **Host disk low or filling up** (`host.disk`) and **container crash-looping or failing its
  healthcheck** (`container.unhealthy`) — *condition* alerts: announced when the condition
  starts, escalates, stays critical for a day, or clears, never on every check. The full rules
  are in the admin guide under "Condition alerts"; **System → Health → Active alerts** shows
  what is currently tracked.

Set a **throttle** (minutes) to dedupe repeats, and use **Send test** to confirm delivery.
Notifications are **off by default** — nothing is sent until you enable a channel.

**Page on-call (PagerDuty / Opsgenie).** Two **incident channels** page instead of posting per
event: **PagerDuty** (Events API v2 — a routing/integration key) and **Opsgenie** (Alerts API —
an API key, US or EU region); keys are stored encrypted. Rather than the per-event matrix, each
fires on **any** event at or above a **minimum severity** you set — *errors only*,
*warnings + errors*, or *everything* — which keeps info-level traffic (digests, scheduled
reports) from paging. Enable it, paste the key, pick the minimum severity (and region), and
**Send test**.

For the two lifecycle events — a request being **resolved** and a grant **expiring** —
routing the event to **Email** also emails the affected **requester directly** at the address
in their profile (in addition to the admin distribution list), falling back silently if they
have none. The Email route is the single gate: disabling it silences both the admin copy and
the requester's, so enable Email for these events if you want requesters to get closure.

There is also a **CA key due for rotation** event: the renewal loop checks the active
SSH CA key's age hourly and, once it passes `PROV_CA_ROTATE_AFTER` (default 365 days),
raises this notification (throttled ~weekly). Rotate with `provctl rotate-ca` or from the
**Certificates** page.

## Compliance reports

The **Reports** page (needs `Audit.View`) exports **CSV** evidence over a date range you pick
(`from`/`to`; default last 30 days, `to` exclusive):

- **Access** — SSH sessions (user, host, client IP, start/end, status, bytes)
- **Audit** — audit events with full, untruncated detail
- **Certificates** — SSH cert issuance and revocation
- **Scans** — OpenSCAP posture over time
- **Vulnerabilities** — CVE findings (host, package, installed/fixed, severity, CVSS)

### Scheduling delivery

To have reports arrive automatically:

1. **Settings → Scheduled compliance reports**. Choose **weekly** or **monthly**, a **day** and
   **hour**, and the lookback window; save.
2. Under **Notifications**, route the **Scheduled compliance report** (`report.scheduled`) event
   to **Email** — reports are delivered as **CSV email attachments**, and the webhook channel
   drops attachments.
3. Use **Send now** to test delivery without waiting for the schedule.

## Provenance-health digest

Get a recurring summary of what needs attention across the fleet — offline hosts, low disk (with
a **days-to-full** projection), high memory/load, pending security updates, and (with a log
collector configured) hosts whose error logging has spiked above their own baseline:

The digest is **on by default** (daily at 08:00), so the only step on a new install is
telling Provenance where to send it:

1. Route the **Provenance-health digest** (`fleet.digest`) event to a channel under
   **Notifications**. Until a channel carries that event, the digest is generated and
   silently discarded.
2. Optional: **Settings → Provenance-health digest** changes the time, switches to
   **weekly**, or turns it off.
3. **Preview** shows the current digest; **Send now** delivers one immediately.

The same signals power the Dashboard **"Needs attention"** card and the Ask AI assistant's
"what's wrong with the fleet?" answers.

### Log-based insights

With a collector configured (see [Aldgate](aldgate.md)), a host is reported when it logs **30+
errors an hour** *and* at least **4x** its own average over the previous week — both halves,
so a machine that always logs loudly is not reported and a machine that went from nothing to a
trickle is not either. A sender with no matching host (a switch, a firewall) is reported to
super-admins by the name it uses in its logs. Nothing to configure: if the logs are arriving,
the insight works.

## Audit forwarding (SIEM)

**Settings → Audit forwarding (SIEM)** (admin) forwards **every** audit event to an external
collector — **syslog** (RFC 5424, over **UDP** or **TCP**) or an **HTTP JSON** endpoint. Set
the **type**, the **address** (`host:port` for syslog, a URL for HTTP), and the **protocol**
(syslog only), then enable it. Use **Send test event** to confirm the collector receives it.

This is **not** covered by having your hosts enrolled in log collection. Provenance runs in
containers whose logs go to Docker's logging driver, not to the host's syslog, so its audit
trail never reaches the collector unless this is switched on. Pointed at your own Aldgate
collector (`<collector>:514`, TCP), audit events become searchable on the **Logs** page beside
the hosts they were performed on — "who ran what" next to "what the machine said" — and the
trail also lives somewhere the Provenance host's administrator cannot quietly edit.

Use **TCP** (the default). Over UDP, a 14 KB audit event — a host remediation — reached a
collector on the same LAN truncated to 8 KB with nothing reported at either end, and a
truncated JSON payload cannot be parsed afterwards either. UDP remains available for
collectors that accept nothing else.

Every forwarded event carries `PROV_PUBLIC_URL`'s hostname as its syslog HOSTNAME, not the
container's. A container ID changes on every recreate, and a collector that groups by host
would otherwise collect a new meaningless host per deployment with the audit trail scattered
across all of them.
Forwarding is **best-effort and off by default** — the in-app **hash-chained audit log stays
the system of record**, so a dropped forward never blocks an action.

## System Health

The **Health** page (admin / `System.Configure`) shows the **live status** of the deployment
and **auto-refreshes**. It reports ok/warn/error for the **database**, the **certificate
authority** (including the **CA key's age**), **jump host** reachability, the **ansible-runner**
sidecar, **backups** (count + age of the latest), and **every background job** (monitor,
certificate renewal, the approval reaper, retention, and KRL distribution) with each job's last
run and any last error. Check it first when something looks wrong fleet-wide.

## Backup & Restore

**Settings → Backup & Restore** (admin) takes **encrypted database backups**: `pg_dump`
(gzip-compressed) piped through `openssl` **AES-256**, written as `prov-backup-<ts>.sql.enc`. **Back up now** runs one
immediately; an optional **schedule** (interval) plus **retention** (keep last N) automates it;
**Download** saves a backup file.

Restore is an **offline** operation — decrypt and load straight into Postgres, e.g.
`openssl enc -d -aes-256-cbc -pbkdf2 -in <file>.sql.enc | gzip -dcf | psql …` (backups are
gzip-compressed inside the encryption since v2.2.21; `gzip -dcf` also passes an older,
uncompressed one through unchanged). The full, tested procedure is
the [Break-Glass & Recovery Runbook](./break-glass.md).

> Map **`PROV_BACKUP_DIR`** (default `/var/lib/prov/backups`) to **off-host** storage, and keep
> **`PROV_BACKUP_PASSPHRASE`** **off the server** (password manager / sealed envelope). It is
> deliberately *not* in the backup, so a stolen backup can't be decrypted.

## Upgrades (in-UI)

**Settings → Maintenance → Updates** (needs the **System.Upgrade** permission — super-admins
only) upgrades Provenance in place from a single signed file. Choose a **`.provup`** bundle, review
its manifest (target version, release notes, and whether its database migrations are *additive*
or *breaking*), and **Install**. The frontend is swapped invisibly; the backend restarts for a
few seconds and the page reconnects on its own. **The jump host and WireGuard overlay are never
touched, so managed hosts stay online** — but active terminal/RDP sessions are dropped by the
restart, so upgrade during a quiet window.

**Safety.** Bundles are Ed25519-signed. The backend verifies the signature against a trusted
release key (`PROV_RELEASE_TRUST_KEYS`) before staging, and the privileged **`prov-updater`**
sidecar — the only component with Docker-socket access — re-verifies it independently before
touching anything. A **pre-upgrade database backup** is taken automatically, the previous images
are kept tagged `:rollback`, and a failed post-upgrade health check **rolls the app back**. Every
step is audited. Leaving `PROV_RELEASE_TRUST_KEYS` empty disables in-UI upgrades (fails closed);
you can also omit the `prov-updater` service if you'd rather not grant the Docker socket.

**Publishing a bundle.** Generate an offline signing keypair once with `provctl release keygen`
and put the printed **public** key in `PROV_RELEASE_TRUST_KEYS`. After a code change, build and
sign a bundle with `make bundle BUNDLE_VERSION=vX.Y.Z BUNDLE_FROM=<min-upgradable-from>` (it
builds+tags the images, `docker save`s them, and signs the manifest). Verify any bundle with
`provctl release verify --bundle <file> --keys <pubkey>`.

**Check for updates (pull).** Instead of uploading, you can point Provenance at a signed release
channel: set **Settings → Maintenance → Update channel** (or `PROV_UPDATE_CHANNEL_URL`) to a hosted `channel.json`, and the Updates panel
gains a **Check for updates** button that downloads + installs straight into the same verified
pipeline. Publish the channel with `provctl release channel --key <priv> --base-url
<https://your-host/> <bundle.provup>…` — it reads each bundle's manifest and writes a signed
`channel.json` + `channel.json.sig` to host alongside the bundles. The index is signed by the
same release key (no new trust root); each downloaded bundle is still verified independently
before it's applied.

**Clustered (HA) deployments.** The Updates panel shows the live instance roster and their
versions, so you can see version skew during an upgrade. How the backend is replaced depends on
the release's migration compatibility:
- **Additive** (new tables / nullable columns): the updater rolls **one replica at a time**,
  health-gating each before the next — the others keep serving, and migrations apply once (the
  Postgres advisory lock serializes them; peers' migrate-on-boot no-ops). Leadership handoff is
  automatic. Set **`PROV_UPDATER_BACKENDS`** to your backend service names (e.g.
  `backend1,backend2`) so the updater knows the replicas.
- **Breaking** (column drop/rename, NOT-NULL add): the updater replaces **all** replicas together
  — a brief full-cluster outage — because a mixed-version cluster would break against the migrated
  schema. The UI flags this and asks you to schedule a maintenance window.

On **Kubernetes/Helm**, the Deployment already does a native `RollingUpdate` (`maxUnavailable: 0`),
so an upgrade there is updating the image tag and letting the rollout run; the same additive-only
rule applies (use a maintenance window for breaking migrations).

## Host support bundle

Click the **support bundle** (first-aid) icon on a host row to download a single
`.tar.gz` of diagnostics for troubleshooting. It needs `Host.Scan` **and** access
to the host (super admins bypass). The backend connects over the jump host as the
privileged `fleet` account and collects, into one archive:

- **Command outputs** — each in its own numbered file that records the exact
  command run, covering what a support agent usually asks for up front:
  - *System* — uname/OS/virtualization, uptime + load, last boot and recent
    reboots, CPU, memory + swap, `top`, `vmstat`, PSI pressure (`/proc/pressure`),
    `ulimit`/open-file handles, loaded kernel modules.
  - *Disk & storage* — `df` + inodes, `lsblk`, mounts, largest directories,
    filesystems/`blkid`/`fstab`, **SMART** health, **RAID**/`mdstat`/`zpool`, and
    I/O stats (`iostat`, `/proc/diskstats`).
  - *Network* — addresses, routes, listening sockets, link + interface
    error counters, socket summary, DNS config, and **time sync**
    (`timedatectl`/chrony/ntp).
  - *Services & jobs* — systemd failed/running units, **timers**, **cron**, boot
    analysis (`systemd-analyze blame`), top processes by CPU/memory.
  - *Updates & security* — pending updates, package-manager health (held packages,
    repositories), **SELinux/AppArmor**, effective **sshd config** (`sshd -T`),
    sudo/privileged groups + `NOPASSWD` rules, login-capable accounts + `lastlog`,
    recent logins, WireGuard, and firewall rules.
  - *Hardware & containers* — `dmidecode`, `sensors`, `lspci`, and Docker/Podman
    containers/images when present.

  Everything is best-effort: a tool that isn't installed simply leaves its file
  empty rather than failing the bundle.
- **Logs** (tail-bounded to keep the bundle small) — `syslog`/`messages`,
  `auth.log`/`secure`, `kern.log`, `dpkg.log`, the systemd journal (recent, plus
  an error-priority-this-boot extract and the boot list), and `dmesg`.

Generation runs over SSH and takes a few seconds; the file downloads when ready.
Nothing is stored on the server. Note the bundle includes auth/system logs, so
treat it as sensitive.

## Just-in-time access

Users without permanent group access request temporary access under **Approvals → My requests**.
Pick **Host** or **Group**, then choose one or more targets from a **searchable name picker**
that queries the fleet as you type (targets you can already reach are omitted) — selecting
several files a request for each.
Add a reason, duration, and optional ticket. Approvers act under **Approvals → Queue**, where
each request shows the requester, the target, and — once resolved — **who approved or denied it**,
when, and any decision note. Grants expire automatically; a background reaper revokes elapsed
grants every minute.

When an approver resolves a request, Provenance notifies the configured admin channel **and** emails
the requester directly (if they have a profile email); when a grant later expires, the requester
is emailed again. See [Notifications](#notifications) to enable delivery.

## Audit integrity

**Audit → Verify integrity** recomputes the hash chain; any tampering with a historical row
makes verification fail and reports the first broken sequence number.

### When the chain is broken

A break is permanent. Nothing can make an altered row verify again — anything that could
would be the forgery the chain exists to detect — so the goal is not to clear the verdict
but to establish what happened and keep future tampering visible.

**Diagnose** (on the broken verdict) walks the whole chain and reports every break at once,
which the verdict deliberately does not: it stops at the first. The scan answers three
questions:

- **How many, and where.** A count and a sequence span.
- **Do the rows still link?** A row's hash covers its own fields; `prev_hash` covers the row
  before it. Losing a *column* breaks one row's own hash. Removing, inserting or reordering
  *rows* breaks the **links**. Zero broken links across thousands of failing rows is
  meaningful evidence that the sequence is whole.
- **Does anything have a known cause?** A break on a row with no `actor_id` is consistent
  with the defect fixed in migration 0106, described below. A break on a row that still has
  its actor is not explained by anything, and is the one to investigate first.

### Acknowledging a break

A verdict that can only ever say BROKEN stops being read, and then a real break arrives at an
indicator everybody has learned to ignore. So a break can be **acknowledged**: someone with
`System.Configure` records what they investigated and what they found. This repairs nothing.
The rows stay exactly as they are and are reported for ever, with the note — and verification
carries on **past** them, which is the point: a new break can no longer hide behind an old one.

Acknowledgements cannot be forged from the database. Each one names the audit event that
recorded it and is honoured only while that event is present and itself verifies as part of
the chain, which needs `PROV_AUDIT_HMAC_KEY`. An entry inserted straight into Postgres
accounts for nothing.

Compliance evidence packs report acknowledged rows as **PASS WITH EXCEPTIONS**, never as
intact, and list each exception with its count, who recorded it, when, and the note.

### One event that broke thousands of rows

`audit_events.actor_id` used to carry `ON DELETE SET NULL`, and that column is part of what
the hash covers. Deleting a user — routine offboarding, behind `User.Delete` — therefore
rewrote every event that user had ever caused, and the chain reported broken at the first of
them, permanently. Migration **0106** drops the constraint, so no deletion can do this again;
the rows already affected cannot be recovered, because the actor IDs are gone.

The scale is why a bulk acknowledgement exists. The first production chain examined after the
fix had **3,054 broken rows out of 5,521** — 55% of the log — from a handful of accounts
deleted over three months. Acknowledging those one at a time is 3,054 attestations about a
single event, each appending an audit event of its own.

So a **span** can be acknowledged in one action, under three constraints:

- Only breaks with **no `actor_id`** and an **intact link** are covered. A row that kept its
  actor did not lose one, and a broken link means rows were removed or reordered; both keep
  being reported individually, so the tool for a known cause cannot be aimed at an unknown one.
- The number of breaks in the span is **measured and recorded** when it is acknowledged. If
  the covered count ever exceeds it, the whole acknowledgement stops being honoured and every
  break under it is reported again — a standing acknowledgement cannot absorb a break that
  arrives later.
- The same evidence rule as above: the chained event recording it must verify.

`provctl audit-scan [--verbose]` performs the same read-only walk from the command line, and
is the way to inspect a chain without a session (`--verbose` prints the stored and recomputed
hashes for breaks with no known cause).

## Certificate revocation (enforced on hosts)

Revocation is enforced end-to-end via OpenSSH KRLs:

- Enrollment installs `/etc/ssh/prov_krl` and adds `RevokedKeys /etc/ssh/prov_krl` to the
  host's sshd config (rolled back automatically if sshd would reject it — hosts are never
  locked out).
- Logout, idle/absolute timeout, and account disable/delete revoke the session's certificate
  into the KRL (`cert_revocations`); an admin can also revoke a specific serial from the
  **Certificates** page.
- The backend rebuilds the KRL (`ssh-keygen -k`) and **pushes it to all enrolled hosts**:
  immediately after a manual revoke, and within ~10 minutes for other revocations (background
  `krl-distribution` job). `POST /api/v1/certificates/krl/distribute` forces an immediate push.
- Hosts read `RevokedKeys` on every authentication, so updates take effect with no sshd reload.
- KRL entries for already-expired certificates are pruned automatically so the list stays small.
