# Provenance — Host Enrollment Guide

> **Enrollment** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)) (the history of enrollment runs). Hosts themselves are enrolled from the Hosts page, which is always shown.

Enrollment makes a managed host reachable through Provenance. The goal is for
the host to **trust the Provenance user CA** so that any short-lived user certificate
the platform issues is accepted — without distributing per-user keys or managing
`authorized_keys`.

## Concepts

- **User CA.** Provenance runs an SSH certificate authority (`ssh-ed25519`). Its public
  key is configured as a `TrustedUserCAKeys` on every managed host. Its private
  key is encrypted at rest (`PROV_CA_PASSPHRASE`) and never leaves the backend.
- **Reachability.** Managed hosts are not exposed directly. The backend reaches
  them through the **jump host** (`PROV_JUMP_HOST`) over a **WireGuard** tunnel
  network. Each host record carries both a routable `address` and a `wg_address`.
- **Host record.** A row in the `hosts` table holds hostname, environment, owner,
  addresses, SSH port/user, tags, and an `enrolled` flag. Collected facts land in
  `host_inventory`; known host keys in `host_fingerprints`; live status in
  `host_status`. Enrollment runs are tracked in `enrollment_jobs`.

## Prerequisites

- The host runs OpenSSH and is reachable from the jump host over the WireGuard
  network.
- You hold the **Host.Enroll** permission.
- The Provenance user CA exists (created automatically on first backend start;
  retrievable via `GET /api/v1/certificates/ca` → `activeUserCA`).

## Step 1 — Add the host to inventory

`POST /api/v1/hosts` (requires `Host.Enroll`):

```json
{
  "hostname": "web-01",
  "description": "frontend node",
  "environment": "production",
  "owner": "platform-team",
  "address": "10.0.1.5",
  "wgAddress": "10.9.0.5",
  "sshPort": 22,
  "sshUser": "prov",
  "tags": ["web", "edge"]
}
```

The response includes the new host `id`. This writes a `host.create` audit event.

## Step 2 — Bootstrap the host (install CA trust + WireGuard)

Click the **Enroll** (cable) icon on the host row and pick how Provenance should reach
the host for the one-time bootstrap. All methods install the CA trust + login
user + sshd config and bring up WireGuard; they differ only in how the bootstrap
SSH connection authenticates:

| Method | Use when | Laptop install | Where the secret lives |
|---|---|---|---|
| **SSH password** | host has no prior setup and allows password auth | none | password, sent once over HTTPS |
| **SSH private key** | password auth is disabled; you have an authorized key | none | key pasted once over HTTPS |
| **SSH agent** | you want the key to never leave your machine | a small bridge binary | stays in your local agent (only signatures forwarded) |
| **No install (ssh-pipe)** | you want neither an install nor to upload a key | none | stays on your machine (your own `ssh`) |
| **Trusted (re-provision)** | host already trusts the Provenance CA | none | session certificate |

Any method can additionally set **Directly reachable / skip WireGuard** for a host
that needs no overlay:

| Option | Use when | Effect |
|---|---|---|
| **Directly reachable / skip WireGuard** | the host is on the **jump host's LAN**, or is **the host that runs Provenance itself** | the enroll request carries a `skipWireGuard` flag; enrollment installs CA trust + login accounts but **skips the WireGuard overlay** — no overlay address, no host WireGuard interface, no jump peer, and no tunnel verification. The gateway reaches the host at its **management `address`** through the jump host. |

**Why this exists.** A host co-located with the jump host (the single-server
deployment, where the jump host runs as a container on the same Docker server as
Provenance) can't stand up a second WireGuard endpoint on the jump's UDP port. Skipping
the overlay lets such a host enroll and be reached directly. When you select it,
the management **Address must be reachable from the jump host** (the WireGuard
endpoint field is disabled).

**SSH agent** runs `prov-enroll-agent` (build with `make enroll-agent-all`,
distribute the per-OS binary). With your key loaded (`ssh-add`):

```sh
prov-enroll-agent -url https://provenance.example.com -host web-01 \
  -token "$PROV_TOKEN" -bootstrap-user opsadmin [-via-jump]
```

**No install (ssh-pipe)** generates a command you run in your own terminal; it
pipes a bootstrap script through *your* ssh and prints a host public key you paste
back into the Finish step:

```sh
curl -fsSL -H "Authorization: Bearer $TOKEN" \
  "https://provenance.example.com/api/v1/hosts/<id>/enroll/script" \
  | ssh opsadmin@web-01 'cat > ~/prov-enroll.sh' \
  && ssh -t opsadmin@web-01 'sudo sh ~/prov-enroll.sh; rm -f ~/prov-enroll.sh'
```

The script lands on the host over the first connection and runs over a second
one carrying a TTY (`-t`). Piping it straight into `ssh host sudo sh` instead
hands sudo the script on stdin with no terminal, so any host whose sudo asks for
a password fails with `sudo: a terminal is required to read the password`.

**Switching a host between VPN overlays.** Which transport a host uses is the
enroll dialog's **VPN overlay** field, and changing it is just a re-enrollment — any
method. The two overlays are separate subnets (`PROV_WG_SUBNET` and
`PROV_OVPN_SUBNET`), so the host is **renumbered** into the pool it joins; the
dialog shows the new pool and the address it will leave. Provenance proves the new tunnel
by dialing the host at its new overlay address from the jump host, then retires the
old transport on both ends — client stopped and disabled on the host (config renamed
`*.prov-disabled`, issued key material kept), peer or pinned address removed on the
jump host. If the new tunnel does not answer, the old one stays and the enrollment
step says so, so a failed switch never costs you the host.

Both UDP ports must be open on the jump host for the transports you use:
`PROV_WG_PORT` (51820) and `PROV_OVPN_PORT` (1194). OpenVPN clients always dial
`PROV_OVPN_PORT` regardless of the port in the endpoint field.

**Choosing the VPN overlay.** The script is generated *for one overlay*, and the
dialog's **VPN overlay** dropdown rides the URL (`?overlay=openvpn`) — so pick it
before copying the command. Under a certificate overlay (OpenVPN) the script
carries the host's client certificate and key: treat it as a credential (the
command above deletes it after the run), and there is nothing to paste back —
the Finish step verifies the tunnel instead of adding a peer. Windows/RDP hosts
are WireGuard-only for now; asking for `overlay=openvpn` there is an error rather
than a silent fallback.

**Where the token comes from.** For both no-install methods the dialog prints the
command with your live session token already filled in — use its copy button and
run it as-is. The token is short-lived (`PROV_ACCESS_TOKEN_TTL`, 15 min by
default), so copy it again after a re-login rather than reusing an old command.
The **ssh-pipe** REST calls also accept a service-account API token
(`Authorization: Bearer flt_…`, see the [API reference](./api.md#service-accounts))
for scripted enrollment; the **SSH agent** bridge does not — its WebSocket
authenticates a session JWT only, so `-token` must be a session token.

Each method streams its step log and shows the assigned overlay address.
Enrollment installs `/etc/ssh/prov_ca.pub`, `TrustedUserCAKeys`, the
`AuthorizedPrincipalsFile` mapping, and **two login accounts** — the privileged
`fleet` account (principal `fleet`, NOPASSWD sudo) and a login-only
`prov-login` account (principal `prov-login`, no sudo); the requester's
`Host.Sudo` permission selects which one their certificate maps to. So you never
add per-user keys to `authorized_keys`. For the fully manual path,
fetch the CA with `GET /api/v1/certificates/ca`, configure `sshd_config`
yourself, then enroll with the **Trusted** method.

### Post-quantum policy

The enroll dialog also asks for the host's **post-quantum policy** (keep the host's, follow
Provenance's mode, off, prefer, require). With anything but off, a WireGuard host gets a
pre-shared key on both ends of its tunnel from the first bring-up, an OpenVPN host gets the
ML-KEM hybrid TLS groups (where its OpenSSL is 3.5 or newer), and the last enrollment step
sets its sshd's key exchange — through the same verified change, undone by the host itself
if it cuts the host off, that Hosts → Bulk actions → Post-quantum policy… uses. Require needs
OpenSSH 9.9 or newer on the host (Debian 13 ships 10.0). The no-install (script) flow applies
the policy right after the host is enrolled, since the script cannot carry the tunnel key.
See [post-quantum.md](./post-quantum.md).

## Step 3 — Authorize users (groups or direct grants)

A user can reach a host through any of:

- **Shared group** — add the host and the user to the same group (host's
  **Manage access** dialog or `POST /api/v1/hosts/{hostId}/groups/{groupId}`;
  user: `POST /api/v1/users/{userId}/groups/{groupId}`).
- **Direct grant** — give an individual user access to a single host (host's
  **Manage access** dialog → *Individual users*, or
  `POST /api/v1/hosts/{hostId}/users/{userId}`).
- **Just-in-time** — a time-boxed approval grant (see the [User Guide](./user-guide.md)).

To review access at a glance: a host's **Manage access** dialog lists its groups
and directly-granted users; a user's **View accessible hosts** action lists every
host they can currently reach. Each connection issues a **unique certificate for
that (user, host) pair**.

## Step 4 — Verify connectivity

Have an authorized user open a terminal from the **Hosts** page (or, for a smoke
test, confirm the host shows **online** in `GET /api/v1/hosts/stats/status`).
A successful connection means:

- WireGuard tunnel up (`host_status.wg_ok`),
- SSH reachable through the jump host (`host_status.ssh_ok`),
- the host accepted a Provenance-issued user certificate.

## Windows (RDP) hosts

Windows hosts are enrolled onto the same WireGuard overlay as Linux hosts, but
they run no SSH — Provenance brokers **RDP** for sessions and uses **WinRM** to collect
facts. Enrollment is driven from the host's **Enroll** action, which produces a
**PowerShell** script you run **once, in an elevated (Administrator) PowerShell**
on the Windows host. That script is the only thing you run by hand; it configures
everything below automatically.

### What the enrollment script does

1. Installs **WireGuard for Windows** (via `winget`) if it isn't already present.
2. Generates a WireGuard keypair and writes a tunnel config with a fixed
   `ListenPort` (the configured `PROV_WG_PORT`, default **51820**), so the jump
   host can reach the host inbound over the overlay exactly as it does a Linux
   host. Installs it as a persistent tunnel service (auto-connects on boot).
3. **Enables Remote Desktop** and opens its Windows Firewall group (TCP **3389**).
4. **Enables WinRM over HTTPS**: runs `Enable-PSRemoting`, creates a self-signed
   certificate, binds an HTTPS listener on TCP **5986**, and opens a firewall rule
   for it. Fact collection uses this (TLS), so no `AllowUnencrypted` is required.
5. Prints the host's WireGuard **public key** — paste it back into Provenance's
   **Finish enrollment** step to add the host as a peer on the jump host.

If step 1, 3, or 4 fails (e.g. `winget` unavailable on a stripped Server Core
install), the script prints a `WARN` and continues — the tunnel still comes up;
you can configure the missing piece by hand (see below).

### Ports and firewall

All of this traffic reaches the host **over the WireGuard interface** from the
jump host — nothing needs to be exposed to the LAN or internet directly.

The overlay carries jump-host↔host traffic only. By default an enrolled host's
tunnel lists just the jump host in its `AllowedIPs`, and the jump host will not
forward traffic between two managed hosts, so a host can reach the jump host over
the overlay and nothing else (see *Network isolation* in the security guide).
"The tunnel is up but I can't reach the other host" is the expected result, not a
misconfiguration.

Hosts enrolled before this behaviour existed keep the wider `AllowedIPs` until
they are re-enrolled; the security guide has a snippet to narrow one in place
without dropping its tunnel.

| Port | Proto | Purpose | Opened by |
|---|---|---|---|
| 51820 (`PROV_WG_PORT`) | UDP | WireGuard overlay | WireGuard for Windows |
| 3389 | TCP | RDP session | script (`Remote Desktop` firewall group) |
| 5986 | TCP | WinRM HTTPS (host facts) | script (`Provenance WinRM HTTPS` rule) |

If the Windows Firewall is on and you enroll manually, allow inbound **3389** and
**5986** (and, on a strict host, inbound UDP **51820**). Note that a freshly added
WireGuard adapter often lands in the **Public** firewall profile, while the RDP and
WinRM rules the script adds use `-Profile Any` so they still apply.

### The WireGuard endpoint (LAN vs. remote)

The endpoint baked into the host's tunnel config is your jump host's public
WireGuard endpoint by default. A host that shares the jump host's **LAN** still
works with the public endpoint — the jump reaches it *inbound* over the LAN (the
fixed `ListenPort` above), so the host never has to dial its own public address
(which a LAN host can't hairpin to). A **remote** host dials the public endpoint
outbound; ensure UDP `PROV_WG_PORT` is forwarded to the jump host, exactly as a
remote Linux host requires.

### Manual WinRM setup (only if the script's step 4 was skipped)

Run in an elevated PowerShell on the host:

```powershell
Enable-PSRemoting -Force -SkipNetworkProfileCheck
$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -DisplayName "Provenance WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -Profile Any
```

Fact collection authenticates over WinRM with the host's **vaulted credential**,
which must be a local administrator and have its access policy set to **open**
(the monitor never uses check-out-gated credentials). On a workgroup machine,
store the username as `Administrator` (the built-in account is exempt from the
remote UAC token filtering that restricts other local admins).

## Host key fingerprints

On first contact the host's SSH host key is pinned (`ssh_host_keys`, source
`tofu`) and every later connection must present the same key, guarding against
man-in-the-middle changes. A host is pinned **per address it is dialed as** —
overlay address, management address, and hostname each hold their own pin.

If a host is rebuilt its key legitimately changes, and every dial then fails
with `host key for <host> does not match the pinned key`. The host reports
**offline** with that text in its status detail, and a terminal attempt is
refused. Clear the pins to re-trust:

- **Re-enroll the host** with any bootstrapping method (SSH password / private key
  / agent / no-install). Those methods carry an out-of-band credential proving you
  can already reach the host, so enrollment drops the stale pins before it dials
  and the host re-pins on that connection. A **`trusted`** re-provision deliberately
  does *not* clear the pin — it authenticates with nothing but the existing trust.
- **UI** — open the host's **details** dialog; the offline reason is shown with a
  **Trust new key** action.
- **API** — `DELETE /api/v1/hosts/{id}/host-key` (`Host.Enroll`) clears the pins
  for every identity the host is dialed as and drops the gateway's in-process
  cache; `GET` the same path (`Host.View`) lists what is currently pinned, with
  fingerprints to compare against `ssh-keyscan <host> | ssh-keygen -lf -`.

Clearing a pin re-opens the trust-on-first-use window for that host, so confirm
the key you are about to trust is really the host's. The clear is audited
(`host.host_key_cleared`) along with the fingerprints that were dropped.

> Deleting the `ssh_host_keys` row directly in the database is **not** sufficient
> on a running backend: pins are cached per process, so the gateway keeps
> enforcing the old key until it restarts. Use the API or the UI action.

## Rollback & troubleshooting

- Enrollment jobs record an ordered **step log** and status in `enrollment_jobs`
  (`pending → running → succeeded | failed | rolled_back`). A failed run is rolled
  back so the inventory isn't left half-configured.
- **`verify_certificate_login` failing fails the job** (in production). A host that
  is provisioned but can't be logged into is not enrolled in any useful sense; the
  step detail names the address and the underlying error. The host stays marked
  enrolled and re-running enrollment is idempotent. Outside production this stays
  non-fatal, because the local test fabric's userspace-WireGuard data plane can't
  complete it.
- **Can't connect / "not authorized for host":** verify the user shares a group
  with the host (or has an active grant) and holds `Host.Connect`.
- **SSH refuses the certificate:** confirm `TrustedUserCAKeys` points at the
  current CA public key. If the CA was **rotated**, re-distribute the new public
  key (see [certificate-lifecycle.md](./certificate-lifecycle.md)).
- **Host shows offline:** open the host's details — the monitor's recorded reason
  is shown under Status. A rebuilt host's changed key has a **Trust new key**
  action there; otherwise check the WireGuard tunnel and that the jump host can
  reach `wg_address:ssh_port`.

## Decommissioning a host

`DELETE /api/v1/hosts/{id}` (requires `Host.Delete`) removes the host and, via
`ON DELETE CASCADE`, its group links, inventory, fingerprints, and status. The
deletion is audited. For an overlay-enrolled host, Provenance also retires its
WireGuard peer on the jump host (the live kernel entry and the persisted
`/etc/wireguard/peers/<host>.conf` fragment) — best-effort: if the jump host is
unreachable at that moment, the stale entry is cleaned up automatically the next
time its overlay address is reused by an enrollment.

### Removing Provenance from the machine (opt-in)

Deleting a host removes it from Provenance's *inventory*. It does not, by default,
change the machine: the `fleet` account with its `NOPASSWD` sudo grant, the
login-only account, the trusted CA, the principal files and the sshd drop-in all
stay exactly as enrollment left them. That is the right behaviour for taking a host
out of Provenance temporarily — re-enrolling reuses them — and the wrong one for
decommissioning, so the delete dialog offers the choice.

Tick **"Also remove Provenance's accounts and SSH trust from the host"** (or send
`DELETE /api/v1/hosts/{id}?teardown=true`) and Provenance connects to the host once more
before retiring its overlay, and removes:

| Removed | Left alone |
|---|---|
| `/etc/sudoers.d/prov` | Every other file in `/etc/sudoers.d` |
| The `<ssh-user>` and `<ssh-user>-login` accounts, with their home directories | Every other account |
| `/etc/ssh/prov_ca.pub`, `/etc/ssh/prov_krl` | Any other CA or key material |
| `/etc/ssh/auth_principals/*` (and the directory, if empty) | — |
| `/etc/ssh/sshd_config.d/00-prov.conf`, and the `# Provenance` block appended to `sshd_config` on hosts with no `Include` | Every other sshd directive, and `authorized_keys` |
| The overlay client **and its key material** — the WireGuard interface, its boot units, config and keys, or everything under `/etc/openvpn/prov` | Any other VPN this host runs |
| The host's peer / pinned address on the jump host, so the tunnel stops from the other end too | Every other peer |
| On a certificate overlay, the host's **client certificate is revoked** and the server's CRL republished | Every other certificate |

> **This can lock you out.** On a host whose only administrative access was through
> Provenance, removing those accounts removes your way in. Make sure you have another
> route — console access, or your own key in a real user's `authorized_keys` —
> before ticking the box. The checkbox is unchecked every time the dialog opens; it
> is never remembered.

Two details worth knowing:

- **The work runs detached on the host.** The teardown deletes the account its own
  SSH session is using, and `userdel` refuses while a process of that account is
  alive. Provenance therefore writes `/usr/local/sbin/prov-unenroll.sh`, launches it with
  `setsid`, and returns. The API reports that teardown *started*, not that it
  finished. The host's own record is `/var/log/prov-unenroll.log`.
- **On a certificate overlay, deleting the host's copy is not enough — it is
  revoked.** WireGuard and OpenVPN fail differently here. A WireGuard hub keeps an
  allowlist, so removing the peer *is* the revocation. An OpenVPN server authenticates
  any certificate its CA signed, and removing the host's pinned address only takes
  away its static IP — it would still connect and be handed one from the pool. So
  teardown revokes the host's client certificate and republishes the server's CRL,
  which is what stops a key copied off the host before it was wiped. Revocation
  happens **before** the host row is deleted, because the record of which certificate
  was the host's is removed with it.

  The CRL is re-read for each new connection, so it takes effect without restarting
  the server; an already-established tunnel drops at its next renegotiation.

- **The overlay comes down last, on both ends.** On the host it is the final step of
  the detached script — it is the transport Provenance arrived over, so it cannot be
  brought down while the session is still using it, and doing it last means the
  privileged account is already gone even if the transport teardown stalls. On the
  jump host the peer is retired straight afterwards, and unlike a delete without
  teardown that step is reported rather than left to a log line: a host that keeps its
  peer keeps a live tunnel onto the fleet's network however well the host side was
  cleaned.
- **sshd is reloaded only if `sshd -t` still passes.** If the remaining configuration
  does not parse, the original `sshd_config` is restored and the running sshd is left
  alone — a cleanup that strands the host is worse than the leftovers it removes.

### Cleaning up a host Provenance cannot reach

If the host was already offline when it was deleted, was removed from the database
directly, or was enrolled by a Provenance deployment that no longer exists, run
[`scripts/prov-unenroll.sh`](../scripts/prov-unenroll.sh) **on the machine**:

```sh
sudo sh prov-unenroll.sh --dry-run     # show what would be removed
sudo sh prov-unenroll.sh               # remove it
sudo sh prov-unenroll.sh -u ops        # host was enrolled with a non-default SSH user
```

It removes the same set as the table above and is safe to re-run. When Provenance fails
to reach a host during a teardown, it names that host in the UI and points here.

One thing it cannot do: **removing a host's copy of an OpenVPN certificate does not
revoke it.** The script runs on the host and has no access to the CA. If the key may
have been copied off the machine, delete the host in Provenance with teardown ticked as
well — that revokes the certificate and republishes the CRL even if the host itself
was never reachable.
