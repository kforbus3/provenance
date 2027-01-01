# Post-quantum cryptography

Provenance can use **hybrid post-quantum key exchange** on every connection it makes and
every tunnel it runs, and can set the same policy on each managed host's own sshd. It is
off by default and opt-in, like FIPS mode, and the two combine.

- **Where:** Settings → Infrastructure → **Post-quantum cryptography** (Provenance's own
  mode, the jump host, and a readiness list of every host), and Hosts → Bulk actions →
  **Post-quantum policy…** (per host). Enrolling a host also asks for its policy.
- **Setting:** `PROV_PQC_MODE` = `off` | `prefer` | `require` (a Settings value: saved in
  Settings, it wins over the variable).
- **Hosts:** a host can go all the way to `require` with **OpenSSH 9.9 or newer**. Debian 13
  ships 10.0 and OpenSSL 3.5, so a Debian 13 host is fully capable out of the box.

## What it protects against

Recorded traffic decrypted later — "harvest now, decrypt later". A session captured today is
safe only as long as the key exchange that set it up holds. Classical exchanges (X25519,
ECDH on NIST curves) fall to a large enough quantum computer, and nothing stops an
adversary recording now and decrypting then.

Every choice here is a **hybrid**: ML-KEM (FIPS 203) combined with a classical exchange, so
a session is never weaker than the classical exchange it replaces. If ML-KEM were broken
tomorrow, the X25519 half would still hold.

Signatures are deliberately not part of this. A signature cannot be forged after the fact:
an attacker who could forge one in ten years cannot use that against a session recorded
today. So SSH certificates, host keys and the overlay's X.509 certificates stay classical
(Ed25519, or ECDSA under FIPS) until OpenSSH ships post-quantum signature keys.

## What it covers

| Channel | Off | Prefer | Require |
|---|---|---|---|
| Provenance → jump host → managed host (SSH: terminals, files, scans, enrollment, the monitor) | library default (Go already offers ML-KEM first; FIPS pins classical) | `mlkem768x25519-sha256` first, classical fallback — FIPS included | `mlkem768x25519-sha256` only |
| Playbook runs (the runner's OpenSSH client) | OpenSSH 10 default (ML-KEM first) | same | ML-KEM or sntrup761 hybrids only |
| The jump host's own sshd (what operators `ssh -J` through) | Debian 13 default | default (offers ML-KEM) | post-quantum hybrids only |
| OpenVPN overlay control channel | `secp256r1:secp384r1` | `X25519MLKEM768:SecP256r1MLKEM768` first, classical fallback | hybrids only, TLS 1.3 |
| WireGuard overlay | — | per-host pre-shared key | per-host pre-shared key |
| A host's own sshd (per-host policy) | Provenance's directive removed | ML-KEM kept offered | post-quantum hybrids only |

Under FIPS the OpenVPN hybrids are `SecP256r1MLKEM768:SecP384r1MLKEM1024`, never X25519,
matching the classical FIPS pin they replace. The SSH hybrid is the same in both modes: Go
registers `mlkem768x25519-sha256` under `fips140=on`, as its TLS stack allows
`X25519MLKEM768` under FIPS 140-3.

**WireGuard has no post-quantum handshake.** What it has is the pre-shared key: 32 random
bytes mixed into every handshake, which the WireGuard paper offers for exactly this. A key
is only as quantum-safe as the channel that delivered it; Provenance delivers it over SSH
and records that session's key exchange beside it, and the readiness list flags a key that
travelled over a classical session.

**Outbound TLS** to integrations (Proxmox, OIDC, SMTP, LDAP, Vault…) uses Go's default,
which already offers `X25519MLKEM768` first. It is not forced: those servers are not
Provenance's to configure. The browser → Provenance connection is TLS on whatever
terminates it in front of Provenance (nginx with OpenSSL 3.5, Caddy 2.10+ and current
Cloudflare all offer `X25519MLKEM768` by default). A reference nginx
terminator configuration ships in [deploy/tls-terminator](../deploy/tls-terminator),
including the client-side check that proves the hybrid was negotiated — a
terminator *compiled* against an older OpenSSL negotiates classical key
exchange even when the host's system library is new.

## Provenance's mode and a host's policy

Two settings, deliberately separate:

- **Provenance's mode** governs Provenance's side: what its SSH client offers, the jump
  host's sshd, and the OpenVPN server. A host on `require` here is refused if it cannot do
  ML-KEM — whatever that host's own policy says.
- **A host's policy** governs the host's side: its sshd's `KexAlgorithms` and its overlay
  key or groups. A host with no policy of its own follows Provenance's mode.

So a fleet with network gear or old hosts that cannot do ML-KEM runs Provenance on `prefer`
and puts the capable hosts on `require` individually.

### Choosing Require for Provenance

Require is the one setting here that can take hosts offline. Before saving it, the card
lists every host Provenance would no longer be able to reach (OpenSSH older than 9.9, or not
probed yet) and asks for confirmation. If the jump host itself cannot do ML-KEM — every
connection goes through it — it says that too. A refused connection's error names the cause:

    … post-quantum key exchange is required (… = Require) and host-ubuntu:22 does not offer
    mlkem768x25519-sha256. It needs OpenSSH 9.9 or newer (Debian 13 ships 10.0) …

Go speaks only the ML-KEM hybrid, not OpenSSH's older `sntrup761x25519-sha512`. A host on
OpenSSH 9.0–9.8 is therefore post-quantum to an OpenSSH client (a playbook run, an operator)
and classical to Provenance's own gateway; under Require it is reachable by playbooks and not
by terminals or the monitor. The readiness list counts it as blocking.

## How a host's policy is applied

**Every change goes through commit-confirm**, because every change is to the path
Provenance reaches the host by. A mistake in a host's sshd or its tunnel key does not fail
loudly — it makes the host unreachable, and an unreachable host cannot be told to undo it.
So:

1. The change is written to the host **together with its own undo**
   (`/var/lib/prov/pqc/<change>/`) and started **detached** from the SSH session — as a
   transient systemd unit, or `setsid nohup` where there is no systemd — so a session that
   drops mid-change does not leave it half done.
2. The host undoes it by itself unless Provenance confirms within three minutes.
3. Provenance confirms only after proving the result **from a new connection**:
   - **sshd, require:** an ML-KEM-only connection must succeed **and** a classical-only
     connection must be refused. The second half is what a config check cannot give: a
     drop-in that another file overrides validates and enforces nothing.
   - **sshd, prefer/off:** a new connection must still succeed.
   - **WireGuard key:** the host re-adds the jump peer, which forces a fresh handshake with
     the new key; the change fails within seconds, rather than at the next rekey two minutes
     later, if the two ends disagree. Both ends are re-keyed (the hub first, so the session in
     progress carries on) and both carry their own undo.
   - **OpenVPN groups:** the client restarts and must bring the tunnel back holding the
     host's address.

### What is written to the host

- **sshd:** `/etc/ssh/sshd_config.d/00-prov-pqc.conf` with one `KexAlgorithms` line. On a
  host whose `sshd_config` has no `Include` of that directory, the same line goes in a marked
  block at the **top** of `sshd_config` (`KexAlgorithms` is first-match-wins, and a line
  after a `Match` block would be inside it). Everything is decided on the host from sshd's own
  answers: which post-quantum names its OpenSSH knows (`ssh -Q kex`), the effective list
  without Provenance's directive (`sshd -T`), whether the drop-in directory is read.
  - **require:** the post-quantum hybrids the host's OpenSSH knows, ML-KEM first.
  - **prefer:** nothing at all if the host's default already offers ML-KEM (Debian 13's
    does). If something — usually a hardening baseline — narrowed the list and left it out,
    the hybrids are put **in front of that list**, keeping the rest of the baseline's choice.
  - **off:** the directive is removed.
  - The change fails and is undone unless `sshd -t` accepts it **and** `sshd -T` shows what
    was asked for. If another `KexAlgorithms` line is read first, the error names its file;
    Provenance does not edit files it did not write.
- **WireGuard:** a `PresharedKey` line in the host's `wg-quick` config and in the jump host's
  persisted peer fragment, so both survive restarts. Keys never travel on a command line
  (`ps` would show them): stdin into a `0600` file, then a privileged move. Sealed at rest in
  Postgres (`host_pqc.wg_psk_sealed`) so `provctl wg-peers` can rebuild a standby jump host's
  peers with them; `provctl fips reseal-secrets` includes them.
- **OpenVPN:** the `tls-groups` and `tls-version-min` lines of the client profile.

Unenrolling a host removes the drop-in or block and `/var/lib/prov/pqc`.

### OpenSSL older than 3.5 and the OpenVPN overlay

OpenSSL before 3.5 does not skip a TLS group name it does not know: OpenVPN exits at start
with `Failed to set allowed TLS group list`. For a client that is a host that never comes
back; for the server, every host on the overlay. So every script that writes OpenVPN groups
checks the OpenSSL that OpenVPN is linked with, on the machine that will read the file: a
**prefer** profile falls back to the classical groups there (and says so), a **require**
profile is refused before anything is written. Debian 12, Ubuntu 22.04 and RHEL 9 are on
OpenSSL 3.0–3.2.

## The jump host

The jump host image is **Debian 13** (OpenSSH 10.0, OpenSSL 3.5, OpenVPN 2.6), and its
build fails if any of those stop being true. It was Ubuntu 22.04, whose OpenSSH 8.9 offers
Go no ML-KEM — so the backend → jump hop, which every connection takes, could not be
post-quantum whatever the managed host could do.

The jump host follows **Provenance's mode**, not a host policy. It is reconciled when the mode
changes, at backend start, and every 15 minutes: its `sshd_config.d` is not on a volume, so
a recreated jump container comes back on the image's defaults and the reconcile puts the
policy back. **Check and apply now** on the card does it on demand. Under Require, operators
who `ssh -J` through the jump host need an OpenSSH client from 9.0 on.

An operator-provided jump host (not the shipped container) is reconciled the same way over
SSH; it needs OpenSSH 9.9+ for Require.

**Upgrading an existing install:** neither `make redeploy-single` nor a `.provup` bundle
rebuilds the jump host (deliberately: recreating it drops the overlay for a minute), so an
install that predates this keeps its Ubuntu 22.04 jump host until it is rebuilt once —
`docker compose … -f deploy/compose/docker-compose.jumphost.yml up -d --build jumphost`,
then `up -d --no-deps --force-recreate net-scanner` (the network scanner shares the jump
host's network). Its keys, peers and OpenVPN material live on volumes and survive. **Do it
on v2.2.23 or later.** The rebuilt image adds ECDSA and RSA host keys beside an older jump
host's lone ed25519 key, and before v2.2.23 the backend asked for ECDSA first and refused
it as a mismatch, which cut every host off. The card shows the jump
host's OpenSSH and says plainly when it is the thing in the way.

## Host requirements at a glance

| Host | OpenSSH | OpenSSL | Require for Provenance's gateway | OpenVPN hybrid groups |
|---|---|---|---|---|
| Debian 13 | 10.0 | 3.5 | yes | yes |
| Debian 12 | 9.2 | 3.0 | no (sntrup only — reachable by OpenSSH clients) | no (falls back) |
| Ubuntu 24.04 | 9.6 | 3.0 | no | no |
| Ubuntu 22.04 | 8.9 | 3.0 | no | no |
| RHEL / Rocky / Alma 10 | 9.9 | 3.5 | yes | yes |
| RHEL / Rocky / Alma 9 | 8.7 | 3.2 | no | no |
| Windows (OpenSSH 9.5) | 9.5 | — | no | — |
| MikroTik RouterOS | — | — | no | — |

## Readiness

Settings → Infrastructure → Post-quantum cryptography shows, per host: its OpenSSH and
whether it implements ML-KEM (from a probe, or from the OpenSSH version the inventory
refresh recorded until there is one), **the key exchange Provenance's last connection
actually negotiated** (the monitor records it on every probe — a config file cannot say what
went over the wire), its policy and what was last applied, its overlay key or groups, and
what Require would do to it. `GET /api/v1/system/pqc` returns the same report.

## API

| Method | Path | Permission | |
|---|---|---|---|
| GET | `/api/v1/system/pqc` | System.Configure | the readiness report |
| POST | `/api/v1/system/pqc/reconcile-jump` | System.Configure | bring the jump host to the mode now |
| GET | `/api/v1/hosts/{id}/pqc` | Host.View | a host's state and its latest apply's outcome |
| POST | `/api/v1/hosts/{id}/pqc` | Host.Enroll | `{"policy": "" \| "off" \| "prefer" \| "require", "confirmControlPlane": false}` |

The POST answers `202` at once and the apply runs on the server: its failure paths include
waiting out a change that undoes itself, which is longer than an HTTP request should wait.
Poll the GET until `outcome.running` is false. A policy is recorded only once it has been
applied; one that a host refuses (an OpenSSH without ML-KEM) is not kept. Hosts that are part
of Provenance's own control plane need `confirmControlPlane`. Applies are audited as
`host.pqc_applied` / `host.pqc_apply_failed`.

The enroll request takes `pqcPolicy` (`default` | `off` | `prefer` | `require`; empty keeps
the host's). With a policy other than off, a WireGuard host gets its pre-shared key from the
first bring-up on both ends, and sshd is set as the last enrollment step. The no-install
(script) enrollment cannot carry a key — the script passes through the operator's browser —
so it applies the whole policy right after the host is enrolled.

## Verified

- In-process: real SSH handshakes between Provenance's client and servers offering what
  OpenSSH 10 and pre-9.9 OpenSSH offer, in every mode, with and without the Go FIPS module.
- Against real OpenSSH 10.0 (Debian 13) and 9.2 (Debian 12) sshd in containers: require,
  prefer over a narrowed baseline, a directive overridden by another file, a host with no
  `Include`, an unconfirmed change undoing itself byte for byte, require refused on 9.2
  (`PROV_PQC_DOCKER_TEST=1 go test ./internal/pqc/`).
- Over a real kernel WireGuard tunnel: a key set, persisted and removed on both ends, and a
  mismatched key undone on both.
- OpenVPN 2.6.14: hybrid-first server with an OpenSSL 3.0 client negotiates P-256; a
  hybrid-only server refuses a classical client; OpenSSL 3.0 given hybrid names exits.
- On the test fabric (`make up`, which now includes a Debian 13 node): enrolment with require
  and prefer, live re-keys, the jump host reconciled after being recreated, playbook runs
  under Require.
