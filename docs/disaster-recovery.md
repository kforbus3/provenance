# Provenance — Disaster Recovery

> **Disaster Recovery** is an optional section of the side menu: an administrator turns it on in **Settings → General → Side menu** ([The side menu](./admin-guide.md#the-side-menu)).

This guide covers the **DR planning** side of Provenance: recovery objectives
(RPO/RTO), what state must be protected, and the failure scenarios you should
rehearse for. The platform's durable state lives in **PostgreSQL** and the
**session recordings directory**; the CA private key (encrypted) lives in the
database, protected by `PROV_CA_PASSPHRASE`.

> **The encrypted-backup and rebuild procedure lives in
> [break-glass.md](./break-glass.md) — that runbook is authoritative.** Provenance's
> shipped backups are produced under **Settings → Backup & Restore**: `pg_dump`
> (gzip-compressed) piped through `openssl` (AES-256-CBC, PBKDF2) into `PROV_BACKUP_DIR`
> (default `/var/lib/prov/backups`), with optional scheduling + retention.
> This document does **not** repeat those steps; it covers what to protect and
> the recovery scenarios around them.

## What must be protected

| Asset | Where | Notes |
|-------|-------|-------|
| Relational state | PostgreSQL (`pgdata` volume) | users, RBAC, hosts, certs, sessions, audit, settings — captured by the encrypted backup |
| CA private key | `ca_keys.private_enc` in PostgreSQL | encrypted with `PROV_CA_PASSPHRASE`; rides along inside the DB backup (still ciphertext) |
| Encrypted backups | `backups` volume (`PROV_BACKUP_DIR`, default `/var/lib/prov/backups`) | `pg_dump` + `openssl` AES-256 files; **get them off the host** |
| `PROV_CA_PASSPHRASE` | password manager / sealed offline copy | **without it the CA key is unrecoverable**; deliberately **not** in any backup |
| `PROV_BACKUP_PASSPHRASE` | password manager / sealed offline copy | decrypts the backups; falls back to `PROV_CA_PASSPHRASE`; deliberately **not** in any backup |
| `PROV_JWT_SECRET`, `PROV_CSRF_SECRET` | secret store / `.env` | losing these invalidates live tokens (users re-login) |
| Jump host volumes | `jump_wg`, `jump_ssh` Docker volumes | WireGuard peers + SSH host key; recoverable by re-enrolling hosts, but tedious |
| Session recordings | `recordings` volume (`PROV_RECORDING_DIR`) | asciicast files referenced by `session_recordings.path` |
| Audit export | external archive | immutable copy of the hash chain |

> **Critical:** keep `PROV_CA_PASSPHRASE` and `PROV_BACKUP_PASSPHRASE` **off the
> server** — a copy in a password manager (or a sealed envelope). They are
> deliberately excluded from backups, so a stolen backup can't be decrypted, but
> that also means a backup is useless for recovery without them. Losing
> `PROV_CA_PASSPHRASE` means rotating to a brand-new CA and re-trusting it on
> every managed host.

## Backups (where DR fits)

Provenance's **database backup is the encrypted `pg_dump | openssl` artifact** managed
under **Settings → Backup & Restore** and documented step-by-step in
[break-glass.md](./break-glass.md): enable scheduling + retention, get the files
**off the host** — turn on **Off-box copies** on the same page (each backup is
copied to an enrolled host and verified by SHA-256), or map `PROV_BACKUP_DIR` to
off-host storage — and rehearse the decrypt/restore. To restore from a copy, fetch
the newest `prov-backup-*.sql.enc` (and its `.hmac`) from the target directory and
follow the restore steps below. Do **not** treat an ad-hoc
plain `pg_dump` as your backup path — it omits encryption, scheduling, and
retention.

The database backup captures **everything in PostgreSQL**, including the encrypted
CA key, RBAC, hosts, and the audit chain. The pieces it does **not** cover, and
that DR planning must account for separately:

- **Session recordings** — on the `recordings` volume (`PROV_RECORDING_DIR`), not
  in the database. Snapshot the volume alongside the DB backup:
  ```sh
  docker run --rm -v compose_recordings:/data -v "$PWD/backups:/backup" alpine \
    tar czf /backup/recordings-$(date +%Y%m%d).tar.gz -C /data .
  ```
  (Volume name is `compose_recordings` under the default Compose project; confirm
  with `docker volume ls`.)
- **Jump host volumes** — `jump_wg` (WireGuard keypair + peers) and `jump_ssh`
  (SSH host key). Recoverable by re-enrolling every host, but snapshotting these
  avoids that churn after a jump-host rebuild.
- **Audit chain export** — independently archive the tamper-evident chain to
  immutable/write-once storage for an out-of-band copy:
  ```sh
  curl -s "http://localhost:8080/api/v1/audit/export" \
    -H "Authorization: Bearer $TOKEN" \
    -o backups/audit-$(date +%Y%m%d).json
  ```
- **Secrets** — keep `PROV_JWT_SECRET`, `PROV_CSRF_SECRET`,
  `PROV_CA_PASSPHRASE`, and `PROV_BACKUP_PASSPHRASE` in your secret manager (or
  `deploy/k8s/11-secret.yaml`), with sealed offline copies of the two passphrases.
  Redis (`redisdata`) is a cache/job broker and does not need backup.

## Restore (full)

The end-to-end **rebuild-from-backup** procedure — decrypting the backup with
`openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:"$PROV_BACKUP_PASSPHRASE"`, through
`gzip -dcf`, and into `psql "$PROV_DATABASE_URL"`, then restarting the backend — is in
[break-glass.md](./break-glass.md). DR-specific notes that complete that flow:

1. Bring the stack up with the **same `.env`** — crucially the same
   `PROV_CA_PASSPHRASE`, `PROV_BACKUP_PASSPHRASE`, `PROV_JWT_SECRET`, and
   `PROV_CSRF_SECRET` as the original deployment.
2. After restoring the database, restore the **recordings volume** (reverse of the
   tar above) and, if the jump host was lost, the **`jump_wg` / `jump_ssh`**
   volumes.
3. **Verify** (see below).

On startup the backend runs migrations idempotently (`PROV_MIGRATE_ON_START`)
and `EnsureUserCA` finds the existing CA — it will **not** create a new one, so
managed hosts continue to trust it.

## Verification after restore

```sh
curl -s http://localhost:8080/ready                              # {"status":"ready"}
curl -s http://localhost:8080/api/v1/audit/verify -H "Authorization: Bearer $TOKEN"
# expect {"intact": true, "brokenAtSeq": 0}
curl -s http://localhost:8080/api/v1/certificates/ca -H "Authorization: Bearer $TOKEN"
# confirm activeUserCA matches what managed hosts trust
```

Then have a user open a terminal to confirm end-to-end SSH works.

## Recovery scenarios

### Lost all administrators / locked out

The bootstrap wizard self-closes once any user exists. To recover:

1. Confirm there is genuinely no usable admin (`SELECT username, is_super_admin,
   is_disabled, locked_until FROM users;`).
2. **Preferred — unlock/reset in place** (direct DB access): clear a lockout or
   reset a known admin, e.g.
   ```sql
   UPDATE users SET is_disabled=false, locked_until=NULL, failed_logins=0
   WHERE username='admin';
   ```
   Re-issue the password hash via the app's reset flow if you still have any
   account that holds `User.ResetPassword`.
3. **Reopen bootstrap (offline recovery):** with the app stopped, delete the
   remaining (orphaned) user rows so the user count reaches zero, set
   `PROV_ALLOW_BOOTSTRAP=true`, restart, and re-run the wizard. This is a
   break-glass procedure — perform it deliberately and audit it. Re-disable
   bootstrap (`PROV_ALLOW_BOOTSTRAP=false`) afterward.

### CA key compromise

1. Rotate the CA: `POST /api/v1/certificates/ca/rotate`.
2. Distribute the new `activeUserCA` public key to every managed host's
   `TrustedUserCAKeys`.
3. Revoke outstanding certificates if needed and publish the KRL
   (`GET /api/v1/certificates/krl`) to hosts' `RevokedKeys`.
See [certificate-lifecycle.md](./certificate-lifecycle.md).

### Lost `PROV_CA_PASSPHRASE`

The stored CA private key cannot be decrypted. You must generate a **new** CA
(rotate) and re-trust its public key on all hosts. Existing certificates signed by
the old CA can no longer be renewed; sessions will need re-issuance under the new
CA.

### Lost `PROV_JWT_SECRET` / `PROV_CSRF_SECRET`

Live access tokens and CSRF cookies become invalid; users simply log in again. Set
fresh strong secrets and restart.

### Suspected audit tampering

`GET /api/v1/audit/verify` returns `intact: false` with the first broken `seq`.
Compare against your immutable audit exports to determine what was altered, treat
as a security incident, and preserve evidence (DB snapshot + exports).

## RPO / RTO planning

- **RPO** is bounded by your DB backup + audit-export frequency (e.g. daily dumps
  + continuous WAL archiving for near-zero RPO).
- **RTO** is dominated by DB restore time and re-distributing the CA public key
  only if the CA had to be regenerated.
- Rehearse restores quarterly and after any schema migration. The whole stack is
  reproducible via `make up` / `make up-app`, so DR drills are cheap.

## Backup & Restore (operational)

**Backup** — Admins manage encrypted backups under **Settings → Backup & Restore**:
"Back up now", scheduled backups with a retention count, and download. Each file is
`pg_dump` (gzip-compressed) piped through `openssl` (AES-256-CBC, PBKDF2) into
`PROV_BACKUP_DIR` (default `/var/lib/prov/backups`, the `backups` volume). See
[break-glass.md](./break-glass.md) for the full procedure.

**Restore** — performed offline; the encrypted file is standard openssl, so it
restores anywhere with no Provenance-specific tooling:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:"$PROV_BACKUP_PASSPHRASE" \
  -in prov-backup-YYYYMMDD-HHMMSS.sql.enc | gzip -dcf | psql "$PROV_DATABASE_URL"
```

Backups from v2.2.21 on are gzip-compressed inside the encryption (a seventh of the
size); older ones are plain SQL. `gzip -dcf` reads both: it decompresses a gzip stream
and passes anything else through unchanged.

**Verify integrity first (recommended).** Each backup ships a detached
`<file>.sql.enc.hmac` authentication tag (HMAC-SHA256 over the ciphertext). Confirm the
file wasn't corrupted or tampered with *before* restoring it into your database:

```bash
F=prov-backup-YYYYMMDD-HHMMSS.sql.enc
KEY=$(printf 'prov-backup-hmac:%s' "$PROV_BACKUP_PASSPHRASE" | openssl dgst -sha256 -binary | xxd -p -c256)
GOT=$(openssl dgst -sha256 -mac HMAC -macopt hexkey:"$KEY" -r "$F" | cut -d' ' -f1)
[ "$GOT" = "$(cut -d' ' -f1 "$F.hmac")" ] && echo "OK: authentic" || echo "FAIL: do NOT restore"
```

(Backups created before v0.68.2 have no `.hmac` sidecar; the openssl decrypt above still
works, just without the integrity check.)

**Recovery when locked out** — use the bundled `provctl` CLI (ships in the backend image):

```bash
provctl create-admin <username> <password>   # new Super Administrator
provctl reset-mfa <username>                  # clear a user's MFA
provctl enable-user <username>                # re-enable + unlock
provctl rotate-ca                             # rotate the user CA
```

Note: SSH **session recordings** live on the recordings volume (`PROV_RECORDING_DIR`),
not in the database — back that volume up alongside the database backup.

---

# Two-site warm standby (cross-site DR)

Everything above is **single-instance** DR (protect state, restore from an encrypted
backup). This section covers the **multi-site** posture: **two independent instances
at two sites** — an active **primary** and a warm **standby** — so that if the
primary site is lost you bring the standby up at **its own address** and keep
managing your fleet. It is a deliberate alternative to stretching one HA cluster
across the WAN (`high-availability.md`) and to federation (`federation.md`, a
single-pane model, not a DR model). The in-app **Disaster Recovery** page (nav;
`DR.Manage`) drives it.

> **What this is:** two *complete, independent* stacks, each with its own database,
> CA, jump host, WireGuard overlay, proxy, and domain — kept in sync by **PostgreSQL
> replication**, with one writable at a time. On failure you promote the standby and
> use its domain.
>
> **What this is not:** it is **not** zero-touch or shared-nothing magic. Provenance
> reflects replication state and *triggers* your orchestration; the actual database
> promotion, DNS changes, and jump-host WireGuard bring-up are steps you wire up. And
> it does **not** bring back hosts that die with a site — that is workload DR.

## Model: active / standby (never active / active)

Run exactly **one writable instance at a time.** PostgreSQL has no safe
multi-master, and two control planes each issuing certificates, mutating RBAC, and
appending to their own tamper-evident audit hash-chain would diverge irreconcilably.
The standby's PostgreSQL continuously replicates from the primary; you do **not**
write to it until you fail over.

## Requirement 1 — data parity ("up to date at failure")

- **Streaming replication** primary → standby: **async** (RPO = lag, seconds) or
  **synchronous** (zero loss, WAN latency cost). Provenance does not manage this — use
  native replication, Patroni, or a managed cross-region replica; Provenance only needs
  `PROV_DATABASE_URL` pointed at whatever is currently primary. The DR page shows
  this instance's live posture (in-recovery + replay lag).
- **Identical secrets on both stacks** — mandatory: `PROV_CA_PASSPHRASE` (**the
  linchpin** — the CA private key lives encrypted in `ca_keys`; a different CA means
  no host accepts the standby's certs), `PROV_VAULT_PASSPHRASE`, `PROV_JWT_SECRET`,
  `PROV_CSRF_SECRET`. The in-RAM ephemeral cert vault is per-instance and rebuilt on
  demand — it is not replicated, and that is fine.
- **Recordings** (`PROV_RECORDING_DIR`) are on disk, not in the DB — replicate the
  directory only if you want replay history to survive failover.

## Requirement 2 — web reachability (easy)

Each site keeps its **own proxy, TLS cert, and domain.** No VIP, no DNS failover of
the web domain — on failover, operators just go to the standby's domain. Accepting
"different address after failover" is exactly what lets you avoid every
shared-endpoint problem.

## Requirement 3 — host reachability (the hard part)

Hosts **physically at the primary site die with it** — moot, they are off. Hosts that
**survive but dial the primary's WG hub** (cloud/remote, or standby-site-local hosts
pointed at the primary) need one of:

- **Option A — fail the WireGuard endpoint *name* over:** repoint the WG endpoint DNS
  to the standby jump host, which holds the **replicated WG server private key** and
  rebuilds peers from the promoted DB (`wg addconf wg0 <(provctl wg-peers)`). Peers
  roam and re-handshake with no re-enrollment. Your *web* domains stay separate; only
  the *WG endpoint name* fails over. (This is `high-availability.md` §5 across sites.)
- **Option B — dual-home the hosts:** enroll each survive-critical host into **both**
  WG hubs. Nothing has to move; costs a second tunnel per host.

For a home-site DR where nearly all hosts are at the primary, this collapses to "the
survivors are the standby's own hosts, trivially reachable" — done.

## The Disaster Recovery console

**Disaster Recovery** (nav; `DR.Manage` — Super Administrator + Administrator by
default) provides:

- **Status:** configured role, whether this DB is a standby (in recovery) + replay
  lag, connected standbys when it is a primary, and peer-instance reachability.
- **Configuration:** role label, peer URL (health only), and **failover/failback
  webhooks**.
- **Force failover / Force failback:** run from the instance **taking over**. Each
  optionally runs `pg_promote()` on this DB (enable "Also promote this database" when
  the standby steps up), then POSTs the configured webhook, auditing every step
  (`dr.failover` / `dr.failback` / `dr.promote`, hash-chained).

**Scope boundary (by design):** the console is a **trigger + status surface**, not
the orchestrator. `pg_promote()` works only when this DB is actually a standby and
the role may run it (superuser-only unless you `GRANT EXECUTE ON FUNCTION
pg_promote`); the console surfaces the DB's error verbatim otherwise. The **DNS
repoint and jump-host WireGuard bring-up happen in your webhook.**

## Failover

**Planned:** quiesce the primary → confirm standby lag ≈ 0 (DR page) → on the
standby, **Force failover** with "Also promote this database" → point the standby's
`PROV_DATABASE_URL` at the now-primary DB if needed → operators move to the standby
domain.

**Unplanned (primary down):** the standby runs a **read-only standby console**
automatically — when Provenance detects its database is a replica (`pg_is_in_recovery()`)
it boots in **standby mode**: migrations are skipped, no background writers start,
and the entire UI is replaced by a break-glass console (login isn't possible against
a replica). Go to the standby's address, and the console shows replication lag and a
**Promote this instance to primary** action gated by `PROV_DR_STANDBY_TOKEN`. Enter
the token and promote: Provenance runs `pg_promote()` and **restarts into normal mode**
against the now-primary database (ensure the container has a restart policy). Then
fire the DNS/WG webhook (from the now-normal **Force failover**, or your automation).
`provctl` on the standby remains the fallback if the console can't run.
**Hosts that died with the primary site do not come back** — that is workload DR.

> Standby mode is automatic (driven by `pg_is_in_recovery()`); migrations are
> auto-skipped on a replica, so `PROV_MIGRATE_ON_START=false` is belt-and-suspenders
> rather than required. Set `PROV_DR_STANDBY_TOKEN` (a strong secret, same on both
> stacks) to enable console promotion; leave it unset to require `provctl`/DB
> promotion instead.

### If the app connects as a non-superuser role, grant it pg_promote — on the primary

`pg_promote()` is superuser-only unless `EXECUTE` is granted, and a **multi-tenant**
deployment is required to connect as a `NOSUPERUSER NOBYPASSRLS` role. The two
requirements collide: console promotion then fails with
`permission denied for function pg_promote`.

Run this **on the primary**, as part of setting the standby up:

```sql
GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer) TO <app_role>;
```

On the primary, because a standby is read-only — the grant cannot be made there, and a
failover is the wrong moment to discover that. It reaches the standby through
replication like any other catalogue change.

The standby console reports what it can actually do: `promotionEnabled` is false, with
the grant to run in `promotionBlocked`, when the role cannot promote. `provctl` and your
own database tooling remain the fallback either way.

## Failback

Not symmetric — it needs replication re-established the *other* way first:

1. Bring the old primary back; **re-seed its PostgreSQL as a fresh standby of the
   now-primary** (base backup or `pg_rewind`) — it cannot resume as primary with
   stale data.

   Two things stop this in practice, both found by doing it:

   - **The standby's parameters must be at least as large as the primary's.** A stock
     PostgreSQL has `max_connections=100`; the shipped stack runs 200, so a re-seed onto
     a default container refuses to start recovery at all:

     ```
     FATAL:  recovery aborted because of insufficient parameter settings
     DETAIL: max_connections = 100 is a lower setting than on the primary server,
             where its value was 200.
     ```

     It is only in the PostgreSQL log — Provenance never sees the database come up.
   - **The instance must carry the same secret set as the deployment whose database it
     is taking over**: `PROV_CA_PASSPHRASE` above all, and normally
     `PROV_VAULT_PASSPHRASE`, `PROV_JWT_SECRET` and `PROV_AUDIT_HMAC_KEY` with it. The
     CA key is sealed in the database with the passphrase, so a standby with its own
     passphrase inherits a key it cannot open and exits at boot. It says so plainly now;
     before, it said `load CA signer: cipher: message authentication failed`.
2. Let it catch up (watch its DR page replay lag).
3. In a maintenance window, **Force failover on the old primary** with DB promotion,
   fire its webhook to move DNS/WG back, return operators to its domain.

   A promoted instance **exits** so it can come back in normal mode, and relies on its
   supervisor to restart it — the shipped compose sets `restart: unless-stopped`, so
   this is automatic there. Run Provenance without a restart policy and promotion takes
   the instance down until somebody starts it again.
4. Re-seed the other side as its standby to restore the original posture.

## What Provenance does vs. what you do

| Provenance does | You do |
|------------|--------|
| Show recovery/replication state + peer health | Set up and monitor PostgreSQL replication |
| Optionally run `pg_promote()` from the console | Grant `pg_promote` execution / run it via DB tooling |
| Fire a failover/failback webhook, audit every action | Wire the webhook to DNS repoint + standby jump-host WG bring-up |
| Keep CA/vault/RBAC/audit in the replicated database | Replicate the DB and keep the secret set identical |
| Manage every *surviving, reachable* host from the standby | Provide host reachability (Req. 3) + workload DR for the failed site |
