-- Post-quantum state per managed host.
--
-- Three different facts live here, and keeping them apart is the point:
--
--   policy          what the operator ASKED for on this host ('' = follow
--                   Provenance's own mode)
--   applied_*       what the last apply CONFIGURED on the host, with the evidence
--                   it was verified by (sshd's effective config, a fresh login)
--   ssh_kex         what Provenance's most recent connection actually NEGOTIATED
--
-- A config file that asks for ML-KEM and a session that used it are not the same
-- thing: a drop-in can be overridden by another file, an sshd can be older than the
-- algorithm, and nothing about a file says what went over the wire. So the wire
-- result is recorded separately, by the monitor, on every probe.
--
-- wg_psk_sealed is the WireGuard pre-shared key that makes this host's overlay
-- tunnel resistant to a quantum adversary, sealed at rest with the CA passphrase
-- like every other secret. It is kept so a standby jump host can rebuild the peer
-- (`provctl wg-peers`); a peer rebuilt without it could not handshake with a host
-- that has one. Never returned by the API.
CREATE TABLE IF NOT EXISTS host_pqc (
    host_id         UUID PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    policy          TEXT        NOT NULL DEFAULT '',   -- '' | off | prefer | require
    applied_policy  TEXT        NOT NULL DEFAULT '',   -- what the last successful apply configured
    applied_at      TIMESTAMPTZ,
    apply_error     TEXT        NOT NULL DEFAULT '',   -- why the last apply failed ('' = it did not)
    apply_steps     JSONB       NOT NULL DEFAULT '[]', -- the last apply's step log
    openssh_version TEXT        NOT NULL DEFAULT '',   -- `ssh -V` at the last probe
    openssl_version TEXT        NOT NULL DEFAULT '',   -- `openssl version` at the last probe
    sshd_kex        TEXT        NOT NULL DEFAULT '',   -- sshd -T kexalgorithms after the last apply
    mlkem_capable   BOOLEAN,                           -- NULL = not probed yet
    ssh_kex         TEXT        NOT NULL DEFAULT '',   -- negotiated on Provenance's last connection
    ssh_kex_at      TIMESTAMPTZ,
    overlay_state   TEXT        NOT NULL DEFAULT '',   -- e.g. "psk", "none", "hybrid-groups", "classical-groups"
    wg_psk_sealed   TEXT        NOT NULL DEFAULT '',
    wg_psk_set_at   TIMESTAMPTZ,
    wg_psk_kex      TEXT        NOT NULL DEFAULT '',   -- key exchange of the session that delivered the PSK
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Tenant-scoped like every other per-host table (0051/0074): the same tenant_id +
-- FORCE ROW LEVEL SECURITY envelope, so in a multi-tenant deployment one customer
-- cannot read another's host state -- or its overlay key.
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['host_pqc'] LOOP
    EXECUTE format(
      'ALTER TABLE %I ADD COLUMN IF NOT EXISTS tenant_id uuid NOT NULL DEFAULT ''00000000-0000-0000-0000-000000000001''::uuid',
      t);
    EXECUTE format('ALTER TABLE %I ALTER COLUMN tenant_id SET DEFAULT prov_current_tenant()', t);
    EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (tenant_id)', 'idx_' || t || '_tenant', t);
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (prov_rls_visible(tenant_id)) WITH CHECK (prov_rls_visible(tenant_id))',
      t);
  END LOOP;
END $$;
