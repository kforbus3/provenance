-- Detections: what security tools running ON the hosts found.
--
-- A file scanner or a honeypot runs on a host and leaves its findings in
-- /var/lib/provenance/detections/<source>.json. The monitor, which already logs
-- into every host each sweep, reads them. Pulling them means no host holds a
-- credential for Provenance, and a finding is attributed to the host it was read
-- from rather than to whatever the sender claims to be.
CREATE TABLE IF NOT EXISTS security_detections (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id     UUID        NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    source      TEXT        NOT NULL,              -- filescan | honeypot | ...
    fingerprint TEXT        NOT NULL,              -- the reporter's stable id for this finding
    severity    TEXT        NOT NULL,              -- critical | high | medium | low | info
    title       TEXT        NOT NULL DEFAULT '',
    subject     TEXT        NOT NULL DEFAULT '',   -- the file path, or the address that connected
    detail      TEXT        NOT NULL DEFAULT '',
    attrs       JSONB       NOT NULL DEFAULT '{}',
    occurrences BIGINT      NOT NULL DEFAULT 1,
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    state       TEXT        NOT NULL DEFAULT 'open', -- open | acknowledged | resolved | ignored
    cleared_at  TIMESTAMPTZ,                       -- the reporter stopped reporting it
    note        TEXT        NOT NULL DEFAULT '',
    state_by    TEXT        NOT NULL DEFAULT '',   -- '' = set by Provenance itself
    state_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant_id   UUID        NOT NULL DEFAULT prov_current_tenant() REFERENCES tenants(id),
    UNIQUE (host_id, source, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_security_detections_state ON security_detections (state, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_security_detections_tenant ON security_detections (tenant_id);

-- The last report from each tool on each host. Without it "no findings" and "the
-- scanner has not run for a month" look the same.
CREATE TABLE IF NOT EXISTS detection_reporters (
    host_id      UUID        NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    source       TEXT        NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL,             -- the host's clock
    collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    max_age_s    BIGINT      NOT NULL DEFAULT 0,   -- older than this = the tool has stopped (0 = no opinion)
    error        TEXT        NOT NULL DEFAULT '',
    stats        JSONB       NOT NULL DEFAULT '{}',
    tenant_id    UUID        NOT NULL DEFAULT prov_current_tenant() REFERENCES tenants(id),
    PRIMARY KEY (host_id, source)
);
CREATE INDEX IF NOT EXISTS idx_detection_reporters_tenant ON detection_reporters (tenant_id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['security_detections', 'detection_reporters'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (prov_rls_visible(tenant_id)) WITH CHECK (prov_rls_visible(tenant_id))', t);
  END LOOP;
END $$;
