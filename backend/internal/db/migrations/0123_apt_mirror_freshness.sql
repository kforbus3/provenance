-- Apt mirror freshness.
--
-- Every Debian host here installs from a LAN mirror, and every "updates
-- available" count Provenance shows is read from the indexes that mirror
-- serves. A mirror that stops refreshing makes the fleet look patched: nothing
-- is pending because nothing new ever arrives. It has happened -- for days every
-- sync reported success while the security suite's content never changed.
--
-- apt_sources records which repositories each host actually uses (from
-- `apt-get indextargets`), on its own cadence. apt_mirror_checks records, per
-- mirror and suite, the comparison against the official archive: which packages
-- the mirror serves at an older version than upstream, and since when.
ALTER TABLE host_inventory
    ADD COLUMN IF NOT EXISTS apt_sources            JSONB,        -- [{uri,suite,component,arch}]; NULL = not collected
    ADD COLUMN IF NOT EXISTS apt_sources_checked_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS apt_mirror_checks (
    mirror_uri    TEXT        NOT NULL,             -- as hosts reference it, e.g. http://repo.example.com/
    suite         TEXT        NOT NULL,             -- trixie-security
    upstream_uri  TEXT        NOT NULL DEFAULT '',  -- the official archive it was compared with
    checked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    mirror_date   TIMESTAMPTZ,                      -- Date: of the mirror's Release file
    upstream_date TIMESTAMPTZ,                      -- Date: of upstream's
    compared      INT         NOT NULL DEFAULT 0,   -- packages present on both sides and compared
    outdated      INT         NOT NULL DEFAULT 0,   -- packages the mirror serves older than upstream
    behind        JSONB       NOT NULL DEFAULT '[]', -- [{package, mirror, upstream, firstSeen}] (bounded)
    behind_since  TIMESTAMPTZ,                      -- oldest firstSeen among what is still behind
    error         TEXT        NOT NULL DEFAULT '',
    error_since   TIMESTAMPTZ,                      -- first failed check of the current run of failures
    PRIMARY KEY (mirror_uri, suite)
);
