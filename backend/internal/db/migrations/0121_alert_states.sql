-- What the condition-alert evaluator has already told people about.
--
-- Some things worth a notification are not events but states: a disk that is
-- nearly full, a container stuck in a restart loop. Notifying on every
-- evaluation would send the same alert every few minutes for as long as the
-- state lasts. Throttling in memory is not enough either: a backend restart forgets
-- what was sent and alerts on everything again. So the evaluator records each
-- condition it is tracking, the level it last notified at, and when it last saw it,
-- and only notifies on a change: a new condition, an escalation, a reminder for
-- a critical one that has gone unanswered for a day, or a resolution.
CREATE TABLE IF NOT EXISTS alert_states (
    key              TEXT PRIMARY KEY,           -- "<source>:<subject>", e.g. disk:<host uuid>
    source           TEXT        NOT NULL,       -- the evaluator source that owns the key
    event_type       TEXT        NOT NULL,       -- notify event type the condition is delivered as
    level            TEXT        NOT NULL,       -- warning | critical (current)
    title            TEXT        NOT NULL DEFAULT '',
    body             TEXT        NOT NULL DEFAULT '',
    host_id          UUID        REFERENCES hosts(id) ON DELETE CASCADE,
    since            TIMESTAMPTZ NOT NULL DEFAULT now(), -- first seen at any non-ok level
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    absent_since     TIMESTAMPTZ,                -- source stopped reporting it; resolves after a grace period
    notified_level   TEXT        NOT NULL DEFAULT '', -- level of the last notification sent ('' = none yet)
    last_notified_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_alert_states_source ON alert_states (source);
