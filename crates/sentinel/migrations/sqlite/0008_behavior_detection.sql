-- Sentinel SQLite schema, migration 0008.
--
-- Periodic behavior detection keeps two bounded pieces of state:
--
--   * behavior_cooldowns: one row per (sensor, model, dedup key) tracking the
--     last alert time so the same finding is not re-emitted during the
--     configured cooldown. Only rows whose alert was handed to the writer
--     channel are recorded.
--   * behavior_seen: one row per (sensor, kind, seen key) for new-host and
--     new-service discovery. first_seen_at is when the key was first observed
--     by the engine; observed_count is the latest observation count.
--
-- Timestamps are Unix epoch seconds (INTEGER) for simple comparisons and
-- cleanup; both tables are pruned periodically (cooldowns after 30 days,
-- seen keys after 180 days).

CREATE TABLE behavior_cooldowns (
    sensor_id      TEXT NOT NULL,
    model          TEXT NOT NULL,
    dedup_key      TEXT NOT NULL,
    first_alert_at INTEGER NOT NULL,
    last_alert_at  INTEGER NOT NULL,
    alert_count    INTEGER NOT NULL DEFAULT 1,
    last_score     REAL NOT NULL,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (sensor_id, model, dedup_key)
);

CREATE INDEX idx_behavior_cooldowns_last_alert_at
    ON behavior_cooldowns (last_alert_at);

CREATE TABLE behavior_seen (
    sensor_id      TEXT NOT NULL,
    kind           TEXT NOT NULL,
    seen_key       TEXT NOT NULL,
    first_seen_at  INTEGER NOT NULL,
    last_seen_at   INTEGER NOT NULL,
    observed_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (sensor_id, kind, seen_key)
);

CREATE INDEX idx_behavior_seen_last_seen_at
    ON behavior_seen (last_seen_at);
