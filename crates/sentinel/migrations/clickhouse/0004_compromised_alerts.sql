-- Migration 0004: persisted host-compromise judgements.
--
-- One row per alert whose linked flow (same sensor_id and flow_id) has an
-- `established` or `closed` record. The dedup key is (sensor_id, ts, alert_id)
-- and ReplacingMergeTree(detected_at) keeps the newest write. Queries use
-- uniqExact/sets, so they do not depend on background merges.
--
-- Statements are split on semicolons, so this file must not contain one inside
-- a statement, string or comment.

CREATE TABLE IF NOT EXISTS {{database}}.compromised_alerts (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    alert_id UInt64,
    flow_id UInt64,
    flow_state LowCardinality(String),
    src_asset String,
    dst_asset String,
    detected_at DateTime64(3, 'UTC') DEFAULT now64(3),
    INDEX idx_alert alert_id TYPE bloom_filter GRANULARITY 4
)
ENGINE = ReplacingMergeTree(detected_at)
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, alert_id)
TTL ts + INTERVAL 180 DAY DELETE;
