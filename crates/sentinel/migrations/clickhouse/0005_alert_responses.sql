-- Sentinel ClickHouse schema, migration 0005.
--
-- Host-compromise judgements now require a high-risk content hit in the
-- alert's linked flow (response direction, or request direction when the flow
-- initiator is an asset). `compromised_alerts` keeps the judgement and gains
-- `evidence` (rule label, direction, protocol detail) plus `evidence_snippet`
-- (sanitized printable matched line, at most 512 bytes).
--
-- `alert_responses` stores the sanitized excerpt of the reassembled response
-- payload for every alert whose ring pcap yielded a response, including alerts
-- that did not hit a high-risk rule, so the alert detail payload endpoint can
-- show it. The dedup key is (sensor_id, ts, alert_id) and
-- ReplacingMergeTree(detected_at) keeps the newest write. TTL is 14 days from
-- the write time (detected_at), not the alert ts, so startup catch-up rows for
-- old alerts are not born expired. 14 days matches the ring and flow window.
--
-- Statements are split on semicolons, so this file must not contain one inside
-- a statement, string or comment.

ALTER TABLE {{database}}.compromised_alerts
    ADD COLUMN IF NOT EXISTS evidence LowCardinality(String) DEFAULT '';

ALTER TABLE {{database}}.compromised_alerts
    ADD COLUMN IF NOT EXISTS evidence_snippet String DEFAULT '';

CREATE TABLE IF NOT EXISTS {{database}}.alert_responses (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    alert_id UInt64,
    flow_id UInt64,
    http_status UInt16 DEFAULT 0,
    content_type String DEFAULT '',
    response_length UInt32 DEFAULT 0,
    excerpt String DEFAULT '',
    truncated UInt8 DEFAULT 0,
    detected_at DateTime64(3, 'UTC') DEFAULT now64(3),
    INDEX idx_alert alert_id TYPE bloom_filter GRANULARITY 4
)
ENGINE = ReplacingMergeTree(detected_at)
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, alert_id)
TTL toDateTime(detected_at) + INTERVAL 14 DAY DELETE;
