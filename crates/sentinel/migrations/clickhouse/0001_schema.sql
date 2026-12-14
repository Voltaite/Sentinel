-- Sentinel ClickHouse schema, migration 0001 (PLAN.md §7.1 and appendix A).
--
-- `{{database}}` is replaced by the migration runner with
-- `storage.clickhouse.database` before the statement is sent, and the rest of each
-- statement is applied verbatim. Statements are split on semicolons, so this
-- file must not contain one inside a statement, string or comment.
--
-- `alerts`, `flows_1m` and `pcap` are copied from PLAN.md appendix A. The
-- remaining seven tables follow §7.1 but have no DDL in the plan, so their
-- columns are inferred from the §7.1 table description plus the common column
-- list, each one is marked "inferred" below.

CREATE DATABASE IF NOT EXISTS {{database}};

-- PLAN.md appendix A ---------------------------------------------------------

CREATE TABLE IF NOT EXISTS {{database}}.alerts (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    alert_id UInt64,
    flow_id UInt64,
    community_id String,
    src_ip IPv6,
    src_port UInt16,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    signature_id UInt32,
    signature String,
    category LowCardinality(String),
    severity UInt8,
    action LowCardinality(String),
    event_type LowCardinality(String),
    attack_target LowCardinality(String),
    tags Array(String),
    cve Array(String),
    confidence LowCardinality(String),
    signature_severity LowCardinality(String),
    mitre_tactic_id LowCardinality(String),
    mitre_tactic_name LowCardinality(String),
    mitre_technique_id LowCardinality(String),
    mitre_technique_name LowCardinality(String),
    rule_source LowCardinality(String),
    rule_direction LowCardinality(String),
    src_asset String,
    dst_asset String,
    asset_group LowCardinality(String),
    src_country LowCardinality(String),
    src_asn UInt32,
    src_org String,
    dst_country LowCardinality(String),
    dst_asn UInt32,
    dst_org String,
    pcap_ref String,
    raw String CODEC(ZSTD(3)),
    INDEX idx_sig signature_id TYPE bloom_filter GRANULARITY 4,
    INDEX idx_src src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst dest_ip TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts)
TTL ts + INTERVAL 180 DAY DELETE;

-- Appendix A's flows_1m keeps proto/app_proto outside the sorting key, which
-- ClickHouse 26.8 rejects for AggregatingMergeTree (BAD_ARGUMENTS: the values
-- would be arbitrary after merges). Both columns are appended to ORDER BY
-- below, and every other line matches the appendix.
CREATE TABLE IF NOT EXISTS {{database}}.flows_1m (
    minute DateTime('UTC'),
    sensor_id LowCardinality(String),
    src_ip IPv6,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    flows AggregateFunction(count),
    bytes AggregateFunction(sum, UInt64),
    packets AggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree
PARTITION BY toDate(minute)
ORDER BY (sensor_id, minute, src_ip, dest_ip, dest_port, proto, app_proto)
TTL minute + INTERVAL 90 DAY DELETE;

CREATE TABLE IF NOT EXISTS {{database}}.pcap (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    flow_id UInt64,
    signature_id UInt32,
    path String,
    size UInt64,
    sha256 FixedString(64),
    first_pkt_ts DateTime64(6, 'UTC'),
    last_pkt_ts DateTime64(6, 'UTC'),
    packets UInt32,
    truncated UInt8
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, flow_id)
TTL ts + INTERVAL 90 DAY DELETE;

-- Inferred from PLAN.md §7.1: "flows | 原始流 | 14 天" plus the common
-- columns. FLOW events carry per-direction counters and timing, so those are
-- kept here while the 1-minute rollup lives in flows_1m.
CREATE TABLE IF NOT EXISTS {{database}}.flows (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    flow_id UInt64,
    community_id String,
    src_ip IPv6,
    src_port UInt16,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    flow_state LowCardinality(String),
    bytes_toserver UInt64,
    bytes_toclient UInt64,
    packets_toserver UInt64,
    packets_toclient UInt64,
    flow_start DateTime64(6, 'UTC'),
    flow_end DateTime64(6, 'UTC'),
    pcap_ref String,
    raw String CODEC(ZSTD(3)),
    INDEX idx_src src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst dest_ip TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, flow_id)
TTL ts + INTERVAL 14 DAY DELETE;

-- Inferred from PLAN.md §7.1: "dns | DNS 查询/响应 | 90 天". Answers are kept
-- as the rdata strings from EVE to stay engine-agnostic.
CREATE TABLE IF NOT EXISTS {{database}}.dns (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    flow_id UInt64,
    community_id String,
    src_ip IPv6,
    src_port UInt16,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    tx_id UInt16,
    query String,
    query_type LowCardinality(String),
    rcode LowCardinality(String),
    answers Array(String),
    authoritative UInt8,
    rtt_ms UInt32,
    pcap_ref String,
    raw String CODEC(ZSTD(3)),
    INDEX idx_src src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst dest_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_query query TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, query)
TTL ts + INTERVAL 90 DAY DELETE;

-- Inferred from PLAN.md §7.1: "tls | SNI、JA3/JA4、证书 | 90 天".
CREATE TABLE IF NOT EXISTS {{database}}.tls (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    flow_id UInt64,
    community_id String,
    src_ip IPv6,
    src_port UInt16,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    sni String,
    tls_version LowCardinality(String),
    ja3 String,
    ja3s String,
    ja4 String,
    fingerprint String,
    subject String,
    issuer String,
    not_before DateTime64(6, 'UTC'),
    not_after DateTime64(6, 'UTC'),
    subject_alt_names Array(String),
    pcap_ref String,
    raw String CODEC(ZSTD(3)),
    INDEX idx_src src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst dest_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_sni sni TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, sni)
TTL ts + INTERVAL 90 DAY DELETE;

-- Inferred from PLAN.md §7.1: "http | host、URI、method、UA | 90 天".
CREATE TABLE IF NOT EXISTS {{database}}.http (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    flow_id UInt64,
    community_id String,
    src_ip IPv6,
    src_port UInt16,
    dest_ip IPv6,
    dest_port UInt16,
    proto LowCardinality(String),
    app_proto LowCardinality(String),
    hostname String,
    url String,
    uri String,
    method LowCardinality(String),
    user_agent String,
    status UInt16,
    referrer String,
    http_version LowCardinality(String),
    request_body_len UInt64,
    response_body_len UInt64,
    pcap_ref String,
    raw String CODEC(ZSTD(3)),
    INDEX idx_src src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst dest_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_host hostname TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, hostname)
TTL ts + INTERVAL 90 DAY DELETE;

-- Inferred from PLAN.md §7.1: "sensor_stats | pps、丢包、队列 | 7 天".
-- One row per stats interval per sensor.
CREATE TABLE IF NOT EXISTS {{database}}.sensor_stats (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    capture_kernel_packets UInt64,
    capture_kernel_drops UInt64,
    capture_kernel_ifdrops UInt64,
    decode_errors UInt64,
    stream_errors UInt64,
    eve_events UInt64,
    eve_lag_ms UInt32,
    insert_queue_depth UInt32,
    clickhouse_parts UInt32,
    raw String CODEC(ZSTD(3))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts)
TTL ts + INTERVAL 7 DAY DELETE;

-- Inferred from PLAN.md §7.1: "rule_updates | 规则版本和结果 | 180 天".
CREATE TABLE IF NOT EXISTS {{database}}.rule_updates (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    source LowCardinality(String),
    version String,
    action LowCardinality(String),
    status LowCardinality(String),
    rules_loaded UInt32,
    message String,
    raw String CODEC(ZSTD(3))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (sensor_id, ts, source)
TTL ts + INTERVAL 180 DAY DELETE;

-- Inferred from PLAN.md §7.1: "rule_sources | 规则源配置和许可 | 常驻".
-- ReplacingMergeTree keeps the latest snapshot per (sensor, source) and the
-- table has no TTL because it holds configuration rather than records.
CREATE TABLE IF NOT EXISTS {{database}}.rule_sources (
    ts DateTime64(6, 'UTC'),
    sensor_id LowCardinality(String),
    source LowCardinality(String),
    url String,
    license String,
    enabled UInt8,
    update_interval_hours UInt16,
    last_good_version String,
    last_good_at DateTime64(6, 'UTC'),
    raw String CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree(ts)
PARTITION BY toDate(ts)
ORDER BY (sensor_id, source);
