-- Sentinel ClickHouse schema, migration 0003 (PLAN.md §6.3 and §7.1).
--
-- `rule_sources` is a current-state snapshot, not a time series: one row per
-- `(sensor_id, source)` with the latest URL, license, switch and last good
-- version. History lives in `rule_updates`, which keeps every attempt for 180
-- days.
--
-- 0001 created the table with `PARTITION BY toDate(ts)`. A ReplacingMergeTree
-- only replaces rows inside one partition, so a snapshot taken on a new day
-- would never collapse the previous day's row and every reader would need a
-- date filter to avoid duplicates. The table is rebuilt without partitioning;
-- it was never written before the rule-management slice, so no history is
-- lost. Readers still use `FINAL` (or `argMax(ts)`) because replacement is
-- eventually consistent between merges.
--
-- `rule_updates` stays a plain MergeTree and is the historical record.

DROP TABLE IF EXISTS {{database}}.rule_sources;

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
ORDER BY (sensor_id, source);
