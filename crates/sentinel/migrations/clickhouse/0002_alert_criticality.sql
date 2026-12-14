-- Sentinel ClickHouse schema, migration 0002 (PLAN.md §6.5).
--
-- §6.5 says alert ingestion enriches `criticality` as well as the asset name
-- and group, but the `alerts` DDL in appendix A has no such column. Adding it
-- in a new file (instead of editing 0001) keeps databases created by earlier
-- releases upgradeable: 0001 is already recorded as applied there and is never
-- re-run, so only an ALTER can reach an existing table.
--
-- The column is a sibling of `asset_group`: it carries the criticality of the
-- asset the alert is about, and stays empty when neither side matched an
-- asset (the "unclassified" convention). `IF NOT EXISTS` keeps the statement
-- idempotent if an operator added the column by hand.

ALTER TABLE {{database}}.alerts
    ADD COLUMN IF NOT EXISTS criticality LowCardinality(String) AFTER asset_group;
