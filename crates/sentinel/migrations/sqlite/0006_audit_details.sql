-- Sentinel SQLite schema, migration 0006.
--
-- `audit_log` gains a nullable `details` column for small, structured,
-- non-secret context (for example the role/disabled values before and after
-- a user update). Values are JSON text written by the application with a
-- bounded length; rows written before this migration keep NULL.
--
-- Version 0005 is reserved for the upstream `signature_labels` migration;
-- sqlx orders migrations by version and accepts the gap until the branches
-- are merged.

ALTER TABLE audit_log ADD COLUMN details TEXT;
