-- Sentinel SQLite schema, migration 0003 (PLAN.md §6.10, §12.4 item 9).
--
-- `audit_log` had the actor, action, object and timestamp but no outcome or
-- origin. The authentication slice records successful and failed logins,
-- token operations and user administration, and the operator needs to see
-- whether an attempt succeeded and from which address it came.
--
-- Both columns are nullable so rows written before this migration keep
-- working; the application fills them for every new row.

ALTER TABLE audit_log ADD COLUMN result TEXT;
ALTER TABLE audit_log ADD COLUMN source_ip TEXT;
