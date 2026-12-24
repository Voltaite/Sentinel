-- One-time backfill for the ET classification/severity fixes.
--
-- This is NOT an automatic ClickHouse migration: run it by hand on databases
-- that already contain alerts written by an older version. Both statements are
-- idempotent and synchronous (`mutations_sync = 1`): schedule a maintenance
-- window (or pause writes) and record the before/after counts while running.
--
-- In the source repository this file is
-- `deploy/clickhouse/backfill-et-classification.sql`; in a release package it
-- is `share/sentinel/clickhouse/backfill-et-classification.sql` and after
-- installation `/usr/share/sentinel/clickhouse/backfill-et-classification.sql`.
-- Target the Sentinel database explicitly with an interactive password prompt
-- (the password is not passed on the command line or in a URL):
--   clickhouse-client --ask-password --database <database> --user <user> \
--     --multiquery < <path-to>/backfill-et-classification.sql
--
-- Before checks (record the counts before running the ALTERs):
--
-- SELECT event_type, count() AS rows FROM alerts
--  WHERE signature LIKE 'ET REMOTE_ACCESS %'
--     OR arrayExists(t -> lower(t) = 'remoteaccesstool', tags)
--  GROUP BY event_type ORDER BY event_type;
--
-- SELECT signature LIKE 'ET INFO %' AS et_info, severity, count() AS rows
--  FROM alerts
--  WHERE signature LIKE 'ET INFO %'
--  GROUP BY et_info, severity ORDER BY severity;
--
-- Expected changes:
--   * Rows with `event_type = 'other'` whose signature starts with
--     `ET REMOTE_ACCESS ` or whose tags contain `RemoteAccessTool`
--     (case-insensitive) move to `event_type = 'remote_access'`.
--   * Rows with a signature starting with `ET INFO ` and `severity != 4`
--     move to `severity = 4`.
--   * All other rows keep their classification and severity.
--
-- After checks (both counts must be 0):
--
-- SELECT count() AS remaining_remote_access FROM alerts
--  WHERE event_type = 'other'
--    AND (signature LIKE 'ET REMOTE_ACCESS %'
--         OR arrayExists(t -> lower(t) = 'remoteaccesstool', tags));
--
-- SELECT count() AS remaining_et_info FROM alerts
--  WHERE signature LIKE 'ET INFO %' AND severity != 4;
--
-- Non-`other` rows are intentionally not rewritten; inspect any remaining
-- ET REMOTE_ACCESS/RemoteAccessTool rows with another classification before
-- deciding whether to fix them manually:
--
-- SELECT event_type, count() AS rows FROM alerts
--  WHERE (signature LIKE 'ET REMOTE_ACCESS %'
--         OR arrayExists(t -> lower(t) = 'remoteaccesstool', tags))
--    AND event_type != 'remote_access'
--  GROUP BY event_type ORDER BY event_type;

ALTER TABLE alerts
    UPDATE event_type = 'remote_access'
    WHERE event_type = 'other'
      AND (signature LIKE 'ET REMOTE_ACCESS %'
           OR arrayExists(t -> lower(t) = 'remoteaccesstool', tags))
    SETTINGS mutations_sync = 1;

ALTER TABLE alerts
    UPDATE severity = 4
    WHERE signature LIKE 'ET INFO %' AND severity != 4
    SETTINGS mutations_sync = 1;
