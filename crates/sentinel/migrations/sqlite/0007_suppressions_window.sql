-- Sentinel SQLite schema, migration 0007.
--
-- Alert suppressions grow beyond the four alert-metadata match kinds to cover
-- network indicators and domains (`src_ip`, `dst_ip`, `cidr`, `port`,
-- `domain`) and gain an optional local-time window:
--
--   * weekday_mask: 7 bits, bit 0 = Monday .. bit 6 = Sunday; `127` (the
--     default) selects every day. Existing rows keep that default, so they
--     behave exactly as before.
--   * start_minute / end_minute: minutes since local midnight (0..1439),
--     both NULL for "all day". Both columns are set or both are NULL; a
--     start greater than end spans midnight. Weekday ownership for the
--     after-midnight tail is the weekday on which the window started.
--
-- SQLite cannot alter a CHECK constraint in place, so the table is rebuilt
-- and existing rows are copied with the all-day/all-week defaults. Nothing
-- references `suppressions`, and `created_by` still points at `users` with
-- ON DELETE SET NULL. The UNIQUE (match_type, match_value) key is kept: the
-- same normalized value cannot be suppressed twice with a different window;
-- delete the old rule first.
--
-- Apply this migration inside a transaction (sqlx migrations do): SQLite DDL
-- is transactional, so a failure or explicit ROLLBACK restores the old table
-- and its rows. Do not run these statements individually outside a
-- transaction; a crash between DROP and RENAME would lose the table.
--
-- Version 0005 is reserved for the upstream `signature_labels` migration;
-- sqlx orders migrations by version and accepts the gap until the branches
-- are merged.

CREATE TABLE suppressions_new (
    id           TEXT PRIMARY KEY NOT NULL,
    match_type   TEXT NOT NULL
                 CHECK (match_type IN (
                     'category', 'tag', 'mitre_tactic', 'signature',
                     'src_ip', 'dst_ip', 'cidr', 'port', 'domain'
                 )),
    match_value  TEXT NOT NULL,
    reason       TEXT,
    expires_at   TEXT,
    weekday_mask INTEGER NOT NULL DEFAULT 127
                 CHECK (weekday_mask BETWEEN 1 AND 127),
    start_minute INTEGER CHECK (start_minute BETWEEN 0 AND 1439),
    end_minute   INTEGER CHECK (end_minute BETWEEN 0 AND 1439),
    created_by   TEXT REFERENCES users (id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (match_type, match_value),
    CHECK (
        (start_minute IS NULL AND end_minute IS NULL)
        OR (start_minute IS NOT NULL AND end_minute IS NOT NULL)
    ),
    CHECK (
        start_minute IS NULL
        OR end_minute IS NULL
        OR start_minute <> end_minute
    )
);

INSERT INTO suppressions_new (
    id, match_type, match_value, reason, expires_at,
    weekday_mask, start_minute, end_minute,
    created_by, created_at, updated_at
)
SELECT
    id, match_type, match_value, reason, expires_at,
    127, NULL, NULL,
    created_by, created_at, updated_at
FROM suppressions;

DROP TABLE suppressions;
ALTER TABLE suppressions_new RENAME TO suppressions;

CREATE INDEX idx_suppressions_expires_at ON suppressions (expires_at);
