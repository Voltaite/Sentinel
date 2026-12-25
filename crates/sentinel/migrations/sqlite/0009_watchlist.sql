-- Sentinel SQLite schema, migration 0009.
--
-- Watchlist targets and groups. Targets are keyed by the canonical
-- (target_type, value) pair so the same address/CIDR/port/domain is recorded
-- at most once. Deleting a group keeps its targets and clears their group_id.

CREATE TABLE watchlist_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE watchlist_targets (
    id          TEXT PRIMARY KEY,
    target_type TEXT NOT NULL CHECK (target_type IN ('ip', 'cidr', 'port', 'domain')),
    value       TEXT NOT NULL,
    name        TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    group_id    TEXT REFERENCES watchlist_groups (id) ON DELETE SET NULL,
    tags        TEXT NOT NULL DEFAULT '[]',
    priority    TEXT NOT NULL DEFAULT 'normal'
                CHECK (priority IN ('low', 'normal', 'high', 'critical')),
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by  TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (target_type, value)
);

CREATE INDEX idx_watchlist_targets_group ON watchlist_targets (group_id);
CREATE INDEX idx_watchlist_targets_updated
    ON watchlist_targets (updated_at DESC, id DESC);
