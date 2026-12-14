-- Sentinel SQLite schema, migration 0001 (PLAN.md §7.2).
--
-- PLAN.md §7.2 names the twelve tables and their purpose but leaves types,
-- keys and indexes open. The choices made here, consistently across all tables:
--
--   * Primary keys are TEXT UUIDs supplied by the application (the crate UUID
--     support), so ids are stable if rows are ever exported or merged. No
--     AUTOINCREMENT integer keys.
--   * Timestamps are TEXT in ISO 8601 UTC with milliseconds, e.g.
--     '2026-12-14T03:52:00.123Z'. This sorts lexicographically, matches the
--     EVE/API representation, and round-trips with sqlx's chrono support.
--   * Every mutable row has created_at and updated_at; append-only logs only
--     have created_at. updated_at is maintained by the application.
--   * Child rows use ON DELETE CASCADE; references to optional actors use
--     ON DELETE SET NULL so the history survives a user deletion.
--
-- Types are declared for documentation and for sqlx's column metadata; SQLite
-- itself is dynamically typed.

-- Users and credentials -----------------------------------------------------

CREATE TABLE users (
    id            TEXT PRIMARY KEY NOT NULL,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE sessions (
    id         TEXT PRIMARY KEY NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_sessions_user_id ON sessions (user_id);
CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL DEFAULT 'read',
    expires_at   TEXT,
    last_used_at TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_api_tokens_user_id ON api_tokens (user_id);

-- Configuration history -----------------------------------------------------

CREATE TABLE config_versions (
    id         TEXT PRIMARY KEY NOT NULL,
    version    INTEGER NOT NULL UNIQUE,
    diff       TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('draft', 'applied', 'superseded', 'rejected')),
    actor_id   TEXT REFERENCES users (id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_config_versions_created_at ON config_versions (created_at);

-- Assets --------------------------------------------------------------------

CREATE TABLE assets (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL UNIQUE,
    asset_type  TEXT NOT NULL
                CHECK (asset_type IN ('host', 'network', 'service', 'application', 'other')),
    asset_group TEXT,
    owner       TEXT,
    criticality TEXT NOT NULL DEFAULT 'medium'
                CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    tags        TEXT NOT NULL DEFAULT '[]',
    description TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE asset_networks (
    id         TEXT PRIMARY KEY NOT NULL,
    asset_id   TEXT NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    cidr       TEXT NOT NULL UNIQUE,
    note       TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_asset_networks_asset_id ON asset_networks (asset_id);

-- Alert triage --------------------------------------------------------------

CREATE TABLE alert_state (
    id          TEXT PRIMARY KEY NOT NULL,
    alert_id    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    assignee_id TEXT REFERENCES users (id) ON DELETE SET NULL,
    note        TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE UNIQUE INDEX idx_alert_state_alert_id ON alert_state (alert_id);
CREATE INDEX idx_alert_state_status ON alert_state (status);

CREATE TABLE suppressions (
    id          TEXT PRIMARY KEY NOT NULL,
    match_type  TEXT NOT NULL
                CHECK (match_type IN ('category', 'tag', 'mitre_tactic', 'signature')),
    match_value TEXT NOT NULL,
    reason      TEXT,
    expires_at  TEXT,
    created_by  TEXT REFERENCES users (id) ON DELETE SET NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (match_type, match_value)
);

CREATE INDEX idx_suppressions_expires_at ON suppressions (expires_at);

-- Event type mapping (PLAN.md appendix B) ------------------------------------
-- match_type values mirror the three match kinds in PLAN.md appendix B:
--   category     -> EVE alert.category (ET SCAN, ET MALWARE, ...)
--   tag          -> EVE alert.metadata.tag
--   mitre_tactic -> MITRE tactic id or name
-- The lowest priority value that matches wins.

CREATE TABLE event_type_map (
    id          TEXT PRIMARY KEY NOT NULL,
    match_type  TEXT NOT NULL
                CHECK (match_type IN ('category', 'tag', 'mitre_tactic')),
    match_value TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 100,
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Lookup order is priority ASC (lowest wins) within a match_type/value pair;
-- the unique index guarantees one mapping per source value.
CREATE UNIQUE INDEX idx_event_type_map_match ON event_type_map (match_type, match_value);

-- Rule sources --------------------------------------------------------------

CREATE TABLE rule_sources (
    id                    TEXT PRIMARY KEY NOT NULL,
    name                  TEXT NOT NULL UNIQUE,
    url                   TEXT NOT NULL UNIQUE,
    license               TEXT,
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    update_interval_hours INTEGER NOT NULL DEFAULT 24 CHECK (update_interval_hours > 0),
    last_good_version     TEXT,
    last_good_at          TEXT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Audit log (append-only) ---------------------------------------------------

CREATE TABLE audit_log (
    id          TEXT PRIMARY KEY NOT NULL,
    actor_id    TEXT REFERENCES users (id) ON DELETE SET NULL,
    action      TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id   TEXT,
    before_value TEXT,
    after_value  TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_audit_log_created_at ON audit_log (created_at);
CREATE INDEX idx_audit_log_object ON audit_log (object_type, object_id);

-- GeoIP databases -----------------------------------------------------------

CREATE TABLE geoip_files (
    id         TEXT PRIMARY KEY NOT NULL,
    path       TEXT NOT NULL UNIQUE,
    source     TEXT,
    version    TEXT,
    build_date TEXT,
    sha256     TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_geoip_files_sha256 ON geoip_files (sha256);
