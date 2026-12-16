-- Sentinel SQLite schema, migration 0004 (PLAN.md §6.11, §7.2).
--
-- Configuration management: desired state lives in `settings_desired`,
-- secret values are kept out of SQLite (write-only secret store), and
-- `config_versions` gains the snapshot, result message and generated-file
-- hashes needed for apply, rollback and drift detection.
--
-- The new columns are nullable so rows written before this migration remain
-- valid. `status` keeps its existing CHECK vocabulary: an apply that fails is
-- recorded as `rejected`; a successful apply is `applied`; the previous
-- applied row becomes `superseded`.

ALTER TABLE config_versions ADD COLUMN config_toml TEXT;
ALTER TABLE config_versions ADD COLUMN secret_keys TEXT;
ALTER TABLE config_versions ADD COLUMN status_message TEXT;
ALTER TABLE config_versions ADD COLUMN files TEXT;
ALTER TABLE config_versions ADD COLUMN source_version INTEGER;

CREATE TABLE settings_desired (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    config_toml TEXT NOT NULL,
    secret_keys TEXT NOT NULL DEFAULT '[]',
    updated_by  TEXT REFERENCES users (id) ON DELETE SET NULL,
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
