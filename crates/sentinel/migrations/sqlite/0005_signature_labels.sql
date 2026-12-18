-- Sentinel SQLite schema, migration 0005.
--
-- Alert signature Chinese labels (B-layer mapping). Rows are keyed by the
-- pair `(signature_id, signature)`: the same SID may appear with more than one
-- signature text across rule versions, and a label only applies when both the
-- SID and the exact original text match.
--
-- `source` records where a row came from: the embedded seed file, a manual
-- operator edit, or a file import. The API cache reloads this table every 15
-- seconds, so inserts, updates and deletes take effect without a restart.
--
-- `signature_label_meta` is a tiny key/value marker table. `seed_imported`
-- records that the embedded seed was already considered, so an operator who
-- clears `signature_labels` is not surprised by the seed being written back
-- on the next restart.

CREATE TABLE signature_labels (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    signature_id INTEGER NOT NULL,
    signature    TEXT NOT NULL,
    label_zh     TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT 'seed'
                 CHECK (source IN ('seed', 'manual', 'import')),
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (signature_id, signature)
);

CREATE INDEX idx_signature_labels_signature ON signature_labels (signature);

CREATE TABLE signature_label_meta (
    key        TEXT PRIMARY KEY NOT NULL,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
