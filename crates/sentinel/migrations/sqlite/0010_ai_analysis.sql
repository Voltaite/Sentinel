-- Sentinel SQLite schema, migration 0010.
--
-- Alert detail AI analysis conversation (decision assistance). Messages are
-- append-only per alert and ordered by `seq`; `kind` distinguishes the model
-- verdict from follow-up questions and answers. `context_json` stores the
-- redacted alert context snapshot sent with the request; `complete` marks
-- whether generation finished (0 for interrupted/failed partial output).

CREATE TABLE alert_ai_messages (
    id           TEXT PRIMARY KEY NOT NULL,
    alert_id     TEXT NOT NULL,
    seq          INTEGER NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('verdict', 'question', 'answer')),
    content      TEXT NOT NULL,
    context_json TEXT,
    model        TEXT,
    actor_id     TEXT REFERENCES users (id) ON DELETE SET NULL,
    complete     INTEGER NOT NULL DEFAULT 1 CHECK (complete IN (0, 1)),
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE UNIQUE INDEX idx_alert_ai_messages_seq ON alert_ai_messages (alert_id, seq);
