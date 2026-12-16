-- Sentinel SQLite schema, migration 0002 (PLAN.md §6.2, §6.3).
--
-- One row per Suricata signature id. The rule-management slice writes this
-- table after parsing a ruleset; the ingest path only reads it, to fill the
-- `rule_source` and `rule_direction` columns of `alerts`.
--
-- `direction` deliberately has no CHECK: the vocabulary is either the rule
-- header arrow (`->`, `<>`) or the `flow` keyword values (`to_server`,
-- `to_client`, `from_server`, ...) and the rule slice decides which spelling it
-- stores. Sentinel copies the text through to ClickHouse unchanged.
--
-- `rev` is nullable because not every rule carries `rev:` and a SID may be
-- seen in a file that failed to parse; a missing revision is not a conflict.
-- `updated_at` is maintained by the writer (`rule_meta::upsert_many`), not by a
-- trigger, so a bulk update can set it once.

CREATE TABLE rule_sids (
    signature_id INTEGER PRIMARY KEY NOT NULL,
    rev          INTEGER,
    source       TEXT NOT NULL,
    direction    TEXT NOT NULL,
    signature    TEXT,
    updated_at   TEXT NOT NULL
);

CREATE INDEX idx_rule_sids_source ON rule_sids (source);
