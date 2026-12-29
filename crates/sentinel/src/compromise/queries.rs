//! ClickHouse queries and writes for the host-compromise judgement task.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use clickhouse::Row;
use serde::{Deserialize, Serialize};

use crate::api::clickhouse_execution_secs;
use crate::store::ClickHouseStore;

use super::{CANDIDATE_LIMIT, CATCHUP_PAGE_LIMIT};

/// A candidate alert in the scan window (or belonging to a ring file).
///
/// Only metadata and `JSONExtractString(raw, 'capture_file')` are loaded here;
/// the full `raw` column is fetched separately for the remaining new
/// candidates so already-processed alerts do not pull large raw payloads on
/// every rolling round.
#[derive(Debug, Clone, Row, Deserialize)]
pub(super) struct CandidateRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(super) ts: DateTime<Utc>,
    pub(super) sensor_id: String,
    pub(super) alert_id: u64,
    pub(super) flow_id: u64,
    pub(super) proto: String,
    pub(super) src_ip: String,
    pub(super) dest_ip: String,
    pub(super) src_asset: String,
    pub(super) dst_asset: String,
    pub(super) capture_file: String,
}

/// Already-processed alert ids in the two result tables, loaded separately so
/// a write that only reached one table can be completed by a later round.
#[derive(Debug, Default)]
pub(super) struct ExistingIds {
    /// Alert ids with a row in `compromised_alerts`.
    pub(super) hits: HashSet<String>,
    /// Alert ids with a row in `alert_responses`; only these skip an alert
    /// entirely.
    pub(super) responses: HashSet<String>,
}

/// One row written to `compromised_alerts`.
#[derive(Debug, Clone, Row, Serialize)]
pub(super) struct HitRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(super) ts: DateTime<Utc>,
    pub(super) sensor_id: String,
    pub(super) alert_id: u64,
    pub(super) flow_id: u64,
    pub(super) flow_state: String,
    pub(super) src_asset: String,
    pub(super) dst_asset: String,
    pub(super) evidence: String,
    pub(super) evidence_snippet: String,
}

/// One row written to `alert_responses`.
#[derive(Debug, Clone, Row, Serialize)]
pub(super) struct ResponseRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(super) ts: DateTime<Utc>,
    pub(super) sensor_id: String,
    pub(super) alert_id: u64,
    pub(super) flow_id: u64,
    pub(super) http_status: u16,
    pub(super) content_type: String,
    pub(super) response_length: u32,
    pub(super) excerpt: String,
    pub(super) truncated: u8,
}

/// Flow metadata used for direction fallback and `flow_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FlowMeta {
    pub(super) src_ip: String,
    pub(super) src_port: u16,
    pub(super) dest_ip: String,
    pub(super) dest_port: u16,
    pub(super) flow_state: String,
}

#[derive(Debug, Row, Deserialize)]
struct FlowMetaRow {
    flow_id: u64,
    flow_state: String,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
}

#[derive(Debug, Row, Deserialize)]
struct AlertIdRow {
    alert_id: String,
}

async fn timed<T, F>(store: &ClickHouseStore, label: &str, future: F) -> Result<T>
where
    F: Future<Output = Result<T, clickhouse::error::Error>>,
{
    match tokio::time::timeout(store.operation_timeout(), future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(anyhow!("ClickHouse {label} failed: {err}")),
        Err(_) => Err(anyhow!(
            "ClickHouse {label} timed out after {} ms",
            store.operation_timeout().as_millis()
        )),
    }
}

fn settings_clause(store: &ClickHouseStore, max_result_rows: u64) -> String {
    let timeout_ms = u64::try_from(store.operation_timeout().as_millis()).unwrap_or(u64::MAX);
    let secs = clickhouse_execution_secs(timeout_ms, timeout_ms);
    format!(
        " SETTINGS max_execution_time = {secs}, max_threads = 2, \
         max_result_rows = {max_result_rows}"
    )
}

/// Alert ids already present in `compromised_alerts` and `alert_responses`
/// inside `[from, to)`, loaded table by table.
pub(super) async fn load_existing_ids(
    store: &ClickHouseStore,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<ExistingIds> {
    let hits = load_existing_table(store, "compromised_alerts", sensor_id, from, to).await?;
    let responses = load_existing_table(store, "alert_responses", sensor_id, from, to).await?;
    Ok(ExistingIds { hits, responses })
}

async fn load_existing_table(
    store: &ClickHouseStore,
    table: &str,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<HashSet<String>> {
    // Existing rows in a chunk are not bounded by the candidate cap, so this
    // read intentionally leaves `max_result_rows` unlimited (0).
    let sql = format!(
        "SELECT toString(alert_id) AS alert_id FROM {table} \
         WHERE sensor_id = ? \
           AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND ts < fromUnixTimestamp64Micro(?, 'UTC'){}",
        settings_clause(store, 0)
    );
    let query = store
        .client()
        .query(&sql)
        .bind(sensor_id)
        .bind(from.timestamp_micros())
        .bind(to.timestamp_micros());
    let rows = timed(store, "read existing compromise rows", async {
        query.fetch_all::<AlertIdRow>().await
    })
    .await?;
    Ok(rows.into_iter().map(|row| row.alert_id).collect())
}

/// Candidate metadata columns; `a.raw` is intentionally not selected (only the
/// `capture_file` JSON path is extracted). Older ClickHouse versions return
/// an empty string for `JSONExtractString` on empty/invalid JSON instead of
/// failing the query; ClickHouse 26.8 was verified to behave this way.
const CANDIDATE_COLUMNS: &str = "a.ts AS ts, a.sensor_id AS sensor_id, \
    a.alert_id AS alert_id, a.flow_id AS flow_id, a.proto AS proto, \
    toString(a.src_ip) AS src_ip, toString(a.dest_ip) AS dest_ip, \
    a.src_asset AS src_asset, a.dst_asset AS dst_asset, \
    JSONExtractString(a.raw, 'capture_file') AS capture_file";

/// Candidate alerts for one chunk `[from, to)`, ordered by `(ts, alert_id)`
/// and optionally keyset-paged after `after = (ts, alert_id)`.
pub(super) async fn find_candidates(
    store: &ClickHouseStore,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    after: Option<(DateTime<Utc>, u64)>,
) -> Result<Vec<CandidateRow>> {
    let mut sql = format!(
        "SELECT {CANDIDATE_COLUMNS} \
         FROM alerts AS a \
         WHERE a.sensor_id = ? \
           AND a.ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND a.ts < fromUnixTimestamp64Micro(?, 'UTC') \
           AND a.flow_id != 0 \
           AND (a.src_asset != '' OR a.dst_asset != '') \
           AND JSONExtractString(a.raw, 'capture_file') != ''"
    );
    if after.is_some() {
        sql.push_str(
            " AND (a.ts > fromUnixTimestamp64Micro(?, 'UTC') \
               OR (a.ts = fromUnixTimestamp64Micro(?, 'UTC') AND a.alert_id > ?))",
        );
    }
    sql.push_str(" ORDER BY a.ts ASC, a.alert_id ASC LIMIT ?");
    let max_result_rows = u64::try_from(CANDIDATE_LIMIT).unwrap_or(u64::MAX) + 1;
    sql.push_str(&settings_clause(store, max_result_rows));

    let mut query = store
        .client()
        .query(&sql)
        .bind(sensor_id)
        .bind(from.timestamp_micros())
        .bind(to.timestamp_micros());
    if let Some((ts, alert_id)) = after {
        let micros = ts.timestamp_micros();
        query = query.bind(micros).bind(micros).bind(alert_id);
    }
    query = query.bind(CANDIDATE_LIMIT as u64);

    timed(store, "find compromise candidates", async {
        query.fetch_all::<CandidateRow>().await
    })
    .await
}

/// Candidate alerts whose raw `capture_file` names one of `paths`, used by
/// the startup catch-up over ring files that still exist.
pub(super) async fn find_candidates_for_paths(
    store: &ClickHouseStore,
    sensor_id: &str,
    paths: &[String],
    after: Option<(DateTime<Utc>, u64)>,
) -> Result<Vec<CandidateRow>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; paths.len()].join(", ");
    let mut sql = format!(
        "SELECT {CANDIDATE_COLUMNS} \
         FROM alerts AS a \
         WHERE a.sensor_id = ? \
           AND a.flow_id != 0 \
           AND (a.src_asset != '' OR a.dst_asset != '') \
           AND JSONExtractString(a.raw, 'capture_file') IN ({placeholders})"
    );
    if after.is_some() {
        sql.push_str(
            " AND (a.ts > fromUnixTimestamp64Micro(?, 'UTC') \
               OR (a.ts = fromUnixTimestamp64Micro(?, 'UTC') AND a.alert_id > ?))",
        );
    }
    sql.push_str(" ORDER BY a.ts ASC, a.alert_id ASC LIMIT ?");
    let max_result_rows = u64::try_from(CATCHUP_PAGE_LIMIT).unwrap_or(u64::MAX) + 1;
    sql.push_str(&settings_clause(store, max_result_rows));

    let mut query = store.client().query(&sql).bind(sensor_id);
    for path in paths {
        query = query.bind(path);
    }
    if let Some((ts, alert_id)) = after {
        let micros = ts.timestamp_micros();
        query = query.bind(micros).bind(micros).bind(alert_id);
    }
    query = query.bind(CATCHUP_PAGE_LIMIT as u64);

    timed(store, "find compromise candidates for ring files", async {
        query.fetch_all::<CandidateRow>().await
    })
    .await
}

#[derive(Debug, Row, Deserialize)]
struct AlertRawRow {
    alert_id: u64,
    raw: String,
}

/// Load the full `raw` column only for the alerts that still need processing,
/// in small batches keyed by `sensor_id` and `alert_id` inside `[from, to]`.
/// Used for the `flow` object; missing rows fall back to the `flows` table.
pub(super) async fn load_raws(
    store: &ClickHouseStore,
    sensor_id: &str,
    alert_ids: &[u64],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<HashMap<u64, String>> {
    let mut unique: Vec<u64> = alert_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut raws = HashMap::new();
    for chunk in unique.chunks(500) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT alert_id AS alert_id, raw AS raw \
             FROM alerts \
             WHERE sensor_id = ? \
               AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
               AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
               AND alert_id IN ({placeholders}){}",
            settings_clause(store, u64::try_from(chunk.len()).unwrap_or(u64::MAX) + 1)
        );
        let mut query = store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(from.timestamp_micros())
            .bind(to.timestamp_micros());
        for alert_id in chunk {
            query = query.bind(*alert_id);
        }
        let rows = timed(store, "load compromise alert raw payloads", async {
            query.fetch_all::<AlertRawRow>().await
        })
        .await?;
        for row in rows {
            raws.insert(row.alert_id, row.raw);
        }
    }
    Ok(raws)
}

/// Load latest flow metadata for `flow_ids` within `[from, to]`.
pub(super) async fn load_flow_meta(
    store: &ClickHouseStore,
    sensor_id: &str,
    flow_ids: &[u64],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<HashMap<u64, FlowMeta>> {
    let mut unique: Vec<u64> = flow_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut meta = HashMap::new();
    for chunk in unique.chunks(500) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT flow_id AS flow_id, argMax(flow_state, ts) AS flow_state, \
                    argMax(toString(src_ip), ts) AS src_ip, \
                    argMax(src_port, ts) AS src_port, \
                    argMax(toString(dest_ip), ts) AS dest_ip, \
                    argMax(dest_port, ts) AS dest_port \
             FROM flows \
             WHERE sensor_id = ? \
               AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
               AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
               AND flow_id IN ({placeholders}) \
             GROUP BY flow_id{}",
            settings_clause(store, 0)
        );
        let mut query = store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(from.timestamp_micros())
            .bind(to.timestamp_micros());
        for flow_id in chunk {
            query = query.bind(*flow_id);
        }
        let rows = timed(store, "read flow metadata", async {
            query.fetch_all::<FlowMetaRow>().await
        })
        .await?;
        for row in rows {
            meta.insert(
                row.flow_id,
                FlowMeta {
                    src_ip: row.src_ip,
                    src_port: row.src_port,
                    dest_ip: row.dest_ip,
                    dest_port: row.dest_port,
                    flow_state: row.flow_state,
                },
            );
        }
    }
    Ok(meta)
}

/// Insert new hit rows in one batch.
pub(super) async fn insert_hits(store: &ClickHouseStore, rows: &[HitRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    timed(store, "insert compromised alerts", async {
        let mut insert = store
            .client()
            .insert::<HitRow>("compromised_alerts")
            .await?;
        for row in rows {
            insert.write(row).await?;
        }
        insert.end().await
    })
    .await
}

/// Insert response rows in one batch.
pub(super) async fn insert_responses(store: &ClickHouseStore, rows: &[ResponseRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    timed(store, "insert alert responses", async {
        let mut insert = store
            .client()
            .insert::<ResponseRow>("alert_responses")
            .await?;
        for row in rows {
            insert.write(row).await?;
        }
        insert.end().await
    })
    .await
}
