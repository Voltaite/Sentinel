//! ClickHouse queries and writes for the host-compromise judgement task.

use std::collections::HashSet;
use std::future::Future;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use clickhouse::Row;
use serde::{Deserialize, Serialize};

use crate::api::clickhouse_execution_secs;
use crate::store::ClickHouseStore;

use super::{CANDIDATE_LIMIT, FLOW_MARGIN};

/// A candidate alert joined with its established/closed flow.
#[derive(Debug, Clone, Row, Deserialize)]
pub(super) struct CandidateRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(super) ts: DateTime<Utc>,
    pub(super) sensor_id: String,
    pub(super) alert_id: u64,
    pub(super) flow_id: u64,
    pub(super) flow_state: String,
    pub(super) src_asset: String,
    pub(super) dst_asset: String,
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
}

impl From<CandidateRow> for HitRow {
    fn from(row: CandidateRow) -> Self {
        Self {
            ts: row.ts,
            sensor_id: row.sensor_id,
            alert_id: row.alert_id,
            flow_id: row.flow_id,
            flow_state: row.flow_state,
            src_asset: row.src_asset,
            dst_asset: row.dst_asset,
        }
    }
}

#[derive(Debug, Row, Deserialize)]
struct MaxHitRow {
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    max_ts: DateTime<Utc>,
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

/// Highest `ts` already persisted, or `None` when the table is empty.
///
/// Uses `count()` alongside `max(ts)` because ClickHouse returns the epoch for
/// an empty `max()` instead of NULL. Errors (including a missing table) are
/// returned so the caller skips the round without advancing its cursor.
pub(super) async fn max_hit_ts(store: &ClickHouseStore) -> Result<Option<DateTime<Utc>>> {
    let sql = format!(
        "SELECT count() AS count, max(ts) AS max_ts FROM compromised_alerts{}",
        settings_clause(store, 1)
    );
    let row = timed(store, "read max compromised ts", async {
        store.client().query(&sql).fetch_one::<MaxHitRow>().await
    })
    .await?;
    Ok((row.count > 0).then_some(row.max_ts))
}

/// Alert ids already persisted inside one chunk `[from, to)`.
async fn load_existing_ids(
    store: &ClickHouseStore,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<HashSet<String>> {
    // Existing rows in a day-sized chunk are not bounded by the candidate cap,
    // so this read intentionally leaves `max_result_rows` unlimited (0).
    let sql = format!(
        "SELECT toString(alert_id) AS alert_id FROM compromised_alerts \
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
    let rows = timed(store, "read existing compromised alerts", async {
        query.fetch_all::<AlertIdRow>().await
    })
    .await?;
    Ok(rows.into_iter().map(|row| row.alert_id).collect())
}

/// Candidate alerts for one chunk `[from, to)`, ordered by `(ts, alert_id)`
/// and optionally keyset-paged after `after = (ts, alert_id)`.
async fn find_candidates(
    store: &ClickHouseStore,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    after: Option<(DateTime<Utc>, u64)>,
) -> Result<Vec<CandidateRow>> {
    let flow_to = to + FLOW_MARGIN;
    let mut sql = String::from(
        "SELECT a.ts AS ts, a.sensor_id AS sensor_id, a.alert_id AS alert_id, \
         a.flow_id AS flow_id, f.flow_state AS flow_state, a.src_asset AS src_asset, \
         a.dst_asset AS dst_asset \
         FROM alerts AS a \
         INNER JOIN ( \
             SELECT fl.sensor_id AS sensor_id, fl.flow_id AS flow_id, \
                    any(fl.flow_state) AS flow_state \
             FROM flows AS fl \
             WHERE fl.sensor_id = ? \
               AND fl.ts >= fromUnixTimestamp64Micro(?, 'UTC') \
               AND fl.ts < fromUnixTimestamp64Micro(?, 'UTC') \
               AND fl.flow_id != 0 \
               AND fl.flow_state IN ('established', 'closed') \
             GROUP BY fl.sensor_id, fl.flow_id \
         ) AS f ON a.sensor_id = f.sensor_id AND a.flow_id = f.flow_id \
         WHERE a.sensor_id = ? \
           AND a.ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND a.ts < fromUnixTimestamp64Micro(?, 'UTC') \
           AND a.flow_id != 0 \
           AND (a.src_asset != '' OR a.dst_asset != '')",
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
        .bind(flow_to.timestamp_micros())
        .bind(sensor_id)
        .bind(from.timestamp_micros())
        .bind(to.timestamp_micros());
    if let Some((ts, alert_id)) = after {
        let micros = ts.timestamp_micros();
        query = query.bind(micros).bind(micros).bind(alert_id);
    }
    query = query.bind(CANDIDATE_LIMIT as u64);

    timed(store, "find compromised candidates", async {
        query.fetch_all::<CandidateRow>().await
    })
    .await
}

/// Insert new hit rows in one batch.
async fn insert_hits(store: &ClickHouseStore, rows: &[HitRow]) -> Result<()> {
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

/// Judge and persist one chunk `[from, to)`. Returns the number of rows newly
/// written (existing ids are skipped, so reruns write nothing).
pub(super) async fn scan_and_write_range(
    store: &ClickHouseStore,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<usize> {
    if from >= to {
        return Ok(0);
    }
    let mut existing = load_existing_ids(store, sensor_id, from, to).await?;
    let mut after: Option<(DateTime<Utc>, u64)> = None;
    let mut inserted = 0usize;
    loop {
        let candidates = find_candidates(store, sensor_id, from, to, after).await?;
        if candidates.is_empty() {
            break;
        }
        let full_page = candidates.len() >= CANDIDATE_LIMIT;
        let last = candidates
            .last()
            .map(|row| (row.ts, row.alert_id))
            .expect("candidates is not empty");
        let mut new_rows: Vec<HitRow> = Vec::new();
        for row in candidates {
            let alert_id_text = row.alert_id.to_string();
            if existing.insert(alert_id_text) {
                new_rows.push(HitRow::from(row));
            }
        }
        inserted += new_rows.len();
        insert_hits(store, &new_rows).await?;
        if !full_page {
            break;
        }
        after = Some(last);
    }
    Ok(inserted)
}
