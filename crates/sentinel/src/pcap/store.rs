//! `pcap` table rows and the index the extractor talks to.
//!
//! [`ClickHousePcapIndex`] is the production implementation; the trait exists
//! so extraction and retention can be unit-tested without a ClickHouse server
//! and so the worker never touches SQL directly.
//!
//! One `pcap` row describes one alert's view of an extracted capture. The
//! schema has no `alert_id` column, so two alerts for the same flow produce
//! two rows that share `path` but differ in `ts`/`signature_id`. Before
//! inserting, the index checks for an identical `(sensor, ts, flow, signature,
//! path)` row, which makes a retried alert idempotent.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::store::ClickHouseStore;

/// Boxed future used by [`PcapIndex`] (same shape as the writer's sink).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One row of the `pcap` table.
#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub struct PcapRow {
    /// Event time of the alert that triggered this row.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor that captured the traffic.
    pub sensor_id: String,
    /// Suricata flow id.
    pub flow_id: u64,
    /// Signature of the triggering alert.
    pub signature_id: u32,
    /// Absolute path of the extracted `.pcap.zst`.
    pub path: String,
    /// Size of the compressed file on disk.
    pub size: u64,
    /// SHA-256 of the compressed file, lower-case hex.
    pub sha256: String,
    /// Timestamp of the first packet in the file.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub first_pkt_ts: DateTime<Utc>,
    /// Timestamp of the last packet in the file.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub last_pkt_ts: DateTime<Utc>,
    /// Packets written to the file.
    pub packets: u32,
    /// `1` when the per-flow byte cap stopped the extraction early.
    pub truncated: u8,
}

/// Result of recording one alert against a capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// A new row was inserted.
    Inserted,
    /// An identical row already existed (retried alert).
    Duplicate,
}

/// Read/write access to `pcap` rows.
pub trait PcapIndex: Send + Sync {
    /// Insert the row unless an identical one exists.
    fn record(&self, row: PcapRow) -> BoxFuture<'_, Result<RecordOutcome>>;
    /// Newest row for `path`, used when an existing file has to be described
    /// again without rewriting it.
    fn latest_for_path(&self, path: String) -> BoxFuture<'_, Result<Option<PcapRow>>>;
    /// Remove every row for `path` (retention deleted the file).
    fn delete_path(&self, path: String) -> BoxFuture<'_, Result<()>>;
}

/// ClickHouse-backed [`PcapIndex`].
pub struct ClickHousePcapIndex {
    store: Arc<ClickHouseStore>,
}

impl ClickHousePcapIndex {
    /// Build the index over an existing store.
    #[must_use]
    pub fn new(store: Arc<ClickHouseStore>) -> Self {
        Self { store }
    }
}

impl PcapIndex for ClickHousePcapIndex {
    fn record(&self, row: PcapRow) -> BoxFuture<'_, Result<RecordOutcome>> {
        Box::pin(async move {
            let client = self.store.client();
            if row_exists(client, &row).await? {
                return Ok(RecordOutcome::Duplicate);
            }
            // `sha256` is `FixedString(64)`; the row binary serializer only
            // accepts arrays up to 32 bytes, so bind it through
            // `toFixedString` instead of a derived insert.
            client
                .query(
                    "INSERT INTO pcap \
                     (ts, sensor_id, flow_id, signature_id, path, size, sha256, \
                      first_pkt_ts, last_pkt_ts, packets, truncated) \
                     VALUES (fromUnixTimestamp64Micro(?, 'UTC'), ?, ?, ?, ?, ?, \
                             toFixedString(?, 64), fromUnixTimestamp64Micro(?, 'UTC'), \
                             fromUnixTimestamp64Micro(?, 'UTC'), ?, ?)",
                )
                .bind(row.ts.timestamp_micros())
                .bind(row.sensor_id.as_str())
                .bind(row.flow_id)
                .bind(row.signature_id)
                .bind(row.path.as_str())
                .bind(row.size)
                .bind(row.sha256.as_str())
                .bind(row.first_pkt_ts.timestamp_micros())
                .bind(row.last_pkt_ts.timestamp_micros())
                .bind(row.packets)
                .bind(row.truncated)
                .execute()
                .await
                .context("cannot insert a row into pcap")?;
            Ok(RecordOutcome::Inserted)
        })
    }

    fn latest_for_path(&self, path: String) -> BoxFuture<'_, Result<Option<PcapRow>>> {
        Box::pin(async move {
            let rows = self
                .store
                .client()
                .query(
                    "SELECT ts, sensor_id, flow_id, signature_id, path, size, \
                     toString(sha256) AS sha256, \
                     first_pkt_ts, last_pkt_ts, packets, truncated \
                     FROM pcap WHERE path = ? ORDER BY ts DESC LIMIT 1",
                )
                .bind(path.as_str())
                .fetch_all::<PcapRow>()
                .await
                .context("cannot read pcap rows for a path")?;
            Ok(rows.into_iter().next())
        })
    }

    fn delete_path(&self, path: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.store
                .client()
                .query("DELETE FROM pcap WHERE path = ?")
                .bind(path.as_str())
                .execute()
                .await
                .context("cannot delete pcap rows for a path")
        })
    }
}

async fn row_exists(client: &clickhouse::Client, row: &PcapRow) -> Result<bool> {
    #[derive(clickhouse::Row, Deserialize)]
    struct CountRow {
        n: u64,
    }

    let count = client
        .query(
            "SELECT count() AS n FROM pcap \
             WHERE sensor_id = ? AND flow_id = ? AND signature_id = ? AND path = ? \
             AND ts = fromUnixTimestamp64Micro(?, 'UTC')",
        )
        .bind(row.sensor_id.as_str())
        .bind(row.flow_id)
        .bind(row.signature_id)
        .bind(row.path.as_str())
        .bind(row.ts.timestamp_micros())
        .fetch_one::<CountRow>()
        .await
        .context("cannot check pcap for an existing row")?;
    Ok(count.n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// In-memory index for tests: same duplicate rule as ClickHouse.
    #[derive(Default)]
    struct MemoryIndex {
        rows: Mutex<Vec<PcapRow>>,
    }

    impl PcapIndex for MemoryIndex {
        fn record(&self, row: PcapRow) -> BoxFuture<'_, Result<RecordOutcome>> {
            Box::pin(async move {
                let mut rows = self.rows.lock().unwrap();
                let duplicate = rows.iter().any(|existing| {
                    existing.sensor_id == row.sensor_id
                        && existing.ts == row.ts
                        && existing.flow_id == row.flow_id
                        && existing.signature_id == row.signature_id
                        && existing.path == row.path
                });
                if duplicate {
                    return Ok(RecordOutcome::Duplicate);
                }
                rows.push(row);
                Ok(RecordOutcome::Inserted)
            })
        }

        fn latest_for_path(&self, path: String) -> BoxFuture<'_, Result<Option<PcapRow>>> {
            Box::pin(async move {
                let rows = self.rows.lock().unwrap();
                Ok(rows
                    .iter()
                    .filter(|row| row.path == path)
                    .max_by_key(|row| row.ts)
                    .cloned())
            })
        }

        fn delete_path(&self, path: String) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                self.rows.lock().unwrap().retain(|row| row.path != path);
                Ok(())
            })
        }
    }

    fn row(signature: u32) -> PcapRow {
        let ts = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        PcapRow {
            ts,
            sensor_id: "sensor".to_owned(),
            flow_id: 7,
            signature_id: signature,
            path: "/flows/2024/01/01/7.pcap.zst".to_owned(),
            size: 10,
            sha256: "0".repeat(64),
            first_pkt_ts: ts,
            last_pkt_ts: ts,
            packets: 1,
            truncated: 0,
        }
    }

    #[tokio::test]
    async fn identical_rows_are_deduplicated_and_other_alerts_are_kept() {
        let index = MemoryIndex::default();
        assert_eq!(index.record(row(1)).await.unwrap(), RecordOutcome::Inserted);
        assert_eq!(
            index.record(row(1)).await.unwrap(),
            RecordOutcome::Duplicate
        );
        assert_eq!(index.record(row(2)).await.unwrap(), RecordOutcome::Inserted);
        assert_eq!(index.rows.lock().unwrap().len(), 2);
        assert_eq!(
            index
                .latest_for_path("/flows/2024/01/01/7.pcap.zst".to_owned())
                .await
                .unwrap()
                .map(|row| row.path),
            Some("/flows/2024/01/01/7.pcap.zst".to_owned())
        );
    }
}
