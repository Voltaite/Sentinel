//! Resident ClickHouse writer.
//!
//! [`run`] owns the receiving end of the bounded channel filled by
//! [`crate::consumer`]. It batches rows per table and flushes when either
//! `storage.clickhouse.flush_interval_ms` elapsed or `flush_max_rows` rows are
//! buffered, whichever comes first (PLAN.md §7.1).
//!
//! Failure handling:
//!
//! - A failed flush writes the batch to the spool directory
//!   ([`crate::spool`]) instead of dropping it, marks ClickHouse unhealthy and
//!   keeps consuming.
//! - Every flush interval the writer pings ClickHouse; once it answers, spool
//!   files are replayed oldest first and removed only after the server accepted
//!   their rows.
//! - Alert replay is de-duplicated by `alerts.alert_id` (the hash is rebuilt
//!   from the EVE line, so it is stable). Other tables are plain inserts:
//!   a crash between an accepted insert and the spool removal can duplicate a
//!   `flows`/`dns`/`http`/`tls`/`sensor_stats` row, which those tables'
//!   queries tolerate. See the P2 report.
//!
//! There is no `unwrap` on this path: a closed channel ends the task cleanly
//! and a poisoned state is avoided by keeping mutable state local to the task.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use tokio::time::{Duration, interval};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, StatsRow, TableRow, TlsRow};
use crate::spool::{self, Spool};
use crate::store::ClickHouseStore;
use crate::telemetry::Telemetry;

/// How long a health ping may take before ClickHouse counts as down.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// Rows per table kept in memory; a spool file per failed flush.
#[derive(Default)]
struct Buffers {
    alerts: Vec<AlertRow>,
    flows: Vec<FlowRow>,
    dns: Vec<DnsRow>,
    http: Vec<HttpRow>,
    tls: Vec<TlsRow>,
    stats: Vec<StatsRow>,
}

impl Buffers {
    fn len(&self) -> usize {
        self.alerts.len()
            + self.flows.len()
            + self.dns.len()
            + self.http.len()
            + self.tls.len()
            + self.stats.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&mut self, row: TableRow) {
        match row {
            TableRow::Alert(row) => self.alerts.push(*row),
            TableRow::Flow(row) => self.flows.push(*row),
            TableRow::Dns(row) => self.dns.push(*row),
            TableRow::Http(row) => self.http.push(*row),
            TableRow::Tls(row) => self.tls.push(*row),
            TableRow::Stats(row) => self.stats.push(*row),
        }
    }

    fn from_rows(rows: Vec<TableRow>) -> Self {
        let mut buffers = Self::default();
        for row in rows {
            buffers.push(row);
        }
        buffers
    }

    /// Take every buffered row back out, for the spool.
    fn drain(&mut self) -> Vec<TableRow> {
        let mut rows = Vec::with_capacity(self.len());
        rows.extend(
            self.alerts
                .drain(..)
                .map(|row| TableRow::Alert(Box::new(row))),
        );
        rows.extend(
            self.flows
                .drain(..)
                .map(|row| TableRow::Flow(Box::new(row))),
        );
        rows.extend(self.dns.drain(..).map(|row| TableRow::Dns(Box::new(row))));
        rows.extend(self.http.drain(..).map(|row| TableRow::Http(Box::new(row))));
        rows.extend(self.tls.drain(..).map(|row| TableRow::Tls(Box::new(row))));
        rows.extend(
            self.stats
                .drain(..)
                .map(|row| TableRow::Stats(Box::new(row))),
        );
        rows
    }

    fn clear(&mut self) {
        self.alerts.clear();
        self.flows.clear();
        self.dns.clear();
        self.http.clear();
        self.tls.clear();
        self.stats.clear();
    }
}

/// One writer over the rows produced by the consumer.
pub struct Writer {
    store: Arc<ClickHouseStore>,
    spool: Spool,
    sensor_id: String,
    flush_max_rows: usize,
    flush_interval: Duration,
    telemetry: Arc<Telemetry>,
}

impl Writer {
    /// Build a writer from the configuration; the spool directory is created
    /// when the first batch has to be spooled.
    #[must_use]
    pub fn new(config: &Config, store: Arc<ClickHouseStore>, telemetry: Arc<Telemetry>) -> Self {
        Self {
            store,
            spool: Spool::new(config.storage.clickhouse.spool_dir.clone()),
            sensor_id: config.sensor.id.clone(),
            flush_max_rows: usize::try_from(config.storage.clickhouse.flush_max_rows)
                .unwrap_or(usize::MAX)
                .max(1),
            flush_interval: Duration::from_millis(
                config.storage.clickhouse.flush_interval_ms.max(1),
            ),
            telemetry,
        }
    }

    /// Consume rows until the channel closes, then flush what is left.
    ///
    /// A flush failure at shutdown spools the rows; the spool survives the
    /// process and is replayed by the next start.
    pub async fn run(mut self, mut receiver: mpsc::Receiver<TableRow>) {
        let mut buffers = Buffers::default();
        let mut healthy = true;
        let mut ticker = interval(self.flush_interval);

        loop {
            tokio::select! {
                maybe = receiver.recv() => {
                    match maybe {
                        Some(row) => {
                            self.telemetry.set_queue_depth(receiver.len() as u64);
                            buffers.push(row);
                            if buffers.len() >= self.flush_max_rows {
                                self.flush_or_spool(&mut buffers, &mut healthy).await;
                            }
                        }
                        None => break,
                    }
                }
                _ = ticker.tick() => {
                    self.telemetry.set_queue_depth(receiver.len() as u64);
                    self.housekeeping(&mut buffers, &mut healthy).await;
                }
            }
        }

        // The consumer is gone: try to drain the spool and flush the tail.
        self.housekeeping(&mut buffers, &mut healthy).await;
        if !buffers.is_empty() {
            self.flush_or_spool(&mut buffers, &mut healthy).await;
        }
        if self.spool.has_files() {
            warn!(
                target: "sentinel::writer",
                "stopping with spool files waiting in {}; they are replayed on the next start",
                self.spool.dir().display()
            );
        } else {
            debug!(target: "sentinel::writer", "writer stopped with an empty spool");
        }
    }

    /// Ping, replay the spool and flush the buffers when ClickHouse is up.
    async fn housekeeping(&mut self, buffers: &mut Buffers, healthy: &mut bool) {
        if !*healthy {
            match tokio::time::timeout(PING_TIMEOUT, self.store.ping()).await {
                Ok(Ok(())) => {
                    *healthy = true;
                    self.telemetry.set_clickhouse_healthy(true);
                    info!(
                        target: "sentinel::writer",
                        "ClickHouse answers again; replaying the spool"
                    );
                }
                Ok(Err(err)) => {
                    debug!(target: "sentinel::writer", "ClickHouse still down: {err:#}");
                }
                Err(_) => {
                    debug!(target: "sentinel::writer", "ClickHouse ping timed out");
                }
            }
        }

        if *healthy && self.spool.has_files() {
            *healthy = self.replay_spool().await;
        }

        if buffers.is_empty() {
            return;
        }
        if *healthy {
            self.flush_or_spool(buffers, healthy).await;
        } else {
            self.spool_buffers(buffers);
        }
    }

    /// Flush the buffers; on a write error spool them and mark ClickHouse
    /// unhealthy.
    async fn flush_or_spool(&mut self, buffers: &mut Buffers, healthy: &mut bool) {
        if buffers.is_empty() {
            return;
        }
        match self.flush(buffers).await {
            Ok(()) => {
                buffers.clear();
                if !*healthy {
                    *healthy = true;
                    self.telemetry.set_clickhouse_healthy(true);
                }
            }
            Err(err) => {
                warn!(
                    target: "sentinel::writer",
                    "ClickHouse write failed ({err:#}); spooling {} rows",
                    buffers.len()
                );
                *healthy = false;
                self.telemetry.set_clickhouse_healthy(false);
                self.spool_buffers(buffers);
            }
        }
    }

    /// Write the buffered rows; alerts are de-duplicated first so a replayed
    /// batch cannot double-insert alerts.
    async fn flush(&self, buffers: &mut Buffers) -> Result<()> {
        let client = self.store.client();
        insert_alerts(client, &mut buffers.alerts).await?;
        insert_rows(client, "flows", &mut buffers.flows).await?;
        insert_rows(client, "dns", &mut buffers.dns).await?;
        insert_rows(client, "http", &mut buffers.http).await?;
        insert_rows(client, "tls", &mut buffers.tls).await?;
        insert_rows(client, "sensor_stats", &mut buffers.stats).await?;
        self.telemetry.set_clickhouse_healthy(true);
        Ok(())
    }

    fn spool_buffers(&mut self, buffers: &mut Buffers) {
        if buffers.is_empty() {
            return;
        }
        let rows = buffers.drain();
        match self.spool.write_batch(&rows) {
            Ok(path) => {
                self.telemetry.record_spooled_batch();
                info!(
                    target: "sentinel::writer",
                    "spooled {} rows to {}",
                    rows.len(),
                    path.display()
                );
            }
            Err(err) => {
                warn!(
                    target: "sentinel::writer",
                    "cannot spool {} rows, they are lost: {err:#}",
                    rows.len()
                );
            }
        }
    }

    /// Replay every spool file, oldest first. Returns `false` when ClickHouse
    /// stopped accepting rows; the file that failed stays on disk.
    async fn replay_spool(&mut self) -> bool {
        let files = match self.spool.list() {
            Ok(files) => files,
            Err(err) => {
                warn!(
                    target: "sentinel::writer",
                    "cannot list the spool directory {}: {err}",
                    self.spool.dir().display()
                );
                return true;
            }
        };

        for path in files {
            let (_, entries) = match self.spool.read(&path) {
                Ok(read) => read,
                Err(err) => {
                    warn!(
                        target: "sentinel::writer",
                        "cannot read the spool file {}, leaving it in place: {err:#}",
                        path.display()
                    );
                    continue;
                }
            };
            let (rows, errors) = spool::rows_from_entries(&entries, &self.sensor_id);
            if errors > 0 {
                warn!(
                    target: "sentinel::writer",
                    "skipped {errors} unparsable entries in {}",
                    path.display()
                );
            }
            if rows.is_empty() {
                // Everything was unparsable: keep the file so an operator can
                // inspect it, and move on to the next one.
                continue;
            }

            let mut buffers = Buffers::from_rows(rows);
            if let Err(err) = self.flush(&mut buffers).await {
                warn!(
                    target: "sentinel::writer",
                    "replay of {} failed ({err:#}); stopping the replay",
                    path.display()
                );
                self.telemetry.set_clickhouse_healthy(false);
                return false;
            }
            if let Err(err) = self.spool.remove(&path) {
                warn!(
                    target: "sentinel::writer",
                    "rows from {} were accepted but the file cannot be removed: {err:#}",
                    path.display()
                );
            }
            self.telemetry.record_replayed_batch();
            info!(
                target: "sentinel::writer",
                "replayed the spool file {}",
                path.display()
            );
        }

        self.telemetry.set_clickhouse_healthy(true);
        true
    }
}

/// Insert alerts, skipping ids that already exist. `rows` is cleared on
/// success; on failure it is left intact so the caller can spool it.
async fn insert_alerts(client: &clickhouse::Client, rows: &mut Vec<AlertRow>) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }

    let ids: Vec<u64> = rows.iter().map(|row| row.alert_id).collect();
    let query = format!(
        "SELECT alert_id FROM alerts WHERE alert_id IN ({})",
        ids.iter()
            .map(u64::to_string)
            .collect::<Vec<String>>()
            .join(",")
    );
    let existing: HashSet<u64> = client
        .query(&query)
        .fetch_all::<AlertId>()
        .await
        .context("cannot check alerts.alert_id for duplicates")?
        .into_iter()
        .map(|row| row.alert_id)
        .collect();

    let before = rows.len();
    if !existing.is_empty() {
        rows.retain(|row| !existing.contains(&row.alert_id));
        debug!(
            target: "sentinel::writer",
            "skipped {} alerts that were already stored",
            before - rows.len()
        );
    }
    if rows.is_empty() {
        return Ok(());
    }

    insert(client, "alerts", rows.iter()).await?;
    rows.clear();
    Ok(())
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct AlertId {
    alert_id: u64,
}

/// Insert one table's rows and clear the vector once ClickHouse accepted them.
async fn insert_rows<T>(client: &clickhouse::Client, table: &str, rows: &mut Vec<T>) -> Result<()>
where
    T: clickhouse::RowOwned + clickhouse::RowWrite,
{
    if rows.is_empty() {
        return Ok(());
    }
    insert(client, table, rows.iter()).await?;
    rows.clear();
    Ok(())
}

async fn insert<'a, T>(
    client: &clickhouse::Client,
    table: &str,
    rows: impl Iterator<Item = &'a T>,
) -> Result<()>
where
    T: clickhouse::RowOwned + clickhouse::RowWrite + 'a,
{
    let mut insert = client
        .insert::<T>(table)
        .await
        .with_context(|| format!("cannot start an INSERT into {table}"))?;
    let mut written = 0usize;
    for row in rows {
        insert
            .write(row)
            .await
            .with_context(|| format!("cannot write a row into {table}"))?;
        written += 1;
    }
    insert
        .end()
        .await
        .with_context(|| format!("cannot finish the INSERT into {table}"))?;
    debug!(target: "sentinel::writer", "wrote {written} rows into {table}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_eve::{Event, EventTypeMap};

    fn fixture_rows() -> Vec<TableRow> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let event = Event::parse_line(line).unwrap();
                crate::ingest::map_event(
                    &event,
                    "s",
                    sentinel_eve::classify(&event, &EventTypeMap::builtin()),
                    chrono::Duration::zero(),
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn buffers_round_trip_and_drain() {
        let rows = fixture_rows();
        let mut buffers = Buffers::from_rows(rows.clone());
        assert_eq!(buffers.len(), rows.len());
        assert_eq!(buffers.alerts.len(), rows.len());

        let drained = buffers.drain();
        assert_eq!(drained.len(), rows.len());
        assert_eq!(buffers.len(), 0);
        assert_eq!(buffers.alerts.len(), 0);
    }

    #[tokio::test]
    async fn a_zero_flush_max_rows_still_flushes() {
        let config = Config {
            storage: crate::config::StorageConfig {
                clickhouse: crate::config::ClickHouseConfig {
                    flush_max_rows: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Config::default()
        };
        let store = ClickHouseStore::connect(&crate::config::ClickHouseConfig::default())
            .await
            .unwrap();
        let telemetry = Arc::new(Telemetry::new(1));
        let writer = Writer::new(&config, Arc::new(store), telemetry);
        assert_eq!(writer.flush_max_rows, 1);
    }
}
