//! Behavioural tests for [`super::Writer`] with a fake sink.
//!
//! These tests never need ClickHouse: the writer talks to
//! [`super::BatchSink`], and the fake below can fail, hang or record rows on
//! demand. The one test that talks to a real server is marked `#[ignore]`.

use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sentinel_eve::{Event, EventTypeMap};
use tokio::time::Duration;

use chrono::Utc;

use super::*;
use crate::config::{ClickHouseConfig, StorageConfig};

#[derive(Default)]
struct FakeSink {
    alerts: Mutex<Vec<u64>>,
    rows: Mutex<usize>,
    fail: AtomicBool,
    hang: AtomicBool,
}

impl FakeSink {
    fn alert_ids(&self) -> Vec<u64> {
        self.alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn row_count(&self) -> usize {
        *self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl BatchSink for FakeSink {
    fn ping(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.fail.load(Ordering::Relaxed) {
                bail!("fake sink failure");
            }
            Ok(())
        })
    }

    fn insert<'a>(&'a self, batch: Batch<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if batch.is_empty() {
                return Ok(());
            }
            if self.hang.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            if self.fail.load(Ordering::Relaxed) {
                bail!("fake sink failure");
            }
            let count = match batch {
                Batch::AlertsLive(rows) | Batch::AlertsReplay { rows, .. } => {
                    if let Ok(mut guard) = self.alerts.lock() {
                        guard.extend(rows.iter().map(|row| row.alert_id));
                    }
                    rows.len()
                }
                Batch::Flows(rows) => rows.len(),
                Batch::Dns(rows) => rows.len(),
                Batch::Http(rows) => rows.len(),
                Batch::Tls(rows) => rows.len(),
                Batch::Stats(rows) => rows.len(),
            };
            if let Ok(mut guard) = self.rows.lock() {
                *guard += count;
            }
            Ok(())
        })
    }
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-writer-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(spool_dir: std::path::PathBuf) -> Config {
    Config {
        storage: StorageConfig {
            clickhouse: ClickHouseConfig {
                spool_dir,
                flush_interval_ms: 20,
                flush_max_rows: 1_000,
                ..ClickHouseConfig::default()
            },
            ..StorageConfig::default()
        },
        ..Config::default()
    }
}

fn fixture_rows(file: &str) -> Vec<TableRow> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/eve")
        .join(file);
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let event = Event::parse_line(line).ok()?;
            crate::ingest::map_event(
                &event,
                "s",
                sentinel_eve::classify(&event, &EventTypeMap::builtin()),
                chrono::Duration::zero(),
            )
        })
        .collect()
}

fn alert_rows() -> Vec<TableRow> {
    fixture_rows("alert.jsonl")
}

fn flow_rows() -> Vec<TableRow> {
    fixture_rows("flow.jsonl")
}

/// Fast retry timings so tests do not wait for the production backoff.
fn fast_retries<S: BatchSink>(writer: &mut Writer<S>) {
    writer.backoff = StdDuration::from_millis(10);
    writer.backoff_max = StdDuration::from_millis(50);
    writer.spool_backoff = StdDuration::from_millis(10);
    writer.operation_timeout = Duration::from_millis(200);
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn spawn_writer(
    writer: Writer<FakeSink>,
    capacity: usize,
) -> (
    mpsc::Sender<TableRow>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(capacity);
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(writer.run(rx, stop_rx));
    (tx, stop_tx, handle)
}

async fn stop(
    tx: mpsc::Sender<TableRow>,
    stop_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
) {
    let _ = stop_tx.send(true);
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("writer must stop within 5s")
        .expect("writer must not panic");
}

#[tokio::test]
async fn flushes_on_the_timer_without_reaching_flush_max_rows() {
    let dir = temp_dir("timer");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry.clone());
    writer.flush_interval = Duration::from_millis(20);
    writer.flush_max_rows = 1000;

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(3) {
        tx.send(row).await.unwrap();
    }
    wait_until(|| sink.alert_ids().len() == 3, "three alerts").await;
    assert_eq!(sink.alert_ids().len(), 3);
    assert_eq!(sink.row_count(), 3);

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn failed_flush_spools_then_replays_without_duplicate_alerts() {
    let dir = temp_dir("recovery");
    let sink = Arc::new(FakeSink::default());
    sink.fail.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry.clone());
    fast_retries(&mut writer);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(3) {
        tx.send(row).await.unwrap();
    }
    wait_until(|| telemetry.spooled_batches_total() >= 1, "spooled batch").await;
    assert_eq!(sink.alert_ids().len(), 0, "nothing reached the sink yet");

    sink.fail.store(false, Ordering::Relaxed);
    wait_until(|| sink.alert_ids().len() == 3, "replayed alerts").await;
    wait_until(
        || {
            !dir.read_dir().unwrap().any(|e| {
                e.ok()
                    .map(|e| e.path().extension().is_some_and(|ext| ext == "jsonl"))
                    .unwrap_or(false)
            })
        },
        "spool drained",
    )
    .await;

    let ids = sink.alert_ids();
    let unique: HashSet<u64> = ids.iter().copied().collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(unique.len(), 3, "alerts must not be duplicated");

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_failed_spool_write_keeps_rows_in_memory() {
    let parent = temp_dir("spool-failure");
    let spool_path = parent.join("spool");
    // A regular file where the spool directory should be makes every write
    // fail without touching the rest of the filesystem.
    std::fs::write(&spool_path, "not a directory").unwrap();

    let sink = Arc::new(FakeSink::default());
    sink.fail.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(spool_path.clone()), sink.clone(), telemetry.clone());
    fast_retries(&mut writer);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(2) {
        tx.send(row).await.unwrap();
    }
    wait_until(
        || telemetry.spool_write_failures_total() >= 1,
        "spool write failure",
    )
    .await;
    assert_eq!(sink.alert_ids().len(), 0);

    // Fix the path and let ClickHouse recover: the retained rows must still be
    // written rather than silently lost.
    std::fs::remove_file(&spool_path).unwrap();
    sink.fail.store(false, Ordering::Relaxed);
    wait_until(|| sink.alert_ids().len() == 2, "retained rows flushed").await;

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&parent).unwrap();
}

#[tokio::test]
async fn shutdown_spools_the_tail_even_when_the_sink_hangs() {
    let dir = temp_dir("shutdown");
    let sink = Arc::new(FakeSink::default());
    sink.hang.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry);
    writer.flush_interval = Duration::from_secs(3600); // only shutdown spools
    writer.flush_max_rows = 1000;
    writer.operation_timeout = Duration::from_millis(100);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(3) {
        tx.send(row).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let _ = stop_tx.send(true);
    drop(tx);
    tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("writer must stop quickly")
        .expect("writer must not panic");

    let files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    assert_eq!(files.len(), 1, "the tail must be spooled");
    let spool = Spool::new(dir.clone(), SpoolLimits::default());
    let (_, entries) = spool.read(&files[0]).unwrap();
    assert_eq!(entries.len(), 3, "all tail rows must be on disk");
    assert_eq!(sink.alert_ids().len(), 0);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_full_spool_drops_non_alerts_before_alerting_backpressure() {
    let dir = temp_dir("full");
    let sink = Arc::new(FakeSink::default());
    sink.fail.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink, telemetry.clone());
    writer.spool = Spool::new(
        dir.clone(),
        SpoolLimits {
            max_bytes: 1 << 30,
            max_files: 1,
        },
    );

    // Occupy the only allowed file so the writer sees a full spool.
    writer.spool.write_batch(&alert_rows()[..1]).unwrap();

    let mut rows = Vec::new();
    rows.extend(alert_rows().into_iter().take(2));
    rows.extend(flow_rows().into_iter().take(2));
    let mut buffers = Buffers::from_rows(rows);
    assert_eq!(buffers.alerts.len(), 2);
    assert_eq!(buffers.flows.len(), 2);

    let outcome = writer.try_spool(&mut buffers);
    assert_eq!(outcome, SpoolOutcome::Full);
    let snapshot = telemetry.snapshot().await;
    assert_eq!(snapshot.spool_dropped_non_alert, 2);
    assert_eq!(snapshot.spool_backpressure_count, 1);
    assert_eq!(buffers.alerts.len(), 2, "alerts are kept");
    assert_eq!(buffers.flows.len(), 0, "flows were dropped under pressure");
    assert_eq!(writer.spool.list().unwrap().len(), 1);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn duplicate_alert_ids_inside_a_batch_are_collapsed() {
    let Some(TableRow::Alert(row)) = alert_rows().into_iter().next() else {
        panic!("fixture must contain an alert");
    };
    let rows = vec![(*row).clone(), (*row).clone()];
    assert_eq!(dedupe_alerts(rows).len(), 1);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn replay_dedupe_skips_an_alert_that_is_already_stored() {
    let database = "sentinel_p2_writer";
    let config = ClickHouseConfig {
        url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
        database: database.to_owned(),
        user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
            .unwrap_or_else(|_| "default".to_owned()),
        password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
        ..ClickHouseConfig::default()
    };
    let store = ClickHouseStore::connect(&config).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(database))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let Some(TableRow::Alert(row)) = alert_rows().into_iter().next() else {
        panic!("fixture must contain an alert");
    };
    let mut row = *row;
    // The fixture timestamp is older than the alerts table TTL, and ClickHouse
    // applies TTLs on read; use "now" so the row is visible.
    row.ts = Utc::now();
    let client = store.client();
    insert(client, "alerts", std::iter::once(&row))
        .await
        .unwrap();
    // The same row replayed must be filtered by the ts-window lookup.
    insert_alerts_replay(client, "s", std::slice::from_ref(&row))
        .await
        .unwrap();

    let count: u64 = client
        .query("SELECT count() FROM alerts WHERE alert_id = ?")
        .bind(row.alert_id)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(count, 1, "replay must not duplicate an existing alert");
}
