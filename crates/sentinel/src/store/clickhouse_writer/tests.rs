//! Behavioural tests for [`super::Writer`] with a fake sink.
//!
//! These tests never need ClickHouse: the writer talks to
//! [`super::BatchSink`], and the fake below can fail, hang or record rows on
//! demand. The one test that talks to a real server is marked `#[ignore]`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sentinel_eve::{Event, EventTypeMap};
use tokio::time::Duration;

use chrono::Utc;

use super::*;
use crate::config::{ClickHouseConfig, StorageConfig};
use crate::syslog::AlertForwarder;

#[derive(Default)]
struct FakeSink {
    alerts: Mutex<Vec<u64>>,
    rows: Mutex<usize>,
    fail: AtomicBool,
    hang: AtomicBool,
    /// Record the next batch, then pretend the response was lost.
    commit_then_fail: AtomicBool,
    /// Non-empty `AlertsLive` inserts seen.
    live_inserts: AtomicU64,
    /// Non-empty `AlertsReplay` inserts seen.
    replay_inserts: AtomicU64,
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

    fn live_inserts(&self) -> u64 {
        self.live_inserts.load(Ordering::Relaxed)
    }

    fn replay_inserts(&self) -> u64 {
        self.replay_inserts.load(Ordering::Relaxed)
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
            let lost_response = self.commit_then_fail.swap(false, Ordering::Relaxed);
            let count = match batch {
                Batch::AlertsLive(rows) => {
                    self.live_inserts.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut guard) = self.alerts.lock() {
                        guard.extend(rows.iter().map(|row| row.alert_id));
                    }
                    rows.len()
                }
                Batch::AlertsReplay { rows, .. } => {
                    self.replay_inserts.fetch_add(1, Ordering::Relaxed);
                    // ClickHouse would filter existing alert ids in the ts
                    // window; the fake models that so a duplicate retry fails
                    // the test.
                    let mut added = 0usize;
                    if let Ok(mut guard) = self.alerts.lock() {
                        for row in rows {
                            if !guard.contains(&row.alert_id) {
                                guard.push(row.alert_id);
                                added += 1;
                            }
                        }
                    }
                    added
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
            if lost_response {
                bail!("committed on the server, but the client lost the response");
            }
            Ok(())
        })
    }
}

/// Records the alert ids the writer forwarded, standing in for syslog.
#[derive(Default)]
struct RecordingForwarder {
    ids: Mutex<Vec<u64>>,
}

impl RecordingForwarder {
    fn ids(&self) -> Vec<u64> {
        self.ids.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl AlertForwarder for RecordingForwarder {
    fn forward(&self, alert: &AlertRow) {
        if let Ok(mut ids) = self.ids.lock() {
            ids.push(alert.alert_id);
        }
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

fn custom_alert_row(
    alert_id: u64,
    src_ip: IpAddr,
    direction: Option<&str>,
    raw_override: Option<&str>,
) -> AlertRow {
    let Some(TableRow::Alert(row)) = alert_rows().into_iter().next() else {
        panic!("fixture must contain an alert");
    };
    let mut row = *row;
    row.alert_id = alert_id;
    row.src_ip = crate::ingest::ip_bytes(Some(src_ip));
    if let Some(raw) = raw_override {
        row.raw = raw.to_owned();
    } else {
        let mut value: serde_json::Value = serde_json::from_str(&row.raw).unwrap();
        match direction {
            Some(direction) => {
                value["direction"] = serde_json::Value::String(direction.to_owned());
            }
            None => {
                if let Some(object) = value.as_object_mut() {
                    object.remove("direction");
                }
            }
        }
        row.raw = value.to_string();
    }
    row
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

async fn wait_until(condition: impl FnMut() -> bool, what: &str) {
    wait_until_within(condition, what, Duration::from_secs(5)).await;
}

/// Poll `condition` with a caller-chosen upper bound. Used by tests that need
/// to survive a heavily loaded test runtime instead of relying on a fixed
/// wall-clock sleep.
async fn wait_until_within(mut condition: impl FnMut() -> bool, what: &str, limit: Duration) {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if condition() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {limit:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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

#[tokio::test]
async fn a_committed_but_failed_live_batch_is_retried_with_dedupe() {
    let parent = temp_dir("commit-error");
    let spool_path = parent.join("spool");
    // Keep the rows in memory: the spool path is a file, so try_spool fails.
    std::fs::write(&spool_path, "not a directory").unwrap();

    let sink = Arc::new(FakeSink::default());
    sink.commit_then_fail.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(spool_path.clone()), sink.clone(), telemetry.clone());
    fast_retries(&mut writer);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    tx.send(alert_rows().into_iter().next().unwrap())
        .await
        .unwrap();

    // The first insert reached the fake server and failed on the client side.
    wait_until(
        || sink.alert_ids().len() == 1 && telemetry.spool_write_failures_total() >= 1,
        "committed-but-failed insert",
    )
    .await;

    // Wait for the retry to actually reach the sink. A fixed sleep here was
    // flaky under load: it could pass while the writer had not retried yet,
    // and then shutdown would hit the 15s spool-retry loop. Poll with a
    // generous upper bound instead.
    wait_until_within(
        || sink.replay_inserts() >= 1,
        "deduplicated retry",
        Duration::from_secs(30),
    )
    .await;

    assert_eq!(sink.live_inserts(), 1, "exactly one live insert attempt");
    let ids = sink.alert_ids();
    assert_eq!(ids.len(), 1, "the retried alert must be de-duplicated");
    assert_eq!(sink.row_count(), 1, "the replay must add no new row");

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&parent).unwrap();
}

#[tokio::test]
async fn corrupt_spool_files_are_quarantined_and_counted() {
    let dir = temp_dir("corrupt");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry);
    fast_retries(&mut writer);

    // One readable file and one truncated file in the same replay batch.
    writer.spool.write_batch(&alert_rows()[..1]).unwrap();
    let bad = dir.join("spool-truncated.jsonl");
    std::fs::write(
        &bad,
        "{\"format\":\"sentinel-spool/2\",\"format_version\":2,\
         \"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}\n\
         {\"table\":\"alerts\",\"row\":",
    )
    .unwrap();
    let corrupt = writer.corrupt_files_handle();

    let (_tx, mut rx) = mpsc::channel(1);
    assert!(writer.replay_spool(&mut rx).await);

    assert_eq!(sink.alert_ids().len(), 1, "the valid file still replayed");
    assert!(!bad.exists(), "the truncated file must leave the spool");
    assert_eq!(
        corrupt.load(Ordering::Relaxed),
        1,
        "the corrupt file must be counted"
    );
    let quarantined: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.to_string_lossy().ends_with(".bad"))
        .collect();
    assert_eq!(quarantined.len(), 1, "the truncated file must be preserved");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_full_spool_evicts_old_non_alert_files_to_store_alerts() {
    let dir = temp_dir("evict");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let mut writer = Writer::new(&config(dir.clone()), sink, telemetry);
    writer.spool = Spool::new(
        dir.clone(),
        SpoolLimits {
            max_bytes: 1 << 30,
            max_files: 1,
        },
    );

    // An older file that holds no alerts occupies the only slot.
    writer.spool.write_batch(&flow_rows()[..1]).unwrap();
    let old_file = writer.spool.list().unwrap()[0].clone();

    let mut buffers = Buffers::from_rows(alert_rows().into_iter().take(1).collect());
    let outcome = writer.try_spool(&mut buffers);
    assert_eq!(outcome, SpoolOutcome::Written);
    assert!(buffers.is_empty());
    assert!(!old_file.exists(), "the old non-alert file was evicted");

    let files = writer.spool.list().unwrap();
    assert_eq!(files.len(), 1, "the alert file fits in the freed slot");
    let (_, entries) = writer.spool.read(&files[0]).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].table(), "alerts");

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
async fn live_alerts_are_forwarded_once() {
    let dir = temp_dir("forward-live");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let forwarder = Arc::new(RecordingForwarder::default());
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry)
        .with_alert_forwarder(Some(forwarder.clone()));
    writer.flush_interval = Duration::from_millis(20);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(3) {
        tx.send(row).await.unwrap();
    }
    wait_until(|| forwarder.ids().len() == 3, "three forwarded alerts").await;

    let mut forwarded = forwarder.ids();
    let mut stored = sink.alert_ids();
    forwarded.sort_unstable();
    stored.sort_unstable();
    assert_eq!(
        forwarded, stored,
        "the same ids reach ClickHouse and syslog"
    );

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn replayed_alerts_are_not_forwarded() {
    let dir = temp_dir("forward-replay");
    let sink = Arc::new(FakeSink::default());
    sink.fail.store(true, Ordering::Relaxed);
    let telemetry = Arc::new(Telemetry::new(16));
    let forwarder = Arc::new(RecordingForwarder::default());
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry.clone())
        .with_alert_forwarder(Some(forwarder.clone()));
    fast_retries(&mut writer);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    for row in alert_rows().into_iter().take(2) {
        tx.send(row).await.unwrap();
    }
    wait_until(|| telemetry.spooled_batches_total() >= 1, "spooled batch").await;

    // ClickHouse recovers; the spool is replayed and both alerts are stored.
    sink.fail.store(false, Ordering::Relaxed);
    wait_until(|| sink.alert_ids().len() == 2, "replayed alerts").await;
    // Give the writer time to (wrongly) forward before asserting silence.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        forwarder.ids().is_empty(),
        "spool replay must not forward: {:?}",
        forwarder.ids()
    );

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&dir).unwrap();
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

#[tokio::test]
async fn self_generated_alerts_are_dropped_before_insert_and_forward() {
    let dir = temp_dir("self-filter-live");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let forwarder = Arc::new(RecordingForwarder::default());
    let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let filter = SelfAlertFilter::from_ips([local]);
    let mut writer = Writer::new(&config(dir.clone()), sink.clone(), telemetry)
        .with_alert_forwarder(Some(forwarder.clone()))
        .with_self_alert_filter(filter);
    writer.flush_interval = Duration::from_millis(20);

    let (tx, stop_tx, handle) = spawn_writer(writer, 16);
    let mut behavior = custom_alert_row(
        2,
        local,
        None,
        Some(r#"{"event_type":"behavior","behavior":{"model":"beacon"}}"#),
    );
    // Behavior rows carry rule_direction=to_server even though their raw EVE
    // line has no `direction`; the filter must use the raw direction, not this
    // synthetic column.
    behavior.rule_direction = "to_server".to_owned();
    let rows = [
        TableRow::Alert(Box::new(custom_alert_row(
            1,
            local,
            Some("to_client"),
            None,
        ))),
        TableRow::Alert(Box::new(behavior)),
        TableRow::Alert(Box::new(custom_alert_row(
            3,
            local,
            Some("to_server"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            4,
            external,
            Some("to_client"),
            None,
        ))),
    ];
    for row in rows {
        tx.send(row).await.unwrap();
    }
    wait_until(
        || forwarder.ids().len() == 2,
        "two non-self alerts forwarded",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut stored = sink.alert_ids();
    stored.sort_unstable();
    let mut forwarded = forwarder.ids();
    forwarded.sort_unstable();
    assert_eq!(stored, vec![3, 4], "only local to_server and external kept");
    assert_eq!(
        forwarded,
        vec![3, 4],
        "filtered alerts must not be forwarded"
    );
    assert_eq!(sink.row_count(), 2);

    stop(tx, stop_tx, handle).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn spool_replay_drops_self_generated_alerts() {
    let dir = temp_dir("self-filter-spool");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let filter = SelfAlertFilter::from_ips([local]);
    let mut writer =
        Writer::new(&config(dir.clone()), sink.clone(), telemetry).with_self_alert_filter(filter);
    fast_retries(&mut writer);

    let rows = vec![
        TableRow::Alert(Box::new(custom_alert_row(
            11,
            local,
            Some("to_client"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            12,
            external,
            Some("to_client"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            13,
            local,
            Some("to_server"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            14,
            local,
            None,
            Some(r#"{"event_type":"anomaly","anomaly":{"type":"applayer"}}"#),
        ))),
    ];
    writer.spool.write_batch(&rows).unwrap();

    let (_tx, mut rx) = mpsc::channel(1);
    assert!(writer.replay_spool(&mut rx).await);
    let mut ids = sink.alert_ids();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec![12, 13],
        "spool replay drops local non-to_server alerts"
    );
    assert!(
        !dir.read_dir().unwrap().any(|entry| entry
            .ok()
            .map(|entry| entry.path().extension().is_some_and(|ext| ext == "jsonl"))
            .unwrap_or(false)),
        "replayed spool file must be drained"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn self_generated_alerts_never_enter_the_spool() {
    let dir = temp_dir("self-filter-spool-write");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let filter = SelfAlertFilter::from_ips([local]);
    let mut writer =
        Writer::new(&config(dir.clone()), sink, telemetry).with_self_alert_filter(filter);
    // Simulate an unhealthy sink: persist() must go straight to try_spool.
    writer.healthy = false;

    let mut buffers = Buffers::from_rows(vec![
        TableRow::Alert(Box::new(custom_alert_row(
            21,
            local,
            Some("to_client"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            22,
            external,
            Some("to_client"),
            None,
        ))),
        TableRow::Alert(Box::new(custom_alert_row(
            23,
            local,
            Some("to_server"),
            None,
        ))),
    ]);
    writer.persist(&mut buffers).await;
    assert!(buffers.is_empty(), "spooled rows are drained from memory");

    let files = writer.spool.list().unwrap();
    assert_eq!(files.len(), 1, "external/to_server alerts are spooled");
    let (_, entries) = writer.spool.read(&files[0]).unwrap();
    let (spooled, errors) = crate::spool::rows_from_entries(&entries, "s");
    assert_eq!(errors, 0);
    let mut ids: Vec<u64> = spooled
        .iter()
        .filter_map(|row| match row {
            TableRow::Alert(alert) => Some(alert.alert_id),
            _ => None,
        })
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec![22, 23],
        "local to_client must not enter the spool; external and to_server kept"
    );

    // Shutdown/finalize uses the same filtered spool path.
    let mut tail = Buffers::from_rows(vec![TableRow::Alert(Box::new(custom_alert_row(
        24,
        local,
        Some("to_client"),
        None,
    )))]);
    writer.finalize(&mut tail).await;
    assert!(tail.is_empty());
    assert_eq!(
        writer.spool.list().unwrap().len(),
        1,
        "a self-only shutdown tail must not create a spool file"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn legacy_v1_raw_spool_replay_drops_self_generated_alerts() {
    let dir = temp_dir("self-filter-spool-v1");
    let sink = Arc::new(FakeSink::default());
    let telemetry = Arc::new(Telemetry::new(16));
    let cfg = config(dir.clone());
    let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    let fixture = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl"),
    )
    .unwrap();
    let base: serde_json::Value = serde_json::from_str(fixture.lines().next().unwrap()).unwrap();
    let line_for = |src: IpAddr, direction: &str, flow_id: u64| {
        let mut value = base.clone();
        value["src_ip"] = serde_json::json!(src.to_string());
        value["direction"] = serde_json::json!(direction);
        // Distinct flow ids keep alert_id unique so dedupe does not collapse
        // the two rows before the self-alert filter runs.
        value["flow_id"] = serde_json::json!(flow_id);
        value.to_string()
    };
    let local_line = serde_json::to_string(&line_for(local, "to_client", 900_000_001)).unwrap();
    let external_line =
        serde_json::to_string(&line_for(external, "to_client", 900_000_002)).unwrap();
    let v1_path = dir.join("spool-legacy-v1.jsonl");
    std::fs::write(
        &v1_path,
        format!(
            "{{\"format\":\"{}\",\"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}}\n\
             {{\"table\":\"alerts\",\"line\":{local_line}}}\n\
             {{\"table\":\"alerts\",\"line\":{external_line}}}\n",
            crate::spool::SPOOL_FORMAT_V1
        ),
    )
    .unwrap();

    // Compute the external row's alert id with the same v1 re-parse path the
    // writer uses, so the assertion proves which row survived the filter.
    let spool = Spool::new(dir.clone(), SpoolLimits::default());
    let (_, entries) = spool.read(&v1_path).unwrap();
    let (rows, errors) = crate::spool::rows_from_entries(&entries, &cfg.sensor.id);
    assert_eq!(errors, 0);
    let external_src = crate::ingest::ip_bytes(Some(external));
    let external_id = rows
        .iter()
        .find_map(|row| match row {
            TableRow::Alert(alert) if alert.src_ip == external_src => Some(alert.alert_id),
            _ => None,
        })
        .expect("external v1 alert id");

    let mut writer = Writer::new(&cfg, sink.clone(), telemetry)
        .with_self_alert_filter(SelfAlertFilter::from_ips([local]));
    let (_tx, mut rx) = mpsc::channel(1);
    assert!(writer.replay_spool(&mut rx).await);
    assert_eq!(
        sink.alert_ids(),
        vec![external_id],
        "v1 raw replay drops local non-to_server alerts"
    );
    assert!(
        writer.spool.list().unwrap().is_empty(),
        "replayed v1 spool file must be drained"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}
