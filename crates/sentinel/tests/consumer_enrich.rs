//! End-to-end check of the consumer's enrichment wiring.
//!
//! The unit tests of [`sentinel::enrich`] call the enricher directly; this test
//! goes through the real path the resident EVE consumer uses: it starts
//! [`sentinel::consumer::run`] on a temporary UNIX socket, plays Suricata's
//! side, and asserts the `alerts` row that comes out of the queue carries the
//! asset, rule and (empty, because GeoIP is off) country columns.
//!
//! It needs no ClickHouse and no Suricata, only a writable temp directory, so
//! it runs in the default `cargo test` set.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sentinel::config::{
    Config, GeoIpConfig, SensorConfig, SqliteConfig, StorageConfig, SuricataConfig,
};
use sentinel::consumer;
use sentinel::enrich::asset::{AssetService, Criticality, NewAsset};
use sentinel::enrich::rule_meta::{RuleSid, upsert_many};
use sentinel::ingest::TableRow;
use sentinel::store::SqliteStore;
use sentinel::telemetry::Telemetry;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};

fn fixture_line(name: &str) -> String {
    let path = format!("{}/../../fixtures/eve/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("fixture is readable");
    text.lines()
        .find(|line| !line.trim().is_empty())
        .expect("fixture has a line")
        .to_owned()
}

fn fixture_alert_line() -> String {
    fixture_line("alert.jsonl")
}

/// Stamp the event with "now": the consumer writes the recorded EVE time, and
/// the fixture is old enough that the `alerts` TTL would hide it in a real run.
fn timestamp_now(line: &str) -> String {
    let mut event: serde_json::Value = serde_json::from_str(line).expect("fixture line is JSON");
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f+0000");
    event["timestamp"] = serde_json::Value::String(now.to_string());
    event.to_string()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sentinel-consumer-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path) -> Config {
    Config {
        sensor: SensorConfig {
            id: "sensor-consumer-test".to_owned(),
            ..SensorConfig::default()
        },
        storage: StorageConfig {
            sqlite: SqliteConfig {
                path: dir.join("sentinel.db"),
            },
            ..StorageConfig::default()
        },
        suricata: SuricataConfig {
            eve_socket: dir.join("eve.sock"),
            ..SuricataConfig::default()
        },
        geoip: GeoIpConfig {
            dir: dir.join("geoip"),
            enabled: false,
            warning_days: 45,
        },
        ..Config::default()
    }
}

async fn wait_for_socket(path: &std::path::Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "the consumer did not create the EVE socket at {}",
        path.display()
    );
}

async fn connect_with_retry(path: &std::path::Path) -> UnixStream {
    for _ in 0..100 {
        if let Ok(stream) = UnixStream::connect(path).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "could not connect to the consumer EVE socket at {}",
        path.display()
    );
}

async fn wait_for_eve_connected(telemetry: &Telemetry, expected: bool) {
    for _ in 0..100 {
        if telemetry.snapshot().await.eve_connected == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("EVE connection state did not become {expected}");
}

#[tokio::test]
async fn the_consumer_enriches_an_alert_before_queueing_it() {
    let dir = temp_dir("enrich");
    let config = config(&dir);

    // Asset and rule rows the enricher reads at startup.
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let assets = AssetService::load(store.pool().clone()).await.unwrap();
    assets
        .create_asset(&NewAsset {
            name: "edge-net".to_owned(),
            group: Some("edge".to_owned()),
            criticality: Criticality::Medium,
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("edge-net", "192.0.2.0/24", None)
        .await
        .unwrap();
    assets
        .create_asset(&NewAsset {
            name: "web-front".to_owned(),
            group: Some("dmz".to_owned()),
            criticality: Criticality::Critical,
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("web-front", "198.51.100.20", None)
        .await
        .unwrap();
    upsert_many(
        store.pool(),
        &[RuleSid {
            signature_id: 2010935,
            rev: Some(4),
            source: "et/open".to_owned(),
            direction: "to_server".to_owned(),
            signature: Some("alert http any any -> any any".to_owned()),
        }],
    )
    .await
    .unwrap();
    // Release the pool: the consumer opens its own.
    drop(assets);
    drop(store);

    let (sender, mut receiver) = mpsc::channel(16);
    let telemetry = Arc::new(Telemetry::new(16));
    let (stop_tx, stop_rx) = watch::channel(false);
    let geoip = sentinel::enrich::GeoIpStore::load(None, &config.geoip).await;
    let consumer = tokio::spawn(consumer::run(
        Arc::new(config.clone()),
        sender,
        Arc::clone(&telemetry),
        geoip,
        stop_rx,
    ));
    wait_for_socket(&config.suricata.eve_socket).await;

    let mut stream = UnixStream::connect(&config.suricata.eve_socket)
        .await
        .expect("connect to the consumer");
    stream
        .write_all(format!("{}\n", timestamp_now(&fixture_alert_line())).as_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let row = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("the consumer must queue the alert")
        .expect("the queue is open");
    let TableRow::Alert(row) = row else {
        panic!("an alert event must map to an alert row");
    };

    assert_eq!(row.sensor_id, "sensor-consumer-test");
    assert_eq!(row.event_type, "network_attack");
    assert_eq!(row.rule_source, "et/open");
    assert_eq!(row.rule_direction, "to_server");
    assert_eq!(row.src_asset, "edge-net");
    assert_eq!(row.dst_asset, "web-front");
    assert_eq!(row.asset_group, "dmz");
    assert_eq!(row.criticality, "critical");
    // GeoIP is disabled in this test: the columns keep their empty values.
    assert!(row.src_country.is_empty());
    assert_eq!(row.src_asn, 0);
    assert!(row.dst_country.is_empty());
    assert_eq!(row.dst_asn, 0);

    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), consumer)
        .await
        .expect("the consumer stops")
        .expect("the consumer task did not panic");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_consumer_reconnects_after_the_eve_connection_closes() {
    let dir = temp_dir("reconnect");
    let config = config(&dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    drop(store);

    let (sender, mut receiver) = mpsc::channel(16);
    let telemetry = Arc::new(Telemetry::new(16));
    let (stop_tx, stop_rx) = watch::channel(false);
    let geoip = sentinel::enrich::GeoIpStore::load(None, &config.geoip).await;
    let consumer = tokio::spawn(consumer::run(
        Arc::new(config.clone()),
        sender,
        Arc::clone(&telemetry),
        geoip,
        stop_rx,
    ));
    wait_for_socket(&config.suricata.eve_socket).await;

    // First Suricata connection: connected -> alert row arrives.
    let mut first = connect_with_retry(&config.suricata.eve_socket).await;
    wait_for_eve_connected(&telemetry, true).await;
    first
        .write_all(format!("{}\n", timestamp_now(&fixture_alert_line())).as_bytes())
        .await
        .unwrap();
    first.flush().await.unwrap();
    let row = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("first alert queued")
        .expect("queue open");
    assert!(matches!(row, TableRow::Alert(_)));
    assert!(telemetry.snapshot().await.last_event_at.is_some());

    // Suricata closes the socket: state flips to false while waiting.
    drop(first);
    wait_for_eve_connected(&telemetry, false).await;

    // Reconnect: state returns to true and events resume.
    let mut second = connect_with_retry(&config.suricata.eve_socket).await;
    wait_for_eve_connected(&telemetry, true).await;
    second
        .write_all(format!("{}\n", timestamp_now(&fixture_alert_line())).as_bytes())
        .await
        .unwrap();
    second.flush().await.unwrap();
    let row = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("alert after reconnect queued")
        .expect("queue open");
    assert!(matches!(row, TableRow::Alert(_)));

    // A stats event on the new connection reaches telemetry (lag included).
    let stats = timestamp_now(&fixture_line("stats.jsonl"));
    second
        .write_all(format!("{stats}\n").as_bytes())
        .await
        .unwrap();
    second.flush().await.unwrap();
    let row = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("stats row queued")
        .expect("queue open");
    assert!(matches!(row, TableRow::Stats(_)));
    let snapshot = telemetry.snapshot().await;
    assert!(snapshot.eve_connected);
    let capture = snapshot.capture.expect("stats recorded in telemetry");
    assert_eq!(capture.kernel_packets, 152_340);
    assert_eq!(capture.kernel_drops, 0);
    assert!(
        capture.eve_lag_ms < 5_000,
        "stats event lag should be small for a just-stamped fixture: {}",
        capture.eve_lag_ms
    );

    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), consumer)
        .await
        .expect("the consumer stops")
        .expect("the consumer task did not panic");
    drop(second);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn alert_line_for(src_ip: &str, dest_ip: Option<&str>, direction: Option<&str>) -> String {
    let mut value: serde_json::Value = serde_json::from_str(&fixture_alert_line()).unwrap();
    value["src_ip"] = serde_json::json!(src_ip);
    if let Some(dest_ip) = dest_ip {
        value["dest_ip"] = serde_json::json!(dest_ip);
    }
    match direction {
        Some(direction) => {
            value["direction"] = serde_json::json!(direction);
        }
        None => {
            if let Some(object) = value.as_object_mut() {
                object.remove("direction");
            }
        }
    }
    timestamp_now(&value.to_string())
}

fn anomaly_line_for(
    src_ip: &str,
    dest_ip: Option<&str>,
    direction: Option<&str>,
    flow_id: u64,
) -> String {
    let mut value: serde_json::Value =
        serde_json::from_str(&fixture_line("anomaly.jsonl")).unwrap();
    value["src_ip"] = serde_json::json!(src_ip);
    value["flow_id"] = serde_json::json!(flow_id);
    if let Some(dest_ip) = dest_ip {
        value["dest_ip"] = serde_json::json!(dest_ip);
    }
    match direction {
        Some(direction) => {
            value["direction"] = serde_json::json!(direction);
        }
        None => {
            if let Some(object) = value.as_object_mut() {
                object.remove("direction");
            }
        }
    }
    timestamp_now(&value.to_string())
}

#[tokio::test]
async fn the_consumer_drops_self_generated_alerts_and_anomalies_before_queueing() {
    use std::net::{IpAddr, Ipv4Addr};

    let dir = temp_dir("self-filter");
    let mut config = config(&dir);
    // Let the fixture applayer anomaly pass the gate so the external anomaly
    // can prove that external sources are still queued.
    config.anomaly.ignore_events.clear();
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    drop(store);

    let (sender, mut receiver) = mpsc::channel(16);
    let telemetry = Arc::new(Telemetry::new(16));
    let (stop_tx, stop_rx) = watch::channel(false);
    let geoip = sentinel::enrich::GeoIpStore::load(None, &config.geoip).await;
    let consumer = tokio::spawn(consumer::run(
        Arc::new(config.clone()),
        sender,
        Arc::clone(&telemetry),
        geoip,
        stop_rx,
    ));
    wait_for_socket(&config.suricata.eve_socket).await;

    let mut stream = connect_with_retry(&config.suricata.eve_socket).await;
    wait_for_eve_connected(&telemetry, true).await;
    let lines = [
        // Local source, response direction: drop.
        alert_line_for("127.0.0.1", None, Some("to_client")),
        // Local source anomaly (no direction): drop before the gate.
        anomaly_line_for("127.0.0.1", None, None, 7_000_000_001),
        // Local source anomaly with explicit outbound direction: keep.
        anomaly_line_for("127.0.0.1", None, Some("to_server"), 7_000_000_002),
        // External source anomaly: keep.
        anomaly_line_for("192.0.2.66", Some("127.0.0.1"), None, 7_000_000_003),
        // Local source, explicit outbound direction: keep.
        alert_line_for("127.0.0.1", None, Some("to_server")),
        // External source, response direction: keep.
        alert_line_for("192.0.2.10", Some("127.0.0.1"), Some("to_client")),
        // Inbound alert to the local host from an external source: keep.
        alert_line_for("192.0.2.20", Some("127.0.0.1"), Some("to_client")),
        // Inbound anomaly to the local host from an external source: keep.
        anomaly_line_for("192.0.2.21", Some("127.0.0.1"), None, 7_000_000_004),
    ];
    for line in lines {
        stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
    }
    stream.flush().await.unwrap();

    let mut rows = Vec::new();
    for _ in 0..6 {
        let row = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("kept row must be queued")
            .expect("queue is open");
        rows.push(row);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        receiver.try_recv().is_err(),
        "self-generated rows must not be queued"
    );

    let local_v4 = sentinel::ingest::ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    let external_v4 = sentinel::ingest::ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    let anomaly_v4 = sentinel::ingest::ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 66))));
    let inbound_alert_v4 =
        sentinel::ingest::ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))));
    let inbound_anomaly_v4 =
        sentinel::ingest::ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21))));
    let mut kinds = Vec::new();
    for row in rows {
        let TableRow::Alert(row) = row else {
            panic!("only alert rows are queued");
        };
        kinds.push((row.event_type.clone(), row.src_ip, row.dest_ip));
    }
    assert_eq!(kinds.len(), 6);
    assert!(
        kinds
            .iter()
            .any(|(kind, src, _)| kind == "protocol_anomaly" && *src == anomaly_v4),
        "external anomaly must be queued: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|(kind, src, _)| kind == "protocol_anomaly" && *src == local_v4),
        "local anomaly with explicit to_server must be queued: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|(kind, src, _)| kind == "network_attack" && *src == local_v4),
        "local to_server alert must be queued: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|(kind, src, _)| kind == "network_attack" && *src == external_v4),
        "external to_client alert must be queued: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|(kind, src, dest)| kind == "network_attack"
                && *src == inbound_alert_v4
                && *dest == local_v4),
        "inbound alert targeting the local host must be queued: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|(kind, src, dest)| kind == "protocol_anomaly"
                && *src == inbound_anomaly_v4
                && *dest == local_v4),
        "inbound anomaly targeting the local host must be queued: {kinds:?}"
    );

    let snapshot = telemetry.snapshot().await;
    assert_eq!(snapshot.alerts_total, 6, "dropped alerts must not count");
    assert_eq!(
        snapshot.anomaly_alerts_total, 3,
        "only kept anomalies count"
    );
    assert_eq!(
        snapshot.events_total, 8,
        "parsed-event counter still includes filtered events"
    );

    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), consumer)
        .await
        .expect("the consumer stops")
        .expect("the consumer task did not panic");
    drop(stream);
    std::fs::remove_dir_all(&dir).unwrap();
}
