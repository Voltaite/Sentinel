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

fn fixture_alert_line() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/eve/alert.jsonl"
    );
    let text = std::fs::read_to_string(path).expect("fixture is readable");
    text.lines()
        .find(|line| !line.trim().is_empty())
        .expect("fixture has a line")
        .to_owned()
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
    let consumer = tokio::spawn(consumer::run(
        Arc::new(config.clone()),
        sender,
        Arc::clone(&telemetry),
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
