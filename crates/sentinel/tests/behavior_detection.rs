//! Live ClickHouse integration checks for the periodic behavior engine.
//!
//! Every test uses its own throwaway database (`sentinel_behavior_it_<pid>_<ns>`)
//! guarded by [`support::TestDatabaseGuard`], and an in-memory SQLite pool, so
//! it never touches the production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test behavior_detection -- --ignored
//! ```

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::behavior::{
    SIG_BEACON, SIG_DNS_TUNNEL, SIG_MINING, SIG_NEW_HOST, SIG_SCAN, models, queries, run_round,
};
use sentinel::config::{ClickHouseConfig, Config, GeoIpConfig};
use sentinel::enrich::Enricher;
use sentinel::enrich::asset::{AssetService, Criticality, NewAsset};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TableRow, TlsRow};
use sentinel::store::{ClickHouseStore, SqliteStore};
use tokio::sync::mpsc;

mod support;

const SENSOR: &str = "sensor-behavior-it";

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "sentinel-behavior-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn unique_database() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!(
        "sentinel_behavior_it_{}_{}",
        std::process::id(),
        nanos % 1_000_000_000
    )
}

fn clickhouse_config(database: &str) -> ClickHouseConfig {
    ClickHouseConfig {
        url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
        database: database.to_owned(),
        user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
            .unwrap_or_else(|_| "default".to_owned()),
        password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
        operation_timeout_ms: 60_000,
        ..ClickHouseConfig::default()
    }
}

fn ip_bytes(ip: &str) -> [u8; 16] {
    sentinel::ingest::ip_bytes(Some(ip.parse().expect("valid test IP")))
}

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    src: &str,
    dest: &str,
    dest_port: u16,
    proto: &str,
    bytes: u64,
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id: 0,
        community_id: String::new(),
        src_ip: ip_bytes(src),
        src_port: 40000,
        dest_ip: ip_bytes(dest),
        dest_port,
        proto: proto.to_owned(),
        app_proto: String::new(),
        flow_state: "closed".to_owned(),
        bytes_toserver: bytes,
        bytes_toclient: bytes,
        packets_toserver: 2,
        packets_toclient: 2,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn dns_row(
    ts: DateTime<Utc>,
    src: &str,
    dest: &str,
    query: &str,
    query_type: &str,
    rcode: &str,
) -> DnsRow {
    DnsRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id: 0,
        community_id: String::new(),
        src_ip: ip_bytes(src),
        src_port: 40001,
        dest_ip: ip_bytes(dest),
        dest_port: 53,
        proto: "UDP".to_owned(),
        app_proto: "dns".to_owned(),
        tx_id: 1,
        query: query.to_owned(),
        query_type: query_type.to_owned(),
        rcode: rcode.to_owned(),
        answers: Vec::new(),
        authoritative: 0,
        rtt_ms: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn tls_row(ts: DateTime<Utc>, src: &str, dest: &str, dest_port: u16, sni: &str) -> TlsRow {
    TlsRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id: 0,
        community_id: String::new(),
        src_ip: ip_bytes(src),
        src_port: 40002,
        dest_ip: ip_bytes(dest),
        dest_port,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        sni: sni.to_owned(),
        tls_version: "TLSv1.3".to_owned(),
        ja3: String::new(),
        ja3s: String::new(),
        ja4: String::new(),
        fingerprint: String::new(),
        subject: String::new(),
        issuer: String::new(),
        not_before: ts,
        not_after: ts,
        subject_alt_names: Vec::new(),
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn http_row(ts: DateTime<Utc>, src: &str, dest: &str, dest_port: u16, hostname: &str) -> HttpRow {
    HttpRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id: 0,
        community_id: String::new(),
        src_ip: ip_bytes(src),
        src_port: 40003,
        dest_ip: ip_bytes(dest),
        dest_port,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        hostname: hostname.to_owned(),
        url: "/".to_owned(),
        uri: "/".to_owned(),
        method: "GET".to_owned(),
        user_agent: "test".to_owned(),
        status: 200,
        referrer: String::new(),
        http_version: "HTTP/1.1".to_owned(),
        request_body_len: 0,
        response_body_len: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

async fn insert_tls(store: &ClickHouseStore, rows: &[TlsRow]) {
    if rows.is_empty() {
        return;
    }
    let mut insert = store.client().insert::<TlsRow>("tls").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

async fn insert_http(store: &ClickHouseStore, rows: &[HttpRow]) {
    if rows.is_empty() {
        return;
    }
    let mut insert = store.client().insert::<HttpRow>("http").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

async fn insert_flows(store: &ClickHouseStore, rows: &[FlowRow]) {
    if rows.is_empty() {
        return;
    }
    let mut insert = store.client().insert::<FlowRow>("flows").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

async fn insert_dns(store: &ClickHouseStore, rows: &[DnsRow]) {
    if rows.is_empty() {
        return;
    }
    let mut insert = store.client().insert::<DnsRow>("dns").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

fn drain_alerts(receiver: &mut mpsc::Receiver<TableRow>) -> Vec<AlertRow> {
    let mut alerts = Vec::new();
    while let Ok(row) = receiver.try_recv() {
        match row {
            TableRow::Alert(alert) => alerts.push(*alert),
            other => panic!("unexpected non-alert row: {}", other.table()),
        }
    }
    alerts
}

fn parse_raw(row: &AlertRow) -> serde_json::Value {
    serde_json::from_str(&row.raw).expect("behavior alert raw must be valid JSON")
}

async fn prepare_store(database: &str) -> (ClickHouseStore, support::TestDatabaseGuard) {
    sentinel::logging::init_tracing();
    let guard = support::TestDatabaseGuard::new(clickhouse_config(database), database);
    let store = ClickHouseStore::connect(&clickhouse_config(database))
        .await
        .unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();
    (store, guard)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn all_four_models_emit_contract_alerts_with_enrichment() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    // Enrichment uses a temporary SQLite file so Enricher::load exercises the
    // real asset lookup path (GeoIP disabled).
    let root = TempRoot::new("enrich");
    let sqlite_path = root.path.join("sentinel.db");
    let file_store = SqliteStore::connect(&sqlite_path).await.unwrap();
    file_store.migrate().await.unwrap();
    let assets = AssetService::load(file_store.pool().clone()).await.unwrap();
    assets
        .create_asset(&NewAsset {
            name: "miner-host".to_owned(),
            group: Some("office".to_owned()),
            criticality: Criticality::High,
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("miner-host", "10.0.0.7", None)
        .await
        .unwrap();
    assets
        .create_asset(&NewAsset {
            name: "pool-net".to_owned(),
            group: Some("external".to_owned()),
            criticality: Criticality::Critical,
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("pool-net", "203.0.113.0/24", None)
        .await
        .unwrap();
    let mut enricher_config = Config::default();
    enricher_config.storage.sqlite.path = sqlite_path;
    enricher_config.geoip = GeoIpConfig {
        dir: root.path.join("geoip"),
        enabled: false,
        warning_days: 45,
    };
    let enricher = Enricher::load(&enricher_config).await;

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        ..Default::default()
    };

    let mut flows = Vec::new();
    let mut dns = Vec::new();

    // Beacon: 12 flows every 60s (660s span), score ~80.
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        flows.push(flow_row(
            ts,
            "10.0.0.10",
            "198.51.100.20",
            8443,
            "TCP",
            2_000,
        ));
    }

    // Mining: 6 small fixed-size flows to pool port 3333 plus a matching DNS
    // mining domain; score 100.
    for index in 0..6 {
        let ts = now - ChronoDuration::seconds(300) + ChronoDuration::seconds(index * 30);
        flows.push(flow_row(ts, "10.0.0.7", "203.0.113.9", 3333, "TCP", 150));
        dns.push(dns_row(
            ts,
            "10.0.0.7",
            "10.0.0.53",
            "stratum.example-miner.test",
            "A",
            "NOERROR",
        ));
    }

    // Scan: one source hits 16 ports in the 60s scan window.
    for port in 20..=35u16 {
        flows.push(flow_row(
            now - ChronoDuration::seconds(15),
            "10.0.0.30",
            "198.51.100.77",
            port,
            "TCP",
            60,
        ));
    }

    // DNS tunnel: 25 long random-looking names under the same base domain.
    let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
    for index in 0..25 {
        let ts = now - ChronoDuration::seconds(50);
        dns.push(dns_row(
            ts,
            "10.0.0.5",
            "10.0.0.53",
            &format!("{random}{index:02}.tunnel.example.com"),
            if index % 5 == 0 { "TXT" } else { "A" },
            if index % 4 == 0 {
                "NXDOMAIN"
            } else {
                "NOERROR"
            },
        ));
    }

    insert_flows(&store, &flows).await;
    insert_dns(&store, &dns).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(&enricher),
        &tx,
        now,
    )
    .await
    .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.deferred, 0);
    assert_eq!(alerts.len(), 4, "expected beacon/dns_tunnel/mining/scan");
    assert_eq!(outcome.emitted, 4);

    let mut by_signature: HashMap<u32, &AlertRow> = HashMap::new();
    for alert in &alerts {
        assert!(
            by_signature.insert(alert.signature_id, alert).is_none(),
            "duplicate signature {:?}",
            alert.signature_id
        );
    }
    let expected: [(u32, &str, &str, &str); 4] = [
        (SIG_BEACON, "beacon", "周期信标", "行为检测：周期性信标通信"),
        (
            SIG_DNS_TUNNEL,
            "dns_tunnel",
            "DNS 隧道",
            "行为检测：DNS 隧道或隐蔽信道",
        ),
        (
            SIG_MINING,
            "mining",
            "疑似挖矿",
            "行为检测：疑似加密货币挖矿通信",
        ),
        (SIG_SCAN, "scan", "端口扫描", "行为检测：端口或主机扫描"),
    ];
    let mut unique_ids = HashSet::new();
    for (signature_id, model, model_name, signature) in expected {
        let alert = by_signature
            .get(&signature_id)
            .unwrap_or_else(|| panic!("missing alert for {model}"));
        assert_eq!(alert.sensor_id, SENSOR);
        assert_eq!(alert.ts, now, "alert ts must be the round time");
        assert_eq!(alert.signature_id, signature_id);
        assert_eq!(alert.signature, signature);
        assert_eq!(alert.rule_source, "behavior");
        assert_eq!(alert.event_type, "behavior");
        assert_eq!(alert.category, "行为检测");
        assert_eq!(alert.action, "allowed");
        assert_eq!(alert.rule_direction, "to_server");
        assert_eq!(alert.flow_id, 0);
        assert_eq!(alert.community_id, "");
        assert_eq!(alert.pcap_ref, "");
        assert_eq!(alert.attack_target, "");
        assert!(alert.cve.is_empty());
        assert!(unique_ids.insert(alert.alert_id), "alert_id must be unique");
        assert_ne!(alert.alert_id, 0);
        assert_eq!(
            alert.tags,
            vec!["行为检测".to_owned(), model_name.to_owned()]
        );
        assert!((2..=4).contains(&alert.severity));
        let raw = parse_raw(alert);
        assert_eq!(raw["event_type"], "behavior");
        let behavior_raw = &raw["behavior"];
        assert_eq!(behavior_raw["model"], model);
        assert_eq!(behavior_raw["model_name"], model_name);
        let score = behavior_raw["score"].as_u64().unwrap();
        assert!(score <= 100);
        let confidence = behavior_raw["confidence"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&confidence));
        assert!((confidence - score as f64 / 100.0).abs() < 0.02);
        let expected_severity = if score >= 85 {
            2
        } else if score >= 70 {
            3
        } else {
            4
        };
        assert_eq!(u64::from(alert.severity), expected_severity);
        assert_eq!(alert.confidence, format!("{confidence:.2}"));
        assert_eq!(
            behavior_raw["window_end"].as_str().unwrap(),
            sentinel::behavior::models::rfc3339(now)
        );
        assert_eq!(
            behavior_raw["window_start"].as_str().unwrap(),
            sentinel::behavior::models::rfc3339(now - ChronoDuration::seconds(3_600))
        );
        let summary = behavior_raw["summary"].as_str().unwrap();
        assert!(!summary.is_empty());
        assert!(
            !alert.raw.contains("/home/"),
            "raw must not carry local paths"
        );
        assert!(
            !alert.raw.contains("Suricata"),
            "raw must not carry upstream brand names"
        );
        let evidence = &behavior_raw["evidence"];
        match model {
            "beacon" => {
                for key in [
                    "connections",
                    "duration_secs",
                    "interval_median_secs",
                    "interval_stddev_secs",
                    "jitter",
                    "bytes_toserver",
                    "bytes_toclient",
                ] {
                    assert!(evidence.get(key).is_some(), "beacon evidence missing {key}");
                }
                assert_eq!(evidence["connections"], 12);
            }
            "dns_tunnel" => {
                for key in [
                    "queries",
                    "unique_queries",
                    "base_domain",
                    "avg_subdomain_len",
                    "max_subdomain_len",
                    "max_label_depth",
                    "entropy",
                    "txt_null_queries",
                    "failure_ratio",
                    "sample_queries",
                ] {
                    assert!(
                        evidence.get(key).is_some(),
                        "dns_tunnel evidence missing {key}"
                    );
                }
                assert_eq!(evidence["base_domain"], "example.com");
                assert_eq!(evidence["queries"], 25);
                let samples = evidence["sample_queries"].as_array().unwrap();
                assert!(samples.len() <= 3 && !samples.is_empty());
            }
            "mining" => {
                for key in [
                    "connections",
                    "median_bytes",
                    "byte_cv",
                    "pool_port",
                    "reasons",
                    "domain",
                    "trigger",
                    "strong_domain",
                    "domain_match",
                    "small_share",
                    "periodic",
                    "interval_median_secs",
                    "interval_jitter",
                ] {
                    assert!(evidence.get(key).is_some(), "mining evidence missing {key}");
                }
                assert_eq!(evidence["pool_port"], true);
                assert_eq!(evidence["trigger"], "pool_port+strong_domain");
                assert_eq!(evidence["strong_domain"], true);
                assert_eq!(evidence["domain_match"], "strong");
                assert_eq!(evidence["small_share"], true);
                assert_eq!(evidence["periodic"], true);
                assert!(evidence["interval_median_secs"].as_f64().unwrap() > 29.9);
                assert!(evidence["interval_jitter"].as_f64().unwrap() < 0.01);
                assert_eq!(evidence["connections"], 6);
                assert_eq!(evidence["domain"], "stratum.example-miner.test");
                assert!(!evidence["reasons"].as_array().unwrap().is_empty());
                assert_eq!(alert.src_asset, "miner-host");
                assert_eq!(alert.dst_asset, "pool-net");
                assert_eq!(alert.asset_group, "external");
                assert_eq!(alert.criticality, "critical");
            }
            "scan" => {
                for key in [
                    "ports",
                    "hosts",
                    "flows",
                    "window_secs",
                    "sample_ports",
                    "sample_hosts",
                ] {
                    assert!(evidence.get(key).is_some(), "scan evidence missing {key}");
                }
                assert_eq!(evidence["ports"], 16);
                assert_eq!(evidence["window_secs"], 60);
            }
            other => panic!("unexpected model {other}"),
        }
    }
    assert_eq!(alerts.len(), 4);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn cooldown_baseline_new_keys_and_max_alerts_work() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let mut behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 10,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        scan_min_ports: 65_535,
        scan_min_hosts: 100_000,
        ..Default::default()
    };

    // Existing internal host/service plus a periodic beacon that does not
    // overlap with discovery host/service keys.
    let mut flows = vec![flow_row(
        now - ChronoDuration::seconds(30),
        "10.1.0.10",
        "10.1.0.20",
        445,
        "TCP",
        500,
    )];
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        flows.push(flow_row(ts, "10.2.0.1", "203.0.113.50", 8443, "TCP", 100));
    }
    insert_flows(&store, &flows).await;

    let (tx, mut rx) = mpsc::channel(64);

    // Round 1: beacon alerts; host/service discovery only seeds the baseline.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_BEACON);
    assert_eq!(outcome.baseline_hosts, 3, "10.1.0.10, 10.1.0.20, 10.2.0.1");
    assert_eq!(outcome.baseline_services, 1);
    let host_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'host'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(host_count, 3);

    // Round 2 (same round time): the beacon finding is in cooldown.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert!(outcome.skipped_cooldown >= 1);

    // Round 3 (cooldown expired): the same beacon alerts again.
    let later = now + ChronoDuration::seconds(121);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_BEACON);
    assert_eq!(alerts[0].ts, later);

    // Round 4: a new internal host only talking to the already-seen service
    // produces exactly one new-host alert after the baseline.
    insert_flows(
        &store,
        &[flow_row(
            later - ChronoDuration::seconds(10),
            "10.1.0.30",
            "10.1.0.20",
            445,
            "TCP",
            500,
        )],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(alerts.len(), 1, "only the new host should alert");
    assert_eq!(alerts[0].signature_id, SIG_NEW_HOST);
    let raw = parse_raw(&alerts[0]);
    assert_eq!(raw["event_type"], "behavior");
    assert_eq!(raw["behavior"]["model"], "new_host");
    assert_eq!(raw["behavior"]["model_name"], "内网新主机");
    assert_eq!(raw["behavior"]["evidence"]["host"], "10.1.0.30");
    assert_eq!(raw["behavior"]["evidence"]["observed_flows"], 1);
    assert_eq!(alerts[0].proto, "ip");
    assert!(!alerts[0].proto.trim().is_empty());
    assert_eq!(outcome.emitted, 1);
    let seen_new: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key = '10.1.0.30'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seen_new, 1);
    let service_observed: i64 = sqlx::query_scalar(
        "SELECT observed_count FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'service' AND seen_key = '10.1.0.20|445|TCP'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(service_observed, 2);

    // Round 5: max_alerts_per_run = 1 with two unseen hosts emits one and
    // defers the other without recording its seen key.
    behavior.max_alerts_per_run = 1;
    insert_flows(
        &store,
        &[
            flow_row(
                later - ChronoDuration::seconds(8),
                "10.1.0.50",
                "10.1.0.20",
                445,
                "TCP",
                500,
            ),
            flow_row(
                later - ChronoDuration::seconds(7),
                "10.1.0.51",
                "10.1.0.20",
                445,
                "TCP",
                500,
            ),
        ],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_HOST);
    assert_eq!(outcome.emitted, 1);
    assert!(outcome.deferred >= 1, "{outcome:?}");
    let seen_new_hosts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key IN ('10.1.0.50', '10.1.0.51')",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        seen_new_hosts, 1,
        "deferred new host must not be marked seen"
    );

    // Round 6: the deferred host is still unseen and now alerts.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_HOST);
    assert_eq!(outcome.emitted, 1);
    let seen_new_hosts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key IN ('10.1.0.50', '10.1.0.51')",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seen_new_hosts, 2);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn internal_discovery_prefilters_before_limit_and_bounds_fields() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let config = sentinel::config::BehaviorConfig {
        query_timeout_ms: 10_000,
        ..Default::default()
    };
    let now = Utc::now();
    let ts = now - ChronoDuration::seconds(30);
    let start = now - ChronoDuration::seconds(120);
    let end = now + ChronoDuration::seconds(1);

    // More than DISCOVERY_ROW_LIMIT (2000) external sources/destinations plus
    // two internal hosts and one internal service. The SQL internal-address
    // filter must run before LIMIT so the internal rows are not pushed out.
    let mut flows = Vec::with_capacity(2002);
    for index in 0..2001u32 {
        let src = format!("198.51.{}.{}", index / 256, index % 256);
        let dest = format!("203.0.{}.{}", index / 256, index % 256);
        flows.push(flow_row(ts, &src, &dest, 80, "TCP", 100));
    }
    flows.push(flow_row(ts, "10.9.0.1", "10.9.0.2", 445, "TCP", 500));
    flows.push(flow_row(ts, "fd12::1", "fe80::1", 8443, "TCP", 500));
    flows.push(flow_row(ts, "fec0::1", "2001:db8::1", 80, "TCP", 100));
    let long_proto = "TCP".repeat(200);
    flows.push(flow_row(ts, "10.9.0.1", "10.9.9.9", 9999, &long_proto, 500));
    insert_flows(&store, &flows).await;

    let hosts = queries::fetch_host_observations(&store, SENSOR, start, end, &config)
        .await
        .unwrap();
    assert!(
        hosts.iter().all(|host| models::is_internal_ip(host.host)),
        "external hosts must be filtered in SQL: {hosts:?}"
    );
    let host_set: HashSet<String> = hosts.iter().map(|host| host.host.to_string()).collect();
    assert!(host_set.contains("10.9.0.1"), "{hosts:?}");
    assert!(host_set.contains("10.9.0.2"), "{hosts:?}");
    assert!(host_set.contains("fd12::1"), "{hosts:?}");
    assert!(host_set.contains("fe80::1"), "{hosts:?}");
    assert!(!host_set.contains("fec0::1"), "{hosts:?}");
    assert!(!host_set.contains("2001:db8::1"), "{hosts:?}");

    let services = queries::fetch_service_observations(&store, SENSOR, start, end, &config)
        .await
        .unwrap();
    assert_eq!(services.len(), 2, "{services:?}");
    assert!(
        services
            .iter()
            .any(|obs| obs.dest_ip.to_string() == "10.9.0.2" && obs.dest_port == 445),
        "{services:?}"
    );
    assert!(
        services
            .iter()
            .any(|obs| obs.dest_ip.to_string() == "fe80::1" && obs.dest_port == 8443),
        "{services:?}"
    );
    assert!(
        services
            .iter()
            .all(|obs| obs.dest_ip.to_string() != "10.9.9.9"),
        "overlong proto rows must be filtered before aggregation: {services:?}"
    );

    // Overlong DNS/TLS/HTTP strings are filtered out at query time.
    let long_dns = format!("stratum.{}", "a".repeat(300));
    let long_sni = format!("stratum.{}", "b".repeat(300));
    let long_host = format!("mining.{}", "c".repeat(300));
    let mut bad_query_type = dns_row(
        ts,
        "10.0.0.5",
        "10.0.0.53",
        "badtype.example.com",
        "A",
        "NOERROR",
    );
    bad_query_type.query_type = "A".repeat(300);
    let mut bad_rcode = dns_row(
        ts,
        "10.0.0.5",
        "10.0.0.53",
        "badrcode.example.com",
        "A",
        "NOERROR",
    );
    bad_rcode.rcode = "N".repeat(300);
    let mut bad_proto_dns = dns_row(
        ts,
        "10.0.0.5",
        "10.0.0.53",
        "badproto.example.com",
        "A",
        "NOERROR",
    );
    bad_proto_dns.proto = "U".repeat(300);

    let mut huge_answers = dns_row(
        ts,
        "10.0.0.6",
        "10.0.0.53",
        "stratum.answers.example.com",
        "A",
        "NOERROR",
    );
    huge_answers.answers = vec!["x".repeat(5_000), "203.0.113.9".to_owned()];
    let mut all_huge_answers = dns_row(
        ts,
        "10.0.0.6",
        "10.0.0.53",
        "stratum.huge-answers.example.com",
        "A",
        "NOERROR",
    );
    all_huge_answers.answers = vec!["y".repeat(5_000); 32];

    insert_dns(
        &store,
        &[
            dns_row(
                ts,
                "10.0.0.5",
                "10.0.0.53",
                "normal.example.com",
                "A",
                "NOERROR",
            ),
            dns_row(ts, "10.0.0.5", "10.0.0.53", &long_dns, "A", "NOERROR"),
            bad_query_type,
            bad_rcode,
            bad_proto_dns,
            huge_answers,
            all_huge_answers,
        ],
    )
    .await;
    insert_tls(
        &store,
        &[
            tls_row(
                ts,
                "10.0.0.6",
                "203.0.113.6",
                443,
                "stratum.example-miner.test",
            ),
            tls_row(ts, "10.0.0.6", "203.0.113.6", 443, &long_sni),
        ],
    )
    .await;
    insert_http(
        &store,
        &[
            http_row(ts, "10.0.0.8", "203.0.113.8", 80, "web.example.com"),
            http_row(ts, "10.0.0.8", "203.0.113.8", 80, &long_host),
        ],
    )
    .await;

    let dns_queries = queries::fetch_dns_queries(&store, SENSOR, start, end, &config)
        .await
        .unwrap();
    assert!(
        dns_queries
            .iter()
            .any(|row| row.query == "normal.example.com")
    );
    assert!(
        dns_queries.iter().all(|row| row.query.len() <= 255),
        "overlong DNS queries must be filtered in SQL"
    );
    assert!(
        dns_queries.iter().all(|row| row.query_type.len() <= 64
            && row.rcode.len() <= 64
            && row.proto.len() <= 64)
    );
    assert!(dns_queries.iter().all(|row| row.query != long_dns
        && row.query != "badtype.example.com"
        && row.query != "badrcode.example.com"
        && row.query != "badproto.example.com"));

    let domains = queries::fetch_mining_domains(&store, SENSOR, start, end, &config)
        .await
        .unwrap();
    assert!(
        domains
            .iter()
            .all(|obs| obs.domain.len() <= 255 && obs.proto.len() <= 64),
        "overlong domain evidence must be filtered in SQL"
    );
    assert!(
        domains
            .iter()
            .any(|obs| obs.source == "tls" && obs.domain == "stratum.example-miner.test"),
        "{domains:?}"
    );
    assert!(
        domains
            .iter()
            .any(|obs| obs.source == "http" && obs.domain == "web.example.com"),
        "{domains:?}"
    );
    assert!(
        domains
            .iter()
            .all(|obs| obs.domain != long_dns && obs.domain != long_sni && obs.domain != long_host)
    );
    assert!(
        domains.iter().any(|obs| {
            obs.source == "dns"
                && obs.domain == "stratum.answers.example.com"
                && obs.dest_ip.to_string() == "203.0.113.9"
        }),
        "bounded answers must keep the valid IP after huge entries are filtered: {domains:?}"
    );
    assert!(
        domains.iter().any(|obs| {
            obs.source == "dns"
                && obs.domain == "stratum.huge-answers.example.com"
                && obs.dest_ip.to_string() == "10.0.0.53"
                && obs.dest_port == 53
        }),
        "all-huge answers must fall back to the DNS server without pulling unbounded data: {domains:?}"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn periodic_infrastructure_traffic_is_excluded_and_strong_mining_still_alerts() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        dns_tunnel_enabled: false,
        discovery_scan_enabled: false,
        ..Default::default()
    };

    let mut flows = Vec::new();
    let mut dns = Vec::new();

    // DHCPv6 from a link-local source to the all-DHCP-agents multicast group:
    // 30 fixed-size flows (54 bytes per direction, 108 bytes per flow) with
    // median interval 117.5s and jitter ~0.23.
    let mut dhcpv6_intervals = vec![78_600i64; 7];
    dhcpv6_intervals.extend(vec![117_500i64; 15]);
    dhcpv6_intervals.extend(vec![156_400i64; 7]);
    let mut cursor = now - ChronoDuration::seconds(3_500);
    let mut dhcpv6_ts = vec![cursor];
    for interval in dhcpv6_intervals {
        cursor += ChronoDuration::milliseconds(interval);
        dhcpv6_ts.push(cursor);
    }
    for ts in dhcpv6_ts {
        let mut row = flow_row(ts, "fe80::be24:11ff:fec5:8bc9", "ff02::1:2", 547, "UDP", 54);
        row.app_proto = "dhcpv6".to_owned();
        flows.push(row);
    }

    // NTP: periodic small UDP flows to port 123.
    for index in 0..20 {
        let ts = now - ChronoDuration::seconds(1_200) + ChronoDuration::seconds(index * 60);
        let mut row = flow_row(ts, "10.0.0.20", "198.51.100.123", 123, "UDP", 90);
        row.app_proto = "ntp".to_owned();
        flows.push(row);
    }

    // mDNS: periodic multicast flows to port 5353.
    for index in 0..15 {
        let ts = now - ChronoDuration::seconds(1_000) + ChronoDuration::seconds(index * 60);
        flows.push(flow_row(ts, "10.0.0.30", "224.0.0.251", 5353, "UDP", 90));
    }

    // ICMPv6/NDP-shaped periodic flows on an unrelated port are excluded by
    // the protocol filter in both SQL and models.
    for index in 0..20 {
        let ts = now - ChronoDuration::seconds(1_200) + ChronoDuration::seconds(index * 60);
        flows.push(flow_row(
            ts,
            "10.0.0.40",
            "198.51.100.40",
            8443,
            "ICMPv6",
            80,
        ));
    }

    // SQL-only address exclusions: the destination address alone triggers
    // the exclusion while ports and protocols stay otherwise eligible. Twelve
    // periodic connections also satisfy the beacon minimum if SQL filtering
    // were broken.
    for (src, dest, port, proto) in [
        ("10.0.0.10", "169.254.1.2", 8080, "TCP"),
        ("10.0.0.10", "224.0.0.1", 8080, "UDP"),
        ("10.0.0.10", "255.255.255.255", 8080, "UDP"),
        ("2001:db8::10", "fe80::1", 443, "TCP"),
        ("10.0.0.11", "::ffff:169.254.1.2", 8080, "TCP"),
    ] {
        for offset in 0..12 {
            let ts = now - ChronoDuration::seconds(900) + ChronoDuration::seconds(offset * 60);
            flows.push(flow_row(ts, src, dest, port, proto, 60));
        }
    }

    // Only app_proto=dns excludes this otherwise eligible tuple (UDP, public
    // destination, non-service port); twelve connections meet the beacon minimum.
    for offset in 0..12 {
        let ts = now - ChronoDuration::seconds(900) + ChronoDuration::seconds(60 + offset * 60);
        let mut row = flow_row(ts, "10.0.0.12", "198.51.100.40", 8443, "UDP", 60);
        row.app_proto = "dns".to_owned();
        flows.push(row);
    }

    // Overlong app_proto is filtered by the SQL length bound before aggregation.
    for offset in 0..12 {
        let ts = now - ChronoDuration::seconds(900) + ChronoDuration::seconds(120 + offset * 60);
        let mut row = flow_row(ts, "10.0.0.95", "198.51.100.95", 8443, "TCP", 60);
        row.app_proto = "x".repeat(300);
        flows.push(row);
    }

    // Positive control: ordinary unicast traffic on a non-service port is not
    // excluded by SQL. It has no strong mining signal, so it must not alert.
    for offset in 0..6 {
        let ts = now - ChronoDuration::seconds(300) + ChronoDuration::seconds(offset * 30);
        flows.push(flow_row(ts, "10.0.0.90", "198.51.100.90", 8443, "TCP", 60));
    }

    // Legitimate mining signals: a pool-port flow and a strong-domain DNS
    // source with no flow candidate.
    for index in 0..6 {
        let ts = now - ChronoDuration::seconds(300) + ChronoDuration::seconds(index * 30);
        flows.push(flow_row(ts, "10.0.0.70", "203.0.113.9", 3333, "TCP", 150));
    }
    for index in 0..6 {
        let ts = now - ChronoDuration::seconds(60) + ChronoDuration::seconds(index * 5);
        dns.push(dns_row(
            ts,
            "10.0.0.80",
            "10.0.0.53",
            "stratum.strong-domain.example",
            "A",
            "NOERROR",
        ));
    }

    insert_flows(&store, &flows).await;
    insert_dns(&store, &dns).await;

    let start = now - ChronoDuration::seconds(3_600);
    let beacon_obs = queries::fetch_beacon(&store, SENSOR, start, now, &behavior)
        .await
        .unwrap();
    assert!(
        beacon_obs.is_empty(),
        "DHCPv6/NTP/mDNS/ICMPv6/address/app_proto traffic must be filtered before beacon aggregation: {beacon_obs:?}"
    );
    let mining_flows = queries::fetch_mining_flows(&store, SENSOR, start, now, &behavior)
        .await
        .unwrap();
    assert_eq!(
        mining_flows.len(),
        2,
        "only the pool-port flow and the ordinary unicast positive control may survive SQL filtering: {mining_flows:?}"
    );
    assert!(
        mining_flows
            .iter()
            .any(|obs| obs.src_ip.to_string() == "10.0.0.70" && obs.dest_port == 3333),
        "pool-port flow missing: {mining_flows:?}"
    );
    assert!(
        mining_flows
            .iter()
            .any(|obs| obs.src_ip.to_string() == "10.0.0.90" && obs.dest_port == 8443),
        "ordinary unicast positive control must not be excluded: {mining_flows:?}"
    );

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 2, "{outcome:?}");
    assert_eq!(
        alerts.len(),
        2,
        "expected pool-port and strong-domain alerts"
    );
    assert!(alerts.iter().all(|alert| alert.signature_id == SIG_MINING));
    let mut triggers = HashSet::new();
    for alert in &alerts {
        let raw = parse_raw(alert);
        let evidence = &raw["behavior"]["evidence"];
        for key in [
            "connections",
            "median_bytes",
            "byte_cv",
            "pool_port",
            "reasons",
            "domain",
            "trigger",
            "strong_domain",
            "domain_match",
            "small_share",
            "periodic",
        ] {
            assert!(evidence.get(key).is_some(), "mining evidence missing {key}");
        }
        let trigger = evidence["trigger"].as_str().unwrap();
        triggers.insert(trigger.to_owned());
        match trigger {
            "pool_port" => {
                for key in ["interval_median_secs", "interval_jitter"] {
                    assert!(
                        evidence.get(key).is_some(),
                        "flow mining evidence missing {key}"
                    );
                }
                assert_eq!(evidence["pool_port"], true);
                assert_eq!(evidence["strong_domain"], false);
                assert_eq!(evidence["domain_match"], "none");
                assert_eq!(evidence["small_share"], true);
                assert_eq!(evidence["periodic"], true);
            }
            "strong_domain" => {
                for key in ["interval_median_secs", "interval_jitter"] {
                    assert!(
                        evidence.get(key).is_none(),
                        "domain-only mining evidence must not write {key}"
                    );
                }
                assert_eq!(evidence["pool_port"], false);
                assert_eq!(evidence["strong_domain"], true);
                assert_eq!(evidence["domain_match"], "strong");
                assert_eq!(evidence["domain"], "stratum.strong-domain.example");
                assert_eq!(evidence["small_share"], false);
                assert_eq!(evidence["periodic"], false);
            }
            other => panic!("unexpected mining trigger {other}"),
        }
        let summary = raw["behavior"]["summary"].as_str().unwrap();
        assert!(
            summary.contains("触发信号："),
            "summary must name the strong trigger: {summary}"
        );
        assert!(!summary.contains("fe80:"));
        assert!(!summary.contains("ff02:"));
    }
    assert_eq!(triggers.len(), 2, "{triggers:?}");
}
