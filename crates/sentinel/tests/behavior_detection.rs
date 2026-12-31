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
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::behavior::{
    SIG_BEACON, SIG_DNS_TUNNEL, SIG_EXFIL, SIG_MINING, SIG_NEW_ASN, SIG_NEW_DOMAIN,
    SIG_NEW_FINGERPRINT, SIG_NEW_HOST, SIG_NEW_SERVICE, SIG_SCAN, SIG_SELF_SIGNED, models, queries,
    run_round,
};
use sentinel::config::{ClickHouseConfig, Config, GeoIpConfig};
use sentinel::enrich::Enricher;
use sentinel::enrich::asset::{AssetService, Criticality, NewAsset};
use sentinel::enrich::geoip::{DatabaseKind, GeoDatabase, GeoIp, GeoIpFile, GeoIpStore, GeoRecord};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TableRow, TlsRow};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel_eve::EventTypeMap;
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

#[allow(clippy::too_many_arguments)]
fn exfil_flow_row(
    ts: DateTime<Utc>,
    src: &str,
    dest: &str,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
    duration_secs: i64,
    bytes_toserver: u64,
    bytes_toclient: u64,
) -> FlowRow {
    let mut row = flow_row(ts, src, dest, dest_port, proto, bytes_toserver);
    row.app_proto = app_proto.to_owned();
    row.bytes_toserver = bytes_toserver;
    row.bytes_toclient = bytes_toclient;
    row.flow_start = ts - ChronoDuration::seconds(duration_secs);
    row.flow_end = ts;
    row
}

struct FakeGeoDatabase {
    file: GeoIpFile,
    records: HashMap<IpAddr, GeoRecord>,
}

impl GeoDatabase for FakeGeoDatabase {
    fn kind(&self) -> DatabaseKind {
        self.file.kind()
    }

    fn file(&self) -> &GeoIpFile {
        &self.file
    }

    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, String> {
        Ok(self.records.get(&ip).cloned())
    }
}

fn fake_geo_file(version: &str) -> GeoIpFile {
    GeoIpFile {
        path: PathBuf::from(format!("/fake/{version}.mmdb")),
        source: "test".to_owned(),
        version: version.to_owned(),
        build_date: None,
        sha256: "00".repeat(32),
        bytes: 1,
    }
}

fn fake_asn_enricher() -> Arc<Enricher> {
    let mut city_records = HashMap::new();
    let mut asn_records = HashMap::new();
    for (ip_text, country, asn, org) in [
        ("198.51.100.10", "US", 64_500u32, "Seed Org"),
        ("198.51.100.20", "NL", 64_501, "New Org"),
        ("198.51.100.30", "DE", 64_502, "Noise Org"),
    ] {
        let ip: IpAddr = ip_text.parse().unwrap();
        city_records.insert(
            ip,
            GeoRecord {
                country: country.to_owned(),
                city: "Test City".to_owned(),
                asn: 0,
                org: "Test Country".to_owned(),
            },
        );
        asn_records.insert(
            ip,
            GeoRecord {
                country: String::new(),
                city: String::new(),
                asn,
                org: org.to_owned(),
            },
        );
    }
    let city = Arc::new(FakeGeoDatabase {
        file: fake_geo_file("GeoLite2-City"),
        records: city_records,
    });
    let asn = Arc::new(FakeGeoDatabase {
        file: fake_geo_file("GeoLite2-ASN"),
        records: asn_records,
    });
    let store = GeoIpStore::from_geoip(Arc::new(GeoIp::from_databases(Some(city), Some(asn))));
    Enricher::from_parts(None, None, None, store, EventTypeMap::builtin())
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

    // Beacon: 12 connections every 60s (660s span), score ~80, each with its
    // own ephemeral source port.
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        let mut row = flow_row(ts, "10.0.0.10", "198.51.100.20", 8443, "TCP", 2_000);
        row.src_port = 41000 + index as u16;
        flows.push(row);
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
                    "packets_toclient",
                    "total_packets",
                    "source_destinations",
                ] {
                    assert!(evidence.get(key).is_some(), "beacon evidence missing {key}");
                }
                assert_eq!(evidence["connections"], 12);
                assert_eq!(evidence["packets_toclient"], 24);
                assert_eq!(evidence["total_packets"], 48);
                assert_eq!(evidence["source_destinations"], 1);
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
                    "sources",
                    "ports",
                    "flows",
                    "window_secs",
                    "sample_ports",
                    "sample_sources",
                ] {
                    assert!(evidence.get(key).is_some(), "scan evidence missing {key}");
                }
                assert_eq!(evidence["sources"], 1);
                assert_eq!(evidence["ports"], 16);
                assert_eq!(evidence["window_secs"], 60);
                assert_eq!(alert.dest_ip, ip_bytes("198.51.100.77"));
                assert_eq!(alert.src_ip, ip_bytes("10.0.0.30"));
            }
            other => panic!("unexpected model {other}"),
        }
    }
    assert_eq!(alerts.len(), 4);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn dns_tunnel_source_scope_excludes_public_sources_and_allows_manual_assets() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let assets = AssetService::load(sqlite.pool().clone()).await.unwrap();
    assets
        .create_asset(&NewAsset {
            name: "public-resolver-edge".to_owned(),
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("public-resolver-edge", "203.0.113.0/24", None)
        .await
        .unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        beacon_enabled: false,
        dns_tunnel_enabled: true,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    // Three long-name query bursts: a public resolver source (not an asset,
    // must be ignored), an internal source, and a public source covered by a
    // manually maintained asset network. TXT/NXDOMAIN queries carry the covert
    // channel signal required by the DNS tunnel gate.
    let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
    let cases = [
        ("223.5.5.5", "public-noise.test"),
        ("10.0.0.5", "internal-tunnel.test"),
        ("203.0.113.50", "asset-tunnel.test"),
    ];
    let mut dns = Vec::new();
    for (src, base) in cases {
        for index in 0..25 {
            dns.push(dns_row(
                now - ChronoDuration::seconds(50),
                src,
                "223.5.5.5",
                &format!("{random}{index:02}.{base}"),
                if index % 5 == 0 { "TXT" } else { "A" },
                if index % 4 == 0 {
                    "NXDOMAIN"
                } else {
                    "NOERROR"
                },
            ));
        }
    }
    // Pure A/NOERROR CDN-shaped random subdomains from an internal source:
    // fetched by SQL but filtered by the model's hidden-channel gate.
    let cdn_src = "10.0.0.6";
    for index in 0..25 {
        dns.push(dns_row(
            now - ChronoDuration::seconds(50),
            cdn_src,
            "223.5.5.5",
            &format!("{random}{index:02}.azurefd.net"),
            "A",
            "NOERROR",
        ));
    }
    insert_dns(&store, &dns).await;

    let scope = models::DnsSourceScope::from_asset_cidrs(["203.0.113.0/24"]).unwrap();
    let fetched = queries::fetch_dns_queries(
        &store,
        SENSOR,
        now - ChronoDuration::seconds(60),
        now,
        &behavior,
        &scope,
    )
    .await
    .unwrap();
    assert!(
        fetched
            .iter()
            .any(|obs| obs.src_ip == "10.0.0.5".parse::<IpAddr>().unwrap()),
        "internal source must be fetched: {fetched:?}"
    );
    assert!(
        fetched
            .iter()
            .any(|obs| obs.src_ip == "203.0.113.50".parse::<IpAddr>().unwrap()),
        "manual asset source must be fetched: {fetched:?}"
    );
    assert!(
        fetched
            .iter()
            .any(|obs| obs.src_ip == cdn_src.parse::<IpAddr>().unwrap()),
        "CDN-shaped internal source must be fetched so the model gate is exercised: {fetched:?}"
    );
    assert!(
        fetched
            .iter()
            .all(|obs| obs.src_ip != "223.5.5.5".parse::<IpAddr>().unwrap()),
        "public source must be filtered in SQL: {fetched:?}"
    );

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.deferred, 0);
    assert_eq!(outcome.emitted, 2, "internal + manual asset sources only");
    assert_eq!(alerts.len(), 2);
    let mut bases: HashMap<[u8; 16], String> = HashMap::new();
    for alert in &alerts {
        assert_eq!(alert.signature_id, SIG_DNS_TUNNEL);
        let raw = parse_raw(alert);
        assert_eq!(raw["behavior"]["model"], "dns_tunnel");
        assert_eq!(raw["behavior"]["evidence"]["queries"], 25);
        bases.insert(
            alert.src_ip,
            raw["behavior"]["evidence"]["base_domain"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    assert_eq!(
        bases.get(&ip_bytes("10.0.0.5")).map(String::as_str),
        Some("internal-tunnel.test")
    );
    assert_eq!(
        bases.get(&ip_bytes("203.0.113.50")).map(String::as_str),
        Some("asset-tunnel.test")
    );
    assert!(!bases.contains_key(&ip_bytes("223.5.5.5")));
    assert!(
        !bases.contains_key(&ip_bytes(cdn_src)),
        "pure A/NOERROR CDN random subdomains must not alert"
    );
    assert!(
        !bases.values().any(|base| base == "azurefd.net"),
        "azurefd.net CDN shape must not alert"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn dns_tunnel_requires_minimum_unique_query_names_in_sql_path() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        beacon_enabled: false,
        dns_tunnel_enabled: true,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
    let mut dns = Vec::new();
    for (base, unique_names) in [("seven-tunnel.com", 7usize), ("eight-tunnel.com", 8usize)] {
        for index in 0..unique_names {
            for _ in 0..4 {
                dns.push(dns_row(
                    now - ChronoDuration::seconds(50),
                    "10.0.0.5",
                    "223.5.5.5",
                    &format!("{random}{index:02}.{base}"),
                    "TXT",
                    "NXDOMAIN",
                ));
            }
        }
    }
    insert_dns(&store, &dns).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_DNS_TUNNEL);
    let raw = parse_raw(&alerts[0]);
    let evidence = &raw["behavior"]["evidence"];
    assert_eq!(evidence["base_domain"], "eight-tunnel.com");
    assert_eq!(evidence["unique_queries"], 8);
    assert_eq!(evidence["queries"], 32);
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
        let mut row = flow_row(ts, "10.2.0.1", "203.0.113.50", 8443, "TCP", 100);
        row.src_port = 41000 + index as u16;
        flows.push(row);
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
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key != '__baseline__'",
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
    // produces exactly one new-host alert after the baseline (three valid
    // flows meet the new-host minimum).
    let mut round4 = Vec::new();
    for offset in 0..3 {
        round4.push(flow_row(
            later - ChronoDuration::seconds(10 + offset),
            "10.1.0.30",
            "10.1.0.20",
            445,
            "TCP",
            500,
        ));
    }
    insert_flows(&store, &round4).await;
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
    assert_eq!(raw["behavior"]["evidence"]["observed_flows"], 3);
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
         WHERE sensor_id = ? AND kind = 'service' AND seen_key = '10.1.0.20|445'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(service_observed, 4, "1 baseline + 3 new flows");

    // Round 5: max_alerts_per_run = 1 with two unseen hosts emits one and
    // defers the other without recording its seen key.
    behavior.max_alerts_per_run = 1;
    let mut round5 = Vec::new();
    for host in ["10.1.0.50", "10.1.0.51"] {
        for offset in 0..3 {
            round5.push(flow_row(
                later - ChronoDuration::seconds(8 + offset),
                host,
                "10.1.0.20",
                445,
                "TCP",
                500,
            ));
        }
    }
    insert_flows(&store, &round5).await;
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
    // a few internal hosts/services and discovery-excluded rows (link-local,
    // overlong proto). The SQL filters must run before LIMIT so eligible
    // internal rows are not pushed out and excluded rows never aggregate.
    let mut flows = Vec::with_capacity(2002);
    for index in 0..2001u32 {
        let src = format!("198.51.{}.{}", index / 256, index % 256);
        let dest = format!("203.0.{}.{}", index / 256, index % 256);
        flows.push(flow_row(ts, &src, &dest, 80, "TCP", 100));
    }
    flows.push(flow_row(ts, "10.9.0.1", "10.9.0.2", 445, "TCP", 500));
    flows.push(flow_row(ts, "fd12::1", "fd12::2", 8443, "TCP", 500));
    flows.push(flow_row(ts, "10.9.0.2", "fe80::1", 443, "TCP", 500));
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
    assert!(host_set.contains("fd12::2"), "{hosts:?}");
    assert!(!host_set.contains("fe80::1"), "{hosts:?}");
    assert!(!host_set.contains("fec0::1"), "{hosts:?}");
    assert!(!host_set.contains("2001:db8::1"), "{hosts:?}");
    assert!(
        !host_set.contains("10.9.9.9"),
        "overlong proto rows must be filtered before host aggregation: {hosts:?}"
    );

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
            .any(|obs| obs.dest_ip.to_string() == "fd12::2" && obs.dest_port == 8443),
        "{services:?}"
    );
    assert!(
        services.iter().all(
            |obs| obs.dest_ip.to_string() != "fe80::1" && obs.dest_ip.to_string() != "10.9.9.9"
        ),
        "excluded link-local and overlong proto rows must be filtered before aggregation: {services:?}"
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

    let dns_queries = queries::fetch_dns_queries(
        &store,
        SENSOR,
        start,
        end,
        &config,
        &models::DnsSourceScope::default(),
    )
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
async fn discovery_excludes_infrastructure_ephemeral_and_self_loop_traffic() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        scan_min_ports: 65_535,
        scan_min_hosts: 100_000,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let ula_client = "fd00:1234:5678::10";
    let ula_server = "fd00:1234:5678::1";
    let ts = now - ChronoDuration::seconds(60);
    insert_flows(
        &store,
        &[
            flow_row(ts, "172.16.0.99", "172.16.0.1", 445, "TCP", 500),
            flow_row(ts, ula_client, ula_server, 8443, "TCP", 500),
        ],
    )
    .await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(
        drain_alerts(&mut rx).is_empty(),
        "seed round must not alert"
    );
    assert_eq!(outcome.baseline_hosts, 4, "{outcome:?}");
    assert_eq!(outcome.baseline_services, 2, "{outcome:?}");

    // Production false-positive shapes and other infrastructure/transient
    // traffic, repeated enough to cross the new-host flow threshold if the
    // filters were missing.
    let noise_ts = now - ChronoDuration::seconds(30);
    let mut noise = Vec::new();
    noise.push(flow_row(
        noise_ts,
        "172.16.0.99",
        "172.16.0.1",
        40000,
        "TCP",
        500,
    ));
    for offset in 0..3 {
        let ts = noise_ts - ChronoDuration::seconds(offset);
        let mut dns_flow = flow_row(ts, ula_client, ula_server, 53, "UDP", 200);
        dns_flow.app_proto = "dns".to_owned();
        noise.push(dns_flow);
        // Sample 3: ULA self loop.
        noise.push(flow_row(ts, ula_client, ula_client, 8443, "TCP", 500));
        // Sample 4: single DNS flow towards a new ULA destination.
        let mut ula_dns = flow_row(ts, ula_server, "fd00:1234:5678::2", 53, "UDP", 200);
        ula_dns.app_proto = "dns".to_owned();
        noise.push(ula_dns);
        // Sample 5: external DNS return traffic to internal ephemeral ports.
        noise.push(flow_row(
            ts,
            "198.51.100.53",
            "172.16.0.99",
            50000,
            "UDP",
            200,
        ));
        let mut dns_return = flow_row(ts, "198.51.100.53", "172.16.0.99", 50001, "UDP", 200);
        dns_return.app_proto = "dns".to_owned();
        noise.push(dns_return);
        // Sample 6: internal client to ephemeral ports on the gateway.
        noise.push(flow_row(ts, "172.16.0.99", "172.16.0.1", 40001, "TCP", 500));
        noise.push(flow_row(ts, "172.16.0.99", "172.16.0.1", 40002, "TCP", 500));
        // Mapped IPv4 self loop.
        noise.push(flow_row(
            ts,
            "::ffff:10.0.0.5",
            "10.0.0.5",
            8080,
            "TCP",
            500,
        ));
        // Loopback destination.
        noise.push(flow_row(ts, "10.0.0.1", "127.0.0.1", 8080, "TCP", 500));
        // Link-local source and DHCPv6 multicast.
        noise.push(flow_row(ts, "fe80::dead", "10.0.0.2", 445, "TCP", 500));
        let mut dhcpv6 = flow_row(ts, "fe80::1234", "ff02::1:2", 547, "UDP", 54);
        dhcpv6.app_proto = "dhcpv6".to_owned();
        noise.push(dhcpv6);
        // ICMP, periodic port, ephemeral port and app_proto=dns.
        noise.push(flow_row(ts, "10.0.0.3", "10.0.0.4", 8080, "ICMP", 100));
        noise.push(flow_row(ts, "10.0.0.3", "10.0.0.4", 53, "UDP", 100));
        noise.push(flow_row(ts, "10.0.0.3", "10.0.0.4", 32768, "TCP", 100));
        let mut app_dns = flow_row(ts, "10.0.0.3", "10.0.0.4", 8080, "UDP", 100);
        app_dns.app_proto = "dns".to_owned();
        noise.push(app_dns);
    }
    insert_flows(&store, &noise).await;

    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert!(
        alerts.is_empty(),
        "discovery must ignore infrastructure/ephemeral/self-loop traffic: {alerts:?}"
    );
    assert_eq!(outcome.emitted, 0, "{outcome:?}");

    let host_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key != '__baseline__'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(host_count, 4, "only the seeded hosts may be seen");
    let service_keys: Vec<String> = sqlx::query_scalar(
        "SELECT seen_key FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'service' AND seen_key != '__baseline__' \
         ORDER BY seen_key",
    )
    .bind(SENSOR)
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        service_keys,
        vec![
            "172.16.0.1|445".to_owned(),
            "fd00:1234:5678::1|8443".to_owned()
        ],
        "only the seeded services may be seen"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn discovery_detects_real_new_hosts_and_services_once_with_merged_protocols_and_legacy_keys()
{
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        scan_min_ports: 65_535,
        scan_min_hosts: 100_000,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let ts = now - ChronoDuration::seconds(120);
    insert_flows(
        &store,
        &[flow_row(ts, "172.16.0.99", "172.16.0.1", 445, "TCP", 500)],
    )
    .await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(
        drain_alerts(&mut rx).is_empty(),
        "seed round must not alert"
    );
    assert_eq!(outcome.baseline_hosts, 2, "{outcome:?}");
    assert_eq!(outcome.baseline_services, 1, "{outcome:?}");

    // Legacy `ip|port|proto` seen key for a service that otherwise would be
    // new after the baseline is seeded.
    sqlx::query(
        "INSERT INTO behavior_seen \
         (sensor_id, kind, seen_key, first_seen_at, last_seen_at, observed_count) \
         VALUES (?, 'service', '172.16.0.99|8080|TCP', ?, ?, 1)",
    )
    .bind(SENSOR)
    .bind(now.timestamp())
    .bind(now.timestamp())
    .execute(sqlite.pool())
    .await
    .unwrap();

    let recent = now - ChronoDuration::seconds(20);
    let earlier = now - ChronoDuration::seconds(30);
    let mut flows = Vec::new();
    // Real new host 172.16.0.50 with 3 outbound flows plus a new internal
    // service 172.16.0.50:8080 (2 flows from an external client).
    for offset in 0..3 {
        flows.push(flow_row(
            recent - ChronoDuration::seconds(offset),
            "172.16.0.50",
            "198.51.100.20",
            443,
            "TCP",
            500,
        ));
    }
    for offset in 0..2 {
        let mut http = flow_row(
            recent - ChronoDuration::seconds(offset),
            "198.51.100.20",
            "172.16.0.50",
            8080,
            "TCP",
            500,
        );
        http.app_proto = "http".to_owned();
        flows.push(http);
    }
    // Same ip:port over TCP and UDP must merge into one service with summed
    // flows (2), TCP chosen on the tie and the earliest client retained.
    flows.push(flow_row(
        earlier,
        "172.16.0.70",
        "172.16.0.60",
        8080,
        "TCP",
        500,
    ));
    flows.push(flow_row(
        recent,
        "172.16.0.71",
        "172.16.0.60",
        8080,
        "UDP",
        500,
    ));
    // Traffic for the legacy-seen service must not alert.
    flows.push(flow_row(
        earlier,
        "10.0.0.1",
        "172.16.0.99",
        8080,
        "TCP",
        500,
    ));
    // The seeded baseline host already had 1 flow from round 1; raising it to
    // 3 flows in the window must not alert because it was seen at baseline.
    flows.push(flow_row(
        recent - ChronoDuration::seconds(1),
        "172.16.0.99",
        "172.16.0.1",
        445,
        "TCP",
        500,
    ));
    flows.push(flow_row(
        recent - ChronoDuration::seconds(2),
        "172.16.0.99",
        "172.16.0.1",
        445,
        "TCP",
        500,
    ));
    insert_flows(&store, &flows).await;

    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 3, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 3);

    let parsed: Vec<(u32, serde_json::Value)> = alerts
        .iter()
        .map(|alert| (alert.signature_id, parse_raw(alert)))
        .collect();
    let host_alert = parsed
        .iter()
        .find(|(signature, _)| *signature == SIG_NEW_HOST)
        .expect("new-host alert");
    assert_eq!(host_alert.1["behavior"]["model"], "new_host");
    assert_eq!(host_alert.1["behavior"]["evidence"]["host"], "172.16.0.50");
    assert_eq!(host_alert.1["behavior"]["evidence"]["observed_flows"], 5);

    let service_alerts: Vec<&serde_json::Value> = parsed
        .iter()
        .filter(|(signature, _)| *signature == SIG_NEW_SERVICE)
        .map(|(_, raw)| raw)
        .collect();
    assert_eq!(service_alerts.len(), 2, "{service_alerts:?}");

    let new_service = service_alerts
        .iter()
        .find(|raw| raw["behavior"]["evidence"]["dest_ip"] == "172.16.0.50")
        .expect("new service 172.16.0.50:8080");
    let evidence = &new_service["behavior"]["evidence"];
    assert_eq!(evidence["dest_port"], 8080);
    assert_eq!(evidence["proto"], "TCP");
    assert_eq!(evidence["client_ip"], "198.51.100.20");
    assert_eq!(evidence["observed_flows"], 2);
    assert!(
        !new_service["behavior"]["summary"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    let merged_service = service_alerts
        .iter()
        .find(|raw| raw["behavior"]["evidence"]["dest_ip"] == "172.16.0.60")
        .expect("merged new service 172.16.0.60:8080");
    let evidence = &merged_service["behavior"]["evidence"];
    assert_eq!(evidence["dest_port"], 8080);
    assert_eq!(evidence["proto"], "TCP");
    assert_eq!(evidence["client_ip"], "172.16.0.70");
    assert_eq!(evidence["observed_flows"], 2);

    assert!(
        service_alerts
            .iter()
            .all(|raw| { raw["behavior"]["evidence"]["dest_ip"] != "172.16.0.99" }),
        "legacy seen service must not alert"
    );

    // New seen keys use `ip|port`; the legacy row stays compatible.
    for key in ["172.16.0.50|8080", "172.16.0.60|8080", "172.16.0.99|8080"] {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen \
             WHERE sensor_id = ? AND kind = 'service' AND seen_key = ?",
        )
        .bind(SENSOR)
        .bind(key)
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
        assert_eq!(count, 1, "missing service seen key {key}");
    }
    let legacy_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'service' AND seen_key = '172.16.0.99|8080|TCP'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(legacy_count, 1);
    let cooldown: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_cooldowns \
         WHERE sensor_id = ? AND model = 'new_service' AND dedup_key = '172.16.0.50|8080'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(cooldown, 1);

    // Same flows in the same round again must not re-alert.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.emitted, 0, "{outcome:?}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn discovery_empty_seed_marks_baseline_and_host_threshold_uses_current_window() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        scan_min_ports: 65_535,
        scan_min_hosts: 100_000,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let ts = now - ChronoDuration::seconds(60);
    let mut excluded_only = Vec::new();
    for offset in 0..2 {
        let ts = ts - ChronoDuration::seconds(offset);
        let mut dns = flow_row(ts, "10.0.0.5", "10.0.0.6", 53, "UDP", 100);
        dns.app_proto = "dns".to_owned();
        excluded_only.push(dns);
        excluded_only.push(flow_row(ts, "10.0.0.5", "10.0.0.6", 40000, "TCP", 100));
        excluded_only.push(flow_row(ts, "10.0.0.7", "10.0.0.7", 8080, "TCP", 100));
    }
    insert_flows(&store, &excluded_only).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_hosts, 0, "{outcome:?}");
    assert_eq!(outcome.baseline_services, 0, "{outcome:?}");

    // The empty baseline still persists a marker so the next round detects
    // instead of seeding again.
    for kind in ["host", "service"] {
        let marker: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen \
             WHERE sensor_id = ? AND kind = ? AND seen_key = ?",
        )
        .bind(SENSOR)
        .bind(kind)
        .bind(sentinel::behavior::state::BASELINE_MARKER_KEY)
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
        assert_eq!(marker, 1, "missing baseline marker for {kind}");
    }

    let recent = now - ChronoDuration::seconds(20);
    let mut second_round = Vec::new();
    for offset in 0..3 {
        second_round.push(flow_row(
            recent - ChronoDuration::seconds(offset),
            "10.0.0.50",
            "198.51.100.20",
            443,
            "TCP",
            500,
        ));
    }
    let mut new_service = flow_row(recent, "198.51.100.20", "10.0.0.60", 8080, "TCP", 500);
    new_service.app_proto = "http".to_owned();
    second_round.push(new_service);
    // Below the 3-flow threshold: must not alert and must not be written seen.
    for offset in 0..2 {
        second_round.push(flow_row(
            recent - ChronoDuration::seconds(5 + offset),
            "10.0.0.80",
            "198.51.100.21",
            443,
            "TCP",
            500,
        ));
    }
    insert_flows(&store, &second_round).await;

    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.baseline_hosts, 0, "{outcome:?}");
    assert_eq!(outcome.baseline_services, 0, "{outcome:?}");
    assert_eq!(outcome.emitted, 2, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 2);
    let parsed: Vec<(u32, serde_json::Value)> = alerts
        .iter()
        .map(|alert| (alert.signature_id, parse_raw(alert)))
        .collect();
    assert!(parsed.iter().any(|(signature, raw)| {
        *signature == SIG_NEW_HOST && raw["behavior"]["evidence"]["host"] == "10.0.0.50"
    }));
    assert!(parsed.iter().any(|(signature, raw)| {
        *signature == SIG_NEW_SERVICE
            && raw["behavior"]["evidence"]["dest_ip"] == "10.0.0.60"
            && raw["behavior"]["evidence"]["dest_port"] == 8080
    }));
    assert!(
        parsed.iter().all(
            |(_, raw)| raw["behavior"]["evidence"]["host"] != "10.0.0.80"
                && raw["behavior"]["evidence"]["dest_ip"] != "10.0.0.80"
        ),
        "below-threshold host must not alert"
    );
    let low_host_seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'host' AND seen_key = '10.0.0.80'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(low_host_seen, 0, "below-threshold host must not be seen");

    // The same lookback window reaches the threshold on the next round.
    let later = now + ChronoDuration::seconds(10);
    insert_flows(
        &store,
        &[flow_row(
            now - ChronoDuration::seconds(5),
            "10.0.0.80",
            "198.51.100.22",
            443,
            "TCP",
            500,
        )],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_HOST);
    let raw = parse_raw(&alerts[0]);
    assert_eq!(raw["behavior"]["evidence"]["host"], "10.0.0.80");
    assert_eq!(raw["behavior"]["evidence"]["observed_flows"], 3);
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
    let beacon_obs = queries::fetch_beacon(
        &store,
        SENSOR,
        start,
        now,
        &behavior,
        &models::DnsSourceScope::default(),
    )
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

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn baseline_models_seed_wider_window_and_only_alert_on_new_keys() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let enricher = fake_asn_enricher();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        ..Default::default()
    };

    // Historical data only inside the 24h baseline seed window, outside the
    // 1h lookback window.
    let old = now - ChronoDuration::hours(12);
    insert_dns(
        &store,
        &[
            dns_row(
                old,
                "10.0.0.1",
                "10.0.0.53",
                "old.example.com",
                "A",
                "NOERROR",
            ),
            dns_row(
                old,
                "10.0.0.1",
                "10.0.0.53",
                "reverse.example.com",
                "PTR",
                "NOERROR",
            ),
            dns_row(
                old,
                "10.0.0.1",
                "10.0.0.53",
                "printer.local",
                "A",
                "NOERROR",
            ),
            dns_row(
                old,
                "198.51.100.5",
                "10.0.0.53",
                "external-src.example.com",
                "A",
                "NOERROR",
            ),
        ],
    )
    .await;
    insert_flows(
        &store,
        &[flow_row(old, "10.0.0.10", "198.51.100.10", 443, "TCP", 500)],
    )
    .await;
    let mut seed_tls = tls_row(old, "10.0.0.10", "203.0.113.10", 443, "seed.example.com");
    seed_tls.ja3 = "seedja3hash".to_owned();
    seed_tls.ja4 = "SEEDJA4HASH".to_owned();
    insert_tls(&store, &[seed_tls]).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(
        drain_alerts(&mut rx).is_empty(),
        "seed round must not alert"
    );
    assert_eq!(outcome.baseline_domains, 1, "{outcome:?}");
    assert_eq!(outcome.baseline_asns, 1, "{outcome:?}");
    assert_eq!(outcome.baseline_fingerprints, 1, "{outcome:?}");
    assert_eq!(outcome.emitted, 0);

    for (kind, key) in [
        ("domain", "old.example.com"),
        ("asn", "asn:64500"),
        ("fingerprint", "ja4:seedja4hash"),
    ] {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen \
             WHERE sensor_id = ? AND kind = ? AND seen_key = ?",
        )
        .bind(SENSOR)
        .bind(kind)
        .bind(key)
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
        assert_eq!(count, 1, "missing seeded {kind} key {key}");
    }

    // New data inside the lookback window after the baseline was seeded.
    let recent = now - ChronoDuration::seconds(10);
    insert_dns(
        &store,
        &[
            dns_row(
                recent,
                "10.0.0.1",
                "10.0.0.53",
                "OLD.EXAMPLE.COM.",
                "A",
                "NOERROR",
            ),
            dns_row(
                recent,
                "10.0.0.21",
                "10.0.0.53",
                "new.example.com",
                "A",
                "NOERROR",
            ),
            dns_row(
                recent,
                "10.0.0.22",
                "10.0.0.53",
                "NEW.example.com.",
                "A",
                "NOERROR",
            ),
            // Noise: PTR, local suffix and external source must not alert.
            dns_row(
                recent,
                "10.0.0.1",
                "10.0.0.53",
                "newptr.example.com",
                "PTR",
                "NOERROR",
            ),
            dns_row(
                recent,
                "10.0.0.1",
                "10.0.0.53",
                "newprinter.local",
                "A",
                "NOERROR",
            ),
            dns_row(
                recent,
                "198.51.100.9",
                "10.0.0.53",
                "external-new.example.com",
                "A",
                "NOERROR",
            ),
        ],
    )
    .await;
    insert_flows(
        &store,
        &[
            // Existing ASN refreshed.
            flow_row(recent, "10.0.0.11", "198.51.100.10", 443, "TCP", 300),
            // New ASN from two hosts.
            flow_row(recent, "10.0.0.21", "198.51.100.20", 443, "TCP", 300),
            flow_row(recent, "10.0.0.22", "198.51.100.20", 8443, "TCP", 300),
            // Noise: NTP port, ICMP and external source for a new ASN.
            flow_row(recent, "10.0.0.21", "198.51.100.30", 123, "UDP", 300),
            flow_row(recent, "10.0.0.21", "198.51.100.30", 443, "ICMP", 300),
            flow_row(recent, "198.51.100.30", "203.0.113.30", 443, "TCP", 300),
        ],
    )
    .await;
    let mut existing_tls = tls_row(recent, "10.0.0.10", "203.0.113.10", 443, "seed.example.com");
    existing_tls.ja3 = "seedja3hash".to_owned();
    existing_tls.ja4 = "seedja4hash".to_owned();
    let mut new_tls_1 = tls_row(recent, "10.0.0.21", "203.0.113.21", 443, "new1.example.com");
    new_tls_1.ja3 = "someja3".to_owned();
    new_tls_1.ja4 = "NEWJA4HASH".to_owned();
    let mut new_tls_2 = tls_row(recent, "10.0.0.22", "203.0.113.22", 443, "new2.example.com");
    new_tls_2.ja3 = "otherja3".to_owned();
    new_tls_2.ja4 = "newja4hash".to_owned();
    let mut empty_tls = tls_row(
        recent,
        "10.0.0.23",
        "203.0.113.23",
        443,
        "empty.example.com",
    );
    empty_tls.ja3 = String::new();
    empty_tls.ja4 = String::new();
    let mut internal_tls = tls_row(
        recent,
        "10.0.0.24",
        "10.0.0.25",
        443,
        "internal.example.com",
    );
    internal_tls.ja3 = "internalja3".to_owned();
    internal_tls.ja4 = "internalja4".to_owned();
    insert_tls(
        &store,
        &[existing_tls, new_tls_1, new_tls_2, empty_tls, internal_tls],
    )
    .await;

    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 3, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 3);
    let by_signature: HashMap<u32, &AlertRow> = alerts
        .iter()
        .map(|alert| (alert.signature_id, alert))
        .collect();
    assert_eq!(by_signature.len(), 3);

    let expectations: [(u32, &str, &str, &str, &str); 3] = [
        (
            SIG_NEW_DOMAIN,
            "new_domain",
            "新增域名",
            "行为检测：新增域名",
            "behavior_new_domain",
        ),
        (
            SIG_NEW_ASN,
            "new_asn",
            "新增 ASN",
            "行为检测：新增外联 ASN",
            "behavior_new_asn",
        ),
        (
            SIG_NEW_FINGERPRINT,
            "new_fingerprint",
            "新增指纹",
            "行为检测：新增 TLS 指纹",
            "behavior_new_fingerprint",
        ),
    ];
    for (signature_id, model, model_name, signature, event_type) in expectations {
        let alert = by_signature
            .get(&signature_id)
            .unwrap_or_else(|| panic!("missing {model}"));
        assert_eq!(alert.signature, signature);
        assert_eq!(alert.event_type, event_type);
        assert_eq!(alert.rule_source, "behavior");
        assert_eq!(alert.category, "行为检测");
        assert_eq!(alert.action, "allowed");
        assert_eq!(
            alert.tags,
            vec!["行为检测".to_owned(), model_name.to_owned()]
        );
        let raw = parse_raw(alert);
        assert_eq!(raw["event_type"], event_type);
        assert_eq!(raw["behavior"]["model"], model);
        assert_eq!(raw["behavior"]["model_name"], model_name);
        let evidence = &raw["behavior"]["evidence"];
        match model {
            "new_domain" => {
                assert_eq!(evidence["domain"], "new.example.com");
                assert_eq!(evidence["queries"], 2);
                assert_eq!(evidence["hosts"], 2);
                let hosts = evidence["sample_hosts"].as_array().unwrap();
                assert_eq!(hosts.len(), 2);
                assert!(hosts.iter().any(|host| host == "10.0.0.21"));
                assert!(hosts.iter().any(|host| host == "10.0.0.22"));
                assert!(evidence["first_seen"].as_str().is_some());
            }
            "new_asn" => {
                assert_eq!(evidence["asn"], 64_501);
                assert_eq!(evidence["org"], "New Org");
                assert_eq!(evidence["country"], "NL");
                assert_eq!(evidence["connections"], 2);
                assert_eq!(evidence["hosts"], 2);
                assert_eq!(evidence["destinations"], 1);
                assert_eq!(
                    evidence["sample_destinations"].as_array().unwrap(),
                    &vec![serde_json::json!("198.51.100.20")]
                );
                assert_eq!(
                    evidence["sample_hosts"].as_array().unwrap(),
                    &vec![
                        serde_json::json!("10.0.0.21"),
                        serde_json::json!("10.0.0.22"),
                    ]
                );
                assert!(evidence["first_seen"].as_str().is_some());
            }
            "new_fingerprint" => {
                assert_eq!(evidence["fingerprint_kind"], "ja4");
                assert_eq!(evidence["fingerprint"], "newja4hash");
                assert_eq!(evidence["ja4"], "newja4hash");
                assert_eq!(evidence["connections"], 2);
                assert_eq!(evidence["hosts"], 2);
                assert_eq!(evidence["destinations"], 2);
                assert_eq!(evidence["sample_hosts"].as_array().unwrap().len(), 2);
                assert_eq!(evidence["sample_destinations"].as_array().unwrap().len(), 2);
                assert_eq!(evidence["fingerprint"], "newja4hash");
                assert!(evidence["first_seen"].as_str().is_some());
            }
            other => panic!("unexpected model {other}"),
        }
    }

    // New keys are recorded after delivery and have matching cooldowns.
    for (model, kind, key) in [
        ("new_domain", "domain", "new.example.com"),
        ("new_asn", "asn", "asn:64501"),
        ("new_fingerprint", "fingerprint", "ja4:newja4hash"),
    ] {
        let seen: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen \
             WHERE sensor_id = ? AND kind = ? AND seen_key = ?",
        )
        .bind(SENSOR)
        .bind(kind)
        .bind(key)
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
        assert_eq!(seen, 1, "missing seen key {key}");
        let cooldown: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_cooldowns \
             WHERE sensor_id = ? AND model = ? AND dedup_key = ?",
        )
        .bind(SENSOR)
        .bind(model)
        .bind(key)
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
        assert_eq!(cooldown, 1, "missing cooldown for {model}/{key}");
    }
    // Existing keys were refreshed to this round's time without alerting.
    let refreshed: i64 = sqlx::query_scalar(
        "SELECT last_seen_at FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'domain' AND seen_key = 'old.example.com'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(refreshed, now.timestamp());

    // Same round again: the delivered keys are now seen, so baseline models
    // produce no new findings and nothing re-alerts.
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.emitted, 0, "{outcome:?}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn self_signed_and_exfil_trigger_and_filter_noise() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        ..Default::default()
    };

    let ts = now - ChronoDuration::seconds(30);
    let not_before = now - ChronoDuration::days(10);
    let not_after = now + ChronoDuration::days(80);

    let mut self_1 = tls_row(ts, "10.0.0.30", "203.0.113.30", 443, "self.example.com");
    self_1.subject = "CN=Self, O=Lab".to_owned();
    self_1.issuer = "o=lab, cn=self".to_owned();
    self_1.fingerprint = "fp-self-1".to_owned();
    self_1.not_before = not_before;
    self_1.not_after = not_after;
    let mut self_2 = tls_row(ts, "10.0.0.31", "203.0.113.31", 443, "self2.example.com");
    self_2.subject = "CN=Self, O=Lab".to_owned();
    self_2.issuer = "O=Lab, CN=Self".to_owned();
    self_2.fingerprint = "fp-self-1".to_owned();
    self_2.not_before = not_before;
    self_2.not_after = not_after;
    let mut normal = tls_row(ts, "10.0.0.32", "203.0.113.32", 443, "good.example.com");
    normal.subject = "CN=www.good.example.com".to_owned();
    normal.issuer = "CN=Good CA".to_owned();
    normal.fingerprint = "fp-good".to_owned();
    normal.not_before = not_before;
    normal.not_after = not_after;
    let mut internal = tls_row(ts, "10.0.0.33", "10.0.0.34", 443, "internal.example.com");
    internal.subject = "CN=Self, O=Lab".to_owned();
    internal.issuer = "CN=Self, O=Lab".to_owned();
    internal.fingerprint = "fp-internal".to_owned();
    internal.not_before = not_before;
    internal.not_after = not_after;
    insert_tls(&store, &[self_1, self_2, normal, internal]).await;

    let bytes_120mib: u64 = 120 * 1024 * 1024;
    let bytes_10mib: u64 = 10 * 1024 * 1024;
    let bytes_100mib: u64 = 100 * 1024 * 1024;
    let bytes_50mib: u64 = 50 * 1024 * 1024;
    let bytes_200mib: u64 = 200 * 1024 * 1024;
    let flows = vec![
        // Positive control: long-lived and large outbound with high ratio.
        exfil_flow_row(
            ts,
            "10.0.0.40",
            "203.0.113.40",
            443,
            "TCP",
            "tls",
            1_900,
            bytes_120mib,
            bytes_10mib,
        ),
        // Short duration.
        exfil_flow_row(
            ts,
            "10.0.0.41",
            "203.0.113.41",
            443,
            "TCP",
            "tls",
            1_000,
            bytes_200mib,
            0,
        ),
        // Too few outbound bytes.
        exfil_flow_row(
            ts,
            "10.0.0.42",
            "203.0.113.42",
            443,
            "TCP",
            "tls",
            3_600,
            bytes_50mib,
            0,
        ),
        // Low outbound ratio.
        exfil_flow_row(
            ts,
            "10.0.0.43",
            "203.0.113.43",
            443,
            "TCP",
            "tls",
            3_600,
            bytes_120mib,
            bytes_100mib,
        ),
        // Internal destination.
        exfil_flow_row(
            ts,
            "10.0.0.44",
            "10.0.0.45",
            443,
            "TCP",
            "tls",
            3_600,
            bytes_200mib,
            0,
        ),
        // Periodic port, ICMP and app_proto=dns must not trigger.
        exfil_flow_row(
            ts,
            "10.0.0.46",
            "203.0.113.46",
            53,
            "UDP",
            "dns",
            3_600,
            bytes_200mib,
            0,
        ),
        exfil_flow_row(
            ts,
            "10.0.0.47",
            "203.0.113.47",
            443,
            "ICMP",
            "",
            3_600,
            bytes_200mib,
            0,
        ),
        exfil_flow_row(
            ts,
            "10.0.0.48",
            "203.0.113.48",
            443,
            "TCP",
            "dns",
            3_600,
            bytes_200mib,
            0,
        ),
    ];
    insert_flows(&store, &flows).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 2, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 2);
    let by_signature: HashMap<u32, &AlertRow> = alerts
        .iter()
        .map(|alert| (alert.signature_id, alert))
        .collect();
    assert_eq!(by_signature.len(), 2);

    let self_signed = by_signature
        .get(&SIG_SELF_SIGNED)
        .expect("self_signed alert");
    assert_eq!(self_signed.signature, "行为检测：自签证书");
    assert_eq!(self_signed.event_type, "behavior_self_signed");
    assert_eq!(
        self_signed.tags,
        vec!["行为检测".to_owned(), "自签证书".to_owned()]
    );
    let raw = parse_raw(self_signed);
    assert_eq!(raw["event_type"], "behavior_self_signed");
    assert_eq!(raw["behavior"]["model"], "self_signed");
    assert_eq!(raw["behavior"]["model_name"], "自签证书");
    let evidence = &raw["behavior"]["evidence"];
    assert_eq!(evidence["fingerprint"], "fp-self-1");
    assert_eq!(evidence["connections"], 2);
    assert_eq!(evidence["hosts"], 2);
    assert!(evidence["first_seen"].as_str().is_some());
    assert_eq!(evidence["validity_days"], 90);
    assert_eq!(evidence["tls_version"], "TLSv1.3");
    assert!(evidence.get("subject").is_some());
    assert!(evidence.get("issuer").is_some());
    assert!(evidence.get("sni").is_some());
    assert!(evidence.get("not_before").is_some());
    assert!(evidence.get("not_after").is_some());
    assert_eq!(evidence["sample_hosts"].as_array().unwrap().len(), 2);
    assert_eq!(evidence["sample_destinations"].as_array().unwrap().len(), 2);
    let score = raw["behavior"]["score"].as_u64().unwrap();
    assert!((72..=84).contains(&score), "score {score}");
    assert_eq!(self_signed.severity, 3);

    let exfil = by_signature.get(&SIG_EXFIL).expect("exfil alert");
    assert_eq!(exfil.signature, "行为检测：长连接大流量外传");
    assert_eq!(exfil.event_type, "behavior_exfil");
    assert_eq!(
        exfil.tags,
        vec!["行为检测".to_owned(), "异常外传".to_owned()]
    );
    assert_eq!(exfil.dest_port, 443);
    assert_eq!(exfil.proto, "TCP");
    let raw = parse_raw(exfil);
    assert_eq!(raw["event_type"], "behavior_exfil");
    assert_eq!(raw["behavior"]["model"], "exfil");
    assert_eq!(raw["behavior"]["model_name"], "异常外传");
    let evidence = &raw["behavior"]["evidence"];
    assert_eq!(evidence["duration_secs"], 1_900);
    assert_eq!(evidence["bytes_toserver"], bytes_120mib);
    assert_eq!(evidence["bytes_toclient"], bytes_10mib);
    assert_eq!(evidence["outbound_ratio"], 0.923);
    assert_eq!(evidence["proto"], "TCP");
    assert_eq!(evidence["app_proto"], "tls");
    let reasons = evidence["reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|reason| reason == "long_connection"));
    assert!(reasons.iter().any(|reason| reason == "large_outbound"));
    assert!(evidence.get("packets_toserver").is_some());
    assert!(evidence.get("packets_toclient").is_some());
    assert!(evidence.get("flow_start").is_some());
    assert!(evidence.get("flow_end").is_some());
    let score = raw["behavior"]["score"].as_u64().unwrap();
    assert!((70..=90).contains(&score), "score {score}");
    assert!(exfil.severity <= 3);
    let dedup_key: String = sqlx::query_scalar(
        "SELECT dedup_key FROM behavior_cooldowns \
         WHERE sensor_id = ? AND model = 'exfil'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(dedup_key, "10.0.0.40>203.0.113.40:443/TCP");

    // Immediate repeat is suppressed by cooldown and does not re-alert.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert!(outcome.skipped_cooldown >= 2, "{outcome:?}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn tls_bounded_fields_fingerprint_destinations_and_ja3_only() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    // Seed fingerprint baseline with one historical identity.
    let old = now - ChronoDuration::hours(12);
    let mut seed_tls = tls_row(old, "10.0.0.10", "203.0.113.10", 443, "seed.example.com");
    seed_tls.ja4 = "seedfp1234".to_owned();
    insert_tls(&store, &[seed_tls]).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_fingerprints, 1, "{outcome:?}");

    let recent = now - ChronoDuration::seconds(10);
    let mut tls_rows = Vec::new();

    // JA3-only fingerprint across 4 distinct destinations (sample is capped
    // at 3 while the total count must stay 4). SNI and tls_version stay empty.
    for (index, dest) in [
        "203.0.113.50",
        "203.0.113.51",
        "203.0.113.52",
        "203.0.113.53",
    ]
    .iter()
    .enumerate()
    {
        let mut row = tls_row(
            recent - ChronoDuration::seconds(index as i64),
            "10.0.0.60",
            dest,
            443,
            "",
        );
        row.ja3 = "ja3onlyhash".to_owned();
        row.tls_version = String::new();
        tls_rows.push(row);
    }

    // Overlong JA4 (200 chars) must be treated as missing and fall back to JA3.
    let overlong_ja4 = "j".repeat(200);
    let mut fallback = tls_row(recent, "10.0.0.61", "203.0.113.60", 443, "");
    fallback.ja3 = "fallbackja3".to_owned();
    fallback.ja4 = overlong_ja4;
    tls_rows.push(fallback);

    // Overlong SNI must not be returned in evidence but the row still groups.
    let mut long_sni = tls_row(recent, "10.0.0.62", "203.0.113.61", 443, "");
    long_sni.ja4 = "boundedja4sni".to_owned();
    long_sni.sni = "s".repeat(300);
    tls_rows.push(long_sni);

    // Self-signed cert A: one normal row plus one row with overlong
    // SNI/tls_version (same cert identity, counted in connections) and one
    // row with the same fingerprint but overlong subject/issuer (excluded by
    // the SQL length(subject/issuer) <= 512 filter, so it never enters the
    // candidate set).
    let not_before = now - ChronoDuration::days(1);
    let not_after = now + ChronoDuration::days(89);
    let mut cert_a_normal = tls_row(recent, "10.0.0.70", "203.0.113.70", 443, "bounded.example");
    cert_a_normal.subject = "CN=BoundA, O=Lab".to_owned();
    cert_a_normal.issuer = "O=Lab, CN=BoundA".to_owned();
    cert_a_normal.fingerprint = "fp-bounded-a".to_owned();
    cert_a_normal.tls_version = "TLSv1.3".to_owned();
    cert_a_normal.not_before = not_before;
    cert_a_normal.not_after = not_after;
    tls_rows.push(cert_a_normal);
    let mut cert_a_overlong = tls_row(recent, "10.0.0.71", "203.0.113.71", 443, "");
    cert_a_overlong.subject = "CN=BoundA, O=Lab".to_owned();
    cert_a_overlong.issuer = "O=Lab, CN=BoundA".to_owned();
    cert_a_overlong.fingerprint = "fp-bounded-a".to_owned();
    cert_a_overlong.sni = "s".repeat(300);
    cert_a_overlong.tls_version = "T".repeat(100);
    cert_a_overlong.not_before = not_before;
    cert_a_overlong.not_after = not_after;
    tls_rows.push(cert_a_overlong);
    let overlong_dn = format!("CN={}", "a".repeat(600));
    let mut cert_a_long_dn = tls_row(recent, "10.0.0.72", "203.0.113.72", 443, "longdn.example");
    cert_a_long_dn.subject = overlong_dn.clone();
    cert_a_long_dn.issuer = overlong_dn;
    cert_a_long_dn.fingerprint = "fp-bounded-a".to_owned();
    cert_a_long_dn.not_before = not_before;
    cert_a_long_dn.not_after = not_after;
    tls_rows.push(cert_a_long_dn);

    // Self-signed cert B: only empty/overlong SNI and tls_version rows.
    for host in ["10.0.0.80", "10.0.0.81"] {
        let mut row = tls_row(recent, host, "203.0.113.80", 443, "");
        row.subject = "CN=BoundB, O=Lab".to_owned();
        row.issuer = "CN=BoundB, O=Lab".to_owned();
        row.fingerprint = "fp-bounded-b".to_owned();
        row.sni = "s".repeat(300);
        row.tls_version = "T".repeat(100);
        row.not_before = not_before;
        row.not_after = not_after;
        tls_rows.push(row);
    }
    // Self-signed cert C: overlong fingerprint is treated as missing, so the
    // valid self-signed DN falls back to the cert:dn: dedup key.
    let mut cert_c = tls_row(recent, "10.0.0.90", "203.0.113.90", 443, "boundc.example");
    cert_c.subject = "CN=BoundC, O=Lab".to_owned();
    cert_c.issuer = "O=Lab, CN=BoundC".to_owned();
    cert_c.fingerprint = "f".repeat(200);
    cert_c.not_before = not_before;
    cert_c.not_after = not_after;
    tls_rows.push(cert_c);
    insert_tls(&store, &tls_rows).await;

    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 6, "{outcome:?}");
    assert_eq!(alerts.len(), 6);
    assert!(alerts.iter().all(|alert| {
        !alert.raw.contains(&"s".repeat(100))
            && !alert.raw.contains(&"j".repeat(100))
            && !alert.raw.contains(&"f".repeat(100))
    }));

    let fingerprint_alerts: Vec<(&AlertRow, serde_json::Value)> = alerts
        .iter()
        .filter(|alert| alert.signature_id == SIG_NEW_FINGERPRINT)
        .map(|alert| (alert, parse_raw(alert)))
        .collect();
    assert_eq!(fingerprint_alerts.len(), 3);
    let ja3_only = fingerprint_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["fingerprint"] == "ja3onlyhash")
        .expect("ja3-only fingerprint alert");
    let evidence = &ja3_only.1["behavior"]["evidence"];
    assert_eq!(ja3_only.0.event_type, "behavior_new_fingerprint");
    assert_eq!(evidence["fingerprint_kind"], "ja3");
    assert_eq!(evidence["ja4"], "");
    assert_eq!(evidence["ja3"], "ja3onlyhash");
    assert_eq!(evidence["sni"], "");
    assert_eq!(evidence["connections"], 4);
    assert_eq!(evidence["hosts"], 1);
    assert_eq!(evidence["destinations"], 4);
    let samples = evidence["sample_destinations"].as_array().unwrap();
    assert_eq!(samples.len(), 3, "sample is capped while total stays 4");
    let expected_score = models::new_fingerprint_score(4, 1, 4);
    assert_eq!(
        ja3_only.1["behavior"]["score"].as_u64().unwrap(),
        u64::from(expected_score)
    );
    assert_eq!(ja3_only.0.severity, 4);

    let fallback = fingerprint_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["fingerprint"] == "fallbackja3")
        .expect("overlong ja4 fallback alert");
    assert_eq!(
        fallback.1["behavior"]["evidence"]["fingerprint_kind"],
        "ja3"
    );
    assert_eq!(fallback.1["behavior"]["evidence"]["ja4"], "");

    let bounded_sni = fingerprint_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["fingerprint"] == "boundedja4sni")
        .expect("overlong sni fingerprint alert");
    assert_eq!(bounded_sni.1["behavior"]["evidence"]["sni"], "");

    let self_signed_alerts: Vec<(&AlertRow, serde_json::Value)> = alerts
        .iter()
        .filter(|alert| alert.signature_id == SIG_SELF_SIGNED)
        .map(|alert| (alert, parse_raw(alert)))
        .collect();
    assert_eq!(self_signed_alerts.len(), 3);
    let cert_a = self_signed_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["fingerprint"] == "fp-bounded-a")
        .expect("cert A alert");
    let evidence = &cert_a.1["behavior"]["evidence"];
    assert_eq!(cert_a.0.event_type, "behavior_self_signed");
    assert_eq!(evidence["sni"], "bounded.example");
    assert_eq!(evidence["tls_version"], "TLSv1.3");
    assert_eq!(evidence["connections"], 2);
    assert_eq!(evidence["hosts"], 2);
    assert_eq!(evidence["validity_days"], 90);
    assert!(evidence["first_seen"].as_str().is_some());
    assert_eq!(
        cert_a.1["behavior"]["evidence"]["subject"],
        "CN=BoundA, O=Lab"
    );

    let cert_b = self_signed_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["fingerprint"] == "fp-bounded-b")
        .expect("cert B alert");
    let evidence = &cert_b.1["behavior"]["evidence"];
    assert_eq!(evidence["sni"], "");
    assert_eq!(evidence["tls_version"], "");
    assert_eq!(evidence["connections"], 2);
    assert_eq!(evidence["hosts"], 2);

    let cert_c = self_signed_alerts
        .iter()
        .find(|(_, raw)| raw["behavior"]["evidence"]["subject"] == "CN=BoundC, O=Lab")
        .expect("cert C alert");
    let evidence = &cert_c.1["behavior"]["evidence"];
    assert_eq!(evidence["fingerprint"], "");
    assert_eq!(evidence["sni"], "boundc.example");
    assert_eq!(evidence["tls_version"], "TLSv1.3");
    assert_eq!(evidence["connections"], 1);
    assert_eq!(evidence["hosts"], 1);
    let cert_c_cooldown: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_cooldowns \
         WHERE sensor_id = ? AND model = 'self_signed' \
         AND dedup_key = 'cert:dn:cn=boundc,o=lab'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(cert_c_cooldown, 1);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn empty_seed_retries_and_missing_geoip_skips_asn() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };
    let (tx, mut rx) = mpsc::channel(64);

    // Round 1: empty seed window writes nothing and does not alert.
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_domains, 0, "{outcome:?}");
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'domain'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seen, 0);

    // First historical data inside the wider seed window: the next round
    // retries seeding, writes the baseline silently and does not alert.
    let old = now - ChronoDuration::hours(2);
    insert_dns(
        &store,
        &[dns_row(
            old,
            "10.0.0.1",
            "10.0.0.53",
            "old-retry.example.com",
            "A",
            "NOERROR",
        )],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_domains, 1, "{outcome:?}");
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'domain'",
    )
    .bind(SENSOR)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seen, 1);

    // A recent new domain after seeding alerts normally.
    let recent = now - ChronoDuration::seconds(10);
    insert_dns(
        &store,
        &[dns_row(
            recent,
            "10.0.0.1",
            "10.0.0.53",
            "new-retry.example.com",
            "A",
            "NOERROR",
        )],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_DOMAIN);
    assert_eq!(
        parse_raw(&alerts[0])["behavior"]["evidence"]["domain"],
        "new-retry.example.com"
    );

    // Missing enricher: new_asn stays enabled but skips silently without
    // seeding or alerting.
    let asn_behavior = sentinel::config::BehaviorConfig {
        new_domain_enabled: false,
        new_asn_enabled: true,
        ..behavior.clone()
    };
    let recent_flow = now - ChronoDuration::seconds(10);
    insert_flows(
        &store,
        &[flow_row(
            recent_flow,
            "10.0.0.90",
            "198.51.100.77",
            443,
            "TCP",
            500,
        )],
    )
    .await;
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &asn_behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.emitted, 0);
    assert_eq!(outcome.baseline_asns, 0, "{outcome:?}");

    // Empty GeoIP (asn = 0) also skips silently.
    let empty_enricher = Enricher::from_parts(
        None,
        None,
        None,
        GeoIpStore::from_geoip(Arc::new(GeoIp::empty())),
        EventTypeMap::builtin(),
    );
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &asn_behavior,
        Some(empty_enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.emitted, 0);
    assert_eq!(outcome.baseline_asns, 0, "{outcome:?}");
    let asn_seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'asn' \
         AND seen_key != ?",
    )
    .bind(SENSOR)
    .bind(sentinel::behavior::state::BASELINE_MARKER_KEY)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(asn_seen, 0);
    let asn_marker: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'asn' AND seen_key = ?",
    )
    .bind(SENSOR)
    .bind(sentinel::behavior::state::BASELINE_MARKER_KEY)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        asn_marker, 1,
        "empty ASN seed (all destinations lack ASN) still marks the baseline as seeded"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn beacon_filters_single_packet_retries_and_scattered_sources() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        beacon_enabled: true,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let mut flows = Vec::new();
    // 44.160 scanner retry shape: 345 connections to one destination, one
    // packet per direction per flow (2 total per flow).
    for index in 0..345 {
        let ts = now - ChronoDuration::seconds(3_500) + ChronoDuration::seconds(index * 10);
        let mut row = flow_row(ts, "10.2.1.1", "198.51.100.10", 8443, "TCP", 60);
        row.src_port = 40000 + index as u16;
        row.packets_toserver = 1;
        row.packets_toclient = 1;
        flows.push(row);
    }
    // Scattered retry shape: one source hits 13 destinations on the same port,
    // each destination with 12 periodic connections and enough packets.
    for dest_index in 0..13u32 {
        let dest = format!("198.51.101.{}", 10 + dest_index);
        for index in 0..12 {
            let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
            let mut row = flow_row(ts, "10.2.1.2", &dest, 8443, "TCP", 60);
            row.src_port = 40000 + index as u16;
            flows.push(row);
        }
    }
    // Positive control: single destination, 12 connections, exactly 3
    // packets per flow (boundary passes).
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        let mut row = flow_row(ts, "10.2.1.3", "198.51.100.50", 8443, "TCP", 60);
        row.src_port = 41000 + index as u16;
        row.packets_toserver = 1;
        row.packets_toclient = 2;
        flows.push(row);
    }
    insert_flows(&store, &flows).await;

    let start = now - ChronoDuration::seconds(3_600);
    let observations = queries::fetch_beacon(
        &store,
        SENSOR,
        start,
        now,
        &behavior,
        &models::DnsSourceScope::default(),
    )
    .await
    .unwrap();
    assert!(
        observations
            .iter()
            .all(|obs| obs.src_ip.to_string() != "10.2.1.1"),
        "single-packet retry burst must be filtered in SQL: {observations:?}"
    );
    assert!(
        observations
            .iter()
            .all(|obs| obs.src_ip.to_string() != "10.2.1.2"),
        "source hitting more than 3 destinations must be filtered in SQL: {observations:?}"
    );
    let positive = observations
        .iter()
        .find(|obs| obs.src_ip.to_string() == "10.2.1.3")
        .expect("positive beacon candidate must survive");
    assert_eq!(positive.connections, 12);
    assert_eq!(positive.total_packets, 36);
    assert_eq!(positive.source_destinations, 1);

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_BEACON);
    let raw = parse_raw(&alerts[0]);
    assert_eq!(raw["behavior"]["evidence"]["total_packets"], 36);
    assert_eq!(raw["behavior"]["evidence"]["source_destinations"], 1);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn beacon_source_scope_and_tcp_response_filters() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let assets = AssetService::load(sqlite.pool().clone()).await.unwrap();
    assets
        .create_asset(&NewAsset {
            name: "periodic-asset-source".to_owned(),
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("periodic-asset-source", "203.0.113.0/24", None)
        .await
        .unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        beacon_enabled: true,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let periodic_ts =
        |index: i64| now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
    let mut flows = Vec::new();

    // Production false positives: external periodic SSH/RDP scanners. Each
    // connection has its own ephemeral source port and complete 2/2 packet
    // flows, so without the source-scope filter these groups would have 12
    // independent connections and qualify as beacons; the source scope is
    // what excludes them.
    for index in 0..12 {
        let mut ssh = flow_row(
            periodic_ts(index),
            "2.57.122.89",
            "103.238.187.160",
            32253,
            "TCP",
            60,
        );
        ssh.src_port = 45000 + index as u16;
        flows.push(ssh);
        let mut rdp = flow_row(
            periodic_ts(index),
            "112.81.47.107",
            "109.244.1.1",
            3389,
            "TCP",
            60,
        );
        rdp.src_port = 45200 + index as u16;
        flows.push(rdp);
    }

    // Internal source doing SYN-only probes with no reply at all (3 packets
    // each, every 60s): passes packet volume but must fail TCP response
    // evidence.
    for index in 0..12 {
        let mut syn = flow_row(
            periodic_ts(index),
            "10.13.0.5",
            "10.13.1.19",
            9999,
            "TCP",
            60,
        );
        syn.src_port = 41000 + index as u16;
        syn.flow_state = "new".to_owned();
        syn.packets_toserver = 3;
        syn.packets_toclient = 0;
        flows.push(syn);
    }

    // Positive internal TCP beacon with responses, one ephemeral source port
    // per connection.
    for index in 0..12 {
        let mut row = flow_row(
            periodic_ts(index),
            "10.13.0.6",
            "198.51.100.81",
            8443,
            "TCP",
            60,
        );
        row.src_port = 42000 + index as u16;
        flows.push(row);
    }

    // Positive manual asset-network source (exercises the range binds in
    // both derived tables), with distinct source ports per connection.
    for index in 0..12 {
        let mut row = flow_row(
            periodic_ts(index),
            "203.0.113.50",
            "198.51.100.80",
            443,
            "TCP",
            60,
        );
        row.src_port = 43000 + index as u16;
        flows.push(row);
    }

    // UDP keeps its original semantics: periodic connections without any
    // reply packet still qualify as a beacon candidate.
    for index in 0..12 {
        let mut udp = flow_row(
            periodic_ts(index),
            "10.13.0.7",
            "198.51.100.82",
            9999,
            "UDP",
            60,
        );
        udp.packets_toserver = 3;
        udp.packets_toclient = 0;
        flows.push(udp);
    }
    insert_flows(&store, &flows).await;

    let start = now - ChronoDuration::seconds(3_600);
    let scope = models::DnsSourceScope::from_asset_cidrs(["203.0.113.0/24"]).unwrap();
    let observations = queries::fetch_beacon(&store, SENSOR, start, now, &behavior, &scope)
        .await
        .unwrap();
    let srcs: HashSet<String> = observations
        .iter()
        .map(|obs| obs.src_ip.to_string())
        .collect();
    assert!(
        !srcs.contains("2.57.122.89") && !srcs.contains("112.81.47.107"),
        "external periodic SSH/RDP scanners must be filtered by source scope: {observations:?}"
    );
    assert!(
        !srcs.contains("10.13.0.5"),
        "internal SYN-only probes with no response must be filtered in SQL: {observations:?}"
    );
    for expected in ["10.13.0.6", "203.0.113.50", "10.13.0.7"] {
        assert!(
            srcs.contains(expected),
            "expected beacon candidate {expected} missing: {observations:?}"
        );
    }
    let tcp_positive = observations
        .iter()
        .find(|obs| obs.src_ip.to_string() == "10.13.0.6")
        .expect("internal TCP beacon candidate");
    assert_eq!(tcp_positive.connections, 12);
    assert_eq!(tcp_positive.packets_toclient, 24);
    assert_eq!(tcp_positive.total_packets, 48);
    let udp_positive = observations
        .iter()
        .find(|obs| obs.src_ip.to_string() == "10.13.0.7")
        .expect("internal UDP beacon candidate");
    assert_eq!(udp_positive.packets_toclient, 0);

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 3, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 3);
    let alerted_srcs: HashSet<[u8; 16]> = alerts
        .iter()
        .map(|alert| {
            assert_eq!(alert.signature_id, SIG_BEACON);
            alert.src_ip
        })
        .collect();
    assert_eq!(
        alerted_srcs,
        HashSet::from([
            ip_bytes("10.13.0.6"),
            ip_bytes("203.0.113.50"),
            ip_bytes("10.13.0.7"),
        ]),
        "only internal/asset positive candidates may alert"
    );
    assert!(
        alerts.iter().all(|alert| {
            let raw = parse_raw(alert);
            raw["behavior"]["evidence"]
                .get("packets_toclient")
                .is_some()
                && !alert.raw.contains("2.57.122.89")
                && !alert.raw.contains("112.81.47.107")
                && !alert.raw.contains("10.13.0.5")
        }),
        "external scanners and SYN-only probes must not leak into alerts"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn beacon_tcp_counts_unique_source_ports_not_flow_slices() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        beacon_enabled: true,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let mut flows = Vec::new();
    // Production shape: one long-lived MQTT TCP connection split by Suricata
    // flow timeouts into 12 "new" flow records sharing source port 65454,
    // every 300s. It is one connection, not twelve.
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(3_500) + ChronoDuration::seconds(index * 300);
        let mut slice = flow_row(ts, "10.13.0.20", "101.91.140.5", 1883, "TCP", 100);
        slice.src_port = 65454;
        slice.flow_state = "new".to_owned();
        flows.push(slice);
    }
    // Real periodic TCP beacon: 12 separate connections, each with a new
    // ephemeral source port.
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        let mut row = flow_row(ts, "10.13.0.30", "198.51.100.90", 8443, "TCP", 60);
        row.src_port = 44000 + index as u16;
        flows.push(row);
    }
    // UDP keeps the original semantics: 12 periodic flows sharing one source
    // port still count as 12 connections (no response required either).
    for index in 0..12 {
        let ts = now - ChronoDuration::seconds(700) + ChronoDuration::seconds(index * 60);
        let mut row = flow_row(ts, "10.13.0.21", "198.51.100.91", 9999, "UDP", 60);
        row.src_port = 55555;
        row.packets_toserver = 3;
        row.packets_toclient = 0;
        flows.push(row);
    }
    insert_flows(&store, &flows).await;

    let start = now - ChronoDuration::seconds(3_600);
    let scope = models::DnsSourceScope::default();
    let observations = queries::fetch_beacon(&store, SENSOR, start, now, &behavior, &scope)
        .await
        .unwrap();
    let srcs: HashSet<String> = observations
        .iter()
        .map(|obs| obs.src_ip.to_string())
        .collect();
    assert!(
        !srcs.contains("10.13.0.20"),
        "a long-lived TCP connection sliced into same-src-port flow records must not be a beacon: {observations:?}"
    );
    for expected in ["10.13.0.30", "10.13.0.21"] {
        assert!(
            srcs.contains(expected),
            "expected beacon candidate {expected} missing: {observations:?}"
        );
    }
    let tcp_positive = observations
        .iter()
        .find(|obs| obs.src_ip.to_string() == "10.13.0.30")
        .expect("real TCP beacon candidate");
    assert_eq!(tcp_positive.connections, 12);
    let udp_positive = observations
        .iter()
        .find(|obs| obs.src_ip.to_string() == "10.13.0.21")
        .expect("UDP beacon candidate");
    assert_eq!(
        udp_positive.connections, 12,
        "UDP connection count must stay count() even with one source port"
    );

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 2, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 2);
    let alerted_srcs: HashSet<[u8; 16]> = alerts
        .iter()
        .map(|alert| {
            assert_eq!(alert.signature_id, SIG_BEACON);
            alert.src_ip
        })
        .collect();
    assert_eq!(
        alerted_srcs,
        HashSet::from([ip_bytes("10.13.0.30"), ip_bytes("10.13.0.21")]),
        "only real TCP reconnects and UDP periodic traffic may alert"
    );
    assert!(
        alerts.iter().all(|alert| !alert.raw.contains("10.13.0.20")),
        "sliced long connection must not leak into alerts"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn scan_cooldown_prefilter_does_not_crowd_out_new_scan_destination() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 300,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        scan_min_ports: 15,
        scan_min_hosts: 10,
        scan_window_secs: 60,
        discovery_scan_enabled: true,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let now_secs = now.timestamp();
    let ts = now - ChronoDuration::seconds(30);
    let mut flows = Vec::new();
    // 105 high-score destinations in active scan cooldown: 30 ports each, so
    // they outrank the new destination under ORDER BY (ports + sources) DESC,
    // flows DESC. With the old LIMIT 100 the new destination is never fetched;
    // prefiltering cooled destinations before model truncation must let it
    // through.
    for index in 0..105u32 {
        let dest = format!("10.1.0.{}", index + 1);
        for port in 1..=30u16 {
            flows.push(flow_row(ts, "198.51.100.1", &dest, port, "TCP", 60));
        }
        sentinel::behavior::state::record_alert(
            sqlite.pool(),
            SENSOR,
            "scan",
            &format!("{dest}|TCP"),
            now_secs - 10,
            90.0,
        )
        .await
        .unwrap();
    }
    // New scan destination, lower candidate sort key (20 ports) than every
    // cooled destination, and no cooldown row.
    let new_dest = "10.1.0.200";
    for port in 1..=20u16 {
        flows.push(flow_row(ts, "198.51.100.200", new_dest, port, "TCP", 60));
    }
    insert_flows(&store, &flows).await;

    let (tx, mut rx) = mpsc::channel(256);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_SCAN);
    assert_eq!(
        alerts[0].dest_ip,
        ip_bytes(new_dest),
        "new destination must not be crowded out by cooled high-score destinations"
    );
    assert_eq!(
        outcome.skipped_cooldown, 105,
        "prefiltered cooled destinations must be counted as skipped cooldown"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn scan_candidates_are_not_truncated_at_100() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 300,
        max_alerts_per_run: 200,
        query_timeout_ms: 5_000,
        scan_min_ports: 15,
        scan_min_hosts: 10,
        scan_window_secs: 60,
        discovery_scan_enabled: true,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let ts = now - ChronoDuration::seconds(30);
    let mut flows = Vec::new();
    for index in 0..150u32 {
        let dest = format!("10.2.0.{}", index + 1);
        for port in 1..=20u16 {
            flows.push(flow_row(ts, "198.51.100.1", &dest, port, "TCP", 60));
        }
    }
    insert_flows(&store, &flows).await;

    let (tx, mut rx) = mpsc::channel(512);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 150, "{outcome:?}");
    assert_eq!(
        alerts.len(),
        150,
        "scan must not truncate candidates at 100"
    );
    assert!(alerts.iter().all(|alert| alert.signature_id == SIG_SCAN));
    let dests: HashSet<[u8; 16]> = alerts.iter().map(|alert| alert.dest_ip).collect();
    assert_eq!(dests.len(), 150);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn scan_aggregates_external_sources_by_destination_with_24h_cooldown() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        // Deliberately shorter than the 24h scan floor: scan must still hold
        // the destination in cooldown past the configured value.
        cooldown_secs: 300,
        max_alerts_per_run: 20,
        query_timeout_ms: 5_000,
        scan_min_ports: 15,
        scan_min_hosts: 10,
        scan_window_secs: 60,
        discovery_scan_enabled: true,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    let dest = "10.3.0.50";
    let make_flows = |base: DateTime<Utc>, first_src_ts: DateTime<Utc>| -> Vec<FlowRow> {
        let mut flows = Vec::new();
        for index in 0..12u32 {
            let src = format!("198.51.100.{}", index + 1);
            let ts = if index == 0 { first_src_ts } else { base };
            for port in 20..=39u16 {
                flows.push(flow_row(ts, &src, dest, port, "TCP", 60));
            }
        }
        flows
    };

    let first_ts = now - ChronoDuration::seconds(30);
    let earliest_src_ts = now - ChronoDuration::seconds(40);
    let mut initial_flows = make_flows(first_ts, earliest_src_ts);
    // IPv4-mapped all-zero source (::ffff:0.0.0.0) must not count toward the
    // scan's `sources` / `sample_sources`.
    initial_flows.push(flow_row(
        now - ChronoDuration::seconds(25),
        "0.0.0.0",
        dest,
        20,
        "TCP",
        60,
    ));
    insert_flows(&store, &initial_flows).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_SCAN);
    assert_eq!(alerts[0].dest_ip, ip_bytes(dest));
    assert_eq!(
        alerts[0].src_ip,
        ip_bytes("198.51.100.1"),
        "representative source must come from the earliest flow"
    );
    let raw = parse_raw(&alerts[0]);
    let evidence = &raw["behavior"]["evidence"];
    assert_eq!(evidence["sources"], 12);
    assert_eq!(evidence["ports"], 20);
    assert_eq!(evidence["sample_sources"].as_array().unwrap().len(), 5);
    assert!(
        !evidence["sample_sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "0.0.0.0"),
        "all-zero source must be excluded: {evidence}"
    );

    // 10 minutes later (past the 300s configured cooldown) the same
    // destination is swept again; the 24h scan floor must suppress it.
    let later = now + ChronoDuration::seconds(600);
    let later_ts = later - ChronoDuration::seconds(20);
    insert_flows(
        &store,
        &make_flows(later_ts, later_ts - ChronoDuration::seconds(5)),
    )
    .await;
    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, later)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 0, "{outcome:?} alerts={alerts:?}");
    assert!(alerts.is_empty());
    assert_eq!(outcome.skipped_cooldown, 1);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn discovery_filters_single_packet_probes_but_keeps_real_host_and_service() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        scan_min_ports: 65_535,
        scan_min_hosts: 100_000,
        new_domain_enabled: false,
        new_asn_enabled: false,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    // Seed baseline with a responsive internal host/service pair.
    insert_flows(
        &store,
        &[flow_row(
            now - ChronoDuration::seconds(120),
            "10.0.0.10",
            "10.0.0.20",
            445,
            "TCP",
            500,
        )],
    )
    .await;
    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_hosts, 2, "{outcome:?}");
    assert_eq!(outcome.baseline_services, 1, "{outcome:?}");

    let recent = now - ChronoDuration::seconds(20);
    let mut flows = Vec::new();
    // 44.160 new_service false positives: single-packet SYN probes with no
    // response, repeated past the new-host threshold to catch either path.
    for offset in 0..4 {
        let mut syn = flow_row(
            recent - ChronoDuration::seconds(offset),
            "198.51.100.60",
            "10.0.0.30",
            8080,
            "TCP",
            60,
        );
        syn.packets_toserver = 1;
        syn.packets_toclient = 0;
        flows.push(syn);
    }
    // 192.168.0.2 passive-probe false host: destination-side SYNs with no
    // response, repeated past the new-host minimum.
    for offset in 0..4 {
        let mut syn = flow_row(
            recent - ChronoDuration::seconds(offset),
            "198.51.100.61",
            "192.168.0.2",
            80,
            "TCP",
            60,
        );
        syn.packets_toserver = 1;
        syn.packets_toclient = 0;
        flows.push(syn);
    }
    // Real internal SMB scan: 172.16.1.151 as source to 98 distinct hosts on
    // port 445, even with one-way SYNs; source-side discovery must keep it.
    for index in 0..98u32 {
        let dest = format!("10.9.0.{}", index % 256);
        let mut syn = flow_row(
            recent - ChronoDuration::seconds(i64::from(index % 10)),
            "172.16.1.151",
            &dest,
            445,
            "TCP",
            60,
        );
        syn.packets_toserver = 1;
        syn.packets_toclient = 0;
        flows.push(syn);
    }
    // Positive new service with server response evidence (two flows).
    for offset in 0..2 {
        flows.push(flow_row(
            recent - ChronoDuration::seconds(offset),
            "198.51.100.62",
            "172.16.1.152",
            445,
            "TCP",
            500,
        ));
    }
    insert_flows(&store, &flows).await;

    let start = now - ChronoDuration::seconds(3_600);
    let services = queries::fetch_service_observations(&store, SENSOR, start, now, &behavior)
        .await
        .unwrap();
    assert!(
        services
            .iter()
            .all(|obs| obs.dest_ip.to_string() != "10.0.0.30"
                && obs.dest_ip.to_string() != "192.168.0.2"),
        "single-packet probes must not become service candidates: {services:?}"
    );
    assert!(
        services
            .iter()
            .any(|obs| obs.dest_ip.to_string() == "172.16.1.152" && obs.dest_port == 445),
        "responsive new service must stay eligible: {services:?}"
    );
    let hosts = queries::fetch_host_observations(&store, SENSOR, start, now, &behavior)
        .await
        .unwrap();
    assert!(
        hosts.iter().all(|obs| obs.host.to_string() != "192.168.0.2"
            && obs.host.to_string() != "10.0.0.30"),
        "passive probes must not become host candidates: {hosts:?}"
    );
    let scan_host = hosts
        .iter()
        .find(|obs| obs.host.to_string() == "172.16.1.151")
        .expect("real source-side scan host must survive");
    assert_eq!(scan_host.observed_flows, 98);

    let outcome = run_round(&store, sqlite.pool(), SENSOR, &behavior, None, &tx, now)
        .await
        .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 2, "{outcome:?} alerts={alerts:?}");
    let signatures: HashSet<u32> = alerts.iter().map(|alert| alert.signature_id).collect();
    assert!(signatures.contains(&SIG_NEW_HOST), "{alerts:?}");
    assert!(signatures.contains(&SIG_NEW_SERVICE), "{alerts:?}");
    let host_alert = alerts
        .iter()
        .find(|alert| alert.signature_id == SIG_NEW_HOST)
        .unwrap();
    assert_eq!(
        parse_raw(host_alert)["behavior"]["evidence"]["host"],
        "172.16.1.151"
    );
    let service_alert = alerts
        .iter()
        .find(|alert| alert.signature_id == SIG_NEW_SERVICE)
        .unwrap();
    assert_eq!(
        parse_raw(service_alert)["behavior"]["evidence"]["dest_ip"],
        "172.16.1.152"
    );
    assert!(
        alerts
            .iter()
            .all(|alert| alert.raw.find("192.168.0.2").is_none()
                && alert.raw.find("10.0.0.30").is_none()),
        "passive probes must not alert"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn new_asn_seed_and_detection_ignore_single_packet_probes() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let enricher = fake_asn_enricher();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: true,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    // Seed window: a single-packet probe to the ASN 64500 destination must
    // not poison the baseline, while a responsive flow seeds ASN 64502.
    let old = now - ChronoDuration::hours(12);
    let mut old_probe = flow_row(old, "10.2.16.2", "198.51.100.10", 443, "TCP", 60);
    old_probe.flow_state = "new".to_owned();
    old_probe.packets_toserver = 1;
    old_probe.packets_toclient = 0;
    let old_responsive = flow_row(old, "10.0.0.10", "198.51.100.30", 443, "TCP", 500);
    insert_flows(&store, &[old_probe, old_responsive]).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_asns, 1, "{outcome:?}");
    let seeded: Vec<String> = sqlx::query_scalar(
        "SELECT seen_key FROM behavior_seen \
         WHERE sensor_id = ? AND kind = 'asn' AND seen_key != '__baseline__' \
         ORDER BY seen_key",
    )
    .bind(SENSOR)
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seeded, vec!["asn:64502".to_owned()]);

    // Detection window: another single-packet probe to ASN 64500 is ignored.
    let recent = now - ChronoDuration::seconds(10);
    let mut probe = flow_row(recent, "10.2.16.2", "198.51.100.10", 443, "TCP", 60);
    probe.flow_state = "new".to_owned();
    probe.packets_toserver = 1;
    probe.packets_toclient = 0;
    insert_flows(&store, &[probe]).await;
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.emitted, 0, "{outcome:?}");

    // A responsive flow to the same ASN later still alerts as new because the
    // probe never seeded the baseline.
    let responsive = flow_row(recent, "10.2.16.2", "198.51.100.10", 443, "TCP", 500);
    insert_flows(&store, &[responsive]).await;
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_ASN);
    let raw = parse_raw(&alerts[0]);
    assert_eq!(raw["behavior"]["evidence"]["asn"], 64_500);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn new_asn_empty_seed_marks_baseline_and_later_responsive_asn_alerts() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let enricher = fake_asn_enricher();

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        cooldown_secs: 120,
        query_timeout_ms: 5_000,
        max_alerts_per_run: 20,
        beacon_enabled: false,
        dns_tunnel_enabled: false,
        mining_enabled: false,
        discovery_scan_enabled: false,
        new_domain_enabled: false,
        new_asn_enabled: true,
        new_fingerprint_enabled: false,
        self_signed_enabled: false,
        exfil_enabled: false,
        ..Default::default()
    };

    // Seed window has only an unresponsive single-packet probe, so the seed
    // query returns no entries.
    let old = now - ChronoDuration::hours(12);
    let mut probe = flow_row(old, "10.2.16.2", "198.51.100.10", 443, "TCP", 60);
    probe.flow_state = "new".to_owned();
    probe.packets_toserver = 1;
    probe.packets_toclient = 0;
    insert_flows(&store, &[probe]).await;

    let (tx, mut rx) = mpsc::channel(64);
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    assert!(drain_alerts(&mut rx).is_empty());
    assert_eq!(outcome.baseline_asns, 0, "{outcome:?}");
    let marker: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'asn' AND seen_key = ?",
    )
    .bind(SENSOR)
    .bind(sentinel::behavior::state::BASELINE_MARKER_KEY)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        marker, 1,
        "empty seed must persist the baseline marker so the next round detects"
    );
    let seeded_asns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM behavior_seen WHERE sensor_id = ? AND kind = 'asn' AND seen_key != ?",
    )
    .bind(SENSOR)
    .bind(sentinel::behavior::state::BASELINE_MARKER_KEY)
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(seeded_asns, 0, "unresponsive probe must not seed an ASN");

    // First real responsive flow after the empty seed must alert, not be
    // silently absorbed into the baseline.
    let recent = now - ChronoDuration::seconds(10);
    let responsive = flow_row(recent, "10.2.16.2", "198.51.100.10", 443, "TCP", 500);
    insert_flows(&store, &[responsive]).await;
    let outcome = run_round(
        &store,
        sqlite.pool(),
        SENSOR,
        &behavior,
        Some(enricher.as_ref()),
        &tx,
        now,
    )
    .await
    .unwrap();
    let alerts = drain_alerts(&mut rx);
    assert_eq!(outcome.emitted, 1, "{outcome:?} alerts={alerts:?}");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signature_id, SIG_NEW_ASN);
    let raw = parse_raw(&alerts[0]);
    assert_eq!(raw["behavior"]["evidence"]["asn"], 64_500);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn response_evidence_requires_protocol_specific_packets() {
    let database = unique_database();
    let (store, _guard) = prepare_store(&database).await;

    let now = Utc::now();
    let behavior = sentinel::config::BehaviorConfig {
        enabled: true,
        lookback_secs: 3_600,
        baseline_seed_window_secs: 86_400,
        query_timeout_ms: 5_000,
        ..Default::default()
    };

    let old = now - ChronoDuration::hours(12);
    let recent = now - ChronoDuration::seconds(60);
    let mut flows = Vec::new();

    // TCP SYN+RST (1/1) toward internal hosts must fail response evidence for
    // service and destination-host discovery.
    let mut rst_int = flow_row(recent, "198.51.100.61", "10.0.0.30", 8080, "TCP", 60);
    rst_int.packets_toserver = 1;
    rst_int.packets_toclient = 1;
    flows.push(rst_int);
    // Normal TCP handshake 2/2 passes.
    flows.push(flow_row(
        recent,
        "198.51.100.62",
        "10.0.0.31",
        8080,
        "TCP",
        500,
    ));
    // Asymmetric 3/1 TCP still has >=2 packets from the initiator and a reply.
    let mut asym = flow_row(recent, "198.51.100.63", "10.0.0.32", 8080, "TCP", 500);
    asym.packets_toserver = 3;
    asym.packets_toclient = 1;
    flows.push(asym);
    // UDP request + response (1/1) passes.
    let mut udp = flow_row(recent, "198.51.100.64", "10.0.0.33", 5000, "UDP", 100);
    udp.packets_toserver = 1;
    udp.packets_toclient = 1;
    flows.push(udp);
    // Source-side one-way scan must stay visible in host discovery.
    let mut scan = flow_row(recent, "172.16.1.151", "10.9.0.1", 445, "TCP", 60);
    scan.packets_toserver = 1;
    scan.packets_toclient = 0;
    flows.push(scan);

    // new_asn seed window: TCP SYN+RST to 198.51.100.10 is not response
    // evidence; responsive 2/2 to 198.51.100.20 is.
    let mut seed_rst = flow_row(old, "10.2.16.2", "198.51.100.10", 443, "TCP", 60);
    seed_rst.packets_toserver = 1;
    seed_rst.packets_toclient = 1;
    flows.push(seed_rst);
    flows.push(flow_row(old, "10.2.16.2", "198.51.100.20", 443, "TCP", 500));
    // new_asn detection window: SYN+RST to 198.51.100.10 is ignored, UDP 1/1
    // to 198.51.100.30 passes.
    let mut detect_rst = flow_row(recent, "10.2.16.2", "198.51.100.10", 443, "TCP", 60);
    detect_rst.packets_toserver = 1;
    detect_rst.packets_toclient = 1;
    flows.push(detect_rst);
    let mut detect_udp = flow_row(recent, "10.2.16.2", "198.51.100.30", 5000, "UDP", 100);
    detect_udp.packets_toserver = 1;
    detect_udp.packets_toclient = 1;
    flows.push(detect_udp);
    insert_flows(&store, &flows).await;

    let services = queries::fetch_service_observations(&store, SENSOR, old, now, &behavior)
        .await
        .unwrap();
    let service_keys: HashSet<(String, u16)> = services
        .iter()
        .map(|obs| (obs.dest_ip.to_string(), obs.dest_port))
        .collect();
    assert!(
        !service_keys.contains(&("10.0.0.30".to_owned(), 8080)),
        "TCP SYN+RST must not pass service response evidence: {services:?}"
    );
    for key in [
        ("10.0.0.31", 8080),
        ("10.0.0.32", 8080),
        ("10.0.0.33", 5000),
    ] {
        assert!(
            service_keys.contains(&(key.0.to_owned(), key.1)),
            "valid response shape {key:?} missing from services: {services:?}"
        );
    }

    let hosts = queries::fetch_host_observations(&store, SENSOR, old, now, &behavior)
        .await
        .unwrap();
    let host_ips: HashSet<String> = hosts.iter().map(|obs| obs.host.to_string()).collect();
    assert!(
        !host_ips.contains("10.0.0.30"),
        "destination-side SYN+RST must not surface as a host: {hosts:?}"
    );
    assert!(host_ips.contains("10.0.0.31"), "{hosts:?}");
    assert!(host_ips.contains("10.0.0.32"), "{hosts:?}");
    assert!(host_ips.contains("10.0.0.33"), "{hosts:?}");
    assert!(
        host_ips.contains("172.16.1.151"),
        "source-side scan must be retained: {hosts:?}"
    );

    let seed = queries::fetch_new_asn_seed(&store, SENSOR, old, now, &behavior)
        .await
        .unwrap();
    let seed_ips: HashSet<String> = seed.iter().map(|obs| obs.dest_ip.to_string()).collect();
    assert!(!seed_ips.contains("198.51.100.10"), "{seed:?}");
    assert!(seed_ips.contains("198.51.100.20"), "{seed:?}");

    let detect = queries::fetch_new_asn_detect(&store, SENSOR, recent, now, &behavior)
        .await
        .unwrap();
    let detect_ips: HashSet<String> = detect.iter().map(|obs| obs.dest_ip.to_string()).collect();
    assert!(!detect_ips.contains("198.51.100.10"), "{detect:?}");
    assert!(detect_ips.contains("198.51.100.30"), "{detect:?}");
}
