//! Passive asset discovery API tests.
//!
//! The validation test needs only SQLite and an unreachable ClickHouse. The
//! live test is ignored by default and uses its own throwaway ClickHouse
//! database (`sentinel_passive_it_<pid>_<ns>`), dropped by the guard, never the
//! production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test passive_assets -- --ignored --nocapture
//! ```

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::enrich::asset::{AssetService, AssetType, NewAsset};
use sentinel::enrich::geoip::{
    DatabaseKind, GeoDatabase, GeoInfo, GeoIp, GeoIpFile, GeoIpStore, GeoRecord,
};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TlsRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const SENSOR_A: &str = "sensor-a";
const SENSOR_B: &str = "sensor-b";

fn unique_database() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!(
        "sentinel_passive_it_{}_{}",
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

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
}

fn unavailable_clickhouse() -> ClickHouseConfig {
    ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        ..ClickHouseConfig::default()
    }
}

async fn seeded_sqlite() -> SqliteStore {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [("admin1", Role::Admin), ("viewer1", Role::Viewer)] {
        auth::create_user(
            store.pool(),
            name,
            PASSWORD,
            role,
            auth::PasswordConfig {
                memory_kib: 8,
                iterations: 1,
            },
        )
        .await
        .unwrap();
    }
    store
}

async fn app_for(
    clickhouse: ClickHouseConfig,
    sqlite: SqliteStore,
    labels: Arc<sentinel::labels::SignatureLabels>,
    geoip: Option<Arc<GeoIpStore>>,
) -> Router {
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(
            ClickHouseStore::connect(&clickhouse)
                .await
                .expect("the client is lazy and does not connect eagerly"),
        ),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels,
        control: sentinel::service_control::ServiceControl::default(),
        geoip,
        shutdown: Default::default(),
    })
}

struct FakeGeoDatabase {
    file: GeoIpFile,
    record: GeoRecord,
}

impl GeoDatabase for FakeGeoDatabase {
    fn kind(&self) -> DatabaseKind {
        self.file.kind()
    }

    fn file(&self) -> &GeoIpFile {
        &self.file
    }

    fn lookup(&self, _ip: IpAddr) -> Result<Option<GeoRecord>, String> {
        Ok(Some(self.record.clone()))
    }
}

fn fake_geo_file(version: &str) -> GeoIpFile {
    GeoIpFile {
        path: std::path::PathBuf::from(format!("/fake/{version}.mmdb")),
        source: "test".to_owned(),
        version: version.to_owned(),
        build_date: None,
        sha256: "00".repeat(32),
        bytes: 1,
    }
}

fn fake_geoip_store() -> Arc<GeoIpStore> {
    let city = Arc::new(FakeGeoDatabase {
        file: fake_geo_file("GeoLite2-City"),
        record: GeoRecord {
            country: "US".to_owned(),
            city: "Test City".to_owned(),
            asn: 0,
            org: "United States".to_owned(),
        },
    });
    let asn = Arc::new(FakeGeoDatabase {
        file: fake_geo_file("GeoLite2-ASN"),
        record: GeoRecord {
            country: String::new(),
            city: String::new(),
            asn: 64500,
            org: "Test Org".to_owned(),
        },
    });
    GeoIpStore::from_geoip(Arc::new(GeoIp::from_databases(Some(city), Some(asn))))
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn login(app: &Router, user: &str) -> String {
    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({ "username": user, "password": PASSWORD }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {user}");
    response
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    request
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn get_json(app: &Router, cookie: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(with_cookie(get(uri), cookie))
        .await
        .unwrap();
    let status = response.status();
    (status, body_json(response).await)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn ts_secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn ip_bytes(text: &str) -> [u8; 16] {
    sentinel::ingest::ip_bytes(Some(text.parse().expect("valid test IP")))
}

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    src: &str,
    dest: &str,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
    bytes: (u64, u64),
    packets: (u64, u64),
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id: 0,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40000,
        dest_ip: ip_bytes(dest),
        dest_port,
        proto: proto.to_owned(),
        app_proto: app_proto.to_owned(),
        flow_state: "closed".to_owned(),
        bytes_toserver: bytes.0,
        bytes_toclient: bytes.1,
        packets_toserver: packets.0,
        packets_toclient: packets.1,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn dns_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    src: &str,
    dest: &str,
    query: &str,
    answers: &[&str],
) -> DnsRow {
    DnsRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id: 0,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40001,
        dest_ip: ip_bytes(dest),
        dest_port: 53,
        proto: "UDP".to_owned(),
        app_proto: "dns".to_owned(),
        tx_id: 1,
        query: query.to_owned(),
        query_type: "A".to_owned(),
        rcode: "NOERROR".to_owned(),
        answers: answers.iter().map(|answer| (*answer).to_owned()).collect(),
        authoritative: 0,
        rtt_ms: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn http_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    src: &str,
    dest: &str,
    hostname: &str,
    uri: &str,
    method: &str,
    status: u16,
) -> HttpRow {
    HttpRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id: 0,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40002,
        dest_ip: ip_bytes(dest),
        dest_port: 80,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        hostname: hostname.to_owned(),
        url: format!("http://{hostname}{uri}"),
        uri: uri.to_owned(),
        method: method.to_owned(),
        user_agent: "test".to_owned(),
        status,
        referrer: String::new(),
        http_version: "HTTP/1.1".to_owned(),
        request_body_len: 0,
        response_body_len: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn tls_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    src: &str,
    dest: &str,
    sni: &str,
    fingerprint: &str,
    ja3: &str,
    ja4: &str,
) -> TlsRow {
    TlsRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id: 0,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40003,
        dest_ip: ip_bytes(dest),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        sni: sni.to_owned(),
        tls_version: "TLSv1.3".to_owned(),
        ja3: ja3.to_owned(),
        ja3s: String::new(),
        ja4: ja4.to_owned(),
        fingerprint: fingerprint.to_owned(),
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
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    src: &str,
    dest: &str,
    signature_id: u32,
    signature: &str,
    severity: u8,
    rule_source: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        alert_id,
        flow_id: alert_id,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40000,
        dest_ip: ip_bytes(dest),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        signature_id,
        signature: signature.to_owned(),
        category: "test".to_owned(),
        severity,
        action: "allowed".to_owned(),
        event_type: "network_attack".to_owned(),
        attack_target: String::new(),
        tags: Vec::new(),
        cve: Vec::new(),
        confidence: String::new(),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: rule_source.to_owned(),
        rule_direction: "to_server".to_owned(),
        src_asset: String::new(),
        dst_asset: String::new(),
        asset_group: String::new(),
        criticality: String::new(),
        src_country: String::new(),
        src_asn: 0,
        src_org: String::new(),
        dst_country: String::new(),
        dst_asn: 0,
        dst_org: String::new(),
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

macro_rules! insert_rows {
    ($store:expr, $table:literal, $row_ty:ty, $rows:expr) => {{
        let rows: &[$row_ty] = $rows;
        if !rows.is_empty() {
            let mut insert = $store.client().insert::<$row_ty>($table).await.unwrap();
            for row in rows {
                insert.write(row).await.unwrap();
            }
            insert.end().await.unwrap();
        }
    }};
}

#[tokio::test]
async fn passive_endpoints_validate_params_and_map_clickhouse_down() {
    let sqlite = seeded_sqlite().await;
    let app = app_for(
        unavailable_clickhouse(),
        sqlite,
        sentinel::labels::SignatureLabels::empty_shared(),
        None,
    )
    .await;
    let viewer = login(&app, "viewer1").await;

    for path in [
        "/api/v1/passive/hosts",
        "/api/v1/passive/domains",
        "/api/v1/passive/urls",
        "/api/v1/passive/certificates",
        "/api/v1/passive/services",
        "/api/v1/passive/hosts/10.0.0.1/profile",
    ] {
        let response = app.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    let invalid_cases: [(&str, &str); 22] = [
        ("/api/v1/passive/hosts?days=0", "days"),
        ("/api/v1/passive/hosts?days=31", "days"),
        (
            "/api/v1/passive/hosts?days=7&from=2026-12-01T00:00:00Z",
            "days",
        ),
        ("/api/v1/passive/hosts?from=2026-12-01T00:00:00Z", "to"),
        ("/api/v1/passive/hosts?to=2026-12-01T00:00:00Z", "from"),
        (
            "/api/v1/passive/hosts?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
            "from",
        ),
        (
            "/api/v1/passive/hosts?from=2025-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
            "from",
        ),
        ("/api/v1/passive/hosts?limit=0", "limit"),
        ("/api/v1/passive/hosts?limit=201", "limit"),
        ("/api/v1/passive/hosts?cursor=bad", "cursor"),
        ("/api/v1/passive/domains?cursor=12:", "cursor"),
        ("/api/v1/passive/urls?cursor=12:zz:00", "cursor"),
        ("/api/v1/passive/certificates?cursor=12:", "cursor"),
        ("/api/v1/passive/services?port=abc", "port"),
        ("/api/v1/passive/services?port=70000", "port"),
        ("/api/v1/passive/hosts/not-an-ip/profile", "ip"),
        ("/api/v1/passive/hosts/10.0.0.1/profile?days=0", "days"),
        ("/api/v1/passive/hosts/10.0.0.1/profile?days=91", "days"),
        (
            "/api/v1/passive/hosts/10.0.0.1/profile?from=2026-12-01T00:00:00Z",
            "to",
        ),
        (
            "/api/v1/passive/hosts/10.0.0.1/profile?from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
            "from",
        ),
        ("/api/v1/passive/domains?sensor_id=", "sensor_id"),
        ("/api/v1/passive/urls?q=%20", "none"),
    ];
    for (uri, field) in &invalid_cases[..invalid_cases.len() - 1] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], *field, "{uri}: {body}");
    }
    // Whitespace-only q means no search, not an error.
    let (status, _) = get_json(&app, &viewer, "/api/v1/passive/urls?q=%20").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let long_q = "a".repeat(129);
    let (status, body) =
        get_json(&app, &viewer, &format!("/api/v1/passive/hosts?q={long_q}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "q");
    let long_sensor = "s".repeat(129);
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/services?sensor_id={long_sensor}"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "sensor_id");

    // Valid requests reach the unreachable ClickHouse and map to 503.
    for path in [
        "/api/v1/passive/hosts",
        "/api/v1/passive/domains",
        "/api/v1/passive/urls",
        "/api/v1/passive/certificates",
        "/api/v1/passive/services",
        "/api/v1/passive/hosts/10.0.0.1/profile",
        "/api/v1/passive/hosts/fd00::10/profile?days=7",
    ] {
        let uri = if path.contains('?') {
            path.replace("fd00::10", "fd00%3A%3A10")
        } else {
            path.to_owned()
        };
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "unavailable", "{uri}: {body}");
    }

    // Cursor strings with invalid hex/utf8/empty components are 400.
    for (path, bad) in [
        ("/api/v1/passive/hosts", "12:not-an-ip"),
        ("/api/v1/passive/hosts", "-1:10.0.0.1"),
        ("/api/v1/passive/hosts", "4102444800000001:10.0.0.1"),
        ("/api/v1/passive/domains", "12:"),
        ("/api/v1/passive/domains", "-1:example.test"),
        ("/api/v1/passive/urls", "12::"),
        ("/api/v1/passive/certificates", "12:zz"),
        ("/api/v1/passive/certificates", "-1:6162"),
    ] {
        let uri = format!("{path}?cursor={}", percent_encode(bad));
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], "cursor", "{uri}");
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn passive_assets_aggregate_and_paginate_from_clickhouse() {
    sentinel::logging::init_tracing();
    let database = unique_database();
    let clickhouse = clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let sqlite = seeded_sqlite().await;
    for (sid, signature, label) in [
        (9001_i64, "sig one", "签名一"),
        (9002_i64, "sig two", "签名二"),
        (9003_i64, "sig three", "签名三"),
    ] {
        sqlx::query(
            "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
             VALUES (?, ?, ?, 'manual')",
        )
        .bind(sid)
        .bind(signature)
        .bind(label)
        .execute(sqlite.pool())
        .await
        .unwrap();
    }
    let labels = Arc::new(
        sentinel::labels::SignatureLabels::load(sqlite.pool())
            .await
            .unwrap(),
    );

    // Manual asset for 10.0.0.0/24; only referenced by the passive API.
    let assets = AssetService::load(sqlite.pool().clone()).await.unwrap();
    assets
        .create_asset(&NewAsset {
            name: "office-net".to_owned(),
            asset_type: AssetType::Network,
            ..NewAsset::default()
        })
        .await
        .unwrap();
    assets
        .add_network("office-net", "10.0.0.0/24", None)
        .await
        .unwrap();

    for (id, status) in [
        ("1001", "acknowledged"),
        ("1002", "closed"),
        ("1003", "false_positive"),
        ("700000", "closed"),
        ("705000", "acknowledged"),
    ] {
        sqlx::query("INSERT INTO alert_state (id, alert_id, status) VALUES (?, ?, ?)")
            .bind(format!("state-{id}"))
            .bind(id)
            .bind(status)
            .execute(sqlite.pool())
            .await
            .unwrap();
    }
    let geoip_store = fake_geoip_store();
    let geo_app = app_for(
        clickhouse.clone(),
        sqlite.clone(),
        Arc::clone(&labels),
        Some(Arc::clone(&geoip_store)),
    )
    .await;
    let app = app_for(clickhouse.clone(), sqlite, labels, None).await;
    let viewer = login(&app, "viewer1").await;
    let geo_viewer = login(&geo_app, "viewer1").await;

    let now = Utc::now();
    let now = now - ChronoDuration::microseconds(i64::from(now.timestamp_subsec_micros()));
    let to = now;
    let from = to - ChronoDuration::hours(2);
    let at = |minutes: i64| from + ChronoDuration::minutes(minutes);
    let at_secs = |seconds: i64| from + ChronoDuration::seconds(seconds);

    // Flows: internal IPv4/IPv6, external endpoints, self-loop and two sensors.
    let flows = vec![
        flow_row(
            at(10),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (100, 200),
            (1, 2),
        ),
        flow_row(
            at(20),
            SENSOR_A,
            "8.8.8.8",
            "10.0.0.10",
            8080,
            "TCP",
            "http",
            (30, 40),
            (2, 3),
        ),
        flow_row(
            at(30),
            SENSOR_A,
            "10.0.0.10",
            "10.0.0.10",
            22,
            "TCP",
            "ssh",
            (5, 5),
            (1, 1),
        ),
        flow_row(
            at(40),
            SENSOR_A,
            "10.0.0.10",
            "192.168.1.20",
            445,
            "TCP",
            "smb",
            (7, 8),
            (2, 2),
        ),
        flow_row(
            at(50),
            SENSOR_B,
            "192.168.1.20",
            "8.8.8.8",
            53,
            "UDP",
            "dns",
            (9, 10),
            (3, 4),
        ),
        flow_row(
            at(60),
            SENSOR_A,
            "fd00::10",
            "2001:4860:4860::8888",
            443,
            "TCP",
            "tls",
            (11, 12),
            (2, 3),
        ),
        flow_row(
            at(70),
            SENSOR_A,
            "8.8.8.8",
            "192.168.1.20",
            443,
            "TCP",
            "tls",
            (13, 14),
            (3, 2),
        ),
        // Outside the requested window.
        flow_row(
            at(-5),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (999, 999),
            (9, 9),
        ),
    ];
    insert_rows!(&store, "flows", FlowRow, &flows);

    let mut dns = vec![
        dns_row(
            at(15),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "example.test",
            &["93.184.216.34"],
        ),
        dns_row(
            at(16),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "example.test",
            &[],
        ),
        dns_row(
            at(66),
            SENSOR_B,
            "192.168.1.20",
            "8.8.8.8",
            "ptr.test",
            &["10.0.0.10"],
        ),
        dns_row(at(-5), SENSOR_A, "10.0.0.10", "8.8.8.8", "old.test", &[]),
        // Same timestamp as bulk-00: a per-source LIMIT 51 ordered by
        // (last_seen, domain) would drop this row, but the merged query keeps
        // it so cross-old.test also carries its dns_queries count.
        dns_row(
            at_secs(60),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "cross-old.test",
            &[],
        ),
    ];
    for index in 0..51 {
        dns.push(dns_row(
            at_secs(60 + index),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            &format!("bulk-{index:02}.test"),
            &[],
        ));
    }
    insert_rows!(&store, "dns", DnsRow, &dns);

    let mut http = vec![
        http_row(
            at(12),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "example.test",
            "/login",
            "POST",
            302,
        ),
        http_row(
            at(13),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "example.test",
            "/login",
            "GET",
            200,
        ),
        http_row(
            at(25),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "api.test",
            "/v1?x=1",
            "GET",
            200,
        ),
        http_row(
            at(27),
            SENSOR_A,
            "8.8.8.8",
            "10.0.0.10",
            "inbound.test",
            "/hook",
            "POST",
            201,
        ),
        http_row(
            at(67),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "cross-old.test",
            "/cross",
            "GET",
            200,
        ),
        // Excluded from /urls because both hostname and uri are empty.
        http_row(
            at(26),
            SENSOR_B,
            "192.168.1.20",
            "8.8.8.8",
            "",
            "",
            "GET",
            200,
        ),
    ];
    for index in 0..21 {
        http.push(http_row(
            at(2) + ChronoDuration::seconds(index),
            SENSOR_A,
            "10.0.0.10",
            "8.8.8.8",
            "samples.test",
            &format!("/s{index}"),
            "GET",
            200,
        ));
    }
    insert_rows!(&store, "http", HttpRow, &http);

    let not_before = from - ChronoDuration::days(30);
    let not_after = from + ChronoDuration::days(30);
    let mut tls1 = tls_row(
        at(14),
        SENSOR_A,
        "10.0.0.10",
        "8.8.8.8",
        "example.test",
        "fp-aaa",
        "ja3-a",
        "ja4-a",
    );
    tls1.subject = "CN=example.test".to_owned();
    tls1.issuer = "Test CA".to_owned();
    tls1.not_before = not_before;
    tls1.not_after = not_after;
    let mut tls2 = tls_row(
        at(28),
        SENSOR_A,
        "10.0.0.10",
        "8.8.8.8",
        "www.example.test",
        "fp-aaa",
        "ja3-c",
        "ja4-c",
    );
    let not_before_latest = from - ChronoDuration::days(20);
    let not_after_latest = from + ChronoDuration::days(20);
    tls2.subject = "CN=second.example.test".to_owned();
    tls2.issuer = "Test CA 2".to_owned();
    tls2.not_before = not_before_latest;
    tls2.not_after = not_after_latest;
    let mut tls3 = tls_row(
        at(29),
        SENSOR_A,
        "10.0.0.10",
        "8.8.8.8",
        "other.test",
        "fp-bbb",
        "ja3-a",
        "ja4-a",
    );
    tls3.subject = "CN=other.test".to_owned();
    tls3.issuer = "Other CA".to_owned();
    tls3.not_before = from - ChronoDuration::days(10);
    tls3.not_after = from + ChronoDuration::days(10);
    let mut nofp = tls_row(
        at(31),
        SENSOR_B,
        "192.168.1.20",
        "8.8.8.8",
        "nofp.test",
        "",
        "",
        "",
    );
    nofp.subject = "CN=nofp.test".to_owned();
    nofp.issuer = "No CA".to_owned();
    let mut same_ts_cert = tls_row(
        at(29),
        SENSOR_B,
        "192.168.1.20",
        "8.8.8.8",
        "",
        "fp-ccc",
        "",
        "",
    );
    same_ts_cert.subject = "CN=same.test".to_owned();
    same_ts_cert.issuer = "Same CA".to_owned();
    same_ts_cert.not_before = from - ChronoDuration::days(5);
    same_ts_cert.not_after = from + ChronoDuration::days(5);
    let tls_rows = [tls1, tls2, tls3, nofp, same_ts_cert];
    insert_rows!(&store, "tls", TlsRow, &tls_rows);

    let mut alerts = Vec::new();
    let mut a1 = alert_row(
        at(33),
        1001,
        "10.0.0.10",
        "8.8.8.8",
        9001,
        "sig one",
        1,
        "et/open",
    );
    a1.dest_port = 443;
    a1.app_proto = "tls".to_owned();
    a1.src_country = "US".to_owned();
    a1.src_asn = 15169;
    a1.src_org = "Google LLC".to_owned();
    alerts.push(a1);
    let mut a2 = alert_row(
        at(36),
        1002,
        "8.8.8.8",
        "10.0.0.10",
        9002,
        "sig two",
        2,
        "behavior",
    );
    a2.dest_port = 8080;
    a2.app_proto = "http".to_owned();
    a2.event_type = "beacon".to_owned();
    alerts.push(a2);
    alerts.push(alert_row(
        at(37),
        1003,
        "10.0.0.10",
        "8.8.8.8",
        9001,
        "sig one",
        1,
        "et/open",
    ));
    alerts.push(alert_row(
        at(38),
        1004,
        "10.0.0.10",
        "8.8.8.8",
        9003,
        "sig three",
        3,
        "abuse.ch/threatfox",
    ));
    let mut a5 = alert_row(
        at(39),
        1005,
        "10.0.0.10",
        "8.8.8.8",
        9002,
        "sig two",
        2,
        "behavior",
    );
    a5.event_type = "beacon".to_owned();
    alerts.push(a5);
    let mut a6 = alert_row(
        at(45),
        1006,
        "192.168.1.20",
        "10.0.0.10",
        9004,
        "sig four",
        4,
        "",
    );
    a6.dest_port = 445;
    a6.app_proto = "smb".to_owned();
    alerts.push(a6);
    // Outside the window, with a distinct geo value that must not leak in.
    let mut old_alert = alert_row(
        at(-5),
        9999,
        "10.0.0.10",
        "8.8.8.8",
        9001,
        "sig one",
        1,
        "et/open",
    );
    old_alert.src_country = "ZZ".to_owned();
    old_alert.src_asn = 64512;
    old_alert.src_org = "Old Org".to_owned();
    alerts.push(old_alert);
    // Self-loop alert whose source-side geo columns are empty while the
    // destination side (the same IP) carries geo values.
    let mut loop_geo = alert_row(
        at(68),
        1007,
        "10.7.7.7",
        "10.7.7.7",
        9004,
        "sig four",
        3,
        "local",
    );
    loop_geo.dst_country = "JP".to_owned();
    loop_geo.dst_asn = 64501;
    loop_geo.dst_org = "Example JP".to_owned();
    alerts.push(loop_geo);
    // 5001 alerts for a dedicated host to trigger triage_truncated.
    for index in 0..5001_u64 {
        let row = alert_row(
            at(10) + ChronoDuration::seconds(i64::try_from(index).unwrap()),
            700_000 + index,
            "10.9.9.9",
            "8.8.8.8",
            9004,
            "sig four",
            3,
            "local",
        );
        alerts.push(row);
    }
    insert_rows!(&store, "alerts", AlertRow, &alerts);

    let window = format!("from={}&to={}", ts_secs(from), ts_secs(to));

    // --- /passive/hosts ---------------------------------------------------
    let (status, body) = get_json(&app, &viewer, &format!("/api/v1/passive/hosts?{window}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    let ips: Vec<&str> = items
        .iter()
        .map(|item| item["ip"].as_str().unwrap())
        .collect();
    assert_eq!(ips, vec!["192.168.1.20", "fd00::10", "10.0.0.10"]);
    assert_eq!(body["next_cursor"], serde_json::Value::Null);
    assert_eq!(
        body["window"]["from"],
        ts_secs(from).replace('Z', ".000000Z")
    );
    assert_eq!(
        body["retention"],
        serde_json::json!({
            "alerts_days": 180,
            "flows_days": 14,
            "dns_days": 90,
            "tls_days": 90,
            "http_days": 90
        })
    );
    let host10 = items.iter().find(|item| item["ip"] == "10.0.0.10").unwrap();
    assert_eq!(host10["is_internal"], true);
    assert_eq!(host10["flows"], 4);
    assert_eq!(host10["bytes"], 395);
    assert_eq!(host10["packets"], 14);
    assert_eq!(host10["as_source_flows"], 3);
    assert_eq!(host10["as_destination_flows"], 1);
    assert_eq!(
        host10["first_seen"],
        ts_secs(at(10)).replace('Z', ".000000Z")
    );
    assert_eq!(
        host10["last_seen"],
        ts_secs(at(40)).replace('Z', ".000000Z")
    );
    assert_eq!(host10["manual_asset"]["name"], "office-net");
    assert_eq!(host10["manual_asset"]["asset_type"], "network");
    assert!(
        host10["manual_asset"]["id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    let host192 = items
        .iter()
        .find(|item| item["ip"] == "192.168.1.20")
        .unwrap();
    assert_eq!(host192["flows"], 3);
    assert_eq!(host192["bytes"], 61);
    assert_eq!(host192["packets"], 16);
    assert_eq!(host192["as_source_flows"], 1);
    assert_eq!(host192["as_destination_flows"], 2);
    assert_eq!(host192["manual_asset"], serde_json::Value::Null);
    let hostv6 = items.iter().find(|item| item["ip"] == "fd00::10").unwrap();
    assert_eq!(hostv6["flows"], 1);
    assert_eq!(hostv6["bytes"], 23);
    assert_eq!(hostv6["packets"], 5);

    // Keyset pagination with limit=2 and limit=1.
    let (status, page1) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts?{window}&limit=2"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().unwrap();
    assert!(cursor.ends_with(":fd00::10"), "{cursor}");
    assert!(cursor.starts_with(&format!("{}:", at(60).timestamp_micros())));
    let (status, page2) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/hosts?{window}&limit=2&cursor={}",
            percent_encode(cursor)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    let page2_ips: Vec<&str> = page2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["ip"].as_str().unwrap())
        .collect();
    assert_eq!(page2_ips, vec!["10.0.0.10"]);
    assert_eq!(page2["next_cursor"], serde_json::Value::Null);
    let (_, single) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts?{window}&limit=1"),
    )
    .await;
    assert_eq!(single["items"][0]["ip"], "192.168.1.20");
    let (_, single2) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/hosts?{window}&limit=1&cursor={}",
            percent_encode(single["next_cursor"].as_str().unwrap())
        ),
    )
    .await;
    assert_eq!(single2["items"][0]["ip"], "fd00::10");

    // q (case-insensitive) and sensor_id filters.
    for (q, expected) in [
        ("FD00", vec!["fd00::10"]),
        ("10.0.0", vec!["10.0.0.10"]),
        ("192.168", vec!["192.168.1.20"]),
    ] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/passive/hosts?{window}&q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{q}: {body}");
        let found: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["ip"].as_str().unwrap())
            .collect();
        assert_eq!(found, expected, "q={q}");
    }
    let (_, none) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts?{window}&q=999.999"),
    )
    .await;
    assert!(none["items"].as_array().unwrap().is_empty());
    let (_, mapped_prefix) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/hosts?{window}&q={}",
            percent_encode("::ffff:")
        ),
    )
    .await;
    assert!(
        mapped_prefix["items"].as_array().unwrap().is_empty(),
        "q must match the displayed IP, not the ::ffff: storage prefix"
    );
    let (_, sensor_b) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts?{window}&sensor_id={SENSOR_B}"),
    )
    .await;
    let sensor_items = sensor_b["items"].as_array().unwrap();
    assert_eq!(sensor_items.len(), 1);
    assert_eq!(sensor_items[0]["ip"], "192.168.1.20");
    assert_eq!(sensor_items[0]["flows"], 1);
    assert_eq!(sensor_items[0]["bytes"], 19);
    assert_eq!(sensor_items[0]["as_source_flows"], 1);
    assert_eq!(sensor_items[0]["as_destination_flows"], 0);

    // --- /passive/hosts/{ip}/profile -------------------------------------
    let profile_uri = format!("/api/v1/passive/hosts/10.0.0.10/profile?{window}");
    let (status, profile) = get_json(&app, &viewer, &profile_uri).await;
    assert_eq!(status, StatusCode::OK, "{profile}");
    assert_eq!(profile["host"]["ip"], "10.0.0.10");
    assert_eq!(profile["host"]["is_internal"], true);
    assert_eq!(profile["host"]["manual_asset"]["name"], "office-net");
    assert_eq!(
        profile["host"]["first_seen"],
        ts_secs(at_secs(60)).replace('Z', ".000000Z")
    );
    assert_eq!(
        profile["host"]["last_seen"],
        ts_secs(at(67)).replace('Z', ".000000Z")
    );
    assert_eq!(profile["traffic"]["flows"], 4);
    assert_eq!(profile["traffic"]["bytes"], 395);
    assert_eq!(profile["traffic"]["packets"], 14);
    assert_eq!(profile["traffic"]["bytes_toserver"], 142);
    assert_eq!(profile["traffic"]["bytes_toclient"], 253);
    assert_eq!(profile["traffic"]["packets_toserver"], 6);
    assert_eq!(profile["traffic"]["packets_toclient"], 8);
    assert_eq!(profile["traffic"]["as_source_flows"], 3);
    assert_eq!(profile["traffic"]["as_destination_flows"], 1);
    assert_eq!(
        profile["traffic"]["as_source_flows"].as_u64().unwrap()
            + profile["traffic"]["as_destination_flows"].as_u64().unwrap(),
        profile["traffic"]["flows"].as_u64().unwrap()
    );
    assert_eq!(
        profile["geo"],
        serde_json::json!({
            "country": "US",
            "city": "",
            "asn": 15169,
            "org": "Google LLC",
            "source": "alerts",
            "available": true
        })
    );

    let services = profile["services"].as_array().unwrap();
    assert_eq!(profile["services_truncated"], false);
    let service_summary: Vec<(u64, &str, u64)> = services
        .iter()
        .map(|item| {
            (
                item["port"].as_u64().unwrap(),
                item["role"].as_str().unwrap(),
                item["flows"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        service_summary,
        vec![
            (22, "source", 1),
            (443, "source", 1),
            (445, "source", 1),
            (8080, "destination", 1)
        ]
    );
    assert_eq!(services[0]["bytes"], 10);
    assert_eq!(services[0]["proto"], "TCP");
    assert_eq!(services[0]["app_proto"], "ssh");
    assert_eq!(services[1]["bytes"], 300);
    assert_eq!(services[3]["bytes"], 70);

    let domains = profile["domains"].as_array().unwrap();
    assert_eq!(profile["domains_truncated"], true);
    assert_eq!(domains.len(), 50);
    let top_domains: Vec<&str> = domains[..8]
        .iter()
        .map(|item| item["domain"].as_str().unwrap())
        .collect();
    assert_eq!(
        top_domains,
        vec![
            "cross-old.test",
            "ptr.test",
            "other.test",
            "www.example.test",
            "inbound.test",
            "api.test",
            "example.test",
            "samples.test"
        ]
    );
    let cross = domains
        .iter()
        .find(|item| item["domain"] == "cross-old.test")
        .unwrap();
    assert_eq!(
        cross["dns_queries"], 1,
        "cross-source top domain must keep its old dns count"
    );
    assert_eq!(cross["http_requests"], 1);
    assert_eq!(
        cross["first_seen"],
        ts_secs(at_secs(60)).replace('Z', ".000000Z")
    );
    assert_eq!(cross["last_seen"], ts_secs(at(67)).replace('Z', ".000000Z"));
    let example = domains
        .iter()
        .find(|item| item["domain"] == "example.test")
        .unwrap();
    assert_eq!(example["dns_queries"], 2);
    assert_eq!(example["dns_answers"], 0);
    assert_eq!(example["http_requests"], 2);
    assert_eq!(example["tls_connections"], 1);
    let ptr = domains
        .iter()
        .find(|item| item["domain"] == "ptr.test")
        .unwrap();
    assert_eq!(ptr["dns_answers"], 1);
    assert_eq!(ptr["dns_queries"], 0);
    let samples = domains
        .iter()
        .find(|item| item["domain"] == "samples.test")
        .unwrap();
    assert_eq!(samples["http_requests"], 21);

    let http_samples = profile["http_samples"].as_array().unwrap();
    assert_eq!(profile["http_samples_truncated"], true);
    assert_eq!(http_samples.len(), 20);
    assert_eq!(
        http_samples[0],
        serde_json::json!({
            "ts": ts_secs(at(67)).replace('Z', ".000000Z"),
            "method": "GET",
            "hostname": "cross-old.test",
            "uri": "/cross",
            "status": 200,
            "src_ip": "10.0.0.10",
            "dest_ip": "8.8.8.8",
            "dest_port": 80
        })
    );
    assert_eq!(
        http_samples[1],
        serde_json::json!({
            "ts": ts_secs(at(27)).replace('Z', ".000000Z"),
            "method": "POST",
            "hostname": "inbound.test",
            "uri": "/hook",
            "status": 201,
            "src_ip": "8.8.8.8",
            "dest_ip": "10.0.0.10",
            "dest_port": 80
        })
    );

    let tls = profile["tls"].as_array().unwrap();
    assert_eq!(profile["tls_truncated"], false);
    let tls_snis: Vec<&str> = tls
        .iter()
        .map(|item| item["sni"].as_str().unwrap())
        .collect();
    assert_eq!(
        tls_snis,
        vec!["example.test", "other.test", "www.example.test"]
    );
    assert_eq!(tls[0]["fingerprint"], "fp-aaa");
    assert_eq!(tls[0]["subject"], "CN=example.test");
    assert_eq!(tls[0]["issuer"], "Test CA");
    assert_eq!(tls[0]["ja3"], "ja3-a");
    assert_eq!(tls[0]["ja4"], "ja4-a");
    assert_eq!(tls[0]["tls_version"], "TLSv1.3");
    assert_eq!(tls[0]["connections"], 1);
    assert_eq!(
        tls[0]["not_before"],
        ts_secs(not_before).replace('Z', ".000000Z")
    );
    assert_eq!(
        tls[0]["not_after"],
        ts_secs(not_after).replace('Z', ".000000Z")
    );

    let alerts_view = &profile["alerts"];
    assert_eq!(alerts_view["total"], 6);
    assert_eq!(
        alerts_view["first_seen"],
        ts_secs(at(33)).replace('Z', ".000000Z")
    );
    assert_eq!(
        alerts_view["last_seen"],
        ts_secs(at(45)).replace('Z', ".000000Z")
    );
    assert_eq!(alerts_view["behavior_total"], 2);
    assert_eq!(
        alerts_view["behavior_last_seen"],
        ts_secs(at(39)).replace('Z', ".000000Z")
    );
    assert_eq!(
        alerts_view["by_severity"],
        serde_json::json!([
            { "severity": 1, "count": 2 },
            { "severity": 2, "count": 2 },
            { "severity": 3, "count": 1 },
            { "severity": 4, "count": 1 }
        ])
    );
    assert_eq!(
        alerts_view["by_status"],
        serde_json::json!([
            { "status": "open", "count": 3 },
            { "status": "acknowledged", "count": 1 },
            { "status": "closed", "count": 1 },
            { "status": "false_positive", "count": 1 }
        ])
    );
    assert_eq!(alerts_view["triage_truncated"], false);
    let rule_sources: Vec<(&str, u64)> = alerts_view["by_rule_source"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["rule_source"].as_str().unwrap(),
                item["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rule_sources,
        vec![("behavior", 2), ("et/open", 2), ("abuse.ch/threatfox", 1)]
    );
    let signatures = alerts_view["top_signatures"].as_array().unwrap();
    let sig_ids: Vec<u64> = signatures
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(sig_ids, vec![9001, 9002, 9003, 9004]);
    assert_eq!(signatures[0]["signature_zh"], "签名一");
    assert_eq!(signatures[1]["signature_zh"], "签名二");
    assert_eq!(signatures[2]["signature_zh"], "签名三");
    assert_eq!(signatures[3]["signature_zh"], serde_json::Value::Null);
    let recent = alerts_view["recent"].as_array().unwrap();
    assert_eq!(alerts_view["recent_truncated"], false);
    let recent_ids: Vec<&str> = recent
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        recent_ids,
        vec!["1006", "1005", "1004", "1003", "1002", "1001"]
    );
    assert_eq!(recent[0]["triage_status"], "open");
    assert_eq!(recent[0]["src_ip"], "192.168.1.20");
    assert_eq!(recent[0]["dest_ip"], "10.0.0.10");
    assert_eq!(recent[0]["app_proto"], "smb");
    assert_eq!(recent[3]["triage_status"], "false_positive");
    assert_eq!(recent[4]["triage_status"], "closed");
    assert_eq!(recent[5]["triage_status"], "acknowledged");
    assert_eq!(recent[5]["signature_zh"], "签名一");
    assert_eq!(recent[5]["rule_source"], "et/open");
    assert_eq!(recent[5]["sensor_id"], SENSOR_A);
    assert_eq!(recent[5]["event_type"], "network_attack");
    assert_eq!(recent[5]["action"], "allowed");

    // Host without any geo values falls back to source=none.
    let (status, profile_192) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/192.168.1.20/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{profile_192}");
    assert_eq!(
        profile_192["geo"],
        serde_json::json!({
            "country": "",
            "city": "",
            "asn": 0,
            "org": "",
            "source": "none",
            "available": false
        })
    );
    assert_eq!(profile_192["host"]["manual_asset"], serde_json::Value::Null);
    assert_eq!(profile_192["alerts"]["total"], 1);

    // GeoIP configured: the store wins over the alerts columns.
    let (status, geo_profile) = get_json(&geo_app, &geo_viewer, &profile_uri).await;
    assert_eq!(status, StatusCode::OK, "{geo_profile}");
    assert_eq!(
        geo_profile["geo"],
        serde_json::json!({
            "country": "US",
            "city": "Test City",
            "asn": 64500,
            "org": "Test Org",
            "source": "geoip",
            "available": true
        })
    );
    assert_eq!(
        geoip_store.peek("8.8.8.8".parse().unwrap()),
        GeoInfo {
            country: "US".to_owned(),
            city: "Test City".to_owned(),
            asn: 64500,
            org: "Test Org".to_owned(),
        }
    );
    assert_eq!(geoip_store.counters().degraded, 0);
    assert_eq!(geoip_store.counters().errors, 0);

    // Self-loop alert: source-side geo is empty while the destination side
    // (the same IP) carries the values.
    let (status, loop_profile) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/10.7.7.7/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{loop_profile}");
    assert_eq!(
        loop_profile["geo"],
        serde_json::json!({
            "country": "JP",
            "city": "",
            "asn": 64501,
            "org": "Example JP",
            "source": "alerts",
            "available": true
        })
    );
    assert_eq!(loop_profile["alerts"]["total"], 1);

    // Empty host: null timestamps, zero alerts, fixed by_status and empty arrays.
    let (status, empty_profile) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/10.255.255.254/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty_profile}");
    assert_eq!(empty_profile["host"]["ip"], "10.255.255.254");
    assert_eq!(empty_profile["host"]["is_internal"], true);
    assert_eq!(empty_profile["host"]["first_seen"], serde_json::Value::Null);
    assert_eq!(empty_profile["host"]["last_seen"], serde_json::Value::Null);
    assert_eq!(
        empty_profile["host"]["manual_asset"],
        serde_json::Value::Null
    );
    assert_eq!(empty_profile["traffic"]["flows"], 0);
    assert_eq!(empty_profile["traffic"]["bytes"], 0);
    assert_eq!(empty_profile["traffic"]["packets"], 0);
    assert_eq!(empty_profile["traffic"]["as_source_flows"], 0);
    assert_eq!(empty_profile["traffic"]["as_destination_flows"], 0);
    assert_eq!(
        empty_profile["geo"],
        serde_json::json!({
            "country": "",
            "city": "",
            "asn": 0,
            "org": "",
            "source": "none",
            "available": false
        })
    );
    assert_eq!(empty_profile["services"], serde_json::json!([]));
    assert_eq!(empty_profile["domains"], serde_json::json!([]));
    assert_eq!(empty_profile["http_samples"], serde_json::json!([]));
    assert_eq!(empty_profile["tls"], serde_json::json!([]));
    assert_eq!(empty_profile["services_truncated"], false);
    assert_eq!(empty_profile["domains_truncated"], false);
    assert_eq!(empty_profile["http_samples_truncated"], false);
    assert_eq!(empty_profile["tls_truncated"], false);
    assert_eq!(empty_profile["alerts"]["total"], 0);
    assert_eq!(
        empty_profile["alerts"]["first_seen"],
        serde_json::Value::Null
    );
    assert_eq!(
        empty_profile["alerts"]["last_seen"],
        serde_json::Value::Null
    );
    assert_eq!(empty_profile["alerts"]["behavior_total"], 0);
    assert_eq!(
        empty_profile["alerts"]["behavior_last_seen"],
        serde_json::Value::Null
    );
    assert_eq!(
        empty_profile["alerts"]["by_severity"],
        serde_json::json!([])
    );
    assert_eq!(
        empty_profile["alerts"]["by_status"],
        serde_json::json!([
            { "status": "open", "count": 0 },
            { "status": "acknowledged", "count": 0 },
            { "status": "closed", "count": 0 },
            { "status": "false_positive", "count": 0 }
        ])
    );
    assert_eq!(empty_profile["alerts"]["triage_truncated"], false);
    assert_eq!(
        empty_profile["alerts"]["by_rule_source"],
        serde_json::json!([])
    );
    assert_eq!(
        empty_profile["alerts"]["top_signatures"],
        serde_json::json!([])
    );
    assert_eq!(empty_profile["alerts"]["recent"], serde_json::json!([]));
    assert_eq!(empty_profile["alerts"]["recent_truncated"], false);

    // IPv6 path parameter and sensor_id filter on the profile.
    let (status, profile_v6) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/fd00%3A%3A10/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{profile_v6}");
    assert_eq!(profile_v6["host"]["ip"], "fd00::10");
    assert_eq!(profile_v6["traffic"]["flows"], 1);
    let (status, profile_b) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/192.168.1.20/profile?{window}&sensor_id={SENSOR_B}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{profile_b}");
    assert_eq!(profile_b["traffic"]["flows"], 1);
    assert_eq!(profile_b["traffic"]["as_source_flows"], 1);
    assert_eq!(
        profile_b["host"]["last_seen"],
        ts_secs(at(66)).replace('Z', ".000000Z")
    );

    // Triage sampling caps by_status at the newest 5000 alerts.
    let (status, triage_profile) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/10.9.9.9/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{triage_profile}");
    assert_eq!(triage_profile["alerts"]["total"], 5001);
    assert_eq!(triage_profile["alerts"]["triage_truncated"], true);
    assert_eq!(triage_profile["alerts"]["recent_truncated"], true);
    assert_eq!(
        triage_profile["alerts"]["by_status"],
        serde_json::json!([
            { "status": "open", "count": 4999 },
            { "status": "acknowledged", "count": 1 },
            { "status": "closed", "count": 0 },
            { "status": "false_positive", "count": 0 }
        ])
    );
    let triage_recent = triage_profile["alerts"]["recent"].as_array().unwrap();
    assert_eq!(triage_recent.len(), 20);
    assert_eq!(triage_recent[0]["alert_id"], "705000");
    assert_eq!(triage_recent[0]["triage_status"], "acknowledged");
    assert_eq!(triage_recent[1]["alert_id"], "704999");
    assert_eq!(triage_recent[1]["triage_status"], "open");

    // --- /passive/domains -------------------------------------------------
    let (status, domains_body) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/domains?{window}&q={}",
            percent_encode("example.test")
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{domains_body}");
    let dom_items = domains_body["items"].as_array().unwrap();
    let dom_names: Vec<&str> = dom_items
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(dom_names, vec!["www.example.test", "example.test"]);
    let ex = dom_items
        .iter()
        .find(|item| item["name"] == "example.test")
        .unwrap();
    assert_eq!(ex["dns_queries"], 2);
    assert_eq!(ex["http_requests"], 2);
    assert_eq!(ex["tls_connections"], 1);
    assert_eq!(ex["first_seen"], ts_secs(at(12)).replace('Z', ".000000Z"));
    assert_eq!(ex["last_seen"], ts_secs(at(16)).replace('Z', ".000000Z"));
    assert_eq!(domains_body["next_cursor"], serde_json::Value::Null);

    // Pagination over the 51 bulk domains with a keyset cursor.
    let mut collected: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let mut uri = format!("/api/v1/passive/domains?{window}&q=bulk-&limit=10");
        if let Some(value) = &cursor {
            uri.push_str(&format!("&cursor={}", percent_encode(value)));
        }
        let (status, page) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {page}");
        let page_items = page["items"].as_array().unwrap();
        assert!(page_items.len() <= 10);
        collected.extend(
            page_items
                .iter()
                .map(|item| item["name"].as_str().unwrap().to_owned()),
        );
        match page["next_cursor"].as_str() {
            Some(value) => cursor = Some(value.to_owned()),
            None => break,
        }
    }
    assert_eq!(collected.len(), 51);
    let unique: std::collections::BTreeSet<&String> = collected.iter().collect();
    assert_eq!(unique.len(), 51);
    assert_eq!(collected[0], "bulk-50.test");
    assert_eq!(collected[50], "bulk-00.test");

    let (status, domains_b) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/domains?{window}&sensor_id={SENSOR_B}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{domains_b}");
    let b_names: Vec<&str> = domains_b["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(b_names, vec!["ptr.test", "nofp.test"]);

    // --- /passive/urls ----------------------------------------------------
    let mut all_urls = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..20 {
        let mut uri = format!("/api/v1/passive/urls?{window}&limit=5");
        if let Some(value) = &cursor {
            uri.push_str(&format!("&cursor={}", percent_encode(value)));
        }
        let (status, page) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {page}");
        all_urls.extend(page["items"].as_array().unwrap().clone());
        match page["next_cursor"].as_str() {
            Some(value) => cursor = Some(value.to_owned()),
            None => break,
        }
    }
    assert_eq!(all_urls.len(), 25);
    assert_eq!(all_urls[0]["host"], "cross-old.test");
    assert_eq!(all_urls[0]["uri"], "/cross");
    assert_eq!(all_urls[0]["method"], "GET");
    assert_eq!(all_urls[0]["status"], 200);
    assert_eq!(all_urls[0]["requests"], 1);
    assert_eq!(all_urls[1]["host"], "inbound.test");
    assert_eq!(all_urls[1]["uri"], "/hook");
    assert_eq!(all_urls[1]["method"], "POST");
    assert_eq!(all_urls[1]["status"], 201);
    assert_eq!(all_urls[1]["requests"], 1);
    assert_eq!(all_urls[2]["host"], "api.test");
    assert_eq!(all_urls[2]["uri"], "/v1?x=1");
    let login_url = all_urls
        .iter()
        .find(|item| item["host"] == "example.test" && item["uri"] == "/login")
        .unwrap();
    assert_eq!(login_url["method"], "GET");
    assert_eq!(login_url["status"], 200);
    assert_eq!(login_url["requests"], 2);
    assert_eq!(
        login_url["first_seen"],
        ts_secs(at(12)).replace('Z', ".000000Z")
    );
    assert_eq!(
        login_url["last_seen"],
        ts_secs(at(13)).replace('Z', ".000000Z")
    );

    let (status, urls_login) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/urls?{window}&q={}",
            percent_encode("LOGIN")
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{urls_login}");
    assert_eq!(urls_login["items"].as_array().unwrap().len(), 1);
    assert_eq!(urls_login["items"][0]["host"], "example.test");
    assert_eq!(urls_login["items"][0]["uri"], "/login");
    let (_, urls_hook) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/urls?{window}&q=hook"),
    )
    .await;
    assert_eq!(urls_hook["items"].as_array().unwrap().len(), 1);
    assert_eq!(urls_hook["items"][0]["uri"], "/hook");

    // --- /passive/certificates -------------------------------------------
    let (status, certs) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/certificates?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{certs}");
    let cert_items = certs["items"].as_array().unwrap();
    assert_eq!(cert_items.len(), 3);
    // Two certificates share last_seen=at(29); fingerprint DESC breaks the tie.
    assert_eq!(cert_items[0]["fingerprint"], "fp-ccc");
    assert_eq!(cert_items[0]["sni"], "");
    assert_eq!(cert_items[0]["connections"], 1);
    assert_eq!(cert_items[1]["fingerprint"], "fp-bbb");
    assert_eq!(cert_items[1]["sni"], "other.test");
    assert_eq!(cert_items[1]["connections"], 1);
    // One row per fingerprint: fp-aaa merged two rows and kept the newest
    // metadata (subject/issuer/dates from tls2).
    assert_eq!(cert_items[2]["fingerprint"], "fp-aaa");
    assert_eq!(cert_items[2]["sni"], "www.example.test");
    assert_eq!(cert_items[2]["subject"], "CN=second.example.test");
    assert_eq!(cert_items[2]["issuer"], "Test CA 2");
    assert_eq!(cert_items[2]["connections"], 2);
    assert_eq!(
        cert_items[2]["not_before"],
        ts_secs(not_before_latest).replace('Z', ".000000Z")
    );
    assert_eq!(
        cert_items[2]["not_after"],
        ts_secs(not_after_latest).replace('Z', ".000000Z")
    );
    assert_eq!(
        cert_items[2]["first_seen"],
        ts_secs(at(14)).replace('Z', ".000000Z")
    );
    assert_eq!(
        cert_items[2]["last_seen"],
        ts_secs(at(28)).replace('Z', ".000000Z")
    );
    assert_eq!(certs["next_cursor"], serde_json::Value::Null);

    // Page with limit=1: same last_seen on fp-ccc/fp-bbb must neither skip nor
    // repeat rows across the keyset cursor boundary.
    let (_, cert_page1) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/certificates?{window}&limit=1"),
    )
    .await;
    assert_eq!(cert_page1["items"][0]["fingerprint"], "fp-ccc");
    let cursor = cert_page1["next_cursor"].as_str().unwrap();
    assert!(cursor.ends_with(&format!(":{}", hex::encode("fp-ccc"))));
    assert!(cursor.starts_with(&format!("{}:", at(29).timestamp_micros())));
    let (_, cert_page2) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/certificates?{window}&limit=1&cursor={}",
            percent_encode(cursor)
        ),
    )
    .await;
    assert_eq!(cert_page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(cert_page2["items"][0]["fingerprint"], "fp-bbb");
    let cursor = cert_page2["next_cursor"].as_str().unwrap();
    assert!(cursor.ends_with(&format!(":{}", hex::encode("fp-bbb"))));
    assert!(cursor.starts_with(&format!("{}:", at(29).timestamp_micros())));
    let (_, cert_page3) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/passive/certificates?{window}&limit=1&cursor={}",
            percent_encode(cursor)
        ),
    )
    .await;
    assert_eq!(cert_page3["items"].as_array().unwrap().len(), 1);
    assert_eq!(cert_page3["items"][0]["fingerprint"], "fp-aaa");
    assert_eq!(cert_page3["next_cursor"], serde_json::Value::Null);
    for (q, expected) in [
        ("test ca", "fp-aaa"),
        ("OTHER.TEST", "fp-bbb"),
        ("fp-aaa", "fp-aaa"),
    ] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!(
                "/api/v1/passive/certificates?{window}&q={}",
                percent_encode(q)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{q}: {body}");
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "q={q}: {body}");
        assert_eq!(items[0]["fingerprint"], expected, "q={q}");
    }
    let (_, no_certs) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/certificates?{window}&q=no-such-cert"),
    )
    .await;
    assert!(no_certs["items"].as_array().unwrap().is_empty());

    // --- /passive/services ------------------------------------------------
    let (status, services_body) =
        get_json(&app, &viewer, &format!("/api/v1/passive/services?{window}")).await;
    assert_eq!(status, StatusCode::OK, "{services_body}");
    let svc = services_body["items"].as_array().unwrap();
    let svc_summary: Vec<(u64, &str, &str, u64)> = svc
        .iter()
        .map(|item| {
            (
                item["port"].as_u64().unwrap(),
                item["proto"].as_str().unwrap(),
                item["app_proto"].as_str().unwrap(),
                item["flows"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        svc_summary,
        vec![
            (443, "TCP", "tls", 3),
            (22, "TCP", "ssh", 1),
            (53, "UDP", "dns", 1),
            (445, "TCP", "smb", 1),
            (8080, "TCP", "http", 1)
        ]
    );
    assert_eq!(svc[0]["bytes"], 350);
    assert_eq!(svc[0]["destinations"], 3);
    assert_eq!(svc[2]["destinations"], 1);
    assert_eq!(services_body["truncated"], false);

    let (_, svc_limit) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/services?{window}&limit=2"),
    )
    .await;
    assert_eq!(svc_limit["items"].as_array().unwrap().len(), 2);
    assert_eq!(svc_limit["truncated"], true);

    for (q, expected_ports) in [("TLS", vec![443]), ("udp", vec![53]), ("http", vec![8080])] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/passive/services?{window}&q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{q}: {body}");
        let ports: Vec<u64> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports, expected_ports, "q={q}");
    }
    let (_, svc_port) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/services?{window}&port=443"),
    )
    .await;
    let port_items = svc_port["items"].as_array().unwrap();
    assert_eq!(port_items.len(), 1);
    assert_eq!(port_items[0]["port"], 443);
    assert_eq!(port_items[0]["flows"], 3);
    let (_, svc_sensor_b) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/services?{window}&sensor_id={SENSOR_B}"),
    )
    .await;
    let b_services = svc_sensor_b["items"].as_array().unwrap();
    assert_eq!(b_services.len(), 1);
    assert_eq!(b_services[0]["port"], 53);
}
#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn passive_profile_services_and_tls_caps_truncate_with_tiebreak() {
    sentinel::logging::init_tracing();
    let database = unique_database();
    let clickhouse = clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let sqlite = seeded_sqlite().await;
    let app = app_for(
        clickhouse.clone(),
        sqlite,
        sentinel::labels::SignatureLabels::empty_shared(),
        None,
    )
    .await;
    let viewer = login(&app, "viewer1").await;

    let now = Utc::now();
    let now = now - ChronoDuration::microseconds(i64::from(now.timestamp_subsec_micros()));
    let to = now;
    let from = to - ChronoDuration::hours(2);
    let host = "10.20.0.1";

    let mut flows = Vec::new();
    for index in 0..51_u64 {
        flows.push(flow_row(
            from + ChronoDuration::minutes(1)
                + ChronoDuration::seconds(i64::try_from(index).unwrap()),
            SENSOR_A,
            host,
            "8.8.8.8",
            1000 + u16::try_from(index).unwrap(),
            "TCP",
            "svc",
            (1, 1),
            (1, 1),
        ));
    }
    insert_rows!(&store, "flows", FlowRow, &flows);

    let mut tls_rows = Vec::new();
    for index in 0..22_u64 {
        tls_rows.push(tls_row(
            from + ChronoDuration::minutes(2)
                + ChronoDuration::seconds(i64::try_from(index).unwrap()),
            SENSOR_A,
            host,
            "8.8.8.8",
            "same.test",
            &format!("fp-{index:02}"),
            "j",
            "j4",
        ));
    }
    insert_rows!(&store, "tls", TlsRow, &tls_rows);

    let window = format!("from={}&to={}", ts_secs(from), ts_secs(to));
    let (status, profile) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/passive/hosts/{host}/profile?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{profile}");

    let services = profile["services"].as_array().unwrap();
    assert_eq!(profile["services_truncated"], true);
    assert_eq!(services.len(), 50);
    let ports: Vec<u64> = services
        .iter()
        .map(|item| item["port"].as_u64().unwrap())
        .collect();
    assert_eq!(ports, (1000..1050).collect::<Vec<u64>>());
    assert_eq!(services[0]["flows"], 1);
    assert_eq!(services[0]["role"], "source");

    let tls = profile["tls"].as_array().unwrap();
    assert_eq!(profile["tls_truncated"], true);
    assert_eq!(tls.len(), 20);
    let fingerprints: Vec<&str> = tls
        .iter()
        .map(|item| item["fingerprint"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (0..20).map(|index| format!("fp-{index:02}")).collect();
    assert_eq!(
        fingerprints,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert!(tls.iter().all(|item| item["sni"] == "same.test"));
}
