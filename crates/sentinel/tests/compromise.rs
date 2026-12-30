//! ClickHouse integration tests for content-based host-compromise judgement
//! and API fields.
//!
//! Ignored by default because they need a live ClickHouse server:
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test compromise -- --ignored --nocapture
//! ```
//!
//! Every test uses its own throwaway database (dropped by
//! `support::TestDatabaseGuard`) and never touches the production `sentinel`
//! database.
//!
//! Environment:
//! - `SENTINEL_TEST_CLICKHOUSE_URL`    (default `http://127.0.0.1:8123`)
//! - `SENTINEL_TEST_CLICKHOUSE_USER`   (default `default`)
//! - `SENTINEL_TEST_CLICKHOUSE_PASSWORD` (default empty)

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::compromise;
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{AlertRow, FlowRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const SENSOR: &str = "sensor-a";

fn unique_database(prefix: &str) -> String {
    format!(
        "sentinel_{prefix}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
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
        ..ClickHouseConfig::default()
    }
}

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.sensor.id = SENSOR.to_owned();
    config
}

async fn build_app(clickhouse: ClickHouseConfig) -> (Router, SqliteStore, Arc<ClickHouseStore>) {
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    auth::create_user(
        sqlite.pool(),
        "viewer1",
        PASSWORD,
        Role::Viewer,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let store = Arc::new(
        ClickHouseStore::connect(&clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    let app = router(AppState {
        auth: AuthState::new(sqlite.clone(), config.auth.clone()),
        config: Arc::new(config),
        store: Arc::clone(&store),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    (app, sqlite, store)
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
    let request = json_request(
        "POST",
        "/api/v1/auth/login",
        serde_json::json!({ "username": user, "password": PASSWORD }),
    );
    let response = app.clone().oneshot(request).await.unwrap();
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
    if !matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS") {
        let secret = cookie.split_once('=').map_or(cookie, |(_, value)| value);
        request.headers_mut().insert(
            "x-csrf-token".parse::<header::HeaderName>().unwrap(),
            auth::csrf_token_for_session(secret).parse().unwrap(),
        );
    }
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
    let body = body_json(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET {uri} returned {status}: {body}"
    );
    (status, body)
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sentinel-compromise-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// --- synthetic ring pcap helpers -----------------------------------------

fn pcap_bytes(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]);
    bytes.extend_from_slice(&262_144u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for (index, frame) in frames.iter().enumerate() {
        bytes.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        bytes.extend_from_slice(&(index as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes
}

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let total_ip = 20 + 20 + payload.len();
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&(total_ip as u16).to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(6);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&sport.to_be_bytes());
    frame.extend_from_slice(&dport.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50);
    frame.push(0x18);
    frame.extend_from_slice(&[0; 2]);
    frame.extend_from_slice(&[0; 2]);
    frame.extend_from_slice(&[0; 2]);
    frame.extend_from_slice(payload);
    frame
}

fn write_flow_pcap(
    path: &Path,
    client: ([u8; 4], u16),
    server: ([u8; 4], u16),
    request: &[u8],
    response_parts: &[&[u8]],
) -> String {
    let mut frames = Vec::new();
    if !request.is_empty() {
        frames.push(tcp_frame(
            client.0, server.0, client.1, server.1, 1000, request,
        ));
    }
    let mut seq = 5000u32;
    for part in response_parts {
        if part.is_empty() {
            continue;
        }
        frames.push(tcp_frame(server.0, client.0, server.1, client.1, seq, part));
        seq = seq.wrapping_add(u32::try_from(part.len()).unwrap());
    }
    std::fs::write(path, pcap_bytes(&frames)).unwrap();
    path.to_string_lossy().into_owned()
}

fn raw_with_flow(
    capture_file: &str,
    src: &str,
    src_port: u16,
    dest: &str,
    dest_port: u16,
) -> String {
    serde_json::json!({
        "event_type": "alert",
        "capture_file": capture_file,
        "flow": {
            "pkts_toserver": 4,
            "pkts_toclient": 3,
            "start": "2026-12-29T06:00:47.000000+0000",
            "src_ip": src,
            "dest_ip": dest,
            "src_port": src_port,
            "dest_port": dest_port
        }
    })
    .to_string()
}

fn raw_without_flow(capture_file: &str) -> String {
    serde_json::json!({
        "event_type": "alert",
        "capture_file": capture_file
    })
    .to_string()
}

fn ip_string(octets: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    event_type: &str,
    severity: u8,
    src_asset: &str,
    dst_asset: &str,
    raw: String,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4(src[0], src[1], src[2], src[3]),
        src_port,
        dest_ip: ipv4(dst[0], dst[1], dst[2], dst[3]),
        dest_port: dst_port,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id: 9000 + u32::try_from(alert_id % 1000).unwrap(),
        signature: format!("sig {alert_id}"),
        category: "test".to_owned(),
        severity,
        action: "allowed".to_owned(),
        event_type: event_type.to_owned(),
        attack_target: String::new(),
        tags: Vec::new(),
        cve: Vec::new(),
        confidence: String::new(),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: "local".to_owned(),
        rule_direction: "to_server".to_owned(),
        src_asset: src_asset.to_owned(),
        dst_asset: dst_asset.to_owned(),
        asset_group: String::new(),
        criticality: String::new(),
        src_country: String::new(),
        src_asn: 0,
        src_org: String::new(),
        dst_country: String::new(),
        dst_asn: 0,
        dst_org: String::new(),
        pcap_ref: String::new(),
        raw,
    }
}

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    flow_id: u64,
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
    flow_state: &str,
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4(src[0], src[1], src[2], src[3]),
        src_port,
        dest_ip: ipv4(dst[0], dst[1], dst[2], dst[3]),
        dest_port: dst_port,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        flow_state: flow_state.to_owned(),
        bytes_toserver: 1,
        bytes_toclient: 1,
        packets_toserver: 1,
        packets_toclient: 1,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: "{}".to_owned(),
    }
}

async fn insert_alerts(store: &ClickHouseStore, rows: &[AlertRow]) {
    let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

async fn insert_flows(store: &ClickHouseStore, rows: &[FlowRow]) {
    let mut insert = store.client().insert::<FlowRow>("flows").await.unwrap();
    for row in rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();
}

fn group_key(src: &str, dst: &str, port: u64, proto: &str) -> String {
    format!("{SENSOR}|{src}|{dst}|{port}|{proto}")
}

fn group_key_json(item: &serde_json::Value) -> String {
    group_key(
        item["src_ip"].as_str().unwrap(),
        item["dst_ip"].as_str().unwrap(),
        item["dst_port"].as_u64().unwrap(),
        item["proto"].as_str().unwrap(),
    )
}

fn find_group<'a>(body: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == key)
        .unwrap_or_else(|| panic!("group {key} missing from {body}"))
}

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
struct HitProbe {
    alert_id: u64,
    flow_state: String,
    evidence: String,
    evidence_snippet: String,
}

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
struct ResponseProbe {
    alert_id: u64,
    http_status: u16,
    content_type: String,
    response_length: u32,
    excerpt: String,
    truncated: u8,
}

const SHADOW_LINE: &str = "root:$6$abcdefgh$klmnopqrstuvwx:19000:0:99999:7:::";

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn compromise_judgement_and_api_fields() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_it");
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

    let (app, sqlite, store) = build_app(clickhouse.clone()).await;
    auth::create_user(
        sqlite.pool(),
        "analyst1",
        PASSWORD,
        Role::Analyst,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    // Invalid host_compromised raw values are rejected at the HTTP layer with
    // field=host_compromised before any ClickHouse query runs.
    for uri in [
        "/api/v1/alerts?host_compromised=maybe",
        "/api/v1/alerts/timeseries?host_compromised=maybe",
        "/api/v1/alerts/groups?host_compromised=maybe",
        "/api/v1/alerts/groups/events?sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.2&dst_port=80&proto=TCP&host_compromised=maybe",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], "host_compromised", "{uri}: {body}");
    }

    let now = Utc::now();
    let from = now - ChronoDuration::hours(1);
    let to = now + ChronoDuration::hours(1);
    let ring = TempDir::new("main-ring");
    let ring_dir = ring.path();

    let shadow_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        SHADOW_LINE.len() + 1,
        SHADOW_LINE
    );
    let normal_page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 39\r\n\r\n<html><body>Hello, world!</body></html>";
    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 38\r\n\r\n<html><body>404 not found</body></html>";
    let request_shadow = format!("GET /?q={SHADOW_LINE} HTTP/1.1\r\nHost: example\r\n\r\n");
    let post_shadow = format!(
        "POST /upload HTTP/1.1\r\nHost: example\r\nContent-Length: {}\r\n\r\n{}",
        SHADOW_LINE.len() + 1,
        SHADOW_LINE
    );

    let ext = [45, 194, 92, 200];
    let ext2 = [45, 194, 92, 201];
    let ext3 = [203, 0, 113, 5];
    let ext4 = [203, 0, 113, 6];
    let asset_a = [103, 238, 187, 8];
    let asset_b = [103, 238, 187, 9];
    let asset_c = [10, 0, 0, 10];
    let asset_d = [10, 0, 0, 11];
    let asset_e = [10, 0, 0, 5];
    let asset_f = [10, 0, 0, 6];
    let asset_g = [10, 0, 0, 5];
    let remote_e = [198, 51, 100, 9];
    let remote_f = [198, 51, 100, 10];
    let remote_g = [198, 51, 100, 11];
    let asset_j = [10, 0, 0, 13];

    let path_a = ring_dir.join("sentinel-alert-1-5001.pcap");
    let raw_a = write_flow_pcap(
        &path_a,
        (ext, 51088),
        (asset_a, 80),
        b"GET /index.php HTTP/1.1\r\nHost: victim\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    let path_b = ring_dir.join("sentinel-alert-1-5002.pcap");
    let raw_b = write_flow_pcap(
        &path_b,
        (ext2, 51089),
        (asset_b, 80),
        b"GET /missing HTTP/1.1\r\n\r\n",
        &[not_found.as_bytes()],
    );
    let path_c = ring_dir.join("sentinel-alert-1-5003.pcap");
    let raw_c = write_flow_pcap(
        &path_c,
        (ext3, 40000),
        (asset_c, 443),
        b"GET / HTTP/1.1\r\n\r\n",
        &[normal_page.as_bytes()],
    );
    let path_d = ring_dir.join("sentinel-alert-1-5004.pcap");
    let raw_d = write_flow_pcap(
        &path_d,
        (ext4, 40001),
        (asset_d, 80),
        request_shadow.as_bytes(),
        &[normal_page.as_bytes()],
    );
    let path_e = ring_dir.join("sentinel-alert-1-5005.pcap");
    let raw_e = write_flow_pcap(
        &path_e,
        (asset_e, 40000),
        (remote_e, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    let path_f = ring_dir.join("sentinel-alert-1-5006.pcap");
    let raw_f = write_flow_pcap(
        &path_f,
        (asset_f, 40001),
        (remote_f, 80),
        post_shadow.as_bytes(),
        &[b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"],
    );
    let path_g = ring_dir.join("sentinel-alert-1-5007.pcap");
    let raw_g = write_flow_pcap(
        &path_g,
        (asset_g, 40002),
        (remote_g, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[normal_page.as_bytes()],
    );
    // Request only: no response payload yet, but the asset-initiated request
    // content hits a high-risk rule, so it must still mark compromised without
    // writing an alert_responses row.
    let path_h3 = ring_dir.join("sentinel-alert-1-5010.pcap");
    let raw_h3 = write_flow_pcap(
        &path_h3,
        (asset_c, 41000),
        (ext3, 80),
        post_shadow.as_bytes(),
        &[],
    );
    let missing_path = ring_dir.join("sentinel-alert-1-5009-missing.pcap");
    let raw_h2 = missing_path.to_string_lossy().into_owned();
    // Flow metadata is only in raw for most alerts; this file should never be
    // used because alert 5011 has neither raw.flow nor a flows row.
    let path_i = ring_dir.join("sentinel-alert-1-5011.pcap");
    let raw_i = write_flow_pcap(
        &path_i,
        (ext3, 42000),
        (asset_c, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    let path_j = ring_dir.join("sentinel-alert-1-5012.pcap");
    let raw_j = write_flow_pcap(
        &path_j,
        (ext4, 42001),
        (asset_j, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    // Path outside the ring directory must be rejected.
    let outside_path = "/etc/hosts";
    let path_m = ring_dir.join("sentinel-alert-1-5015.pcap");
    let raw_m = write_flow_pcap(
        &path_m,
        (ext, 43000),
        (ext2, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );

    let mut alerts = vec![
        alert_row(
            now - ChronoDuration::minutes(10),
            5001,
            77,
            ext,
            asset_a,
            51088,
            80,
            "scan_probe",
            1,
            "",
            "web",
            raw_with_flow(&raw_a, &ip_string(ext), 51088, &ip_string(asset_a), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(9),
            5002,
            78,
            ext2,
            asset_b,
            51089,
            80,
            "scan_probe",
            2,
            "",
            "web-api",
            raw_with_flow(&raw_b, &ip_string(ext2), 51089, &ip_string(asset_b), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(8),
            5003,
            79,
            ext3,
            asset_c,
            40000,
            443,
            "scan_probe",
            2,
            "",
            "site",
            raw_with_flow(&raw_c, &ip_string(ext3), 40000, &ip_string(asset_c), 443),
        ),
        alert_row(
            now - ChronoDuration::minutes(7),
            5004,
            80,
            ext4,
            asset_d,
            40001,
            80,
            "scan_probe",
            2,
            "",
            "portal",
            raw_with_flow(&raw_d, &ip_string(ext4), 40001, &ip_string(asset_d), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(6),
            5005,
            81,
            asset_e,
            remote_e,
            40000,
            80,
            "mining",
            2,
            "app",
            "",
            raw_with_flow(&raw_e, &ip_string(asset_e), 40000, &ip_string(remote_e), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(5),
            5006,
            82,
            asset_f,
            remote_f,
            40001,
            80,
            "scan_probe",
            2,
            "files",
            "",
            raw_with_flow(&raw_f, &ip_string(asset_f), 40001, &ip_string(remote_f), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(4),
            5007,
            83,
            asset_g,
            remote_g,
            40002,
            80,
            "other",
            3,
            "app",
            "",
            raw_with_flow(&raw_g, &ip_string(asset_g), 40002, &ip_string(remote_g), 80),
        ),
        // 5008: raw has no capture_file -> excluded by the candidate query.
        alert_row(
            now - ChronoDuration::minutes(3),
            5008,
            84,
            ext,
            asset_a,
            41000,
            80,
            "scan_probe",
            2,
            "",
            "legacy",
            r#"{"event_type":"alert","flow":{"src_ip":"45.194.92.200","src_port":41000,"dest_ip":"103.238.187.8","dest_port":80}}"#.to_owned(),
        ),
        // 5009: capture_file does not exist.
        alert_row(
            now - ChronoDuration::minutes(3),
            5009,
            85,
            ext2,
            asset_b,
            41001,
            80,
            "scan_probe",
            2,
            "",
            "gone",
            raw_with_flow(&raw_h2, &ip_string(ext2), 41001, &ip_string(asset_b), 80),
        ),
        // 5010: pcap exists with an asset-initiated request hit but no response.
        alert_row(
            now - ChronoDuration::minutes(2),
            5010,
            86,
            asset_c,
            ext3,
            41000,
            80,
            "scan_probe",
            2,
            "site",
            "",
            raw_with_flow(&raw_h3, &ip_string(asset_c), 41000, &ip_string(ext3), 80),
        ),
        // 5011: capture_file exists but no raw flow and no flows row.
        alert_row(
            now - ChronoDuration::minutes(2),
            5011,
            87,
            ext3,
            asset_c,
            42000,
            80,
            "scan_probe",
            2,
            "",
            "nometa",
            raw_without_flow(&raw_i),
        ),
        // 5012: raw flow missing, falls back to the flows table.
        alert_row(
            now - ChronoDuration::minutes(1),
            5012,
            88,
            ext4,
            asset_j,
            42001,
            80,
            "other",
            3,
            "",
            "db",
            raw_without_flow(&raw_j),
        ),
        // 5013: protocol anomaly with flow_id=0 and protocol_anomaly type.
        alert_row(
            now - ChronoDuration::minutes(1),
            5013,
            0,
            asset_e,
            remote_e,
            43000,
            80,
            "protocol_anomaly",
            3,
            "app",
            "",
            r#"{"event_type":"anomaly"}"#.to_owned(),
        ),
        // 5014: capture_file outside ring directory.
        alert_row(
            now - ChronoDuration::minutes(1),
            5014,
            89,
            ext,
            asset_a,
            43001,
            80,
            "scan_probe",
            2,
            "",
            "outside",
            raw_with_flow(
                outside_path,
                &ip_string(ext),
                43001,
                &ip_string(asset_a),
                80,
            ),
        ),
        // 5015: no asset at all -> excluded.
        alert_row(
            now - ChronoDuration::minutes(1),
            5015,
            90,
            ext,
            ext2,
            43000,
            80,
            "scan_probe",
            2,
            "",
            "",
            raw_with_flow(&raw_m, &ip_string(ext), 43000, &ip_string(ext2), 80),
        ),
    ];
    alerts[0].app_proto = "http".to_owned();
    insert_alerts(&store, &alerts).await;
    let flows = vec![
        flow_row(
            now - ChronoDuration::minutes(10),
            77,
            ext,
            51088,
            asset_a,
            80,
            "closed",
        ),
        flow_row(
            now - ChronoDuration::minutes(1),
            88,
            ext4,
            42001,
            asset_j,
            80,
            "closed",
        ),
    ];
    insert_flows(&store, &flows).await;

    let first = compromise::run_round(&store, SENSOR, ring_dir, now)
        .await
        .unwrap();
    assert_eq!(
        first.inserted, 5,
        "5001, 5005, 5006, 5010 (request-only) and 5012 hit"
    );
    assert_eq!(first.responses, 8, "eight alerts yielded a response");

    let hits: Vec<HitProbe> = store
        .client()
        .query(
            "SELECT alert_id, flow_state, evidence, evidence_snippet \
             FROM compromised_alerts WHERE sensor_id = ? ORDER BY alert_id",
        )
        .bind(SENSOR)
        .fetch_all()
        .await
        .unwrap();
    assert_eq!(
        hits.iter().map(|row| row.alert_id).collect::<Vec<_>>(),
        vec![5001, 5005, 5006, 5010, 5012]
    );
    let hit_by_id = |id: u64| hits.iter().find(|row| row.alert_id == id).unwrap();
    assert_eq!(hit_by_id(5001).evidence, "shadow_hash,response,200");
    assert_eq!(hit_by_id(5001).flow_state, "closed");
    assert!(hit_by_id(5001).evidence_snippet.contains("root:$6$"));
    assert_eq!(hit_by_id(5005).evidence, "shadow_hash,response,200");
    assert_eq!(hit_by_id(5005).flow_state, "");
    assert_eq!(hit_by_id(5006).evidence, "shadow_hash,request,-");
    assert_eq!(hit_by_id(5010).evidence, "shadow_hash,request,-");
    assert_eq!(hit_by_id(5010).flow_state, "");
    assert_eq!(hit_by_id(5012).evidence, "shadow_hash,response,200");
    assert_eq!(hit_by_id(5012).flow_state, "closed");
    for row in &hits {
        assert!(!row.evidence_snippet.is_empty(), "alert {}", row.alert_id);
        assert!(row.evidence_snippet.len() <= 512);
    }

    let responses: Vec<ResponseProbe> = store
        .client()
        .query(
            "SELECT alert_id, http_status, content_type, response_length, excerpt, truncated \
             FROM alert_responses WHERE sensor_id = ? ORDER BY alert_id",
        )
        .bind(SENSOR)
        .fetch_all()
        .await
        .unwrap();
    assert_eq!(
        responses.iter().map(|row| row.alert_id).collect::<Vec<_>>(),
        vec![5001, 5002, 5003, 5004, 5005, 5006, 5007, 5012]
    );
    let response_by_id = |id: u64| responses.iter().find(|row| row.alert_id == id).unwrap();
    assert_eq!(response_by_id(5001).http_status, 200);
    assert_eq!(response_by_id(5001).content_type, "text/plain");
    assert!(response_by_id(5001).excerpt.contains("root:$6$"));
    assert_eq!(response_by_id(5001).truncated, 0);
    assert_eq!(response_by_id(5002).http_status, 404);
    assert_eq!(response_by_id(5002).content_type, "text/html");
    assert!(response_by_id(5002).excerpt.contains("404 not found"));
    assert_eq!(response_by_id(5003).http_status, 200);
    assert!(response_by_id(5004).excerpt.contains("Hello, world!"));
    assert!(response_by_id(5006).excerpt.contains("200 OK"));
    assert!(response_by_id(5006).response_length < 128);

    // Repeat scan is a no-op (existing response ids are skipped; an existing
    // hit is not re-inserted, including the request-only hit with no response).
    let again = compromise::run_round(&store, SENSOR, ring_dir, now + ChronoDuration::seconds(1))
        .await
        .unwrap();
    assert_eq!(again.inserted, 0, "repeat scan must not insert hits");
    assert_eq!(again.responses, 0, "repeat scan must not insert responses");
    let hit_rows_after: u64 = store
        .client()
        .query("SELECT count() FROM compromised_alerts WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(hit_rows_after, 5);
    let response_rows_after: u64 = store
        .client()
        .query("SELECT count() FROM alert_responses WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(response_rows_after, 8);

    // Simulate a round where the hit write succeeded but alert_responses did
    // not: the next round must fill only the missing response row and keep the
    // existing hit without re-inserting it.
    store
        .client()
        .query(
            "ALTER TABLE alert_responses DELETE WHERE sensor_id = ? AND alert_id = ? \
             SETTINGS mutations_sync = 1",
        )
        .bind(SENSOR)
        .bind(5001_u64)
        .execute()
        .await
        .unwrap();
    let repaired =
        compromise::run_round(&store, SENSOR, ring_dir, now + ChronoDuration::seconds(2))
            .await
            .unwrap();
    assert_eq!(repaired.inserted, 0, "existing hit must not be re-inserted");
    assert_eq!(repaired.responses, 1, "missing response row must be filled");
    let hit_rows_repaired: u64 = store
        .client()
        .query("SELECT count() FROM compromised_alerts WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(hit_rows_repaired, 5);
    let response_rows_repaired: u64 = store
        .client()
        .query("SELECT count() FROM alert_responses WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(response_rows_repaired, 8);
    let restored_response: ResponseProbe = store
        .client()
        .query(
            "SELECT alert_id, http_status, content_type, response_length, excerpt, truncated \
             FROM alert_responses WHERE sensor_id = ? AND alert_id = ? \
             ORDER BY detected_at DESC LIMIT 1",
        )
        .bind(SENSOR)
        .bind(5001_u64)
        .fetch_one()
        .await
        .unwrap();
    assert!(restored_response.excerpt.contains("root:$6$"));

    let window = format!("from={}&to={}", secs(from), secs(to));

    // Overview: 5 unique compromised assets (web, app, files, site, db).
    let (_, overview) = get_json(&app, &viewer, "/api/v1/overview?window=24h").await;
    assert_eq!(overview["alerts"]["compromised_hosts"], 5, "{overview}");

    // Dashboard unfiltered and filtered counts.
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(
        dashboard["workbench"]["compromised_hosts"], 5,
        "{dashboard}"
    );
    let (_, severity_one) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&severity=1"),
    )
    .await;
    assert_eq!(
        severity_one["workbench"]["compromised_hosts"], 1,
        "severity=1 keeps only 5001 (web): {severity_one}"
    );
    let (_, severity_two) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&severity=2"),
    )
    .await;
    assert_eq!(
        severity_two["workbench"]["compromised_hosts"], 3,
        "severity=2 keeps 5005 (app), 5006 (files) and 5010 (site): {severity_two}"
    );
    let (_, mining) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&event_type=mining"),
    )
    .await;
    assert_eq!(
        mining["workbench"]["compromised_hosts"], 1,
        "mining keeps 5005 (app): {mining}"
    );
    let (_, scan_probe) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&event_type=scan_probe"),
    )
    .await;
    assert_eq!(
        scan_probe["workbench"]["compromised_hosts"], 3,
        "scan_probe keeps 5001 (web), 5006 (files) and 5010 (site): {scan_probe}"
    );
    let (_, anomaly) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&event_type=protocol_anomaly"),
    )
    .await;
    assert_eq!(
        anomaly["workbench"]["compromised_hosts"], 0,
        "flow_id=0 alert is never compromised: {anomaly}"
    );
    let (_, db_asset) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&asset=db"),
    )
    .await;
    assert_eq!(
        db_asset["workbench"]["compromised_hosts"], 1,
        "db fallback hit counts: {db_asset}"
    );

    // Groups: only groups with a compromised (non-false-positive) alert.
    let group_keys = [
        (
            group_key("45.194.92.200", "103.238.187.8", 80, "TCP"),
            true,
            "5001 hit",
        ),
        (
            group_key("45.194.92.201", "103.238.187.9", 80, "TCP"),
            false,
            "5002 404",
        ),
        (
            group_key("203.0.113.5", "10.0.0.10", 443, "TCP"),
            false,
            "5003 normal 200",
        ),
        (
            group_key("203.0.113.6", "10.0.0.11", 80, "TCP"),
            false,
            "5004 external request shadow",
        ),
        (
            group_key("10.0.0.5", "198.51.100.9", 80, "TCP"),
            true,
            "5005 outbound response hit",
        ),
        (
            group_key("10.0.0.6", "198.51.100.10", 80, "TCP"),
            true,
            "5006 outbound request hit",
        ),
        (
            group_key("10.0.0.5", "198.51.100.11", 80, "TCP"),
            false,
            "5007 outbound normal",
        ),
        (
            group_key("10.0.0.10", "203.0.113.5", 80, "TCP"),
            true,
            "5010 request-only hit",
        ),
        (
            group_key("203.0.113.6", "10.0.0.13", 80, "TCP"),
            true,
            "5012 flow fallback hit",
        ),
    ];
    let (_, groups) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    for (key, expected, label) in &group_keys {
        let item = find_group(&groups, key);
        assert_eq!(item["host_compromised"], *expected, "group {label}: {item}");
    }

    // Detail fields for every fixture alert.
    for (alert_id, expected) in [
        (5001, true),
        (5002, false),
        (5003, false),
        (5004, false),
        (5005, true),
        (5006, true),
        (5007, false),
        (5010, true),
        (5012, true),
        (5011, false),
        (5014, false),
        (5015, false),
    ] {
        let (_, detail) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/alerts/{alert_id}?{window}"),
        )
        .await;
        assert_eq!(
            detail["host_compromised"], expected,
            "alert {alert_id}: {detail}"
        );
    }

    // Alert list carries the same flags.
    let find_list_item = |list: &serde_json::Value, alert_id: &str| -> serde_json::Value {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("alert {alert_id} missing from {list}"))
            .clone()
    };
    let (_, list) = get_json(&app, &viewer, &format!("/api/v1/alerts?{window}")).await;
    let list_items = list["items"].as_array().unwrap();
    assert_eq!(list_items.len(), 15);
    for item in list_items {
        let alert_id = item["alert_id"].as_str().unwrap();
        let expected = matches!(alert_id, "5001" | "5005" | "5006" | "5010" | "5012");
        assert_eq!(
            item["host_compromised"], expected,
            "list item {alert_id}: {item}"
        );
    }

    // host_compromised=true pushes the predicate down: paged list only has the
    // five hits, follows the keyset cursor without duplicates, and is the
    // exact complement of the unfiltered rows.
    let mut paged_ids: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut uri = format!("/api/v1/alerts?{window}&host_compromised=true&limit=2");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let (_, page) = get_json(&app, &viewer, &uri).await;
        let items = page["items"].as_array().unwrap();
        assert!(items.len() <= 2, "page size honoured: {page}");
        for item in items {
            assert_eq!(item["host_compromised"], true, "filtered item: {item}");
            paged_ids.push(item["alert_id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 3, "5 rows at limit=2 need three pages");
    assert_eq!(paged_ids.len(), 5, "paged filter rows: {paged_ids:?}");
    let paged_set: std::collections::BTreeSet<&str> =
        paged_ids.iter().map(String::as_str).collect();
    assert_eq!(
        paged_set,
        ["5001", "5005", "5006", "5010", "5012"]
            .into_iter()
            .collect(),
        "filtered list ids: {paged_ids:?}"
    );
    // The unfiltered 15-row fixture and the filtered 5-row set are exact
    // complements: disjoint, union covers every seeded alert.
    let all_list_ids: std::collections::BTreeSet<&str> = list_items
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    let non_hit_ids: std::collections::BTreeSet<&str> = list_items
        .iter()
        .filter(|item| item["host_compromised"] != true)
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(all_list_ids.len(), 15);
    assert_eq!(non_hit_ids.len(), 10);
    assert!(
        paged_set.is_disjoint(&non_hit_ids),
        "filtered and non-hit rows must be disjoint"
    );
    assert_eq!(
        paged_set
            .union(&non_hit_ids)
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        all_list_ids,
        "filtered + non-hit must cover all 15 unfiltered rows"
    );
    let (_, filtered_all) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&host_compromised=true"),
    )
    .await;
    assert_eq!(filtered_all["items"].as_array().unwrap().len(), 5);

    // host_compromised=false does not filter; omitted from/to keeps the
    // TTL-bounded compromised rows (same five hits).
    let (_, explicitly_off) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&host_compromised=false"),
    )
    .await;
    let mut off_ids: Vec<&str> = explicitly_off["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    let mut base_ids: Vec<&str> = list_items
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    off_ids.sort_unstable();
    base_ids.sort_unstable();
    assert_eq!(
        off_ids, base_ids,
        "host_compromised=false must equal the unfiltered list"
    );
    assert_eq!(off_ids.len(), 15);
    let (_, no_window) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts?host_compromised=true&limit=100",
    )
    .await;
    assert_eq!(
        no_window["items"].as_array().unwrap().len(),
        5,
        "omitted from/to keeps all compromised rows: {no_window}"
    );

    // Boundary semantics on the compromised judgement ts: `from` is inclusive
    // and `to` is exclusive (c.ts == to drops the alert).
    let (_, detail_5001) = get_json(&app, &viewer, &format!("/api/v1/alerts/5001?{window}")).await;
    let (_, detail_5005) = get_json(&app, &viewer, &format!("/api/v1/alerts/5005?{window}")).await;
    let boundary_uri = format!(
        "/api/v1/alerts?from={}&to={}&host_compromised=true",
        detail_5001["ts"].as_str().unwrap(),
        detail_5005["ts"].as_str().unwrap()
    );
    let (_, boundary) = get_json(&app, &viewer, &boundary_uri).await;
    let boundary_ids: Vec<&str> = boundary["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        boundary_ids,
        vec!["5001"],
        "from inclusive keeps 5001, to exclusive drops 5005: {boundary}"
    );

    // Timeseries applies the same filter (sum of bucket counts = 5).
    let (_, filtered_series) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/timeseries?{window}&host_compromised=true"),
    )
    .await;
    let series_total: u64 = filtered_series["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["count"].as_u64().unwrap())
        .sum();
    assert_eq!(
        series_total, 5,
        "timeseries filter total: {filtered_series}"
    );

    // Groups filter: every returned group has a compromised member and the
    // filtered group-key set matches the host_compromised groups unfiltered.
    let (_, base_groups) =
        get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    let unfiltered_groups = base_groups["items"].as_array().unwrap();
    let web_group_key = group_key("45.194.92.200", "103.238.187.8", 80, "TCP");
    let expected_group_ids: std::collections::BTreeSet<String> = unfiltered_groups
        .iter()
        .filter(|item| item["host_compromised"] == true)
        .map(group_key_json)
        .collect();
    assert!(!expected_group_ids.is_empty());
    assert!(
        expected_group_ids.contains(&web_group_key),
        "group_key_json must produce the same bare key as group_key: {expected_group_ids:?}"
    );
    let (_, filtered_groups) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{window}&host_compromised=true"),
    )
    .await;
    let filtered_items = filtered_groups["items"].as_array().unwrap();
    assert!(!filtered_items.is_empty());
    let mut filtered_ids = std::collections::BTreeSet::new();
    for item in filtered_items {
        assert_eq!(item["host_compromised"], true, "filtered group: {item}");
        filtered_ids.insert(group_key_json(item));
    }
    assert_eq!(
        filtered_ids, expected_group_ids,
        "filtered groups must equal unfiltered host_compromised groups"
    );
    assert_eq!(
        filtered_groups["total_groups"].as_u64().unwrap() as usize,
        filtered_ids.len(),
        "total_groups must count filtered groups: {filtered_groups}"
    );

    // Group events respect the filter: a hit group has events, a non-hit group
    // has none.
    let hit_group_query = format!(
        "sensor_id=sensor-a&src_ip=45.194.92.200&dst_ip=103.238.187.8&dst_port=80&proto=TCP&{window}&host_compromised=true"
    );
    let (_, hit_events) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups/events?{hit_group_query}"),
    )
    .await;
    assert_eq!(
        hit_events["total_events"], 1,
        "hit group events: {hit_events}"
    );
    assert_eq!(hit_events["items"].as_array().unwrap().len(), 1);
    let miss_group_query = format!(
        "sensor_id=sensor-a&src_ip=45.194.92.201&dst_ip=103.238.187.9&dst_port=80&proto=TCP&{window}&host_compromised=true"
    );
    let (_, miss_events) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups/events?{miss_group_query}"),
    )
    .await;
    assert_eq!(
        miss_events["total_events"], 0,
        "non-hit group events: {miss_events}"
    );
    assert!(miss_events["items"].as_array().unwrap().is_empty());

    // Related and export propagate the same flags, including non-hit rows.
    let (_, related) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/5005/related?{window}"),
    )
    .await;
    assert_eq!(related["base"]["host_compromised"], true, "{related}");
    let related_same_src = related["same_src"].as_array().unwrap();
    let related_g = related_same_src
        .iter()
        .find(|item| item["alert_id"] == "5007")
        .unwrap_or_else(|| panic!("alert 5007 missing from related same_src: {related}"));
    assert_eq!(
        related_g["host_compromised"], false,
        "related non-hit row must stay false: {related}"
    );
    let (_, export) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/5005/export?{window}"),
    )
    .await;
    assert_eq!(export["alert"]["host_compromised"], true, "{export}");
    let export_related_g = export["related"]["same_src"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["alert_id"] == "5007")
        .unwrap_or_else(|| panic!("alert 5007 missing from export related same_src: {export}"));
    assert_eq!(export_related_g["host_compromised"], false, "{export}");

    // Payload endpoint exposes the persisted response excerpt.
    let (_, payload_a) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/5001/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload_a["has_payload"], false, "{payload_a}");
    assert_eq!(payload_a["has_response"], true, "{payload_a}");
    assert_eq!(payload_a["response_status"], 200, "{payload_a}");
    assert_eq!(
        payload_a["response_content_type"], "text/plain",
        "{payload_a}"
    );
    let printable_a = payload_a["response_printable"].as_str().unwrap();
    assert!(printable_a.contains("root:$6$"), "{printable_a}");
    assert!(payload_a["response_length"].as_u64().unwrap() > 0);
    assert_eq!(payload_a["response_truncated"], false, "{payload_a}");

    let (_, payload_b) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/5002/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload_b["has_response"], true, "{payload_b}");
    assert_eq!(payload_b["response_status"], 404, "{payload_b}");
    assert!(
        payload_b["response_printable"]
            .as_str()
            .unwrap()
            .contains("404 not found")
    );

    let (_, payload_pending) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/5010/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload_pending["has_response"], false, "{payload_pending}");
    assert!(
        payload_pending["response_status"].is_null(),
        "{payload_pending}"
    );
    assert!(
        payload_pending["response_printable"].is_null(),
        "{payload_pending}"
    );
    assert!(
        payload_pending["response_length"].is_null(),
        "{payload_pending}"
    );
    assert_eq!(
        payload_pending["response_truncated"], false,
        "{payload_pending}"
    );

    // Persisted judgement survives deleting the flows rows (14-day expiry).
    store
        .client()
        .query(
            "ALTER TABLE flows DELETE WHERE sensor_id = ? AND flow_id = ? \
             SETTINGS mutations_sync = 1",
        )
        .bind(SENSOR)
        .bind(77_u64)
        .execute()
        .await
        .unwrap();
    let (_, detail) = get_json(&app, &viewer, &format!("/api/v1/alerts/5001?{window}")).await;
    assert_eq!(
        detail["host_compromised"], true,
        "persisted hit must survive flow deletion: {detail}"
    );
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(dashboard["workbench"]["compromised_hosts"], 5);

    // Mark 5001 false_positive: it drops out of counts, marks and groups.
    sqlx::query(
        "INSERT INTO alert_state (id, alert_id, status) VALUES ('state-5001', '5001', 'false_positive')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    let (_, detail) = get_json(&app, &viewer, &format!("/api/v1/alerts/5001?{window}")).await;
    assert_eq!(
        detail["host_compromised"], false,
        "false_positive alert must not be marked: {detail}"
    );
    let (_, groups) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    assert_eq!(
        find_group(
            &groups,
            &group_key("45.194.92.200", "103.238.187.8", 80, "TCP")
        )["host_compromised"],
        false
    );
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(
        dashboard["workbench"]["compromised_hosts"], 4,
        "false_positive removes web from the count: {dashboard}"
    );
    let (_, severity_one) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&severity=1"),
    )
    .await;
    assert_eq!(severity_one["workbench"]["compromised_hosts"], 0);
    let (_, list) = get_json(&app, &viewer, &format!("/api/v1/alerts?{window}")).await;
    assert_eq!(
        find_list_item(&list, "5001")["host_compromised"],
        false,
        "false-positive alert must not be marked in the list either: {list}"
    );
    let (_, overview) = get_json(&app, &viewer, "/api/v1/overview?window=1h").await;
    assert_eq!(
        overview["alerts"]["compromised_hosts"], 4,
        "overview (fresh 1h preset) must drop the false positive: {overview}"
    );
    let (_, filtered_list) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&host_compromised=true"),
    )
    .await;
    let filtered_ids: Vec<&str> = filtered_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        filtered_ids.len(),
        4,
        "false positive excluded: {filtered_list}"
    );
    assert!(
        !filtered_ids.contains(&"5001"),
        "5001 false positive: {filtered_list}"
    );
    let (_, filtered_groups) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{window}&host_compromised=true"),
    )
    .await;
    let fp_group: std::collections::BTreeSet<String> = filtered_groups["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(group_key_json)
        .collect();
    // The same helper matched this key while 5001 was compromised above; this
    // negative assertion therefore fails if the key disappears or formatting
    // drifts.
    assert!(
        !fp_group.contains(&web_group_key),
        "false-positive group must drop out (key {web_group_key}): {filtered_groups}"
    );
    let (_, fp_events) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups/events?{hit_group_query}"),
    )
    .await;
    assert_eq!(
        fp_events["total_events"], 0,
        "false-positive group events: {fp_events}"
    );

    // Restore to acknowledged: everything comes back.
    sqlx::query("UPDATE alert_state SET status = 'acknowledged' WHERE alert_id = '5001'")
        .execute(sqlite.pool())
        .await
        .unwrap();
    let (_, detail) = get_json(&app, &viewer, &format!("/api/v1/alerts/5001?{window}")).await;
    assert_eq!(detail["host_compromised"], true, "{detail}");
    let (_, groups) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    assert_eq!(
        find_group(
            &groups,
            &group_key("45.194.92.200", "103.238.187.8", 80, "TCP")
        )["host_compromised"],
        true
    );
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(dashboard["workbench"]["compromised_hosts"], 5);
    let (_, list) = get_json(&app, &viewer, &format!("/api/v1/alerts?{window}")).await;
    assert_eq!(find_list_item(&list, "5001")["host_compromised"], true);
    let (_, overview) = get_json(&app, &viewer, "/api/v1/overview?window=7d").await;
    assert_eq!(
        overview["alerts"]["compromised_hosts"], 5,
        "restored alert restores the count: {overview}"
    );

    // Optional dashboard filter check: the shared parser applies it to the
    // dashboard aggregates too.
    let (_, filtered_dashboard) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&host_compromised=true"),
    )
    .await;
    assert_eq!(
        filtered_dashboard["workbench"]["total_alerts"], 5,
        "{filtered_dashboard}"
    );
    assert_eq!(filtered_dashboard["workbench"]["compromised_hosts"], 5);

    // Group-state scope uses the same filter: add a non-compromised alert into
    // the compromised 5001 group and update with scope.host_compromised=true.
    // Only the hit member (5001) changes; the non-hit member (5016) keeps no
    // alert_state row.
    let non_hit = alert_row(
        now - ChronoDuration::seconds(30),
        5016,
        91,
        ext,
        asset_a,
        51099,
        80,
        "scan_probe",
        2,
        "",
        "web",
        "{}".to_owned(),
    );
    insert_alerts(&store, &[non_hit]).await;
    let (_, mixed_unfiltered) =
        get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    assert_eq!(
        find_group(&mixed_unfiltered, &web_group_key)["alert_count"],
        4,
        "mixed group has 5001 hit plus non-hit members 5008/5014/5016: {mixed_unfiltered}"
    );
    let (_, mixed_filtered) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{window}&host_compromised=true"),
    )
    .await;
    assert_eq!(
        find_group(&mixed_filtered, &web_group_key)["alert_count"],
        1,
        "filtered group only aggregates the hit member: {mixed_filtered}"
    );
    let state_body = serde_json::json!({
        "groups": [{
            "sensor_id": "sensor-a",
            "src_ip": "45.194.92.200",
            "dst_ip": "103.238.187.8",
            "dst_port": 80,
            "proto": "TCP"
        }],
        "scope": {
            "from": secs(from),
            "to": secs(to),
            "host_compromised": true
        },
        "status": "closed"
    });
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request("POST", "/api/v1/alerts/groups/state", state_body),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let state_response = body_json(response).await;
    assert_eq!(
        state_response["updated"], 1,
        "only the compromised member is updated: {state_response}"
    );
    let status_5001: Option<String> =
        sqlx::query_scalar("SELECT status FROM alert_state WHERE alert_id = '5001'")
            .fetch_optional(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(status_5001.as_deref(), Some("closed"));
    let status_5016: Option<String> =
        sqlx::query_scalar("SELECT status FROM alert_state WHERE alert_id = '5016'")
            .fetch_optional(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(status_5016, None, "non-hit member must not be updated");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn response_excerpt_sanitization_truncation_and_non_http() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_excerpt");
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

    let (app, _sqlite, store) = build_app(clickhouse.clone()).await;
    let viewer = login(&app, "viewer1").await;
    let now = Utc::now();
    let ring = TempDir::new("excerpt-ring");
    let ring_dir = ring.path();
    let ext = [203, 0, 113, 20];
    let asset = [10, 0, 0, 20];

    // 6001: huge HTTP 200 body with secrets that must be redacted in the
    // excerpt, and > 8 KiB so the excerpt is truncated.
    let padding = "A".repeat(10_000);
    let body = format!(
        "Authorization: Bearer supersecret\r\npassword=topsecretpass\r\n{SHADOW_LINE}\r\n{padding}\r\n"
    );
    let huge = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let path1 = ring_dir.join("sentinel-alert-1-6001.pcap");
    let raw1 = write_flow_pcap(
        &path1,
        (ext, 45001),
        (asset, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[huge.as_bytes()],
    );

    // 6002: non-HTTP response containing a command-execution echo.
    let path2 = ring_dir.join("sentinel-alert-1-6002.pcap");
    let raw2 = write_flow_pcap(
        &path2,
        (ext, 45002),
        (asset, 4444),
        b"id\n",
        &[b"uid=0(root) gid=0(root) groups=0(root)\n"],
    );

    // 6003: HTTP 500 with high-risk content must not mark compromised (status
    // not 2xx).
    let internal_error = format!(
        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        SHADOW_LINE.len(),
        SHADOW_LINE
    );
    let path3 = ring_dir.join("sentinel-alert-1-6003.pcap");
    let raw3 = write_flow_pcap(
        &path3,
        (ext, 45003),
        (asset, 80),
        b"GET /error HTTP/1.1\r\n\r\n",
        &[internal_error.as_bytes()],
    );

    // 6004: HTTP payload with an unparseable status line: no response hit and
    // http_status = 0.
    let bad_status = format!("HTTP/1.1 BAD\r\nContent-Type: text/plain\r\n\r\n{SHADOW_LINE}");
    let path4 = ring_dir.join("sentinel-alert-1-6004.pcap");
    let raw4 = write_flow_pcap(
        &path4,
        (ext, 45004),
        (asset, 80),
        b"GET / HTTP/1.1\r\n\r\n",
        &[bad_status.as_bytes()],
    );

    let missing = ring_dir.join("sentinel-alert-1-6005-missing.pcap");
    let alerts = vec![
        alert_row(
            now - ChronoDuration::minutes(5),
            6001,
            101,
            ext,
            asset,
            45001,
            80,
            "scan_probe",
            1,
            "",
            "leak",
            raw_with_flow(&raw1, &ip_string(ext), 45001, &ip_string(asset), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(4),
            6002,
            102,
            ext,
            asset,
            45002,
            4444,
            "scan_probe",
            1,
            "",
            "shell",
            raw_with_flow(&raw2, &ip_string(ext), 45002, &ip_string(asset), 4444),
        ),
        alert_row(
            now - ChronoDuration::minutes(3),
            6003,
            103,
            ext,
            asset,
            45003,
            80,
            "scan_probe",
            2,
            "",
            "err",
            raw_with_flow(&raw3, &ip_string(ext), 45003, &ip_string(asset), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(2),
            6004,
            104,
            ext,
            asset,
            45004,
            80,
            "scan_probe",
            2,
            "",
            "bad",
            raw_with_flow(&raw4, &ip_string(ext), 45004, &ip_string(asset), 80),
        ),
        alert_row(
            now - ChronoDuration::minutes(1),
            6005,
            105,
            ext,
            asset,
            45005,
            80,
            "scan_probe",
            2,
            "",
            "noresp",
            raw_with_flow(
                &missing.to_string_lossy(),
                &ip_string(ext),
                45005,
                &ip_string(asset),
                80,
            ),
        ),
    ];
    insert_alerts(&store, &alerts).await;

    let outcome = compromise::run_round(&store, SENSOR, ring_dir, now)
        .await
        .unwrap();
    assert_eq!(outcome.inserted, 2, "6001 and 6002 hit");
    assert_eq!(outcome.responses, 4, "four alerts yielded a response");

    let responses: Vec<ResponseProbe> = store
        .client()
        .query(
            "SELECT alert_id, http_status, content_type, response_length, excerpt, truncated \
             FROM alert_responses WHERE sensor_id = ? ORDER BY alert_id",
        )
        .bind(SENSOR)
        .fetch_all()
        .await
        .unwrap();
    assert_eq!(
        responses.iter().map(|row| row.alert_id).collect::<Vec<_>>(),
        vec![6001, 6002, 6003, 6004]
    );
    let by_id = |id: u64| responses.iter().find(|row| row.alert_id == id).unwrap();
    let huge_row = by_id(6001);
    assert_eq!(huge_row.http_status, 200);
    assert_eq!(huge_row.content_type, "text/plain");
    assert!(huge_row.response_length > 8 * 1024);
    assert_eq!(huge_row.truncated, 1);
    assert!(huge_row.excerpt.len() <= 8 * 1024);
    assert!(huge_row.excerpt.is_char_boundary(huge_row.excerpt.len()));
    assert!(!huge_row.excerpt.contains("supersecret"));
    assert!(!huge_row.excerpt.contains("topsecretpass"));
    assert!(huge_row.excerpt.contains("[REDACTED]"));
    assert!(huge_row.excerpt.contains("root:$6$"));

    let non_http = by_id(6002);
    assert_eq!(non_http.http_status, 0);
    assert_eq!(non_http.content_type, "");
    assert!(non_http.excerpt.contains("uid=0(root)"));
    assert_eq!(by_id(6003).http_status, 500);
    assert_eq!(by_id(6004).http_status, 0);
    assert!(by_id(6004).excerpt.contains("HTTP/1.1 BAD"));

    // Confirm the compromised rows for 6001/6002 without needing to decode
    // the generic query above.
    let hits: Vec<HitProbe> = store
        .client()
        .query(
            "SELECT alert_id, flow_state, evidence, evidence_snippet \
             FROM compromised_alerts WHERE sensor_id = ? ORDER BY alert_id",
        )
        .bind(SENSOR)
        .fetch_all()
        .await
        .unwrap();
    assert_eq!(
        hits.iter().map(|row| row.alert_id).collect::<Vec<_>>(),
        vec![6001, 6002]
    );
    assert_eq!(hits[0].evidence, "shadow_hash,response,200");
    assert_eq!(hits[1].evidence, "id_root,response,-");

    let (_, payload1) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/6001/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload1["has_response"], true, "{payload1}");
    assert_eq!(payload1["response_status"], 200, "{payload1}");
    assert_eq!(payload1["response_truncated"], true, "{payload1}");
    let printable = payload1["response_printable"].as_str().unwrap();
    assert!(printable.len() <= 8 * 1024);
    assert!(!printable.contains("supersecret"));
    assert!(!printable.contains("topsecretpass"));
    assert!(printable.contains("[REDACTED]"));

    let (_, payload2) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/6002/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload2["has_response"], true, "{payload2}");
    assert!(payload2["response_status"].is_null(), "{payload2}");
    assert!(payload2["response_content_type"].is_null(), "{payload2}");
    assert!(
        payload2["response_printable"]
            .as_str()
            .unwrap()
            .contains("uid=0(root)")
    );

    let (_, payload5) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/6005/payload?sensor_id=sensor-a",
    )
    .await;
    assert_eq!(payload5["has_response"], false, "{payload5}");
    assert_eq!(payload5["response_truncated"], false, "{payload5}");
    assert!(payload5["response_length"].is_null(), "{payload5}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn startup_catchup_processes_existing_ring_files_for_old_alerts() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_catchup");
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

    let (app, _sqlite, store) = build_app(clickhouse.clone()).await;
    let viewer = login(&app, "viewer1").await;
    let now = Utc::now();
    let old_ts = now - ChronoDuration::days(3);
    let ring = TempDir::new("catchup-ring");
    let ring_dir = ring.path();
    let ext = [203, 0, 113, 30];
    let asset = [10, 0, 0, 30];
    let shadow_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        SHADOW_LINE.len() + 1,
        SHADOW_LINE
    );
    let path = ring_dir.join("sentinel-alert-6-1798510902.pcap");
    let capture_file = write_flow_pcap(
        &path,
        (ext, 51088),
        (asset, 80),
        b"GET /old HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    insert_alerts(
        &store,
        &[alert_row(
            old_ts,
            7001,
            201,
            ext,
            asset,
            51088,
            80,
            "scan_probe",
            1,
            "",
            "old-web",
            raw_with_flow(&capture_file, &ip_string(ext), 51088, &ip_string(asset), 80),
        )],
    )
    .await;

    // The rolling round only covers the last 15 minutes, so it sees nothing.
    let rolling = compromise::run_round(&store, SENSOR, ring_dir, now)
        .await
        .unwrap();
    assert_eq!(rolling.inserted, 0);
    assert_eq!(rolling.responses, 0);

    let catchup = compromise::run_startup_catchup(&store, SENSOR, ring_dir)
        .await
        .unwrap();
    assert_eq!(catchup.inserted, 1);
    assert_eq!(catchup.responses, 1);

    let repeated = compromise::run_startup_catchup(&store, SENSOR, ring_dir)
        .await
        .unwrap();
    assert_eq!(repeated.inserted, 0);
    assert_eq!(repeated.responses, 0);

    let detail_uri = format!(
        "/api/v1/alerts/7001?from={}&to={}",
        secs(old_ts - ChronoDuration::hours(1)),
        secs(old_ts + ChronoDuration::hours(1))
    );
    let (_, detail) = get_json(&app, &viewer, &detail_uri).await;
    assert_eq!(
        detail["host_compromised"], true,
        "old alert caught up from existing ring file: {detail}"
    );
    let (_, payload) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/alerts/7001/payload?sensor_id=sensor-a&from={}&to={}",
            secs(old_ts - ChronoDuration::hours(1)),
            secs(old_ts + ChronoDuration::hours(1))
        ),
    )
    .await;
    assert_eq!(payload["has_response"], true, "{payload}");
    assert_eq!(payload["response_status"], 200, "{payload}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn startup_catchup_pages_past_page_limit_and_isolates_bad_files() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_catchup_pages");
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

    let now = Utc::now();
    let old_ts = now - ChronoDuration::days(5);
    let ring = TempDir::new("catchup-pages");
    let ring_dir = ring.path();
    let ext = [203, 0, 113, 40];
    let asset = [10, 0, 0, 40];
    let shadow_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        SHADOW_LINE.len() + 1,
        SHADOW_LINE
    );
    let good_path = ring_dir.join("zz-good.pcap");
    let capture_file = write_flow_pcap(
        &good_path,
        (ext, 52000),
        (asset, 80),
        b"GET /old HTTP/1.1\r\n\r\n",
        &[shadow_response.as_bytes()],
    );
    let bad_path = ring_dir.join("aa-bad.pcap");
    std::fs::write(&bad_path, b"not a classic pcap").unwrap();
    let bad_capture = bad_path.to_string_lossy().into_owned();

    let page_alerts = compromise::CATCHUP_PAGE_LIMIT + 1;
    let mut alerts = Vec::with_capacity(page_alerts + 4);
    for index in 0..page_alerts {
        let alert_id = 100_000 + index as u64;
        let ts = old_ts + ChronoDuration::seconds(index as i64);
        alerts.push(alert_row(
            ts,
            alert_id,
            900 + index as u64 % 7,
            ext,
            asset,
            52000,
            80,
            "scan_probe",
            1,
            "",
            "paged",
            raw_with_flow(&capture_file, &ip_string(ext), 52000, &ip_string(asset), 80),
        ));
    }
    // An alert pointing at a corrupt ring file must be skipped without
    // aborting the remaining ring files.
    alerts.push(alert_row(
        old_ts,
        99_999,
        1,
        ext,
        asset,
        52001,
        80,
        "scan_probe",
        1,
        "",
        "badpcap",
        raw_with_flow(&bad_capture, &ip_string(ext), 52001, &ip_string(asset), 80),
    ));
    // Empty/malformed raw rows: ClickHouse 26.8 returns an empty string from
    // JSONExtractString for invalid JSON, so they are excluded, not an error.
    let invalid_ts = now - ChronoDuration::minutes(5);
    for (offset, invalid_raw) in ["", "not json", "{\"capture_file\":"]
        .into_iter()
        .enumerate()
    {
        alerts.push(alert_row(
            invalid_ts,
            99_990 + offset as u64,
            10 + offset as u64,
            ext,
            asset,
            52002 + offset as u16,
            80,
            "scan_probe",
            1,
            "",
            "badraw",
            invalid_raw.to_owned(),
        ));
    }
    insert_alerts(&store, &alerts).await;

    let rolling = compromise::run_round(&store, SENSOR, ring_dir, now)
        .await
        .unwrap();
    assert_eq!(rolling.inserted, 0);
    assert_eq!(rolling.responses, 0);

    let catchup = compromise::run_startup_catchup(&store, SENSOR, ring_dir)
        .await
        .unwrap();
    assert_eq!(catchup.inserted, page_alerts, "all paged alerts hit");
    assert_eq!(
        catchup.responses, page_alerts,
        "all paged alerts got a response row"
    );
    assert!(catchup.skipped >= 1, "corrupt pcap alert was skipped");

    let hit_count: u64 = store
        .client()
        .query("SELECT count() FROM compromised_alerts WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(hit_count, u64::try_from(page_alerts).unwrap());
    let response_count: u64 = store
        .client()
        .query("SELECT count() FROM alert_responses WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(response_count, u64::try_from(page_alerts).unwrap());
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn failed_round_and_supervisor_exit_cleanly() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_missing");
    let clickhouse = clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap());
    let ring = TempDir::new("missing-ring");
    let ring_dir = ring.path();

    let result = compromise::run_round(&store, SENSOR, ring_dir, Utc::now()).await;
    assert!(
        result.is_err(),
        "missing table/database must fail the round"
    );

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut handle = tokio::spawn(compromise::supervise(
        Arc::clone(&store),
        SENSOR.to_owned(),
        ring_dir.to_path_buf(),
        stop_rx,
    ));
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    stop_tx.send(true).unwrap();
    let finished = tokio::time::timeout(StdDuration::from_secs(5), &mut handle).await;
    match finished {
        Ok(joined) => assert!(joined.is_ok(), "supervisor panicked: {joined:?}"),
        Err(_) => {
            handle.abort();
            panic!("supervisor did not stop after the stop signal");
        }
    }

    // Once the database is migrated, the next round succeeds and is a no-op.
    store.migrate().await.unwrap();
    let recovered = compromise::run_round(&store, SENSOR, ring_dir, Utc::now())
        .await
        .unwrap();
    assert_eq!(recovered.inserted, 0);
    assert_eq!(recovered.responses, 0);
}
