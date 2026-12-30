//! Live filter and keyset-pagination checks for `/api/v1/flows` and
//! `/api/v1/events/{event_type}`.
//!
//! The test is ignored by default and uses its own ClickHouse database
//! (`sentinel_ly_flows_test`, dropped by the guard) so it never touches the
//! production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test flows_filters -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{DnsRow, FlowRow, HttpRow, TlsRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const TEST_DATABASE: &str = "sentinel_ly_flows_test";
const BIG_FLOW_ID: u64 = 1_234_567_890_123_456_789;

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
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

fn ipv4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn ipv6() -> [u8; 16] {
    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

fn ipv6_dst() -> [u8; 16] {
    [
        0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
    ]
}

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    flow_id: u64,
    src_ip: [u8; 16],
    src_port: u16,
    dest_ip: [u8; 16],
    dest_port: u16,
    proto: &str,
    app_proto: &str,
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip,
        src_port,
        dest_ip,
        dest_port,
        proto: proto.to_owned(),
        app_proto: app_proto.to_owned(),
        flow_state: "closed".to_owned(),
        bytes_toserver: 100,
        bytes_toclient: 200,
        packets_toserver: 2,
        packets_toclient: 3,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

struct AddressPart {
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    src_ip: [u8; 16],
    src_port: u16,
    dest_ip: [u8; 16],
    dest_port: u16,
    proto: String,
    app_proto: String,
}

#[allow(clippy::too_many_arguments)]
fn address_part(
    ts: DateTime<Utc>,
    sensor_id: &str,
    flow_id: u64,
    src_ip: [u8; 16],
    src_port: u16,
    dest_ip: [u8; 16],
    dest_port: u16,
    proto: &str,
    app_proto: &str,
) -> AddressPart {
    AddressPart {
        ts,
        sensor_id: sensor_id.to_owned(),
        flow_id,
        src_ip,
        src_port,
        dest_ip,
        dest_port,
        proto: proto.to_owned(),
        app_proto: app_proto.to_owned(),
    }
}

fn dns_row(base: AddressPart, query: &str) -> DnsRow {
    DnsRow {
        ts: base.ts,
        sensor_id: base.sensor_id,
        flow_id: base.flow_id,
        community_id: "1:test".to_owned(),
        src_ip: base.src_ip,
        src_port: base.src_port,
        dest_ip: base.dest_ip,
        dest_port: base.dest_port,
        proto: base.proto,
        app_proto: base.app_proto,
        tx_id: 1,
        query: query.to_owned(),
        query_type: "A".to_owned(),
        rcode: "NOERROR".to_owned(),
        answers: vec!["93.184.216.34".to_owned()],
        authoritative: 0,
        rtt_ms: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn tls_row(base: AddressPart, sni: &str) -> TlsRow {
    let ts = base.ts;
    TlsRow {
        ts,
        sensor_id: base.sensor_id,
        flow_id: base.flow_id,
        community_id: "1:test".to_owned(),
        src_ip: base.src_ip,
        src_port: base.src_port,
        dest_ip: base.dest_ip,
        dest_port: base.dest_port,
        proto: base.proto,
        app_proto: base.app_proto,
        sni: sni.to_owned(),
        tls_version: "TLS 1.3".to_owned(),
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

fn http_row(base: AddressPart, hostname: &str) -> HttpRow {
    HttpRow {
        ts: base.ts,
        sensor_id: base.sensor_id,
        flow_id: base.flow_id,
        community_id: "1:test".to_owned(),
        src_ip: base.src_ip,
        src_port: base.src_port,
        dest_ip: base.dest_ip,
        dest_port: base.dest_port,
        proto: base.proto,
        app_proto: base.app_proto,
        hostname: hostname.to_owned(),
        url: "/".to_owned(),
        uri: "/".to_owned(),
        method: "GET".to_owned(),
        user_agent: "test-agent".to_owned(),
        status: 200,
        referrer: String::new(),
        http_version: "HTTP/1.1".to_owned(),
        request_body_len: 0,
        response_body_len: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

async fn login(app: &Router) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": "viewer1", "password": PASSWORD }).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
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

async fn get_json(app: &Router, cookie: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn flows_and_events_filters_and_keyset_pagination_work_against_clickhouse() {
    sentinel::logging::init_tracing();
    let clickhouse = clickhouse_config(TEST_DATABASE);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), TEST_DATABASE);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {TEST_DATABASE}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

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
    let mut runtime_config = config();
    runtime_config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(
        runtime_config.clone(),
    ));
    let app = router(AppState {
        auth: AuthState::new(sqlite.clone(), runtime_config.auth.clone()),
        config: Arc::new(runtime_config),
        store: Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let viewer = login(&app).await;

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let ts = from + ChronoDuration::minutes(10);

    let flow_rows = vec![
        flow_row(
            ts,
            "sensor-a",
            BIG_FLOW_ID,
            ipv4_mapped(10, 0, 0, 1),
            12345,
            ipv4_mapped(10, 0, 0, 10),
            443,
            "TCP",
            "tls",
        ),
        flow_row(
            ts + ChronoDuration::minutes(1),
            "sensor-a",
            222,
            ipv4_mapped(10, 0, 0, 2),
            5353,
            ipv4_mapped(10, 0, 0, 20),
            53,
            "UDP",
            "dns",
        ),
        flow_row(
            ts + ChronoDuration::minutes(2),
            "sensor-b",
            333,
            ipv6(),
            40000,
            ipv6_dst(),
            80,
            "TCP",
            "http",
        ),
        flow_row(
            ts + ChronoDuration::minutes(3),
            "sensor-a",
            444,
            ipv4_mapped(10, 0, 0, 4),
            443,
            ipv4_mapped(10, 0, 0, 40),
            8443,
            "TCP",
            "tls",
        ),
    ];
    {
        let mut insert = store.client().insert::<FlowRow>("flows").await.unwrap();
        for row in &flow_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let dns_rows = vec![
        dns_row(
            address_part(
                ts,
                "sensor-a",
                2001,
                ipv4_mapped(10, 0, 0, 1),
                12345,
                ipv4_mapped(10, 0, 0, 10),
                53,
                "UDP",
                "dns",
            ),
            "example.com",
        ),
        dns_row(
            address_part(
                ts + ChronoDuration::minutes(1),
                "sensor-a",
                2002,
                ipv4_mapped(10, 0, 0, 2),
                5353,
                ipv4_mapped(10, 0, 0, 20),
                53,
                "UDP",
                "dns",
            ),
            "other.test",
        ),
    ];
    {
        let mut insert = store.client().insert::<DnsRow>("dns").await.unwrap();
        for row in &dns_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let tls_rows = vec![
        tls_row(
            address_part(
                ts,
                "sensor-a",
                3001,
                ipv4_mapped(10, 0, 0, 1),
                12345,
                ipv4_mapped(10, 0, 0, 10),
                443,
                "TCP",
                "tls",
            ),
            "example.com",
        ),
        tls_row(
            address_part(
                ts + ChronoDuration::minutes(1),
                "sensor-a",
                3002,
                ipv4_mapped(10, 0, 0, 2),
                5353,
                ipv4_mapped(10, 0, 0, 20),
                443,
                "TCP",
                "tls",
            ),
            "other.test",
        ),
    ];
    {
        let mut insert = store.client().insert::<TlsRow>("tls").await.unwrap();
        for row in &tls_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let http_rows = vec![
        http_row(
            address_part(
                ts,
                "sensor-a",
                4001,
                ipv4_mapped(10, 0, 0, 1),
                12345,
                ipv4_mapped(10, 0, 0, 10),
                80,
                "TCP",
                "http",
            ),
            "example.com",
        ),
        http_row(
            address_part(
                ts + ChronoDuration::minutes(1),
                "sensor-a",
                4002,
                ipv4_mapped(10, 0, 0, 2),
                5353,
                ipv4_mapped(10, 0, 0, 20),
                80,
                "TCP",
                "http",
            ),
            "other.test",
        ),
    ];
    {
        let mut insert = store.client().insert::<HttpRow>("http").await.unwrap();
        for row in &http_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let window = format!("from={}&to={}", secs(from), secs(to));

    // --- flows: filters -----------------------------------------------------
    let flow_cases: Vec<(&str, Vec<&str>)> = vec![
        ("", vec!["444", "333", "222", "1234567890123456789"]),
        ("ip=10.0.0.10", vec!["1234567890123456789"]),
        // IPv4-mapped IPv6 input canonicalizes to the stored dotted IPv4.
        ("ip=%3A%3Affff%3A10.0.0.1", vec!["1234567890123456789"]),
        ("ip=2001%3Adb8%3A%3A1", vec!["333"]),
        ("src_ip=10.0.0.1", vec!["1234567890123456789"]),
        ("dst_ip=10.0.0.20", vec!["222"]),
        ("src_port=443", vec!["444"]),
        ("dst_port=443", vec!["1234567890123456789"]),
        ("port=443", vec!["444", "1234567890123456789"]),
        ("port=80", vec!["333"]),
        ("proto=UDP", vec!["222"]),
        ("app_proto=http", vec!["333"]),
        ("sensor_id=sensor-b", vec!["333"]),
        ("flow_id=222", vec!["222"]),
        (
            "ip=10.0.0.1&dst_port=443&proto=TCP",
            vec!["1234567890123456789"],
        ),
        ("proto=TCP%27%20OR%201%3D1%20--", vec![]),
        ("ip=192.0.2.1", vec![]),
    ];
    for (filters, expected) in flow_cases {
        let uri = if filters.is_empty() {
            format!("/api/v1/flows?{window}")
        } else {
            format!("/api/v1/flows?{window}&{filters}")
        };
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let ids: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["flow_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, expected, "{uri}: {body}");
    }

    // --- flows: keyset pagination with filters ------------------------------
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..3 {
        let cursor_part = cursor
            .as_ref()
            .map(|value| format!("&cursor={}", url_encode(value)))
            .unwrap_or_default();
        let uri = format!("/api/v1/flows?{window}&limit=2{cursor_part}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "page {page}: {body}");
        let items = body["items"].as_array().unwrap();
        for item in items {
            seen.push(item["flow_id"].as_str().unwrap().to_owned());
        }
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if page == 0 {
            assert_eq!(items.len(), 2, "{body}");
            assert!(cursor.is_some(), "{body}");
        } else if page == 1 {
            assert_eq!(items.len(), 2, "{body}");
        } else {
            assert!(items.is_empty(), "{body}");
            assert!(cursor.is_none(), "{body}");
        }
    }
    assert_eq!(seen, vec!["444", "333", "222", "1234567890123456789"]);

    // Filtered page sequence: only TLS flows remain, and the cursor is stable.
    let (status, first) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/flows?{window}&app_proto=tls&limit=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["items"][0]["flow_id"], "444");
    let first_cursor = first["next_cursor"].as_str().expect("next cursor");
    let (status, second) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/flows?{window}&app_proto=tls&limit=1&cursor={}",
            url_encode(first_cursor)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["items"][0]["flow_id"], BIG_FLOW_ID.to_string());

    // --- events: filters and pagination -------------------------------------
    let event_cases: Vec<(&str, &str, Vec<&str>)> = vec![
        ("dns", "", vec!["2002", "2001"]),
        ("dns", "domain=example.com", vec!["2001"]),
        ("dns", "domain=EXAMPLE.COM", vec!["2001"]),
        ("dns", "ip=10.0.0.10", vec!["2001"]),
        // IPv4-mapped IPv6 input canonicalizes to the stored dotted IPv4.
        ("dns", "ip=%3A%3Affff%3A10.0.0.1", vec!["2001"]),
        ("dns", "src_ip=10.0.0.2", vec!["2002"]),
        ("dns", "dst_ip=10.0.0.10", vec!["2001"]),
        ("dns", "port=53", vec!["2002", "2001"]),
        ("dns", "src_port=12345", vec!["2001"]),
        ("dns", "dst_port=53", vec!["2002", "2001"]),
        ("tls", "domain=example.com", vec!["3001"]),
        ("tls", "domain=EXAMPLE.COM", vec!["3001"]),
        ("tls", "domain=other.test", vec!["3002"]),
        ("tls", "port=443&src_port=5353", vec!["3002"]),
        ("http", "domain=example.com", vec!["4001"]),
        ("http", "domain=EXAMPLE.COM", vec!["4001"]),
        ("http", "domain=other.test&dst_port=80", vec!["4002"]),
        ("http", "domain=missing.example", vec![]),
    ];
    for (kind, filters, expected) in event_cases {
        let uri = if filters.is_empty() {
            format!("/api/v1/events/{kind}?{window}")
        } else {
            format!("/api/v1/events/{kind}?{window}&{filters}")
        };
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let ids: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["flow_id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, expected, "{uri}: {body}");
    }

    let (status, first) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/events/dns?{window}&port=53&limit=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["items"][0]["flow_id"], "2002");
    let first_cursor = first["next_cursor"].as_str().expect("next cursor");
    let (status, second) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/events/dns?{window}&port=53&limit=1&cursor={}",
            url_encode(first_cursor)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["items"][0]["flow_id"], "2001");

    let (status, bad) = get_json(&app, &viewer, "/api/v1/events/ssh").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    assert_eq!(bad["error"]["field"], "event_type");
}

fn url_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}
