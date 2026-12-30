//! `GET /api/v1/overview` route, RBAC, validation and aggregation tests.
//!
//! The non-ignored test needs no ClickHouse: it checks 401/400 handling, that
//! a viewer passes RBAC, and the fixed 503 message when ClickHouse is
//! unreachable. The live test is ignored by default and uses its own
//! ClickHouse database (`sentinel_p4_overview_test`), never the production
//! `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test overview -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TlsRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const TEST_DATABASE: &str = "sentinel_p4_overview_test";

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

async fn app_with_clickhouse(clickhouse: ClickHouseConfig) -> Router {
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    auth::create_user(
        store.pool(),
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
    router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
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
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    })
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

#[tokio::test]
async fn overview_requires_auth_validates_window_and_reports_unavailable() {
    let app = app_with_clickhouse(clickhouse_config("sentinel")).await;

    // Unauthenticated callers are stopped by the shared RBAC middleware.
    let response = app.clone().oneshot(get("/api/v1/overview")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"]["code"], "unauthorized");

    // A viewer passes the RBAC layer: an invalid window is a 400, not a 403.
    // Matching is exact (no trimming or case folding) and a repeated `window`
    // parameter is rejected instead of silently picking one value.
    let viewer = login(&app, "viewer1").await;
    for uri in [
        "/api/v1/overview?window=2h",
        "/api/v1/overview?window=30d",
        "/api/v1/overview?window=",
        "/api/v1/overview?window",
        "/api/v1/overview?window=%201h%20",
        "/api/v1/overview?window=1h%20",
        "/api/v1/overview?window=1H",
        "/api/v1/overview?window=24",
        "/api/v1/overview?window=60m",
        "/api/v1/overview?window=1h&window=7d",
        "/api/v1/overview?window=24h&window=24h",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], "window", "{uri}");
        let message = body["error"]["message"].as_str().unwrap();
        for allowed in ["1h", "24h", "7d"] {
            assert!(message.contains(allowed), "{uri}: {message}");
        }
    }

    // Unreachable ClickHouse becomes 503 with the fixed message for every
    // preset and for the default window.
    let app = app_with_clickhouse(ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        ..ClickHouseConfig::default()
    })
    .await;
    let viewer = login(&app, "viewer1").await;
    for uri in [
        "/api/v1/overview",
        "/api/v1/overview?window=1h",
        "/api/v1/overview?window=24h",
        "/api/v1/overview?window=7d",
        // Unknown parameters (including the legacy from/to/filter names) are
        // ignored rather than rejected; the request reaches the backend.
        "/api/v1/overview?from=2026-12-14T00:00:00Z&to=2026-12-15T00:00:00Z",
        "/api/v1/overview?window=24h&sensor_id=s1&severity=1",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "unavailable");
        assert_eq!(body["error"]["message"], "clickhouse is unavailable");
    }
}

fn ipv4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

#[allow(clippy::too_many_arguments)]
fn test_alert(
    ts: DateTime<Utc>,
    alert_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    dst_port: u16,
    event_type: &str,
    severity: u8,
    dst_asset: &str,
    signature_id: u32,
    signature: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        alert_id,
        flow_id: alert_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(src[0], src[1], src[2], src[3]),
        src_port: 12345,
        dest_ip: ipv4_mapped(dst[0], dst[1], dst[2], dst[3]),
        dest_port: dst_port,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id,
        signature: signature.to_owned(),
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
        src_asset: String::new(),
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
        raw: String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    flow_id: u64,
    proto: &str,
    app_proto: &str,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4_mapped(10, 0, 0, 10),
        dest_port: 443,
        proto: proto.to_owned(),
        app_proto: app_proto.to_owned(),
        flow_state: "closed".to_owned(),
        bytes_toserver,
        bytes_toclient,
        packets_toserver,
        packets_toclient,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn dns_row(ts: DateTime<Utc>, query: &str) -> DnsRow {
    DnsRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id: 1,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4_mapped(10, 0, 0, 53),
        dest_port: 53,
        proto: "UDP".to_owned(),
        app_proto: "dns".to_owned(),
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

fn tls_row(ts: DateTime<Utc>, sni: &str) -> TlsRow {
    TlsRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id: 1,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4_mapped(10, 0, 0, 10),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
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

fn http_row(ts: DateTime<Utc>, hostname: &str) -> HttpRow {
    HttpRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id: 1,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4_mapped(10, 0, 0, 10),
        dest_port: 80,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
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

async fn insert_test_alerts(store: &ClickHouseStore, rows: &[AlertRow]) {
    let mut insert = store
        .client()
        .insert::<AlertRow>("alerts")
        .await
        .expect("start alert insert");
    for row in rows {
        insert.write(row).await.expect("write alert row");
    }
    insert.end().await.expect("finish alert insert");
}

fn parse_ts(value: &serde_json::Value) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value.as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc)
}

fn expected_bucket_label(ts: DateTime<Utc>, from: DateTime<Utc>, bucket_seconds: u32) -> String {
    let bucket_micros = i64::from(bucket_seconds) * 1_000_000;
    let aligned = ts.timestamp_micros().div_euclid(bucket_micros) * bucket_micros;
    let label_micros = aligned.max(from.timestamp_micros());
    DateTime::<Utc>::from_timestamp_micros(label_micros)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn assert_same_trend_grid(
    alerts: &[serde_json::Value],
    traffic: &[serde_json::Value],
    context: &str,
) {
    assert_eq!(traffic.len(), alerts.len(), "{context}: trend length");
    for (alert_point, traffic_point) in alerts.iter().zip(traffic) {
        assert_eq!(
            traffic_point["bucket"], alert_point["bucket"],
            "{context}: bucket grid"
        );
    }
}

fn nonzero_traffic_buckets(points: &[serde_json::Value]) -> BTreeMap<String, (u64, u64)> {
    points
        .iter()
        .filter(|point| {
            point["flows"].as_u64().unwrap() != 0 || point["bytes"].as_u64().unwrap() != 0
        })
        .map(|point| {
            (
                point["bucket"].as_str().unwrap().to_owned(),
                (
                    point["flows"].as_u64().unwrap(),
                    point["bytes"].as_u64().unwrap(),
                ),
            )
        })
        .collect()
}

fn add_expected_traffic_bucket(
    expected: &mut BTreeMap<String, (u64, u64)>,
    ts: DateTime<Utc>,
    from: DateTime<Utc>,
    bucket_seconds: u32,
    flows: u64,
    bytes: u64,
) {
    let entry = expected
        .entry(expected_bucket_label(ts, from, bucket_seconds))
        .or_default();
    entry.0 += flows;
    entry.1 += bytes;
}

fn assert_empty_window(
    body: &serde_json::Value,
    preset: &str,
    bucket_seconds: u32,
    buckets: std::ops::RangeInclusive<usize>,
) {
    assert_eq!(body["window"]["preset"], preset);
    let from = parse_ts(&body["window"]["from"]);
    let to = parse_ts(&body["window"]["to"]);
    let expected_span = match preset {
        "1h" => ChronoDuration::hours(1),
        "24h" => ChronoDuration::hours(24),
        _ => ChronoDuration::days(7),
    };
    assert_eq!(to - from, expected_span);
    assert_eq!(body["window"]["bucket_seconds"], bucket_seconds);
    let trend = body["alerts"]["trend"].as_array().unwrap();
    assert!(
        buckets.contains(&trend.len()),
        "{preset}: {} buckets",
        trend.len()
    );
    assert_eq!(
        trend[0]["bucket"].as_str().unwrap(),
        body["window"]["from"].as_str().unwrap()
    );
    for point in trend {
        assert_eq!(point["count"], 0);
        assert_eq!(point["high_count"], 0);
        assert_eq!(point["severity_counts"], serde_json::json!([0, 0, 0, 0]));
    }
    assert_eq!(body["alerts"]["total"], 0);
    assert_eq!(body["alerts"]["high"], 0);
    assert_eq!(body["alerts"]["pending"], 0);
    let statuses = body["alerts"]["status_counts"].as_array().unwrap();
    assert_eq!(statuses.len(), 4);
    assert!(statuses.iter().all(|row| row["count"] == 0));
    assert!(
        body["alerts"]["severity_distribution"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for key in [
        "top_signatures",
        "top_event_types",
        "top_sources",
        "top_targets",
        "top_ports",
        "recent_high",
    ] {
        assert!(body["alerts"][key].as_array().unwrap().is_empty(), "{key}");
    }
    assert!(
        body["alerts"]["sankey"]["nodes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        body["alerts"]["sankey"]["links"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(body["alerts"]["sankey"]["truncated"], false);
    assert_eq!(body["traffic"]["flows"], 0);
    assert_eq!(body["traffic"]["bytes"], 0);
    assert_eq!(body["traffic"]["packets"], 0);
    assert!(body["traffic"]["protocols"].as_array().unwrap().is_empty());
    let traffic_trend = body["traffic"]["trend"].as_array().unwrap();
    assert_same_trend_grid(trend, traffic_trend, preset);
    assert_eq!(
        traffic_trend[0]["bucket"].as_str().unwrap(),
        body["window"]["from"].as_str().unwrap()
    );
    for point in traffic_trend {
        assert_eq!(point["flows"], 0, "{preset}");
        assert_eq!(point["bytes"], 0, "{preset}");
    }
    for kind in ["dns", "tls", "http"] {
        assert_eq!(body["events"][kind]["count"], 0, "{kind}");
        assert!(
            body["events"][kind]["top"].as_array().unwrap().is_empty(),
            "{kind}"
        );
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn overview_aggregates_empty_and_populated_windows() {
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
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite.clone(), config.auth.clone()),
        config: Arc::new(config),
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
    let viewer = login(&app, "viewer1").await;

    // 1. Empty database: valid zero-value structure for every preset.
    for (uri, preset, bucket, buckets) in [
        ("/api/v1/overview", "24h", 3600, 24..=25),
        ("/api/v1/overview?window=1h", "1h", 300, 12..=13),
        ("/api/v1/overview?window=24h", "24h", 3600, 24..=25),
        ("/api/v1/overview?window=7d", "7d", 86_400, 7..=8),
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert_empty_window(&body, preset, bucket, buckets);
    }

    // 2. Fixture: 16 alerts inside the last hour (all inside 1h/24h/7d).
    let now = Utc::now();
    let mut alerts = Vec::new();
    let mut ts0 = now;
    // Rows 0..2: signature 9001 (severities 1, 2, 3); rows 3..4: signature
    // 9002 (severities 4, 2). All scan_probe -> source 10.0.0.1, target
    // 10.0.0.10:443.
    for (idx, severity) in [1_u8, 2, 3, 4, 2].into_iter().enumerate() {
        let ts = now - ChronoDuration::minutes(i64::try_from(idx + 1).unwrap());
        if idx == 0 {
            ts0 = ts;
        }
        let (signature_id, signature) = if idx < 3 {
            (9001, "sig dup high")
        } else {
            (9002, "sig dup two")
        };
        alerts.push(test_alert(
            ts,
            2000 + u64::try_from(idx).unwrap(),
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            severity,
            "",
            signature_id,
            signature,
        ));
    }
    // Rows 5..15: 11 unique signatures, alternating mining/beacon, all
    // distinct sources, targets and ports.
    for i in 0..11_usize {
        let ts = now - ChronoDuration::minutes(i64::try_from(i + 6).unwrap());
        let event_type = if i % 2 == 0 { "mining" } else { "beacon" };
        let src_last = u8::try_from(i + 2).unwrap();
        let dst_last = u8::try_from(i + 20).unwrap();
        alerts.push(test_alert(
            ts,
            2005 + u64::try_from(i).unwrap(),
            [10, 0, 0, src_last],
            [10, 0, 0, dst_last],
            u16::try_from(5000 + i).unwrap(),
            event_type,
            2,
            "",
            9003 + u32::try_from(i).unwrap(),
            &format!("sig unique {i}"),
        ));
    }
    // One boundary row two days ago: outside the 1h/24h windows, inside 7d.
    alerts.push(test_alert(
        now - ChronoDuration::days(2),
        1999,
        [10, 0, 0, 9],
        [10, 0, 0, 99],
        8443,
        "beacon",
        2,
        "",
        9999,
        "sig old boundary",
    ));
    insert_test_alerts(&store, &alerts).await;

    // Flows: TCP/http x2 and UDP/dns x1.
    let mut flow_insert = store.client().insert::<FlowRow>("flows").await.unwrap();
    for row in [
        flow_row(
            now - ChronoDuration::seconds(30),
            1,
            "TCP",
            "http",
            100,
            40,
            2,
            3,
        ),
        flow_row(
            now - ChronoDuration::seconds(29),
            2,
            "TCP",
            "http",
            60,
            20,
            1,
            1,
        ),
        flow_row(
            now - ChronoDuration::seconds(28),
            3,
            "UDP",
            "dns",
            30,
            50,
            1,
            1,
        ),
    ] {
        flow_insert.write(&row).await.unwrap();
    }
    flow_insert.end().await.unwrap();

    // DNS: 4 rows including one empty query (excluded from top only).
    let mut dns_insert = store.client().insert::<DnsRow>("dns").await.unwrap();
    for query in ["example.com", "example.com", "other.test", ""] {
        dns_insert
            .write(&dns_row(now - ChronoDuration::seconds(20), query))
            .await
            .unwrap();
    }
    dns_insert.end().await.unwrap();

    // TLS: 2 identical SNIs.
    let mut tls_insert = store.client().insert::<TlsRow>("tls").await.unwrap();
    for _ in 0..2 {
        tls_insert
            .write(&tls_row(now - ChronoDuration::seconds(19), "tls.example"))
            .await
            .unwrap();
    }
    tls_insert.end().await.unwrap();

    // HTTP: two distinct hostnames.
    let mut http_insert = store.client().insert::<HttpRow>("http").await.unwrap();
    for hostname in ["host1.example", "host2.example"] {
        http_insert
            .write(&http_row(now - ChronoDuration::seconds(18), hostname))
            .await
            .unwrap();
    }
    http_insert.end().await.unwrap();

    sqlx::query(
        "INSERT INTO assets (id, name, asset_type, asset_group) \
         VALUES ('a-web', 'web', 'host', 'dmz')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO asset_networks (id, asset_id, cidr) \
         VALUES ('n-web', 'a-web', '10.0.0.10/32')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO alert_state (id, alert_id, status) \
         VALUES ('s-1', '2000', 'acknowledged'), ('s-2', '2001', 'closed')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();

    // 3. 24h window: full aggregation assertions (and populated result is
    //    cached by the handler).
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/overview?window=24h"), &viewer))
        .await
        .unwrap();
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["window"]["preset"], "24h");
    assert_eq!(body["window"]["bucket_seconds"], 3600);

    let alerts_body = &body["alerts"];
    assert_eq!(alerts_body["total"], 16);
    assert_eq!(alerts_body["high"], 1);
    assert_eq!(alerts_body["pending"], 14);
    assert_eq!(alerts_body["triage_truncated"], false);
    let statuses: BTreeMap<String, u64> = alerts_body["status_counts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["status"].as_str().unwrap().to_owned(),
                row["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(statuses["open"], 14);
    assert_eq!(statuses["acknowledged"], 1);
    assert_eq!(statuses["closed"], 1);
    assert_eq!(statuses["false_positive"], 0);

    let severities: Vec<(u64, u64)> = alerts_body["severity_distribution"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["severity"].as_u64().unwrap(),
                row["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(severities, vec![(1, 1), (2, 13), (3, 1), (4, 1)]);

    let trend = alerts_body["trend"].as_array().unwrap();
    assert!((24..=25).contains(&trend.len()), "{}", trend.len());
    let trend_total: u64 = trend.iter().map(|p| p["count"].as_u64().unwrap()).sum();
    let trend_high: u64 = trend
        .iter()
        .map(|p| p["high_count"].as_u64().unwrap())
        .sum();
    assert_eq!(trend_total, 16);
    assert_eq!(trend_high, 1);
    for index in 0..4 {
        let total: u64 = trend
            .iter()
            .map(|p| p["severity_counts"][index].as_u64().unwrap())
            .sum();
        assert_eq!(total, [1_u64, 13, 1, 1][index], "severity index {index}");
    }
    assert_eq!(trend[0]["bucket"], body["window"]["from"]);

    let signatures = alerts_body["top_signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 10);
    assert_eq!(signatures[0]["signature_id"], 9001);
    assert_eq!(signatures[0]["signature"], "sig dup high");
    assert_eq!(signatures[0]["severity"], 1);
    assert_eq!(signatures[0]["count"], 3);
    assert!(signatures[0]["signature_zh"].is_null());
    assert_eq!(signatures[1]["signature_id"], 9002);
    assert_eq!(signatures[1]["signature"], "sig dup two");
    assert_eq!(signatures[1]["severity"], 2);
    assert_eq!(signatures[1]["count"], 2);
    for (offset, item) in signatures.iter().skip(2).enumerate() {
        assert_eq!(item["signature_id"], 9003 + offset as u64);
        assert_eq!(item["count"], 1);
    }

    let event_types = alerts_body["top_event_types"].as_array().unwrap();
    assert_eq!(event_types.len(), 3);
    assert_eq!(event_types[0]["event_type"], "mining");
    assert_eq!(event_types[0]["count"], 6);
    assert_eq!(event_types[0]["high_count"], 0);
    assert!((event_types[0]["share"].as_f64().unwrap() - 6.0 / 16.0).abs() < 1e-9);
    let by_type: BTreeMap<&str, u64> = event_types
        .iter()
        .map(|row| {
            (
                row["event_type"].as_str().unwrap(),
                row["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(by_type["scan_probe"], 5);
    assert_eq!(by_type["beacon"], 5);
    let scan_probe = event_types
        .iter()
        .find(|row| row["event_type"] == "scan_probe")
        .unwrap();
    assert_eq!(scan_probe["high_count"], 1);

    let sources = alerts_body["top_sources"].as_array().unwrap();
    assert_eq!(sources.len(), 10);
    assert_eq!(sources[0]["src_ip"], "10.0.0.1");
    assert_eq!(sources[0]["alert_count"], 5);
    assert_eq!(sources[0]["high_count"], 1);
    assert_eq!(
        sources[0]["last_seen"].as_str().unwrap(),
        ts0.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    );

    let targets = alerts_body["top_targets"].as_array().unwrap();
    assert_eq!(targets.len(), 10);
    assert_eq!(targets[0]["dst_ip"], "10.0.0.10");
    assert_eq!(targets[0]["dst_port"], 443);
    assert_eq!(targets[0]["asset_group"], "dmz");
    assert_eq!(targets[0]["alert_count"], 5);

    let ports = alerts_body["top_ports"].as_array().unwrap();
    assert_eq!(ports.len(), 10);
    assert_eq!(ports[0]["dest_port"], 443);
    assert_eq!(ports[0]["count"], 5);
    assert_eq!(ports[1]["dest_port"], 5000);

    // Recent alerts include every severity, newest first, capped at 10:
    // fixture rows 0..4 (severities 1,2,3,4,2, newest five) followed by the
    // newest five unique rows (2005..2009, all severity 2).
    let recent_high = alerts_body["recent_high"].as_array().unwrap();
    assert_eq!(recent_high.len(), 10);
    let recent_ids: Vec<&str> = recent_high
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        recent_ids,
        vec![
            "2000", "2001", "2002", "2003", "2004", "2005", "2006", "2007", "2008", "2009"
        ]
    );
    assert!(
        !recent_ids.contains(&"1999"),
        "24h recent_high must exclude rows older than 24h"
    );
    let recent_severities: Vec<u64> = recent_high
        .iter()
        .map(|row| row["severity"].as_u64().unwrap())
        .collect();
    assert_eq!(recent_severities, vec![1, 2, 3, 4, 2, 2, 2, 2, 2, 2]);
    assert_eq!(recent_high[0]["status"], "acknowledged");
    assert_eq!(recent_high[0]["signature"], "sig dup high");
    assert!(recent_high[0]["signature_zh"].is_null());
    assert_eq!(recent_high[0]["src_ip"], "10.0.0.1");
    assert_eq!(recent_high[0]["dst_ip"], "10.0.0.10");
    assert_eq!(recent_high[0]["dst_port"], 443);
    assert_eq!(recent_high[0]["event_type"], "scan_probe");
    assert_eq!(recent_high[0]["ts"], sources[0]["last_seen"]);
    assert_eq!(recent_high[1]["status"], "closed");
    assert_eq!(recent_high[2]["status"], "open");
    assert_eq!(recent_high[3]["signature"], "sig dup two");
    assert_eq!(recent_high[3]["severity"], 4);
    assert_eq!(recent_high[9]["alert_id"], "2009");
    assert_eq!(recent_high[9]["signature"], "sig unique 4");
    assert_eq!(recent_high[9]["src_ip"], "10.0.0.6");
    assert_eq!(recent_high[9]["dst_ip"], "10.0.0.24");
    assert_eq!(recent_high[9]["dst_port"], 5004);
    assert_eq!(recent_high[9]["event_type"], "mining");
    assert_eq!(recent_high[9]["status"], "open");

    let links = alerts_body["sankey"]["links"].as_array().unwrap();
    let link_value = |source: &str, target: &str| -> u64 {
        links
            .iter()
            .find(|link| link["source"] == source && link["target"] == target)
            .map_or(0, |link| link["value"].as_u64().unwrap())
    };
    assert_eq!(link_value("src:10.0.0.1", "type:scan_probe"), 5);
    assert_eq!(link_value("type:scan_probe", "target:10.0.0.10:443"), 5);
    assert_eq!(link_value("target:10.0.0.10:443", "group:dmz"), 5);
    assert_eq!(alerts_body["sankey"]["truncated"], false);

    assert_eq!(body["traffic"]["flows"], 3);
    assert_eq!(body["traffic"]["bytes"], 300);
    assert_eq!(body["traffic"]["packets"], 9);
    let protocols = body["traffic"]["protocols"].as_array().unwrap();
    assert_eq!(protocols.len(), 2);
    assert_eq!(protocols[0]["proto"], "TCP");
    assert_eq!(protocols[0]["app_proto"], "http");
    assert_eq!(protocols[0]["flows"], 2);
    assert_eq!(protocols[0]["bytes"], 220);
    assert_eq!(protocols[0]["packets"], 7);
    assert_eq!(protocols[1]["proto"], "UDP");
    assert_eq!(protocols[1]["app_proto"], "dns");
    assert_eq!(protocols[1]["flows"], 1);
    assert_eq!(protocols[1]["bytes"], 80);
    assert_eq!(protocols[1]["packets"], 2);

    let traffic_trend = body["traffic"]["trend"].as_array().unwrap();
    assert_same_trend_grid(trend, traffic_trend, "24h");
    assert_eq!(traffic_trend[0]["bucket"], body["window"]["from"]);
    let trend_flows: u64 = traffic_trend
        .iter()
        .map(|point| point["flows"].as_u64().unwrap())
        .sum();
    let trend_bytes: u64 = traffic_trend
        .iter()
        .map(|point| point["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(trend_flows, body["traffic"]["flows"]);
    assert_eq!(trend_bytes, body["traffic"]["bytes"]);
    let from_24h = parse_ts(&body["window"]["from"]);
    let mut expected_traffic = BTreeMap::new();
    for (offset_seconds, bytes) in [(30_i64, 140_u64), (29, 80), (28, 80)] {
        let ts = now - ChronoDuration::seconds(offset_seconds);
        add_expected_traffic_bucket(&mut expected_traffic, ts, from_24h, 3600, 1, bytes);
    }
    assert_eq!(nonzero_traffic_buckets(traffic_trend), expected_traffic);

    assert_eq!(body["events"]["dns"]["count"], 4);
    let dns_top = body["events"]["dns"]["top"].as_array().unwrap();
    assert_eq!(dns_top.len(), 2);
    assert_eq!(dns_top[0]["value"], "example.com");
    assert_eq!(dns_top[0]["count"], 2);
    assert_eq!(dns_top[1]["value"], "other.test");
    assert_eq!(dns_top[1]["count"], 1);
    assert_eq!(body["events"]["tls"]["count"], 2);
    assert_eq!(body["events"]["tls"]["top"][0]["value"], "tls.example");
    assert_eq!(body["events"]["tls"]["top"][0]["count"], 2);
    assert_eq!(body["events"]["http"]["count"], 2);
    let http_top = body["events"]["http"]["top"].as_array().unwrap();
    assert_eq!(http_top.len(), 2);
    assert_eq!(http_top[0]["value"], "host1.example");
    assert_eq!(http_top[1]["value"], "host2.example");

    // 4. Cache: insert another alert, then the same preset still returns the
    //    cached 24h response (requested immediately, inside the TTL), while a
    //    fresh preset sees the new row.
    let cached = body.clone();
    insert_test_alerts(
        &store,
        &[test_alert(
            now,
            3000,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            1,
            "",
            9001,
            "sig dup high",
        )],
    )
    .await;
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/overview?window=24h"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let second = body_json(response).await;
    assert_eq!(second["alerts"]["total"], 16, "cached 24h response");
    assert_eq!(second, cached, "identical cached response");

    // Insert two flows right around an epoch-aligned 5-minute boundary. They
    // are inside both the 7d and 1h windows (24h stays on its cached result).
    let bucket_start_micros = now.timestamp_micros().div_euclid(300 * 1_000_000) * 300 * 1_000_000;
    let boundary_after = DateTime::<Utc>::from_timestamp_micros(bucket_start_micros).unwrap();
    let boundary_before = DateTime::<Utc>::from_timestamp_micros(bucket_start_micros - 1).unwrap();
    let mut boundary_insert = store.client().insert::<FlowRow>("flows").await.unwrap();
    for row in [
        flow_row(boundary_after, 4, "TCP", "http", 10, 20, 1, 2),
        flow_row(boundary_before, 5, "UDP", "dns", 40, 50, 3, 4),
    ] {
        boundary_insert.write(&row).await.unwrap();
    }
    boundary_insert.end().await.unwrap();

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/overview?window=7d"), &viewer))
        .await
        .unwrap();
    let status = response.status();
    let week = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{week}");
    assert_eq!(week["window"]["preset"], "7d");
    assert_eq!(week["window"]["bucket_seconds"], 86_400);
    assert_eq!(
        week["alerts"]["total"], 18,
        "uncached 7d sees the new row and the two-day-old boundary row"
    );
    assert_eq!(week["alerts"]["high"], 2);
    let week_recent_ids: Vec<&str> = week["alerts"]["recent_high"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        week_recent_ids,
        vec![
            "3000", "2000", "2001", "2002", "2003", "2004", "2005", "2006", "2007", "2008"
        ]
    );
    assert!(
        !week_recent_ids.contains(&"1999"),
        "7d recent_high keeps its 10-row newest-first cap; the two-day-old row is included in totals but behind newer rows"
    );
    let week_recent_ts: Vec<DateTime<Utc>> = week["alerts"]["recent_high"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| parse_ts(&row["ts"]))
        .collect();
    assert!(
        week_recent_ts.windows(2).all(|pair| pair[0] > pair[1]),
        "7d recent_high stays newest first"
    );
    let from = parse_ts(&week["window"]["from"]);
    let to = parse_ts(&week["window"]["to"]);
    assert_eq!(to - from, ChronoDuration::days(7));
    let week_trend = week["alerts"]["trend"].as_array().unwrap();
    assert!((7..=8).contains(&week_trend.len()), "{}", week_trend.len());
    let week_traffic_trend = week["traffic"]["trend"].as_array().unwrap();
    assert_same_trend_grid(week_trend, week_traffic_trend, "7d");
    assert_eq!(week_traffic_trend[0]["bucket"], week["window"]["from"]);
    for point in week_traffic_trend.iter().skip(1) {
        let bucket = parse_ts(&point["bucket"]);
        assert_eq!(
            bucket.timestamp().rem_euclid(86_400),
            0,
            "7d buckets must align to UTC midnight: {bucket}"
        );
        assert_eq!(bucket.timestamp_subsec_micros(), 0);
    }
    assert_eq!(week["traffic"]["flows"], 5);
    assert_eq!(week["traffic"]["bytes"], 420);
    assert_eq!(week["traffic"]["packets"], 19);
    assert_eq!(
        week_traffic_trend
            .iter()
            .map(|point| point["flows"].as_u64().unwrap())
            .sum::<u64>(),
        week["traffic"]["flows"]
    );
    assert_eq!(
        week_traffic_trend
            .iter()
            .map(|point| point["bytes"].as_u64().unwrap())
            .sum::<u64>(),
        week["traffic"]["bytes"]
    );
    let week_from = parse_ts(&week["window"]["from"]);
    let mut expected_week = BTreeMap::new();
    for (ts, bytes) in [
        (now - ChronoDuration::seconds(30), 140_u64),
        (now - ChronoDuration::seconds(29), 80),
        (now - ChronoDuration::seconds(28), 80),
        (boundary_after, 30),
        (boundary_before, 90),
    ] {
        add_expected_traffic_bucket(&mut expected_week, ts, week_from, 86_400, 1, bytes);
    }
    assert_eq!(nonzero_traffic_buckets(week_traffic_trend), expected_week);

    // 5. 1h preset (its own cache key) sees the new row too.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/overview?window=1h"), &viewer))
        .await
        .unwrap();
    let status = response.status();
    let one_hour = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{one_hour}");
    assert_eq!(one_hour["window"]["preset"], "1h");
    assert_eq!(one_hour["window"]["bucket_seconds"], 300);
    assert_eq!(
        one_hour["alerts"]["total"], 17,
        "1h excludes the two-day-old boundary row"
    );
    let hour_recent_ids: Vec<&str> = one_hour["alerts"]["recent_high"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(hour_recent_ids.len(), 10);
    assert_eq!(
        hour_recent_ids,
        vec![
            "3000", "2000", "2001", "2002", "2003", "2004", "2005", "2006", "2007", "2008"
        ]
    );
    assert!(!hour_recent_ids.contains(&"1999"));
    let from = parse_ts(&one_hour["window"]["from"]);
    let to = parse_ts(&one_hour["window"]["to"]);
    assert_eq!(to - from, ChronoDuration::hours(1));
    let hour_trend = one_hour["alerts"]["trend"].as_array().unwrap();
    assert!(
        (12..=13).contains(&hour_trend.len()),
        "{}",
        hour_trend.len()
    );
    let hour_traffic_trend = one_hour["traffic"]["trend"].as_array().unwrap();
    assert_same_trend_grid(hour_trend, hour_traffic_trend, "1h");
    assert_eq!(hour_traffic_trend[0]["bucket"], one_hour["window"]["from"]);
    for point in hour_traffic_trend.iter().skip(1) {
        let bucket = parse_ts(&point["bucket"]);
        assert_eq!(
            bucket.timestamp().rem_euclid(300),
            0,
            "1h buckets must align to the 300s epoch grid: {bucket}"
        );
        assert_eq!(bucket.timestamp_subsec_micros(), 0);
    }
    for pair in hour_traffic_trend.windows(2).skip(1) {
        let earlier = parse_ts(&pair[0]["bucket"]);
        let later = parse_ts(&pair[1]["bucket"]);
        assert_eq!((later - earlier).num_seconds(), 300);
    }
    assert_eq!(one_hour["traffic"]["flows"], 5);
    assert_eq!(one_hour["traffic"]["bytes"], 420);
    assert_eq!(one_hour["traffic"]["packets"], 19);
    assert_eq!(
        hour_traffic_trend
            .iter()
            .map(|point| point["flows"].as_u64().unwrap())
            .sum::<u64>(),
        one_hour["traffic"]["flows"]
    );
    assert_eq!(
        hour_traffic_trend
            .iter()
            .map(|point| point["bytes"].as_u64().unwrap())
            .sum::<u64>(),
        one_hour["traffic"]["bytes"]
    );
    let hour_from = parse_ts(&one_hour["window"]["from"]);
    let mut expected_hour = BTreeMap::new();
    for (ts, bytes) in [
        (now - ChronoDuration::seconds(30), 140_u64),
        (now - ChronoDuration::seconds(29), 80),
        (now - ChronoDuration::seconds(28), 80),
        (boundary_after, 30),
        (boundary_before, 90),
    ] {
        add_expected_traffic_bucket(&mut expected_hour, ts, hour_from, 300, 1, bytes);
    }
    assert_eq!(nonzero_traffic_buckets(hour_traffic_trend), expected_hour);

    // 6. Half-open `[from, to)` traffic boundary on an explicit future window
    //    (no existing fixture rows fall inside it): a flow at exactly `from`
    //    is included, a flow at exactly `to` is excluded, and both totals and
    //    the zero-filled trend reflect only the included row.
    let boundary_bucket_seconds = 300_u32;
    let boundary_grid = (now + ChronoDuration::hours(1))
        .timestamp_micros()
        .div_euclid(300 * 1_000_000)
        * 300
        * 1_000_000;
    let boundary_from =
        DateTime::<Utc>::from_timestamp_micros(boundary_grid + 60 * 1_000_000).unwrap();
    let boundary_to = boundary_from + ChronoDuration::seconds(600);
    let mut boundary_insert = store.client().insert::<FlowRow>("flows").await.unwrap();
    for row in [
        flow_row(boundary_from, 6, "TCP", "http", 11, 13, 2, 3),
        flow_row(boundary_to, 7, "TCP", "http", 100, 103, 4, 5),
    ] {
        boundary_insert.write(&row).await.unwrap();
    }
    boundary_insert.end().await.unwrap();
    let mut boundary_config = self::config();
    boundary_config.storage.clickhouse = clickhouse.clone();
    let boundary_state = AppState {
        auth: AuthState::new(sqlite.clone(), boundary_config.auth.clone()),
        settings: Arc::new(sentinel::settings::SettingsRuntime::new(
            boundary_config.clone(),
        )),
        config: Arc::new(boundary_config),
        store: Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    };
    let boundary = sentinel::api::overview::load_traffic_overview_window(
        &boundary_state,
        boundary_from,
        boundary_to,
        boundary_bucket_seconds,
    )
    .await
    .unwrap();
    assert_eq!(boundary.flows, 1, "ts == from must be included");
    assert_eq!(boundary.bytes, 24);
    assert_eq!(boundary.packets, 5);
    assert_eq!(boundary.protocols.len(), 1);
    assert_eq!(boundary.protocols[0].flows, 1);
    assert_eq!(boundary.protocols[0].bytes, 24);
    assert_eq!(boundary.protocols[0].packets, 5);
    assert_eq!(boundary.trend.len(), 3);
    let boundary_point = &boundary.trend[0];
    assert_eq!(
        boundary_point.bucket,
        expected_bucket_label(boundary_from, boundary_from, boundary_bucket_seconds)
    );
    assert_eq!((boundary_point.flows, boundary_point.bytes), (1, 24));
    assert_eq!((boundary.trend[1].flows, boundary.trend[1].bytes), (0, 0));
    assert_eq!((boundary.trend[2].flows, boundary.trend[2].bytes), (0, 0));
    assert_eq!(
        boundary.trend.iter().map(|point| point.flows).sum::<u64>(),
        1
    );
    assert_eq!(
        boundary.trend.iter().map(|point| point.bytes).sum::<u64>(),
        24
    );
}
