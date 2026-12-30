//! Watchlist ClickHouse hit statistics, match filters, hits endpoint and
//! `/alerts?cidr=` / `/flows?cidr=` tests.
//!
//! The non-ignored tests only need SQLite and an unreachable ClickHouse. The
//! ignored tests use a throwaway ClickHouse database
//! (`sentinel_watchlist_it_<pid>_<ns>`), dropped by the guard, never the
//! production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 SENTINEL_TEST_CLICKHOUSE_PASSWORD=... \
//!   cargo test -p sentinel --test watchlist_clickhouse -- --ignored --nocapture
//! ```

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TlsRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const SENSOR_A: &str = "sensor-a";

fn unique_database() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!(
        "sentinel_watchlist_it_{}_{}",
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

fn unavailable_clickhouse() -> ClickHouseConfig {
    ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        operation_timeout_ms: 500,
        ..ClickHouseConfig::default()
    }
}

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.auth.argon2_memory_kib = 8;
    config.auth.argon2_iterations = 1;
    config
}

async fn seeded_sqlite() -> SqliteStore {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [
        ("admin1", Role::Admin),
        ("analyst1", Role::Analyst),
        ("viewer1", Role::Viewer),
    ] {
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

async fn app_for(clickhouse: ClickHouseConfig, sqlite: SqliteStore) -> Router {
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
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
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

async fn create_target(
    app: &Router,
    cookie: &str,
    target_type: &str,
    value: &str,
) -> serde_json::Value {
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/watchlist/targets",
                serde_json::json!({ "target_type": target_type, "value": value }),
            ),
            cookie,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "{target_type} {value}"
    );
    body_json(response).await
}

fn ts_secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn rfc(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn ip_bytes(text: &str) -> [u8; 16] {
    sentinel::ingest::ip_bytes(Some(text.parse().expect("valid test IP")))
}

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    src: &str,
    src_port: u16,
    dest: &str,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
    event_type: &str,
    signature: &str,
    severity: u8,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port,
        dest_ip: ip_bytes(dest),
        dest_port,
        proto: proto.to_owned(),
        app_proto: app_proto.to_owned(),
        signature_id: 9000 + u32::try_from(alert_id % 1000).unwrap_or(0),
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

#[allow(clippy::too_many_arguments)]
fn flow_row(
    ts: DateTime<Utc>,
    flow_id: u64,
    src: &str,
    src_port: u16,
    dest: &str,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
    bytes: (u64, u64),
    packets: (u64, u64),
) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port,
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
    flow_id: u64,
    src: &str,
    dest: &str,
    query: &str,
    answers: &[&str],
) -> DnsRow {
    DnsRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        flow_id,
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
fn tls_row(
    ts: DateTime<Utc>,
    flow_id: u64,
    src: &str,
    dest: &str,
    sni: &str,
    tls_version: &str,
    ja3: &str,
) -> TlsRow {
    TlsRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ip_bytes(src),
        src_port: 40003,
        dest_ip: ip_bytes(dest),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        sni: sni.to_owned(),
        tls_version: tls_version.to_owned(),
        ja3: ja3.to_owned(),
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
fn http_row(
    ts: DateTime<Utc>,
    flow_id: u64,
    src: &str,
    dest: &str,
    hostname: &str,
    method: &str,
    uri: &str,
    status: u16,
) -> HttpRow {
    HttpRow {
        ts,
        sensor_id: SENSOR_A.to_owned(),
        flow_id,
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

fn value_set(body: &serde_json::Value) -> BTreeSet<String> {
    body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items array: {body}"))
        .iter()
        .map(|item| item["value"].as_str().unwrap().to_owned())
        .collect()
}

fn expected_set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[tokio::test]
async fn unavailable_clickhouse_degrades_and_cidr_validation_works() {
    let sqlite = seeded_sqlite().await;
    let app = app_for(unavailable_clickhouse(), sqlite.clone()).await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let ip = create_target(&app, &analyst, "ip", "10.9.0.1").await;
    let ip_id = ip["id"].as_str().unwrap().to_owned();
    let domain = create_target(&app, &analyst, "domain", "example.test").await;
    let domain_id = domain["id"].as_str().unwrap().to_owned();

    let (status, list) = get_json(&app, &viewer, "/api/v1/watchlist/targets").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["stats_status"], "unavailable");
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    for item in list["items"].as_array().unwrap() {
        let stats = &item["stats"];
        assert!(stats.is_object(), "{stats}");
        assert_eq!(stats["window_days"], 7);
        assert_eq!(stats["traffic_status"], "unavailable");
        assert!(stats["traffic"].is_null());
        assert!(stats["hit"].is_null());
        assert!(stats["last_hit_at"].is_null());
        if item["target_type"] == "domain" {
            assert_eq!(stats["alerts_status"], "unsupported");
        } else {
            assert_eq!(stats["alerts_status"], "unavailable");
        }
        assert!(stats["alerts"].is_null());
    }

    for uri in [
        "/api/v1/watchlist/targets?match=hit",
        "/api/v1/watchlist/targets?match=no_hit",
        "/api/v1/watchlist/targets?match=alerts",
        "/api/v1/watchlist/targets?match=traffic",
        "/api/v1/watchlist/targets?match=no_traffic",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "unavailable");
    }

    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{ip_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert!(hits["target"].get("stats").is_none(), "{hits}");
    assert_eq!(hits["alerts"]["status"], "unavailable");
    assert_eq!(hits["alerts"]["count"], 0);
    assert_eq!(hits["alerts"]["by_severity"], serde_json::json!([]));
    assert_eq!(hits["traffic"]["status"], "unavailable");
    assert_eq!(hits["traffic"]["kind"], "flows");
    assert!(hits["traffic"]["bytes"].is_null());
    assert_eq!(hits["stats"]["alerts_status"], "unavailable");
    assert_eq!(hits["stats"]["traffic_status"], "unavailable");
    assert!(hits["stats"]["hit"].is_null());

    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{domain_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["status"], "unsupported");
    assert_eq!(hits["stats"]["alerts_status"], "unsupported");
    assert_eq!(hits["traffic"]["status"], "unavailable");
    assert_eq!(hits["traffic"]["kind"], "events");

    for (uri, field) in [
        (
            format!("/api/v1/watchlist/targets/{ip_id}/hits?days=0"),
            "days",
        ),
        (
            format!("/api/v1/watchlist/targets/{ip_id}/hits?days=91"),
            "days",
        ),
        (
            format!("/api/v1/watchlist/targets/{ip_id}/hits?days=abc"),
            "days",
        ),
    ] {
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], field);
    }
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets/00000000-0000-7000-8000-000000000999/hits",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // cidr validation runs before any ClickHouse query.
    for path in ["/api/v1/alerts", "/api/v1/flows"] {
        for bad in ["", "not-a-cidr", "10.0.0.0/0", "::/0", "10.0.0.0/33"] {
            let uri = format!("{path}?cidr={bad}");
            let (status, body) = get_json(&app, &viewer, &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["error"]["field"], "cidr", "{uri}: {body}");
        }
        let (status, body) = get_json(&app, &viewer, &format!("{path}?cidr=10.0.0.0/8")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
    }
    // `cidr` is only parsed on the alert list and flows list; timeseries must
    // not reject/interpret the undocumented query parameter.
    let (status, body) = get_json(&app, &viewer, "/api/v1/alerts/timeseries?cidr=not-a-cidr").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "unavailable");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn status_truncated_when_more_than_5000_alerts() {
    let database = unique_database();
    let clickhouse = clickhouse_config(&database);
    let _guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {}", clickhouse.database))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let sqlite = seeded_sqlite().await;
    let app = app_for(clickhouse.clone(), sqlite).await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;
    let target = create_target(&app, &analyst, "ip", "10.8.8.8").await;
    let id = target["id"].as_str().unwrap().to_owned();

    let now = Utc::now();
    let now = now - ChronoDuration::microseconds(i64::from(now.timestamp_subsec_micros()));
    let base = now - ChronoDuration::minutes(30);
    let alerts: Vec<AlertRow> = (0..5001_u64)
        .map(|index| {
            alert_row(
                base + ChronoDuration::milliseconds(i64::try_from(index).unwrap()),
                900_000 + index,
                900_000 + index,
                "10.8.8.8",
                40000,
                "8.8.8.8",
                7777,
                "TCP",
                "tls",
                "network_attack",
                "bulk",
                2,
            )
        })
        .collect();
    insert_rows!(&store, "alerts", AlertRow, &alerts);

    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["status"], "ok");
    assert_eq!(hits["alerts"]["count"], 5001);
    assert_eq!(hits["alerts"]["status_truncated"], true);
    assert_eq!(
        hits["alerts"]["by_status"],
        serde_json::json!([{"status": "open", "count": 5000}])
    );
    assert_eq!(hits["alerts"]["recent_truncated"], true);
    assert_eq!(hits["alerts"]["recent"].as_array().unwrap().len(), 10);
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn match_scan_cursor_boundaries_against_clickhouse() {
    let database = unique_database();
    let clickhouse = clickhouse_config(&database);
    let _guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let sqlite = seeded_sqlite().await;
    let app = app_for(clickhouse.clone(), sqlite.clone()).await;
    let viewer = login(&app, "viewer1").await;
    let now = Utc::now();
    let now = now - ChronoDuration::microseconds(i64::from(now.timestamp_subsec_micros()));
    let base = now - ChronoDuration::days(2);

    // 1000 ip targets ordered by updated_at DESC: index 999 is newest, index
    // 0 is oldest.
    let mut tx = sqlite.pool().begin().await.unwrap();
    for index in 0..1000_u64 {
        let value = format!("10.40.{}.{}", index / 256, index % 256);
        let updated = (base + ChronoDuration::seconds(i64::try_from(index).unwrap()))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, created_at, updated_at) \
             VALUES (?, 'ip', ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&value)
        .bind(&value)
        .bind(&updated)
        .bind(&updated)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut alerts = vec![
        alert_row(
            now - ChronoDuration::hours(1),
            990_001,
            990_001,
            "10.40.3.231",
            40000,
            "8.8.8.8",
            5555,
            "TCP",
            "tls",
            "network_attack",
            "scan-999",
            2,
        ),
        alert_row(
            now - ChronoDuration::hours(1),
            990_002,
            990_002,
            "10.40.3.230",
            40000,
            "8.8.8.8",
            5555,
            "TCP",
            "tls",
            "network_attack",
            "scan-998",
            2,
        ),
    ];
    insert_rows!(&store, "alerts", AlertRow, &alerts);

    // (1) Exactly 1000 rows, page full at 2 matches, no later match: no
    // next_cursor (no empty trailing page).
    let (status, page) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=alerts&limit=2&days=7",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(page["items"][0]["value"], "10.40.3.231");
    assert_eq!(page["items"][1]["value"], "10.40.3.230");
    assert!(
        page.get("next_cursor").is_none(),
        "exhausted scan must not emit a trailing cursor: {page}"
    );

    // (3)+(4) One more match after the page: next_cursor points to the last
    // returned item and the next page is non-empty; after it no cursor.
    alerts.push(alert_row(
        now - ChronoDuration::hours(1),
        990_003,
        990_003,
        "10.40.3.229",
        40000,
        "8.8.8.8",
        5555,
        "TCP",
        "tls",
        "network_attack",
        "scan-997",
        2,
    ));
    insert_rows!(&store, "alerts", AlertRow, &alerts[2..]);
    let (status, page1) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=alerts&limit=2&days=7",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("next cursor when another match exists")
        .to_owned();
    let (status, page2) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets?match=alerts&limit=2&days=7&cursor={cursor}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["items"][0]["value"], "10.40.3.229");
    assert!(page2.get("next_cursor").is_none(), "{page2}");

    // (2) Rows inserted outside the API beyond 1000, with the only remaining
    // match older than all 1000 rows: a not-full page scan still reaches it.
    let mut tx = sqlite.pool().begin().await.unwrap();
    for extra in 0..5_u64 {
        let value = format!("10.41.0.{extra}");
        let updated = (base - ChronoDuration::seconds(i64::try_from(extra + 1).unwrap()))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, created_at, updated_at) \
             VALUES (?, 'ip', ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&value)
        .bind(&value)
        .bind(&updated)
        .bind(&updated)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let extra_alert = alert_row(
        now - ChronoDuration::hours(1),
        990_004,
        990_004,
        "10.41.0.2",
        40000,
        "8.8.8.8",
        5555,
        "TCP",
        "tls",
        "network_attack",
        "scan-extra",
        2,
    );
    insert_rows!(&store, "alerts", AlertRow, &[extra_alert]);

    let (status, page) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=alerts&limit=5&days=7",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let values: BTreeSet<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        values,
        BTreeSet::from(["10.40.3.231", "10.40.3.230", "10.40.3.229", "10.41.0.2"]),
        "{page}"
    );
    assert!(page.get("next_cursor").is_none(), "{page}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn hit_stats_match_filters_hits_and_cidr_filters_work_against_clickhouse() {
    let database = unique_database();
    let clickhouse = clickhouse_config(&database);
    let _guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let sqlite = seeded_sqlite().await;
    let app = app_for(clickhouse.clone(), sqlite.clone()).await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let now = Utc::now();
    let now = now - ChronoDuration::microseconds(i64::from(now.timestamp_subsec_micros()));
    let t_a = now - ChronoDuration::hours(1);
    let t_b = now - ChronoDuration::hours(2);
    let t_c = now - ChronoDuration::hours(3);
    let t_old = now - ChronoDuration::days(10);
    let t_many_base = now - ChronoDuration::hours(4);

    let mut alerts = vec![
        // ip 10.0.0.1: three window rows (one self-loop) + one old row.
        alert_row(
            t_a,
            1001,
            2001,
            "10.0.0.1",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            "network_attack",
            "sig-1",
            1,
        ),
        alert_row(
            t_b,
            1002,
            2002,
            "8.8.8.8",
            40000,
            "10.0.0.1",
            80,
            "TCP",
            "http",
            "scan_probe",
            "sig-2",
            2,
        ),
        alert_row(
            t_c, 1003, 2003, "10.0.0.1", 40000, "10.0.0.1", 443, "TCP", "tls", "other", "sig-self",
            4,
        ),
        alert_row(
            t_old,
            1501,
            2501,
            "10.0.0.1",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            "network_attack",
            "sig-old",
            1,
        ),
        // IPv6 target.
        alert_row(
            t_a,
            1301,
            2301,
            "2001:db8::1",
            40000,
            "2001:db8::2",
            443,
            "TCP",
            "tls",
            "network_attack",
            "sig-v6-a",
            2,
        ),
        alert_row(
            t_b,
            1302,
            2302,
            "2001:db8::2",
            40000,
            "2001:db8::1",
            80,
            "TCP",
            "http",
            "scan_probe",
            "sig-v6-b",
            3,
        ),
        // Overlapping CIDR rows.
        alert_row(
            t_a,
            1101,
            2101,
            "10.1.2.5",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            "network_attack",
            "sig-cidr-1",
            2,
        ),
        alert_row(
            t_b,
            1102,
            2102,
            "8.8.8.8",
            40000,
            "10.1.2.5",
            80,
            "TCP",
            "http",
            "scan_probe",
            "sig-cidr-2",
            3,
        ),
        alert_row(
            t_c,
            1103,
            2103,
            "10.1.5.5",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            "network_attack",
            "sig-cidr-3",
            4,
        ),
        // Port target 8443: only destination-port 8443 matches.
        alert_row(
            t_a,
            1201,
            2201,
            "10.2.0.1",
            12345,
            "10.2.0.2",
            8443,
            "TCP",
            "tls",
            "network_attack",
            "sig-port",
            2,
        ),
        alert_row(
            t_b,
            1202,
            2202,
            "10.2.0.3",
            8443,
            "10.2.0.4",
            80,
            "TCP",
            "http",
            "scan_probe",
            "sig-src-port",
            4,
        ),
    ];
    // 12 alerts for 10.0.0.50 to exercise recent_truncated.
    for index in 0..12_u64 {
        alerts.push(alert_row(
            t_many_base + ChronoDuration::seconds(i64::try_from(index).unwrap()),
            3001 + index,
            4001 + index,
            "10.0.0.50",
            40000,
            "8.8.8.8",
            9999,
            "TCP",
            "tls",
            "network_attack",
            "sig-many",
            if index % 2 == 0 { 2 } else { 3 },
        ));
    }
    insert_rows!(&store, "alerts", AlertRow, &alerts);

    let flows = vec![
        flow_row(
            t_a,
            2001,
            "10.0.0.1",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (100, 200),
            (1, 2),
        ),
        flow_row(
            t_b,
            2002,
            "8.8.8.8",
            40000,
            "10.0.0.1",
            80,
            "TCP",
            "http",
            (30, 40),
            (2, 3),
        ),
        flow_row(
            t_c,
            2003,
            "10.0.0.1",
            40000,
            "10.0.0.1",
            443,
            "TCP",
            "tls",
            (5, 5),
            (1, 1),
        ),
        flow_row(
            t_old,
            2099,
            "10.0.0.1",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (900, 900),
            (9, 9),
        ),
        flow_row(
            t_a,
            2030,
            "2001:db8::1",
            40000,
            "2001:db8::2",
            443,
            "TCP",
            "tls",
            (20, 30),
            (2, 3),
        ),
        flow_row(
            t_a,
            2010,
            "10.1.2.5",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (11, 12),
            (1, 1),
        ),
        flow_row(
            t_b,
            2011,
            "8.8.8.8",
            40000,
            "10.1.2.5",
            80,
            "TCP",
            "http",
            (13, 14),
            (1, 1),
        ),
        flow_row(
            t_c,
            2012,
            "10.1.5.5",
            40000,
            "8.8.8.8",
            443,
            "TCP",
            "tls",
            (15, 16),
            (1, 1),
        ),
        flow_row(
            t_a,
            2020,
            "10.2.0.1",
            40000,
            "10.2.0.2",
            8443,
            "TCP",
            "tls",
            (100, 50),
            (3, 2),
        ),
        flow_row(
            t_b,
            2021,
            "10.2.0.3",
            8443,
            "10.2.0.4",
            80,
            "TCP",
            "http",
            (70, 70),
            (1, 1),
        ),
    ];
    insert_rows!(&store, "flows", FlowRow, &flows);

    let mut dns = vec![
        dns_row(
            t_a,
            5001,
            "10.3.0.1",
            "8.8.8.8",
            "example.com",
            &["93.184.216.34"],
        ),
        dns_row(
            t_b,
            5002,
            "10.3.0.1",
            "8.8.8.8",
            "Api.Example.com",
            &["93.184.216.35"],
        ),
        dns_row(
            t_a,
            5003,
            "10.3.0.1",
            "8.8.8.8",
            "notexample.com",
            &["1.1.1.1"],
        ),
        dns_row(
            t_old,
            5004,
            "10.3.0.1",
            "8.8.8.8",
            "example.com",
            &["93.184.216.36"],
        ),
        dns_row(
            t_a,
            5005,
            "10.3.0.1",
            "8.8.8.8",
            "unrelated.invalid",
            &["1.2.3.4"],
        ),
    ];
    for index in 0..12_u64 {
        dns.push(dns_row(
            t_many_base + ChronoDuration::seconds(i64::try_from(index).unwrap()),
            5100 + index,
            "10.3.0.2",
            "8.8.8.8",
            "burst.test",
            &["9.9.9.9"],
        ));
    }
    insert_rows!(&store, "dns", DnsRow, &dns);
    let tls = vec![
        tls_row(
            t_a,
            6001,
            "10.3.0.1",
            "10.3.0.2",
            "sub.example.com",
            "TLSv1.3",
            "ja3-a",
        ),
        tls_row(
            t_b,
            6002,
            "10.3.0.1",
            "10.3.0.2",
            "unrelated.invalid",
            "TLSv1.2",
            "ja3-b",
        ),
    ];
    insert_rows!(&store, "tls", TlsRow, &tls);
    let http = vec![
        http_row(
            t_c,
            7001,
            "10.3.0.1",
            "10.3.0.2",
            "example.com",
            "GET",
            "/index",
            200,
        ),
        http_row(
            t_a,
            7002,
            "10.3.0.1",
            "10.3.0.2",
            "bad-example.com",
            "GET",
            "/",
            200,
        ),
    ];
    insert_rows!(&store, "http", HttpRow, &http);

    for (alert_id, status) in [
        ("1001", "acknowledged"),
        ("1002", "closed"),
        ("7001", "false_positive"),
    ] {
        sqlx::query("INSERT INTO alert_state (id, alert_id, status) VALUES (?, ?, ?)")
            .bind(format!("state-{alert_id}"))
            .bind(alert_id)
            .bind(status)
            .execute(sqlite.pool())
            .await
            .unwrap();
    }

    let mut ids = std::collections::HashMap::new();
    for (kind, value) in [
        ("ip", "10.0.0.1"),
        ("ip", "10.0.0.50"),
        ("ip", "10.0.0.99"),
        ("ip", "2001:db8::1"),
        ("cidr", "10.1.0.0/16"),
        ("cidr", "10.1.2.0/24"),
        ("cidr", "10.9.0.0/16"),
        ("port", "8443"),
        ("port", "22"),
        ("domain", "example.com"),
        ("domain", "other.test"),
        ("domain", "burst.test"),
    ] {
        let created = create_target(&app, &analyst, kind, value).await;
        ids.insert(value.to_owned(), created["id"].as_str().unwrap().to_owned());
    }

    // --- list stats (days=7) ------------------------------------------------
    let (status, list) =
        get_json(&app, &viewer, "/api/v1/watchlist/targets?days=7&limit=200").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["window_days"], 7);
    assert_eq!(list["stats_status"], "ok");
    assert!(list["stats_at"].is_string());
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 12);
    let by_value = |value: &str| {
        items
            .iter()
            .find(|item| item["value"] == value)
            .unwrap_or_else(|| panic!("missing target {value}: {list}"))
    };
    let stats_of = |value: &str| &by_value(value)["stats"];

    let ip_stats = stats_of("10.0.0.1");
    assert_eq!(ip_stats["alerts_status"], "ok");
    assert_eq!(ip_stats["alerts"]["count"], 3);
    assert_eq!(ip_stats["alerts"]["first_at"], rfc(t_c));
    assert_eq!(ip_stats["alerts"]["last_at"], rfc(t_a));
    assert_eq!(ip_stats["traffic_status"], "ok");
    assert_eq!(ip_stats["traffic"]["count"], 3);
    assert_eq!(ip_stats["traffic"]["first_at"], rfc(t_c));
    assert_eq!(ip_stats["traffic"]["last_at"], rfc(t_a));
    assert_eq!(ip_stats["hit"], true);
    assert_eq!(ip_stats["last_hit_at"], rfc(t_a));

    let many_stats = stats_of("10.0.0.50");
    assert_eq!(many_stats["alerts"]["count"], 12);
    assert_eq!(many_stats["traffic"]["count"], 0);
    assert!(many_stats["traffic"]["first_at"].is_null());
    assert_eq!(many_stats["hit"], true);

    let none_stats = stats_of("10.0.0.99");
    assert_eq!(none_stats["alerts"]["count"], 0);
    assert_eq!(none_stats["traffic"]["count"], 0);
    assert_eq!(none_stats["hit"], false);
    assert!(none_stats["last_hit_at"].is_null());

    let v6_stats = stats_of("2001:db8::1");
    assert_eq!(v6_stats["alerts"]["count"], 2);
    assert_eq!(v6_stats["traffic"]["count"], 1);
    assert_eq!(v6_stats["hit"], true);

    // Overlapping CIDRs each count their own matches.
    let wide_stats = stats_of("10.1.0.0/16");
    let narrow_stats = stats_of("10.1.2.0/24");
    assert_eq!(wide_stats["alerts"]["count"], 3);
    assert_eq!(wide_stats["traffic"]["count"], 3);
    assert_eq!(narrow_stats["alerts"]["count"], 2);
    assert_eq!(narrow_stats["traffic"]["count"], 2);
    assert_eq!(narrow_stats["alerts"]["last_at"], rfc(t_a));
    assert_eq!(narrow_stats["traffic"]["last_at"], rfc(t_a));

    let port_stats = stats_of("8443");
    assert_eq!(port_stats["alerts"]["count"], 1);
    assert_eq!(port_stats["traffic"]["count"], 1);
    assert_eq!(stats_of("22")["hit"], false);

    let domain_stats = stats_of("example.com");
    assert_eq!(domain_stats["alerts_status"], "unsupported");
    assert!(domain_stats["alerts"].is_null());
    assert_eq!(domain_stats["traffic_status"], "ok");
    assert_eq!(domain_stats["traffic"]["count"], 4);
    assert_eq!(domain_stats["traffic"]["first_at"], rfc(t_c));
    assert_eq!(domain_stats["traffic"]["last_at"], rfc(t_a));
    assert_eq!(domain_stats["hit"], true);
    assert_eq!(domain_stats["last_hit_at"], rfc(t_a));
    let other_domain = stats_of("other.test");
    assert_eq!(other_domain["alerts_status"], "unsupported");
    assert_eq!(other_domain["traffic"]["count"], 0);
    assert_eq!(other_domain["hit"], false);
    assert_eq!(stats_of("burst.test")["traffic"]["count"], 12);

    // --- days window boundary -------------------------------------------------
    let (status, list30) =
        get_json(&app, &viewer, "/api/v1/watchlist/targets?days=30&limit=200").await;
    assert_eq!(status, StatusCode::OK, "{list30}");
    let items30 = list30["items"].as_array().unwrap();
    let value30 = |value: &str| {
        items30
            .iter()
            .find(|item| item["value"] == value)
            .unwrap()
            .clone()
    };
    assert_eq!(value30("10.0.0.1")["stats"]["alerts"]["count"], 4);
    assert_eq!(
        value30("10.0.0.1")["stats"]["alerts"]["first_at"],
        rfc(t_old)
    );
    assert_eq!(value30("10.0.0.1")["stats"]["traffic"]["count"], 4);
    assert_eq!(value30("example.com")["stats"]["traffic"]["count"], 5);

    // --- match filters --------------------------------------------------------
    let cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "/api/v1/watchlist/targets?match=hit&limit=200",
            vec![
                "10.0.0.1",
                "10.0.0.50",
                "2001:db8::1",
                "10.1.0.0/16",
                "10.1.2.0/24",
                "8443",
                "example.com",
                "burst.test",
            ],
        ),
        (
            "/api/v1/watchlist/targets?match=no_hit&limit=200",
            vec!["10.0.0.99", "10.9.0.0/16", "22", "other.test"],
        ),
        (
            "/api/v1/watchlist/targets?match=alerts&limit=200",
            vec![
                "10.0.0.1",
                "10.0.0.50",
                "2001:db8::1",
                "10.1.0.0/16",
                "10.1.2.0/24",
                "8443",
            ],
        ),
        (
            "/api/v1/watchlist/targets?match=traffic&limit=200",
            vec![
                "10.0.0.1",
                "2001:db8::1",
                "10.1.0.0/16",
                "10.1.2.0/24",
                "8443",
                "example.com",
                "burst.test",
            ],
        ),
        (
            "/api/v1/watchlist/targets?match=no_traffic&limit=200",
            vec!["10.0.0.50", "10.0.0.99", "10.9.0.0/16", "22", "other.test"],
        ),
    ];
    for (uri, expected) in cases {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert_eq!(body["stats_status"], "ok", "{uri}: {body}");
        assert_eq!(body["window_days"], 7, "{uri}: {body}");
        assert_eq!(value_set(&body), expected_set(&expected), "{uri}: {body}");
    }

    // Only the metric groups required by the filter are queried.
    let (status, alerts_only) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=alerts&limit=200",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alerts_only}");
    for item in alerts_only["items"].as_array().unwrap() {
        assert_eq!(item["stats"]["alerts_status"], "ok", "{item}");
        assert_eq!(item["stats"]["traffic_status"], "unavailable", "{item}");
    }
    let (status, traffic_only) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=traffic&limit=200",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{traffic_only}");
    for item in traffic_only["items"].as_array().unwrap() {
        assert_eq!(item["stats"]["traffic_status"], "ok", "{item}");
        if item["target_type"] == "domain" {
            assert_eq!(item["stats"]["alerts_status"], "unsupported", "{item}");
        } else {
            assert_eq!(item["stats"]["alerts_status"], "unavailable", "{item}");
        }
    }

    // Match pagination follows the cursor across pages.
    let mut collected = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("/api/v1/watchlist/targets?match=hit&limit=3&cursor={cursor}"),
            None => "/api/v1/watchlist/targets?match=hit&limit=3".to_owned(),
        };
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        for item in body["items"].as_array().unwrap() {
            assert!(
                collected.insert(item["value"].as_str().unwrap().to_owned()),
                "duplicate across pages: {uri}"
            );
        }
        pages += 1;
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
        assert!(pages < 10, "cursor loop");
    }
    assert_eq!(pages, 3);
    assert_eq!(
        collected,
        expected_set(&[
            "10.0.0.1",
            "10.0.0.50",
            "2001:db8::1",
            "10.1.0.0/16",
            "10.1.2.0/24",
            "8443",
            "example.com",
            "burst.test",
        ])
    );

    // --- hits: ip 10.0.0.1 ----------------------------------------------------
    let ip_id = &ids["10.0.0.1"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{ip_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["target"]["value"], "10.0.0.1");
    assert!(hits["target"].get("stats").is_none(), "{hits}");
    assert_eq!(hits["window"]["days"], 7);
    assert!(hits["window"]["from"].is_string());
    assert!(hits["window"]["to"].is_string());
    assert_eq!(hits["stats"]["alerts_status"], "ok");
    assert_eq!(hits["stats"]["alerts"]["count"], 3);
    assert_eq!(hits["stats"]["traffic_status"], "ok");
    assert_eq!(hits["stats"]["traffic"]["count"], 3);
    assert_eq!(hits["stats"]["hit"], true);
    assert_eq!(hits["alerts"]["status"], "ok");
    assert_eq!(hits["alerts"]["count"], 3);
    assert_eq!(hits["alerts"]["first_at"], rfc(t_c));
    assert_eq!(hits["alerts"]["last_at"], rfc(t_a));
    assert_eq!(
        hits["alerts"]["by_severity"],
        serde_json::json!([
            {"severity": "critical", "count": 1},
            {"severity": "high", "count": 1},
            {"severity": "low", "count": 1}
        ])
    );
    assert_eq!(
        hits["alerts"]["by_status"],
        serde_json::json!([
            {"status": "open", "count": 1},
            {"status": "acknowledged", "count": 1},
            {"status": "closed", "count": 1}
        ])
    );
    assert_eq!(hits["alerts"]["status_truncated"], false);
    assert_eq!(hits["alerts"]["recent_truncated"], false);
    let recent = hits["alerts"]["recent"].as_array().unwrap();
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0]["alert_id"], "1001");
    assert_eq!(recent[0]["ts"], rfc(t_a));
    assert_eq!(recent[0]["severity"], "critical");
    assert_eq!(recent[0]["event_type"], "network_attack");
    assert_eq!(recent[0]["signature"], "sig-1");
    assert_eq!(recent[0]["src_ip"], "10.0.0.1");
    assert_eq!(recent[0]["dst_ip"], "8.8.8.8");
    assert_eq!(recent[0]["src_port"], 40000);
    assert_eq!(recent[0]["dst_port"], 443);
    assert_eq!(recent[0]["proto"], "TCP");
    assert_eq!(recent[0]["triage_status"], "acknowledged");
    assert_eq!(recent[1]["alert_id"], "1002");
    assert_eq!(recent[1]["severity"], "high");
    assert_eq!(recent[1]["triage_status"], "closed");
    assert_eq!(recent[2]["alert_id"], "1003");
    assert_eq!(recent[2]["severity"], "low");
    assert_eq!(recent[2]["triage_status"], "open");
    assert_eq!(recent[2]["src_ip"], "10.0.0.1");
    assert_eq!(recent[2]["dst_ip"], "10.0.0.1");
    assert_eq!(hits["traffic"]["status"], "ok");
    assert_eq!(hits["traffic"]["kind"], "flows");
    assert_eq!(hits["traffic"]["count"], 3);
    assert_eq!(hits["traffic"]["first_at"], rfc(t_c));
    assert_eq!(hits["traffic"]["last_at"], rfc(t_a));
    assert_eq!(hits["traffic"]["bytes"], 380);
    assert_eq!(hits["traffic"]["packets"], 10);
    assert_eq!(hits["traffic"]["recent_truncated"], false);
    let traffic_recent = hits["traffic"]["recent"].as_array().unwrap();
    assert_eq!(traffic_recent.len(), 3);
    assert_eq!(traffic_recent[0]["source"], "flows");
    assert_eq!(traffic_recent[0]["flow_id"], "2001");
    assert_eq!(traffic_recent[0]["ts"], rfc(t_a));
    assert_eq!(traffic_recent[0]["src_ip"], "10.0.0.1");
    assert_eq!(traffic_recent[0]["dst_ip"], "8.8.8.8");
    assert_eq!(traffic_recent[0]["proto"], "TCP");
    assert_eq!(traffic_recent[0]["app_proto"], "tls");
    assert_eq!(traffic_recent[0]["bytes"], 300);
    assert_eq!(traffic_recent[0]["packets"], 3);
    assert!(traffic_recent[0]["domain"].is_null());
    assert!(traffic_recent[0]["detail"].is_null());

    // --- hits: ip 10.0.0.50 (recent truncation, traffic zero) -----------------
    let many_id = &ids["10.0.0.50"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{many_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["count"], 12);
    assert_eq!(hits["alerts"]["recent_truncated"], true);
    assert_eq!(hits["alerts"]["recent"].as_array().unwrap().len(), 10);
    assert_eq!(hits["alerts"]["recent"][0]["alert_id"], "3012");
    assert_eq!(hits["alerts"]["status_truncated"], false);
    assert_eq!(
        hits["alerts"]["by_status"],
        serde_json::json!([{"status": "open", "count": 12}])
    );
    assert_eq!(hits["traffic"]["status"], "ok");
    assert_eq!(hits["traffic"]["count"], 0);
    assert_eq!(hits["traffic"]["recent"], serde_json::json!([]));
    assert_eq!(hits["stats"]["hit"], true);

    // --- hits: overlapping CIDR and port --------------------------------------
    let wide_id = &ids["10.1.0.0/16"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{wide_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["count"], 3);
    assert_eq!(hits["traffic"]["count"], 3);
    assert_eq!(hits["traffic"]["bytes"], 11 + 12 + 13 + 14 + 15 + 16);
    let narrow_id = &ids["10.1.2.0/24"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{narrow_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["count"], 2);
    assert_eq!(hits["traffic"]["count"], 2);
    assert_eq!(hits["traffic"]["bytes"], 11 + 12 + 13 + 14);

    let port_id = &ids["8443"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{port_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["count"], 1);
    assert_eq!(hits["alerts"]["recent"][0]["alert_id"], "1201");
    assert_eq!(hits["traffic"]["count"], 1);
    assert_eq!(hits["traffic"]["bytes"], 150);
    assert_eq!(hits["traffic"]["packets"], 5);
    assert_eq!(hits["traffic"]["recent"][0]["flow_id"], "2020");

    // --- hits: IPv6 target ----------------------------------------------------
    let v6_id = &ids["2001:db8::1"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{v6_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["count"], 2);
    assert_eq!(hits["traffic"]["count"], 1);
    assert_eq!(hits["traffic"]["recent"][0]["src_ip"], "2001:db8::1");

    // --- hits: domain events --------------------------------------------------
    let domain_id = &ids["example.com"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{domain_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["status"], "unsupported");
    assert_eq!(hits["alerts"]["count"], 0);
    assert_eq!(hits["alerts"]["by_severity"], serde_json::json!([]));
    assert_eq!(hits["alerts"]["by_status"], serde_json::json!([]));
    assert_eq!(hits["alerts"]["status_truncated"], false);
    assert_eq!(hits["alerts"]["recent"], serde_json::json!([]));
    assert_eq!(hits["alerts"]["recent_truncated"], false);
    assert_eq!(hits["stats"]["alerts_status"], "unsupported");
    assert!(hits["stats"]["alerts"].is_null());
    assert_eq!(hits["traffic"]["status"], "ok");
    assert_eq!(hits["traffic"]["kind"], "events");
    assert_eq!(hits["traffic"]["count"], 4);
    assert_eq!(hits["traffic"]["first_at"], rfc(t_c));
    assert_eq!(hits["traffic"]["last_at"], rfc(t_a));
    assert!(hits["traffic"]["bytes"].is_null());
    assert!(hits["traffic"]["packets"].is_null());
    assert_eq!(hits["traffic"]["recent_truncated"], false);
    let recent = hits["traffic"]["recent"].as_array().unwrap();
    assert_eq!(recent.len(), 4);
    let sources: BTreeSet<&str> = recent
        .iter()
        .map(|item| item["source"].as_str().unwrap())
        .collect();
    assert_eq!(sources, BTreeSet::from(["dns", "tls", "http"]));
    let dns_sample = recent
        .iter()
        .find(|item| item["source"] == "dns" && item["domain"] == "example.com")
        .expect("dns sample");
    assert_eq!(dns_sample["detail"], "A NOERROR 93.184.216.34");
    assert!(dns_sample["bytes"].is_null());
    assert!(dns_sample["packets"].is_null());
    assert_eq!(dns_sample["proto"], "UDP");
    assert_eq!(dns_sample["app_proto"], "dns");
    let tls_sample = recent
        .iter()
        .find(|item| item["source"] == "tls")
        .expect("tls sample");
    assert_eq!(tls_sample["domain"], "sub.example.com");
    assert_eq!(tls_sample["detail"], "TLSv1.3 ja3-a");
    let http_sample = recent
        .iter()
        .find(|item| item["source"] == "http")
        .expect("http sample");
    assert_eq!(http_sample["domain"], "example.com");
    assert_eq!(http_sample["detail"], "GET /index 200");
    assert_eq!(hits["stats"]["hit"], true);

    let (status, hits30) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{domain_id}/hits?days=30"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits30}");
    assert_eq!(hits30["window"]["days"], 30);
    assert_eq!(hits30["traffic"]["count"], 5);

    let burst_id = &ids["burst.test"];
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{burst_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["traffic"]["count"], 12);
    assert_eq!(hits["traffic"]["recent_truncated"], true);
    assert_eq!(hits["traffic"]["recent"].as_array().unwrap().len(), 10);

    // --- /alerts?cidr= and /flows?cidr= --------------------------------------
    let from = ts_secs(now - ChronoDuration::hours(5));
    let to = ts_secs(now + ChronoDuration::minutes(1));
    let window = format!("from={from}&to={to}");
    let (status, alerts) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?cidr=10.1.0.0/16&limit=50&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alerts}");
    let alert_ids: BTreeSet<&str> = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        alert_ids,
        BTreeSet::from(["1101", "1102", "1103"]),
        "{alerts}"
    );

    let (status, alerts) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?cidr=10.1.0.0/16&src_ip=10.1.2.5&limit=50&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alerts}");
    let alert_ids: BTreeSet<&str> = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(alert_ids, BTreeSet::from(["1101"]));

    let (status, alerts) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?cidr=2001:db8::/64&limit=50&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alerts}");
    let alert_ids: BTreeSet<&str> = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alert_id"].as_str().unwrap())
        .collect();
    assert_eq!(alert_ids, BTreeSet::from(["1301", "1302"]));

    let (status, flows) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/flows?cidr=10.1.0.0/16&limit=50&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{flows}");
    let flow_ids: BTreeSet<&str> = flows["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["flow_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        flow_ids,
        BTreeSet::from(["2010", "2011", "2012"]),
        "{flows}"
    );

    let (status, flows) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/flows?cidr=10.1.0.0/16&ip=10.1.2.5&limit=50&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{flows}");
    let flow_ids: BTreeSet<&str> = flows["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["flow_id"].as_str().unwrap())
        .collect();
    assert_eq!(flow_ids, BTreeSet::from(["2010", "2011"]));
}
