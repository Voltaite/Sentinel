//! `GET /api/v1/dashboard` route, RBAC, validation and aggregation tests.
//!
//! The non-ignored tests need no ClickHouse: they check 401/400 handling and
//! the fixed 503 message when ClickHouse is unreachable. The live test is
//! ignored by default and uses its own ClickHouse database
//! (`sentinel_p3_dashboard_test`), never the production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test dashboard -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::AlertRow;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const TEST_DATABASE: &str = "sentinel_p3_dashboard_test";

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
async fn dashboard_requires_auth_validates_filters_and_reports_unavailable() {
    let app = app_with_clickhouse(clickhouse_config("sentinel")).await;

    // Unauthenticated callers are stopped by the shared RBAC middleware.
    let response = app.clone().oneshot(get("/api/v1/dashboard")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"]["code"], "unauthorized");

    let viewer = login(&app, "viewer1").await;

    // `/alerts` filter validation is reused before any ClickHouse query.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/dashboard?severity=high"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "severity");

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/dashboard?from=2026-12-14T02:00:00Z&to=2026-12-14T01:00:00Z"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "from");

    // Unreachable ClickHouse becomes 503 with the fixed message.
    let app = app_with_clickhouse(ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        ..ClickHouseConfig::default()
    })
    .await;
    let viewer = login(&app, "viewer1").await;
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/dashboard"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unavailable");
    assert_eq!(body["error"]["message"], "clickhouse is unavailable");

    // Oversized windows are rejected before any ClickHouse query.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/dashboard?from=2024-01-01T00:00:00Z&to=2026-12-14T00:00:00Z"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "from");
    assert!(body["error"]["message"].as_str().unwrap().contains("366"));

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/dashboard?from=2020-01-01T00:00:00Z"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "from");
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
        signature_id: 9001,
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

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_ts(value: &serde_json::Value) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value.as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn dashboard_aggregates_empty_and_populated_windows() {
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

    // 1. Empty database: valid zero-value structure, never 500.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/dashboard"), &viewer))
        .await
        .unwrap();
    let status = response.status();
    let empty = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    let empty_from = parse_ts(&empty["window"]["from"]);
    let empty_to = parse_ts(&empty["window"]["to"]);
    assert_eq!(empty_to - empty_from, ChronoDuration::hours(24));
    assert_eq!(empty["window"]["bucket_seconds"], 3600);
    assert_eq!(empty["workbench"]["total_alerts"], 0);
    assert_eq!(empty["workbench"]["high_alerts"], 0);
    assert_eq!(empty["workbench"]["pending_alerts"], 0);
    assert_eq!(empty["workbench"]["triage_truncated"], false);
    assert_eq!(
        empty["workbench"]["status_counts"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(empty["top_sources"].as_array().unwrap().is_empty());
    assert!(empty["top_targets"].as_array().unwrap().is_empty());
    assert!(empty["event_types"].as_array().unwrap().is_empty());
    assert_eq!(empty["event_type_total"], 0);
    assert!(empty["trend"].as_array().unwrap().is_empty());
    assert!(empty["recent_events"].as_array().unwrap().is_empty());
    assert!(empty["sankey"]["nodes"].as_array().unwrap().is_empty());
    assert!(empty["sankey"]["links"].as_array().unwrap().is_empty());

    // 2. Fixture: current window [from, to) (2 hours) and a preceding window.
    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(2);
    let rows = vec![
        test_alert(
            from + ChronoDuration::minutes(10),
            1001,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            1,
            "",
        ),
        test_alert(
            from + ChronoDuration::minutes(20),
            1002,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            2,
            "",
        ),
        test_alert(
            from + ChronoDuration::minutes(70),
            1003,
            [10, 0, 0, 2],
            [10, 0, 0, 20],
            22,
            "mining",
            1,
            "db",
        ),
        // Previous equal-length window: [from - 2h, from).
        test_alert(
            from - ChronoDuration::minutes(30),
            1004,
            [10, 0, 0, 3],
            [10, 0, 0, 20],
            22,
            "scan_probe",
            2,
            "db",
        ),
        // Older than the default 24h window, so the no-params request excludes it.
        test_alert(
            base - ChronoDuration::hours(25),
            9999,
            [10, 0, 0, 9],
            [10, 0, 0, 99],
            8080,
            "scan_probe",
            1,
            "",
        ),
    ];
    insert_test_alerts(&store, &rows).await;

    sqlx::query(
        "INSERT INTO assets (id, name, asset_type, asset_group) \
         VALUES ('a-web', 'web', 'host', 'dmz'), ('a-db', 'db', 'host', 'data')",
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
         VALUES ('s-1', '1002', 'acknowledged'), ('s-2', '1003', 'closed'), \
                ('s-3', '1004', 'acknowledged')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();

    // 2a. No from/to: fixed 24h window ending now, independent of filters.
    //     Alert 9999 is 25h old and must not be counted; state 1004 is inside
    //     the 24h window but outside the explicit current window below.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/dashboard"), &viewer))
        .await
        .unwrap();
    let status = response.status();
    let default_window_body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{default_window_body}");
    let default_from = parse_ts(&default_window_body["window"]["from"]);
    let default_to = parse_ts(&default_window_body["window"]["to"]);
    assert_eq!(default_to - default_from, ChronoDuration::hours(24));
    assert_eq!(default_window_body["window"]["bucket_seconds"], 3600);
    assert_eq!(default_window_body["workbench"]["total_alerts"], 4);
    assert_eq!(default_window_body["workbench"]["pending_alerts"], 1);
    let default_statuses: std::collections::BTreeMap<String, u64> =
        default_window_body["workbench"]["status_counts"]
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
    assert_eq!(default_statuses["open"], 1);
    assert_eq!(default_statuses["acknowledged"], 2);
    assert_eq!(default_statuses["closed"], 1);
    assert_eq!(default_statuses["false_positive"], 0);
    assert!(
        !default_window_body["top_sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["src_ip"] == "10.0.0.9")
    );

    let uri = format!("/api/v1/dashboard?from={}&to={}", secs(from), secs(to));
    let response = app
        .clone()
        .oneshot(with_cookie(get(&uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;

    assert_eq!(body["window"]["bucket_seconds"], 300);
    assert_eq!(body["workbench"]["total_alerts"], 3);
    assert_eq!(body["workbench"]["high_alerts"], 2);
    assert_eq!(body["workbench"]["pending_alerts"], 1);
    let statuses: std::collections::BTreeMap<String, u64> = body["workbench"]["status_counts"]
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
    assert_eq!(statuses["open"], 1);
    assert_eq!(statuses["acknowledged"], 1);
    assert_eq!(statuses["closed"], 1);
    assert_eq!(statuses["false_positive"], 0);

    assert_eq!(body["event_type_total"], 3);
    let sources = body["top_sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0]["src_ip"], "10.0.0.1");
    assert_eq!(sources[0]["alert_count"], 2);
    assert_eq!(sources[0]["high_count"], 1);
    assert_eq!(
        sources[0]["last_seen"],
        (from + ChronoDuration::minutes(20)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    );

    let targets = body["top_targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["dst_ip"], "10.0.0.10");
    assert_eq!(targets[0]["dst_port"], 443);
    assert_eq!(targets[0]["asset_group"], "dmz");
    assert_eq!(targets[0]["alert_count"], 2);
    assert_eq!(targets[1]["dst_ip"], "10.0.0.20");
    assert_eq!(targets[1]["dst_port"], 22);
    assert_eq!(targets[1]["asset_group"], "data");
    assert_eq!(targets[1]["alert_count"], 1);

    let types = body["event_types"].as_array().unwrap();
    assert_eq!(types.len(), 2);
    assert_eq!(types[0]["event_type"], "scan_probe");
    assert_eq!(types[0]["alert_count"], 2);
    assert_eq!(types[0]["high_count"], 1);
    assert_eq!(types[0]["handled_count"], 1);
    assert_eq!(types[0]["previous_count"], 1);
    assert!((types[0]["handled_rate"].as_f64().unwrap() - 0.5).abs() < 1e-9);
    assert!((types[0]["change_rate"].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert_eq!(types[1]["event_type"], "mining");
    assert_eq!(types[1]["alert_count"], 1);
    assert_eq!(types[1]["handled_count"], 1);
    assert_eq!(types[1]["previous_count"], 0);
    assert!(types[1]["change_rate"].is_null());

    let trend = body["trend"].as_array().unwrap();
    assert_eq!(trend.len(), 24);
    let trend_total: u64 = trend
        .iter()
        .map(|point| point["alert_count"].as_u64().unwrap())
        .sum();
    let trend_high: u64 = trend
        .iter()
        .map(|point| point["high_count"].as_u64().unwrap())
        .sum();
    assert_eq!(trend_total, 3);
    assert_eq!(trend_high, 2);

    let recent = body["recent_events"].as_array().unwrap();
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0]["alert_id"], "1003");
    assert_eq!(recent[0]["status"], "closed");
    assert_eq!(recent[0]["signature"], "sig 1003");
    assert!(recent[0].get("signature_zh").is_some(), "{}", recent[0]);
    assert!(recent[0]["signature_zh"].is_null(), "{}", recent[0]);
    assert_eq!(recent[0]["src_ip"], "10.0.0.2");
    assert_eq!(recent[0]["dst_ip"], "10.0.0.20");
    assert_eq!(recent[0]["dst_port"], 22);
    assert_eq!(recent[0]["event_type"], "mining");
    assert_eq!(recent[0]["severity"], 1);
    assert_eq!(recent[1]["status"], "acknowledged");
    assert_eq!(recent[2]["status"], "open");

    let links = body["sankey"]["links"].as_array().unwrap();
    let link_value = |source: &str, target: &str| -> u64 {
        links
            .iter()
            .find(|link| link["source"] == source && link["target"] == target)
            .map_or(0, |link| link["value"].as_u64().unwrap())
    };
    assert_eq!(link_value("src:10.0.0.1", "type:scan_probe"), 2);
    assert_eq!(link_value("type:scan_probe", "target:10.0.0.10:443"), 2);
    assert_eq!(link_value("target:10.0.0.10:443", "group:dmz"), 2);
    assert_eq!(link_value("src:10.0.0.2", "type:mining"), 1);
    assert_eq!(link_value("type:mining", "target:10.0.0.20:22"), 1);
    assert_eq!(link_value("target:10.0.0.20:22", "group:data"), 1);
    assert_eq!(body["sankey"]["truncated"], false);

    // 3. The same filters as `/alerts` narrow every module and the comparison.
    let filtered_uri = format!(
        "/api/v1/dashboard?from={}&to={}&event_type=scan_probe",
        secs(from),
        secs(to)
    );
    let response = app
        .clone()
        .oneshot(with_cookie(get(&filtered_uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let filtered = body_json(response).await;
    assert_eq!(filtered["workbench"]["total_alerts"], 2);
    assert_eq!(filtered["top_sources"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["top_targets"].as_array().unwrap().len(), 1);
    let filtered_types = filtered["event_types"].as_array().unwrap();
    assert_eq!(filtered_types.len(), 1);
    assert_eq!(filtered_types[0]["event_type"], "scan_probe");
    assert_eq!(filtered_types[0]["alert_count"], 2);
    assert_eq!(filtered_types[0]["previous_count"], 1);

    // 4. Severity and asset filters narrow every module as well.
    let severity_uri = format!(
        "/api/v1/dashboard?from={}&to={}&severity=1",
        secs(from),
        secs(to)
    );
    let response = app
        .clone()
        .oneshot(with_cookie(get(&severity_uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let severity = body_json(response).await;
    assert_eq!(severity["workbench"]["total_alerts"], 2);
    assert_eq!(severity["workbench"]["high_alerts"], 2);
    assert_eq!(severity["top_sources"].as_array().unwrap().len(), 2);
    assert_eq!(severity["event_types"].as_array().unwrap().len(), 2);

    let asset_uri = format!(
        "/api/v1/dashboard?from={}&to={}&asset=db",
        secs(from),
        secs(to)
    );
    let response = app
        .clone()
        .oneshot(with_cookie(get(&asset_uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let asset = body_json(response).await;
    assert_eq!(asset["workbench"]["total_alerts"], 1);
    let asset_types = asset["event_types"].as_array().unwrap();
    assert_eq!(asset_types.len(), 1);
    assert_eq!(asset_types[0]["event_type"], "mining");
    let asset_targets = asset["top_targets"].as_array().unwrap();
    assert_eq!(asset_targets.len(), 1);
    assert_eq!(asset_targets[0]["dst_ip"], "10.0.0.20");
    assert_eq!(asset_targets[0]["asset_group"], "data");
}
