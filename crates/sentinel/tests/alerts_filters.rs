//! `/api/v1/alerts` and `/api/v1/dashboard` filter contract tests (S9).
//!
//! The non-ignored tests need no ClickHouse: they check the new filter
//! validation errors on both endpoints and that valid filters are accepted
//! before the query. The ignored live tests use isolated ClickHouse databases,
//! never the production `sentinel` database: `sentinel_p3_s9_test` for the S9
//! filter test and random `sentinel_alerts_list_it_*` databases (dropped via
//! `TestDatabaseGuard`) for the alert-list enrichment and 500-row limit tests.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test alerts_filters -- --ignored --nocapture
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
const TEST_DATABASE: &str = "sentinel_p3_s9_test";
const BIG_FLOW_ID: u64 = 1_234_567_890_123_456_789;
const MAX_FLOW_ID: u64 = 18_446_744_073_709_551_615;
const HIGH_FLOW_ID: u64 = 9_223_372_036_854_775_807;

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
async fn new_filter_validation_is_shared_by_alerts_and_dashboard() {
    let app = app_with_clickhouse(ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        ..ClickHouseConfig::default()
    })
    .await;
    let viewer = login(&app, "viewer1").await;

    let long_group = "g".repeat(257);
    let long_group_query = format!("asset_group={long_group}");
    let invalid_cases = [
        ("src_ip=not-an-ip", "src_ip"),
        ("src_ip=10.0.0.0%2F24", "src_ip"),
        ("src_ip=", "src_ip"),
        ("dst_ip=2001%3A%3A%3A1", "dst_ip"),
        ("dst_ip=", "dst_ip"),
        ("proto=%20", "proto"),
        ("dst_port=65536", "dst_port"),
        ("dst_port=abc", "dst_port"),
        ("dst_port=", "dst_port"),
        ("asset_group=", "asset_group"),
        ("asset_group=%20%20", "asset_group"),
        (long_group_query.as_str(), "asset_group"),
    ];
    for (query, field) in invalid_cases {
        for path in ["/api/v1/alerts", "/api/v1/dashboard"] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(with_cookie(get(&uri), &viewer))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = body_json(response).await;
            assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
            assert_eq!(body["error"]["field"], field, "{uri}");
        }
    }

    let long_proto = format!("proto={}", "a".repeat(65));
    for query in ["proto=%20", long_proto.as_str()] {
        for path in ["/api/v1/alerts", "/api/v1/dashboard"] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(with_cookie(get(&uri), &viewer))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(
                body_json(response).await["error"]["field"],
                "proto",
                "{uri}"
            );
        }
    }

    // Valid filters (including port 0 and exact empty proto for zero-tuple
    // rows) are accepted and reach ClickHouse (which is unreachable).
    for query in [
        "src_ip=10.0.0.1&dst_ip=%3A%3Affff%3A10.0.0.2&dst_port=443&asset_group=dmz",
        "dst_port=0",
        "dst_port=65535",
        "proto=TCP",
        "proto=",
    ] {
        for path in ["/api/v1/alerts", "/api/v1/dashboard"] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(with_cookie(get(&uri), &viewer))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert_eq!(body_json(response).await["error"]["code"], "unavailable");
        }
    }

    // The shared proto parser also accepts exact empty proto on timeseries.
    let uri = "/api/v1/alerts/timeseries?proto=";
    let response = app
        .clone()
        .oneshot(with_cookie(get(uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");
}

fn ipv4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn ipv6(a: [u8; 16]) -> [u8; 16] {
    a
}

#[allow(clippy::too_many_arguments)]
fn test_alert(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    dst_port: u16,
    event_type: &str,
    severity: u8,
    dst_asset: &str,
    asset_group: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip,
        src_port: 12345,
        dest_ip: dst_ip,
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
        asset_group: asset_group.to_owned(),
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

async fn get_json(app: &Router, cookie: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(with_cookie(get(uri), cookie))
        .await
        .unwrap();
    let status = response.status();
    let body = body_json(response).await;
    (status, body)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn flow_ids_are_strings_and_new_filters_push_down() {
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

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let ts = from + ChronoDuration::minutes(10);

    let v6_src: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_dst: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
    ];
    let rows = vec![
        test_alert(
            ts,
            2001,
            BIG_FLOW_ID,
            ipv4_mapped(10, 0, 0, 1),
            ipv4_mapped(10, 0, 0, 10),
            443,
            "scan_probe",
            1,
            "",
            "",
        ),
        test_alert(
            ts + ChronoDuration::minutes(1),
            2002,
            MAX_FLOW_ID,
            ipv4_mapped(10, 0, 0, 2),
            ipv4_mapped(10, 0, 0, 20),
            22,
            "mining",
            2,
            "db",
            "",
        ),
        test_alert(
            ts + ChronoDuration::minutes(2),
            2003,
            HIGH_FLOW_ID,
            v6_src,
            ipv6(v6_dst),
            0,
            "scan_probe",
            1,
            "",
            "",
        ),
        test_alert(
            ts + ChronoDuration::minutes(3),
            2004,
            111,
            ipv4_mapped(10, 0, 0, 4),
            ipv4_mapped(10, 0, 0, 30),
            80,
            "other",
            3,
            "legacy",
            "legacy-group",
        ),
    ];
    insert_test_alerts(&store, &rows).await;

    // A pcap row linked to alert 2001 through (sensor, flow, ts).
    store
        .client()
        .query(
            "INSERT INTO pcap \
             (ts, sensor_id, flow_id, signature_id, path, size, sha256, \
              first_pkt_ts, last_pkt_ts, packets, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', ?, 9001, \
                     '2026/12/16/2001.pcap.zst', 10, toFixedString(?, 64), \
                     fromUnixTimestamp64Micro(?, 'UTC'), \
                     fromUnixTimestamp64Micro(?, 'UTC'), 1, 0)",
        )
        .bind(ts.timestamp_micros())
        .bind(BIG_FLOW_ID)
        .bind("00".repeat(32))
        .bind(ts.timestamp_micros())
        .bind(ts.timestamp_micros())
        .execute()
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO assets (id, name, asset_type, asset_group) \
         VALUES ('a-web', 'web', 'host', 'dmz'), ('a-db', 'db', 'host', 'data'), \
                ('a-edge', 'edge', 'host', 'edge')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO asset_networks (id, asset_id, cidr) \
         VALUES ('n-web', 'a-web', '10.0.0.10/32'), ('n-edge', 'a-edge', '2001:db8:abcd::/48')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();

    let window = format!("from={}&to={}", secs(from), secs(to));

    // 1. Alert flow ids are decimal strings everywhere they are returned.
    let (status, list) = get_json(&app, &viewer, &format!("/api/v1/alerts?{window}")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "{list}");
    let find = |alert_id: &str| {
        items
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("missing alert {alert_id}: {list}"))
    };
    assert_eq!(find("2001")["flow_id"], BIG_FLOW_ID.to_string());
    assert_eq!(find("2002")["flow_id"], MAX_FLOW_ID.to_string());
    assert_eq!(find("2003")["flow_id"], HIGH_FLOW_ID.to_string());
    assert_eq!(find("2004")["flow_id"], "111");
    for item in items {
        assert!(item.get("signature_zh").is_some(), "{item}");
        assert!(item["signature_zh"].is_null(), "{item}");
        assert!(item.get("category_zh").is_some(), "{item}");
        assert!(item["category_zh"].is_null(), "{item}");
    }

    let detail_uri = format!(
        "/api/v1/alerts/2001?sensor_id=sensor-a&from={}&to={}",
        secs(from),
        secs(to)
    );
    let (status, detail) = get_json(&app, &viewer, &detail_uri).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["flow_id"], BIG_FLOW_ID.to_string());
    assert!(detail["signature_zh"].is_null(), "{detail}");
    assert!(detail["category_zh"].is_null(), "{detail}");

    let (status, related) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/2001/related?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{related}");
    assert_eq!(related["base"]["flow_id"], BIG_FLOW_ID.to_string());
    for group in ["same_flow", "same_five_tuple", "same_src", "same_dst"] {
        for item in related[group].as_array().unwrap() {
            assert!(item["flow_id"].is_string(), "{group}: {item}");
        }
    }

    let (status, timeline) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/2001/timeline?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{timeline}");
    assert_eq!(timeline["flow_id"], BIG_FLOW_ID.to_string());
    let timeline_items = timeline["items"].as_array().unwrap();
    assert!(!timeline_items.is_empty(), "{timeline}");
    for entry in timeline_items {
        assert_eq!(entry["flow_id"], BIG_FLOW_ID.to_string(), "{entry}");
        assert_eq!(entry["kind"], "alert", "{entry}");
        let summary = entry["summary"].as_str().unwrap_or_default();
        assert!(summary.starts_with("告警："), "{entry}");
        assert!(summary.contains("sig 2001"), "{entry}");
    }

    let (status, pcap) = get_json(
        &app,
        &viewer,
        "/api/v1/pcap?alert_id=2001&sensor_id=sensor-a",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pcap}");
    let pcap_items = pcap["items"].as_array().unwrap();
    assert_eq!(pcap_items.len(), 1, "{pcap}");
    assert_eq!(pcap_items[0]["flow_id"], BIG_FLOW_ID.to_string());

    // 2. New filters narrow `/alerts` and `/dashboard` identically.
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("src_ip=10.0.0.1", vec!["2001"]),
        ("src_ip=%3A%3Affff%3A10.0.0.1", vec!["2001"]),
        ("src_ip=2001%3A0DB8%3A%3A1", vec!["2003"]),
        ("dst_ip=10.0.0.20&dst_port=22", vec!["2002"]),
        ("dst_port=443", vec!["2001"]),
        ("dst_port=0", vec!["2003"]),
        ("asset_group=data", vec!["2002"]),
        ("asset_group=dmz", vec!["2001"]),
        ("asset_group=edge", vec!["2003"]),
        ("asset_group=legacy-group", vec!["2004"]),
        ("asset_group=missing", vec![]),
    ];
    for (filters, expected_ids) in cases {
        let (status, list) =
            get_json(&app, &viewer, &format!("/api/v1/alerts?{window}&{filters}")).await;
        assert_eq!(status, StatusCode::OK, "{filters}: {list}");
        let mut ids: Vec<String> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["alert_id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        let mut expected: Vec<String> = expected_ids.iter().map(|id| (*id).to_owned()).collect();
        expected.sort();
        assert_eq!(ids, expected, "alerts {filters}");

        let (status, dashboard) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/dashboard?{window}&{filters}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{filters}: {dashboard}");
        assert_eq!(
            dashboard["workbench"]["total_alerts"],
            expected.len() as u64,
            "dashboard {filters}: {dashboard}"
        );
        assert_eq!(
            dashboard["recent_events"].as_array().unwrap().len(),
            expected.len(),
            "dashboard recent {filters}: {dashboard}"
        );
        let trend_total: u64 = dashboard["trend"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| point["alert_count"].as_u64().unwrap())
            .sum();
        assert_eq!(trend_total, expected.len() as u64, "trend {filters}");
    }

    // 2a. `asset_group=data` matches alert 2002 through the current asset
    //     name (its stored asset_group column is empty), while the legacy row
    //     2004 only matches through the stored dst_asset group fallback.
    let (status, data_alerts) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&asset_group=data"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{data_alerts}");
    assert_eq!(data_alerts["items"][0]["alert_id"], "2002");
    assert_eq!(data_alerts["items"][0]["asset_group"], "");
    let (status, legacy_alerts) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&asset_group=legacy-group"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_alerts}");
    assert_eq!(legacy_alerts["items"][0]["alert_id"], "2004");

    // 3. Dashboard modules for asset_group=dmz match the alert's target group.
    let (status, dmz) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&asset_group=dmz"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dmz}");
    assert_eq!(dmz["workbench"]["total_alerts"], 1);
    assert_eq!(dmz["top_sources"].as_array().unwrap().len(), 1);
    assert_eq!(dmz["top_sources"][0]["src_ip"], "10.0.0.1");
    assert_eq!(dmz["top_targets"].as_array().unwrap().len(), 1);
    assert_eq!(dmz["top_targets"][0]["dst_ip"], "10.0.0.10");
    assert_eq!(dmz["top_targets"][0]["asset_group"], "dmz");
    assert_eq!(dmz["event_types"].as_array().unwrap().len(), 1);
    assert_eq!(dmz["event_types"][0]["event_type"], "scan_probe");
    assert_eq!(dmz["event_types"][0]["alert_count"], 1);
    assert_eq!(dmz["sankey"]["truncated"], false);
    assert!(
        dmz["sankey"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == "group:dmz"),
        "{dmz}"
    );

    let (status, edge) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&asset_group=edge"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edge}");
    assert_eq!(edge["workbench"]["total_alerts"], 1);
    assert_eq!(edge["top_targets"][0]["dst_ip"], "2001:db8:abcd::5");
    assert_eq!(edge["top_targets"][0]["asset_group"], "edge");

    // 4. Stored fallback can match rows whose current asset-table display is
    //    empty: the filter is authoritative for selection, the display label
    //    still comes from the current inventory. This is expected (documented)
    //    and tested so a future change to either side is deliberate.
    let (status, legacy_dashboard) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&asset_group=legacy-group"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_dashboard}");
    assert_eq!(legacy_dashboard["workbench"]["total_alerts"], 1);
    assert_eq!(legacy_dashboard["top_targets"][0]["dst_ip"], "10.0.0.30");
    assert_eq!(legacy_dashboard["top_targets"][0]["asset_group"], "");
    assert!(
        legacy_dashboard["sankey"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == "group:__ungrouped__"),
        "{legacy_dashboard}"
    );
}

fn write_cookie_request(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    let secret = cookie.split_once('=').map_or(cookie, |(_, value)| value);
    request.headers_mut().insert(
        "x-csrf-token".parse::<header::HeaderName>().unwrap(),
        auth::csrf_token_for_session(secret).parse().unwrap(),
    );
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    request
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_list_enriches_triage_status_and_occurrence_counts() {
    sentinel::logging::init_tracing();
    // Unique database per run; TestDatabaseGuard drops it even on panic, so
    // the production `sentinel` database is never touched.
    let database = format!(
        "sentinel_alerts_list_it_{}_{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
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

    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    for (name, role) in [("viewer1", Role::Viewer), ("analyst1", Role::Analyst)] {
        auth::create_user(
            sqlite.pool(),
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
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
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
    let analyst = login(&app, "analyst1").await;

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let ts = from + ChronoDuration::minutes(10);

    let make_row = |ts: DateTime<Utc>,
                    alert_id: u64,
                    sensor: &str,
                    signature_id: u32,
                    src: [u8; 16],
                    dst: [u8; 16],
                    port: u16,
                    event_type: &str| {
        let mut row = test_alert(
            ts,
            alert_id,
            alert_id + 1000,
            src,
            dst,
            port,
            event_type,
            2,
            "",
            "",
        );
        row.sensor_id = sensor.to_owned();
        row.signature_id = signature_id;
        row
    };
    let src1 = ipv4_mapped(10, 0, 0, 1);
    let src2 = ipv4_mapped(10, 0, 0, 2);
    let dst10 = ipv4_mapped(10, 0, 0, 10);
    let dst11 = ipv4_mapped(10, 0, 0, 11);
    let v6_src: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_dst: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let rows = vec![
        // K1: sensor-a + sig 9001 + src .1 + dst .10, two rows with different
        // ports and event types inside the window.
        make_row(ts, 4001, "sensor-a", 9001, src1, dst10, 443, "scan_probe"),
        make_row(
            ts + ChronoDuration::minutes(1),
            4002,
            "sensor-a",
            9001,
            src1,
            dst10,
            8080,
            "mining",
        ),
        // K2: different signature.
        make_row(
            ts + ChronoDuration::minutes(2),
            4003,
            "sensor-a",
            9002,
            src1,
            dst10,
            443,
            "scan_probe",
        ),
        // K3: different source address.
        make_row(
            ts + ChronoDuration::minutes(3),
            4004,
            "sensor-a",
            9001,
            src2,
            dst10,
            443,
            "scan_probe",
        ),
        // K4: different destination address.
        make_row(
            ts + ChronoDuration::minutes(4),
            4005,
            "sensor-a",
            9001,
            src1,
            dst11,
            443,
            "scan_probe",
        ),
        // K5: different sensor.
        make_row(
            ts + ChronoDuration::minutes(5),
            4006,
            "sensor-b",
            9001,
            src1,
            dst10,
            443,
            "scan_probe",
        ),
        // K1 again, outside the window on both sides (ts < from and ts == to,
        // where `to` is exclusive).
        make_row(
            from - ChronoDuration::minutes(10),
            4007,
            "sensor-a",
            9001,
            src1,
            dst10,
            443,
            "scan_probe",
        ),
        make_row(to, 4008, "sensor-a", 9001, src1, dst10, 443, "scan_probe"),
        // K6: pure IPv6 addresses, with one row at exactly `ts == from`
        // (inclusive) and one inside the window but on a different port.
        make_row(
            from,
            4009,
            "sensor-a",
            9003,
            v6_src,
            v6_dst,
            443,
            "scan_probe",
        ),
        make_row(
            ts + ChronoDuration::minutes(6),
            4010,
            "sensor-a",
            9003,
            v6_src,
            v6_dst,
            8443,
            "scan_probe",
        ),
    ];
    insert_test_alerts(&store, &rows).await;

    // Mark one alert acknowledged through the real API.
    let request = json_request(
        "PATCH",
        "/api/v1/alerts/4001/state",
        serde_json::json!({ "status": "acknowledged", "note": "triaged" }),
    );
    let response = app
        .clone()
        .oneshot(write_cookie_request(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let window = format!("from={}&to={}", secs(from), secs(to));
    let (status, list) =
        get_json(&app, &viewer, &format!("/api/v1/alerts?{window}&limit=100")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 8, "{list}");
    let find = |alert_id: &str| {
        items
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("missing alert {alert_id}: {list}"))
    };
    for (alert_id, expected_status, expected_count) in [
        ("4001", "acknowledged", 2_u64),
        ("4002", "open", 2),
        ("4003", "open", 1),
        ("4004", "open", 1),
        ("4005", "open", 1),
        ("4006", "open", 1),
        // 4009 sits exactly at `from` (included) and shares K6 with 4010.
        ("4009", "open", 2),
        ("4010", "open", 2),
    ] {
        let item = find(alert_id);
        assert_eq!(item["triage_status"], expected_status, "{item}");
        assert_eq!(item["alert_count"], expected_count, "{item}");
        assert!(
            item["alert_count"].is_u64(),
            "alert_count must be a JSON number: {item}"
        );
    }

    // Other list filters select rows but do not narrow the occurrence count:
    // B (port 8080) still counts toward 4001's same-key total of 2.
    let (status, filtered) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{window}&dst_port=443&limit=100"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    let filtered_items = filtered["items"].as_array().unwrap();
    assert_eq!(filtered_items.len(), 6, "{filtered}");
    let item_4001 = filtered_items
        .iter()
        .find(|item| item["alert_id"] == "4001")
        .unwrap();
    assert_eq!(item_4001["alert_count"], 2, "{filtered}");
    assert!(
        filtered_items.iter().all(|item| item["alert_id"] != "4002"),
        "{filtered}"
    );

    // Without a time window the count covers all retained rows for the key,
    // including the two rows outside the earlier window (4007 and 4008).
    let (status, all) = get_json(&app, &viewer, "/api/v1/alerts?limit=100").await;
    assert_eq!(status, StatusCode::OK, "{all}");
    let all_items = all["items"].as_array().unwrap();
    assert_eq!(all_items.len(), 10, "{all}");
    for alert_id in ["4001", "4002", "4007", "4008"] {
        let item = all_items
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("missing alert {alert_id}: {all}"));
        assert_eq!(item["alert_count"], 4, "{item}");
    }
    for alert_id in ["4003", "4004", "4005", "4006"] {
        let item = all_items
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("missing alert {alert_id}: {all}"));
        assert_eq!(item["alert_count"], 1, "{item}");
    }
    for alert_id in ["4009", "4010"] {
        let item = all_items
            .iter()
            .find(|item| item["alert_id"] == alert_id)
            .unwrap_or_else(|| panic!("missing alert {alert_id}: {all}"));
        assert_eq!(item["alert_count"], 2, "{item}");
    }
    // `alert_state` lookup is keyed by alert_id text, so 4001 stays
    // acknowledged in the unfiltered listing too.
    let item_4001 = all_items
        .iter()
        .find(|item| item["alert_id"] == "4001")
        .unwrap();
    assert_eq!(item_4001["triage_status"], "acknowledged");

    // Detail and related keep their old shape: effective triage state is
    // attached, but list-only occurrence counts are omitted.
    let (status, detail) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/alerts/4001?sensor_id=sensor-a&from={}&to={}",
            secs(from),
            secs(to)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["triage_status"], "acknowledged", "{detail}");
    assert!(detail.get("alert_count").is_none(), "{detail}");

    let (status, related) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/4001/related?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{related}");
    assert_eq!(
        related["base"]["triage_status"], "acknowledged",
        "{related}"
    );
    assert!(related["base"].get("alert_count").is_none(), "{related}");
    for group in ["same_flow", "same_five_tuple", "same_src", "same_dst"] {
        for item in related[group].as_array().unwrap() {
            assert!(!item["triage_status"].is_null(), "{group}: {item}");
            assert!(item.get("alert_count").is_none(), "{group}: {item}");
        }
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_list_limit_500_fits_clickhouse_limits() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_alerts_list_it_500_{}_{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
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
        auth: AuthState::new(sqlite, config.auth.clone()),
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

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let dst = ipv4_mapped(10, 9, 9, 9);
    let rows: Vec<AlertRow> = (0..500_u64)
        .map(|index| {
            // 500 unique occurrence keys: same sensor/signature/destination,
            // distinct source address per row.
            let src = ipv4_mapped(10, (index / 256) as u8, (index % 256) as u8, 1);
            test_alert(
                from + ChronoDuration::minutes(10) + ChronoDuration::seconds(index as i64),
                5000 + index,
                6000 + index,
                src,
                dst,
                443,
                "scan_probe",
                2,
                "",
                "",
            )
        })
        .collect();
    insert_test_alerts(&store, &rows).await;

    let window = format!("from={}&to={}", secs(from), secs(to));
    let started = Instant::now();
    let (status, list) =
        get_json(&app, &viewer, &format!("/api/v1/alerts?{window}&limit=500")).await;
    let elapsed = started.elapsed();
    println!("limit=500 list with 500 occurrence keys took {elapsed:?}");
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 500, "expected a full page of 500 items");
    for item in items {
        assert_eq!(item["triage_status"], "open", "{item}");
        assert_eq!(item["alert_count"], 1, "{item}");
    }
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "limit=500 list took too long: {elapsed:?}"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn flowless_alerts_do_not_pollute_related_timeline_or_export() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_flowless_it_{}_{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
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

    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    for (name, role) in [("viewer1", Role::Viewer), ("analyst1", Role::Analyst)] {
        auth::create_user(
            sqlite.pool(),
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
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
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
    let analyst = login(&app, "analyst1").await;

    let ts = Utc::now() - ChronoDuration::minutes(5);
    let mut rows = vec![
        // Two unrelated behavior alerts share flow_id = 0; the new-host
        // sentinel proto "ip" must be accepted by the grouped APIs.
        test_alert(
            ts,
            9001,
            0,
            ipv4_mapped(10, 0, 0, 1),
            ipv4_mapped(10, 0, 0, 10),
            443,
            "behavior",
            3,
            "",
            "",
        ),
        test_alert(
            ts + ChronoDuration::seconds(10),
            9002,
            0,
            ipv4_mapped(10, 0, 0, 2),
            ipv4_mapped(10, 0, 0, 20),
            8443,
            "behavior",
            3,
            "",
            "",
        ),
        // Two normal alerts share a real flow id.
        test_alert(
            ts,
            9003,
            77_777,
            ipv4_mapped(10, 0, 1, 1),
            ipv4_mapped(10, 0, 1, 2),
            80,
            "network_attack",
            2,
            "",
            "",
        ),
        test_alert(
            ts + ChronoDuration::seconds(10),
            9004,
            77_777,
            ipv4_mapped(10, 0, 1, 3),
            ipv4_mapped(10, 0, 1, 4),
            8080,
            "network_attack",
            2,
            "",
            "",
        ),
    ];
    rows[0].proto = "ip".to_owned();
    insert_test_alerts(&store, &rows).await;

    // A pcap row with the placeholder flow_id = 0 must not leak into the
    // flowless alert's capture list.
    store
        .client()
        .query(
            "INSERT INTO pcap \
             (ts, sensor_id, flow_id, signature_id, path, size, sha256, \
              first_pkt_ts, last_pkt_ts, packets, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 0, 0, \
                     '2026/12/16/flowless.pcap.zst', 10, toFixedString(?, 64), \
                     fromUnixTimestamp64Micro(?, 'UTC'), \
                     fromUnixTimestamp64Micro(?, 'UTC'), 1, 0)",
        )
        .bind(ts.timestamp_micros())
        .bind("00".repeat(32))
        .bind(ts.timestamp_micros())
        .bind(ts.timestamp_micros())
        .execute()
        .await
        .unwrap();

    let (status, related) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/9001/related?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{related}");
    assert!(
        related["same_flow"].as_array().unwrap().is_empty(),
        "flow_id=0 behavior alerts must not join same_flow: {related}"
    );

    let (status, timeline) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/9001/timeline?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{timeline}");
    assert!(
        timeline["items"].as_array().unwrap().is_empty(),
        "flow_id=0 timeline must be empty: {timeline}"
    );
    assert_eq!(timeline["truncated"], false);
    assert_eq!(timeline["flow_id"], "0");

    let (status, pcap) = get_json(
        &app,
        &viewer,
        "/api/v1/pcap?alert_id=9001&sensor_id=sensor-a",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pcap}");
    assert!(
        pcap["items"].as_array().unwrap().is_empty(),
        "flowless pcap list must be empty: {pcap}"
    );
    assert!(pcap.get("next_cursor").is_none(), "{pcap}");

    let (status, export) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/9001/export?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert!(
        export["related"]["same_flow"]
            .as_array()
            .unwrap()
            .is_empty(),
        "flowless export same_flow must be empty: {export}"
    );
    assert!(
        export["timeline"]["items"].as_array().unwrap().is_empty(),
        "flowless export timeline must be empty: {export}"
    );
    assert!(
        export["pcap"]["items"].as_array().unwrap().is_empty(),
        "flowless export pcap must be empty: {export}"
    );

    // Non-zero flow ids keep the existing same-flow and timeline behaviour.
    let (status, related) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/9003/related?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{related}");
    let same_flow = related["same_flow"].as_array().unwrap();
    assert_eq!(same_flow.len(), 1, "{related}");
    assert_eq!(same_flow[0]["alert_id"], "9004");

    let (status, timeline) = get_json(
        &app,
        &viewer,
        "/api/v1/alerts/9003/timeline?sensor_id=sensor-a&window_seconds=3600",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{timeline}");
    let items = timeline["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{timeline}");
    for item in items {
        assert_eq!(item["kind"], "alert", "{item}");
        assert_eq!(item["flow_id"], "77777", "{item}");
    }

    // Group events and group-level triage accept the non-empty "ip" proto.
    let window = format!(
        "from={}&to={}",
        secs(ts - ChronoDuration::seconds(60)),
        secs(ts + ChronoDuration::seconds(120))
    );
    let key_query = format!(
        "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto=ip&{window}"
    );
    let (status, events) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups/events?{key_query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{events}");
    assert!(!events["items"].as_array().unwrap().is_empty(), "{events}");
    assert!(events["total_events"].as_u64().unwrap() >= 1, "{events}");

    let secret = analyst
        .split_once('=')
        .map_or(analyst.as_str(), |(_, value)| value);
    let csrf = auth::csrf_token_for_session(secret);
    let request = json_request(
        "POST",
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-a",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.10",
                "dst_port": 443,
                "proto": "ip"
            }],
            "status": "acknowledged"
        }),
    );
    let mut request = with_cookie(request, &analyst);
    request.headers_mut().insert(
        "x-csrf-token".parse::<header::HeaderName>().unwrap(),
        csrf.parse().unwrap(),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["updated"], 1, "{body}");
}
