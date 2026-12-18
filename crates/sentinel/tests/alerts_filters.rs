//! `/api/v1/alerts` and `/api/v1/dashboard` filter contract tests (S9).
//!
//! The non-ignored tests need no ClickHouse: they check the new filter
//! validation errors on both endpoints and that valid filters are accepted
//! before the query. The live test is ignored by default and uses its own
//! ClickHouse database (`sentinel_p3_s9_test`), never the production
//! `sentinel` database.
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

    // Valid filters (including port 0, the unset/missing port value) are
    // accepted and reach ClickHouse (which is unreachable).
    for query in [
        "src_ip=10.0.0.1&dst_ip=%3A%3Affff%3A10.0.0.2&dst_port=443&asset_group=dmz",
        "dst_port=0",
        "dst_port=65535",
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
