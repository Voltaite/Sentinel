//! Live ClickHouse checks for `GET /api/v1/rules/effectiveness`.
//!
//! The test is ignored by default and uses its own ClickHouse database
//! (`sentinel_ly_rules_eff_test`, dropped by the guard) so it never touches
//! the production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test rules_effectiveness -- --ignored --nocapture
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
const TEST_DATABASE: &str = "sentinel_ly_rules_eff_test";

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

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    sensor_id: &str,
    alert_id: u64,
    signature_id: u32,
    signature: &str,
    category: &str,
    rule_source: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        alert_id,
        flow_id: alert_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4_mapped(10, 0, 0, 10),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id,
        signature: signature.to_owned(),
        category: category.to_owned(),
        severity: 2,
        action: "allowed".to_owned(),
        event_type: "scan_probe".to_owned(),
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

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn effectiveness_aggregates_alerts_and_merges_the_rule_catalog() {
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
    for (sid, rev, source, direction, signature) in [
        (
            100_i64,
            2_i64,
            "et/open",
            "to_server",
            "alert tcp any any -> any any (msg:\"hundred\"; classtype:trojan-activity; sid:100; rev:2;)",
        ),
        (
            200,
            1,
            "local",
            "->",
            "alert tcp any any -> any any (msg:\"two hundred\"; classtype:policy-violation; sid:200; rev:1;)",
        ),
        (
            300,
            1,
            "local",
            "to_client",
            "alert tcp any any -> any any (msg:\"three hundred\"; sid:300; rev:1;)",
        ),
    ] {
        sqlx::query(
            "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(sid)
        .bind(Some(rev))
        .bind(source)
        .bind(direction)
        .bind(signature)
        .bind("2026-01-01T00:00:00.000Z")
        .execute(sqlite.pool())
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
         VALUES (100, 'hundred', '百', 'manual')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    let labels = Arc::new(
        sentinel::labels::SignatureLabels::load(sqlite.pool())
            .await
            .unwrap(),
    );
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.storage.clickhouse = clickhouse.clone();
    config.rules.rules_dir =
        std::env::temp_dir().join(format!("sentinel-rules-eff-live-{}", std::process::id()));
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite.clone(), config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels,
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let viewer = login(&app).await;

    let now = Utc::now();
    let mut alerts = Vec::new();
    let mut alert_id = 1u64;
    for i in 0..11 {
        alerts.push(alert_row(
            now - ChronoDuration::minutes(10 + i),
            "sensor-a",
            alert_id,
            100,
            "hundred",
            "trojan-activity",
            "et/open",
        ));
        alert_id += 1;
    }
    alerts.push(alert_row(
        now - ChronoDuration::minutes(1),
        "sensor-b",
        alert_id,
        100,
        "hundred",
        "trojan-activity",
        "et/open",
    ));
    alert_id += 1;
    for i in 0..2 {
        alerts.push(alert_row(
            now - ChronoDuration::minutes(20 + i),
            "sensor-a",
            alert_id,
            200,
            "two hundred",
            "policy-violation",
            "local",
        ));
        alert_id += 1;
    }
    alerts.push(alert_row(
        now - ChronoDuration::minutes(5),
        "sensor-a",
        alert_id,
        999,
        "retired sig",
        "retired-cat",
        "old-source",
    ));
    alert_id += 1;
    // Outside the 7-day window: must not count as observed.
    alerts.push(alert_row(
        now - ChronoDuration::days(8),
        "sensor-a",
        alert_id,
        400,
        "too old",
        "old",
        "old-source",
    ));
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &alerts {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/effectiveness?days=7").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["window"]["days"], 7);
    assert_eq!(body["window"]["timezone"], "UTC");
    assert_eq!(body["window"]["active_min_hits"], 10);
    assert_eq!(body["summary"]["catalog_rules"], 3);
    assert_eq!(body["summary"]["observed_rules"], 3);
    assert_eq!(body["summary"]["total_rules"], 4);
    assert_eq!(body["summary"]["active_rules"], 1);
    assert_eq!(body["summary"]["stale_rules"], 2);
    assert_eq!(body["summary"]["no_hits_rules"], 1);
    assert_eq!(body["summary"]["total_hits"], 15);
    assert_eq!(body["total"], 4);
    assert_eq!(body["has_more"], false);
    let items = body["items"].as_array().unwrap();
    let ids: Vec<u64> = items
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![100, 200, 300, 999]);

    let first = &items[0];
    assert_eq!(first["description"], "hundred");
    assert_eq!(first["signature_zh"], "百");
    assert_eq!(first["category"], "trojan-activity");
    assert_eq!(first["source"], "et/open");
    assert_eq!(first["enabled"], true);
    assert_eq!(first["rev"], 2);
    assert_eq!(first["direction"], "to_server");
    assert_eq!(first["window_hits"], 12);
    assert_eq!(first["verdict"], "active");
    assert!(first["last_hit"].is_string());
    let daily = first["daily"].as_array().unwrap();
    assert_eq!(daily.len(), 7);
    let daily_sum: u64 = daily
        .iter()
        .map(|point| point["count"].as_u64().unwrap())
        .sum();
    assert_eq!(daily_sum, 12);

    assert_eq!(items[1]["signature_id"], 200);
    assert_eq!(items[1]["verdict"], "stale");
    assert_eq!(items[2]["signature_id"], 300);
    assert_eq!(items[2]["window_hits"], 0);
    assert_eq!(items[2]["verdict"], "no_hits");
    assert!(items[2]["last_hit"].is_null());
    assert!(
        items[2]["daily"]
            .as_array()
            .unwrap()
            .iter()
            .all(|point| point["count"] == 0)
    );

    let retired = &items[3];
    assert_eq!(retired["signature_id"], 999);
    assert_eq!(retired["enabled"], false);
    assert_eq!(retired["description"], "retired sig");
    assert_eq!(retired["category"], "retired-cat");
    assert_eq!(retired["source"], "old-source");
    assert_eq!(retired["window_hits"], 1);
    assert_eq!(retired["verdict"], "stale");

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&status=active",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 100);
    // The summary stays overall even when the table filter narrows `total`.
    assert_eq!(body["summary"]["total_rules"], 4);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&status=no_hits",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 300);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&enabled=false",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 999);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&source=local",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![200, 300]);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&q=retired",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 999);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&sort=hits&order=desc",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![100, 200, 999, 300]);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&sort=last_hit&order=desc",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![100, 999, 200, 300], "null last_hit sorts last");

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&limit=1&offset=1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 4);
    assert_eq!(body["has_more"], true);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["signature_id"], 200);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&sensor_id=sensor-b",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["observed_rules"], 1);
    assert_eq!(body["summary"]["total_rules"], 3);
    assert_eq!(body["summary"]["stale_rules"], 1);
    assert_eq!(body["summary"]["no_hits_rules"], 2);
    assert_eq!(body["summary"]["total_hits"], 1);
    let ids: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![100, 200, 300]);
    assert_eq!(body["items"][0]["window_hits"], 1);

    // `q` also matches the Chinese label even when the raw English text does not.
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/effectiveness?days=7&q=%E7%99%BE",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 100);
    assert_eq!(body["items"][0]["signature_zh"], "百");
}
