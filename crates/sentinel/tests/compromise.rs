//! ClickHouse integration tests for host-compromise judgement and API fields.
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

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    dst_port: u16,
    event_type: &str,
    severity: u8,
    src_asset: &str,
    dst_asset: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4(src[0], src[1], src[2], src[3]),
        src_port: 12345,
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
        raw: "{}".to_owned(),
    }
}

fn flow_row(ts: DateTime<Utc>, flow_id: u64, flow_state: &str) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: SENSOR.to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4(10, 0, 0, 10),
        dest_port: 443,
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
    let viewer = login(&app, "viewer1").await;
    let now = Utc::now();
    let from = now - ChronoDuration::hours(1);
    let to = now + ChronoDuration::hours(1);

    // A: flow_id 77 has both `new` and `established` rows -> hit, asset web.
    // B: flow_id 78 only `new` -> no hit.
    // C: flow_id 0 (behavior/protocol anomaly) with assets -> never hit.
    // D: flow_id 79 closed but no asset -> no hit.
    // E: flow_id 80 closed, both ends are assets -> hit, assets app + files.
    let alerts = vec![
        alert_row(
            now - ChronoDuration::minutes(10),
            5001,
            77,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            1,
            "",
            "web",
        ),
        alert_row(
            now - ChronoDuration::minutes(9),
            5002,
            78,
            [10, 0, 0, 5],
            [10, 0, 0, 20],
            443,
            "scan_probe",
            2,
            "",
            "api",
        ),
        alert_row(
            now - ChronoDuration::minutes(8),
            5003,
            0,
            [10, 0, 0, 3],
            [10, 0, 0, 30],
            80,
            "protocol_anomaly",
            3,
            "db",
            "",
        ),
        alert_row(
            now - ChronoDuration::minutes(7),
            5004,
            79,
            [10, 0, 0, 4],
            [10, 0, 0, 40],
            8080,
            "scan_probe",
            2,
            "",
            "",
        ),
        alert_row(
            now - ChronoDuration::minutes(6),
            5005,
            80,
            [10, 0, 0, 5],
            [10, 0, 0, 50],
            443,
            "mining",
            2,
            "app",
            "files",
        ),
        // F: flow_id 82 has no flow row at all -> no hit.
        alert_row(
            now - ChronoDuration::minutes(5),
            5006,
            82,
            [10, 0, 0, 6],
            [10, 0, 0, 60],
            443,
            "scan_probe",
            2,
            "",
            "noflow",
        ),
    ];
    insert_alerts(&store, &alerts).await;
    let flows = vec![
        flow_row(now - ChronoDuration::minutes(10), 77, "new"),
        flow_row(
            now - ChronoDuration::minutes(10) + ChronoDuration::seconds(1),
            77,
            "established",
        ),
        flow_row(now - ChronoDuration::minutes(9), 78, "new"),
        flow_row(now - ChronoDuration::minutes(7), 79, "closed"),
        flow_row(now - ChronoDuration::minutes(6), 80, "closed"),
    ];
    insert_flows(&store, &flows).await;

    // Empty table: the first round backfills 14 days in daily chunks.
    let mut cursor = None;
    let outcome = compromise::run_round(&store, SENSOR, &mut cursor, now)
        .await
        .unwrap();
    assert_eq!(outcome.inserted, 2, "A and E must be judged compromised");
    assert_eq!(outcome.chunks, 14, "empty table starts at now - 14 days");
    assert_eq!(cursor, Some(now));

    let hit_rows: u64 = store
        .client()
        .query("SELECT count() FROM compromised_alerts WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(hit_rows, 2);

    // Duplicate scan must not insert again or change the unique asset count.
    let mut repeated = Some(now);
    let again = compromise::run_round(
        &store,
        SENSOR,
        &mut repeated,
        now + ChronoDuration::seconds(1),
    )
    .await
    .unwrap();
    assert_eq!(again.inserted, 0, "repeat scan must be a no-op");
    let hit_rows_after: u64 = store
        .client()
        .query("SELECT count() FROM compromised_alerts WHERE sensor_id = ?")
        .bind(SENSOR)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(hit_rows_after, 2);

    let window = format!("from={}&to={}", secs(from), secs(to));

    // Overview: 3 unique assets (web, app, files) in the 24h window. Each
    // preset is queried once because the overview cache is process-wide.
    let (_, overview) = get_json(&app, &viewer, "/api/v1/overview?window=24h").await;
    assert_eq!(overview["alerts"]["compromised_hosts"], 3, "{overview}");

    // Dashboard unfiltered and filtered counts.
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(
        dashboard["workbench"]["compromised_hosts"], 3,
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
        "severity=1 keeps only A (web): {severity_one}"
    );
    let (_, mining) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&event_type=mining"),
    )
    .await;
    assert_eq!(
        mining["workbench"]["compromised_hosts"], 2,
        "mining keeps E (app + files): {mining}"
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
    let (_, no_asset) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/dashboard?{window}&asset=db"),
    )
    .await;
    assert_eq!(
        no_asset["workbench"]["compromised_hosts"], 0,
        "C (db) has flow_id=0: {no_asset}"
    );

    // Groups: only groups with a compromised (non-false-positive) alert.
    let group_keys = [
        (group_key("10.0.0.1", "10.0.0.10", 443, "TCP"), true, "A"),
        (
            group_key("10.0.0.5", "10.0.0.20", 443, "TCP"),
            false,
            "B (only new flow)",
        ),
        (
            group_key("10.0.0.3", "10.0.0.30", 80, "TCP"),
            false,
            "C (flow_id=0)",
        ),
        (
            group_key("10.0.0.4", "10.0.0.40", 8080, "TCP"),
            false,
            "D (no asset)",
        ),
        (group_key("10.0.0.5", "10.0.0.50", 443, "TCP"), true, "E"),
        (
            group_key("10.0.0.6", "10.0.0.60", 443, "TCP"),
            false,
            "F (no flow row)",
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
        (5006, false),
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

    // Alert list carries the same flags (false-positive handling tested below).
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
    assert_eq!(list_items.len(), 6);
    for item in list_items {
        let alert_id = item["alert_id"].as_str().unwrap();
        let expected = matches!(alert_id, "5001" | "5005");
        assert_eq!(
            item["host_compromised"], expected,
            "list item {alert_id}: {item}"
        );
    }

    // Related and export propagate the same flags, including non-hit related rows.
    let (_, related) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/5005/related?{window}"),
    )
    .await;
    assert_eq!(related["base"]["host_compromised"], true, "{related}");
    let related_same_src = related["same_src"].as_array().unwrap();
    let related_b = related_same_src
        .iter()
        .find(|item| item["alert_id"] == "5002")
        .unwrap_or_else(|| panic!("alert 5002 missing from related same_src: {related}"));
    assert_eq!(
        related_b["host_compromised"], false,
        "related non-hit row must stay false: {related}"
    );
    let (_, export) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/5005/export?{window}"),
    )
    .await;
    assert_eq!(export["alert"]["host_compromised"], true, "{export}");
    let export_related_b = export["related"]["same_src"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["alert_id"] == "5002")
        .unwrap_or_else(|| panic!("alert 5002 missing from export related same_src: {export}"));
    assert_eq!(export_related_b["host_compromised"], false, "{export}");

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
    assert_eq!(dashboard["workbench"]["compromised_hosts"], 3);

    // Mark A false_positive: it drops out of counts, marks and groups.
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
        find_group(&groups, &group_key("10.0.0.1", "10.0.0.10", 443, "TCP"))["host_compromised"],
        false
    );
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(
        dashboard["workbench"]["compromised_hosts"], 2,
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
        overview["alerts"]["compromised_hosts"], 2,
        "overview (fresh 1h preset) must drop the false positive: {overview}"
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
        find_group(&groups, &group_key("10.0.0.1", "10.0.0.10", 443, "TCP"))["host_compromised"],
        true
    );
    let (_, dashboard) = get_json(&app, &viewer, &format!("/api/v1/dashboard?{window}")).await;
    assert_eq!(dashboard["workbench"]["compromised_hosts"], 3);
    let (_, list) = get_json(&app, &viewer, &format!("/api/v1/alerts?{window}")).await;
    assert_eq!(find_list_item(&list, "5001")["host_compromised"], true);
    let (_, overview) = get_json(&app, &viewer, "/api/v1/overview?window=7d").await;
    assert_eq!(
        overview["alerts"]["compromised_hosts"], 3,
        "restored alert restores the count: {overview}"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn restart_clamps_stale_max_ts_to_fourteen_days() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_clamp");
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
    let stale_ts = now - ChronoDuration::days(30);
    store
        .client()
        .query(
            "INSERT INTO compromised_alerts \
             (ts, sensor_id, alert_id, flow_id, flow_state, src_asset, dst_asset) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), ?, ?, ?, ?, ?, ?)",
        )
        .bind(stale_ts.timestamp_micros())
        .bind(SENSOR)
        .bind(1_u64)
        .bind(2_u64)
        .bind("closed")
        .bind("")
        .bind("old-hit")
        .execute()
        .await
        .unwrap();

    let mut cursor = None;
    let outcome = compromise::run_round(&store, SENSOR, &mut cursor, now)
        .await
        .unwrap();
    assert_eq!(
        outcome.chunks, 14,
        "stale max(ts) older than 14 days must be clamped to now - 14 days"
    );
    assert_eq!(cursor, Some(now));

    // A stale in-memory cursor from a long outage is clamped the same way.
    let mut stale_cursor = Some(now - ChronoDuration::days(30));
    let outcome = compromise::run_round(&store, SENSOR, &mut stale_cursor, now)
        .await
        .unwrap();
    assert_eq!(
        outcome.chunks, 14,
        "stale cursor older than 14 days must also be clamped to now - 14 days"
    );
    assert_eq!(stale_cursor, Some(now));
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn empty_table_backfills_recent_fourteen_days() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_backfill");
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
    let old_ts = now - ChronoDuration::days(3);
    insert_alerts(
        &store,
        &[alert_row(
            old_ts,
            6001,
            91,
            [10, 1, 0, 1],
            [10, 1, 0, 2],
            443,
            "scan_probe",
            2,
            "",
            "old-web",
        )],
    )
    .await;
    insert_flows(&store, &[flow_row(old_ts, 91, "closed")]).await;

    let (app, _sqlite, store) = build_app(clickhouse).await;
    let viewer = login(&app, "viewer1").await;
    let mut cursor = None;
    let outcome = compromise::run_round(&store, SENSOR, &mut cursor, now)
        .await
        .unwrap();
    assert_eq!(outcome.inserted, 1);
    assert_eq!(outcome.chunks, 14);

    let detail_uri = format!(
        "/api/v1/alerts/6001?from={}&to={}",
        secs(now - ChronoDuration::days(4)),
        secs(now + ChronoDuration::hours(1))
    );
    let (_, detail) = get_json(&app, &viewer, &detail_uri).await;
    assert_eq!(
        detail["host_compromised"], true,
        "3-day-old alert must be backfilled: {detail}"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn failed_round_keeps_cursor_and_supervisor_exits_cleanly() {
    sentinel::logging::init_tracing();
    let database = unique_database("compromise_missing");
    let clickhouse = clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap());

    let old_cursor = Utc::now() - ChronoDuration::minutes(5);
    let mut cursor = Some(old_cursor);
    let result = compromise::run_round(&store, SENSOR, &mut cursor, Utc::now()).await;
    assert!(
        result.is_err(),
        "missing table/database must fail the round"
    );
    assert_eq!(
        cursor,
        Some(old_cursor),
        "failed round must not advance the cursor"
    );

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut handle = tokio::spawn(compromise::supervise(
        Arc::clone(&store),
        SENSOR.to_owned(),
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

    // Once the database is migrated, the next round resumes and advances.
    store.migrate().await.unwrap();
    let mut recovered_cursor = Some(old_cursor);
    let recovered_at = Utc::now();
    let recovered = compromise::run_round(&store, SENSOR, &mut recovered_cursor, recovered_at)
        .await
        .unwrap();
    assert_eq!(recovered.inserted, 0);
    assert_eq!(recovered_cursor, Some(recovered_at));
}
