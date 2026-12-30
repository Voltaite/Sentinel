//! Triage batch/state/list filtering, alert timeseries and export contract tests.
//!
//! The non-ignored tests need only SQLite: validation, RBAC/CSRF, the batch
//! transaction policy and extractor errors run against the real router with
//! an unreachable ClickHouse. The live test uses its own ClickHouse database
//! (`sentinel_ly_alerts_v2_test`, dropped by the RAII guard) and never touches
//! the production `sentinel` database.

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
const TEST_DATABASE: &str = "sentinel_ly_alerts_v2_test";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
}

async fn test_app() -> (Router, SqliteStore) {
    let mut config = config();
    let clickhouse = ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_ly_unused".to_owned(),
        ..ClickHouseConfig::default()
    };
    config.storage.clickhouse = clickhouse.clone();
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
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(store.clone(), config.auth.clone()),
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
    });
    (app, store)
}

fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

async fn login(app: &Router, user: &str) -> (String, String) {
    let request = json_request(
        "POST",
        "/api/v1/auth/login",
        serde_json::json!({ "username": user, "password": PASSWORD }),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {user}");
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let secret = cookie
        .split_once('=')
        .map_or(cookie.as_str(), |(_, value)| value);
    let csrf = auth::csrf_token_for_session(secret);
    (cookie, csrf)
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

fn with_cookie_no_csrf(mut request: Request<Body>, cookie: &str) -> Request<Body> {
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

async fn body_text(response: axum::http::Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn user_id(store: &SqliteStore, username: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn state_rows(store: &SqliteStore) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM alert_state")
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn state_audit_rows(store: &SqliteStore) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'alert.state'")
        .fetch_one(store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn batch_state_enforces_rbac_csrf_and_validation_before_writing() {
    let (app, store) = test_app().await;
    let (viewer, _) = login(&app, "viewer1").await;
    let (analyst, _) = login(&app, "analyst1").await;
    let admin_id = user_id(&store, "admin1").await;
    let viewer_id = user_id(&store, "viewer1").await;

    let body = serde_json::json!({
        "alert_ids": ["1", "2"],
        "status": "acknowledged"
    });

    // Viewer is read-only; missing CSRF on a cookie write is rejected too.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request("POST", "/api/v1/alerts/batch-state", body.clone()),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "forbidden");

    let response = app
        .clone()
        .oneshot(with_cookie_no_csrf(
            json_request("POST", "/api/v1/alerts/batch-state", body.clone()),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // Invalid status / ids / note never write anything.
    let invalid_cases = [
        (
            serde_json::json!({"alert_ids": ["1"], "status": "resolved"}),
            "status",
        ),
        (
            serde_json::json!({"alert_ids": [], "status": "closed"}),
            "alert_ids",
        ),
        (
            serde_json::json!({"alert_ids": ["1", "nope"], "status": "closed"}),
            "alert_ids",
        ),
        (
            serde_json::json!({"alert_ids": ["-1"], "status": "closed"}),
            "alert_ids",
        ),
        (
            serde_json::json!({
                "alert_ids": (1..=201).map(|v| v.to_string()).collect::<Vec<_>>(),
                "status": "closed"
            }),
            "alert_ids",
        ),
        (
            serde_json::json!({
                "alert_ids": ["1"],
                "status": "closed",
                "assignee_id": "missing-user"
            }),
            "assignee_id",
        ),
        (
            serde_json::json!({
                "alert_ids": ["1"],
                "status": "open",
                "assignee_id": admin_id
            }),
            "assignee_id",
        ),
        (
            serde_json::json!({
                "alert_ids": ["1"],
                "status": "closed",
                "assignee_id": "   "
            }),
            "assignee_id",
        ),
    ];
    for (payload, field) in invalid_cases {
        let response = app
            .clone()
            .oneshot(with_cookie(
                json_request("POST", "/api/v1/alerts/batch-state", payload),
                &analyst,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field);
    }

    // Oversized note: rejected without echoing the note content.
    let secret_note = format!("NOTE-SECRET-MARKER-{}", "x".repeat(4096));
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["1"],
                    "status": "closed",
                    "note": secret_note
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = body_text(response).await;
    assert!(!text.contains("NOTE-SECRET-MARKER"));
    assert_eq!(state_rows(&store).await, 0);
    assert_eq!(state_audit_rows(&store).await, 0);

    // Disabled users are not valid assignees (validated before ClickHouse access).
    sqlx::query("UPDATE users SET disabled = 1 WHERE username = 'viewer1'")
        .execute(store.pool())
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["1"],
                    "status": "closed",
                    "assignee_id": viewer_id
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "assignee_id");
    assert_eq!(state_rows(&store).await, 0);

    // A valid request now needs ClickHouse to verify the ids exist; with the
    // unreachable test endpoint it fails closed and writes nothing.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["1", "1", "002"],
                    "status": "acknowledged",
                    "assignee_id": admin_id,
                    "note": "taking these"
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unavailable");
    assert_eq!(state_rows(&store).await, 0);
    assert_eq!(state_audit_rows(&store).await, 0);
}

#[tokio::test]
async fn single_state_write_and_audit_are_atomic() {
    let (app, store) = test_app().await;
    let (analyst, _) = login(&app, "analyst1").await;

    sqlx::query(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log \
         WHEN NEW.action = 'alert.state' BEGIN SELECT RAISE(ABORT, 'audit boom'); END",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "PATCH",
                "/api/v1/alerts/42/state",
                serde_json::json!({"status": "acknowledged", "note": "NOTE-SECRET"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let text = body_text(response).await;
    assert!(!text.contains("audit boom"));
    assert!(!text.contains("NOTE-SECRET"));
    assert_eq!(state_rows(&store).await, 0);
    assert_eq!(state_audit_rows(&store).await, 0);

    sqlx::query("DROP TRIGGER fail_audit")
        .execute(store.pool())
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "PATCH",
                "/api/v1/alerts/42/state",
                serde_json::json!({"status": "acknowledged"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(state_rows(&store).await, 1);
    assert_eq!(state_audit_rows(&store).await, 1);
}

#[tokio::test]
async fn triage_timeseries_and_export_validate_before_clickhouse() {
    let (app, _) = test_app().await;
    let (viewer, _) = login(&app, "viewer1").await;

    let invalid = [
        ("/api/v1/alerts?status=resolved", "status"),
        ("/api/v1/alerts?status=", "status"),
        ("/api/v1/alerts/timeseries?status=resolved", "status"),
        (
            "/api/v1/alerts/timeseries?bucket_seconds=60",
            "bucket_seconds",
        ),
        (
            "/api/v1/alerts/timeseries?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z",
            "from",
        ),
        (
            "/api/v1/alerts/timeseries?from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z",
            "from",
        ),
        ("/api/v1/alerts/not-a-number/export", "alert_id"),
        ("/api/v1/alerts/not-a-number/raw", "alert_id"),
        ("/api/v1/alerts/not-a-number/payload", "alert_id"),
    ];
    for (uri, field) in invalid {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // Valid filters and a viewer export reach ClickHouse (unreachable here).
    for uri in [
        "/api/v1/alerts?status=acknowledged",
        "/api/v1/alerts?status=open",
        "/api/v1/alerts?status=untriaged",
        "/api/v1/alerts/timeseries?bucket_seconds=300&status=open",
        "/api/v1/alerts/timeseries?severity=1",
        "/api/v1/alerts/42/export",
        "/api/v1/alerts/42/raw",
        "/api/v1/alerts/42/payload",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }

    // Unauthenticated callers learn nothing and get 401.
    for uri in [
        "/api/v1/alerts/42/export",
        "/api/v1/alerts/42/raw",
        "/api/v1/alerts/42/payload",
    ] {
        let response = app.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

// --- live ClickHouse test -------------------------------------------------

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

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

#[allow(clippy::too_many_arguments)]
fn test_alert(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    severity: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    raw: &str,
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
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id: 9001,
        signature: format!("sig {alert_id}"),
        category: "test".to_owned(),
        severity,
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
        raw: raw.to_owned(),
    }
}

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn batch_list_timeseries_and_export_work_end_to_end() {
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
    for (name, role) in [
        ("admin1", Role::Admin),
        ("analyst1", Role::Analyst),
        ("viewer1", Role::Viewer),
    ] {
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
    let (analyst, _) = login(&app, "analyst1").await;
    let (viewer, _) = login(&app, "viewer1").await;
    let analyst_id = user_id(&sqlite, "analyst1").await;
    let viewer_id = user_id(&sqlite, "viewer1").await;

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let ts = from + ChronoDuration::minutes(10);
    let raw_2001 = r#"{"event_type":"http","http":{"hostname":"example.com","url":"https://alice:hunter2@example.com/p?token=abc&x=1","relative":"/login?token=rel-token&design=keep","headers":"Authorization: Bearer hdr-token","password":"p@ss"},"alert":{"signature":"sig 2001","token":"tok-123"}}"#;
    let rows = vec![
        test_alert(
            ts,
            2001,
            5001,
            1,
            ipv4(10, 0, 0, 1),
            ipv4(10, 0, 0, 10),
            raw_2001,
        ),
        test_alert(
            ts + ChronoDuration::minutes(1),
            2002,
            5001,
            2,
            ipv4(10, 0, 0, 2),
            ipv4(10, 0, 0, 20),
            r#"{"alert":{"signature":"sig 2002"}}"#,
        ),
        // Separate 5-minute buckets from 2001/2002.
        test_alert(
            ts + ChronoDuration::minutes(6),
            2003,
            5002,
            1,
            ipv4(10, 0, 0, 3),
            ipv4(10, 0, 0, 30),
            "",
        ),
        test_alert(
            ts + ChronoDuration::minutes(7),
            2004,
            5003,
            3,
            ipv4(10, 0, 0, 4),
            ipv4(10, 0, 0, 40),
            "",
        ),
        test_alert(
            ts + ChronoDuration::minutes(12),
            2005,
            5004,
            2,
            ipv4(10, 0, 0, 5),
            ipv4(10, 0, 0, 50),
            "",
        ),
    ];
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    // PCAP row for alert 2001's `(sensor, flow, ts)` window.
    store
        .client()
        .query(
            "INSERT INTO pcap \
             (ts, sensor_id, flow_id, signature_id, path, size, sha256, \
              first_pkt_ts, last_pkt_ts, packets, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 5001, 9001, \
                     '2026/12/16/5001.pcap.zst', 10, toFixedString(?, 64), \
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
    // HTTP event with credentials in its URI for timeline-summary redaction.
    store
        .client()
        .query(
            "INSERT INTO http \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, hostname, url, uri, method, user_agent, status, referrer, \
              http_version, request_body_len, response_body_len, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 5001, '1:test', \
                     toIPv6('::ffff:10.0.0.1'), 12345, toIPv6('::ffff:10.0.0.10'), 443, \
                     'TCP', 'http', 'example.com', '/login', \
                     ?, 'GET', \
                     'test-agent', 200, '', 'HTTP/1.1', 0, 0, '', '{}')",
        )
        .bind((ts + ChronoDuration::seconds(30)).timestamp_micros())
        .bind("/login?token=tl-secret&design=keep#access_token=tl-frag")
        .execute()
        .await
        .unwrap();

    let window = format!("from={}&to={}", secs(from), secs(to));

    // 1. Batch: unknown ids are rejected before any state/audit write.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["2001", "999999"],
                    "status": "closed",
                    "note": "should not persist"
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "alert_ids");
    assert_eq!(state_rows(&sqlite).await, 0);
    assert_eq!(state_audit_rows(&sqlite).await, 0);

    // Acknowledge 2001+2002 (deduped), close 2003, explicit open on 2005.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["2001", "2001", "2002"],
                    "status": "acknowledged",
                    "note": "triage note"
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["updated"], 2);
    assert_eq!(body["items"][0]["alert_id"], "2001");
    assert_eq!(body["items"][1]["alert_id"], "2002");
    assert_eq!(body["items"][0]["assignee_id"], analyst_id);
    let state_audits: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT actor_id, object_id FROM audit_log \
         WHERE action = 'alert.state' ORDER BY object_id",
    )
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        state_audits,
        vec![
            (Some(analyst_id.clone()), Some("2001".to_owned())),
            (Some(analyst_id.clone()), Some("2002".to_owned())),
        ]
    );

    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2003"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"][0]["assignee_id"], analyst_id);
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "PATCH",
                "/api/v1/alerts/2005/state",
                serde_json::json!({"status": "open"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["status"], "open");
    assert!(body["assignee_id"].is_null());

    // 2. List merges triage fields and status filters match the state default.
    let (status, list) = {
        let response = app
            .clone()
            .oneshot(with_cookie(
                get(&format!("/api/v1/alerts?{window}")),
                &viewer,
            ))
            .await
            .unwrap();
        (response.status(), body_json(response).await)
    };
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "{list}");
    let find = |id: &str| {
        items
            .iter()
            .find(|item| item["alert_id"] == id)
            .unwrap_or_else(|| panic!("missing {id}: {list}"))
    };
    assert_eq!(find("2001")["triage_status"], "acknowledged");
    assert_eq!(find("2001")["assignee_id"], analyst_id);
    assert!(find("2001")["triage_updated_at"].is_string());
    assert_eq!(find("2004")["triage_status"], "open");
    assert!(find("2004")["assignee_id"].is_null());
    assert!(find("2004")["triage_updated_at"].is_null());

    let ids_for = |query: &str| {
        let app = app.clone();
        let viewer = viewer.clone();
        let window = window.clone();
        let query = query.to_owned();
        async move {
            let response = app
                .oneshot(with_cookie(
                    get(&format!("/api/v1/alerts?{window}&{query}")),
                    &viewer,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{query}");
            let body = body_json(response).await;
            let mut ids: Vec<String> = body["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["alert_id"].as_str().unwrap().to_owned())
                .collect();
            ids.sort();
            ids
        }
    };
    assert_eq!(
        ids_for("status=acknowledged").await,
        vec!["2001".to_owned(), "2002".to_owned()]
    );
    assert_eq!(ids_for("status=closed").await, vec!["2003".to_owned()]);
    assert_eq!(
        ids_for("status=open").await,
        vec!["2004".to_owned(), "2005".to_owned()]
    );
    assert_eq!(ids_for("status=untriaged").await, vec!["2004".to_owned()]);
    assert!(ids_for("status=false_positive").await.is_empty());
    assert_eq!(
        ids_for("status=acknowledged&severity=2").await,
        vec!["2002".to_owned()]
    );

    // Keyset pagination with a status filter walks every matching row once.
    let mut seen_ids = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let mut uri = format!("/api/v1/alerts?{window}&status=acknowledged&limit=1");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let response = app
            .clone()
            .oneshot(with_cookie(get(&uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        let ids: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["alert_id"].as_str().unwrap().to_owned())
            .collect();
        if ids.is_empty() {
            break;
        }
        seen_ids.extend(ids);
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_ids, vec!["2002".to_owned(), "2001".to_owned()]);

    let series_total = |query: &str| {
        let app = app.clone();
        let viewer = viewer.clone();
        let window = window.clone();
        let query = query.to_owned();
        async move {
            let response = app
                .oneshot(with_cookie(
                    get(&format!("/api/v1/alerts/timeseries?{window}&{query}")),
                    &viewer,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{query}");
            let body = body_json(response).await;
            body["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|point| point["count"].as_u64().unwrap())
                .sum::<u64>()
        }
    };
    // Small state sets go through the ClickHouse aggregate IN/NOT IN path
    // (bounded by the requested time window) and still include implicit-open
    // rows correctly.
    assert_eq!(
        series_total("bucket_seconds=300&status=acknowledged").await,
        2
    );
    assert_eq!(series_total("bucket_seconds=300&status=open").await, 2);
    assert_eq!(series_total("bucket_seconds=300&status=untriaged").await, 1);
    assert_eq!(series_total("bucket_seconds=300&status=closed").await, 1);

    // Force the batched-scan fallback (>1000 triage ids) and re-check both
    // modes. More than 20000 rows also proves `/timeseries` status filtering
    // is window-aware rather than a global `alert_state` error.
    let mut tx = sqlite.pool().begin().await.unwrap();
    for index in 0..20_001u32 {
        sqlx::query(
            "INSERT INTO alert_state (id, alert_id, status, updated_at) \
             VALUES (?, ?, 'acknowledged', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        )
        .bind(format!("dummy-{index}"))
        .bind(format!("{}", 700_000_000 + index))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(
        ids_for("status=open").await,
        vec!["2004".to_owned(), "2005".to_owned()]
    );
    assert_eq!(
        ids_for("status=acknowledged").await,
        vec!["2001".to_owned(), "2002".to_owned()]
    );
    // Scan fallback keyset pagination with limit=1.
    let mut seen_scan = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let mut uri = format!("/api/v1/alerts?{window}&status=open&limit=1");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let response = app
            .clone()
            .oneshot(with_cookie(get(&uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        let ids: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["alert_id"].as_str().unwrap().to_owned())
            .collect();
        if ids.is_empty() {
            break;
        }
        seen_scan.extend(ids);
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_scan, vec!["2005".to_owned(), "2004".to_owned()]);
    let state_count: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_state")
        .fetch_one(sqlite.pool())
        .await
        .unwrap();
    assert!(state_count > 20_000, "state_count={state_count}");

    // 3. Timeseries: 5-minute buckets, filters and status filtering.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get(&format!(
                "/api/v1/alerts/timeseries?{window}&bucket_seconds=300"
            )),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let series = body_json(response).await;
    assert_eq!(series["bucket_seconds"], 300);
    let points = series["items"].as_array().unwrap();
    assert_eq!(
        points
            .iter()
            .map(|point| point["count"].as_u64().unwrap())
            .sum::<u64>(),
        5,
        "{series}"
    );
    assert!(
        points
            .iter()
            .all(|point| point["bucket_start"].as_str().unwrap().ends_with("Z"))
    );
    assert!(points.iter().any(|point| {
        point["severity_counts"]
            .as_array()
            .is_some_and(|counts| counts.iter().any(|count| count["severity"] == 1))
    }));
    // Alerts span three separate 5-minute buckets (2 + 2 + 1).
    let mut bucket_counts: Vec<u64> = points
        .iter()
        .map(|point| point["count"].as_u64().unwrap())
        .filter(|count| *count > 0)
        .collect();
    bucket_counts.sort_unstable();
    assert_eq!(bucket_counts, vec![1, 2, 2], "{series}");
    assert!(
        points
            .iter()
            .all(|point| point["bucket_start"].as_str().unwrap().len() >= 20)
    );

    // After adding >20000 acknowledged dummy states: `status=closed` (one id)
    // still uses the small-set aggregate path; `status=open` (excluded set
    // >20000), `status=untriaged` and `status=acknowledged` use the window
    // scan path and remain correct instead of a permanent 400.
    assert_eq!(series_total("bucket_seconds=300").await, 5);
    assert_eq!(series_total("bucket_seconds=300&severity=1").await, 2);
    assert_eq!(
        series_total("bucket_seconds=300&status=acknowledged").await,
        2
    );
    assert_eq!(series_total("bucket_seconds=300&status=open").await, 2);
    assert_eq!(series_total("bucket_seconds=300&status=untriaged").await, 1);
    assert_eq!(series_total("bucket_seconds=300&status=closed").await, 1);
    assert_eq!(
        series_total("bucket_seconds=300&src_ip=192.0.2.99").await,
        0
    );

    // 4. Export report: structure, redaction, permissions, audit and 404.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/2001/export?sensor_id=sensor-a&window_seconds=3600"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap(),
        "attachment; filename=\"alert-2001.json\""
    );
    let text = body_text(response).await;
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("p@ss"));
    assert!(!text.contains("tok-123"));
    assert!(!text.contains("token=abc"));
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["alert"]["alert_id"], "2001");
    assert_eq!(report["alert"]["triage_status"], "acknowledged");
    assert_eq!(report["state"]["status"], "acknowledged");
    assert_eq!(report["state"]["note"], "triage note");
    let raw: serde_json::Value = serde_json::from_str(report["raw"].as_str().unwrap()).unwrap();
    assert_eq!(raw["alert"]["signature"], "sig 2001");
    assert_eq!(raw["alert"]["token"], "[REDACTED]");
    assert_eq!(raw["http"]["password"], "[REDACTED]");
    assert_eq!(
        raw["http"]["url"],
        "https://example.com/p?token=[REDACTED]&x=1"
    );
    assert_eq!(
        raw["http"]["relative"],
        "/login?token=[REDACTED]&design=keep"
    );
    assert_eq!(raw["http"]["headers"], "Authorization: [REDACTED]");
    assert!(!text.contains("rel-token"));
    assert!(!text.contains("hdr-token"));
    assert!(
        report["related"]["same_flow"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["alert_id"] == "2002")
    );
    let timeline_items = report["timeline"]["items"].as_array().unwrap();
    assert!(!timeline_items.is_empty());
    let http_entry = timeline_items
        .iter()
        .find(|entry| entry["kind"] == "http")
        .expect("http timeline entry");
    let http_summary = http_entry["summary"].as_str().unwrap();
    assert!(http_summary.contains("token=[REDACTED]"), "{http_summary}");
    assert!(http_summary.contains("design=keep"), "{http_summary}");
    assert!(!http_summary.contains("tl-secret"), "{http_summary}");
    assert!(!http_summary.contains("tl-frag"), "{http_summary}");
    assert_eq!(http_entry["method"], "GET", "{http_entry}");
    assert_eq!(http_entry["hostname"], "example.com", "{http_entry}");
    assert_eq!(
        http_entry["uri"], "/login?token=[REDACTED]&design=keep#access_token=[REDACTED]",
        "{http_entry}"
    );
    assert_eq!(http_entry["status"], 200, "{http_entry}");
    assert_eq!(http_entry["request_body_len"], 0, "{http_entry}");
    assert_eq!(http_entry["response_body_len"], 0, "{http_entry}");
    assert!(http_entry.get("pcap_ref").is_none(), "{http_entry}");
    let alert_entry = timeline_items
        .iter()
        .find(|entry| entry["kind"] == "alert" && entry["alert_id"] == "2001")
        .expect("alert timeline entry");
    assert_eq!(alert_entry["signature"], "sig 2001", "{alert_entry}");
    assert_eq!(alert_entry["category"], "test", "{alert_entry}");
    assert_eq!(alert_entry["action"], "allowed", "{alert_entry}");
    assert_eq!(alert_entry["proto"], "TCP", "{alert_entry}");
    assert_eq!(alert_entry["app_proto"], "http", "{alert_entry}");
    assert_eq!(alert_entry["severity"], 1, "{alert_entry}");
    assert!(alert_entry["signature_zh"].is_null(), "{alert_entry}");
    assert!(!text.contains("tl-secret"));
    assert!(!text.contains("tl-frag"));
    assert_eq!(report["pcap"]["items"][0]["flow_id"], "5001");
    assert_eq!(
        report["pcap"]["items"][0]["path"],
        "2026/12/16/5001.pcap.zst"
    );
    assert_eq!(report["pcap"]["truncated"], false);

    let audits: Vec<(Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT actor_id, action, object_id FROM audit_log \
         WHERE action = 'alert.export' ORDER BY created_at",
    )
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        audits,
        vec![(
            Some(viewer_id.clone()),
            "alert.export".to_owned(),
            Some("2001".to_owned())
        )]
    );

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/999999/export?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "not_found");
    let export_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'alert.export'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(export_audits, 1, "a failed export must not be audited");

    // 5. Lightweight sanitized raw endpoint (read permission + alert.raw audit).
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/2001/raw?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw_body = body_json(response).await;
    assert_eq!(raw_body["alert_id"], "2001");
    let raw_text = raw_body["raw"].as_str().unwrap();
    assert!(!raw_text.contains("hunter2"));
    assert!(!raw_text.contains("rel-token"));
    assert!(!raw_text.contains("hdr-token"));
    let raw_json: serde_json::Value = serde_json::from_str(raw_text).unwrap();
    assert_eq!(raw_json["alert"]["signature"], "sig 2001");
    assert_eq!(
        raw_json["http"]["relative"],
        "/login?token=[REDACTED]&design=keep"
    );
    let raw_audits: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT actor_id, object_id FROM audit_log \
         WHERE action = 'alert.raw' ORDER BY created_at",
    )
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        raw_audits,
        vec![(Some(viewer_id.clone()), Some("2001".to_owned()))]
    );
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/999999/raw?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let raw_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'alert.raw'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(raw_audit_count, 1, "a failed raw read must not be audited");

    // 6. Batch state + audit atomicity on write/audit failure (live CH proof
    //    for existence verification plus transaction rollback).
    let now = Utc::now();
    let expired_ts = now - ChronoDuration::days(185);
    let old_retained_ts = now - ChronoDuration::days(175);
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for (alert_id, row_ts) in [
            (2006u64, ts + ChronoDuration::minutes(20)),
            (2007, ts + ChronoDuration::minutes(20)),
            (2008, expired_ts),
            (2009, old_retained_ts),
        ] {
            insert
                .write(&test_alert(
                    row_ts,
                    alert_id,
                    6000 + alert_id,
                    2,
                    ipv4(10, 0, 0, 6),
                    ipv4(10, 0, 0, 60),
                    "",
                ))
                .await
                .unwrap();
        }
        insert.end().await.unwrap();
    }
    let state_for = |alert_id: &'static str| {
        let sqlite = sqlite.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM alert_state WHERE alert_id = ?")
                .bind(alert_id)
                .fetch_one(sqlite.pool())
                .await
                .unwrap()
        }
    };
    let audit_for = |alert_id: &'static str| {
        let sqlite = sqlite.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM audit_log WHERE action = 'alert.state' AND object_id = ?",
            )
            .bind(alert_id)
            .fetch_one(sqlite.pool())
            .await
            .unwrap()
        }
    };
    sqlx::query(
        "CREATE TRIGGER fail_batch_audit BEFORE INSERT ON audit_log \
         WHEN NEW.action = 'alert.state' AND NEW.object_id = '2006' \
         BEGIN SELECT RAISE(ABORT, 'audit boom'); END",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2006"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let text = body_text(response).await;
    assert!(!text.contains("audit boom"));
    assert_eq!(state_for("2006").await, 0);
    assert_eq!(audit_for("2006").await, 0);
    sqlx::query("DROP TRIGGER fail_batch_audit")
        .execute(sqlite.pool())
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2006"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(state_for("2006").await, 1);
    assert_eq!(audit_for("2006").await, 1);

    sqlx::query(
        "CREATE TRIGGER fail_batch_state BEFORE INSERT ON alert_state \
         WHEN NEW.alert_id = '2007' BEGIN SELECT RAISE(ABORT, 'state boom'); END",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2007"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(state_for("2007").await, 0);
    assert_eq!(audit_for("2007").await, 0);
    sqlx::query("DROP TRIGGER fail_batch_state")
        .execute(sqlite.pool())
        .await
        .unwrap();

    // Multi-id transaction rollback: 2001 is valid and already triaged, 2007
    // is valid but forced to fail during the audit insert; neither row/audit
    // may change.
    sqlx::query(
        "CREATE TRIGGER fail_multi_audit BEFORE INSERT ON audit_log \
         WHEN NEW.action = 'alert.state' AND NEW.object_id = '2007' \
         BEGIN SELECT RAISE(ABORT, 'multi audit boom'); END",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    let audit_2001_before = audit_for("2001").await;
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({
                    "alert_ids": ["2001", "2007"],
                    "status": "false_positive",
                    "note": "must roll back"
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let text = body_text(response).await;
    assert!(!text.contains("must roll back"));
    let state_2001: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT status, note FROM alert_state WHERE alert_id = '2001'")
            .fetch_all(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(
        state_2001,
        vec![("acknowledged".to_owned(), Some("triage note".to_owned()))]
    );
    assert_eq!(audit_for("2001").await, audit_2001_before);
    assert_eq!(state_for("2007").await, 0);
    assert_eq!(audit_for("2007").await, 0);
    sqlx::query("DROP TRIGGER fail_multi_audit")
        .execute(sqlite.pool())
        .await
        .unwrap();

    // Retention boundary: >180 days old is rejected; 175 days old is accepted.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2008"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "alert_ids");
    assert_eq!(state_for("2008").await, 0);
    assert_eq!(audit_for("2008").await, 0);
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/batch-state",
                serde_json::json!({"alert_ids": ["2009"], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(state_for("2009").await, 1);
    assert_eq!(audit_for("2009").await, 1);
}
