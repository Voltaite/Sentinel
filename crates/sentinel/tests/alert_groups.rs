//! Alert group, event and group-level triage contract tests.
//!
//! Non-ignored tests run against the real router with SQLite and an
//! unreachable ClickHouse: validation, cursor/limit parsing, RBAC and CSRF
//! never reach ClickHouse. The ignored live tests use their own throwaway
//! ClickHouse database (random name, dropped by `TestDatabaseGuard`) and never
//! touch the production `sentinel` database.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::AlertRow;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
}

fn unreachable_clickhouse() -> ClickHouseConfig {
    ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_alert_groups_unused".to_owned(),
        ..ClickHouseConfig::default()
    }
}

fn test_clickhouse_config(database: &str) -> ClickHouseConfig {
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

async fn build_app(clickhouse: ClickHouseConfig) -> (Router, SqliteStore) {
    let mut config = config();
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

async fn user_id(store: &SqliteStore, username: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn insert_alert_state_rows(store: &SqliteStore, rows: &[(&str, &str, &str)]) {
    let mut tx = store.pool().begin().await.unwrap();
    for (id, alert_id, status) in rows {
        sqlx::query("INSERT INTO alert_state (id, alert_id, status) VALUES (?, ?, ?)")
            .bind(*id)
            .bind(*alert_id)
            .bind(*status)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

fn valid_group_body(status: &str) -> serde_json::Value {
    serde_json::json!({
        "groups": [{
            "sensor_id": "sensor-a",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.10",
            "dst_port": 443,
            "proto": "TCP"
        }],
        "status": status
    })
}

const EVENTS_KEY: &str =
    "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto=TCP";
const EVENTS_KEY_EMPTY_PROTO: &str =
    "sensor_id=sensor-a&src_ip=%3A%3A&dst_ip=%3A%3A&dst_port=0&proto=";

#[tokio::test]
async fn validation_rbac_and_csrf_run_before_clickhouse() {
    let (app, store) = build_app(unreachable_clickhouse()).await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;
    let admin_id = user_id(&store, "admin1").await;

    let long_proto = "p".repeat(65);
    let long_proto_query = format!("proto={long_proto}");
    let long_group = "g".repeat(257);
    let long_group_query = format!("asset_group={long_group}");

    // GET /alerts/groups validation.
    let invalid_get = [
        ("limit=0", "limit"),
        ("limit=201", "limit"),
        ("limit=abc", "limit"),
        ("cursor=not-a-cursor", "cursor"),
        ("from=yesterday", "from"),
        ("from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z", "from"),
        ("from=2026-12-16T01:00:00Z&to=2026-12-16T01:00:00Z", "from"),
        ("src_ip=not-an-ip", "src_ip"),
        ("dst_ip=", "dst_ip"),
        ("dst_port=65536", "dst_port"),
        ("proto=%20", "proto"),
        (long_proto_query.as_str(), "proto"),
        ("asset_group=", "asset_group"),
        (long_group_query.as_str(), "asset_group"),
        ("status=resolved", "status"),
        ("signature_id=1,x", "signature_id"),
    ];
    for (query, field) in invalid_get {
        let uri = format!("/api/v1/alerts/groups?{query}");
        let response = app
            .clone()
            .oneshot(with_cookie(get(&uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // GET /alerts/groups/events: required key fields and scope validation.
    let events_invalid: Vec<(String, &str)> = vec![
        (
            "src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto=TCP".to_owned(),
            "sensor_id",
        ),
        (
            "sensor_id=sensor-a&dst_ip=10.0.0.10&dst_port=443&proto=TCP".to_owned(),
            "src_ip",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_port=443&proto=TCP".to_owned(),
            "dst_ip",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&proto=TCP".to_owned(),
            "dst_port",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443".to_owned(),
            "proto",
        ),
        (
            "sensor_id=%20&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto=TCP".to_owned(),
            "sensor_id",
        ),
        (
            "sensor_id=sensor-a&src_ip=bad&dst_ip=10.0.0.10&dst_port=443&proto=TCP".to_owned(),
            "src_ip",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=&dst_port=443&proto=TCP".to_owned(),
            "dst_ip",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=65536&proto=TCP"
                .to_owned(),
            "dst_port",
        ),
        (
            "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto=%20".to_owned(),
            "proto",
        ),
        (
            format!(
                "sensor_id=sensor-a&src_ip=10.0.0.1&dst_ip=10.0.0.10&dst_port=443&proto={long_proto}"
            ),
            "proto",
        ),
        (format!("{EVENTS_KEY}&limit=0"), "limit"),
        (format!("{EVENTS_KEY}&limit=101"), "limit"),
        (format!("{EVENTS_KEY}&limit=abc"), "limit"),
        (format!("{EVENTS_KEY}&cursor=not-a-cursor"), "cursor"),
        (format!("{EVENTS_KEY}&from=yesterday"), "from"),
        (
            format!("{EVENTS_KEY}&from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z"),
            "from",
        ),
        (format!("{EVENTS_KEY}&status=resolved"), "status"),
        (
            format!("{EVENTS_KEY}&asset_group={long_group}"),
            "asset_group",
        ),
        (format!("{EVENTS_KEY}&signature_id=1,x"), "signature_id"),
    ];
    for (query, field) in events_invalid {
        let uri = format!("/api/v1/alerts/groups/events?{query}");
        let response = app
            .clone()
            .oneshot(with_cookie(get(&uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // Unauthenticated reads are rejected.
    for path in ["/api/v1/alerts/groups", "/api/v1/alerts/groups/events"] {
        let response = app.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    // Valid grouped queries reach ClickHouse (unreachable here).
    for uri in [
        "/api/v1/alerts/groups",
        "/api/v1/alerts/groups?limit=1&status=acknowledged&q=ignored",
        "/api/v1/alerts/groups?asset_group=dmz&severity=1&src_ip=10.0.0.1&proto=TCP",
        "/api/v1/alerts/groups?proto=",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "unavailable", "{uri}");
    }
    for query in [
        EVENTS_KEY.to_owned(),
        EVENTS_KEY_EMPTY_PROTO.to_owned(),
        format!("{EVENTS_KEY}&limit=1&status=acknowledged&q=ignored"),
        format!(
            "{EVENTS_KEY}&from=2026-12-16T01:00:00Z&to=2026-12-16T02:00:00Z&severity=1&src_ip=10.0.0.1&dst_ip=%3A%3Affff%3A10.0.0.10"
        ),
    ] {
        let uri = format!("/api/v1/alerts/groups/events?{query}");
        let response = app
            .clone()
            .oneshot(with_cookie(get(&uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "unavailable", "{uri}");
    }

    // Shared flat alert list proto validation: only exact empty proto is
    // accepted; whitespace-only and overlong values stay invalid.
    for query in ["proto=%20".to_owned(), format!("proto={long_proto}")] {
        let uri = format!("/api/v1/alerts?{query}");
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
    let uri = "/api/v1/alerts?proto=";
    let response = app
        .clone()
        .oneshot(with_cookie(get(uri), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    // Viewer may not write; cookie writes without CSRF are rejected too.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                valid_group_body("acknowledged"),
            ),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "forbidden");

    let response = app
        .clone()
        .oneshot(with_cookie_no_csrf(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                valid_group_body("acknowledged"),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/alerts/groups/state",
            valid_group_body("acknowledged"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Body and scope validation never writes.
    let valid_group = serde_json::json!({
        "sensor_id": "sensor-a",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.10",
        "dst_port": 443,
        "proto": "TCP"
    });
    let invalid_bodies: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({"groups": [valid_group], "status": "resolved"}),
            "status",
        ),
        (
            serde_json::json!({"groups": [], "status": "closed"}),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": (0..=200).map(|port| serde_json::json!({
                    "sensor_id": "sensor-a",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.10",
                    "dst_port": port,
                    "proto": "TCP"
                })).collect::<Vec<_>>(),
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "  ", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "TCP"}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "s", "src_ip": "bad", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "TCP"}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "s", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": -1, "proto": "TCP"}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "s", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 65536, "proto": "TCP"}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "s", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "  "}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [{"sensor_id": "s", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "p".repeat(65)}],
                "status": "closed"
            }),
            "groups",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "open",
                "assignee_id": admin_id
            }),
            "assignee_id",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "assignee_id": "   "
            }),
            "assignee_id",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "assignee_id": "missing-user"
            }),
            "assignee_id",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"from": "2026-12-16T01:00:00Z", "to": "2026-12-16T01:00:00Z"}
            }),
            "from",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"src_ip": "not-an-ip"}
            }),
            "src_ip",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"dst_port": 65536}
            }),
            "dst_port",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"proto": ""}
            }),
            "proto",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"proto": "p".repeat(65)}
            }),
            "proto",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"signature_id": []}
            }),
            "signature_id",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"status": "resolved"}
            }),
            "status",
        ),
        (
            serde_json::json!({
                "groups": [valid_group],
                "status": "closed",
                "scope": {"asset_group": ""}
            }),
            "asset_group",
        ),
    ];
    for (payload, field) in invalid_bodies {
        let response = app
            .clone()
            .oneshot(with_cookie(
                json_request("POST", "/api/v1/alerts/groups/state", payload),
                &analyst,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field);
    }

    // Malformed JSON is rejected through the JSON envelope.
    let malformed = Request::builder()
        .method("POST")
        .uri("/api/v1/alerts/groups/state")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(malformed, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "body");

    // Oversized note is rejected without echoing its content.
    let secret_note = format!("GROUP-NOTE-SECRET-{}", "x".repeat(4096));
    let mut body = valid_group_body("closed");
    body["note"] = serde_json::json!(secret_note);
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request("POST", "/api/v1/alerts/groups/state", body),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = body_text(response).await;
    assert!(!text.contains("GROUP-NOTE-SECRET"));
    assert_eq!(body_json_from_text(&text)["error"]["field"], "note");

    // A valid request reaches ClickHouse and fails closed without writing.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                valid_group_body("acknowledged"),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    // Empty-proto (zero-tuple anomaly) group keys pass validation and reach
    // ClickHouse too.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                serde_json::json!({
                    "groups": [{
                        "sensor_id": "sensor-a",
                        "src_ip": "::",
                        "dst_ip": "::",
                        "dst_port": 0,
                        "proto": ""
                    }],
                    "status": "acknowledged"
                }),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");
    assert_eq!(state_rows(&store).await, 0);
    assert_eq!(state_audit_rows(&store).await, 0);
}

fn body_json_from_text(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn status_filter_id_limit_is_enforced_before_clickhouse() {
    let (app, store) = build_app(unreachable_clickhouse()).await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let rows: Vec<(String, String)> = (0..1001u64)
        .map(|i| (format!("seed-{i}"), format!("{}", 10_000_000 + i)))
        .collect();
    let row_refs: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|(id, alert_id)| (id.as_str(), alert_id.as_str(), "acknowledged"))
        .collect();
    insert_alert_state_rows(&store, &row_refs).await;

    // >1000 matched or excluded state ids: all three group endpoints reject
    // before reaching ClickHouse and write nothing.
    for uri in [
        "/api/v1/alerts/groups?status=acknowledged".to_owned(),
        "/api/v1/alerts/groups?status=open".to_owned(),
        format!("/api/v1/alerts/groups/events?{EVENTS_KEY}&status=acknowledged"),
    ] {
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], "status", "{uri}: {body}");
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("more than 1000 alert_state rows globally"),
            "{uri}: {message}"
        );
        assert!(
            message.contains("clear the status filter for the grouped view"),
            "{uri}: {message}"
        );
    }
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-a",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.10",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {"status": "acknowledged"},
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "status");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("more than 1000 alert_state rows globally"),
        "{message}"
    );
    assert_eq!(state_rows(&store).await, 1001);
    assert_eq!(state_audit_rows(&store).await, 0);

    // At the inclusive 1000-id bound the filter is accepted and reaches
    // ClickHouse (unreachable here -> 503).
    sqlx::query("DELETE FROM alert_state WHERE id = 'seed-0'")
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(state_rows(&store).await, 1000);
    for uri in [
        "/api/v1/alerts/groups?status=acknowledged".to_owned(),
        format!("/api/v1/alerts/groups/events?{EVENTS_KEY}&status=acknowledged"),
    ] {
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
    }
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-a",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.10",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {"status": "acknowledged"},
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(state_rows(&store).await, 1000);
    assert_eq!(state_audit_rows(&store).await, 0);
}

// --- live ClickHouse tests ------------------------------------------------

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

#[allow(clippy::too_many_arguments)]
fn base_alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    sensor_id: &str,
    signature_id: u32,
    src: [u8; 16],
    dst: [u8; 16],
    dest_port: u16,
    proto: &str,
    severity: u8,
    event_type: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        alert_id,
        flow_id: alert_id + 1_000_000,
        community_id: "1:test".to_owned(),
        src_ip: src,
        src_port: 12345,
        dest_ip: dst,
        dest_port,
        proto: proto.to_owned(),
        app_proto: "http".to_owned(),
        signature_id,
        signature: format!("ET TEST signature {signature_id}"),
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
        rule_source: String::new(),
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

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn micros(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn group_key(sensor_id: &str, src: &str, dst: &str, port: u64, proto: &str) -> String {
    format!("{sensor_id}|{src}|{dst}|{port}|{proto}")
}

fn group_key_json(item: &serde_json::Value) -> String {
    group_key(
        item["sensor_id"].as_str().unwrap(),
        item["src_ip"].as_str().unwrap(),
        item["dst_ip"].as_str().unwrap(),
        item["dst_port"].as_u64().unwrap(),
        item["proto"].as_str().unwrap(),
    )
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

async fn post_json(
    app: &Router,
    cookie: &str,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(with_cookie(json_request("POST", uri, body), cookie))
        .await
        .unwrap();
    let status = response.status();
    (status, body_json(response).await)
}

async fn paginate_group_keys(
    app: &Router,
    cookie: &str,
    base_uri: &str,
    limit: u32,
) -> (Vec<String>, Vec<usize>) {
    let mut keys = Vec::new();
    let mut sizes = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let mut uri = format!("{base_uri}&limit={limit}");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let (status, body) = get_json(app, cookie, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let page = body["items"].as_array().unwrap();
        sizes.push(page.len());
        keys.extend(page.iter().map(group_key_json));
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none());
    (keys, sizes)
}

async fn paginate_events(
    app: &Router,
    cookie: &str,
    base_uri: &str,
    limit: u32,
) -> (Vec<serde_json::Value>, Vec<usize>) {
    let mut items = Vec::new();
    let mut sizes = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let mut uri = format!("{base_uri}&limit={limit}");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let (status, body) = get_json(app, cookie, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let page = body["items"].as_array().unwrap();
        sizes.push(page.len());
        items.extend(page.iter().cloned());
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none());
    (items, sizes)
}

async fn paginate_alert_ids(app: &Router, cookie: &str, base_uri: &str, limit: u32) -> Vec<String> {
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let mut uri = format!("{base_uri}&limit={limit}");
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let (status, body) = get_json(app, cookie, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        ids.extend(
            body["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["alert_id"].as_str().unwrap().to_owned()),
        );
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none());
    ids
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_groups_end_to_end() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_alert_groups_it_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let clickhouse = test_clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let (app, sqlite) = build_app(clickhouse.clone()).await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;
    let analyst_id = user_id(&sqlite, "analyst1").await;
    let admin_id = user_id(&sqlite, "admin1").await;

    let now = Utc::now();
    let base = DateTime::from_timestamp((now.timestamp() / 60) * 60, 0).unwrap();
    let main_from = base - ChronoDuration::hours(24);
    let main_to = base + ChronoDuration::hours(1);
    let main_window = format!("from={}&to={}", secs(main_from), secs(main_to));
    let main_query = format!("from={}&to={}", secs(main_from), secs(main_to));

    const REPLAY_SENSOR: &str = "replay-20261110";
    const ET_SIG_A: &str = "ET WEB_SERVER Possible HTTP POST request";
    const ET_SIG_B: &str = "ET SCAN Potential SSH Scan";
    const THREATFOX_SIG: &str =
        "ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 100%)";

    let replay_src = ipv4(10, 11, 10, 147);
    let replay_dst = ipv4(93, 152, 209, 36);
    let replay_start = base - ChronoDuration::hours(6);
    let replay_key = group_key(REPLAY_SENSOR, "10.11.10.147", "93.152.209.36", 443, "TCP");

    let boundary_start = base - ChronoDuration::hours(2);
    let boundary_src = ipv4(10, 0, 0, 2);
    let boundary_dst = ipv4(10, 0, 0, 20);
    let boundary_key = group_key("sensor-a", "10.0.0.2", "10.0.0.20", 8443, "TCP");
    let boundary_t1 = boundary_start + ChronoDuration::milliseconds(59_999);
    let boundary_t2 = boundary_start + ChronoDuration::seconds(60);
    let boundary_t3 = boundary_t2 + ChronoDuration::milliseconds(1);
    let boundary_t4 = boundary_start + ChronoDuration::milliseconds(119_999);

    let same_ts = base - ChronoDuration::hours(3);
    let key_c = group_key("sensor-a", "10.0.0.3", "10.0.0.30", 80, "TCP");
    let key_d = group_key("sensor-a", "10.0.0.4", "10.0.0.30", 80, "TCP");
    let key_h = group_key("sensor-a", "10.0.0.3", "10.0.0.31", 80, "TCP");
    let key_e = group_key("sensor-a", "10.0.0.3", "10.0.0.30", 81, "TCP");
    let key_f = group_key("sensor-a", "10.0.0.3", "10.0.0.30", 80, "UDP");

    let g_ts_a = base - ChronoDuration::hours(10);
    let g_ts_b = g_ts_a + ChronoDuration::seconds(60);
    let key_g = group_key("sensor-a", "10.0.0.5", "10.0.0.50", 5353, "TCP");

    let cap_start = base - ChronoDuration::hours(20);
    let key_x = group_key("sensor-cap", "10.9.0.1", "10.9.0.2", 9999, "TCP");

    let mut rows: Vec<AlertRow> = Vec::new();

    // R: 125 distinct minute buckets of one event key; each minute has two ET
    // rules at the same timestamp, plus one ThreatFox alert in minute 60.
    for i in 0..125i64 {
        let minute = replay_start + ChronoDuration::minutes(i);
        let ts = minute + ChronoDuration::seconds(10);
        let mut row_a = base_alert_row(
            ts,
            100_000 + i as u64,
            REPLAY_SENSOR,
            2035892,
            replay_src,
            replay_dst,
            443,
            "TCP",
            2,
            "scan_probe",
        );
        row_a.signature = ET_SIG_A.to_owned();
        row_a.rule_source = String::new();
        rows.push(row_a);

        let mut row_b = base_alert_row(
            ts,
            200_000 + i as u64,
            REPLAY_SENSOR,
            2013926,
            replay_src,
            replay_dst,
            443,
            "TCP",
            3,
            "scan_probe",
        );
        row_b.signature = ET_SIG_B.to_owned();
        row_b.rule_source = String::new();
        rows.push(row_b);

        if i == 60 {
            let mut row_tf = base_alert_row(
                minute + ChronoDuration::seconds(20),
                300_000,
                REPLAY_SENSOR,
                92024574,
                replay_src,
                replay_dst,
                443,
                "TCP",
                1,
                "scan_probe",
            );
            row_tf.signature = THREATFOX_SIG.to_owned();
            row_tf.rule_source = String::new();
            rows.push(row_tf);
        }
    }

    // B: bucket boundary split (59.999s vs next minute) and same-bucket merge
    // (three alerts inside the second bucket); also mirrors the real replay's
    // two HTTP transactions in the same 60s bucket merging into one event.
    for (index, ts) in [boundary_t1, boundary_t2, boundary_t3, boundary_t4]
        .into_iter()
        .enumerate()
    {
        let mut row = base_alert_row(
            ts,
            400_001 + index as u64,
            "sensor-a",
            2035892,
            boundary_src,
            boundary_dst,
            8443,
            "TCP",
            2,
            "scan_probe",
        );
        row.signature = ET_SIG_A.to_owned();
        rows.push(row);
    }

    // C/D/H/E/F: same signature, different source/destination/port/protocol
    // split into distinct folded groups; identical timestamps exercise the
    // keyset tiebreak. H stores an explicit rule_source that wins over the ET
    // signature prefix.
    for (alert_id, src, dst, port, proto, rule_source) in [
        (
            500_001u64,
            ipv4(10, 0, 0, 3),
            ipv4(10, 0, 0, 30),
            80u16,
            "TCP",
            "",
        ),
        (
            500_002u64,
            ipv4(10, 0, 0, 4),
            ipv4(10, 0, 0, 30),
            80u16,
            "TCP",
            "",
        ),
        (
            500_003u64,
            ipv4(10, 0, 0, 3),
            ipv4(10, 0, 0, 31),
            80u16,
            "TCP",
            "local",
        ),
        (
            500_004u64,
            ipv4(10, 0, 0, 3),
            ipv4(10, 0, 0, 30),
            81u16,
            "TCP",
            "",
        ),
        (
            500_005u64,
            ipv4(10, 0, 0, 3),
            ipv4(10, 0, 0, 30),
            80u16,
            "UDP",
            "",
        ),
    ] {
        let mut row = base_alert_row(
            same_ts,
            alert_id,
            "sensor-a",
            2035892,
            src,
            dst,
            port,
            proto,
            2,
            "scan_probe",
        );
        row.signature = ET_SIG_A.to_owned();
        row.rule_source = rule_source.to_owned();
        rows.push(row);
    }

    // G: same group key split across two adjacent query windows (and two
    // buckets).
    let g_src = ipv4(10, 0, 0, 5);
    let g_dst = ipv4(10, 0, 0, 50);
    for (alert_id, ts) in [(600_001u64, g_ts_a), (600_002u64, g_ts_b)] {
        let mut row = base_alert_row(
            ts,
            alert_id,
            "sensor-a",
            2035892,
            g_src,
            g_dst,
            5353,
            "TCP",
            2,
            "scan_probe",
        );
        row.signature = ET_SIG_A.to_owned();
        rows.push(row);
    }

    // X: 2001 alerts in one folded group for the request size cap.
    let cap_src = ipv4(10, 9, 0, 1);
    let cap_dst = ipv4(10, 9, 0, 2);
    for i in 0..2001u64 {
        let mut row = base_alert_row(
            cap_start + ChronoDuration::seconds(i as i64),
            900_000 + i,
            "sensor-cap",
            2035892,
            cap_src,
            cap_dst,
            9999,
            "TCP",
            3,
            "scan_probe",
        );
        row.signature = ET_SIG_A.to_owned();
        rows.push(row);
    }

    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    let main_alert_total = 251u64 + 4 + 5 + 2 + 2001;

    // 1. Full folded list: 9 groups; replay group merges 251 alerts/125 events
    //    and normalizes rule sources from signature prefixes.
    let list_uri = format!("/api/v1/alerts/groups?{main_window}");
    let (status, body) = get_json(&app, &viewer, &format!("{list_uri}&limit=200")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 9, "{body}");
    assert!(body.get("next_cursor").is_none(), "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 9, "{body}");
    let by_key: HashMap<String, &serde_json::Value> = items
        .iter()
        .map(|item| (group_key_json(item), item))
        .collect();
    for key in [
        &replay_key,
        &boundary_key,
        &key_c,
        &key_d,
        &key_h,
        &key_e,
        &key_f,
        &key_g,
        &key_x,
    ] {
        assert!(by_key.contains_key(key.as_str()), "missing {key}: {body}");
    }
    for item in items {
        let counts = item["triage_counts"].as_object().unwrap();
        let sum: u64 = counts.values().map(|value| value.as_u64().unwrap()).sum();
        assert_eq!(sum, item["alert_count"].as_u64().unwrap(), "{item}");
        assert_eq!(item["triage_status"], "open", "{item}");
        assert_eq!(counts.get("open"), Some(&serde_json::json!(sum)), "{item}");
        assert_eq!(counts.len(), 1, "{item}");
    }

    let replay = by_key[replay_key.as_str()];
    assert_eq!(replay["sensor_id"], REPLAY_SENSOR);
    assert_eq!(replay["src_ip"], "10.11.10.147");
    assert_eq!(replay["dst_ip"], "93.152.209.36");
    assert_eq!(replay["dst_port"], 443);
    assert_eq!(replay["proto"], "TCP");
    assert_eq!(replay["event_count"], 125, "{replay}");
    assert_eq!(replay["alert_count"], 251, "{replay}");
    assert_eq!(
        replay["first_ts"],
        micros(replay_start + ChronoDuration::seconds(10))
    );
    assert_eq!(
        replay["last_ts"],
        micros(replay_start + ChronoDuration::minutes(124) + ChronoDuration::seconds(10))
    );
    assert_eq!(replay["severity"], 1, "{replay}");
    let replay_rules = replay["rules"].as_array().unwrap();
    assert_eq!(replay_rules.len(), 3, "{replay}");
    assert_eq!(replay_rules[0]["signature_id"], 2013926);
    assert_eq!(replay_rules[0]["signature"], ET_SIG_B);
    assert_eq!(replay_rules[0]["rule_source"], "et/open");
    assert_eq!(replay_rules[0]["count"], 125);
    assert_eq!(replay_rules[0]["severity"], 3);
    assert!(replay_rules[0]["signature_zh"].is_null());
    assert_eq!(replay_rules[1]["signature_id"], 2035892);
    assert_eq!(replay_rules[1]["rule_source"], "et/open");
    assert_eq!(replay_rules[1]["count"], 125);
    assert_eq!(replay_rules[1]["severity"], 2);
    assert_eq!(replay_rules[2]["signature_id"], 92024574);
    assert_eq!(replay_rules[2]["signature"], THREATFOX_SIG);
    assert_eq!(replay_rules[2]["rule_source"], "abuse.ch/threatfox");
    assert_eq!(replay_rules[2]["count"], 1);
    assert_eq!(replay_rules[2]["severity"], 1);
    assert_eq!(
        replay_rules[2]["signature_zh"],
        "恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 100%）"
    );

    let boundary = by_key[boundary_key.as_str()];
    assert_eq!(boundary["event_count"], 2, "{boundary}");
    assert_eq!(boundary["alert_count"], 4, "{boundary}");
    assert_eq!(boundary["first_ts"], micros(boundary_t1));
    assert_eq!(boundary["last_ts"], micros(boundary_t4));
    assert_eq!(boundary["severity"], 2);
    assert_eq!(boundary["rules"].as_array().unwrap().len(), 1);
    assert_eq!(boundary["rules"][0]["signature_id"], 2035892);
    assert_eq!(boundary["rules"][0]["rule_source"], "et/open");
    assert_eq!(boundary["rules"][0]["count"], 4);

    assert_eq!(by_key[key_c.as_str()]["rules"][0]["rule_source"], "et/open");
    assert_eq!(by_key[key_d.as_str()]["rules"][0]["rule_source"], "et/open");
    assert_eq!(
        by_key[key_h.as_str()]["rules"][0]["rule_source"],
        "local",
        "stored rule_source must win over the ET signature prefix"
    );
    assert_eq!(by_key[key_f.as_str()]["proto"], "UDP");
    assert_eq!(by_key[key_e.as_str()]["dst_port"], 81);

    let group_g = by_key[key_g.as_str()];
    assert_eq!(group_g["event_count"], 2, "{group_g}");
    assert_eq!(group_g["alert_count"], 2, "{group_g}");
    assert_eq!(group_g["first_ts"], micros(g_ts_a));
    assert_eq!(group_g["last_ts"], micros(g_ts_b));

    let group_x = by_key[key_x.as_str()];
    assert_eq!(group_x["event_count"], 34, "{group_x}");
    assert_eq!(group_x["alert_count"], 2001, "{group_x}");
    assert_eq!(group_x["severity"], 3);
    assert_eq!(group_x["rules"][0]["count"], 2001);

    // Newest `last_ts` first, with deterministic tiebreak on identical
    // timestamps (sensor desc, src desc, dst desc, port desc, proto desc).
    let mut previous_ts: Option<DateTime<Utc>> = None;
    for item in items {
        let last_ts = DateTime::parse_from_rfc3339(item["last_ts"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        if let Some(previous) = previous_ts {
            assert!(
                last_ts <= previous,
                "groups not sorted by last_ts DESC: {body}"
            );
        }
        previous_ts = Some(last_ts);
    }
    let tie_keys: Vec<String> = items
        .iter()
        .filter(|item| item["last_ts"] == serde_json::json!(micros(same_ts)))
        .map(group_key_json)
        .collect();
    assert_eq!(
        tie_keys,
        vec![
            key_d.clone(),
            key_h.clone(),
            key_e.clone(),
            key_f.clone(),
            key_c.clone()
        ]
    );

    // 2. Filters apply before grouping (signature/severity/ip/port/proto).
    let filter_cases: Vec<(String, Vec<(String, u64)>)> = vec![
        (
            "signature_id=92024574".to_owned(),
            vec![(replay_key.clone(), 1)],
        ),
        ("severity=1".to_owned(), vec![(replay_key.clone(), 1)]),
        (
            "severity=2".to_owned(),
            vec![
                (boundary_key.clone(), 4),
                (replay_key.clone(), 125),
                (key_c.clone(), 1),
                (key_d.clone(), 1),
                (key_h.clone(), 1),
                (key_e.clone(), 1),
                (key_f.clone(), 1),
                (key_g.clone(), 2),
            ],
        ),
        (
            "src_ip=10.11.10.147".to_owned(),
            vec![(replay_key.clone(), 251)],
        ),
        (
            "dst_ip=93.152.209.36".to_owned(),
            vec![(replay_key.clone(), 251)],
        ),
        ("dst_port=443".to_owned(), vec![(replay_key.clone(), 251)]),
        ("proto=UDP".to_owned(), vec![(key_f.clone(), 1)]),
        (
            "sensor_id=replay-20261110".to_owned(),
            vec![(replay_key.clone(), 251)],
        ),
        (
            "signature_id=2035892&proto=TCP&src_ip=10.0.0.3&dst_ip=10.0.0.30&dst_port=80"
                .to_owned(),
            vec![(key_c.clone(), 1)],
        ),
    ];
    for (filter, expected) in filter_cases {
        let uri = format!("/api/v1/alerts/groups?{main_query}&{filter}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{filter}: {body}");
        assert_eq!(
            body["total_groups"],
            expected.len() as u64,
            "{filter}: {body}"
        );
        let actual: HashMap<String, u64> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| (group_key_json(item), item["alert_count"].as_u64().unwrap()))
            .collect();
        let expected_map: HashMap<String, u64> = expected.into_iter().collect();
        assert_eq!(actual, expected_map, "{filter}: {body}");
    }
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{main_query}&signature_id=92024574"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let item = &body["items"][0];
    assert_eq!(item["event_count"], 1, "{item}");
    assert_eq!(item["alert_count"], 1, "{item}");
    assert_eq!(item["severity"], 1, "{item}");
    assert_eq!(item["first_ts"], item["last_ts"]);
    assert_eq!(
        item["first_ts"],
        micros(replay_start + ChronoDuration::minutes(60) + ChronoDuration::seconds(20))
    );
    assert_eq!(item["rules"].as_array().unwrap().len(), 1);
    assert_eq!(item["rules"][0]["signature_id"], 92024574);
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{main_query}&severity=2"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replay_sev2 = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == replay_key)
        .unwrap();
    assert_eq!(replay_sev2["severity"], 2, "{replay_sev2}");
    assert_eq!(replay_sev2["alert_count"], 125, "{replay_sev2}");
    assert_eq!(replay_sev2["event_count"], 125, "{replay_sev2}");
    assert_eq!(replay_sev2["rules"].as_array().unwrap().len(), 1);
    assert_eq!(replay_sev2["rules"][0]["signature_id"], 2035892);

    // 3. Adjacent time windows count the same group key separately (filters
    //    run before grouping).
    let w_g1 = format!("from={}&to={}", secs(g_ts_a), secs(g_ts_b));
    let (status, body) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{w_g1}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    assert_eq!(group_key_json(&body["items"][0]), key_g);
    assert_eq!(body["items"][0]["alert_count"], 1);
    assert_eq!(body["items"][0]["event_count"], 1);
    assert_eq!(body["items"][0]["first_ts"], micros(g_ts_a));
    let w_g2 = format!(
        "from={}&to={}",
        secs(g_ts_b),
        secs(g_ts_b + ChronoDuration::seconds(60))
    );
    let (status, body) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{w_g2}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    assert_eq!(body["items"][0]["alert_count"], 1);
    assert_eq!(body["items"][0]["event_count"], 1);
    assert_eq!(body["items"][0]["first_ts"], micros(g_ts_b));
    let w_g_both = format!(
        "from={}&to={}",
        secs(g_ts_a),
        secs(g_ts_b + ChronoDuration::seconds(60))
    );
    let (status, body) =
        get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{w_g_both}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    assert_eq!(body["items"][0]["alert_count"], 2);
    assert_eq!(body["items"][0]["event_count"], 2);

    // 4. Cursor pagination walks every group exactly once and matches the
    //    full ordering, including limit=1 tiebreak coverage.
    let all_keys: Vec<String> = items.iter().map(group_key_json).collect();
    let (paged_keys, page_sizes) = paginate_group_keys(&app, &viewer, &list_uri, 1).await;
    assert_eq!(paged_keys, all_keys);
    assert_eq!(page_sizes, vec![1; 9]);
    let (paged_keys_4, page_sizes_4) = paginate_group_keys(&app, &viewer, &list_uri, 4).await;
    assert_eq!(paged_keys_4, all_keys);
    assert_eq!(page_sizes_4, vec![4, 4, 1]);
    assert_eq!(all_keys.iter().collect::<BTreeSet<_>>().len(), 9);
    let mut deduped = all_keys.clone();
    deduped.dedup();
    assert_eq!(deduped, all_keys);

    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{main_window}&cursor=garbage"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "cursor");
    let (status, empty) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/alerts/groups?from={}&to={}",
            secs(base + ChronoDuration::hours(1)),
            secs(base + ChronoDuration::hours(2))
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["total_groups"], 0);
    assert!(empty["items"].as_array().unwrap().is_empty());
    assert!(empty.get("next_cursor").is_none());

    // 5. Events endpoint: one event per 60-second bucket, multi-rule buckets
    //    merged, ordering, cursor pagination and exact total_events.
    let events_base = format!(
        "/api/v1/alerts/groups/events?sensor_id={REPLAY_SENSOR}&src_ip=10.11.10.147\
         &dst_ip=93.152.209.36&dst_port=443&proto=TCP&{main_query}"
    );
    let (status, body) = get_json(&app, &viewer, &format!("{events_base}&limit=100")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 125, "{body}");
    let first_page = body["items"].as_array().unwrap();
    assert_eq!(first_page.len(), 100, "{body}");
    let newest_start = replay_start + ChronoDuration::minutes(124);
    assert_eq!(first_page[0]["event_start"], micros(newest_start));
    assert_eq!(
        first_page[0]["event_end"],
        micros(newest_start + ChronoDuration::seconds(60))
    );
    assert_eq!(
        first_page[0]["first_ts"],
        micros(newest_start + ChronoDuration::seconds(10))
    );
    assert_eq!(
        first_page[0]["last_ts"],
        micros(newest_start + ChronoDuration::seconds(10))
    );
    assert_eq!(first_page[0]["alert_count"], 2);
    let first_rules = first_page[0]["rules"].as_array().unwrap();
    assert_eq!(first_rules.len(), 2);
    assert_eq!(first_rules[0]["signature_id"], 2013926);
    assert_eq!(first_rules[0]["rule_source"], "et/open");
    assert_eq!(first_rules[0]["count"], 1);
    assert_eq!(first_rules[1]["signature_id"], 2035892);
    assert_eq!(first_rules[1]["rule_source"], "et/open");
    assert_eq!(first_rules[1]["count"], 1);

    let (all_events, event_page_sizes) = paginate_events(&app, &viewer, &events_base, 20).await;
    assert_eq!(all_events.len(), 125);
    assert_eq!(event_page_sizes, vec![20, 20, 20, 20, 20, 20, 5]);
    let mut starts: Vec<DateTime<Utc>> = all_events
        .iter()
        .map(|item| {
            DateTime::parse_from_rfc3339(item["event_start"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc)
        })
        .collect();
    let sorted = {
        let mut clone = starts.clone();
        clone.sort_by(|left, right| right.cmp(left));
        clone
    };
    assert_eq!(starts, sorted);
    assert_eq!(starts.len(), 125);
    starts.dedup();
    assert_eq!(starts.len(), 125);
    let minute60 = replay_start + ChronoDuration::minutes(60);
    let event60 = all_events
        .iter()
        .find(|item| item["event_start"] == serde_json::json!(micros(minute60)))
        .expect("minute 60 event");
    assert_eq!(
        event60["event_end"],
        micros(minute60 + ChronoDuration::seconds(60))
    );
    assert_eq!(event60["alert_count"], 3, "{event60}");
    assert_eq!(
        event60["first_ts"],
        micros(minute60 + ChronoDuration::seconds(10))
    );
    assert_eq!(
        event60["last_ts"],
        micros(minute60 + ChronoDuration::seconds(20))
    );
    let rules60 = event60["rules"].as_array().unwrap();
    assert_eq!(rules60.len(), 3);
    assert_eq!(rules60[0]["signature_id"], 2013926);
    assert_eq!(rules60[0]["rule_source"], "et/open");
    assert_eq!(rules60[0]["count"], 1);
    assert_eq!(rules60[1]["signature_id"], 2035892);
    assert_eq!(rules60[1]["rule_source"], "et/open");
    assert_eq!(rules60[1]["count"], 1);
    assert_eq!(rules60[2]["signature_id"], 92024574);
    assert_eq!(rules60[2]["rule_source"], "abuse.ch/threatfox");
    assert_eq!(rules60[2]["count"], 1);
    assert!(rules60[2]["signature_zh"].is_string());
    let oldest = all_events.last().unwrap();
    assert_eq!(oldest["event_start"], micros(replay_start));
    assert_eq!(
        oldest["event_end"],
        micros(replay_start + ChronoDuration::seconds(60))
    );
    assert_eq!(oldest["alert_count"], 2, "{oldest}");

    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("{events_base}&signature_id=92024574"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 1, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["event_start"], micros(minute60));
    assert_eq!(body["items"][0]["alert_count"], 1);
    assert_eq!(
        body["items"][0]["first_ts"],
        micros(minute60 + ChronoDuration::seconds(20))
    );
    assert_eq!(body["items"][0]["first_ts"], body["items"][0]["last_ts"]);
    assert_eq!(body["items"][0]["rules"].as_array().unwrap().len(), 1);
    let (status, body) = get_json(&app, &viewer, &format!("{events_base}&severity=1")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 1, "{body}");
    assert_eq!(body["items"][0]["rules"][0]["signature_id"], 92024574);
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!(
            "{events_base}&from={}&to={}",
            secs(replay_start),
            secs(replay_start + ChronoDuration::seconds(60))
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 1, "{body}");
    assert_eq!(body["items"][0]["event_start"], micros(replay_start));
    assert_eq!(body["items"][0]["alert_count"], 2);

    // Boundary group events: 59.999s and the next minute are separate events;
    // alerts inside the same bucket merge into one event.
    let boundary_events = format!(
        "/api/v1/alerts/groups/events?sensor_id=sensor-a&src_ip=10.0.0.2\
         &dst_ip=10.0.0.20&dst_port=8443&proto=TCP&{main_query}"
    );
    let (status, body) = get_json(&app, &viewer, &boundary_events).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 2, "{body}");
    let boundary_items = body["items"].as_array().unwrap();
    assert_eq!(boundary_items[0]["event_start"], micros(boundary_t2));
    assert_eq!(
        boundary_items[0]["event_end"],
        micros(boundary_t2 + ChronoDuration::seconds(60))
    );
    assert_eq!(boundary_items[0]["alert_count"], 3, "{}", boundary_items[0]);
    assert_eq!(boundary_items[0]["first_ts"], micros(boundary_t2));
    assert_eq!(boundary_items[0]["last_ts"], micros(boundary_t4));
    assert_eq!(boundary_items[1]["event_start"], micros(boundary_start));
    assert_eq!(boundary_items[1]["alert_count"], 1);
    assert_eq!(boundary_items[1]["first_ts"], micros(boundary_t1));
    assert_eq!(boundary_items[1]["last_ts"], micros(boundary_t1));

    let (status, body) = get_json(&app, &viewer, &format!("{events_base}&cursor=garbage")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "cursor");
    let (status, empty) = get_json(
        &app,
        &viewer,
        &format!(
            "{events_base}&from={}&to={}",
            secs(base + ChronoDuration::hours(1)),
            secs(base + ChronoDuration::hours(2))
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["total_events"], 0);
    assert!(empty["items"].as_array().unwrap().is_empty());
    assert!(empty.get("next_cursor").is_none());

    // 6. Expanding an event with the existing flat list (using the new proto
    //    filter and exclusive `to`) returns the same raw alert count.
    let event_uri = format!(
        "/api/v1/alerts?from={}&to={}&sensor_id={REPLAY_SENSOR}&src_ip=10.11.10.147\
         &dst_ip=93.152.209.36&dst_port=443&proto=TCP&limit=500",
        secs(minute60),
        secs(minute60 + ChronoDuration::seconds(60))
    );
    let (status, flat_event) = get_json(&app, &viewer, &event_uri).await;
    assert_eq!(status, StatusCode::OK, "{flat_event}");
    let flat_items = flat_event["items"].as_array().unwrap();
    assert_eq!(flat_items.len(), 3, "{flat_event}");
    assert_eq!(
        flat_items
            .iter()
            .filter(|item| item["signature_id"] == 92024574)
            .count(),
        1
    );
    for item in flat_items {
        assert_eq!(item["proto"], "TCP");
        assert_eq!(item["rule_source"], "", "flat rows keep raw rule_source");
        let ts = DateTime::parse_from_rfc3339(item["ts"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        assert!(ts >= minute60 && ts < minute60 + ChronoDuration::seconds(60));
    }

    let boundary_event1 = format!(
        "/api/v1/alerts?from={}&to={}&sensor_id=sensor-a&src_ip=10.0.0.2\
         &dst_ip=10.0.0.20&dst_port=8443&proto=TCP&limit=500",
        secs(boundary_start),
        secs(boundary_start + ChronoDuration::seconds(60))
    );
    let (status, flat_b1) = get_json(&app, &viewer, &boundary_event1).await;
    assert_eq!(status, StatusCode::OK, "{flat_b1}");
    assert_eq!(flat_b1["items"].as_array().unwrap().len(), 1);
    let boundary_event2 = format!(
        "/api/v1/alerts?from={}&to={}&sensor_id=sensor-a&src_ip=10.0.0.2\
         &dst_ip=10.0.0.20&dst_port=8443&proto=TCP&limit=500",
        secs(boundary_start + ChronoDuration::seconds(60)),
        secs(boundary_start + ChronoDuration::seconds(120))
    );
    let (status, flat_b2) = get_json(&app, &viewer, &boundary_event2).await;
    assert_eq!(status, StatusCode::OK, "{flat_b2}");
    assert_eq!(flat_b2["items"].as_array().unwrap().len(), 3);

    let (status, udp_flat) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?{main_query}&proto=UDP&limit=50"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{udp_flat}");
    let udp_items = udp_flat["items"].as_array().unwrap();
    assert_eq!(udp_items.len(), 1, "{udp_flat}");
    assert_eq!(udp_items[0]["alert_id"], "500005");
    assert_eq!(udp_items[0]["proto"], "UDP");

    // 7. Triage state before grouping: acknowledge the ThreatFox alert via the
    //    single-alert batch endpoint and check group status/counts and filters.
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/batch-state",
        serde_json::json!({"alert_ids": ["300000"], "status": "acknowledged"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get_json(&app, &viewer, &format!("{list_uri}&limit=200")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replay = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == replay_key)
        .unwrap();
    assert_eq!(replay["triage_status"], "mixed", "{replay}");
    assert_eq!(
        replay["triage_counts"],
        serde_json::json!({"open": 250, "acknowledged": 1})
    );
    for (
        filter,
        expected_groups,
        expected_replay_count,
        expected_event_count,
        expected_status,
        expected_counts,
    ) in [
        (
            "status=acknowledged",
            1u64,
            1u64,
            1u64,
            "acknowledged",
            serde_json::json!({"acknowledged": 1}),
        ),
        (
            "status=open",
            9,
            250,
            125,
            "open",
            serde_json::json!({"open": 250}),
        ),
        (
            "status=untriaged",
            9,
            250,
            125,
            "open",
            serde_json::json!({"open": 250}),
        ),
    ] {
        let uri = format!("/api/v1/alerts/groups?{main_query}&{filter}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "{filter}: {body}");
        assert_eq!(body["total_groups"], expected_groups, "{filter}: {body}");
        let replay = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| group_key_json(item) == replay_key)
            .unwrap();
        assert_eq!(replay["alert_count"], expected_replay_count, "{filter}");
        assert_eq!(replay["triage_status"], expected_status, "{filter}");
        assert_eq!(replay["triage_counts"], expected_counts, "{filter}");
        assert_eq!(replay["event_count"], expected_event_count, "{filter}");
    }

    // 8. Group state: whole replay group (251 alerts) becomes closed with
    //    per-alert audit rows.
    let audits_before = state_audit_rows(&sqlite).await;
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": REPLAY_SENSOR,
                "src_ip": "10.11.10.147",
                "dst_ip": "93.152.209.36",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {"from": secs(main_from), "to": secs(main_to)},
            "status": "closed",
            "note": "group closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 251, "{body}");
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["sensor_id"], REPLAY_SENSOR);
    assert_eq!(groups[0]["src_ip"], "10.11.10.147");
    assert_eq!(groups[0]["dst_ip"], "93.152.209.36");
    assert_eq!(groups[0]["dst_port"], 443);
    assert_eq!(groups[0]["proto"], "TCP");
    assert_eq!(groups[0]["updated"], 251);
    assert_eq!(groups[0]["status"], "closed");
    assert_eq!(state_audit_rows(&sqlite).await, audits_before + 251);
    assert_eq!(state_rows(&sqlite).await, 251);
    for alert_id in ["100000", "200000", "300000"] {
        let (state, assignee, note): (String, Option<String>, Option<String>) =
            sqlx::query_as("SELECT status, assignee_id, note FROM alert_state WHERE alert_id = ?")
                .bind(alert_id)
                .fetch_one(sqlite.pool())
                .await
                .unwrap();
        assert_eq!(state, "closed", "{alert_id}");
        assert_eq!(assignee.as_deref(), Some(analyst_id.as_str()), "{alert_id}");
        assert_eq!(note.as_deref(), Some("group closed"), "{alert_id}");
    }
    let (status, body) = get_json(&app, &viewer, &format!("{list_uri}&limit=200")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replay = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == replay_key)
        .unwrap();
    assert_eq!(replay["triage_status"], "closed", "{replay}");
    assert_eq!(replay["triage_counts"], serde_json::json!({"closed": 251}));

    // 9. Scope limits the resolved members; mixed status afterwards.
    let first_ten_minutes_to = replay_start + ChronoDuration::minutes(10);
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": REPLAY_SENSOR,
                "src_ip": "10.11.10.147",
                "dst_ip": "93.152.209.36",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {"from": secs(replay_start), "to": secs(first_ten_minutes_to)},
            "status": "acknowledged"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 20, "{body}");
    let (status, body) = get_json(&app, &viewer, &format!("{list_uri}&limit=200")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replay = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == replay_key)
        .unwrap();
    assert_eq!(replay["triage_status"], "mixed", "{replay}");
    assert_eq!(
        replay["triage_counts"],
        serde_json::json!({"closed": 231, "acknowledged": 20}),
        "{replay}"
    );
    let (state_in, assignee_in): (String, Option<String>) =
        sqlx::query_as("SELECT status, assignee_id FROM alert_state WHERE alert_id = '100000'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(state_in, "acknowledged");
    assert_eq!(assignee_in.as_deref(), Some(analyst_id.as_str()));
    let state_out: String =
        sqlx::query_scalar("SELECT status FROM alert_state WHERE alert_id = '100010'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(state_out, "closed");

    // Scope `status` filter only selects the acknowledged members; `open`
    // resets them and clears assignees.
    let audits_before = state_audit_rows(&sqlite).await;
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": REPLAY_SENSOR,
                "src_ip": "10.11.10.147",
                "dst_ip": "93.152.209.36",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {
                "from": secs(replay_start),
                "to": secs(first_ten_minutes_to),
                "status": "acknowledged"
            },
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 20, "{body}");
    assert_eq!(state_audit_rows(&sqlite).await, audits_before + 20);
    let (state_in, assignee_in): (String, Option<String>) =
        sqlx::query_as("SELECT status, assignee_id FROM alert_state WHERE alert_id = '100000'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(state_in, "open");
    assert!(assignee_in.is_none());
    let (status, body) = get_json(&app, &viewer, &format!("{list_uri}&limit=200")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replay = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == replay_key)
        .unwrap();
    assert_eq!(replay["triage_status"], "mixed", "{replay}");
    assert_eq!(
        replay["triage_counts"],
        serde_json::json!({"closed": 231, "open": 20})
    );

    // Explicit assignee on a single-alert group, then open resets it.
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-a",
                "src_ip": "10.0.0.3",
                "dst_ip": "10.0.0.30",
                "dst_port": 80,
                "proto": "TCP"
            }],
            "status": "false_positive",
            "assignee_id": admin_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 1, "{body}");
    let (state_c, assignee_c): (String, Option<String>) =
        sqlx::query_as("SELECT status, assignee_id FROM alert_state WHERE alert_id = '500001'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(state_c, "false_positive");
    assert_eq!(assignee_c.as_deref(), Some(admin_id.as_str()));
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?{main_query}&limit=200"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let item_c = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| group_key_json(item) == key_c)
        .unwrap();
    assert_eq!(item_c["triage_status"], "false_positive");
    assert_eq!(
        item_c["triage_counts"],
        serde_json::json!({"false_positive": 1})
    );
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-a",
                "src_ip": "10.0.0.3",
                "dst_ip": "10.0.0.30",
                "dst_port": 80,
                "proto": "TCP"
            }],
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 1, "{body}");
    let (state_c, assignee_c): (String, Option<String>) =
        sqlx::query_as("SELECT status, assignee_id FROM alert_state WHERE alert_id = '500001'")
            .fetch_one(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(state_c, "open");
    assert!(assignee_c.is_none());

    // 10. Invalid group state requests write nothing (0 members / scope no
    //     members / >2000 alerts / viewer / CSRF).
    let audits_before = state_audit_rows(&sqlite).await;
    let states_before = state_rows(&sqlite).await;
    let c_group = serde_json::json!({
        "sensor_id": "sensor-a",
        "src_ip": "10.0.0.3",
        "dst_ip": "10.0.0.30",
        "dst_port": 80,
        "proto": "TCP"
    });
    let r_group = serde_json::json!({
        "sensor_id": REPLAY_SENSOR,
        "src_ip": "10.11.10.147",
        "dst_ip": "93.152.209.36",
        "dst_port": 443,
        "proto": "TCP"
    });
    // Group exists but has no members in the far-future scope.
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [c_group],
            "scope": {
                "from": secs(base + ChronoDuration::hours(2)),
                "to": secs(base + ChronoDuration::hours(3))
            },
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "groups");
    assert_eq!(state_audit_rows(&sqlite).await, audits_before);
    assert_eq!(state_rows(&sqlite).await, states_before);

    // One valid group plus a group with no members in scope: all-or-nothing.
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [c_group, r_group],
            "scope": {
                "from": secs(same_ts),
                "to": secs(same_ts + ChronoDuration::seconds(60))
            },
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "groups");
    assert_eq!(state_audit_rows(&sqlite).await, audits_before);
    let c_state: Option<String> =
        sqlx::query_scalar("SELECT status FROM alert_state WHERE alert_id = '500001'")
            .fetch_optional(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(c_state.as_deref(), Some("open"));

    // Over the 2000-alert cap.
    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-cap",
                "src_ip": "10.9.0.1",
                "dst_ip": "10.9.0.2",
                "dst_port": 9999,
                "proto": "TCP"
            }],
            "scope": {"from": secs(main_from), "to": secs(main_to)},
            "status": "acknowledged"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "groups");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("2000"), "{message}");
    assert!(message.contains("narrow"), "{message}");
    assert_eq!(state_audit_rows(&sqlite).await, audits_before);
    let cap_states: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_state WHERE CAST(alert_id AS INTEGER) BETWEEN 900000 AND 902000",
    )
    .fetch_one(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(cap_states, 0);

    // Viewer write denied and missing CSRF rejected on the live router.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                serde_json::json!({"groups": [c_group], "status": "closed"}),
            ),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(with_cookie_no_csrf(
            json_request(
                "POST",
                "/api/v1/alerts/groups/state",
                serde_json::json!({"groups": [c_group], "status": "closed"}),
            ),
            &analyst,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(state_audit_rows(&sqlite).await, audits_before);
    let c_state: Option<String> =
        sqlx::query_scalar("SELECT status FROM alert_state WHERE alert_id = '500001'")
            .fetch_optional(sqlite.pool())
            .await
            .unwrap();
    assert_eq!(c_state.as_deref(), Some("open"));

    // 11. Raw rows, exports and timeseries keep raw-row semantics.
    let flat_ids =
        paginate_alert_ids(&app, &viewer, &format!("/api/v1/alerts?{main_query}"), 500).await;
    assert_eq!(flat_ids.len() as u64, main_alert_total);
    assert_eq!(
        flat_ids.iter().collect::<BTreeSet<_>>().len(),
        flat_ids.len(),
        "flat alert pagination must not repeat rows"
    );
    let (status, series) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/timeseries?{main_query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{series}");
    let series_total: u64 = series["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|point| point["count"].as_u64().unwrap())
        .sum();
    assert_eq!(series_total, main_alert_total);
    let (status, export) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/100005/export?sensor_id={REPLAY_SENSOR}&window_seconds=3600"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert_eq!(export["alert"]["alert_id"], "100005");
    assert!(export["alert"].get("signature_id").is_some());
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_groups_performance() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_alert_groups_perf_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let clickhouse = test_clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let (app, sqlite) = build_app(clickhouse.clone()).await;
    let viewer = login(&app, "viewer1").await;

    let now = Utc::now();
    let base = DateTime::from_timestamp((now.timestamp() / 60) * 60, 0).unwrap();

    const ET_SIG_A: &str = "ET WEB_SERVER Possible HTTP POST request";
    const ET_SIG_B: &str = "ET SCAN Potential SSH Scan";
    const THREATFOX_SIG: &str =
        "ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 100%)";
    const SSLBL_SIG: &str = "SSLBL: Malicious SSL certificate detected (Amadey C&C)";
    const URLHAUS_SIG: &str = "URLhaus Known malware download URL detected (1234567)";

    let mut rows: Vec<AlertRow> = Vec::new();
    let replay_start = base - ChronoDuration::hours(6);
    let replay_src = ipv4(10, 11, 10, 147);
    let replay_dst = ipv4(93, 152, 209, 36);
    for i in 0..125i64 {
        let minute = replay_start + ChronoDuration::minutes(i);
        let ts = minute + ChronoDuration::seconds(10);
        let mut row_a = base_alert_row(
            ts,
            100_000 + i as u64,
            "replay-20261110",
            2035892,
            replay_src,
            replay_dst,
            443,
            "TCP",
            2,
            "scan_probe",
        );
        row_a.signature = ET_SIG_A.to_owned();
        rows.push(row_a);
        let mut row_b = base_alert_row(
            ts,
            200_000 + i as u64,
            "replay-20261110",
            2013926,
            replay_src,
            replay_dst,
            443,
            "TCP",
            3,
            "scan_probe",
        );
        row_b.signature = ET_SIG_B.to_owned();
        rows.push(row_b);
        if i == 60 {
            let mut row_tf = base_alert_row(
                minute + ChronoDuration::seconds(20),
                300_000,
                "replay-20261110",
                92024574,
                replay_src,
                replay_dst,
                443,
                "TCP",
                1,
                "scan_probe",
            );
            row_tf.signature = THREATFOX_SIG.to_owned();
            rows.push(row_tf);
        }
    }
    // Five extra rows in one replay bucket to reach 256 raw replay-shaped rows.
    for j in 0..5u64 {
        let minute = replay_start + ChronoDuration::minutes(37);
        let mut row = base_alert_row(
            minute + ChronoDuration::seconds(30 + j as i64),
            350_000 + j,
            "replay-20261110",
            2035555,
            replay_src,
            replay_dst,
            443,
            "TCP",
            2,
            "scan_probe",
        );
        row.signature = ET_SIG_A.to_owned();
        rows.push(row);
    }

    // 50,000 alerts with one group key: 5,000 minute buckets with 10 alerts
    // each across five rules, stored rule_source left empty to exercise the
    // signature-prefix fallback.
    let perf_start = base - ChronoDuration::days(4);
    let perf_src = ipv4(10, 50, 0, 1);
    let perf_dst = ipv4(10, 50, 0, 2);
    let rules: [(u32, &str, u8); 5] = [
        (2035892, ET_SIG_A, 2),
        (2013926, ET_SIG_B, 3),
        (92024574, THREATFOX_SIG, 1),
        (92024575, SSLBL_SIG, 2),
        (92024576, URLHAUS_SIG, 2),
    ];
    for bucket in 0..5000i64 {
        let minute = perf_start + ChronoDuration::minutes(bucket);
        for round in 0..2i64 {
            for (rule_index, (signature_id, signature, severity)) in rules.iter().enumerate() {
                let alert_id =
                    1_000_000 + bucket as u64 * 10 + round as u64 * 5 + rule_index as u64;
                let mut row = base_alert_row(
                    minute + ChronoDuration::seconds(round * 25 + rule_index as i64 * 2),
                    alert_id,
                    "perf-sensor",
                    *signature_id,
                    perf_src,
                    perf_dst,
                    443,
                    "TCP",
                    *severity,
                    "scan_probe",
                );
                row.signature = (*signature).to_owned();
                rows.push(row);
            }
        }
    }
    assert_eq!(rows.len(), 256 + 50_000);

    let insert_start = Instant::now();
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    println!(
        "perf: inserted {} alerts in {:?}",
        rows.len(),
        insert_start.elapsed()
    );

    let from = perf_start - ChronoDuration::minutes(1);
    let to = base + ChronoDuration::hours(1);
    let window = format!("from={}&to={}", secs(from), secs(to));

    let groups_uri = format!("/api/v1/alerts/groups?{window}&limit=50");
    let cold_start = Instant::now();
    let (status, body) = get_json(&app, &viewer, &groups_uri).await;
    let groups_cold = cold_start.elapsed();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 2, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    let warm_start = Instant::now();
    let (status, body_warm) = get_json(&app, &viewer, &groups_uri).await;
    let groups_warm = warm_start.elapsed();
    assert_eq!(status, StatusCode::OK, "{body_warm}");
    assert_eq!(body_warm["total_groups"], 2, "{body_warm}");
    println!(
        "perf: groups list limit=50 cold={group_cold:?} warm={groups_warm:?} \
         total_groups=2 (one group: 50000 alerts / 5000 events / 5 rules)",
        group_cold = groups_cold
    );

    let events_uri = format!(
        "/api/v1/alerts/groups/events?sensor_id=perf-sensor&src_ip=10.50.0.1\
         &dst_ip=10.50.0.2&dst_port=443&proto=TCP&{window}&limit=20"
    );
    let cold_start = Instant::now();
    let (status, body) = get_json(&app, &viewer, &events_uri).await;
    let events_cold = cold_start.elapsed();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 5000, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 20);
    assert_eq!(body["items"][0]["alert_count"], 10);
    assert_eq!(body["items"][0]["rules"].as_array().unwrap().len(), 5);
    let warm_start = Instant::now();
    let (status, body_warm) = get_json(&app, &viewer, &events_uri).await;
    let events_warm = warm_start.elapsed();
    assert_eq!(status, StatusCode::OK, "{body_warm}");
    assert_eq!(body_warm["total_events"], 5000, "{body_warm}");
    println!(
        "perf: events list limit=20 cold={events_cold:?} warm={events_warm:?} total_events=5000"
    );
    assert!(
        groups_warm < std::time::Duration::from_secs(10),
        "groups list unexpectedly slow: {groups_warm:?}"
    );
    assert!(
        events_warm < std::time::Duration::from_secs(10),
        "events list unexpectedly slow: {events_warm:?}"
    );

    // More than 5000 global non-open states triggers the bounded member
    // fallback path. One replay alert is closed among 5001 unrelated fake
    // states: the fallback must still report exact mixed counts.
    {
        let mut tx = sqlite.pool().begin().await.unwrap();
        for i in 0..5001u64 {
            sqlx::query(
                "INSERT INTO alert_state (id, alert_id, status) VALUES (?, ?, 'acknowledged')",
            )
            .bind(format!("fake-state-{i}"))
            .bind(format!("fake-alert-{i}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO alert_state (id, alert_id, status) VALUES ('replay-closed', '100000', 'closed')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let replay_uri = format!("/api/v1/alerts/groups?{window}&sensor_id=replay-20261110&limit=50");
    let fallback_start = Instant::now();
    let (status, body) = get_json(&app, &viewer, &replay_uri).await;
    let fallback_elapsed = fallback_start.elapsed();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    let replay_item = &body["items"][0];
    assert_eq!(replay_item["alert_count"], 256, "{replay_item}");
    assert_eq!(replay_item["event_count"], 125, "{replay_item}");
    assert_eq!(replay_item["triage_status"], "mixed", "{replay_item}");
    assert_eq!(
        replay_item["triage_counts"],
        serde_json::json!({"open": 255, "closed": 1}),
        "{replay_item}"
    );
    println!("perf: truncated-state fallback replay group in {fallback_elapsed:?}");

    // The whole page contains 50,000+ perf members, above the 20000 cap.
    let cap_start = Instant::now();
    let (status, body) = get_json(&app, &viewer, &groups_uri).await;
    let cap_elapsed = cap_start.elapsed();
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "filters", "{body}");
    println!("perf: truncated-state member cap rejection in {cap_elapsed:?}");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_groups_native_ipv6() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_alert_groups_v6_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let clickhouse = test_clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let (app, _sqlite) = build_app(clickhouse.clone()).await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let now = Utc::now();
    let base = DateTime::from_timestamp((now.timestamp() / 60) * 60, 0).unwrap();
    let ts = base - ChronoDuration::minutes(10);
    let window = format!(
        "from={}&to={}",
        secs(base - ChronoDuration::minutes(15)),
        secs(base + ChronoDuration::minutes(1))
    );

    let native_src: [u8; 16] = "::ffff:1:2:3:4"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let native_dst: [u8; 16] = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let mut rows = Vec::new();
    for offset in 0..2u64 {
        let mut row = base_alert_row(
            ts + ChronoDuration::seconds(offset as i64),
            800_001 + offset,
            "sensor-v6",
            2035892,
            native_src,
            native_dst,
            443,
            "TCP",
            2,
            "scan_probe",
        );
        row.signature = "ET WEB_SERVER Possible HTTP POST request".to_owned();
        rows.push(row);
    }
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let src_q = "%3A%3Affff%3A1%3A2%3A3%3A4";
    let dst_q = "2001%3Adb8%3A%3A1";

    let (status, body) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    let item = &body["items"][0];
    assert_eq!(item["sensor_id"], "sensor-v6");
    assert_eq!(item["src_ip"], "::ffff:1:2:3:4", "{item}");
    assert_eq!(item["dst_ip"], "2001:db8::1", "{item}");
    assert_eq!(item["alert_count"], 2);
    assert_eq!(item["event_count"], 1);

    let filtered_uri =
        format!("/api/v1/alerts/groups?{window}&src_ip={src_q}&dst_ip={dst_q}&proto=TCP");
    let (status, body) = get_json(&app, &viewer, &filtered_uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_groups"], 1, "{body}");
    assert_eq!(body["items"][0]["src_ip"], "::ffff:1:2:3:4");

    let events_uri = format!(
        "/api/v1/alerts/groups/events?sensor_id=sensor-v6&src_ip={src_q}\
         &dst_ip={dst_q}&dst_port=443&proto=TCP&{window}"
    );
    let (status, body) = get_json(&app, &viewer, &events_uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_events"], 1, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["alert_count"], 2);
    assert_eq!(body["items"][0]["event_start"], micros(ts));
    assert_eq!(
        body["items"][0]["event_end"],
        micros(ts + ChronoDuration::seconds(60))
    );
    assert_eq!(body["items"][0]["rules"][0]["count"], 2);

    let flat_uri = format!(
        "/api/v1/alerts?{window}&sensor_id=sensor-v6&src_ip={src_q}&dst_ip={dst_q}\
         &dst_port=443&proto=TCP&limit=50"
    );
    let (status, body) = get_json(&app, &viewer, &flat_uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let flat_items = body["items"].as_array().unwrap();
    assert_eq!(flat_items.len(), 2, "{body}");
    for item in flat_items {
        assert_eq!(item["src_ip"], "::ffff:1:2:3:4", "{item}");
        assert_eq!(item["dest_ip"], "2001:db8::1", "{item}");
    }

    let (status, body) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": "sensor-v6",
                "src_ip": "::ffff:1:2:3:4",
                "dst_ip": "2001:db8::1",
                "dst_port": 443,
                "proto": "TCP"
            }],
            "scope": {"from": secs(base - ChronoDuration::minutes(15)), "to": secs(base + ChronoDuration::minutes(1))},
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], 2, "{body}");
    assert_eq!(body["groups"][0]["src_ip"], "::ffff:1:2:3:4");
    assert_eq!(body["groups"][0]["dst_ip"], "2001:db8::1");

    let (status, body) = get_json(&app, &viewer, &format!("/api/v1/alerts/groups?{window}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["triage_status"], "closed");
    assert_eq!(
        body["items"][0]["triage_counts"],
        serde_json::json!({"closed": 2})
    );
}
