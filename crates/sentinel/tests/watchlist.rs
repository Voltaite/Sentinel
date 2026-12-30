//! Watchlist HTTP API integration tests (`/api/v1/watchlist`).
//!
//! Every test drives the real router over an isolated in-memory SQLite
//! database; no ClickHouse or host state is needed.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use chrono::Utc;
use sentinel::auth::{self, AuthState, PasswordConfig, Role, Scope};
use sentinel::config::Config;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tokio::sync::Barrier;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.auth.argon2_memory_kib = 8;
    config.auth.argon2_iterations = 1;
    // These tests cover SQLite behaviour and the ClickHouse-degraded contract;
    // point ClickHouse at a closed port so the result does not depend on a
    // live server.
    config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
    config.storage.clickhouse.operation_timeout_ms = 500;
    config
}

async fn seed_test_users(store: &SqliteStore) {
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
            PasswordConfig {
                memory_kib: 8,
                iterations: 1,
            },
        )
        .await
        .unwrap();
    }
}

async fn router_for_store(store: SqliteStore) -> Router {
    let config = config();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let state = AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    };
    router(state)
}

async fn app_with_store() -> (Router, SqliteStore) {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    seed_test_users(&store).await;
    (router_for_store(store.clone()).await, store)
}

struct TempDbRoot {
    path: PathBuf,
}

impl TempDbRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "sentinel-watchlist-{tag}-{}-{nanos}",
            std::process::id()
        ));
        Self { path }
    }
}

impl Drop for TempDbRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn file_app(tag: &str) -> (Router, SqliteStore, TempDbRoot) {
    let root = TempDbRoot::new(tag);
    let path = root.path.join("sentinel.db");
    let store = SqliteStore::connect(&path).await.unwrap();
    store.migrate().await.unwrap();
    seed_test_users(&store).await;
    (router_for_store(store.clone()).await, store, root)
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

fn delete(uri: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(uri)
        .body(Body::empty())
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

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn send_json(
    app: &Router,
    cookie: &str,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = json_request(method, uri, body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, cookie))
        .await
        .unwrap();
    let status = response.status();
    (status, body_json(response).await)
}

async fn send(
    app: &Router,
    cookie: &str,
    request: Request<Body>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(with_cookie(request, cookie))
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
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
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send_json(app, cookie, "POST", "/api/v1/watchlist/targets", body).await
}

async fn user_id(store: &SqliteStore, username: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

fn sample_target(value: &str) -> serde_json::Value {
    serde_json::json!({ "target_type": "ip", "value": value })
}

#[tokio::test]
async fn target_crud_validation_and_audit() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let analyst_id = user_id(&store, "analyst1").await;

    let (status, created) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": " ::ffff:192.0.2.10 ",
            "name": "网关",
            "note": "核心出口",
            "tags": [" a ", "b", "a", " "],
            "priority": "high",
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["target_type"], "ip");
    assert_eq!(created["value"], "192.0.2.10");
    assert_eq!(created["name"], "网关");
    assert_eq!(created["note"], "核心出口");
    assert!(created["group_id"].is_null());
    assert!(created["group_name"].is_null());
    assert_eq!(created["tags"], serde_json::json!(["a", "b"]));
    assert_eq!(created["priority"], "high");
    assert_eq!(created["enabled"], false);
    assert_eq!(created["created_by"], analyst_id);
    assert_eq!(created["created_by_name"], "analyst1");
    assert!(created["created_at"].is_string());
    assert!(created["updated_at"].is_string());
    assert!(created["stats"].is_null());

    // Same (target_type, value) after canonicalization conflicts with field.
    let (status, body) = create_target(&app, &analyst, sample_target("::ffff:192.0.2.10")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["error"]["field"], "value");

    // Same value under another target type is not a duplicate.
    let (status, body) = create_target(
        &app,
        &analyst,
        serde_json::json!({ "target_type": "domain", "value": "192.0.2.10" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Omitted name defaults to the canonical value.
    let (status, body) = create_target(&app, &analyst, sample_target("2001:0DB8::1")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["value"], "2001:db8::1");
    assert_eq!(body["name"], "2001:db8::1");
    assert_eq!(body["priority"], "normal");
    assert_eq!(body["enabled"], true);

    // Validation errors name their field.
    let long_name = "n".repeat(129);
    let long_note = "n".repeat(501);
    let many_tags: Vec<String> = (0..11).map(|index| format!("tag{index}")).collect();
    let long_tag = "t".repeat(33);
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({ "target_type": "url", "value": "x" }),
            "target_type",
        ),
        (sample_target("10.0.0.0/8"), "value"),
        (
            serde_json::json!({ "target_type": "cidr", "value": "0.0.0.0/0" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "cidr", "value": "::/0" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "port", "value": "0" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "port", "value": "65536" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "domain", "value": "*.example.com" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "domain", "value": ".example.com" }),
            "value",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.99", "name": long_name }),
            "name",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.98", "name": "" }),
            "name",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.97", "note": long_note }),
            "note",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.96", "tags": many_tags }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.95", "tags": [long_tag] }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.94", "priority": "urgent" }),
            "priority",
        ),
        (
            serde_json::json!({
                "target_type": "ip",
                "value": "10.0.0.93",
                "group_id": "00000000-0000-7000-8000-000000000999"
            }),
            "group_id",
        ),
        (
            serde_json::json!({
                "target_type": "ip",
                "value": "10.0.0.92",
                "group_id": "not-a-uuid"
            }),
            "group_id",
        ),
    ];
    for (body, field) in cases {
        let (status, response) = create_target(&app, &analyst, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "field {field}: {response}");
        assert_eq!(response["error"]["code"], "invalid_argument");
        assert_eq!(response["error"]["field"], field, "{response}");
    }

    // PUT replaces mutable fields and leaves target_type/value alone.
    let (status, updated) = send_json(
        &app,
        &analyst,
        "PUT",
        &format!("/api/v1/watchlist/targets/{id}"),
        serde_json::json!({
            "name": "网关-新",
            "note": "updated",
            "group_id": null,
            "tags": ["x", "y"],
            "priority": "critical",
            "enabled": true,
            "target_type": "port",
            "value": "80"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["id"], id);
    assert_eq!(updated["target_type"], "ip");
    assert_eq!(updated["value"], "192.0.2.10");
    assert_eq!(updated["name"], "网关-新");
    assert_eq!(updated["note"], "updated");
    assert_eq!(updated["tags"], serde_json::json!(["x", "y"]));
    assert_eq!(updated["priority"], "critical");
    assert_eq!(updated["enabled"], true);

    let (status, missing) = send_json(
        &app,
        &analyst,
        "PUT",
        "/api/v1/watchlist/targets/00000000-0000-7000-8000-000000000999",
        serde_json::json!({ "name": "x" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["error"]["code"], "not_found");

    // Audit rows: create, update with changed summary and delete.
    let create_details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'watchlist.target.create' AND object_id = ? \
         AND object_type = 'watchlist_target'",
    )
    .bind(&id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let create_details: serde_json::Value = serde_json::from_str(&create_details).unwrap();
    assert_eq!(create_details["target_type"], "ip");
    assert_eq!(create_details["value"], "192.0.2.10");
    assert_eq!(create_details["priority"], "high");
    assert_eq!(create_details["enabled"], false);

    let update_details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'watchlist.target.update' AND object_id = ? \
         AND object_type = 'watchlist_target'",
    )
    .bind(&id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let update_details: serde_json::Value = serde_json::from_str(&update_details).unwrap();
    let changed = update_details["changed"].as_array().unwrap();
    for field in ["name", "note", "tags", "priority", "enabled"] {
        assert!(
            changed.iter().any(|value| value == field),
            "changed missing {field}: {update_details}"
        );
    }

    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/targets/{id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let delete_details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'watchlist.target.delete' AND object_id = ? \
         AND object_type = 'watchlist_target'",
    )
    .bind(&id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let delete_details: serde_json::Value = serde_json::from_str(&delete_details).unwrap();
    assert_eq!(delete_details["value"], "192.0.2.10");

    let (status, body) = {
        let response = app
            .clone()
            .oneshot(with_cookie(
                delete(&format!("/api/v1/watchlist/targets/{id}")),
                &analyst,
            ))
            .await
            .unwrap();
        let status = response.status();
        (status, body_json(response).await)
    };
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn groups_crud_duplicate_and_delete_sets_target_ungrouped() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    let (status, group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": " 核心 ", "description": " core " }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap().to_owned();
    assert_eq!(group["name"], "核心");
    assert_eq!(group["description"], "core");
    assert_eq!(group["target_count"], 0);

    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "核心" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["error"]["field"], "name");

    let (status, ascii_group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "Core" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ascii_group}");
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": " cOrE " }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "name");
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "x", "description": "d".repeat(201) }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "description");

    let (status, target) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "10.0.0.1",
            "name": "gw",
            "group_id": group_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    assert_eq!(target["group_id"], group_id);
    assert_eq!(target["group_name"], "核心");
    let target_id = target["id"].as_str().unwrap().to_owned();

    let (status, list) = get_json(&app, &analyst, "/api/v1/watchlist/groups").await;
    assert_eq!(status, StatusCode::OK);
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let core = items
        .iter()
        .find(|item| item["name"] == "核心")
        .expect("核心 group");
    assert_eq!(core["id"], group_id);
    assert_eq!(core["target_count"], 1);
    let ascii = items
        .iter()
        .find(|item| item["name"] == "Core")
        .expect("Core group");
    assert_eq!(ascii["target_count"], 0);

    let (status, updated) = send_json(
        &app,
        &analyst,
        "PUT",
        &format!("/api/v1/watchlist/groups/{group_id}"),
        serde_json::json!({ "name": "核心网络" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["name"], "核心网络");
    assert_eq!(updated["description"], "core");
    assert_eq!(updated["target_count"], 1);

    let (status, updated) = send_json(
        &app,
        &analyst,
        "PUT",
        &format!("/api/v1/watchlist/groups/{group_id}"),
        serde_json::json!({ "description": "new description" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["name"], "核心网络");
    assert_eq!(updated["description"], "new description");

    let (status, body) = send_json(
        &app,
        &analyst,
        "PUT",
        &format!("/api/v1/watchlist/groups/{group_id}"),
        serde_json::json!({ "name": "core" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["field"], "name");

    let (status, body) = send_json(
        &app,
        &analyst,
        "PUT",
        "/api/v1/watchlist/groups/00000000-0000-7000-8000-000000000999",
        serde_json::json!({ "name": "x" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Deleting a group keeps targets and clears group_id via ON DELETE SET NULL.
    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/groups/{group_id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, list) = get_json(&app, &analyst, "/api/v1/watchlist/targets").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], target_id);
    assert!(list["items"][0]["group_id"].is_null());
    assert!(list["items"][0]["group_name"].is_null());

    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/groups/{group_id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for action in [
        "watchlist.group.create",
        "watchlist.group.update",
        "watchlist.group.delete",
    ] {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action = ? AND object_type = 'watchlist_group'",
        )
        .bind(action)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert!(count >= 1, "missing audit rows for {action}");
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_target(
    store: &SqliteStore,
    id: &str,
    target_type: &str,
    value: &str,
    name: &str,
    note: &str,
    group_id: Option<&str>,
    tags: &str,
    priority: &str,
    enabled: bool,
    updated_at: &str,
) {
    sqlx::query(
        "INSERT INTO watchlist_targets \
         (id, target_type, value, name, note, group_id, tags, priority, enabled, \
          created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
    )
    .bind(id)
    .bind(target_type)
    .bind(value)
    .bind(name)
    .bind(note)
    .bind(group_id)
    .bind(tags)
    .bind(priority)
    .bind(if enabled { 1_i64 } else { 0_i64 })
    .bind(updated_at)
    .bind(updated_at)
    .execute(store.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn list_pagination_search_and_filters() {
    let (app, store) = app_with_store().await;
    let viewer = login(&app, "viewer1").await;

    sqlx::query(
        "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
         VALUES ('00000000-0000-7000-8000-0000000000a1', 'ops-group', '', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
    )
    .execute(store.pool())
    .await
    .unwrap();

    let ids = [
        "00000000-0000-7000-8000-000000000001",
        "00000000-0000-7000-8000-000000000002",
        "00000000-0000-7000-8000-000000000003",
        "00000000-0000-7000-8000-000000000004",
        "00000000-0000-7000-8000-000000000005",
    ];
    insert_target(
        &store,
        ids[0],
        "ip",
        "10.0.0.1",
        "网关A",
        "核心出口",
        Some("00000000-0000-7000-8000-0000000000a1"),
        r#"["web","prod"]"#,
        "high",
        true,
        "2026-01-05T00:00:00.000Z",
    )
    .await;
    insert_target(
        &store,
        ids[1],
        "domain",
        "example.com",
        "外部站点",
        "",
        Some("00000000-0000-7000-8000-0000000000a1"),
        r#"["web"]"#,
        "normal",
        false,
        "2026-01-04T00:00:00.000Z",
    )
    .await;
    insert_target(
        &store,
        ids[2],
        "port",
        "443",
        "HTTPS",
        "",
        None,
        r#"["prod"]"#,
        "low",
        true,
        "2026-01-03T00:00:00.000Z",
    )
    .await;
    insert_target(
        &store,
        ids[3],
        "cidr",
        "10.1.0.0/16",
        "内网",
        "",
        None,
        "[]",
        "critical",
        true,
        "2026-01-02T00:00:00.000Z",
    )
    .await;
    insert_target(
        &store,
        ids[4],
        "ip",
        "10.0.0.2",
        "100%_special",
        "",
        None,
        r#"["100%","a_b"]"#,
        "normal",
        true,
        "2026-01-01T00:00:00.000Z",
    )
    .await;

    let (status, list) = get_json(&app, &viewer, "/api/v1/watchlist/targets").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["window_days"], 7);
    assert_eq!(list["stats_status"], "unavailable");
    assert!(list["stats_at"].is_string());
    assert!(list.get("next_cursor").is_none());
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    let order: Vec<&str> = items
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(order, ids.to_vec());
    for item in items {
        let stats = &item["stats"];
        assert!(stats.is_object(), "{stats}");
        assert_eq!(stats["window_days"], 7);
        assert!(stats["computed_at"].is_string());
        if item["target_type"] == "domain" {
            assert_eq!(stats["alerts_status"], "unsupported");
        } else {
            assert_eq!(stats["alerts_status"], "unavailable");
        }
        assert!(stats["alerts"].is_null());
        assert_eq!(stats["traffic_status"], "unavailable");
        assert!(stats["traffic"].is_null());
        assert!(stats["hit"].is_null());
        assert!(stats["last_hit_at"].is_null());
    }

    // Keyset pagination across three pages.
    let (status, page1) = get_json(&app, &viewer, "/api/v1/watchlist/targets?limit=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor1 = page1["next_cursor"].as_str().expect("cursor1").to_owned();
    let (status, page2) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets?limit=2&cursor={cursor1}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["items"][0]["id"], ids[2]);
    assert_eq!(page2["items"][1]["id"], ids[3]);
    // Uppercase and hyphen-less UUIDs normalize to the stored UUID.
    let (micros, id) = cursor1.split_once(':').expect("cursor parts");
    let variant = format!("{micros}:{}", id.replace('-', "").to_uppercase());
    let (status, variant_page) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets?limit=2&cursor={variant}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{variant_page}");
    assert_eq!(variant_page["items"][0]["id"], ids[2]);
    assert_eq!(variant_page["items"][1]["id"], ids[3]);

    let cursor2 = page2["next_cursor"].as_str().expect("cursor2").to_owned();
    let (status, page3) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets?limit=2&cursor={cursor2}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page3["items"].as_array().unwrap().len(), 1);
    assert_eq!(page3["items"][0]["id"], ids[4]);
    assert!(page3.get("next_cursor").is_none());

    for (uri, field) in [
        ("/api/v1/watchlist/targets?limit=0", "limit"),
        ("/api/v1/watchlist/targets?limit=201", "limit"),
        ("/api/v1/watchlist/targets?cursor=abc", "cursor"),
        ("/api/v1/watchlist/targets?cursor=1:not-a-uuid", "cursor"),
        (
            "/api/v1/watchlist/targets?cursor=9223372036854775807:00000000-0000-7000-8000-000000000001",
            "cursor",
        ),
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], field, "{uri}: {body}");
    }

    let (status, body) = get_json(&app, &viewer, "/api/v1/watchlist/targets?limit=%202%20").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);

    // Search: name, value (case-insensitive), note, group name and tags.
    let search = |q: &str| format!("/api/v1/watchlist/targets?q={q}");
    for (q, expected) in [
        ("网关", vec![ids[0]]),
        ("EXAMPLE", vec![ids[1]]),
        ("核心", vec![ids[0]]),
        ("OPS-GROUP", vec![ids[0], ids[1]]),
        ("prod", vec![ids[0], ids[2]]),
    ] {
        let (status, body) = get_json(&app, &viewer, &search(q)).await;
        assert_eq!(status, StatusCode::OK, "{q}: {body}");
        let got: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(got, expected, "q={q}");
    }
    // LIKE wildcards are escaped literally.
    let (status, body) = get_json(&app, &viewer, &search("100%25")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["id"], ids[4]);
    let (status, body) = get_json(&app, &viewer, &search("a_b")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["id"], ids[4]);
    let long_q = "q".repeat(129);
    let (status, body) = get_json(&app, &viewer, &search(&long_q)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "q");

    // Field filters.
    for (uri, expected) in [
        (
            "/api/v1/watchlist/targets?target_type=ip",
            vec![ids[0], ids[4]],
        ),
        ("/api/v1/watchlist/targets?target_type=domain", vec![ids[1]]),
        (
            "/api/v1/watchlist/targets?group_id=00000000-0000-7000-8000-0000000000a1",
            vec![ids[0], ids[1]],
        ),
        (
            "/api/v1/watchlist/targets?group_id=ungrouped",
            vec![ids[2], ids[3], ids[4]],
        ),
        (
            "/api/v1/watchlist/targets?enabled=true",
            vec![ids[0], ids[2], ids[3], ids[4]],
        ),
        ("/api/v1/watchlist/targets?enabled=false", vec![ids[1]]),
        ("/api/v1/watchlist/targets?priority=high", vec![ids[0]]),
        ("/api/v1/watchlist/targets?tag=web", vec![ids[0], ids[1]]),
        ("/api/v1/watchlist/targets?tag=100%25", vec![ids[4]]),
        (
            "/api/v1/watchlist/targets?q=web&target_type=domain&enabled=false",
            vec![ids[1]],
        ),
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let got: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(got, expected, "{uri}");
    }
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?group_id=00000000-0000-7000-8000-000000000999",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 0);
    let (status, body) = get_json(&app, &viewer, "/api/v1/watchlist/targets?tag=%25").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 0);

    for (uri, field) in [
        ("/api/v1/watchlist/targets?target_type=url", "target_type"),
        ("/api/v1/watchlist/targets?group_id=nope", "group_id"),
        ("/api/v1/watchlist/targets?enabled=yes", "enabled"),
        ("/api/v1/watchlist/targets?priority=urgent", "priority"),
        ("/api/v1/watchlist/targets?priority=", "priority"),
        ("/api/v1/watchlist/targets?tag=", "tag"),
        (
            "/api/v1/watchlist/targets?tag=012345678901234567890123456789012",
            "tag",
        ),
        ("/api/v1/watchlist/targets?match=bogus", "match"),
        ("/api/v1/watchlist/targets?days=0", "days"),
        ("/api/v1/watchlist/targets?days=31", "days"),
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], field, "{uri}: {body}");
    }

    // ClickHouse is unreachable: stats degrade to unavailable and match
    // filters need statistics, so they answer 503.
    let (status, body) = get_json(&app, &viewer, "/api/v1/watchlist/targets?days=30").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["window_days"], 30);
    assert_eq!(body["stats_status"], "unavailable");
    for item in body["items"].as_array().unwrap() {
        assert_eq!(item["stats"]["window_days"], 30);
        if item["target_type"] == "domain" {
            assert_eq!(item["stats"]["alerts_status"], "unsupported");
        } else {
            assert_eq!(item["stats"]["alerts_status"], "unavailable");
        }
        assert_eq!(item["stats"]["traffic_status"], "unavailable");
    }
    for uri in [
        "/api/v1/watchlist/targets?match=hit",
        "/api/v1/watchlist/targets?match=alerts&days=7",
        "/api/v1/watchlist/targets?match=traffic",
        "/api/v1/watchlist/targets?match=no_hit",
        "/api/v1/watchlist/targets?match=no_traffic",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "unavailable");
    }
    // `alerts` only needs alerts; domain alerts are unsupported (not
    // unavailable), so a domain-only scan succeeds even when ClickHouse is down.
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=alerts&target_type=domain",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 0);
    assert_eq!(body["stats_status"], "ok");
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?match=traffic&target_type=domain",
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test]
async fn import_dry_run_csv_json_duplicates_and_errors() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    let (status, group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "核心" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (status, existing) = create_target(&app, &analyst, sample_target("10.0.0.1")).await;
    assert_eq!(status, StatusCode::CREATED, "{existing}");

    let csv = "\u{feff}target_type,value,name,note,group,tags,priority,enabled\r\n\
               ip,10.0.0.1,dup existing,,,a;b,high,true\r\n\
               ip,10.0.0.2,\"first, target\",\"note with \"\"quotes\"\"\",核心,\"x; y\",low,false\r\n\
               ip,10.0.0.2,dup in file,,,,\r\n\
               url,https://example.com/,invalid type,,,,\r\n\
               port,0,invalid port,,,,\r\n\
               ip,10.0.0.3,,,missing group,,,\r\n\
               domain,Example.COM.,,,,,,true\r\n\
               ip,10.0.0.4,bad tags,,,\"a;b;c;d;e;f;g;h;i;j;k\",,\r\n\
               ip,10.0.0.5,,,,\"\",bad-priority,maybe\r\n";

    let (status, dry) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": csv, "dry_run": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dry}");
    assert_eq!(dry["format"], "csv");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["total_rows"], 9);
    assert_eq!(dry["created"], 2, "{dry}");
    assert_eq!(dry["skipped"], 2, "{dry}");
    assert_eq!(dry["failed"], 5, "{dry}");
    let issues = dry["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 7);
    let summary: Vec<(u64, &str, &str)> = issues
        .iter()
        .map(|issue| {
            (
                issue["row"].as_u64().unwrap(),
                issue["field"].as_str().unwrap(),
                issue["code"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (2, "value", "duplicate_existing"),
            (4, "value", "duplicate_in_file"),
            (5, "target_type", "invalid_type"),
            (6, "value", "invalid_value"),
            (7, "group", "group_not_found"),
            (9, "tags", "invalid_tags"),
            (10, "priority", "invalid_priority"),
        ]
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1, "dry run must not write targets");
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'watchlist.target.import'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(audits, 0, "dry run must not audit");

    // Real run writes the same rows and one summary audit row.
    let (status, real) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": csv }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{real}");
    assert_eq!(real["dry_run"], false);
    assert_eq!(real["created"], 2);
    assert_eq!(real["skipped"], 2);
    assert_eq!(real["failed"], 5);
    assert_eq!(real["issues"].as_array().unwrap().len(), 7);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 3);

    let (status, list) = get_json(&app, &analyst, "/api/v1/watchlist/targets?q=first").await;
    assert_eq!(status, StatusCode::OK);
    let imported = &list["items"][0];
    assert_eq!(imported["value"], "10.0.0.2");
    assert_eq!(imported["name"], "first, target");
    assert_eq!(imported["note"], "note with \"quotes\"");
    assert_eq!(imported["group_id"], group_id);
    assert_eq!(imported["group_name"], "核心");
    assert_eq!(imported["tags"], serde_json::json!(["x", "y"]));
    assert_eq!(imported["priority"], "low");
    assert_eq!(imported["enabled"], false);

    let (status, list) = get_json(&app, &analyst, "/api/v1/watchlist/targets?q=example.com").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["name"], "example.com");

    let details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'watchlist.target.import'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    let details: serde_json::Value = serde_json::from_str(&details).unwrap();
    assert_eq!(details["format"], "csv");
    assert_eq!(details["total"], 9);
    assert_eq!(details["created"], 2);
    assert_eq!(details["skipped"], 2);
    assert_eq!(details["failed"], 5);

    // JSON import accepts an export object and reports 1-based row numbers.
    let (status, ops) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "ops" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ops}");
    let ops_id = ops["id"].as_str().unwrap().to_owned();
    let json_payload = serde_json::json!({
        "version": 1,
        "exported_at": "2026-12-24T00:00:00Z",
        "targets": [
            { "target_type": "cidr", "value": "10.1.2.3/16", "name": "net", "note": "n",
              "group": "OPS", "tags": ["a", "a", " "], "priority": "critical", "enabled": false },
            { "target_type": "ip", "value": "10.0.0.9" },
            { "target_type": "ip", "value": "10.0.0.9" },
            { "target_type": "ip", "value": "10.0.0.10", "name": 5 },
            "not-an-object"
        ]
    });
    let (status, imported_json) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "json", "content": json_payload.to_string() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported_json}");
    assert_eq!(imported_json["format"], "json");
    assert_eq!(imported_json["total_rows"], 5);
    assert_eq!(imported_json["created"], 2);
    assert_eq!(imported_json["skipped"], 1);
    assert_eq!(imported_json["failed"], 2);
    let json_issues = imported_json["issues"].as_array().unwrap();
    assert_eq!(json_issues[0]["row"], 3);
    assert_eq!(json_issues[0]["code"], "duplicate_in_file");
    assert_eq!(json_issues[1]["row"], 4);
    assert_eq!(json_issues[1]["code"], "invalid_name");
    assert_eq!(json_issues[2]["row"], 5);
    assert_eq!(json_issues[2]["code"], "invalid_value");
    let (status, list) = get_json(&app, &analyst, "/api/v1/watchlist/targets?q=10.1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["value"], "10.1.0.0/16");
    assert_eq!(list["items"][0]["group_id"], ops_id);
    assert_eq!(list["items"][0]["tags"], serde_json::json!(["a"]));
    assert_eq!(list["items"][0]["priority"], "critical");
    assert_eq!(list["items"][0]["enabled"], false);

    // JSON array input is accepted too.
    let array = serde_json::json!([
        { "target_type": "port", "value": "22" },
        { "target_type": "domain", "value": "host.internal" }
    ]);
    let (status, array_out) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "json", "content": array.to_string(), "dry_run": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{array_out}");
    assert_eq!(array_out["created"], 2);

    // Top-level payload errors are 400 with field content/format.
    let huge = "x".repeat(256 * 1024 + 1);
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": huge }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "content");

    let too_many_rows = format!("target_type,value\n{}", "ip,10.9.0.1\n".repeat(501));
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": too_many_rows, "dry_run": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "content");

    for (payload, field) in [
        (
            serde_json::json!({ "format": "xml", "content": "x" }),
            "format",
        ),
        (
            serde_json::json!({ "format": "json", "content": "{bad" }),
            "content",
        ),
        (
            serde_json::json!({ "format": "csv", "content": "name,value\na,b\n" }),
            "content",
        ),
        (
            serde_json::json!({ "format": "csv", "content": "target_type,value\n\"unterminated,a\n" }),
            "content",
        ),
        (
            serde_json::json!({ "format": "csv", "content": "" }),
            "content",
        ),
    ] {
        let (status, body) =
            send_json(&app, &analyst, "POST", "/api/v1/watchlist/import", payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["field"], field, "{body}");
    }
}

#[tokio::test]
async fn import_enforces_target_limit() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    let mut tx = store.pool().begin().await.unwrap();
    for index in 0..999 {
        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, created_at, updated_at) \
             VALUES (?, 'domain', ?, 'fill', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(format!("fill-{index}.invalid"))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let payload = serde_json::json!([
        { "target_type": "ip", "value": "10.5.0.1" },
        { "target_type": "ip", "value": "10.5.0.2" }
    ]);
    let (status, outcome) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "json", "content": payload.to_string() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outcome}");
    assert_eq!(outcome["created"], 1);
    assert_eq!(outcome["failed"], 1);
    assert_eq!(outcome["issues"][0]["row"], 2);
    assert_eq!(outcome["issues"][0]["code"], "limit_exceeded");

    let (status, body) = create_target(&app, &analyst, sample_target("10.5.0.3")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
}

#[tokio::test]
async fn group_limit_is_enforced() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let mut tx = store.pool().begin().await.unwrap();
    for index in 0..100 {
        sqlx::query(
            "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
             VALUES (?, ?, '', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(format!("group-{index}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "one-too-many" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
}

#[tokio::test]
async fn export_csv_and_json_content_and_headers() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let (status, group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "核心" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (status, first) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "10.0.0.1",
            "name": "say \"hi\"",
            "note": "line1\nline2,comma",
            "group_id": group_id,
            "tags": ["a", "b,c"],
            "priority": "high",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, second) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "domain",
            "value": "Example.COM.",
            "name": "site",
            "priority": "low",
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let first_id = first["id"].as_str().unwrap();
    let second_id = second["id"].as_str().unwrap();
    for (id, timestamp) in [
        (first_id, "2026-01-01T00:00:00.000Z"),
        (second_id, "2026-01-02T00:00:00.000Z"),
    ] {
        sqlx::query("UPDATE watchlist_targets SET updated_at = ? WHERE id = ?")
            .bind(timestamp)
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
    }

    let (status, headers, bytes) =
        send(&app, &viewer, get("/api/v1/watchlist/export?format=csv")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/csv; charset=utf-8"
    );
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"watchlist-")
            && disposition.ends_with(".csv\""),
        "{disposition}"
    );
    let csv = String::from_utf8(bytes).unwrap();
    assert!(csv.starts_with("target_type,value,name,note,group,tags,priority,enabled\r\n"));
    assert!(csv.ends_with("\r\n"));
    // Newest first: domain was updated after ip.
    assert!(
        csv.contains("domain,example.com,site,,,,low,false\r\n"),
        "{csv}"
    );
    assert!(csv.contains("\"say \"\"hi\"\"\""), "{csv}");
    assert!(csv.contains("\"line1\nline2,comma\""), "{csv}");
    assert!(csv.contains(",核心,\"a;b,c\",high,true\r\n"), "{csv}");

    let (status, headers, bytes) =
        send(&app, &viewer, get("/api/v1/watchlist/export?format=json")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "application/json; charset=utf-8"
    );
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"watchlist-")
            && disposition.ends_with(".json\""),
        "{disposition}"
    );
    let exported: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(exported["version"], 1);
    assert!(exported["exported_at"].is_string());
    let targets = exported["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["target_type"], "domain");
    assert_eq!(targets[0]["value"], "example.com");
    assert_eq!(targets[0]["name"], "site");
    assert_eq!(targets[0]["note"], "");
    assert!(targets[0]["group"].is_null());
    assert_eq!(targets[0]["tags"], serde_json::json!([]));
    assert_eq!(targets[0]["priority"], "low");
    assert_eq!(targets[0]["enabled"], false);
    assert_eq!(targets[1]["target_type"], "ip");
    assert_eq!(targets[1]["value"], "10.0.0.1");
    assert_eq!(targets[1]["group"], "核心");
    assert_eq!(targets[1]["tags"], serde_json::json!(["a", "b,c"]));
    assert_eq!(targets[1]["priority"], "high");
    assert_eq!(targets[1]["enabled"], true);

    // Export accepts the list filters and ignores match/days.
    let (status, _, bytes) = send(
        &app,
        &viewer,
        get(&format!(
            "/api/v1/watchlist/export?format=json&target_type=ip&group_id={group_id}&enabled=true&priority=high&tag=a&q=say&match=bogus&days=999"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let filtered: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(filtered["targets"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["targets"][0]["value"], "10.0.0.1");

    let (status, body) = get_json(&app, &viewer, "/api/v1/watchlist/export?format=xml").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "format");

    // Missing format defaults to CSV.
    let (status, headers, _) = send(&app, &viewer, get("/api/v1/watchlist/export")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/csv; charset=utf-8"
    );
}

#[tokio::test]
async fn rbac_csrf_viewer_analyst_and_read_token() {
    let (app, store) = app_with_store().await;
    let admin = login(&app, "admin1").await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    // Unauthenticated reads are rejected.
    let response = app
        .clone()
        .oneshot(get("/api/v1/watchlist/targets"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Viewer can read but cannot write anything.
    for uri in [
        "/api/v1/watchlist/targets",
        "/api/v1/watchlist/groups",
        "/api/v1/watchlist/export?format=json",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
    let (status, body) = create_target(&app, &viewer, sample_target("10.0.0.1")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = send_json(
        &app,
        &viewer,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "viewer-group" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = send_json(
        &app,
        &viewer,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "json", "content": "[]", "dry_run": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Analyst writes work with CSRF.
    let (status, target) = create_target(&app, &analyst, sample_target("10.0.0.2")).await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    let target_id = target["id"].as_str().unwrap().to_owned();
    let (status, group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "g" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap().to_owned();

    for (method, uri, body) in [
        (
            "PUT",
            format!("/api/v1/watchlist/targets/{target_id}"),
            serde_json::json!({ "name": "n", "enabled": true }),
        ),
        (
            "PUT",
            format!("/api/v1/watchlist/groups/{group_id}"),
            serde_json::json!({ "description": "d" }),
        ),
    ] {
        let (status, viewer_body) = send_json(&app, &viewer, method, &uri, body.clone()).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri}: {viewer_body}"
        );
        let (status, response_body) = send_json(&app, &analyst, method, &uri, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {response_body}");
    }
    for uri in [
        format!("/api/v1/watchlist/targets/{target_id}"),
        format!("/api/v1/watchlist/groups/{group_id}"),
    ] {
        let (status, _, _) = send(&app, &viewer, delete(&uri)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer delete {uri}");
    }

    // Cookie writes without X-CSRF-Token are rejected with csrf_failed.
    let raw = json_request(
        "POST",
        "/api/v1/watchlist/targets",
        sample_target("10.0.0.3"),
    );
    let mut request = raw;
    request
        .headers_mut()
        .insert(header::COOKIE, analyst.parse().unwrap());
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // A read-scope admin token is capped at viewer and cannot write.
    let admin_id = user_id(&store, "admin1").await;
    let read_token = auth::token::create_api_token(
        store.pool(),
        &admin_id,
        "read-only-admin",
        Scope::Read,
        30,
        Utc::now(),
    )
    .await
    .unwrap();
    let bearer_get = Request::builder()
        .method("GET")
        .uri("/api/v1/watchlist/targets")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", read_token.secret),
        )
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(bearer_get).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bearer_post = Request::builder()
        .method("POST")
        .uri("/api/v1/watchlist/targets")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", read_token.secret),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(sample_target("10.0.0.4").to_string()))
        .unwrap();
    let response = app.clone().oneshot(bearer_post).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "forbidden");

    // Clean up as analyst (CSRF attached by with_cookie).
    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/targets/{target_id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/groups/{group_id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Admin cookie can also write.
    let (status, body) = create_target(&app, &admin, sample_target("10.0.0.5")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn hits_endpoint_validates_and_degrades_when_clickhouse_is_unavailable() {
    let (app, _store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let (status, target) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "192.0.2.10",
            "name": "网关",
            "tags": ["core"],
            "priority": "high"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    let id = target["id"].as_str().unwrap().to_owned();

    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Target is the list-item shape without stats.
    assert_eq!(body["target"]["id"], id);
    assert_eq!(body["target"]["value"], "192.0.2.10");
    assert_eq!(body["target"]["name"], "网关");
    assert_eq!(body["target"]["priority"], "high");
    assert!(body["target"].get("stats").is_none(), "{body}");
    assert_eq!(body["window"]["days"], 7);
    assert!(body["window"]["from"].is_string());
    assert!(body["window"]["to"].is_string());
    assert_eq!(body["stats"]["window_days"], 7);
    assert_eq!(body["stats"]["alerts_status"], "unavailable");
    assert!(body["stats"]["alerts"].is_null());
    assert_eq!(body["stats"]["traffic_status"], "unavailable");
    assert!(body["stats"]["traffic"].is_null());
    assert!(body["stats"]["hit"].is_null());
    assert!(body["stats"]["last_hit_at"].is_null());
    assert_eq!(body["alerts"]["status"], "unavailable");
    assert_eq!(body["alerts"]["count"], 0);
    assert!(body["alerts"]["first_at"].is_null());
    assert!(body["alerts"]["last_at"].is_null());
    assert_eq!(body["alerts"]["by_severity"], serde_json::json!([]));
    assert_eq!(body["alerts"]["by_status"], serde_json::json!([]));
    assert_eq!(body["alerts"]["status_truncated"], false);
    assert_eq!(body["alerts"]["recent"], serde_json::json!([]));
    assert_eq!(body["alerts"]["recent_truncated"], false);
    assert_eq!(body["traffic"]["status"], "unavailable");
    assert_eq!(body["traffic"]["kind"], "flows");
    assert_eq!(body["traffic"]["count"], 0);
    assert!(body["traffic"]["first_at"].is_null());
    assert!(body["traffic"]["last_at"].is_null());
    assert!(body["traffic"]["bytes"].is_null());
    assert!(body["traffic"]["packets"].is_null());
    assert_eq!(body["traffic"]["recent"], serde_json::json!([]));
    assert_eq!(body["traffic"]["recent_truncated"], false);

    // days 1-90, default 7.
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{id}/hits?days=90"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["window"]["days"], 90);
    assert_eq!(body["stats"]["window_days"], 90);
    for bad in ["0", "91", "abc", "-1"] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/watchlist/targets/{id}/hits?days={bad}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "days={bad}: {body}");
        assert_eq!(body["error"]["field"], "days");
    }

    // Same shape for domain targets: alerts unsupported, traffic unavailable.
    let (status, domain) = create_target(
        &app,
        &analyst,
        serde_json::json!({ "target_type": "domain", "value": "example.com" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{domain}");
    let domain_id = domain["id"].as_str().unwrap().to_owned();
    let (status, body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{domain_id}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["alerts"]["status"], "unsupported");
    assert_eq!(body["alerts"]["count"], 0);
    assert_eq!(body["stats"]["alerts_status"], "unsupported");
    assert!(body["stats"]["alerts"].is_null());
    assert_eq!(body["traffic"]["status"], "unavailable");
    assert_eq!(body["traffic"]["kind"], "events");
    assert_eq!(body["stats"]["traffic_status"], "unavailable");
    assert!(body["stats"]["hit"].is_null());

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets/00000000-0000-7000-8000-000000000999/hits",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "not_found");

    let response = app
        .clone()
        .oneshot(get(&format!("/api/v1/watchlist/targets/{id}/hits")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn long_domain_default_name_and_control_character_validation() {
    let (app, _store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let long_domain = format!(
        "{}.{}.{}.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(20)
    );
    assert!(long_domain.chars().count() > 128);
    let (status, created) = create_target(
        &app,
        &analyst,
        serde_json::json!({ "target_type": "domain", "value": long_domain }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let expected_name: String = long_domain.chars().take(128).collect();
    assert_eq!(created["name"], expected_name);
    assert_eq!(created["value"], long_domain);

    // Import with a blank name uses the same character-safe truncation.
    let import_domain = format!(
        "{}.{}.{}.net",
        "d".repeat(60),
        "e".repeat(60),
        "f".repeat(20)
    );
    let csv = format!("target_type,value,name,note\n domain , {import_domain} , , \n");
    let (status, imported) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": csv }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(imported["created"], 1, "{imported}");
    let (status, list) = get_json(
        &app,
        &viewer,
        "/api/v1/watchlist/targets?target_type=domain&limit=200",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let imported_item = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["value"] == import_domain)
        .expect("imported long domain target");
    let expected_import_name: String = import_domain.chars().take(128).collect();
    assert_eq!(imported_item["name"], expected_import_name);

    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.1", "tags": ["a;b"] }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.2", "tags": ["a\tb"] }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.3", "tags": ["a\nb"] }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.4", "tags": ["a\0b"] }),
            "tags",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.5", "name": "line\nbreak" }),
            "name",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.6", "name": "tab\there" }),
            "name",
        ),
        (
            serde_json::json!({ "target_type": "ip", "value": "10.0.0.7", "note": "nul\0note" }),
            "note",
        ),
    ];
    for (body, field) in cases {
        let (status, response) = create_target(&app, &analyst, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "field {field}: {response}");
        assert_eq!(response["error"]["field"], field, "{response}");
    }

    // Newlines and tabs are still allowed in notes.
    let (status, ok) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "10.0.0.8",
            "name": "ok",
            "note": "line1\nline2\ttab"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    assert_eq!(ok["note"], "line1\nline2\ttab");

    // JSON import tags with `;` and non-string group use the documented codes.
    let rows = serde_json::json!([
        { "target_type": "ip", "value": "10.0.0.9", "tags": ["a;b"] },
        { "target_type": "ip", "value": "10.0.0.10", "group": 5 }
    ]);
    let (status, body) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "json", "content": rows.to_string() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["failed"], 2);
    assert_eq!(body["issues"][0]["code"], "invalid_tags");
    assert_eq!(body["issues"][1]["code"], "invalid_group");
}

#[tokio::test]
async fn csv_export_import_roundtrip_preserves_quoted_fields() {
    let (app, _store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let (status, created) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "10.0.0.1",
            "name": "say \"hi\", gw",
            "note": "line1\nline2, \"quoted\"\tcol",
            "tags": ["comma, tag", "say \"hi\"", "with space"],
            "priority": "high",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();

    let (status, headers, bytes) = send(
        &app,
        &viewer,
        get("/api/v1/watchlist/export?format=csv&q=10.0.0.1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/csv; charset=utf-8"
    );
    let csv = String::from_utf8(bytes).unwrap();
    assert!(csv.starts_with("target_type,value,name,note,group,tags,priority,enabled\r\n"));
    assert!(csv.contains("\"say \"\"hi\"\", gw\""), "{csv}");
    assert!(
        csv.contains("\"line1\nline2, \"\"quoted\"\"\tcol\""),
        "{csv}"
    );
    assert!(
        csv.contains("\"comma, tag;say \"\"hi\"\";with space\""),
        "{csv}"
    );

    // Delete, then import the exported CSV back through the API.
    let (status, _, _) = send(
        &app,
        &analyst,
        delete(&format!("/api/v1/watchlist/targets/{id}")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, imported) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/import",
        serde_json::json!({ "format": "csv", "content": csv }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(imported["created"], 1, "{imported}");
    let (status, list) = get_json(&app, &viewer, "/api/v1/watchlist/targets?q=10.0.0.1").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let item = &list["items"][0];
    assert_eq!(item["name"], "say \"hi\", gw");
    assert_eq!(item["note"], "line1\nline2, \"quoted\"\tcol");
    assert_eq!(
        item["tags"],
        serde_json::json!(["comma, tag", "say \"hi\"", "with space"])
    );
    assert_eq!(item["priority"], "high");
    assert_eq!(item["enabled"], true);
}

#[tokio::test]
async fn corrupt_stored_rows_degrade_in_memory() {
    let (app, store) = app_with_store().await;
    let viewer = login(&app, "viewer1").await;
    let corrupt_port = uuid::Uuid::new_v4().to_string();
    let corrupt_tags = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO watchlist_targets \
         (id, target_type, value, name, tags, created_at, updated_at) \
         VALUES (?, 'port', '99999', 'bad-port', '[]', \
                 '2026-01-02T00:00:00.000Z', '2026-01-02T00:00:00.000Z')",
    )
    .bind(&corrupt_port)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO watchlist_targets \
         (id, target_type, value, name, tags, created_at, updated_at) \
         VALUES (?, 'ip', '10.3.3.3', 'bad-tags', '{not-json', \
                 '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z')",
    )
    .bind(&corrupt_tags)
    .execute(store.pool())
    .await
    .unwrap();
    let (status, list) = get_json(&app, &viewer, "/api/v1/watchlist/targets?q=bad-&limit=10").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    let bad_port = items
        .iter()
        .find(|item| item["id"] == corrupt_port)
        .expect("corrupt port row");
    assert_eq!(bad_port["stats"]["alerts_status"], "unavailable");
    assert_eq!(bad_port["stats"]["traffic_status"], "unavailable");
    let bad_tags = items
        .iter()
        .find(|item| item["id"] == corrupt_tags)
        .expect("corrupt tags row");
    assert_eq!(bad_tags["tags"], serde_json::json!([]));
    let (status, hits) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/watchlist/targets/{corrupt_port}/hits"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hits}");
    assert_eq!(hits["alerts"]["status"], "unavailable");
    assert_eq!(hits["traffic"]["status"], "unavailable");
    assert!(hits["stats"]["hit"].is_null());
}

async fn fill_targets(store: &SqliteStore, count: usize, prefix: &str) {
    let mut tx = store.pool().begin().await.unwrap();
    for index in 0..count {
        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, created_at, updated_at) \
             VALUES (?, 'domain', ?, 'fill', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(format!("{prefix}-{index}.invalid"))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn file_db_concurrent_writes_serialize_limits_and_group_updates() {
    let (app, store, _root) = file_app("concurrency").await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    // Confirm production settings: multi-connection pool and 5s busy timeout.
    let timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(timeout, 5000, "busy_timeout must be configured in ms");
    let first_conn = store.pool().acquire().await.unwrap();
    let second_conn = tokio::time::timeout(Duration::from_secs(1), store.pool().acquire())
        .await
        .expect("pool must allow at least two connections")
        .unwrap();
    drop(first_conn);
    drop(second_conn);

    // (1) Two concurrent imports of the same new target: one creates it, one
    // skips it as duplicate_existing; neither returns 500.
    let import_body = serde_json::json!({
        "format": "json",
        "content": r#"[{"target_type":"ip","value":"10.1.1.1"}]"#
    });
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let (first, second) = tokio::join!(
        async {
            b1.wait().await;
            send_json(
                &app,
                &analyst,
                "POST",
                "/api/v1/watchlist/import",
                import_body.clone(),
            )
            .await
        },
        async {
            barrier.wait().await;
            send_json(
                &app,
                &analyst,
                "POST",
                "/api/v1/watchlist/import",
                import_body.clone(),
            )
            .await
        },
    );
    assert_eq!(first.0, StatusCode::OK, "{:?}", first.1);
    assert_eq!(second.0, StatusCode::OK, "{:?}", second.1);
    assert_eq!(
        first.1["created"].as_u64().unwrap() + second.1["created"].as_u64().unwrap(),
        1
    );
    assert_eq!(
        first.1["skipped"].as_u64().unwrap() + second.1["skipped"].as_u64().unwrap(),
        1
    );
    let skipped_response = if first.1["skipped"] == 1 {
        &first.1
    } else {
        &second.1
    };
    assert!(
        skipped_response["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["code"] == "duplicate_existing"),
        "{skipped_response}"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);

    // (3) Two concurrent creates of the same value: one 201, one 409.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let (left, right) = tokio::join!(
        async {
            b1.wait().await;
            create_target(&app, &analyst, sample_target("10.1.1.2")).await
        },
        async {
            barrier.wait().await;
            create_target(&app, &analyst, sample_target("10.1.1.2")).await
        },
    );
    let mut outcomes = [left, right];
    outcomes.sort_by_key(|(status, _)| status.as_u16());
    assert_eq!(outcomes[0].0, StatusCode::CREATED);
    assert_eq!(outcomes[1].0, StatusCode::CONFLICT);
    assert_eq!(outcomes[1].1["error"]["field"], "value");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 2);

    // (4) update_target racing group deletion: either update wins (200, then
    // group delete clears group_id) or delete wins (400 field=group_id); never
    // 500, and the final target has group_id = null.
    let (status, group) = send_json(
        &app,
        &analyst,
        "POST",
        "/api/v1/watchlist/groups",
        serde_json::json!({ "name": "race-group" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let group_id = group["id"].as_str().unwrap().to_owned();
    let (status, target) = create_target(
        &app,
        &analyst,
        serde_json::json!({
            "target_type": "ip",
            "value": "10.1.1.3",
            "name": "with-group",
            "group_id": group_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{target}");
    let target_id = target["id"].as_str().unwrap().to_owned();
    let update_body = serde_json::json!({
        "name": "renamed",
        "note": "",
        "group_id": group_id,
        "tags": [],
        "priority": "normal",
        "enabled": true
    });
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let (update_result, delete_result) = tokio::join!(
        async {
            b1.wait().await;
            send_json(
                &app,
                &analyst,
                "PUT",
                &format!("/api/v1/watchlist/targets/{target_id}"),
                update_body,
            )
            .await
        },
        async {
            barrier.wait().await;
            send(
                &app,
                &analyst,
                delete(&format!("/api/v1/watchlist/groups/{group_id}")),
            )
            .await
        },
    );
    assert_eq!(delete_result.0, StatusCode::NO_CONTENT);
    assert!(
        update_result.0 == StatusCode::OK
            || (update_result.0 == StatusCode::BAD_REQUEST
                && update_result.1["error"]["field"] == "group_id"),
        "unexpected update result: {:?} {:?}",
        update_result.0,
        update_result.1
    );
    let (status, list) = get_json(&app, &viewer, "/api/v1/watchlist/targets?q=10.1.1.3").await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["items"][0]["id"], target_id);
    assert!(list["items"][0]["group_id"].is_null());
    // FK/existence failure maps to 400 field=group_id, not 500.
    let (status, body) = send_json(
        &app,
        &analyst,
        "PUT",
        &format!("/api/v1/watchlist/targets/{target_id}"),
        serde_json::json!({
            "name": "bad-group",
            "group_id": "00000000-0000-7000-8000-000000000999"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "group_id");

    // (2) Near the 1000-target cap: concurrent imports and creates admit only
    // one row; the other sees limit_exceeded / 409.
    sqlx::query("DELETE FROM watchlist_targets")
        .execute(store.pool())
        .await
        .unwrap();
    fill_targets(&store, 999, "near-limit-import").await;
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let (first, second) = tokio::join!(
        async {
            b1.wait().await;
            send_json(
                &app,
                &analyst,
                "POST",
                "/api/v1/watchlist/import",
                serde_json::json!({ "format": "json", "content": r#"[{"target_type":"ip","value":"10.2.2.2"}]"# }),
            )
            .await
        },
        async {
            barrier.wait().await;
            send_json(
                &app,
                &analyst,
                "POST",
                "/api/v1/watchlist/import",
                serde_json::json!({ "format": "json", "content": r#"[{"target_type":"ip","value":"10.2.2.3"}]"# }),
            )
            .await
        },
    );
    assert_eq!(first.0, StatusCode::OK, "{:?}", first.1);
    assert_eq!(second.0, StatusCode::OK, "{:?}", second.1);
    assert_eq!(
        first.1["created"].as_u64().unwrap() + second.1["created"].as_u64().unwrap(),
        1
    );
    assert_eq!(
        first.1["failed"].as_u64().unwrap() + second.1["failed"].as_u64().unwrap(),
        1
    );
    let limited = if first.1["failed"] == 1 {
        &first.1
    } else {
        &second.1
    };
    assert!(
        limited["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["code"] == "limit_exceeded"),
        "{limited}"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1000);

    // Delete one row so the table is at 999, then race two creates.
    sqlx::query(
        "DELETE FROM watchlist_targets WHERE id = (SELECT id FROM watchlist_targets LIMIT 1)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let (left, right) = tokio::join!(
        async {
            b1.wait().await;
            create_target(&app, &analyst, sample_target("10.2.2.4")).await
        },
        async {
            barrier.wait().await;
            create_target(&app, &analyst, sample_target("10.2.2.5")).await
        },
    );
    let mut statuses = [left.0, right.0];
    statuses.sort_by_key(|status| status.as_u16());
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1000);
}

#[tokio::test]
async fn file_db_lock_busy_timeout_and_503_mapping() {
    let (app, store, _root) = file_app("busy").await;
    let analyst = login(&app, "analyst1").await;

    // A short lock is absorbed by busy_timeout and the request succeeds.
    let mut blocker = store.pool().acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let result = sqlx::query("ROLLBACK").execute(&mut *blocker).await;
        drop(blocker);
        result
    });
    let (status, body) = create_target(&app, &analyst, sample_target("10.7.7.7")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    release.await.unwrap().unwrap();

    // A lock held beyond busy_timeout maps SQLITE_BUSY on BEGIN IMMEDIATE to
    // 503 unavailable instead of 500.
    let mut blocker = store.pool().acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (status, body) = create_target(&app, &analyst, sample_target("10.7.7.8")).await;
    sqlx::query("ROLLBACK")
        .execute(&mut *blocker)
        .await
        .unwrap();
    drop(blocker);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "unavailable");
}
