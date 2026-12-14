//! RBAC and SQLite-only behaviour of the API surface added by the HTTP slice.
//!
//! Every test drives the real router, so the RBAC middleware classifies the
//! new paths exactly as `serve` does. No ClickHouse is needed: the endpoints
//! covered here keep their state in SQLite (`alert_state`, `suppressions`,
//! `assets`, `audit_log`), and the ClickHouse-backed ones are exercised by the
//! curl acceptance run instead.

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::Config;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
}

async fn state(store: SqliteStore) -> AppState {
    let config = config();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
    }
}

/// Router over a fresh in-memory database with one user per role.
async fn app() -> Router {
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
    router(state(store).await)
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

async fn login(app: &Router, user: &str) -> String {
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
    assert!(cookie.starts_with(auth::SESSION_COOKIE));
    cookie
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
async fn triage_state_is_readable_by_every_role_and_writable_by_analysts() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/42/state"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["status"], "open");
    assert_eq!(body["found"], false);

    let request = json_request(
        "PATCH",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "acknowledged", "note": "taking it" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request(
        "PATCH",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "acknowledged", "note": "taking it" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["status"], "acknowledged");
    assert_eq!(body["found"], true);
    assert!(body["assignee_id"].is_string());

    // A bogus status never reaches SQLite.
    let request = json_request(
        "POST",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "resolved" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "status");
}

#[tokio::test]
async fn suppressions_are_writable_by_analysts_only() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let body = serde_json::json!({ "match_type": "category", "match_value": "ET SCAN" });
    let request = json_request("POST", "/api/v1/suppressions", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request("POST", "/api/v1/suppressions", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["match_type"], "category");

    // The UNIQUE (match_type, match_value) index turns a repeat into a 409.
    let request = json_request("POST", "/api/v1/suppressions", body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/suppressions"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // An unknown match kind is rejected before SQLite sees it.
    let request = json_request(
        "POST",
        "/api/v1/suppressions",
        serde_json::json!({ "match_type": "ip", "match_value": "10.0.0.1" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn assets_are_admin_only_and_record_an_audit_row() {
    let app = app().await;
    let admin = login(&app, "admin1").await;
    let analyst = login(&app, "analyst1").await;

    let body = serde_json::json!({ "name": "db-1", "asset_type": "host" });
    let request = json_request("POST", "/api/v1/assets", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request("POST", "/api/v1/assets", body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["name"], "db-1");
    assert_eq!(created["criticality"], "medium");

    let request = json_request(
        "POST",
        &format!("/api/v1/assets/{id}/networks"),
        serde_json::json!({ "cidr": "10.1.0.0/16" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // The same CIDR twice is a conflict from the service, not a 500.
    let request = json_request(
        "POST",
        &format!("/api/v1/assets/{id}/networks"),
        serde_json::json!({ "cidr": "10.1.2.3/16" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/assets"), &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"][0]["networks"][0]["cidr"], "10.1.0.0/16");

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=asset.create"),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["object_type"], "asset");
    assert_eq!(body["items"][0]["result"], "success");

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/assets/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn reads_are_open_to_every_role_and_settings_writes_are_admin_only() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;

    // `viewer` is read-only, not partly blind: every GET is allowed.
    for path in ["/api/v1/settings", "/api/v1/rules", "/api/v1/rules/sources"] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }

    let request = json_request("PATCH", "/api/v1/settings", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let admin = login(&app, "admin1").await;
    let request = json_request("PATCH", "/api/v1/settings", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "not_implemented");
}

#[tokio::test]
async fn unknown_paths_stay_hidden_from_unauthenticated_callers() {
    let app = app().await;
    let response = app
        .clone()
        .oneshot(get("/api/v1/stream/alerts"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unauthorized");

    let admin = login(&app, "admin1").await;
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/nope"), &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn path_traversal_cannot_reach_a_file() {
    let app = app().await;
    let admin = login(&app, "admin1").await;

    // Percent-encoded separators decode to `../..`, which is not a flow id.
    for path in [
        "/api/v1/pcap/..%2F..%2Fetc%2Fpasswd",
        "/api/v1/pcap/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/api/v1/pcap/not-a-number",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &admin))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], "flow_id");
    }
}
