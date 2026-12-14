//! End-to-end authentication flow over the real `/api/v1` router.
//!
//! The test needs no ClickHouse: protected reads use `/api/v1/sensor`, which
//! answers from configuration and telemetry only. It exercises the same
//! middleware, SQLite schema and cookie handling that `sentinel serve` uses.

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role, Scope};
use sentinel::config::Config;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn config(require_auth: bool) -> Config {
    let mut config = Config::default();
    config.auth.require_auth = require_auth;
    config
}

async fn state(store: SqliteStore, require_auth: bool) -> AppState {
    let config = config(require_auth);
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

async fn migrated_store() -> SqliteStore {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    store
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

fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    request.headers_mut().insert(
        header::COOKIE,
        format!("{}={cookie}", auth::SESSION_COOKIE)
            .parse()
            .unwrap(),
    );
    request
}

fn cookie_from(response: &axum::http::Response<axum::body::Body>) -> String {
    let raw = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("login sets a cookie")
        .to_str()
        .unwrap();
    assert!(raw.contains("HttpOnly"));
    assert!(raw.contains("SameSite=Lax"));
    raw.split(';')
        .next()
        .unwrap()
        .split_once('=')
        .expect("cookie is name=value")
        .1
        .to_owned()
}

async fn body_json(response: axum::http::Response<axum::body::Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn login(app: &Router, username: &str, password: &str) -> axum::http::Response<Body> {
    app.clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({ "username": username, "password": password }),
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn no_credential_is_401_login_sets_a_cookie_and_me_answers() {
    let store = migrated_store().await;
    auth::create_user(
        store.pool(),
        "admin1",
        PASSWORD,
        Role::Admin,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let app = router(state(store.clone(), true).await);

    let response = app.clone().oneshot(get("/api/v1/alerts")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let error = body_json(response).await;
    assert_eq!(error["error"]["code"], "unauthorized");

    // Health stays public for probes. The test host has no reachable,
    // migrated ClickHouse, so the API reports 503 with `clickhouse:
    // "degraded"` (a probe must see a broken dependency); either status proves
    // the middleware let the unauthenticated request through.
    let response = app.clone().oneshot(get("/api/v1/health")).await.unwrap();
    assert!(
        matches!(
            response.status(),
            StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
        ),
        "unexpected health status {}",
        response.status()
    );
    let health = body_json(response).await;
    assert!(health["clickhouse"].is_string());
    assert!(health["schema_ready"].is_boolean());

    let response = login(&app, "admin1", PASSWORD).await;
    let status = response.status();
    let response = if status == StatusCode::OK {
        response
    } else {
        let body = body_json(response).await;
        panic!("login failed with {status}: {body}");
    };
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_from(&response);
    let body = body_json(response).await;
    assert_eq!(body["user"]["username"], "admin1");
    assert_eq!(body["user"]["role"], "admin");

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/sensor"), &cookie))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the cookie must authenticate"
    );

    let response = app
        .oneshot(with_cookie(get("/api/v1/auth/me"), &cookie))
        .await
        .unwrap();
    let me = body_json(response).await;
    assert_eq!(me["username"], "admin1");
    assert_eq!(me["auth"], "session");
}

#[tokio::test]
async fn a_viewer_may_not_create_tokens_but_an_admin_may() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "view1", PASSWORD, Role::Viewer, cheap)
        .await
        .unwrap();
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);

    let viewer = login(&app, "view1", PASSWORD).await;
    assert_eq!(viewer.status(), StatusCode::OK);
    let viewer_cookie = cookie_from(&viewer);

    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "nope", "scope": "write" }),
            ),
            &viewer_cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let error = body_json(response).await;
    assert_eq!(error["error"]["code"], "forbidden");

    let admin = login(&app, "admin1", PASSWORD).await;
    let admin_cookie = cookie_from(&admin);
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "ci", "scope": "write" }),
            ),
            &admin_cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let created = body_json(response).await;
    let secret = created["token"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("snl_"));

    // The bearer token authenticates the same way the cookie does.
    let mut request = get("/api/v1/auth/me");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {secret}").parse().unwrap(),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let me = body_json(response).await;
    assert_eq!(me["auth"], "token");

    // The database holds only the SHA-256, never the plaintext.
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM api_tokens WHERE name = 'ci'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(stored, auth::token::hash_secret(&secret));
    assert_ne!(stored, secret);

    // A read-scoped token is capped at viewer and cannot create more tokens.
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "read-only", "scope": "read" }),
            ),
            &admin_cookie,
        ))
        .await
        .unwrap();
    let read_token = body_json(response).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut request = json_request(
        "POST",
        "/api/v1/auth/tokens",
        serde_json::json!({ "name": "escalation" }),
    );
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {read_token}").parse().unwrap(),
    );
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn failed_logins_and_token_operations_are_audited() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);

    for _ in 0..5 {
        let response = login(&app, "admin1", "wrong").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND result = 'failure'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(failures, 5);

    let admin = login(&app, "admin1", PASSWORD).await;
    let cookie = cookie_from(&admin);
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "audited" }),
            ),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token_id = body_json(response).await["id"].as_str().unwrap().to_owned();

    let response = app
        .clone()
        .oneshot(with_cookie(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/auth/tokens/{token_id}"))
                .body(Body::empty())
                .unwrap(),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let successes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND result = 'success'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(successes, 1);
    let token_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('token.create', 'token.delete')",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(token_rows, 2);

    let response = app
        .oneshot(with_cookie(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .body(Body::empty())
                .unwrap(),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_expired_session_is_rejected_and_removed() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    let user = auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);

    let secret = "expired-session-secret";
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&user.id)
        .bind(auth::token::hash_secret(secret))
        .bind("2000-01-01T00:00:00.000Z")
        .execute(store.pool())
        .await
        .unwrap();

    let response = app
        .oneshot(with_cookie(get("/api/v1/sensor"), secret))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(left, 0, "an expired session must be deleted when seen");
}

#[tokio::test]
async fn logout_invalidates_the_session() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store, true).await);

    let admin = login(&app, "admin1", PASSWORD).await;
    let cookie = cookie_from(&admin);

    let response = app
        .clone()
        .oneshot(with_cookie(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .body(Body::empty())
                .unwrap(),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = app
        .oneshot(with_cookie(get("/api/v1/auth/me"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn open_mode_serves_without_credentials() {
    let store = migrated_store().await;
    let app = router(state(store, false).await);

    let response = app.clone().oneshot(get("/api/v1/sensor")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app.oneshot(get("/api/v1/auth/me")).await.unwrap();
    let me = body_json(response).await;
    assert_eq!(me["auth"], "anonymous");
}

#[test]
fn scope_and_role_are_reused_by_the_router_contract() {
    // Guards the public re-exports the CLI and tests rely on.
    assert_eq!(Role::Admin.as_str(), "admin");
    assert_eq!(Scope::Write.as_str(), "write");
}
