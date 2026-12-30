//! HTTP user administration (`/api/v1/users`) integration tests.
//!
//! Every test drives the real `/api/v1` router over an isolated in-memory
//! SQLite database; no ClickHouse or host state is needed.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, PasswordConfig, Role, Scope};
use sentinel::config::Config;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const STRONG_PASSWORD: &str = "Tz9#vK2mQp7!long";

fn cheap_password_config() -> PasswordConfig {
    PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    }
}

fn config(require_auth: bool) -> Config {
    let mut config = Config::default();
    config.auth.require_auth = require_auth;
    config.auth.argon2_memory_kib = 8;
    config.auth.argon2_iterations = 1;
    config.auth.password_min_length = 8;
    config
}

async fn state_with_config(store: SqliteStore, config: Config) -> AppState {
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    AppState {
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
    }
}

async fn migrated_store() -> SqliteStore {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    store
}

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sentinel-users-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn seed_user(store: &SqliteStore, username: &str, role: Role) {
    auth::create_user(
        store.pool(),
        username,
        PASSWORD,
        role,
        cheap_password_config(),
    )
    .await
    .unwrap();
}

async fn app_with_users() -> (Router, SqliteStore) {
    let store = migrated_store().await;
    seed_user(&store, "admin1", Role::Admin).await;
    seed_user(&store, "admin2", Role::Admin).await;
    seed_user(&store, "analyst1", Role::Analyst).await;
    seed_user(&store, "viewer1", Role::Viewer).await;
    let app = router(state_with_config(store.clone(), config(true)).await);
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

fn empty_request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    empty_request("GET", uri)
}

fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    request
}

fn with_csrf(mut request: Request<Body>, csrf: &str) -> Request<Body> {
    request.headers_mut().insert(
        "x-csrf-token".parse::<header::HeaderName>().unwrap(),
        csrf.parse().unwrap(),
    );
    request
}

fn with_bearer(mut request: Request<Body>, token: &str) -> Request<Body> {
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    request
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn body_text(response: axum::http::Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn login_session(app: &Router, username: &str, password: &str) -> (String, String) {
    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({ "username": username, "password": password }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {username}");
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
    let body = body_json(response).await;
    let csrf = body["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

async fn admin_user_id(store: &SqliteStore, username: &str) -> String {
    auth::find_user(store.pool(), username)
        .await
        .unwrap()
        .unwrap()
        .id
}

#[tokio::test]
async fn rbac_requires_admin_and_a_read_token_is_capped() {
    let (app, store) = app_with_users().await;
    let viewer_id = admin_user_id(&store, "viewer1").await;
    let body = serde_json::json!({
        "username": "newuser",
        "role": "viewer",
        "password": STRONG_PASSWORD
    });

    // Unauthenticated: 401 on every method.
    for request in [
        get("/api/v1/users"),
        json_request("POST", "/api/v1/users", body.clone()),
        json_request(
            "PATCH",
            &format!("/api/v1/users/{viewer_id}"),
            serde_json::json!({"disabled": true}),
        ),
        json_request(
            "POST",
            &format!("/api/v1/users/{viewer_id}/reset-password"),
            serde_json::json!({}),
        ),
    ] {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(response).await["error"]["code"], "unauthorized");
    }

    for username in ["viewer1", "analyst1"] {
        let (cookie, _csrf) = login_session(&app, username, PASSWORD).await;
        for (method, uri, payload) in [
            ("GET", "/api/v1/users".to_owned(), None),
            ("POST", "/api/v1/users".to_owned(), Some(body.clone())),
            (
                "PATCH",
                format!("/api/v1/users/{viewer_id}"),
                Some(serde_json::json!({"disabled": true})),
            ),
            (
                "POST",
                format!("/api/v1/users/{viewer_id}/reset-password"),
                Some(serde_json::json!({})),
            ),
        ] {
            let mut request = match payload {
                Some(payload) => json_request(method, &uri, payload),
                None => empty_request(method, &uri),
            };
            request = with_cookie(request, &cookie);
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{username} {method} {uri}"
            );
            let error = body_json(response).await;
            assert_eq!(error["error"]["code"], "forbidden");
        }
    }

    // A read-scoped token owned by an admin is capped at viewer.
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let request = with_csrf(
        with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "read-only", "scope": "read" }),
            ),
            &admin_cookie,
        ),
        &admin_csrf,
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let read_token = body_json(response).await["token"]
        .as_str()
        .unwrap()
        .to_owned();

    for request in [
        with_bearer(get("/api/v1/users"), &read_token),
        with_bearer(json_request("POST", "/api/v1/users", body), &read_token),
    ] {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(response).await["error"]["code"], "forbidden");
    }
}

#[tokio::test]
async fn admin_can_list_and_create_users_without_leaking_hashes() {
    let (app, store) = app_with_users().await;
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let response = app.clone().oneshot(get("/api/v1/users")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/users"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = body_text(response).await;
    assert!(!raw.contains("password_hash"), "list leaked password_hash");
    assert!(!raw.contains("$argon2"), "list leaked a password hash");
    let listed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let names: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["username"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["admin1", "admin2", "analyst1", "viewer1"],
        "users must be ordered by username"
    );
    for field in [
        "id",
        "username",
        "role",
        "disabled",
        "created_at",
        "updated_at",
    ] {
        assert!(
            listed["items"][0].get(field).is_some(),
            "missing {field} in user view"
        );
    }

    // Create with an explicit password.
    let request = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({
            "username": " alice ",
            "role": "analyst",
            "password": STRONG_PASSWORD
        }),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let raw = body_text(response).await;
    assert!(!raw.contains("password_hash"));
    assert!(!raw.contains(STRONG_PASSWORD));
    assert!(!raw.contains("$argon2"));
    let created: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(created["username"], "alice");
    assert_eq!(created["role"], "analyst");
    assert_eq!(created["disabled"], false);
    assert!(created.get("temporary_password").is_none());
    let alice_id = created["id"].as_str().unwrap().to_owned();
    assert!(created["created_at"].is_string());
    assert!(created["updated_at"].is_string());

    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE username = 'alice'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert_ne!(hash, STRONG_PASSWORD);
    assert!(auth::password::verify_password(&hash, STRONG_PASSWORD).unwrap());

    // Duplicate username is 409, invalid role/password/username are 400.
    let duplicate = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({"username": "alice", "role": "viewer", "password": STRONG_PASSWORD}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(duplicate, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");

    let too_long = "a".repeat(65);
    let multibyte_long = "用".repeat(22); // 66 UTF-8 bytes
    for (body, expected_field) in [
        (
            serde_json::json!({"username": "bob", "role": "owner", "password": STRONG_PASSWORD}),
            "body",
        ),
        (
            serde_json::json!({"username": "bob", "role": "viewer", "password": "short"}),
            "password",
        ),
        (
            serde_json::json!({"username": "bob", "role": "viewer", "password": "password"}),
            "password",
        ),
        (
            serde_json::json!({"username": "   ", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": too_long, "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": multibyte_long, "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "bad name", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "bad\nname", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "bad\u{0000}name", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "\tAlice", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "Alice\n", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
        (
            serde_json::json!({"username": "\u{0000}Alice", "role": "viewer", "password": STRONG_PASSWORD}),
            "username",
        ),
    ] {
        let request = json_request("POST", "/api/v1/users", body);
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = body_json(response).await;
        assert_eq!(error["error"]["code"], "invalid_argument");
        assert_eq!(error["error"]["field"], expected_field);
    }
    let bob_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE username = 'bob'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(bob_count, 0);

    // A username differing only in ASCII case is rejected with 409.
    let upper = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({"username": "Alice", "role": "viewer", "password": STRONG_PASSWORD}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(upper, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    // Login itself remains exact-case: create CaseUser, wrong case fails and
    // the stored spelling succeeds.
    let case_user = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({"username": "CaseUser", "role": "viewer", "password": STRONG_PASSWORD}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(case_user, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let wrong_case = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "caseuser", "password": STRONG_PASSWORD}),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_case.status(), StatusCode::UNAUTHORIZED);
    let exact_case = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "CaseUser", "password": STRONG_PASSWORD}),
        ))
        .await
        .unwrap();
    assert_eq!(exact_case.status(), StatusCode::OK);

    // Audited details contain username/role but never the password/hash.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=user.create"),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = body_text(response).await;
    assert!(!raw.contains(STRONG_PASSWORD));
    assert!(!raw.contains("$argon2"));
    let audit: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let item = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["object_id"] == alice_id.as_str())
        .expect("user.create audit row");
    assert_eq!(item["object_type"], "user");
    let details: serde_json::Value =
        serde_json::from_str(item["details"].as_str().expect("details JSON")).unwrap();
    assert_eq!(details["username"], "alice");
    assert_eq!(details["role"], "analyst");
    assert_eq!(details["password_generated"], false);
    assert!(details.get("password").is_none());
}

#[tokio::test]
async fn create_without_password_returns_a_one_time_temporary_password() {
    let (app, store) = app_with_users().await;
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let request = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({ "username": "tempy", "role": "viewer" }),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let raw = body_text(response).await;
    let created: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let temporary = created["temporary_password"]
        .as_str()
        .expect("temporary password returned once")
        .to_owned();
    assert!(temporary.len() >= 16);
    assert!(auth::check_password_policy(&temporary, 8).is_ok());
    assert!(!raw.contains("password_hash"));
    assert!(!raw.contains("$argon2"));

    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE username = 'tempy'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(!hash.contains(&temporary));
    assert!(auth::password::verify_password(&hash, &temporary).unwrap());

    // The temporary password works for login; the list never shows it again.
    let (temp_cookie, _) = login_session(&app, "tempy", &temporary).await;
    assert!(!temp_cookie.is_empty());
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/users"), &cookie))
        .await
        .unwrap();
    let raw = body_text(response).await;
    assert!(!raw.contains(&temporary));
    assert!(!raw.contains("temporary_password"));

    let audit_raw: String = sqlx::query_scalar(
        "SELECT coalesce(details, '') FROM audit_log \
         WHERE action = 'user.create' AND object_id = ?",
    )
    .bind(created["id"].as_str().unwrap())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(!audit_raw.contains(&temporary));
    let details: serde_json::Value = serde_json::from_str(&audit_raw).unwrap();
    assert_eq!(details["password_generated"], true);

    // `password: null` and `password: ""` behave like an omitted password.
    for (username, password) in [
        ("nullpw", serde_json::Value::Null),
        ("emptypw", serde_json::json!("")),
    ] {
        let request = json_request(
            "POST",
            "/api/v1/users",
            serde_json::json!({ "username": username, "role": "viewer", "password": password }),
        );
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{username}");
        let raw = body_text(response).await;
        assert!(!raw.contains("password_hash"));
        assert!(!raw.contains("$argon2"));
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let temp = body["temporary_password"]
            .as_str()
            .unwrap_or_else(|| panic!("{username} should return temporary password"));
        assert!(temp.len() >= 16);
        assert!(auth::check_password_policy(temp, 8).is_ok());
        let (cookie_for_user, _) = login_session(&app, username, temp).await;
        assert!(!cookie_for_user.is_empty());
    }
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'user.create' AND details LIKE '%password_generated%true%'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(audit_count, 3);

    // Cookie write without CSRF is rejected.
    let request = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({ "username": "no-csrf", "role": "viewer" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");
}

#[tokio::test]
async fn update_role_and_disable_revokes_credentials_and_audits_before_after() {
    let (app, store) = app_with_users().await;
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let bob = auth::find_user(store.pool(), "analyst1")
        .await
        .unwrap()
        .unwrap();
    let bob_id = bob.id.clone();

    let session = auth::session::create_session(store.pool(), &bob_id, 60, chrono::Utc::now())
        .await
        .unwrap();
    let token = auth::token::create_api_token(
        store.pool(),
        &bob_id,
        "bob-token",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();

    // Role change revokes sessions and tokens and records before/after.
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{bob_id}"),
        serde_json::json!({"role": "viewer"}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["username"], "analyst1");
    assert_eq!(body["role"], "viewer");
    assert_eq!(body["disabled"], false);
    assert!(body.get("password_hash").is_none());

    assert!(
        auth::session::load_session(store.pool(), &session.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 0);

    let audit_details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'user.update' AND object_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(&bob_id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let details: serde_json::Value = serde_json::from_str(&audit_details).unwrap();
    assert_eq!(details["username"], "analyst1");
    assert_eq!(details["before"]["role"], "analyst");
    assert_eq!(details["after"]["role"], "viewer");
    assert_eq!(details["role_changed"], true);
    assert_eq!(details["disabled_changed"], false);
    assert!(details["sessions_revoked"].as_u64().unwrap() >= 1);
    assert!(details["tokens_revoked"].as_u64().unwrap() >= 1);
    assert!(!audit_details.contains(PASSWORD));
    assert!(!audit_details.contains("$argon2"));

    // Disabling another user revokes fresh credentials too.
    let session2 = auth::session::create_session(store.pool(), &bob_id, 60, chrono::Utc::now())
        .await
        .unwrap();
    let fresh_token = auth::token::create_api_token(
        store.pool(),
        &bob_id,
        "fresh-before-disable",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{bob_id}"),
        serde_json::json!({"disabled": true}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["disabled"], true);
    assert!(
        auth::session::load_session(store.pool(), &session2.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let fresh_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&fresh_token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(fresh_rows, 0, "fresh token must be revoked on disable");
    let login = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "analyst1", "password": PASSWORD}),
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::UNAUTHORIZED);

    // Empty/invalid updates and unknown ids.
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{bob_id}"),
        serde_json::json!({}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "body");

    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{bob_id}"),
        serde_json::json!({"role": "operator"}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let request = json_request(
        "PATCH",
        "/api/v1/users/no-such-user",
        serde_json::json!({"disabled": true}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(response).await["error"]["code"], "not_found");

    // CSRF is required on PATCH too.
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{bob_id}"),
        serde_json::json!({"disabled": false}),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");
}

#[tokio::test]
async fn self_and_last_enabled_admin_guards_hold() {
    let (app, store) = app_with_users().await;
    let admin1_id = admin_user_id(&store, "admin1").await;
    let admin2_id = admin_user_id(&store, "admin2").await;
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;

    // With a second enabled admin, self-disable/self-demote hit the self guard.
    for (body, needle) in [
        (serde_json::json!({"disabled": true}), "own account"),
        (serde_json::json!({"role": "analyst"}), "own admin role"),
    ] {
        let request = json_request("PATCH", &format!("/api/v1/users/{admin1_id}"), body);
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let error = body_json(response).await;
        assert_eq!(error["error"]["code"], "conflict");
        assert!(
            error["error"]["message"].as_str().unwrap().contains(needle),
            "{error}"
        );
    }
    let admin1 = auth::find_user(store.pool(), "admin1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admin1.role, Role::Admin);
    assert!(!admin1.disabled);

    // Disable the second admin (allowed; admin1 remains), then the last
    // enabled admin cannot be disabled or demoted even by itself.
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{admin2_id}"),
        serde_json::json!({"disabled": true}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    for body in [
        serde_json::json!({"disabled": true}),
        serde_json::json!({"role": "viewer"}),
        serde_json::json!({"role": "viewer", "disabled": true}),
    ] {
        let request = json_request("PATCH", &format!("/api/v1/users/{admin1_id}"), body);
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let error = body_json(response).await;
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("last enabled admin"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn reset_password_generates_or_accepts_custom_and_revokes_credentials() {
    let (app, store) = app_with_users().await;
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let target = auth::find_user(store.pool(), "viewer1")
        .await
        .unwrap()
        .unwrap();
    let target_id = target.id.clone();
    let old_password = PASSWORD.to_owned();

    let session = auth::session::create_session(store.pool(), &target_id, 60, chrono::Utc::now())
        .await
        .unwrap();
    let token = auth::token::create_api_token(
        store.pool(),
        &target_id,
        "viewer-token",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();

    // Empty body generates a one-time temporary password.
    let request = empty_request("POST", &format!("/api/v1/users/{target_id}/reset-password"));
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = body_text(response).await;
    assert!(!raw.contains("$argon2"));
    assert!(!raw.contains("password_hash"));
    let reset: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(reset["id"], target_id.as_str());
    assert_eq!(reset["username"], "viewer1");
    assert_eq!(reset["password_generated"], true);
    let temporary = reset["temporary_password"]
        .as_str()
        .expect("temporary password returned once")
        .to_owned();
    assert!(temporary.len() >= 16);
    assert!(auth::check_password_policy(&temporary, 8).is_ok());
    assert!(reset["sessions_revoked"].as_u64().unwrap() >= 1);
    assert!(reset["tokens_revoked"].as_u64().unwrap() >= 1);

    assert!(
        auth::session::load_session(store.pool(), &session.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 0);
    let stale = app
        .clone()
        .oneshot(with_bearer(get("/api/v1/sensor"), &token.secret))
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

    // Old password stops working, temporary password logs in.
    let login = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "viewer1", "password": old_password}),
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::UNAUTHORIZED);
    let (_, _) = login_session(&app, "viewer1", &temporary).await;

    // Custom password is policy-checked and returned only in the hash.
    for weak in ["short", "password"] {
        let request = json_request(
            "POST",
            &format!("/api/v1/users/{target_id}/reset-password"),
            serde_json::json!({"password": weak}),
        );
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = body_json(response).await;
        assert_eq!(error["error"]["field"], "password");
    }
    // Malformed JSON is 400; null and empty-string passwords generate a
    // temporary password just like omitting the body/field.
    let malformed = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/users/{target_id}/reset-password"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(malformed, &admin_cookie),
            &admin_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = body_json(response).await;
    assert_eq!(error["error"]["code"], "invalid_argument");
    assert_eq!(error["error"]["field"], "body");

    for body in [
        serde_json::json!({"password": null}),
        serde_json::json!({"password": ""}),
    ] {
        let request = json_request(
            "POST",
            &format!("/api/v1/users/{target_id}/reset-password"),
            body.clone(),
        );
        let response = app
            .clone()
            .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        let generated = body_json(response).await;
        assert_eq!(generated["password_generated"], true, "{body}");
        assert!(generated["temporary_password"].as_str().unwrap().len() >= 16);
    }

    let custom = "AnotherStrong!234";
    let request = json_request(
        "POST",
        &format!("/api/v1/users/{target_id}/reset-password"),
        serde_json::json!({"password": custom}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = body_text(response).await;
    assert!(!raw.contains(custom));
    let reset: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(reset["password_generated"], false);
    assert!(reset.get("temporary_password").is_none());
    let (_, _) = login_session(&app, "viewer1", custom).await;

    // The custom reset replaced the generated temporary password.
    let login_temp = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "viewer1", "password": temporary}),
        ))
        .await
        .unwrap();
    assert_eq!(login_temp.status(), StatusCode::UNAUTHORIZED);

    // Unknown user is 404; CSRF is required for reset as well.
    let request = empty_request("POST", "/api/v1/users/no-such-user/reset-password");
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let request = empty_request("POST", &format!("/api/v1/users/{target_id}/reset-password"));
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // Audit details never contain either password.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=user.reset_password"),
            &admin_cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = body_text(response).await;
    assert!(!raw.contains(&temporary));
    assert!(!raw.contains(custom));
    assert!(!raw.contains("$argon2"));
    let audit: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let items = audit["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "one row per successful reset");
    for item in items {
        assert_eq!(item["object_type"], "user");
        assert_eq!(item["object_id"], target_id.as_str());
        let details: serde_json::Value =
            serde_json::from_str(item["details"].as_str().expect("details JSON")).unwrap();
        assert_eq!(details["username"], "viewer1");
        assert!(details.get("password").is_none());
    }
    let generated_flags: Vec<bool> = items
        .iter()
        .map(|item| {
            let details: serde_json::Value =
                serde_json::from_str(item["details"].as_str().unwrap()).unwrap();
            details["password_generated"].as_bool().unwrap()
        })
        .collect();
    assert!(generated_flags.contains(&true));
    assert!(generated_flags.contains(&false));
}

#[tokio::test]
async fn enabling_after_cli_disable_revokes_retained_tokens_and_sessions() {
    let (app, store) = app_with_users().await;
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let target = auth::find_user(store.pool(), "analyst1")
        .await
        .unwrap()
        .unwrap();

    let token_before = auth::token::create_api_token(
        store.pool(),
        &target.id,
        "cli-retained-before",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    let session_during =
        auth::session::create_session(store.pool(), &target.id, 60, chrono::Utc::now())
            .await
            .unwrap();
    // CLI `disable_user` deletes sessions but keeps API tokens.
    auth::disable_user(store.pool(), "analyst1").await.unwrap();
    assert!(
        auth::session::load_session(store.pool(), &session_during.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE user_id = ?")
        .bind(&target.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 1, "CLI disable leaves API tokens in place");

    // A token can even be created while disabled by another local CLI call.
    let token_while_disabled = auth::token::create_api_token(
        store.pool(),
        &target.id,
        "cli-retained-after",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    let stale_session =
        auth::session::create_session(store.pool(), &target.id, 60, chrono::Utc::now())
            .await
            .unwrap();
    let before_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE user_id = ?")
        .bind(&target.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(before_rows, 2);

    // HTTP re-enable deletes every retained credential, so old tokens never
    // come back to life.
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{}", target.id),
        serde_json::json!({"disabled": false}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["disabled"], false);
    assert_eq!(body["role"], "analyst");

    let after_tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE user_id = ?")
        .bind(&target.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    let after_sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = ?")
        .bind(&target.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(
        after_tokens, 0,
        "HTTP enable must delete retained API tokens"
    );
    assert_eq!(
        after_sessions, 0,
        "HTTP enable must delete retained sessions"
    );
    assert!(
        auth::session::load_session(store.pool(), &stale_session.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    for token in [&token_before.secret, &token_while_disabled.secret] {
        let response = app
            .clone()
            .oneshot(with_bearer(get("/api/v1/sensor"), token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let login = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "analyst1", "password": PASSWORD}),
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);

    let details_raw: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'user.update' AND object_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(&target.id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let details: serde_json::Value = serde_json::from_str(&details_raw).unwrap();
    assert!(details["sessions_revoked"].as_u64().unwrap() >= 1);
    assert!(details["tokens_revoked"].as_u64().unwrap() >= 1);
    assert_eq!(details["before"]["disabled"], true);
    assert_eq!(details["after"]["disabled"], false);
}

#[tokio::test]
async fn concurrent_last_admin_patches_keep_one_admin_and_conflict_409() {
    let root = TempRoot::new("concurrent-admin");
    let db_path = root.path.join("sentinel.db");
    let store = SqliteStore::connect(&db_path).await.unwrap();
    store.migrate().await.unwrap();
    seed_user(&store, "adminA", Role::Admin).await;
    seed_user(&store, "adminB", Role::Admin).await;
    let id_a = admin_user_id(&store, "adminA").await;
    let id_b = admin_user_id(&store, "adminB").await;
    let app = router(state_with_config(store.clone(), config(false)).await);

    let request = |id: &str| {
        json_request(
            "PATCH",
            &format!("/api/v1/users/{id}"),
            serde_json::json!({"disabled": true}),
        )
    };
    let (left, right) = tokio::join!(
        app.clone().oneshot(request(&id_a)),
        app.clone().oneshot(request(&id_b))
    );
    let left = left.unwrap();
    let right = right.unwrap();
    let mut statuses = [left.status(), right.status()];
    statuses.sort_by_key(|status| status.as_u16());
    assert!(
        statuses == [StatusCode::OK, StatusCode::CONFLICT],
        "expected one success and one conflict, got {statuses:?}"
    );
    let conflict = if left.status() == StatusCode::CONFLICT {
        body_json(left).await
    } else {
        body_json(right).await
    };
    assert_eq!(conflict["error"]["code"], "conflict");
    assert!(
        conflict["error"]["message"]
            .as_str()
            .unwrap()
            .contains("last enabled admin")
            || conflict["error"]["message"]
                .as_str()
                .unwrap()
                .contains("database is busy"),
        "{conflict}"
    );

    let enabled_admins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(enabled_admins, 1, "exactly one enabled admin must remain");
}

#[tokio::test]
async fn combined_patch_updates_role_and_disabled_and_revokes_credentials() {
    let (app, store) = app_with_users().await;
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let target = auth::find_user(store.pool(), "analyst1")
        .await
        .unwrap()
        .unwrap();
    let session = auth::session::create_session(store.pool(), &target.id, 60, chrono::Utc::now())
        .await
        .unwrap();
    let token = auth::token::create_api_token(
        store.pool(),
        &target.id,
        "combined-patch",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();

    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{}", target.id),
        serde_json::json!({"role": "viewer", "disabled": true}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &admin_cookie), &admin_csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["role"], "viewer");
    assert_eq!(body["disabled"], true);
    assert!(
        auth::session::load_session(store.pool(), &session.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 0);
    let details_raw: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'user.update' AND object_id = ? \
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(&target.id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let details: serde_json::Value = serde_json::from_str(&details_raw).unwrap();
    assert_eq!(details["before"]["role"], "analyst");
    assert_eq!(details["after"]["role"], "viewer");
    assert_eq!(details["before"]["disabled"], false);
    assert_eq!(details["after"]["disabled"], true);
    assert_eq!(details["role_changed"], true);
    assert_eq!(details["disabled_changed"], true);
}

#[tokio::test]
async fn admin_write_bearer_and_open_mode_anonymous_can_manage_users() {
    let (app, store) = app_with_users().await;
    let admin = auth::find_user(store.pool(), "admin1")
        .await
        .unwrap()
        .unwrap();
    let write_token = auth::token::create_api_token(
        store.pool(),
        &admin.id,
        "admin-write",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    let request = with_bearer(
        json_request(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "bearer-made", "role": "viewer"}),
        ),
        &write_token.secret,
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let bearer_id = created["id"].as_str().unwrap().to_owned();

    // Bearer write requests are exempt from CSRF and can PATCH as well.
    let request = with_bearer(
        json_request(
            "PATCH",
            &format!("/api/v1/users/{bearer_id}"),
            serde_json::json!({"role": "analyst"}),
        ),
        &write_token.secret,
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["role"], "analyst");

    // Open mode: anonymous admin can manage users; audit actor stays null and
    // the last enabled admin guard still applies.
    let open_store = migrated_store().await;
    seed_user(&open_store, "solo", Role::Admin).await;
    let solo_id = admin_user_id(&open_store, "solo").await;
    let open_app = router(state_with_config(open_store.clone(), config(false)).await);
    let response = open_app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "open-made", "role": "viewer"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let open_user = body_json(response).await;
    let open_id = open_user["id"].as_str().unwrap().to_owned();
    let response = open_app
        .clone()
        .oneshot(json_request(
            "PATCH",
            &format!("/api/v1/users/{open_id}"),
            serde_json::json!({"disabled": true}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{solo_id}"),
        serde_json::json!({"disabled": true}),
    );
    let response = open_app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let actor: Option<String> = sqlx::query_scalar(
        "SELECT actor_id FROM audit_log WHERE action = 'user.create' AND object_id = ?",
    )
    .bind(&open_id)
    .fetch_one(open_store.pool())
    .await
    .unwrap();
    assert_eq!(actor, None, "open-mode anonymous audit actor must be null");
}

#[tokio::test]
async fn audit_write_failure_does_not_break_user_operations() {
    let (app, store) = app_with_users().await;
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;
    sqlx::query("DROP TABLE audit_log")
        .execute(store.pool())
        .await
        .unwrap();

    let request = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({"username": "no-audit", "role": "viewer"}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let id = created["id"].as_str().unwrap().to_owned();

    let request = json_request(
        "PATCH",
        &format!("/api/v1/users/{id}"),
        serde_json::json!({"role": "analyst"}),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let request = empty_request("POST", &format!("/api/v1/users/{id}/reset-password"));
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn concurrent_reset_and_update_return_only_200_or_409_and_revoke_credentials() {
    let root = TempRoot::new("concurrent-reset");
    let db_path = root.path.join("sentinel.db");
    let store = SqliteStore::connect(&db_path).await.unwrap();
    store.migrate().await.unwrap();
    seed_user(&store, "admin1", Role::Admin).await;
    seed_user(&store, "target1", Role::Viewer).await;
    let app = router(state_with_config(store.clone(), config(true)).await);
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;
    let target = auth::find_user(store.pool(), "target1")
        .await
        .unwrap()
        .unwrap();
    let token = auth::token::create_api_token(
        store.pool(),
        &target.id,
        "concurrent-reset",
        Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();

    let reset = with_csrf(
        with_cookie(
            json_request(
                "POST",
                &format!("/api/v1/users/{}/reset-password", target.id),
                serde_json::json!({}),
            ),
            &cookie,
        ),
        &csrf,
    );
    let update = with_csrf(
        with_cookie(
            json_request(
                "PATCH",
                &format!("/api/v1/users/{}", target.id),
                serde_json::json!({"role": "analyst"}),
            ),
            &cookie,
        ),
        &csrf,
    );
    let (reset_response, update_response) =
        tokio::join!(app.clone().oneshot(reset), app.clone().oneshot(update));
    let reset_response = reset_response.unwrap();
    let update_response = update_response.unwrap();
    let reset_status = reset_response.status();
    let update_status = update_response.status();
    for status in [reset_status, update_status] {
        assert!(
            status == StatusCode::OK || status == StatusCode::CONFLICT,
            "unexpected status {status}"
        );
    }
    assert!(
        reset_status == StatusCode::OK || update_status == StatusCode::OK,
        "at least one concurrent mutation must succeed"
    );
    if reset_status == StatusCode::CONFLICT {
        assert_eq!(body_json(reset_response).await["error"]["code"], "conflict");
    } else {
        let reset_body = body_json(reset_response).await;
        assert_eq!(reset_body["password_generated"], true);
        assert!(reset_body["temporary_password"].as_str().is_some());
    }
    if update_status == StatusCode::CONFLICT {
        assert_eq!(
            body_json(update_response).await["error"]["code"],
            "conflict"
        );
    } else {
        assert_eq!(body_json(update_response).await["role"], "analyst");
    }

    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 0, "either mutation must revoke the API token");
    let final_user = auth::find_user(store.pool(), "target1")
        .await
        .unwrap()
        .unwrap();
    if update_status == StatusCode::OK {
        assert_eq!(final_user.role, Role::Analyst);
    }
}

#[tokio::test]
async fn audit_endpoint_returns_details_for_new_rows_and_null_for_old_ones() {
    let (app, store) = app_with_users().await;
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let request = json_request(
        "POST",
        "/api/v1/users",
        serde_json::json!({
            "username": "audited",
            "role": "viewer",
            "password": STRONG_PASSWORD
        }),
    );
    let response = app
        .clone()
        .oneshot(with_csrf(with_cookie(request, &cookie), &csrf))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Legacy row written without details stays null in the API.
    auth::audit::record(
        store.pool(),
        None,
        "user.disable",
        "user",
        Some("legacy"),
        auth::audit::SUCCESS,
        Some("cli"),
    )
    .await
    .unwrap();

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=user.create"),
            &cookie,
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    let item = &body["items"][0];
    assert!(item["details"].is_string());
    assert!(
        item["details"]
            .as_str()
            .unwrap()
            .contains("\"role\":\"viewer\"")
    );

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=user.disable"),
            &cookie,
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    assert!(body["items"][0]["details"].is_null());
}
