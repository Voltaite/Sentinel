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

async fn state(store: SqliteStore, require_auth: bool) -> AppState {
    state_with_config(store, config(require_auth)).await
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

fn with_csrf(mut request: Request<Body>, csrf: &str) -> Request<Body> {
    request.headers_mut().insert(
        "x-csrf-token".parse::<header::HeaderName>().unwrap(),
        csrf.parse().unwrap(),
    );
    request
}

async fn login_session(app: &Router, username: &str, password: &str) -> (String, String) {
    let response = login(app, username, password).await;
    let status = response.status();
    if status != StatusCode::OK {
        let body = body_json(response).await;
        panic!("login for {username} failed with {status}: {body}");
    }
    let cookie = cookie_from(&response);
    let body = body_json(response).await;
    let csrf = body["csrf_token"]
        .as_str()
        .expect("login returns csrf_token")
        .to_owned();
    assert_eq!(csrf, auth::csrf_token_for_session(&cookie));
    (cookie, csrf)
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
    let set_cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(set_cookies.len(), 2, "session and csrf cookies");
    assert!(set_cookies[0].contains("HttpOnly"));
    assert!(set_cookies[0].contains("Secure"));
    assert!(set_cookies[0].contains("SameSite=Lax"));
    assert!(set_cookies[1].starts_with("sentinel_csrf="));
    assert!(!set_cookies[1].contains("HttpOnly"));
    let cookie = cookie_from(&response);
    let body = body_json(response).await;
    assert_eq!(body["user"]["username"], "admin1");
    assert_eq!(body["user"]["role"], "admin");
    assert_eq!(body["user"]["effective_role"], "admin");
    assert!(body["user"]["token_scope"].is_null());
    assert_eq!(
        body["csrf_token"].as_str().unwrap(),
        auth::csrf_token_for_session(&cookie)
    );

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
    let sensor = body_json(response).await;
    for field in [
        "syslog_sent",
        "syslog_dropped",
        "syslog_closed",
        "syslog_send_failures",
    ] {
        assert!(
            sensor["ingest"][field].is_number(),
            "missing ingest.{field}: {sensor}"
        );
    }

    let response = app
        .oneshot(with_cookie(get("/api/v1/auth/me"), &cookie))
        .await
        .unwrap();
    let me = body_json(response).await;
    assert_eq!(me["username"], "admin1");
    assert_eq!(me["auth"], "session");
    assert_eq!(me["effective_role"], "admin");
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

    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "ci", "scope": "write" }),
                ),
                &admin_cookie,
            ),
            &admin_csrf,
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
    assert_eq!(me["effective_role"], "admin");
    assert_eq!(me["token_scope"], "write");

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
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "read-only", "scope": "read" }),
                ),
                &admin_cookie,
            ),
            &admin_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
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

    for _ in 0..4 {
        let response = login(&app, "admin1", "wrong").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND result = 'failure'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(failures, 4);
    // Failed logins use actor_id = NULL and object_id = username.
    let failed_actor: Option<String> = sqlx::query_scalar(
        "SELECT actor_id FROM audit_log WHERE action = 'auth.login' AND result = 'failure' LIMIT 1",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(failed_actor.is_none());

    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "audited" }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token_id = body_json(response).await["id"].as_str().unwrap().to_owned();

    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/auth/tokens/{token_id}"))
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ),
            &csrf,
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
    let success_actor: Option<String> = sqlx::query_scalar(
        "SELECT actor_id FROM audit_log WHERE action = 'auth.login' AND result = 'success'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(success_actor.is_some());
    let token_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('token.create', 'token.delete')",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(token_rows, 2);

    let response = app
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/logout")
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ),
            &csrf,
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

    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/logout")
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ),
            &csrf,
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

    let response = app.clone().oneshot(get("/api/v1/auth/me")).await.unwrap();
    let me = body_json(response).await;
    assert_eq!(me["auth"], "anonymous");
    assert_eq!(me["effective_role"], "admin");
    assert!(me["token_scope"].is_null());

    // Anonymous has no users.id: token writes answer 403 anonymous instead of
    // tripping the api_tokens foreign key (500).
    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/tokens",
            serde_json::json!({ "name": "anon" }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "anonymous");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/auth/tokens/whatever")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "anonymous");
}

#[tokio::test]
async fn login_is_rate_limited_after_five_failures() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);

    for _ in 0..4 {
        assert_eq!(
            login(&app, "admin1", "wrong").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let fifth = login(&app, "admin1", "wrong").await;
    assert_eq!(fifth.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = fifth
        .headers()
        .get(header::RETRY_AFTER)
        .expect("429 carries Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let body = body_json(fifth).await;
    assert_eq!(body["error"]["code"], "rate_limited");

    let sixth = login(&app, "admin1", "wrong").await;
    assert_eq!(sixth.status(), StatusCode::TOO_MANY_REQUESTS);
    // Even the right password is refused while the pair is locked.
    let locked = login(&app, "admin1", PASSWORD).await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers().contains_key(header::RETRY_AFTER));

    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND result = 'failure'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    let rate_limited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.login' AND result = 'rate_limited'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(failures, 4);
    assert!(rate_limited >= 2);
}

#[tokio::test]
async fn cookie_writes_require_csrf_token_but_bearer_is_exempt() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let body = serde_json::json!({ "name": "no-csrf" });
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request("POST", "/api/v1/auth/tokens", body.clone()),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let error = body_json(response).await;
    assert_eq!(error["error"]["code"], "csrf_failed");

    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request("POST", "/api/v1/auth/tokens", body.clone()),
                &cookie,
            ),
            "wrong-token",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let error = body_json(response).await;
    assert_eq!(error["error"]["code"], "csrf_failed");

    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "writer", "scope": "write" }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let writer = body_json(response).await["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // A Bearer request is exempt from CSRF.
    let mut request = json_request(
        "POST",
        "/api/v1/auth/tokens",
        serde_json::json!({ "name": "bearer-write", "scope": "read" }),
    );
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {writer}").parse().unwrap(),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Reads with the cookie still work without a CSRF token.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/auth/me"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn audit_and_settings_are_admin_only() {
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

    let (viewer_cookie, _) = login_session(&app, "view1", PASSWORD).await;
    for path in ["/api/v1/audit", "/api/v1/settings"] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &viewer_cookie))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "forbidden", "{path}");
    }
    // Viewer still reads ordinary resources.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/sensor"), &viewer_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (admin_cookie, _) = login_session(&app, "admin1", PASSWORD).await;
    for path in ["/api/v1/audit", "/api/v1/settings"] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &admin_cookie))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn settings_never_leak_rule_source_query_or_userinfo() {
    let store = migrated_store().await;
    let mut config = config(true);
    assert!(!config.rules.sources.is_empty());
    config.rules.sources[0].url =
        "https://feed-user:feed-pw@example.test/feed.rules?auth-key=super-secret".to_owned();
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state_with_config(store, config).await);
    let (cookie, _) = login_session(&app, "admin1", PASSWORD).await;

    let response = app
        .oneshot(with_cookie(get("/api/v1/settings"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(text.to_vec()).unwrap();
    assert!(!text.contains("super-secret"), "{text}");
    assert!(!text.contains("feed-pw"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        value["rule_sources"][0]["url"],
        "https://example.test/feed.rules"
    );
}

#[tokio::test]
async fn unknown_disabled_and_wrong_password_look_identical() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "active", PASSWORD, Role::Viewer, cheap)
        .await
        .unwrap();
    auth::create_user(store.pool(), "disabled", PASSWORD, Role::Viewer, cheap)
        .await
        .unwrap();
    auth::disable_user(store.pool(), "disabled").await.unwrap();
    let app = router(state(store.clone(), true).await);

    let wrong = login(&app, "active", "wrong-password").await;
    let disabled = login(&app, "disabled", PASSWORD).await;
    let unknown = login(&app, "ghost", PASSWORD).await;
    for response in [&wrong, &disabled, &unknown] {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let wrong_body = body_json(wrong).await;
    let disabled_body = body_json(disabled).await;
    let unknown_body = body_json(unknown).await;
    assert_eq!(wrong_body, disabled_body);
    assert_eq!(wrong_body, unknown_body);
    assert_eq!(
        wrong_body["error"]["message"],
        "invalid username or password"
    );
    assert_eq!(wrong_body["error"]["code"], "unauthorized");
}

#[tokio::test]
async fn changing_a_password_revokes_sessions_and_tokens() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "before-reset", "scope": "write" }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token = body_json(response).await["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let new_password = "a brand new long password";
    let change = auth::set_password(store.pool(), "admin1", new_password, cheap)
        .await
        .unwrap();
    assert!(change.sessions_removed >= 1);
    assert!(change.tokens_removed >= 1);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/auth/me"), &cookie))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "old session cookie must be revoked"
    );
    let mut request = get("/api/v1/auth/me");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        login(&app, "admin1", PASSWORD).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let (_, _) = login_session(&app, "admin1", new_password).await;
}

#[tokio::test]
async fn token_delete_allows_admin_any_and_owner_own_and_revokes_immediately() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    let admin = auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let viewer = auth::create_user(store.pool(), "view1", PASSWORD, Role::Viewer, cheap)
        .await
        .unwrap();
    let now = chrono::Utc::now();
    let viewer_token = auth::token::create_api_token(
        store.pool(),
        &viewer.id,
        "viewer-token",
        Scope::Read,
        30,
        now,
    )
    .await
    .unwrap();
    let admin_token =
        auth::token::create_api_token(store.pool(), &admin.id, "admin-token", Scope::Read, 30, now)
            .await
            .unwrap();
    let app = router(state(store.clone(), true).await);

    let (viewer_cookie, viewer_csrf) = login_session(&app, "view1", PASSWORD).await;
    // A non-admin cannot delete someone else's token.
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/auth/tokens/{}", admin_token.summary.id))
                    .body(Body::empty())
                    .unwrap(),
                &viewer_cookie,
            ),
            &viewer_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // A user can delete their own token and it stops working immediately.
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/auth/tokens/{}", viewer_token.summary.id))
                    .body(Body::empty())
                    .unwrap(),
                &viewer_cookie,
            ),
            &viewer_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let mut request = get("/api/v1/auth/me");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {}", viewer_token.secret).parse().unwrap(),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // An admin can delete any user's token.
    let other = auth::token::create_api_token(
        store.pool(),
        &viewer.id,
        "other-token",
        Scope::Read,
        30,
        now,
    )
    .await
    .unwrap();
    let (admin_cookie, admin_csrf) = login_session(&app, "admin1", PASSWORD).await;
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/auth/tokens/{}", other.summary.id))
                    .body(Body::empty())
                    .unwrap(),
                &admin_cookie,
            ),
            &admin_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let mut request = get("/api/v1/auth/me");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {}", other.secret).parse().unwrap(),
    );
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_ttl_boundaries_are_rejected_with_400() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state(store.clone(), true).await);
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    for ttl in [0u64, 3_651] {
        let response = app
            .clone()
            .oneshot(with_csrf(
                with_cookie(
                    json_request(
                        "POST",
                        "/api/v1/auth/tokens",
                        serde_json::json!({ "name": "bad-ttl", "ttl_days": ttl }),
                    ),
                    &cookie,
                ),
                &csrf,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "ttl={ttl}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], "ttl_days");
    }
    let response = app
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "one-day", "ttl_days": 1 }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert!(body["expires_at"].is_string());
}

#[tokio::test]
async fn syslog_test_failure_is_audited_and_does_not_start_a_service() {
    let store = migrated_store().await;
    let mut config = config(true);
    config.syslog.enabled = true;
    config.syslog.host = "127.0.0.1".to_owned();
    config.syslog.port = 1;
    config.syslog.protocol = sentinel::config::SyslogProtocol::Tcp;
    config.syslog.timeout_ms = 200;
    config.syslog.retry_attempts = 1;
    config.syslog.retry_backoff_ms = 10;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let app = router(state_with_config(store.clone(), config).await);
    let (cookie, csrf) = login_session(&app, "admin1", PASSWORD).await;

    let response = app
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/settings/syslog/test",
                    serde_json::json!({}),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (result, source_ip): (String, Option<String>) = sqlx::query_as(
        "SELECT result, source_ip FROM audit_log \
         WHERE action = 'settings.syslog_test' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(result, "failure");
    assert!(source_ip.is_some());
}

#[tokio::test]
async fn cookie_secure_can_be_disabled_for_local_http() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let mut config = config(true);
    config.auth.cookie_secure = false;
    let app = router(state_with_config(store, config).await);
    let response = login(&app, "admin1", PASSWORD).await;
    assert_eq!(response.status(), StatusCode::OK);
    for value in response.headers().get_all(header::SET_COOKIE) {
        let text = value.to_str().unwrap();
        assert!(!text.contains("Secure"), "{text}");
    }
}

#[tokio::test]
async fn expired_credentials_are_swept_and_revalidate_rejects_revoked_ones() {
    let store = migrated_store().await;
    let cheap = auth::PasswordConfig {
        memory_kib: 8,
        iterations: 1,
    };
    let user = auth::create_user(store.pool(), "admin1", PASSWORD, Role::Admin, cheap)
        .await
        .unwrap();
    let now = chrono::Utc::now();
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&user.id)
        .bind(auth::token::hash_secret("expired-secret"))
        .bind("2000-01-01T00:00:00.000Z")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO api_tokens \
         (id, user_id, name, token_hash, scope, expires_at) VALUES (?, ?, ?, ?, 'read', ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&user.id)
    .bind("expired-token")
    .bind(auth::token::hash_secret("snl_expired"))
    .bind("2000-01-01T00:00:00.000Z")
    .execute(store.pool())
    .await
    .unwrap();

    let (sessions, tokens) = auth::cleanup_expired(store.pool(), now).await.unwrap();
    assert!(sessions >= 1);
    assert!(tokens >= 1);
    assert!(
        auth::token::list_tokens(store.pool(), &user.id, now)
            .await
            .unwrap()
            .is_empty()
    );

    // A live session/token validates, and stops validating after revocation.
    let auth_state = AuthState::new(store.clone(), config(true).auth);
    let session = auth::session::create_session(store.pool(), &user.id, 60, now)
        .await
        .unwrap();
    let principal = auth::session::load_session(store.pool(), &session.secret, now)
        .await
        .unwrap()
        .expect("session loads");
    assert!(
        auth::revalidate_principal(&auth_state, &principal)
            .await
            .unwrap()
            .is_some()
    );
    auth::session::delete_session(store.pool(), &session.secret)
        .await
        .unwrap();
    assert!(
        auth::revalidate_principal(&auth_state, &principal)
            .await
            .unwrap()
            .is_none()
    );

    let created =
        auth::token::create_api_token(store.pool(), &user.id, "live", Scope::Read, 1, now)
            .await
            .unwrap();
    let token_principal = auth::token::load_token(store.pool(), &created.secret, now)
        .await
        .unwrap()
        .expect("token loads");
    assert!(
        auth::revalidate_principal(&auth_state, &token_principal)
            .await
            .unwrap()
            .is_some()
    );
    auth::token::delete_token_any(store.pool(), &created.summary.id)
        .await
        .unwrap();
    assert!(
        auth::revalidate_principal(&auth_state, &token_principal)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn scope_and_role_are_reused_by_the_router_contract() {
    // Guards the public re-exports the CLI and tests rely on.
    assert_eq!(Role::Admin.as_str(), "admin");
    assert_eq!(Scope::Write.as_str(), "write");
}
