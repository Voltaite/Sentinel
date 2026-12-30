//! HTTP suppression API integration tests (`/api/v1/suppressions`).
//!
//! Every test drives the real router over an isolated in-memory SQLite
//! database; no ClickHouse or host state is needed.

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, PasswordConfig, Role};
use sentinel::config::Config;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use sqlx::Row;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.auth.argon2_memory_kib = 8;
    config.auth.argon2_iterations = 1;
    config.rules.timezone = "Asia/Shanghai".to_owned();
    config
}

async fn app_with_store() -> (Router, SqliteStore) {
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
            PasswordConfig {
                memory_kib: 8,
                iterations: 1,
            },
        )
        .await
        .unwrap();
    }
    let config = config();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let state = AppState {
        auth: AuthState::new(store.clone(), config.auth.clone()),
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
    (router(state), store)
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
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn create(
    app: &Router,
    cookie: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = json_request("POST", "/api/v1/suppressions", body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, cookie))
        .await
        .unwrap();
    let status = response.status();
    (status, body_json(response).await)
}

#[tokio::test]
async fn legacy_request_stays_compatible_and_audits_details() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let (status, created) = create(
        &app,
        &analyst,
        serde_json::json!({
            "match_type": "category",
            "match_value": "ET SCAN",
            "reason": "noise",
            "expires_at": "2030-01-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["match_type"], "category");
    assert_eq!(created["match_value"], "ET SCAN");
    assert_eq!(
        created["weekdays"],
        serde_json::json!([1, 2, 3, 4, 5, 6, 7])
    );
    assert!(created["start_time"].is_null());
    assert!(created["end_time"].is_null());
    let id = created["id"].as_str().unwrap().to_owned();

    // Duplicate legacy row is still 409.
    let (status, _) = create(
        &app,
        &analyst,
        serde_json::json!({ "match_type": "category", "match_value": "ET SCAN" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Unknown kinds (including the old probe `ip`) are rejected with field.
    let (status, body) = create(
        &app,
        &analyst,
        serde_json::json!({ "match_type": "ip", "match_value": "10.0.0.1" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["field"], "match_type");

    // Viewer may read the list but not create; missing CSRF is rejected.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/suppressions"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let list = body_json(response).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], id);
    assert_eq!(
        list["items"][0]["weekdays"],
        serde_json::json!([1, 2, 3, 4, 5, 6, 7])
    );

    let (status, _) = create(
        &app,
        &viewer,
        serde_json::json!({ "match_type": "src_ip", "match_value": "192.0.2.10" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut request = json_request(
        "POST",
        "/api/v1/suppressions",
        serde_json::json!({ "match_type": "src_ip", "match_value": "192.0.2.10" }),
    );
    request
        .headers_mut()
        .insert(header::COOKIE, analyst.parse().unwrap());
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // Create audit carries non-secret details and the configured timezone.
    let details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'suppression.create' AND object_id = ?",
    )
    .bind(&id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let details: serde_json::Value = serde_json::from_str(&details).unwrap();
    assert_eq!(details["match_type"], "category");
    assert_eq!(details["match_value"], "ET SCAN");
    assert_eq!(
        details["weekdays"],
        serde_json::json!([1, 2, 3, 4, 5, 6, 7])
    );
    assert_eq!(details["timezone"], "Asia/Shanghai");
    assert_eq!(details["has_expiry"], true);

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

    let delete_details: String = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'suppression.delete' AND object_id = ?",
    )
    .bind(&id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    let delete_details: serde_json::Value = serde_json::from_str(&delete_details).unwrap();
    assert_eq!(delete_details["match_type"], "category");
    assert_eq!(delete_details["match_value"], "ET SCAN");
    assert_eq!(delete_details["has_expiry"], true);
    assert_eq!(delete_details["timezone"], "Asia/Shanghai");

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
}

#[tokio::test]
async fn new_match_types_are_normalized_and_validated() {
    let (app, _store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    for (match_type, raw, expected) in [
        ("src_ip", " ::ffff:10.0.0.1 ", "10.0.0.1"),
        ("dst_ip", "2001:0DB8::0001", "2001:db8::1"),
        ("cidr", "10.1.2.3/16", "10.1.0.0/16"),
        ("cidr", "::ffff:192.0.2.0/120", "192.0.2.0/24"),
        ("port", " 0080 ", "80"),
        ("port", "0", "0"),
        ("port", "65535", "65535"),
        ("domain", " Example.COM. ", "example.com"),
    ] {
        let (status, body) = create(
            &app,
            &analyst,
            serde_json::json!({ "match_type": match_type, "match_value": raw }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{match_type} {raw:?}: {body}");
        assert_eq!(
            body["match_value"], expected,
            "{match_type} {raw:?} must canonicalize"
        );
    }

    for (match_type, raw) in [
        ("category", " "),
        ("signature", ""),
        ("src_ip", "999.1.1.1"),
        ("src_ip", ""),
        ("dst_ip", "not-an-ip"),
        ("cidr", "10.0.0.0/33"),
        ("cidr", "2001:db8::/129"),
        ("cidr", "nonsense"),
        ("port", "-1"),
        ("port", "65536"),
        ("port", "http"),
        ("port", ""),
        ("domain", "*"),
        ("domain", "*.example.com"),
        ("domain", "a b.example.com"),
        ("domain", "a..example.com"),
        ("domain", ".example.com"),
        ("domain", "bad/example.com"),
    ] {
        let (status, body) = create(
            &app,
            &analyst,
            serde_json::json!({ "match_type": match_type, "match_value": raw }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{match_type} {raw:?}: {body}"
        );
        assert_eq!(
            body["error"]["field"], "match_value",
            "{match_type} {raw:?}"
        );
    }

    // Normalized duplicates conflict with the stored canonical value.
    let (status, _) = create(
        &app,
        &analyst,
        serde_json::json!({ "match_type": "domain", "match_value": "EXAMPLE.com" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn time_windows_validate_store_and_return_canonical_values() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    let (status, body) = create(
        &app,
        &analyst,
        serde_json::json!({
            "match_type": "signature",
            "match_value": "4242",
            "weekdays": [5, 1, 1, 3],
            "start_time": "09:00",
            "end_time": "17:30"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["weekdays"], serde_json::json!([1, 3, 5]));
    assert_eq!(body["start_time"], "09:00");
    assert_eq!(body["end_time"], "17:30");
    let id = body["id"].as_str().unwrap().to_owned();
    let row =
        sqlx::query("SELECT weekday_mask, start_minute, end_minute FROM suppressions WHERE id = ?")
            .bind(&id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(row.get::<i64, _>("weekday_mask"), 21);
    assert_eq!(row.get::<Option<i64>, _>("start_minute"), Some(540));
    assert_eq!(row.get::<Option<i64>, _>("end_minute"), Some(1050));

    // Empty weekdays and omitted windows fall back to every day / all day.
    let (status, body) = create(
        &app,
        &analyst,
        serde_json::json!({
            "match_type": "port",
            "match_value": "443",
            "weekdays": [],
            "start_time": "22:00",
            "end_time": "06:00"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["weekdays"], serde_json::json!([1, 2, 3, 4, 5, 6, 7]));
    assert_eq!(body["start_time"], "22:00");
    assert_eq!(body["end_time"], "06:00");
    let id = body["id"].as_str().unwrap().to_owned();
    let row =
        sqlx::query("SELECT weekday_mask, start_minute, end_minute FROM suppressions WHERE id = ?")
            .bind(&id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(row.get::<i64, _>("weekday_mask"), 127);
    assert_eq!(row.get::<Option<i64>, _>("start_minute"), Some(1320));
    assert_eq!(row.get::<Option<i64>, _>("end_minute"), Some(360));

    let (status, body) = create(
        &app,
        &analyst,
        serde_json::json!({ "match_type": "tag", "match_value": "scan" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["weekdays"], serde_json::json!([1, 2, 3, 4, 5, 6, 7]));
    assert!(body["start_time"].is_null());
    assert!(body["end_time"].is_null());

    for (body, field) in [
        (
            serde_json::json!({ "match_type": "tag", "match_value": "a", "start_time": "09:00" }),
            "end_time",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "b", "end_time": "09:00" }),
            "start_time",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "c", "weekdays": [0] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d", "weekdays": [8] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d1", "weekdays": [256] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d2", "weekdays": [-1] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d3", "weekdays": [1.5] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d4", "weekdays": ["1"] }),
            "weekdays",
        ),
        (
            serde_json::json!({ "match_type": "tag", "match_value": "d5", "weekdays": [null] }),
            "weekdays",
        ),
        (
            serde_json::json!({
                "match_type": "tag",
                "match_value": "e",
                "start_time": "9:00",
                "end_time": "17:00"
            }),
            "start_time",
        ),
        (
            serde_json::json!({
                "match_type": "tag",
                "match_value": "f",
                "start_time": "09:00",
                "end_time": "24:00"
            }),
            "end_time",
        ),
        (
            serde_json::json!({
                "match_type": "tag",
                "match_value": "g",
                "start_time": "09:00",
                "end_time": "09:00"
            }),
            "end_time",
        ),
    ] {
        let (status, response) = create(&app, &analyst, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["field"], field, "{response}");
    }
}

#[tokio::test]
async fn delete_requires_csrf_and_writer_role() {
    let (app, _store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;
    let viewer = login(&app, "viewer1").await;

    let (status, created) = create(
        &app,
        &analyst,
        serde_json::json!({
            "match_type": "port",
            "match_value": "443",
            "weekdays": [1, 2, 3, 4, 5],
            "start_time": "09:00",
            "end_time": "17:00"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();

    // viewer cannot delete even with a valid CSRF token.
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // analyst cookie request without X-CSRF-Token is rejected.
    let mut request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, analyst.parse().unwrap());
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // Still present after the rejected deletes, then removed with CSRF.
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
}

#[tokio::test]
async fn corrupted_storage_rows_degrade_in_list_and_stay_deletable() {
    let (app, store) = app_with_store().await;
    let analyst = login(&app, "analyst1").await;

    // Bypass the CHECK constraints to simulate a hand-edited/corrupt row.
    sqlx::raw_sql("PRAGMA ignore_check_constraints = ON;")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO suppressions
         (id, match_type, match_value, weekday_mask, start_minute, end_minute)
         VALUES ('corrupt-1', 'tag', 'noise', 0, 540, NULL)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::raw_sql("PRAGMA ignore_check_constraints = OFF;")
        .execute(store.pool())
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/suppressions"), &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let list = body_json(response).await;
    let item = &list["items"][0];
    assert_eq!(item["id"], "corrupt-1");
    assert_eq!(item["weekdays"], serde_json::json!([1, 2, 3, 4, 5, 6, 7]));
    assert!(item["start_time"].is_null());
    assert!(item["end_time"].is_null());

    let request = Request::builder()
        .method("DELETE")
        .uri("/api/v1/suppressions/corrupt-1")
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}
