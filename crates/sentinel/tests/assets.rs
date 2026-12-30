//! `/api/v1/assets` pagination/search and `/api/v1/assets/{id}/profile` tests.
//!
//! The non-ignored tests need no ClickHouse: they exercise SQLite pagination,
//! search escaping, cursor validation and profile parameter/404/503 handling.
//! The live test is ignored by default and uses its own ClickHouse database
//! (`sentinel_ly_assets_test`), dropped by the guard, never the production
//! `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test assets -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, TlsRow};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const TEST_DATABASE: &str = "sentinel_ly_assets_test";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config
}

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

fn unavailable_clickhouse() -> ClickHouseConfig {
    ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel".to_owned(),
        ..ClickHouseConfig::default()
    }
}

async fn app_with_clickhouse(clickhouse: ClickHouseConfig) -> Router {
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [("admin1", Role::Admin), ("viewer1", Role::Viewer)] {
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
    router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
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
    })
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
    (status, body_json(response).await)
}

async fn create_asset(app: &Router, cookie: &str, body: serde_json::Value) -> String {
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request("POST", "/api/v1/assets", body),
            cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    body_json(response).await["id"].as_str().unwrap().to_owned()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn names_from(body: &serde_json::Value) -> Vec<String> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_owned())
        .collect()
}

async fn collect_pages(
    app: &Router,
    cookie: &str,
    limit: u32,
    q: Option<&str>,
) -> Vec<serde_json::Value> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..20 {
        let mut uri = format!("/api/v1/assets?limit={limit}");
        if let Some(q) = q {
            uri.push_str(&format!("&q={}", percent_encode(q)));
        }
        if let Some(value) = &cursor {
            uri.push_str(&format!("&cursor={}", percent_encode(value)));
        }
        let (status, body) = get_json(app, cookie, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let items = body["items"].as_array().unwrap().clone();
        assert!(items.len() <= limit as usize, "{uri}");
        let next = body["next_cursor"].as_str().map(str::to_owned);
        all.extend(items);
        if let Some(next) = next {
            cursor = Some(next);
        } else {
            break;
        }
    }
    all
}

#[tokio::test]
async fn assets_paginate_search_and_validate_cursors() {
    let app = app_with_clickhouse(unavailable_clickhouse()).await;
    let admin = login(&app, "admin1").await;
    let viewer = login(&app, "viewer1").await;

    let fixtures = [
        serde_json::json!({
            "name": "Alpha", "asset_type": "host", "group": "核心网", "owner": "Alice",
            "criticality": "high", "tags": ["PCI", "web"], "description": "Database Primary"
        }),
        serde_json::json!({
            "name": "alpha", "asset_type": "service", "group": "边缘", "owner": "Bob",
            "criticality": "low", "tags": ["edge"], "description": "Edge Proxy"
        }),
        serde_json::json!({
            "name": "100%_done", "asset_type": "other", "description": "literal wildcard"
        }),
        serde_json::json!({
            "name": "100Xdone", "asset_type": "other", "description": "no wildcard"
        }),
        serde_json::json!({
            "name": "back\\slash", "asset_type": "other", "description": "literal backslash"
        }),
        serde_json::json!({
            "name": "gamma", "asset_type": "network", "group": "dmz"
        }),
        serde_json::json!({
            "name": "a:b", "asset_type": "host", "description": "colon in name"
        }),
        serde_json::json!({
            "name": "delta", "asset_type": "host"
        }),
    ];
    let mut gamma_id = String::new();
    for fixture in fixtures {
        let name = fixture["name"].as_str().unwrap().to_owned();
        let id = create_asset(&app, &admin, fixture).await;
        if name == "gamma" {
            gamma_id = id;
        }
    }
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                &format!("/api/v1/assets/{gamma_id}/networks"),
                serde_json::json!({ "cidr": "10.9.0.0/16", "note": "prod-seg" }),
            ),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Existing no-parameter call still works with the default limit and
    // returns items ordered by (name, id).
    let (status, all_body) = get_json(&app, &viewer, "/api/v1/assets").await;
    assert_eq!(status, StatusCode::OK);
    assert!(all_body.get("next_cursor").is_none());
    let all_items = all_body["items"].as_array().unwrap();
    assert_eq!(all_items.len(), 8);
    let pairs: Vec<(String, String)> = all_items
        .iter()
        .map(|item| {
            (
                item["name"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let sorted = {
        let mut copy = pairs.clone();
        copy.sort();
        copy
    };
    assert_eq!(pairs, sorted);
    let expected_names = names_from(&all_body);

    // Keyset pages with limit=2 cover every asset once, in the same order,
    // including names with `:` (escaped in the cursor) and `%`/backslash.
    let paged = collect_pages(&app, &viewer, 2, None).await;
    assert_eq!(paged.len(), 8);
    let paged_names: Vec<String> = paged
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paged_names, expected_names);
    let paged_ids: std::collections::BTreeSet<String> = paged
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paged_ids.len(), 8);

    // Page boundaries at limit=1 also never skip or duplicate a row.
    let single = collect_pages(&app, &viewer, 1, None).await;
    assert_eq!(single.len(), 8);
    assert_eq!(
        single
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        expected_names
    );

    // `q` matches each real field case-insensitively.
    let cases: [(&str, Vec<&str>); 8] = [
        ("ALPHA", vec!["Alpha", "alpha"]),
        ("alice", vec!["Alpha"]),
        ("pci", vec!["Alpha"]),
        ("database", vec!["Alpha"]),
        ("核心", vec!["Alpha"]),
        ("prod-seg", vec!["gamma"]),
        ("10.9.0.0", vec!["gamma"]),
        ("a:b", vec!["a:b"]),
    ];
    for (q, expected) in cases {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/assets?q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "q={q}: {body}");
        assert_eq!(names_from(&body), expected, "q={q}");
    }

    // Empty/whitespace q means no search.
    for query in ["q=", "q=%20%20"] {
        let (status, body) = get_json(&app, &viewer, &format!("/api/v1/assets?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        assert_eq!(names_from(&body), expected_names, "{query}");
    }

    // `%`, `_` and `\` are escaped as literals, never LIKE wildcards.
    let wildcard_cases: [(&str, Vec<&str>); 4] = [
        ("100%", vec!["100%_done"]),
        ("%", vec!["100%_done"]),
        ("_", vec!["100%_done"]),
        ("\\", vec!["back\\slash"]),
    ];
    for (q, expected) in wildcard_cases {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/assets?q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "q={q}: {body}");
        assert_eq!(names_from(&body), expected, "q={q}");
    }

    // SQL metacharacters in q are bound parameters and match literally.
    for q in ["' OR '1'='1", "' OR 1=1 --", "%_%' OR 'x'='x"] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/assets?q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "q={q}: {body}");
        assert!(names_from(&body).is_empty(), "q={q}: {body}");
    }

    // tags are matched element-by-element, so JSON punctuation in the stored
    // array never matches every asset with tags.
    for q in ["\"", "[", "]", "[\"", "\"web\""] {
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/assets?q={}", percent_encode(q)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "q={q}: {body}");
        assert!(names_from(&body).is_empty(), "q={q}: {body}");
    }

    // Search composes with keyset pagination.
    let alpha_pages = collect_pages(&app, &viewer, 1, Some("alpha")).await;
    assert_eq!(
        alpha_pages
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        vec!["Alpha".to_owned(), "alpha".to_owned()]
    );

    // Invalid limit and cursor values are 400 with the right field.
    for bad in ["0", "501", "abc", ""] {
        let uri = format!("/api/v1/assets?limit={bad}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], "limit", "{uri}");
    }
    let too_long_cursor = format!("{}:31", "61".repeat(1025));
    for bad in [
        "",
        "abc",
        "zz:6964",
        ":6964",
        "616c706861:",
        "616c706861:6964:6578",
        "616c706861:zz",
        "616c706861:696",
        too_long_cursor.as_str(),
    ] {
        let uri = format!("/api/v1/assets?cursor={}", percent_encode(bad));
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], "cursor", "{uri}");
    }

    // q has an explicit 256-byte limit with field=q.
    let long_q = "a".repeat(257);
    let uri = format!("/api/v1/assets?q={long_q}");
    let (status, body) = get_json(&app, &viewer, &uri).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "q");
    let (status, _) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/assets?q={}", "a".repeat(256)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create and update keep pagination consistent with the full ordering.
    let new_id = create_asset(
        &app,
        &admin,
        serde_json::json!({ "name": "zz-new", "asset_type": "host" }),
    )
    .await;
    let (_, after_create) = get_json(&app, &viewer, "/api/v1/assets?limit=500").await;
    let after_create_names = names_from(&after_create);
    assert_eq!(
        after_create_names.last().map(String::as_str),
        Some("zz-new")
    );
    let paged_after_create = collect_pages(&app, &viewer, 3, None).await;
    assert_eq!(
        paged_after_create
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        after_create_names
    );

    let alpha_id = all_items
        .iter()
        .find(|item| item["name"] == "alpha")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "PUT",
                &format!("/api/v1/assets/{alpha_id}"),
                serde_json::json!({
                    "name": "omega", "asset_type": "service", "criticality": "medium"
                }),
            ),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (status, fetched) = get_json(&app, &viewer, &format!("/api/v1/assets/{new_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["name"], "zz-new");
    let (_, after_update) = get_json(&app, &viewer, "/api/v1/assets?limit=500").await;
    let after_update_names = names_from(&after_update);
    assert!(after_update_names.contains(&"omega".to_owned()));
    assert!(!after_update_names.contains(&"alpha".to_owned()));
    let paged_after_update = collect_pages(&app, &viewer, 3, None).await;
    assert_eq!(
        paged_after_update
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        after_update_names
    );
}

#[tokio::test]
async fn default_limit_caps_at_fifty_and_utf8_names_paginate() {
    let app = app_with_clickhouse(unavailable_clickhouse()).await;
    let admin = login(&app, "admin1").await;
    let viewer = login(&app, "viewer1").await;
    for index in 1..=52 {
        create_asset(
            &app,
            &admin,
            serde_json::json!({
                "name": format!("资产-{index:02}"),
                "asset_type": "host",
                "description": format!("utf8 asset {index}")
            }),
        )
        .await;
    }

    let (status, default_body) = get_json(&app, &viewer, "/api/v1/assets").await;
    assert_eq!(status, StatusCode::OK);
    let default_items = default_body["items"].as_array().unwrap();
    assert_eq!(default_items.len(), 50);
    assert!(default_body["next_cursor"].as_str().is_some());

    let (_, all_body) = get_json(&app, &viewer, "/api/v1/assets?limit=500").await;
    let expected = names_from(&all_body);
    assert_eq!(expected.len(), 52);
    let paged = collect_pages(&app, &viewer, 10, None).await;
    let paged_names: Vec<String> = paged
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paged_names, expected);
    assert_eq!(
        paged_names
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        52
    );
    assert_eq!(paged_names.first().map(String::as_str), Some("资产-01"));
    assert_eq!(paged_names.last().map(String::as_str), Some("资产-52"));

    // UTF-8 search composes with pagination and keeps the ordering.
    let searched = collect_pages(&app, &viewer, 10, Some("资产-")).await;
    assert_eq!(
        searched
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        expected
    );
}

#[tokio::test]
async fn asset_profile_validates_params_auth_and_unreachable_clickhouse() {
    let app = app_with_clickhouse(unavailable_clickhouse()).await;
    let admin = login(&app, "admin1").await;
    let viewer = login(&app, "viewer1").await;

    let response = app
        .clone()
        .oneshot(get("/api/v1/assets/anything/profile"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"]["code"], "unauthorized");

    let (status, body) = get_json(&app, &viewer, "/api/v1/assets/missing/profile?days=7").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");

    let id = create_asset(
        &app,
        &admin,
        serde_json::json!({ "name": "profile-asset", "asset_type": "host" }),
    )
    .await;

    for (query, field) in [
        ("days=0", "days"),
        ("days=181", "days"),
        ("days=abc", "days"),
        ("days=", "days"),
        ("days=30&from=2026-12-14T00:00:00Z", "days"),
        ("from=2026-12-14T02:00:00Z&to=2026-12-14T01:00:00Z", "from"),
        ("from=2025-01-01T00:00:00Z&to=2026-12-14T00:00:00Z", "from"),
        ("from=bad", "from"),
        ("to=bad", "to"),
        ("from=1969-12-31T23:59:59Z", "from"),
        ("to=2100-01-01T00:00:01Z", "to"),
        ("to=1970-01-02T00:00:00Z", "from"),
    ] {
        let uri = format!("/api/v1/assets/{id}/profile?{query}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // Valid window on an existing asset reaches ClickHouse, which is
    // unreachable here, and maps to the fixed 503 envelope without details.
    let uri = format!("/api/v1/assets/{id}/profile?days=30");
    let (status, body) = get_json(&app, &viewer, &uri).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "unavailable");
    assert_eq!(body["error"]["message"], "clickhouse is unavailable");

    // The path id is bound as a parameter; injection attempts are a plain 404.
    let injection = percent_encode("x' OR '1'='1");
    let uri = format!("/api/v1/assets/{injection}/profile?days=7");
    let (status, body) = get_json(&app, &viewer, &uri).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "not_found");
}

fn ipv4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    dest_port: u16,
    event_type: &str,
    severity: u8,
    signature_id: u32,
    signature: &str,
    src_asset: &str,
    dst_asset: &str,
    asset_group: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        alert_id,
        flow_id: alert_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4_mapped(src[0], src[1], src[2], src[3]),
        src_port: 12345,
        dest_ip: ipv4_mapped(dst[0], dst[1], dst[2], dst[3]),
        dest_port,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id,
        signature: signature.to_owned(),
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
        asset_group: asset_group.to_owned(),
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

fn flow_row(ts: DateTime<Utc>, flow_id: u64, src: [u8; 16], dst: [u8; 16]) -> FlowRow {
    FlowRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: src,
        src_port: 12345,
        dest_ip: dst,
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        flow_state: "closed".to_owned(),
        bytes_toserver: 10,
        bytes_toclient: 20,
        packets_toserver: 1,
        packets_toclient: 2,
        flow_start: ts,
        flow_end: ts,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn dns_row(ts: DateTime<Utc>, flow_id: u64, src: [u8; 16], dst: [u8; 16], query: &str) -> DnsRow {
    DnsRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: src,
        src_port: 5353,
        dest_ip: dst,
        dest_port: 53,
        proto: "UDP".to_owned(),
        app_proto: "dns".to_owned(),
        tx_id: 1,
        query: query.to_owned(),
        query_type: "A".to_owned(),
        rcode: "NOERROR".to_owned(),
        answers: Vec::new(),
        authoritative: 0,
        rtt_ms: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn tls_row(ts: DateTime<Utc>, flow_id: u64, src: [u8; 16], dst: [u8; 16]) -> TlsRow {
    TlsRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: src,
        src_port: 40000,
        dest_ip: dst,
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "tls".to_owned(),
        sni: "example.test".to_owned(),
        tls_version: "TLS 1.3".to_owned(),
        ja3: String::new(),
        ja3s: String::new(),
        ja4: String::new(),
        fingerprint: String::new(),
        subject: String::new(),
        issuer: String::new(),
        not_before: ts,
        not_after: ts,
        subject_alt_names: Vec::new(),
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn http_row(ts: DateTime<Utc>, flow_id: u64, src: [u8; 16], dst: [u8; 16]) -> HttpRow {
    HttpRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: src,
        src_port: 40001,
        dest_ip: dst,
        dest_port: 80,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        hostname: "example.test".to_owned(),
        url: "/".to_owned(),
        uri: "/".to_owned(),
        method: "GET".to_owned(),
        user_agent: "test".to_owned(),
        status: 200,
        referrer: String::new(),
        http_version: "HTTP/1.1".to_owned(),
        request_body_len: 0,
        response_body_len: 0,
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

fn ts_secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn asset_profile_aggregates_match_clickhouse_and_alerts_filter() {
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
    for (sid, signature, label) in [
        (9001_i64, "sig one", "签名一"),
        (9003_i64, "sig three", "签名三"),
    ] {
        sqlx::query(
            "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
             VALUES (?, ?, ?, 'manual')",
        )
        .bind(sid)
        .bind(signature)
        .bind(label)
        .execute(sqlite.pool())
        .await
        .unwrap();
    }
    let labels = Arc::new(
        sentinel::labels::SignatureLabels::load(sqlite.pool())
            .await
            .unwrap(),
    );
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
        labels,
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let viewer = login(&app, "viewer1").await;

    for (id, name, group) in [
        ("a-web1", "web-1", "dmz"),
        ("a-web2", "web-2", "dmz"),
        ("a-db", "db-1", "data"),
    ] {
        sqlx::query(
            "INSERT INTO assets (id, name, asset_type, asset_group) VALUES (?, ?, 'host', ?)",
        )
        .bind(id)
        .bind(name)
        .bind(group)
        .execute(sqlite.pool())
        .await
        .unwrap();
    }
    for (id, asset_id, cidr) in [
        ("n-web1", "a-web1", "10.0.0.10/32"),
        ("n-web2", "a-web2", "10.0.0.11/32"),
        ("n-db", "a-db", "10.0.0.20/32"),
    ] {
        sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES (?, ?, ?)")
            .bind(id)
            .bind(asset_id)
            .bind(cidr)
            .execute(sqlite.pool())
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO assets (id, name, asset_type) VALUES ('a-plain', 'plain', 'host')")
        .execute(sqlite.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO assets (id, name, asset_type, asset_group) VALUES ('a-comma', 'web,db', 'host', 'dmz')")
        .execute(sqlite.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO assets (id, name, asset_type) VALUES ('a-many', 'many-nets', 'host')")
        .execute(sqlite.pool())
        .await
        .unwrap();
    for index in 0..65 {
        sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES (?, 'a-many', ?)")
            .bind(format!("n-many-{index}"))
            .bind(format!("10.2.{index}.0/24"))
            .execute(sqlite.pool())
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO assets (id, name, asset_type) VALUES ('a-bad', 'bad-net', 'host')")
        .execute(sqlite.pool())
        .await
        .unwrap();
    for (id, cidr) in [
        ("n-bad", "not-a-cidr"),
        ("n-v6", "2001:db8::/32"),
        ("n-v6-dup", "2001:db8::1/32"),
    ] {
        sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES (?, 'a-bad', ?)")
            .bind(id)
            .bind(cidr)
            .execute(sqlite.pool())
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO assets (id, name, asset_type) VALUES ('a-invalid', 'only-invalid', 'host')",
    )
    .execute(sqlite.pool())
    .await
    .unwrap();
    sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES ('n-invalid', 'a-invalid', 'bad-cidr')")
        .execute(sqlite.pool())
        .await
        .unwrap();

    let base = DateTime::from_timestamp((Utc::now().timestamp() / 300) * 300, 0).unwrap();
    let to = base;
    let from = base - ChronoDuration::hours(1);
    let alert_rows = vec![
        alert_row(
            from + ChronoDuration::minutes(5),
            1001,
            [10, 0, 0, 5],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            1,
            9001,
            "sig one",
            "",
            "web-1",
            "dmz",
        ),
        alert_row(
            from + ChronoDuration::minutes(10),
            1002,
            [10, 0, 0, 10],
            [10, 0, 0, 20],
            22,
            "brute_force",
            2,
            9002,
            "sig two",
            "web-1",
            "db-1",
            "data",
        ),
        alert_row(
            from + ChronoDuration::minutes(15),
            1003,
            [10, 0, 0, 10],
            [10, 0, 0, 10],
            443,
            "scan_probe",
            1,
            9001,
            "sig one",
            "web-1",
            "web-1",
            "dmz",
        ),
        alert_row(
            from + ChronoDuration::minutes(20),
            1004,
            [10, 0, 0, 10],
            [10, 0, 0, 99],
            8080,
            "anomalous_traffic",
            4,
            9003,
            "sig three",
            "web-1",
            "other",
            "other",
        ),
        alert_row(
            from + ChronoDuration::minutes(25),
            1005,
            [10, 0, 0, 20],
            [10, 0, 0, 20],
            443,
            "scan_probe",
            1,
            9004,
            "sig four",
            "db-1",
            "db-1",
            "data",
        ),
        // Same group as web-1 but another asset: must not leak into web-1.
        alert_row(
            from + ChronoDuration::minutes(30),
            1006,
            [10, 0, 0, 11],
            [10, 0, 0, 11],
            443,
            "scan_probe",
            1,
            9005,
            "sig five",
            "web-2",
            "web-2",
            "dmz",
        ),
        // Outside the requested window.
        alert_row(
            from - ChronoDuration::minutes(1),
            1007,
            [10, 0, 0, 10],
            [10, 0, 0, 20],
            22,
            "brute_force",
            2,
            9006,
            "sig six",
            "web-1",
            "db-1",
            "data",
        ),
        // Inside the asset network by IP but without asset enrichment: the
        // profile's alert scope is the exact asset name, not raw IP.
        alert_row(
            from + ChronoDuration::minutes(35),
            1008,
            [10, 0, 0, 10],
            [10, 0, 0, 99],
            8080,
            "scan_probe",
            1,
            9007,
            "sig seven",
            "",
            "",
            "",
        ),
        // Asset name containing a comma: `asset_name` must match it exactly.
        alert_row(
            from + ChronoDuration::minutes(40),
            1009,
            [10, 0, 0, 10],
            [10, 0, 0, 98],
            443,
            "scan_probe",
            1,
            9008,
            "comma sig",
            "web,db",
            "other",
            "other",
        ),
        // An alert whose asset is the prefix before the comma must not match.
        alert_row(
            from + ChronoDuration::minutes(41),
            1010,
            [10, 0, 0, 10],
            [10, 0, 0, 97],
            443,
            "scan_probe",
            1,
            9009,
            "prefix sig",
            "web",
            "other",
            "other",
        ),
    ];
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &alert_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let flow_rows = vec![
        flow_row(
            from + ChronoDuration::minutes(5),
            5001,
            ipv4_mapped(10, 0, 0, 10),
            ipv4_mapped(10, 0, 0, 5),
        ),
        flow_row(
            from + ChronoDuration::minutes(6),
            5002,
            ipv4_mapped(10, 0, 0, 5),
            ipv4_mapped(10, 0, 0, 10),
        ),
        flow_row(
            from + ChronoDuration::minutes(7),
            5003,
            ipv4_mapped(10, 0, 0, 10),
            ipv4_mapped(10, 0, 0, 10),
        ),
        flow_row(
            from + ChronoDuration::minutes(8),
            5004,
            ipv4_mapped(10, 0, 0, 20),
            ipv4_mapped(10, 0, 0, 5),
        ),
        // IPv6 source inside 2001:db8::/32 for the bad-net asset.
        flow_row(
            from + ChronoDuration::minutes(13),
            5005,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [
                0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
            ],
        ),
    ];
    {
        let mut insert = store.client().insert::<FlowRow>("flows").await.unwrap();
        for row in &flow_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    let dns_rows = vec![
        dns_row(
            from + ChronoDuration::minutes(9),
            6001,
            ipv4_mapped(10, 0, 0, 10),
            ipv4_mapped(10, 0, 0, 53),
            "example.test",
        ),
        dns_row(
            from + ChronoDuration::minutes(10),
            6002,
            ipv4_mapped(10, 0, 0, 20),
            ipv4_mapped(10, 0, 0, 53),
            "other.test",
        ),
    ];
    {
        let mut insert = store.client().insert::<DnsRow>("dns").await.unwrap();
        for row in &dns_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    let tls_rows = vec![tls_row(
        from + ChronoDuration::minutes(11),
        3001,
        ipv4_mapped(10, 0, 0, 5),
        ipv4_mapped(10, 0, 0, 10),
    )];
    {
        let mut insert = store.client().insert::<TlsRow>("tls").await.unwrap();
        for row in &tls_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }
    let http_rows = vec![http_row(
        from + ChronoDuration::minutes(12),
        4001,
        ipv4_mapped(10, 0, 0, 10),
        ipv4_mapped(10, 0, 0, 5),
    )];
    {
        let mut insert = store.client().insert::<HttpRow>("http").await.unwrap();
        for row in &http_rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    let uri = format!(
        "/api/v1/assets/web-1/profile?from={}&to={}",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, body) = get_json(&app, &viewer, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["asset"]["name"], "web-1");
    assert_eq!(body["asset"]["group"], "dmz");
    assert_eq!(body["asset"]["networks"][0]["cidr"], "10.0.0.10/32");
    assert_eq!(
        DateTime::parse_from_rfc3339(body["window"]["from"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc),
        from
    );
    assert_eq!(
        DateTime::parse_from_rfc3339(body["window"]["to"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc),
        to
    );
    assert_eq!(
        body["retention"],
        serde_json::json!({
            "alerts_days": 180,
            "flows_days": 14,
            "dns_days": 90,
            "tls_days": 90,
            "http_days": 90
        })
    );

    assert_eq!(body["alerts"]["total"], 4);
    assert_eq!(body["alerts"]["source_count"], 3);
    assert_eq!(body["alerts"]["destination_count"], 2);
    assert_eq!(
        body["alerts"]["by_severity"],
        serde_json::json!([
            { "severity": 1, "count": 2 },
            { "severity": 2, "count": 1 },
            { "severity": 4, "count": 1 }
        ])
    );
    assert_eq!(
        body["alerts"]["by_event_type"],
        serde_json::json!([
            { "event_type": "scan_probe", "count": 2 },
            { "event_type": "anomalous_traffic", "count": 1 },
            { "event_type": "brute_force", "count": 1 }
        ])
    );
    let signatures = body["alerts"]["top_signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 3);
    assert_eq!(signatures[0]["signature_id"], 9001);
    assert_eq!(signatures[0]["signature"], "sig one");
    assert_eq!(signatures[0]["signature_zh"], "签名一");
    assert_eq!(signatures[0]["count"], 2);
    assert_eq!(signatures[0]["severity"], 1);
    assert_eq!(signatures[1]["signature_id"], 9002);
    assert!(signatures[1]["signature_zh"].is_null());
    assert_eq!(signatures[1]["count"], 1);
    assert_eq!(signatures[2]["signature_id"], 9003);
    assert_eq!(signatures[2]["signature_zh"], "签名三");
    assert_eq!(signatures[2]["count"], 1);
    assert_eq!(
        body["alerts"]["top_ports"],
        serde_json::json!([
            { "dest_port": 443, "count": 2 },
            { "dest_port": 22, "count": 1 },
            { "dest_port": 8080, "count": 1 }
        ])
    );
    assert_eq!(
        body["alerts"]["top_targets"],
        serde_json::json!([
            { "dest_ip": "10.0.0.10", "count": 2 },
            { "dest_ip": "10.0.0.20", "count": 1 },
            { "dest_ip": "10.0.0.99", "count": 1 }
        ])
    );
    let recent_ids: Vec<String> = body["alerts"]["recent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recent_ids, vec!["1004", "1003", "1002", "1001"]);
    let newest = &body["alerts"]["recent"][0];
    assert_eq!(newest["signature"], "sig three");
    assert_eq!(newest["signature_zh"], "签名三");
    assert_eq!(newest["src_ip"], "10.0.0.10");
    assert_eq!(newest["dest_ip"], "10.0.0.99");
    assert_eq!(newest["dest_port"], 8080);
    assert_eq!(newest["event_type"], "anomalous_traffic");
    assert_eq!(newest["src_asset"], "web-1");
    assert_eq!(newest["dst_asset"], "other");
    assert_eq!(newest["asset_group"], "other");
    let recent_zh: Vec<Option<&str>> = body["alerts"]["recent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["signature_zh"].as_str())
        .collect();
    assert_eq!(
        recent_zh,
        vec![Some("签名三"), Some("签名一"), None, Some("签名一")]
    );

    assert_eq!(body["events"]["scope"], "asset_networks");
    assert_eq!(body["events"]["networks_used"], 1);
    assert_eq!(body["events"]["truncated"], false);
    assert_eq!(body["events"]["flows"]["total"], 3);
    assert_eq!(body["events"]["flows"]["as_source"], 2);
    assert_eq!(body["events"]["flows"]["as_destination"], 2);
    assert_eq!(body["events"]["dns"]["total"], 1);
    assert_eq!(body["events"]["dns"]["as_source"], 1);
    assert_eq!(body["events"]["dns"]["as_destination"], 0);
    assert_eq!(body["events"]["tls"]["total"], 1);
    assert_eq!(body["events"]["tls"]["as_source"], 0);
    assert_eq!(body["events"]["tls"]["as_destination"], 1);
    assert_eq!(body["events"]["http"]["total"], 1);
    assert_eq!(body["events"]["http"]["as_source"], 1);
    assert_eq!(body["events"]["http"]["as_destination"], 0);

    // The same asset filter on `/alerts` returns the same alert set/order.
    let alerts_uri = format!(
        "/api/v1/alerts?from={}&to={}&asset=web-1&limit=50",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, alerts_body) = get_json(&app, &viewer, &alerts_uri).await;
    assert_eq!(status, StatusCode::OK, "{alerts_body}");
    let listed_ids: Vec<String> = alerts_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed_ids, recent_ids);

    // `asset_name` single-value exact filter matches the same alerts.
    let exact_uri = format!(
        "/api/v1/alerts?from={}&to={}&asset_name=web-1&limit=50",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, exact_body) = get_json(&app, &viewer, &exact_uri).await;
    assert_eq!(status, StatusCode::OK, "{exact_body}");
    let exact_ids: Vec<String> = exact_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(exact_ids, recent_ids);

    // Comma-containing asset name: profile by id and `asset_name` agree and
    // do not split the name at the comma.
    let comma_profile_uri = format!(
        "/api/v1/assets/a-comma/profile?from={}&to={}",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, comma_profile) = get_json(&app, &viewer, &comma_profile_uri).await;
    assert_eq!(status, StatusCode::OK, "{comma_profile}");
    assert_eq!(comma_profile["asset"]["name"], "web,db");
    assert_eq!(comma_profile["alerts"]["total"], 1);
    let comma_recent: Vec<String> = comma_profile["alerts"]["recent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(comma_recent, vec!["1009"]);
    let comma_alerts_uri = format!(
        "/api/v1/alerts?from={}&to={}&asset_name=web%2Cdb&limit=50",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, comma_alerts) = get_json(&app, &viewer, &comma_alerts_uri).await;
    assert_eq!(status, StatusCode::OK, "{comma_alerts}");
    let comma_ids: Vec<String> = comma_alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["alert_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(comma_ids, comma_recent);

    // Profile lookup by asset id and a from-only window both work.
    let by_id_uri = format!(
        "/api/v1/assets/a-web1/profile?from={}&to={}",
        ts_secs(from),
        ts_secs(to)
    );
    let (status, by_id) = get_json(&app, &viewer, &by_id_uri).await;
    assert_eq!(status, StatusCode::OK, "{by_id}");
    assert_eq!(by_id["alerts"]["total"], 4);
    let from_only_uri = format!("/api/v1/assets/a-web1/profile?from={}", ts_secs(from));
    let (status, from_only) = get_json(&app, &viewer, &from_only_uri).await;
    assert_eq!(status, StatusCode::OK, "{from_only}");
    assert_eq!(from_only["alerts"]["total"], 4);
    let from_only_from =
        DateTime::parse_from_rfc3339(from_only["window"]["from"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
    assert_eq!(from_only_from, from);

    // A 1-day `days` window now also includes the row 1 minute before `from`.
    let (status, days_body) = get_json(&app, &viewer, "/api/v1/assets/web-1/profile?days=1").await;
    assert_eq!(status, StatusCode::OK, "{days_body}");
    assert_eq!(days_body["alerts"]["total"], 5);
    let days_from = DateTime::parse_from_rfc3339(days_body["window"]["from"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    let days_to = DateTime::parse_from_rfc3339(days_body["window"]["to"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(days_to - days_from, ChronoDuration::days(1));
    let (status, max_days) = get_json(&app, &viewer, "/api/v1/assets/web-1/profile?days=180").await;
    assert_eq!(status, StatusCode::OK, "{max_days}");
    let max_from = DateTime::parse_from_rfc3339(max_days["window"]["from"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    let max_to = DateTime::parse_from_rfc3339(max_days["window"]["to"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(max_to - max_from, ChronoDuration::days(180));

    // An asset without networks skips event-table correlation honestly.
    let (status, plain_body) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/assets/plain/profile?from={}&to={}",
            ts_secs(from),
            ts_secs(to)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{plain_body}");
    assert_eq!(plain_body["alerts"]["total"], 0);
    assert_eq!(plain_body["events"]["scope"], "no_asset_networks");
    assert_eq!(plain_body["events"]["networks_used"], 0);
    assert_eq!(plain_body["events"]["flows"]["total"], 0);
    assert_eq!(plain_body["events"]["dns"]["total"], 0);
    assert_eq!(plain_body["events"]["tls"]["total"], 0);
    assert_eq!(plain_body["events"]["http"]["total"], 0);

    // More than 64 networks truncates deterministically.
    let (status, many_body) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/assets/many-nets/profile?from={}&to={}",
            ts_secs(from),
            ts_secs(to)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{many_body}");
    assert_eq!(many_body["events"]["scope"], "asset_networks_truncated");
    assert_eq!(many_body["events"]["networks_used"], 64);
    assert_eq!(many_body["events"]["truncated"], true);

    // Invalid CIDR skipped, duplicate IPv6 network deduped, IPv6 flow counted.
    let (status, bad_body) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/assets/bad-net/profile?from={}&to={}",
            ts_secs(from),
            ts_secs(to)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bad_body}");
    assert_eq!(bad_body["events"]["scope"], "asset_networks");
    assert_eq!(bad_body["events"]["networks_used"], 1);
    assert_eq!(bad_body["events"]["flows"]["total"], 1);
    assert_eq!(bad_body["events"]["flows"]["as_source"], 1);
    // The destination 2001:db8:abcd::5 also falls inside 2001:db8::/32.
    assert_eq!(bad_body["events"]["flows"]["as_destination"], 1);

    // Only invalid CIDRs: distinct from a missing network list.
    let (status, invalid_body) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/assets/only-invalid/profile?from={}&to={}",
            ts_secs(from),
            ts_secs(to)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{invalid_body}");
    assert_eq!(invalid_body["events"]["scope"], "no_valid_asset_networks");
    assert_eq!(invalid_body["events"]["networks_used"], 0);
    assert_eq!(invalid_body["events"]["flows"]["total"], 0);
}
