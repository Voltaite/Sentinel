//! Payload endpoint, detail flow summary, structured timeline and AI payload
//! context tests.
//!
//! The non-ignored tests need SQLite only and validate parameters/auth before
//! reaching ClickHouse. The live test uses an isolated ClickHouse database
//! (dropped by `TestDatabaseGuard`) and never writes to production `sentinel`.

use std::sync::Arc;
use std::time::Instant;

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

async fn test_state(clickhouse: &ClickHouseConfig, sqlite: SqliteStore) -> AppState {
    let mut config = config();
    config.storage.clickhouse = clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(
            ClickHouseStore::connect(clickhouse)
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
    }
}

async fn login(app: &Router, user: &str) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": user, "password": PASSWORD }).to_string(),
        ))
        .unwrap();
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

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 8 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn user_id(store: &SqliteStore, username: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn alert_row(
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    signature: &str,
    raw: &str,
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: "sensor-a".to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip: ipv4(10, 0, 0, 1),
        src_port: 12345,
        dest_ip: ipv4(10, 0, 0, 2),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id: 9001,
        signature: signature.to_owned(),
        category: "Web Application Attack".to_owned(),
        severity: 1,
        action: "allowed".to_owned(),
        event_type: "network_attack".to_owned(),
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

#[tokio::test]
async fn payload_endpoint_validates_before_clickhouse_and_requires_auth() {
    let unreachable = ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_payload_unused".to_owned(),
        ..ClickHouseConfig::default()
    };
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    for (name, role) in [("viewer1", Role::Viewer), ("analyst1", Role::Analyst)] {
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
    let app = router(test_state(&unreachable, sqlite).await);
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    // Unauthenticated callers get 401.
    let response = app
        .clone()
        .oneshot(get("/api/v1/alerts/42/payload"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Bad parameters fail before any ClickHouse query for every read role.
    for (uri, field) in [
        ("/api/v1/alerts/not-a-number/payload", "alert_id"),
        (
            "/api/v1/alerts/42/payload?from=2026-12-16T02:00:00Z&to=2026-12-16T01:00:00Z",
            "from",
        ),
        ("/api/v1/alerts/42/payload?from=bad", "from"),
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // Read roles reach the ClickHouse lookup (503 with an unreachable server).
    for cookie in [&viewer, &analyst] {
        let response = app
            .clone()
            .oneshot(with_cookie(get("/api/v1/alerts/42/payload"), cookie))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn alert_payload_flow_summary_timeline_and_ai_context_end_to_end() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_payload_it_{}_{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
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
    let viewer_id = user_id(&sqlite, "viewer1").await;
    let state = test_state(&clickhouse, sqlite.clone()).await;
    let app = router(state.clone());
    let viewer = login(&app, "viewer1").await;

    let ts = DateTime::from_timestamp(Utc::now().timestamp() - 600, 0).unwrap();
    let suricata_start = ts.format("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string();
    let rfc_ts = ts.to_rfc3339_opts(SecondsFormat::Micros, true);

    let payload_b64 = "R0VUIC94P3Rva2VuPXNlY3JldCBIVFRQLzEuMQ0K";
    let printable = "GET /x?token=secret HTTP/1.1\r\nAuthorization: Bearer hdr\r\n\r\n";
    let raw_3001 = serde_json::json!({
        "event_type": "alert",
        "direction": "to_server",
        "payload": payload_b64,
        "payload_length": 33,
        "payload_printable": printable,
        "flow": {
            "pkts_toserver": 6,
            "pkts_toclient": 4,
            "bytes_toserver": 600,
            "bytes_toclient": 400,
            "start": suricata_start,
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "src_port": 12345,
            "dest_port": 443
        }
    })
    .to_string();
    let long_printable = format!("GET /?token=secret&x={}", "中".repeat(2000));
    let raw_3005 = serde_json::json!({
        "event_type": "alert",
        "payload": "eA==",
        "payload_length": 6000,
        "payload_printable": long_printable,
    })
    .to_string();
    let related_printable = format!(
        "POST /upload?token=related-secret HTTP/1.1\r\nAuthorization: Bearer related-header\r\n\r\n{}",
        "中".repeat(600)
    );
    let raw_3006 = serde_json::json!({
        "event_type": "alert",
        "payload": "eA==",
        "payload_length": 1900,
        "payload_printable": related_printable,
    })
    .to_string();

    let mut rows = vec![
        alert_row(ts, 3001, 7001, "ET TEST sig", &raw_3001),
        alert_row(
            ts,
            3002,
            7002,
            "ET TEST sig 2",
            r#"{"event_type":"alert","alert":{"signature":"legacy no payload"}}"#,
        ),
        alert_row(
            ts,
            3003,
            7003,
            "ET TEST sig 3",
            r#"{"event_type":"alert","alert":{"signature":"old"}}"#,
        ),
        alert_row(
            ts,
            3004,
            0,
            "behavior alert",
            r#"{"event_type":"behavior","behavior":{"model":"beacon"}}"#,
        ),
        alert_row(ts, 3005, 7005, "ET TEST long", &raw_3005),
        alert_row(ts, 3006, 7006, "ET TEST related", &raw_3006),
        alert_row(
            ts,
            3007,
            7007,
            "ET TEST big response",
            r#"{"event_type":"alert"}"#,
        ),
    ];
    rows[0].pcap_ref = "cap-3001.pcap.zst".to_owned();
    rows[1].category = "test".to_owned();
    rows[1].severity = 2;
    rows[1].action = "blocked".to_owned();
    rows[3].rule_source = "behavior".to_owned();
    rows[3].event_type = "other".to_owned();
    rows[3].proto = "ip".to_owned();
    rows[3].app_proto = String::new();
    // Keep other rows out of 3001's related groups; 3006 relates to 3001 by
    // same src/dst address without sharing the full five-tuple.
    rows[1].src_port = 1111;
    rows[1].dest_port = 2222;
    rows[1].src_ip = ipv4(10, 0, 0, 11);
    rows[1].dest_ip = ipv4(10, 0, 0, 12);
    rows[2].src_port = 1112;
    rows[2].dest_port = 2223;
    rows[2].src_ip = ipv4(10, 0, 0, 13);
    rows[2].dest_ip = ipv4(10, 0, 0, 14);
    rows[3].src_port = 0;
    rows[3].dest_port = 0;
    rows[3].src_ip = ipv4(10, 0, 0, 15);
    rows[3].dest_ip = ipv4(10, 0, 0, 16);
    rows[4].src_port = 1115;
    rows[4].dest_port = 2226;
    rows[4].src_ip = ipv4(10, 0, 0, 17);
    rows[4].dest_ip = ipv4(10, 0, 0, 18);
    rows[5].dest_port = 8443;
    rows[6].src_port = 1121;
    rows[6].dest_port = 2227;
    rows[6].src_ip = ipv4(10, 0, 0, 21);
    rows[6].dest_ip = ipv4(10, 0, 0, 22);
    {
        let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
        for row in &rows {
            insert.write(row).await.unwrap();
        }
        insert.end().await.unwrap();
    }

    // Persisted response excerpt for 3001: the payload endpoint returns it
    // sanitized again and the other alerts report has_response=false.
    store
        .client()
        .query(
            "INSERT INTO alert_responses \
             (ts, sensor_id, alert_id, flow_id, http_status, content_type, \
              response_length, excerpt, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 3001, 7001, \
                     200, 'text/plain', 42, ?, 0)",
        )
        .bind(ts.timestamp_micros())
        .bind("HTTP/1.1 200 OK\r\nAuthorization: Bearer hdr\r\n\r\npassword=topsecret")
        .execute()
        .await
        .unwrap();

    // Persisted host-compromise judgement for 3001: the AI context includes
    // its evidence metadata and sanitized snippet but never the raw secret.
    store
        .client()
        .query(
            "INSERT INTO compromised_alerts \
             (ts, sensor_id, alert_id, flow_id, flow_state, src_asset, dst_asset, \
              evidence, evidence_snippet) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 3001, 7001, \
                     'closed', 'asset-a', '', 'id_root,response,-', ?)",
        )
        .bind(ts.timestamp_micros())
        .bind("uid=0(root)\nAuthorization: Bearer compsecret")
        .execute()
        .await
        .unwrap();

    // Alert 3007 has a response excerpt larger than the 8 KiB AI context cap,
    // proving the context truncates and flags `context_truncated=true`.
    let big_response_excerpt = format!(
        "HTTP/1.1 200 OK\r\nAuthorization: Bearer bigrespsecret\r\n\r\n{}",
        "中".repeat(3000)
    );
    assert!(big_response_excerpt.len() > 8192);
    store
        .client()
        .query(
            "INSERT INTO alert_responses \
             (ts, sensor_id, alert_id, flow_id, http_status, content_type, \
              response_length, excerpt, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 3007, 7007, \
                     200, 'text/plain', ?, ?, 1)",
        )
        .bind(ts.timestamp_micros())
        .bind(big_response_excerpt.len() as u32)
        .bind(&big_response_excerpt)
        .execute()
        .await
        .unwrap();

    // Related alert 3006 has its own bounded evidence (different flow).
    let related_response_excerpt = format!(
        "Authorization: Bearer related-response-secret\r\npassword=relatedpass\r\n{}",
        "中".repeat(600)
    );
    store
        .client()
        .query(
            "INSERT INTO alert_responses \
             (ts, sensor_id, alert_id, flow_id, http_status, content_type, \
              response_length, excerpt, truncated) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 3006, 7006, \
                     200, 'text/plain', 555, ?, 1)",
        )
        .bind(ts.timestamp_micros())
        .bind(related_response_excerpt)
        .execute()
        .await
        .unwrap();
    store
        .client()
        .query(
            "INSERT INTO compromised_alerts \
             (ts, sensor_id, alert_id, flow_id, flow_state, src_asset, dst_asset, \
              evidence, evidence_snippet) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 3006, 7006, \
                     'closed', '', '', 'id_root,response,-', ?)",
        )
        .bind(ts.timestamp_micros())
        .bind("uid=0(root)\nAuthorization: Bearer related-comp-secret")
        .execute()
        .await
        .unwrap();

    // Flows table rows:
    // - 7001 has different counters than alerts.raw so the detail endpoint can
    //   prove `alert_flow` wins; the timeline reads the flows table row.
    // - 7002 has no raw flow object, so the detail falls back to `flow_record`.
    store
        .client()
        .query(
            "INSERT INTO flows \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, flow_state, bytes_toserver, bytes_toclient, \
              packets_toserver, packets_toclient, flow_start, flow_end, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 7001, '1:test', \
                     toIPv6('::ffff:10.0.0.1'), 12345, toIPv6('::ffff:10.0.0.2'), 443, \
                     'TCP', 'http', 'closed', 9000, 8000, 90, 80, \
                     fromUnixTimestamp64Micro(?, 'UTC'), fromUnixTimestamp64Micro(?, 'UTC'), \
                     'flow-7001.pcap.zst', '{}')",
        )
        .bind(ts.timestamp_micros())
        .bind((ts - ChronoDuration::minutes(1)).timestamp_micros())
        .bind((ts + ChronoDuration::seconds(5)).timestamp_micros())
        .execute()
        .await
        .unwrap();
    store
        .client()
        .query(
            "INSERT INTO flows \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, flow_state, bytes_toserver, bytes_toclient, \
              packets_toserver, packets_toclient, flow_start, flow_end, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 7002, '1:test', \
                     toIPv6('::ffff:10.0.0.11'), 1111, toIPv6('::ffff:10.0.0.12'), 2222, \
                     'TCP', 'http', 'closed', 1200, 800, 10, 8, \
                     fromUnixTimestamp64Micro(?, 'UTC'), fromUnixTimestamp64Micro(?, 'UTC'), \
                     'flow-7002.pcap.zst', '{}')",
        )
        .bind((ts + ChronoDuration::seconds(1)).timestamp_micros())
        .bind((ts - ChronoDuration::seconds(5)).timestamp_micros())
        .bind((ts + ChronoDuration::seconds(10)).timestamp_micros())
        .execute()
        .await
        .unwrap();

    // Structured timeline events for flow 7001.
    store
        .client()
        .query(
            "INSERT INTO dns \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, tx_id, query, query_type, rcode, answers, authoritative, \
              rtt_ms, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 7001, '1:test', \
                     toIPv6('::ffff:10.0.0.1'), 12345, toIPv6('::ffff:10.0.0.2'), 53, \
                     'UDP', 'dns', 7, 'evil.example', 'A', 'NOERROR', \
                     ['192.0.2.1', '192.0.2.2'], 0, 12, 'dns-7001.pcap.zst', '{}')",
        )
        .bind((ts + ChronoDuration::seconds(20)).timestamp_micros())
        .execute()
        .await
        .unwrap();
    store
        .client()
        .query(
            "INSERT INTO http \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, hostname, url, uri, method, user_agent, status, referrer, \
              http_version, request_body_len, response_body_len, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 7001, '1:test', \
                     toIPv6('::ffff:10.0.0.1'), 12345, toIPv6('::ffff:10.0.0.2'), 443, \
                     'TCP', 'http', 'example.com', '/login', ?, 'POST', 'agent', 200, '', \
                     'HTTP/1.1', 10, 20, 'http-7001.pcap.zst', '{}')",
        )
        .bind((ts + ChronoDuration::seconds(30)).timestamp_micros())
        .bind("/login?token=tl-secret&design=keep#access_token=tl-frag")
        .execute()
        .await
        .unwrap();
    store
        .client()
        .query(
            "INSERT INTO tls \
             (ts, sensor_id, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, \
              proto, app_proto, sni, tls_version, ja3, ja3s, ja4, fingerprint, subject, issuer, \
              not_before, not_after, subject_alt_names, pcap_ref, raw) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-a', 7001, '1:test', \
                     toIPv6('::ffff:10.0.0.1'), 12345, toIPv6('::ffff:10.0.0.2'), 443, \
                     'TCP', 'tls', 'tls.example', 'TLSv1.3', 'ja3-hash', '', 'ja4-hash', '', \
                     '', '', fromUnixTimestamp64Micro(?, 'UTC'), \
                     fromUnixTimestamp64Micro(?, 'UTC'), [], 'tls-7001.pcap.zst', '{}')",
        )
        .bind((ts + ChronoDuration::seconds(40)).timestamp_micros())
        .bind(ts.timestamp_micros())
        .bind(ts.timestamp_micros())
        .execute()
        .await
        .unwrap();

    // 1. Payload endpoint: present, absent, legacy, behavior and audit.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/3001/payload?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["alert_id"], "3001");
    assert_eq!(body["has_payload"], true);
    assert_eq!(body["payload"], payload_b64);
    assert_eq!(body["payload_length"], 33);
    let printable_body = body["payload_printable"].as_str().unwrap();
    assert_eq!(
        printable_body,
        "GET /x?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n"
    );
    assert!(!printable_body.contains("]]"), "{printable_body}");
    assert!(!printable_body.contains("secret"));
    assert!(!printable_body.contains("hdr"));
    assert_eq!(body["has_response"], true, "{body}");
    assert_eq!(body["response_status"], 200, "{body}");
    assert_eq!(body["response_content_type"], "text/plain", "{body}");
    assert_eq!(body["response_length"], 42, "{body}");
    assert_eq!(body["response_truncated"], false, "{body}");
    let response_printable = body["response_printable"].as_str().unwrap();
    assert!(
        response_printable.contains("Authorization: [REDACTED]"),
        "{response_printable}"
    );
    assert!(
        response_printable.contains("password=[REDACTED]"),
        "{response_printable}"
    );
    assert!(!response_printable.contains("hdr"));
    assert!(!response_printable.contains("topsecret"));
    assert!(!response_printable.contains("]]"), "{response_printable}");

    for (alert_id, has_payload) in [(3002u64, false), (3003, false), (3004, false), (3005, true)] {
        let response = app
            .clone()
            .oneshot(with_cookie(
                get(&format!(
                    "/api/v1/alerts/{alert_id}/payload?sensor_id=sensor-a"
                )),
                &viewer,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{alert_id}");
        let body = body_json(response).await;
        assert_eq!(body["alert_id"], alert_id.to_string());
        assert_eq!(body["has_payload"], has_payload, "{alert_id}: {body}");
        assert_eq!(body["has_response"], false, "{alert_id}: {body}");
        assert_eq!(body["response_truncated"], false, "{alert_id}: {body}");
        assert!(body["response_status"].is_null(), "{alert_id}: {body}");
        assert!(body["response_printable"].is_null(), "{alert_id}: {body}");
        if !has_payload {
            assert!(body.get("payload_printable").is_none(), "{body}");
            assert!(body.get("payload").is_none(), "{body}");
            assert!(body.get("payload_length").is_none(), "{body}");
        }
    }

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/999999/payload?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let audits: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT actor_id, object_id FROM audit_log \
         WHERE action = 'alert.payload' ORDER BY object_id",
    )
    .fetch_all(sqlite.pool())
    .await
    .unwrap();
    assert_eq!(
        audits,
        vec![
            (Some(viewer_id.clone()), Some("3001".to_owned())),
            (Some(viewer_id.clone()), Some("3002".to_owned())),
            (Some(viewer_id.clone()), Some("3003".to_owned())),
            (Some(viewer_id.clone()), Some("3004".to_owned())),
            (Some(viewer_id.clone()), Some("3005".to_owned())),
        ]
    );

    // 2. Detail flow_summary: raw alert flow wins over the flows row; the
    //    flows row is used when raw has no flow object; no data omits the key.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/3001?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let detail = body_json(response).await;
    let summary = &detail["flow_summary"];
    assert_eq!(summary["source"], "alert_flow", "{detail}");
    assert_eq!(summary["bytes_toserver"], 600);
    assert_eq!(summary["bytes_toclient"], 400);
    assert_eq!(summary["packets_toserver"], 6);
    assert_eq!(summary["packets_toclient"], 4);
    assert_eq!(summary["flow_start"], rfc_ts, "{summary}");
    assert_eq!(summary["src_ip"], "10.0.0.1");
    assert_eq!(summary["dest_ip"], "10.0.0.2");
    assert!(summary.get("flow_state").is_none(), "{summary}");
    assert!(summary.get("flow_end").is_none(), "{summary}");

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/3002?sensor_id=sensor-a"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let detail = body_json(response).await;
    let summary = &detail["flow_summary"];
    assert_eq!(summary["source"], "flow_record", "{detail}");
    assert_eq!(summary["bytes_toserver"], 1200);
    assert_eq!(summary["bytes_toclient"], 800);
    assert_eq!(summary["packets_toserver"], 10);
    assert_eq!(summary["packets_toclient"], 8);
    assert_eq!(summary["flow_state"], "closed");
    assert_eq!(
        summary["flow_start"],
        (ts - ChronoDuration::seconds(5)).to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    assert_eq!(
        summary["flow_end"],
        (ts + ChronoDuration::seconds(10)).to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    assert_eq!(summary["src_ip"], "10.0.0.11");
    assert_eq!(summary["dest_ip"], "10.0.0.12");

    for alert_id in [3003u64, 3004] {
        let response = app
            .clone()
            .oneshot(with_cookie(
                get(&format!("/api/v1/alerts/{alert_id}?sensor_id=sensor-a")),
                &viewer,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let detail = body_json(response).await;
        assert!(detail.get("flow_summary").is_none(), "{alert_id}: {detail}");
    }

    let from = secs(ts - ChronoDuration::minutes(2));
    let to = secs(ts + ChronoDuration::minutes(2));
    let response = app
        .clone()
        .oneshot(with_cookie(
            get(&format!(
                "/api/v1/alerts?from={from}&to={to}&sensor_id=sensor-a"
            )),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let list = body_json(response).await;
    for item in list["items"].as_array().unwrap() {
        assert!(item.get("flow_summary").is_none(), "{item}");
    }

    // 3. Structured timeline for flow 7001.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/3001/timeline?sensor_id=sensor-a&window_seconds=3600"),
            &viewer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let timeline = body_json(response).await;
    assert_eq!(timeline["truncated"], false, "{timeline}");
    let items = timeline["items"].as_array().unwrap();
    let by_kind = |kind: &str| {
        items
            .iter()
            .find(|entry| entry["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind}: {timeline}"))
    };
    let alert_entry = by_kind("alert");
    assert_eq!(alert_entry["alert_id"], "3001");
    assert_eq!(alert_entry["severity"], 1);
    assert_eq!(alert_entry["signature"], "ET TEST sig");
    assert_eq!(alert_entry["category"], "Web Application Attack");
    assert_eq!(alert_entry["action"], "allowed");
    assert_eq!(alert_entry["proto"], "TCP");
    assert_eq!(alert_entry["app_proto"], "http");
    assert_eq!(alert_entry["pcap_ref"], "cap-3001.pcap.zst");
    assert!(alert_entry["signature_zh"].is_null(), "{alert_entry}");

    let flow_entry = by_kind("flow");
    assert_eq!(flow_entry["flow_state"], "closed");
    assert_eq!(flow_entry["bytes_toserver"], 9000);
    assert_eq!(flow_entry["bytes_toclient"], 8000);
    assert_eq!(flow_entry["packets_toserver"], 90);
    assert_eq!(flow_entry["packets_toclient"], 80);
    assert_eq!(
        flow_entry["flow_start"],
        (ts - ChronoDuration::minutes(1)).to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    assert_eq!(
        flow_entry["flow_end"],
        (ts + ChronoDuration::seconds(5)).to_rfc3339_opts(SecondsFormat::Micros, true)
    );
    assert_eq!(flow_entry["pcap_ref"], "flow-7001.pcap.zst");

    let dns_entry = by_kind("dns");
    assert_eq!(dns_entry["query"], "evil.example");
    assert_eq!(dns_entry["query_type"], "A");
    assert_eq!(dns_entry["rcode"], "NOERROR");
    assert_eq!(
        dns_entry["answers"],
        serde_json::json!(["192.0.2.1", "192.0.2.2"])
    );
    assert_eq!(dns_entry["pcap_ref"], "dns-7001.pcap.zst");

    let http_entry = by_kind("http");
    assert_eq!(http_entry["method"], "POST");
    assert_eq!(http_entry["hostname"], "example.com");
    assert_eq!(
        http_entry["uri"], "/login?token=[REDACTED]&design=keep#access_token=[REDACTED]",
        "{http_entry}"
    );
    assert_eq!(http_entry["status"], 200);
    assert_eq!(http_entry["request_body_len"], 10);
    assert_eq!(http_entry["response_body_len"], 20);
    assert_eq!(http_entry["pcap_ref"], "http-7001.pcap.zst");
    assert!(!timeline.to_string().contains("tl-secret"));
    assert!(!timeline.to_string().contains("tl-frag"));

    let tls_entry = by_kind("tls");
    assert_eq!(tls_entry["sni"], "tls.example");
    assert_eq!(tls_entry["tls_version"], "TLSv1.3");
    assert_eq!(tls_entry["ja3"], "ja3-hash");
    assert_eq!(tls_entry["ja4"], "ja4-hash");
    assert_eq!(tls_entry["pcap_ref"], "tls-7001.pcap.zst");

    // 4. AI context carries sanitized/truncated payload_printable only when
    //    the alert has one.
    let context_json =
        sentinel::ai::context::build_context_json(&state, 3001, Some("sensor-a"), None, None)
            .await
            .unwrap();
    let context: serde_json::Value = serde_json::from_str(&context_json).unwrap();
    let context_payload = context["payload"]["payload_printable"].as_str().unwrap();
    assert_eq!(
        context_payload,
        "GET /x?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n"
    );
    assert!(!context_payload.contains("]]"), "{context_payload}");
    assert!(!context_payload.contains("secret"));
    assert!(!context_payload.contains("hdr"));
    assert_eq!(context["payload"]["truncated"], false);
    let context_response = &context["response"];
    assert_eq!(context_response["http_status"], 200, "{context_response}");
    assert_eq!(
        context_response["content_type"], "text/plain",
        "{context_response}"
    );
    assert_eq!(
        context_response["response_length"], 42,
        "{context_response}"
    );
    assert_eq!(
        context_response["db_truncated"], false,
        "{context_response}"
    );
    assert_eq!(
        context_response["context_truncated"], false,
        "{context_response}"
    );
    let response_excerpt = context_response["excerpt"].as_str().unwrap();
    assert!(
        response_excerpt.contains("Authorization: [REDACTED]"),
        "{response_excerpt}"
    );
    assert!(
        response_excerpt.contains("password=[REDACTED]"),
        "{response_excerpt}"
    );
    assert!(!response_excerpt.contains("hdr"), "{response_excerpt}");
    assert!(
        !response_excerpt.contains("topsecret"),
        "{response_excerpt}"
    );
    let compromise = &context["compromise"];
    assert_eq!(compromise["host_compromised"], true, "{compromise}");
    assert_eq!(compromise["evidence"], "id_root,response,-", "{compromise}");
    let snippet = compromise["evidence_snippet"].as_str().unwrap();
    assert!(snippet.contains("Authorization: [REDACTED]"), "{snippet}");
    assert!(!snippet.contains("compsecret"), "{snippet}");
    assert_eq!(
        compromise["evidence_snippet_truncated"], false,
        "{compromise}"
    );
    let primary_context_json = context_json.clone();
    assert!(
        !primary_context_json.contains("\"3001\""),
        "main alert id must not appear in the AI context: {primary_context_json}"
    );
    let related_alerts = &context["related_alerts"];
    assert_eq!(related_alerts["total"], 1, "{related_alerts}");
    assert_eq!(related_alerts["truncated"], false, "{related_alerts}");
    let related = &related_alerts["alerts"][0];
    assert_eq!(related["alert_id"], "3006", "{related}");
    assert!(related.get("sensor_id").is_none(), "{related}");
    assert_eq!(
        related["relations"],
        serde_json::json!(["same_src", "same_dst"]),
        "{related}"
    );
    assert_eq!(related["host_compromised"], true, "{related}");
    let related_payload = &related["payload"];
    assert_eq!(related_payload["truncated"], true, "{related_payload}");
    assert!(
        related_payload["payload_printable"].as_str().unwrap().len()
            <= sentinel::ai::context::MAX_RELATED_PAYLOAD_BYTES
    );
    let related_response = &related["response"];
    assert_eq!(related_response["db_truncated"], true, "{related_response}");
    assert_eq!(
        related_response["context_truncated"], true,
        "{related_response}"
    );
    assert!(
        related_response["excerpt"].as_str().unwrap().len()
            <= sentinel::ai::context::MAX_RELATED_RESPONSE_BYTES
    );
    let related_compromise = &related["compromise"];
    assert_eq!(
        related_compromise["host_compromised"], true,
        "{related_compromise}"
    );
    let related_json = related.to_string();
    assert!(!related_json.contains("related-secret"), "{related_json}");
    assert!(!related_json.contains("related-header"), "{related_json}");
    assert!(
        !related_json.contains("related-response-secret"),
        "{related_json}"
    );
    assert!(!related_json.contains("relatedpass"), "{related_json}");
    assert!(
        !related_json.contains("related-comp-secret"),
        "{related_json}"
    );
    assert!(related_json.contains("[REDACTED]"), "{related_json}");

    let timeline = &context["timeline"];
    assert_eq!(timeline["window_seconds"], 3600, "{timeline}");
    assert_eq!(timeline["truncated"], false, "{timeline}");
    // The main alert's own alert row is excluded from AI timeline counts and
    // events; only the flow/DNS/TLS/HTTP rows remain.
    assert_eq!(timeline["counts"]["alerts"], 0, "{timeline}");
    assert_eq!(timeline["counts"]["flows"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["dns"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["tls"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["http"], 1, "{timeline}");
    assert_eq!(
        timeline["events"].as_array().unwrap().len(),
        4,
        "{timeline}"
    );
    assert!(
        timeline["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["kind"] != "alert"),
        "{timeline}"
    );

    let context_json =
        sentinel::ai::context::build_context_json(&state, 3005, Some("sensor-a"), None, None)
            .await
            .unwrap();
    let context: serde_json::Value = serde_json::from_str(&context_json).unwrap();
    assert_eq!(context["payload"]["truncated"], true, "{context}");
    let context_payload = context["payload"]["payload_printable"].as_str().unwrap();
    let prefix = "GET /?token=[REDACTED]&x=";
    let chars = (sentinel::ai::context::MAX_PAYLOAD_BYTES - prefix.len()) / 3;
    assert_eq!(
        context_payload,
        format!("{prefix}{}", "中".repeat(chars)),
        "{context_payload}"
    );
    assert_eq!(context_payload.len(), prefix.len() + chars * 3);
    assert!(context_payload.len() <= sentinel::ai::context::MAX_PAYLOAD_BYTES);
    assert!(!context_payload.contains("]]"), "{context_payload}");
    assert!(!context_payload.contains("secret"));

    // Alert 3007: persisted excerpt > 8 KiB is sanitized and cut to the
    // 8 KiB AI response limit, with `context_truncated=true`.
    let context_json =
        sentinel::ai::context::build_context_json(&state, 3007, Some("sensor-a"), None, None)
            .await
            .unwrap();
    let context: serde_json::Value = serde_json::from_str(&context_json).unwrap();
    let response = &context["response"];
    assert_eq!(response["context_truncated"], true, "{response}");
    assert_eq!(response["db_truncated"], true, "{response}");
    let excerpt = response["excerpt"].as_str().unwrap();
    assert!(
        excerpt.len() <= sentinel::ai::context::MAX_RESPONSE_BYTES,
        "len={}",
        excerpt.len()
    );
    assert!(excerpt.len() > sentinel::ai::context::MAX_RESPONSE_BYTES - 3);
    assert!(!excerpt.contains("bigrespsecret"), "{excerpt}");
    assert!(excerpt.contains("Authorization: [REDACTED]"), "{excerpt}");

    for (alert_id, rule_source_behavior) in [(3002u64, false), (3004, true)] {
        let context_json = sentinel::ai::context::build_context_json(
            &state,
            alert_id,
            Some("sensor-a"),
            None,
            None,
        )
        .await
        .unwrap();
        let context: serde_json::Value = serde_json::from_str(&context_json).unwrap();
        assert!(
            context.get("payload").is_none(),
            "alert {alert_id} (behavior={rule_source_behavior}) must omit payload: {context}"
        );
        assert!(
            context.get("response").is_none(),
            "alert {alert_id} (behavior={rule_source_behavior}) must omit response: {context}"
        );
        assert!(
            context.get("compromise").is_none(),
            "alert {alert_id} (behavior={rule_source_behavior}) must omit compromise: {context}"
        );
    }
}
