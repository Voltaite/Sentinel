//! Protocol anomaly (`event_type: anomaly`) end-to-end contract tests.
//!
//! The non-ignored tests parse the Suricata 8 and legacy fixtures and check
//! the mapped `alerts` row contract, signature labels and event-type parsing.
//! The ignored test uses its own throwaway ClickHouse database
//! (`sentinel_anomaly_it_*`, dropped by [`support::TestDatabaseGuard`]) and
//! never touches the production `sentinel` database.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE=1 cargo test -p sentinel --test protocol_anomaly -- --ignored
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::ingest::{self, AlertRow, TableRow};
use sentinel::labels::SignatureLabels;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use sentinel_eve::{Event, EventType, EventTypeMap, classify};
use tower::ServiceExt;

mod support;

const PASSWORD: &str = "correct horse battery staple";
const SENSOR: &str = "sensor-anomaly-it";

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/eve")
        .join(name)
}

fn fixture_lines(name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture_path(name))
        .unwrap_or_else(|error| panic!("read {name}: {error}"))
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

fn map_row(event: &Event) -> AlertRow {
    let Some(TableRow::Alert(row)) = ingest::map_event(
        event,
        "sensor-test",
        EventType::Other,
        chrono::Duration::zero(),
    ) else {
        panic!("anomaly event must map to an alert row");
    };
    *row
}

#[test]
fn suricata8_anomaly_fixture_maps_to_protocol_anomaly_alerts() {
    let lines = fixture_lines("anomaly-suricata8.jsonl");
    assert_eq!(lines.len(), 3);

    let decode_event = Event::parse_line(&lines[0]).expect("decode line parses");
    let decode = map_row(&decode_event);
    assert_eq!(decode.event_type, "protocol_anomaly");
    assert_eq!(decode.rule_source, "protocol_anomaly");
    assert_eq!(decode.rule_direction, "");
    assert_eq!(decode.signature_id, 9_200_005);
    assert_eq!(decode.signature, "协议异常：IPv4 报文截断");
    assert_eq!(decode.category, "协议异常（解码层）");
    assert_eq!(decode.severity, 3);
    assert_eq!(decode.action, "allowed");
    assert_eq!(decode.tags, vec!["协议异常".to_owned(), "解码".to_owned()]);
    assert_eq!(decode.flow_id, 0);
    assert_eq!(decode.src_ip, [0u8; 16]);
    assert_eq!(decode.dest_ip, [0u8; 16]);
    assert_eq!(decode.src_port, 0);
    assert_eq!(decode.dest_port, 0);
    assert_eq!(decode.proto, "");
    assert_eq!(decode.app_proto, "");
    assert_eq!(decode.raw, lines[0]);
    assert!(decode.raw.contains("\"decoder.ipv4.trunc_pkt\""));

    let applayer_event = Event::parse_line(&lines[1]).expect("applayer line parses");
    let applayer = map_row(&applayer_event);
    assert_eq!(applayer.event_type, "protocol_anomaly");
    assert_eq!(applayer.rule_source, "protocol_anomaly");
    assert_eq!(applayer.signature_id, 9_200_081);
    assert_eq!(applayer.signature, "协议异常：协议识别失败");
    assert_eq!(applayer.category, "协议异常（应用层）");
    assert_eq!(applayer.severity, 4);
    assert_eq!(
        applayer.tags,
        vec![
            "协议异常".to_owned(),
            "应用层".to_owned(),
            "解析器诊断".to_owned()
        ]
    );
    assert_eq!(applayer.flow_id, 6_000_000_003);
    assert_eq!(applayer.src_port, 55_555);
    assert_eq!(applayer.dest_port, 443);
    assert_eq!(applayer.proto, "TCP");
    assert_eq!(applayer.app_proto, "http");
    assert_eq!(applayer.raw, lines[1]);
    assert!(applayer.raw.contains("\"layer\":\"proto_detect\""));
    assert!(applayer.raw.contains("\"app_proto\":\"http\""));

    let unknown_event = Event::parse_line(&lines[2]).expect("unknown anomaly line parses");
    let unknown = map_row(&unknown_event);
    assert_eq!(unknown.event_type, "protocol_anomaly");
    assert_eq!(unknown.signature_id, 9_200_094);
    assert_eq!(unknown.signature, "协议异常：未知异常代码 42");
    assert_eq!(unknown.category, "协议异常（未知层）");
    assert_eq!(unknown.severity, 4);
    assert_eq!(unknown.tags, vec!["协议异常".to_owned(), "未知".to_owned()]);
    assert_eq!(unknown.raw, lines[2]);
    assert!(unknown.raw.contains("\"code\":42"));
}

#[test]
fn legacy_anomaly_fixture_keeps_previous_semantics() {
    let lines = fixture_lines("anomaly.jsonl");
    assert_eq!(lines.len(), 2);

    let applayer_event = Event::parse_line(&lines[0]).expect("legacy applayer parses");
    let applayer = map_row(&applayer_event);
    assert_eq!(applayer.signature_id, 9_200_081);
    assert_eq!(applayer.signature, "协议异常：协议识别失败");
    assert_eq!(applayer.severity, 4);
    assert_eq!(applayer.category, "协议异常（应用层）");
    assert_eq!(
        applayer.tags,
        vec!["协议异常".to_owned(), "应用层".to_owned()],
        "legacy app-layer protocol names are not parser diagnostics"
    );
    assert_eq!(applayer.app_proto, "");
    assert_eq!(applayer.raw, lines[0]);
    assert!(applayer.raw.contains("\"layer\":\"smb\""));

    let decode_event = Event::parse_line(&lines[1]).expect("legacy decode parses");
    let decode = map_row(&decode_event);
    assert_eq!(decode.signature_id, 9_200_005);
    assert_eq!(decode.signature, "协议异常：IPv4 报文截断");
    assert_eq!(decode.severity, 3);
    assert_eq!(decode.category, "协议异常（解码层）");
    assert_eq!(decode.flow_id, 6_000_000_002);
    assert_eq!(decode.proto, "IPV4");
    assert_eq!(decode.raw, lines[1]);
}

#[test]
fn alert_fixture_mapping_does_not_regress() {
    let line = fixture_lines("alert.jsonl")
        .into_iter()
        .next()
        .expect("alert fixture has a line");
    let event = Event::parse_line(&line).expect("alert line parses");
    let event_type = classify(&event, &EventTypeMap::builtin());
    assert_eq!(event_type, EventType::NetworkAttack);
    let Some(TableRow::Alert(row)) =
        ingest::map_event(&event, "sensor-test", event_type, chrono::Duration::zero())
    else {
        panic!("alert event must still map to an alert row");
    };
    assert_eq!(row.event_type, "network_attack");
    assert_eq!(row.signature_id, 2010935);
    assert_eq!(row.severity, 1);
    assert_eq!(row.raw, line);
    assert_eq!(
        row.signature,
        event.alert().unwrap().signature.clone().unwrap()
    );
}

#[test]
fn protocol_anomaly_event_type_and_labels_are_wired() {
    assert_eq!(
        sentinel::enrich::parse_event_type("protocol_anomaly"),
        Some(EventType::ProtocolAnomaly)
    );
    assert_eq!(EventType::ProtocolAnomaly.as_str(), "protocol_anomaly");
    assert_eq!(EventType::ProtocolAnomaly.label_zh(), "协议异常");

    let line = fixture_lines("anomaly-suricata8.jsonl")
        .into_iter()
        .next()
        .unwrap();
    let event = Event::parse_line(&line).unwrap();
    let row = map_row(&event);
    let labels = SignatureLabels::empty();
    assert_eq!(
        labels.signature_zh(row.signature_id, &row.signature),
        Some(row.signature.clone())
    );
    assert_eq!(labels.signature_zh(9_200_005, "其他签名"), None);
    assert_eq!(labels.signature_zh(9_200_100, &row.signature), None);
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

async fn build_app(clickhouse: &ClickHouseConfig) -> Router {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.sensor.id = SENSOR.to_owned();
    config.storage.clickhouse = clickhouse.clone();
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
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(ClickHouseStore::connect(clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: SignatureLabels::empty_shared(),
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

async fn get_json(app: &Router, cookie: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(with_cookie(get(uri), cookie))
        .await
        .unwrap();
    let status = response.status();
    let body = body_json(response).await;
    (status, body)
}

async fn post_json(
    app: &Router,
    cookie: &str,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, cookie))
        .await
        .unwrap();
    let status = response.status();
    let body = body_json(response).await;
    (status, body)
}

fn secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn protocol_anomaly_alerts_query_detail_raw_and_groups_end_to_end() {
    sentinel::logging::init_tracing();
    let database = format!(
        "sentinel_anomaly_it_{}_{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
    let clickhouse = clickhouse_config(&database);
    let _db_guard = support::TestDatabaseGuard::new(clickhouse.clone(), &database);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(database.as_str()))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    // Map both fixture generations onto a recent window.
    let lines: Vec<String> = fixture_lines("anomaly-suricata8.jsonl")
        .into_iter()
        .chain(fixture_lines("anomaly.jsonl"))
        .collect();
    let base = DateTime::from_timestamp((Utc::now().timestamp() / 60) * 60, 0).unwrap()
        - ChronoDuration::minutes(5);
    let first_ts = Event::parse_line(&lines[0])
        .expect("first anomaly fixture line parses")
        .common()
        .timestamp;
    let shift = base - first_ts;
    let mut rows = Vec::new();
    let mut dotted_decode_id: Option<String> = None;
    for line in &lines {
        let event = Event::parse_line(line).expect("anomaly fixture line parses");
        let Some(TableRow::Alert(row)) = ingest::map_event(&event, SENSOR, EventType::Other, shift)
        else {
            panic!("anomaly fixture line must map to an alert row");
        };
        if line.contains("decoder.ipv4.trunc_pkt") {
            dotted_decode_id = Some(row.alert_id.to_string());
        }
        rows.push(*row);
    }
    assert_eq!(rows.len(), 5);
    assert!(dotted_decode_id.is_some());

    // Two behavior alerts with real addresses (flow_id = 0) still correlate by
    // same source / same destination even though they share no flow id.
    let mut behavior_a = rows[0].clone();
    behavior_a.ts = base + ChronoDuration::seconds(5);
    behavior_a.sensor_id = SENSOR.to_owned();
    behavior_a.alert_id = 990_001;
    behavior_a.flow_id = 0;
    behavior_a.community_id.clear();
    behavior_a.src_ip = ingest::ip_bytes(Some("192.0.2.200".parse().unwrap()));
    behavior_a.src_port = 40_000;
    behavior_a.dest_ip = ingest::ip_bytes(Some("198.51.100.200".parse().unwrap()));
    behavior_a.dest_port = 443;
    behavior_a.proto = "TCP".to_owned();
    behavior_a.app_proto = "http".to_owned();
    behavior_a.signature_id = 9_100_004;
    behavior_a.signature = "行为检测：内网新主机首次发现".to_owned();
    behavior_a.category = "行为检测".to_owned();
    behavior_a.severity = 3;
    behavior_a.action = "allowed".to_owned();
    behavior_a.event_type = "behavior".to_owned();
    behavior_a.tags = vec!["行为检测".to_owned(), "内网新主机".to_owned()];
    behavior_a.rule_source = "behavior".to_owned();
    behavior_a.rule_direction.clear();
    behavior_a.raw = "{}".to_owned();

    let mut behavior_b = behavior_a.clone();
    behavior_b.ts = base + ChronoDuration::seconds(7);
    behavior_b.alert_id = 990_002;
    behavior_b.src_port = 40_001;
    behavior_b.dest_port = 8443;
    behavior_b.signature_id = 9_100_005;
    behavior_b.signature = "行为检测：内网新服务首次发现".to_owned();

    rows.push(behavior_a);
    rows.push(behavior_b);
    assert_eq!(rows.len(), 7);

    let mut insert = store
        .client()
        .insert::<AlertRow>("alerts")
        .await
        .expect("start alert insert");
    for row in &rows {
        insert.write(row).await.expect("write anomaly alert row");
    }
    insert.end().await.expect("finish anomaly alert insert");

    let app = build_app(&clickhouse).await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;
    let from = base - ChronoDuration::minutes(2);
    let to = base + ChronoDuration::minutes(2);
    let window = format!("sensor_id={SENSOR}&from={}&to={}", secs(from), secs(to));

    // List: event_type filter returns every anomaly row with its contract.
    let (status, list) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?event_type=protocol_anomaly&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "list anomalies: {list}");
    let items = list["items"].as_array().expect("alert list items");
    assert_eq!(items.len(), 5);
    for item in items {
        assert_eq!(item["event_type"], "protocol_anomaly");
        assert_eq!(item["rule_source"], "protocol_anomaly");
        assert_eq!(item["action"], "allowed");
        assert!(
            item["signature"]
                .as_str()
                .is_some_and(|signature| signature.starts_with("协议异常：")),
            "unexpected signature: {item}"
        );
    }
    assert!(!list.to_string().contains("Suricata"));

    let dotted_id = dotted_decode_id.unwrap();
    let decode_item = items
        .iter()
        .find(|item| item["alert_id"].as_str() == Some(dotted_id.as_str()))
        .expect("list includes the Suricata 8 decode anomaly");
    assert_eq!(decode_item["signature_id"].as_u64(), Some(9_200_005));
    assert_eq!(decode_item["signature"], "协议异常：IPv4 报文截断");
    assert_eq!(decode_item["signature_zh"], "协议异常：IPv4 报文截断");
    assert_eq!(decode_item["category"], "协议异常（解码层）");
    assert_eq!(decode_item["severity"].as_u64(), Some(3));

    // severity=3 matches only the two decode anomalies in these fixtures.
    let (status, filtered) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts?event_type=protocol_anomaly&severity=3&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "severity filter: {filtered}");
    let filtered_items = filtered["items"].as_array().expect("filtered items");
    assert_eq!(filtered_items.len(), 2);
    assert!(
        filtered_items
            .iter()
            .all(|item| item["severity"].as_u64() == Some(3))
    );
    assert!(
        filtered_items
            .iter()
            .any(|item| item["alert_id"].as_str() == Some(dotted_id.as_str()))
    );

    // Flat alert list with empty proto matches the zero-tuple anomaly rows.
    let (status, flat) = get_json(
        &app,
        &viewer,
        &format!(
            "/api/v1/alerts?event_type=protocol_anomaly&proto=&dst_port=0&src_ip=%3A%3A&{window}"
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "empty proto alert list: {flat}");
    let flat_items = flat["items"].as_array().expect("flat alert items");
    assert_eq!(flat_items.len(), 2, "zero-tuple anomalies: {flat}");
    for item in flat_items {
        assert_eq!(item["proto"], "");
        assert_eq!(item["dest_port"].as_u64(), Some(0));
        assert_eq!(item["src_ip"], "::");
        assert_eq!(item["event_type"], "protocol_anomaly");
    }
    assert!(
        flat_items
            .iter()
            .any(|item| item["alert_id"].as_str() == Some(dotted_id.as_str()))
    );

    // Detail returns the mapped contract fields and non-null signature_zh.
    let (status, detail) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/{dotted_id}?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "alert detail: {detail}");
    assert_eq!(detail["alert_id"].as_str(), Some(dotted_id.as_str()));
    assert_eq!(detail["event_type"], "protocol_anomaly");
    assert_eq!(detail["rule_source"], "protocol_anomaly");
    assert_eq!(detail["rule_direction"], "");
    assert_eq!(detail["signature_id"].as_u64(), Some(9_200_005));
    assert_eq!(detail["signature"], "协议异常：IPv4 报文截断");
    assert_eq!(detail["signature_zh"], "协议异常：IPv4 报文截断");
    assert_eq!(detail["category"], "协议异常（解码层）");
    assert_eq!(detail["severity"].as_u64(), Some(3));
    assert_eq!(detail["action"], "allowed");
    assert_eq!(detail["flow_id"], "0");
    assert_eq!(detail["src_port"].as_u64(), Some(0));
    assert_eq!(detail["dest_port"].as_u64(), Some(0));
    assert_eq!(detail["tags"], serde_json::json!(["协议异常", "解码"]));
    assert!(!detail.to_string().contains("Suricata"));

    // Raw endpoint keeps the original anomaly evidence.
    let (status, raw_body) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/{dotted_id}/raw?{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "alert raw: {raw_body}");
    assert_eq!(raw_body["alert_id"].as_str(), Some(dotted_id.as_str()));
    let raw = raw_body["raw"].as_str().expect("raw EVE string");
    assert!(raw.contains("\"anomaly\""), "raw={raw}");
    assert!(raw.contains("\"type\":\"decode\""), "raw={raw}");
    assert!(raw.contains("decoder.ipv4.trunc_pkt"), "raw={raw}");
    assert!(!raw.contains("Suricata"), "raw={raw}");

    // Zero-tuple anomalies must not chain through :: / empty proto in
    // /related; real-IP behavior alerts still correlate by source/destination.
    let (status, related) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/{dotted_id}/related?{window}&window_seconds=3600"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "zero tuple related: {related}");
    for group in ["same_flow", "same_five_tuple", "same_src", "same_dst"] {
        assert!(
            related[group].as_array().unwrap().is_empty(),
            "zero-tuple anomaly must not join {group}: {related}"
        );
    }

    let (status, behavior_related) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/990001/related?sensor_id={SENSOR}&window_seconds=3600"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "behavior related: {behavior_related}"
    );
    assert!(
        behavior_related["same_flow"].as_array().unwrap().is_empty(),
        "flow_id=0 behavior alert must not join same_flow: {behavior_related}"
    );
    assert!(
        behavior_related["same_src"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["alert_id"].as_str() == Some("990002")),
        "behavior alerts with a real source must still correlate: {behavior_related}"
    );
    assert!(
        behavior_related["same_dst"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["alert_id"].as_str() == Some("990002")),
        "behavior alerts with a real destination must still correlate: {behavior_related}"
    );

    // Groups show the protocol_anomaly rule source and Chinese signature_zh.
    let (status, groups) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?event_type=protocol_anomaly&{window}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "alert groups: {groups}");
    let group_items = groups["items"].as_array().expect("group items");
    assert!(!group_items.is_empty());
    let empty_proto_group = group_items
        .iter()
        .find(|group| {
            group["proto"] == ""
                && group["src_ip"] == "::"
                && group["dst_ip"] == "::"
                && group["dst_port"].as_u64() == Some(0)
        })
        .expect("groups must include the empty-proto zero-tuple anomaly group");
    assert_eq!(empty_proto_group["alert_count"].as_u64(), Some(2));
    let mut found_decode_rule = false;
    for group in group_items {
        let rules = group["rules"].as_array().expect("group rules");
        assert!(!rules.is_empty());
        for rule in rules {
            assert_eq!(rule["rule_source"], "protocol_anomaly");
            if rule["signature_id"].as_u64() == Some(9_200_005) {
                assert_eq!(rule["signature"], "协议异常：IPv4 报文截断");
                assert_eq!(rule["signature_zh"], "协议异常：IPv4 报文截断");
                found_decode_rule = true;
            }
        }
    }
    assert!(found_decode_rule, "group rules must include decode anomaly");
    assert!(!groups.to_string().contains("Suricata"));

    // Expanding the empty-proto group and walking the group cursor must work.
    let empty_proto_query = format!(
        "sensor_id={SENSOR}&src_ip=%3A%3A&dst_ip=%3A%3A&dst_port=0&proto=&from={}&to={}",
        secs(from),
        secs(to)
    );
    let (status, events) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups/events?{empty_proto_query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "empty proto events: {events}");
    let event_items = events["items"].as_array().expect("event items");
    assert!(!event_items.is_empty(), "events={events}");
    let event_alerts: u64 = event_items
        .iter()
        .map(|item| item["alert_count"].as_u64().unwrap_or_default())
        .sum();
    assert_eq!(event_alerts, 2, "events={events}");
    let event_signature_ids: Vec<u64> = event_items
        .iter()
        .flat_map(|item| item["rules"].as_array().into_iter().flatten())
        .filter_map(|rule| rule["signature_id"].as_u64())
        .collect();
    assert!(event_signature_ids.contains(&9_200_005), "events={events}");
    assert!(event_signature_ids.contains(&9_200_094), "events={events}");

    let mut cursor: Option<String> = None;
    let mut collected = Vec::new();
    let mut pages = 0usize;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!(
                "/api/v1/alerts/groups?event_type=protocol_anomaly&{window}&limit=1&cursor={cursor}"
            ),
            None => format!("/api/v1/alerts/groups?event_type=protocol_anomaly&{window}&limit=1"),
        };
        let (status, page) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::OK, "group page: {page}");
        let page_items = page["items"].as_array().expect("page items");
        assert!(page_items.len() <= 1, "page limit: {page}");
        collected.extend(page_items.iter().cloned());
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        pages += 1;
        assert!(pages <= 10, "cursor loop did not terminate");
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(collected.len(), 4, "four protocol anomaly groups");
    assert!(
        collected.iter().any(|group| group["proto"] == ""
            && group["src_ip"] == "::"
            && group["dst_ip"] == "::"),
        "empty-proto group must survive pagination"
    );

    // Whole-group triage with an empty-proto key applies to both anomalies.
    let (status, state) = post_json(
        &app,
        &analyst,
        "/api/v1/alerts/groups/state",
        serde_json::json!({
            "groups": [{
                "sensor_id": SENSOR,
                "src_ip": "::",
                "dst_ip": "::",
                "dst_port": 0,
                "proto": ""
            }],
            "status": "acknowledged"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "group state: {state}");
    assert_eq!(state["updated"].as_u64(), Some(2));
    assert_eq!(state["groups"][0]["proto"], "");
    assert_eq!(state["groups"][0]["status"], "acknowledged");

    let (status, after_state) = get_json(
        &app,
        &viewer,
        &format!("/api/v1/alerts/groups?event_type=protocol_anomaly&{window}&limit=10"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "groups after state: {after_state}");
    let empty_after = after_state["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| {
            group["proto"] == ""
                && group["src_ip"] == "::"
                && group["dst_ip"] == "::"
                && group["dst_port"].as_u64() == Some(0)
        })
        .expect("empty proto group after state");
    assert_eq!(empty_after["triage_status"], "acknowledged");
    assert_eq!(
        empty_after["triage_counts"]["acknowledged"].as_u64(),
        Some(2)
    );
}
