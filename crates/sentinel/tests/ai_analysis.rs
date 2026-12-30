//! Integration tests for the alert detail AI analysis endpoints.
//!
//! Real router + SQLite, a local fake ClickHouse serving one ordinary
//! Suricata alert and a local fake OpenAI-compatible upstream. No external
//! network access is used.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{AiConfig, Config};
use sentinel::server::{AppState, Shutdown, WebSource, router};
use sentinel::settings::SettingsRuntime;
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const AI_SECRET: &str = "sk-ai-integration-secret";
const RAW_EVE_MARKER: &str = "RAW_EVE_MARKER_SHOULD_NOT_LEAK";
const ALERT_ID: u64 = 424_242;
/// Parallel integration tests can delay an analyze request from reaching the
/// fake upstream past 3s under full-suite load; use one shared deadline for
/// these escalation waits.
const TEST_WAIT_DEADLINE: Duration = Duration::from_secs(10);

struct TestApp {
    app: Router,
    store: SqliteStore,
    shutdown: Shutdown,
}

fn ai_config(base_url: &str, timeout_secs: u64) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base_url.to_owned(),
        model: "gpt-test".to_owned(),
        api_key: AI_SECRET.to_owned(),
        timeout_secs,
        max_output_tokens: 512,
    }
}

async fn create_app(clickhouse_url: &str, ai: AiConfig) -> TestApp {
    create_app_with_timeout(clickhouse_url, ai, None).await
}

async fn create_app_with_timeout(
    clickhouse_url: &str,
    ai: AiConfig,
    operation_timeout_ms: Option<u64>,
) -> TestApp {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.storage.clickhouse.url = clickhouse_url.to_owned();
    if let Some(timeout_ms) = operation_timeout_ms {
        config.storage.clickhouse.operation_timeout_ms = timeout_ms;
    }
    config.ai = ai;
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
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let settings = Arc::new(SettingsRuntime::new(config.clone()));
    let shutdown = Shutdown::new();
    let app = router(AppState {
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
        shutdown: shutdown.clone(),
    });
    TestApp {
        app,
        store,
        shutdown,
    }
}

// --- fake ClickHouse -------------------------------------------------------

fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_string(value: &str, out: &mut Vec<u8>) {
    encode_varint(value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

fn write_string_array(values: &[&str], out: &mut Vec<u8>) {
    encode_varint(values.len(), out);
    for value in values {
        write_string(value, out);
    }
}

const ALERT_NAMES: [&str; 34] = [
    "ts",
    "sensor_id",
    "alert_id",
    "flow_id",
    "community_id",
    "src_ip",
    "src_port",
    "dest_ip",
    "dest_port",
    "proto",
    "app_proto",
    "signature_id",
    "signature",
    "category",
    "severity",
    "action",
    "event_type",
    "rule_source",
    "rule_direction",
    "src_country",
    "src_asn",
    "dst_country",
    "dst_asn",
    "mitre_tactic_id",
    "mitre_tactic_name",
    "mitre_technique_id",
    "mitre_technique_name",
    "tags",
    "cve",
    "src_asset",
    "dst_asset",
    "asset_group",
    "criticality",
    "pcap_ref",
];
const ALERT_TYPES: [&str; 34] = [
    "DateTime64(6)",
    "String",
    "UInt64",
    "UInt64",
    "String",
    "String",
    "UInt16",
    "String",
    "UInt16",
    "String",
    "String",
    "UInt32",
    "String",
    "String",
    "UInt8",
    "String",
    "String",
    "String",
    "String",
    "String",
    "UInt32",
    "String",
    "UInt32",
    "String",
    "String",
    "String",
    "String",
    "Array(String)",
    "Array(String)",
    "String",
    "String",
    "String",
    "String",
    "String",
];

fn alert_header() -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(ALERT_NAMES.len(), &mut out);
    for name in ALERT_NAMES {
        write_string(name, &mut out);
    }
    for kind in ALERT_TYPES {
        write_string(kind, &mut out);
    }
    out
}

fn alert_ts_micros() -> i64 {
    (Utc::now() - ChronoDuration::seconds(60)).timestamp_micros()
}

fn alert_row_data(alert_id: u64, micros: i64, flow_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&micros.to_le_bytes());
    write_string("sensor-test", &mut out);
    out.extend_from_slice(&alert_id.to_le_bytes());
    out.extend_from_slice(&flow_id.to_le_bytes());
    write_string("1:test", &mut out);
    write_string("::ffff:10.0.0.1", &mut out);
    out.extend_from_slice(&54321u16.to_le_bytes());
    write_string("::ffff:198.51.100.20", &mut out);
    out.extend_from_slice(&80u16.to_le_bytes());
    write_string("TCP", &mut out);
    write_string("http", &mut out);
    out.extend_from_slice(&9001u32.to_le_bytes());
    write_string("ET TEST AI Alert", &mut out);
    write_string("Test Category", &mut out);
    out.push(2);
    write_string("allowed", &mut out);
    write_string("other", &mut out);
    write_string("et/open", &mut out);
    write_string("to_server", &mut out);
    write_string("", &mut out);
    out.extend_from_slice(&0u32.to_le_bytes());
    write_string("", &mut out);
    out.extend_from_slice(&0u32.to_le_bytes());
    write_string("", &mut out);
    write_string("", &mut out);
    write_string("", &mut out);
    write_string("", &mut out);
    write_string_array(&["test-tag"], &mut out);
    write_string_array(&[], &mut out);
    write_string("", &mut out);
    write_string("", &mut out);
    write_string("", &mut out);
    write_string("medium", &mut out);
    write_string("", &mut out);
    out
}

fn alert_row_binary(alert_id: u64, micros: i64, flow_id: u64) -> Vec<u8> {
    let mut out = alert_header();
    out.extend_from_slice(&alert_row_data(alert_id, micros, flow_id));
    out
}

fn alert_rows_binary(rows: &[FakeAlert]) -> Vec<u8> {
    let mut out = alert_header();
    for row in rows {
        out.extend_from_slice(&alert_row_data(row.alert_id, row.micros, row.flow_id));
    }
    out
}

fn raw_row_for(raw: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(1, &mut out);
    write_string("raw", &mut out);
    write_string("String", &mut out);
    write_string(raw, &mut out);
    out
}

fn raw_row_binary() -> Vec<u8> {
    let raw = json!({
        "event_type": "alert",
        "marker": RAW_EVE_MARKER,
        "tls": {"sni": "example.test"}
    })
    .to_string();
    raw_row_for(&raw)
}

fn compromised_hits_header() -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(2, &mut out);
    write_string("sensor_id", &mut out);
    write_string("alert_id", &mut out);
    write_string("String", &mut out);
    write_string("String", &mut out);
    out
}

#[derive(Debug, Clone)]
struct FakeResponseRow {
    http_status: u16,
    content_type: String,
    response_length: u32,
    excerpt: String,
    truncated: u8,
}

#[derive(Debug, Clone)]
struct FakeCompromiseRow {
    evidence: String,
    evidence_snippet: String,
}

fn alert_responses_header() -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(5, &mut out);
    for name in [
        "http_status",
        "content_type",
        "response_length",
        "excerpt",
        "truncated",
    ] {
        write_string(name, &mut out);
    }
    for kind in ["UInt16", "String", "UInt32", "String", "UInt8"] {
        write_string(kind, &mut out);
    }
    out
}

fn alert_responses_row_binary(row: &FakeResponseRow) -> Vec<u8> {
    let mut out = alert_responses_header();
    out.extend_from_slice(&row.http_status.to_le_bytes());
    write_string(&row.content_type, &mut out);
    out.extend_from_slice(&row.response_length.to_le_bytes());
    write_string(&row.excerpt, &mut out);
    out.push(row.truncated);
    out
}

fn compromise_context_header() -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(2, &mut out);
    write_string("evidence", &mut out);
    write_string("evidence_snippet", &mut out);
    write_string("String", &mut out);
    write_string("String", &mut out);
    out
}

fn compromise_context_row_binary(row: &FakeCompromiseRow) -> Vec<u8> {
    let mut out = compromise_context_header();
    write_string(&row.evidence, &mut out);
    write_string(&row.evidence_snippet, &mut out);
    out
}

fn signature_history_row_binary() -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(2, &mut out);
    write_string("alerts", &mut out);
    write_string("distinct_sources", &mut out);
    write_string("UInt64", &mut out);
    write_string("UInt64", &mut out);
    out.extend_from_slice(&5u64.to_le_bytes());
    out.extend_from_slice(&2u64.to_le_bytes());
    out
}

fn field_header(names: &[&str], types: &[&str]) -> Vec<u8> {
    assert_eq!(names.len(), types.len());
    let mut out = Vec::new();
    encode_varint(names.len(), &mut out);
    for name in names {
        write_string(name, &mut out);
    }
    for kind in types {
        write_string(kind, &mut out);
    }
    out
}

fn timeline_alert_header() -> Vec<u8> {
    field_header(
        &[
            "ts",
            "alert_id",
            "flow_id",
            "signature_id",
            "signature",
            "category",
            "severity",
            "action",
            "proto",
            "app_proto",
            "pcap_ref",
        ],
        &[
            "DateTime64(6)",
            "UInt64",
            "UInt64",
            "UInt32",
            "String",
            "String",
            "UInt8",
            "String",
            "String",
            "String",
            "String",
        ],
    )
}

fn timeline_flow_header() -> Vec<u8> {
    field_header(
        &[
            "ts",
            "flow_id",
            "flow_state",
            "bytes_toserver",
            "bytes_toclient",
            "packets_toserver",
            "packets_toclient",
            "flow_start",
            "flow_end",
            "pcap_ref",
        ],
        &[
            "DateTime64(6)",
            "UInt64",
            "String",
            "UInt64",
            "UInt64",
            "UInt64",
            "UInt64",
            "DateTime64(6)",
            "DateTime64(6)",
            "String",
        ],
    )
}

fn timeline_dns_header() -> Vec<u8> {
    field_header(
        &[
            "ts",
            "flow_id",
            "query",
            "query_type",
            "rcode",
            "answers",
            "pcap_ref",
        ],
        &[
            "DateTime64(6)",
            "UInt64",
            "String",
            "String",
            "String",
            "Array(String)",
            "String",
        ],
    )
}

fn timeline_tls_header() -> Vec<u8> {
    field_header(
        &[
            "ts",
            "flow_id",
            "sni",
            "tls_version",
            "ja3",
            "ja4",
            "pcap_ref",
        ],
        &[
            "DateTime64(6)",
            "UInt64",
            "String",
            "String",
            "String",
            "String",
            "String",
        ],
    )
}

fn timeline_http_header() -> Vec<u8> {
    field_header(
        &[
            "ts",
            "flow_id",
            "method",
            "hostname",
            "uri",
            "status",
            "request_body_len",
            "response_body_len",
            "pcap_ref",
        ],
        &[
            "DateTime64(6)",
            "UInt64",
            "String",
            "String",
            "String",
            "UInt16",
            "UInt64",
            "UInt64",
            "String",
        ],
    )
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineAlert {
    micros: i64,
    alert_id: u64,
    flow_id: u64,
    signature: String,
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineFlow {
    micros: i64,
    flow_id: u64,
    flow_state: String,
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineDns {
    micros: i64,
    flow_id: u64,
    query: String,
    answers: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineTls {
    micros: i64,
    flow_id: u64,
    sni: String,
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineHttp {
    micros: i64,
    flow_id: u64,
    hostname: String,
    uri: String,
}

#[derive(Debug, Clone, Default)]
struct FakeTimelineData {
    alerts: Vec<FakeTimelineAlert>,
    flows: Vec<FakeTimelineFlow>,
    dns: Vec<FakeTimelineDns>,
    tls: Vec<FakeTimelineTls>,
    http: Vec<FakeTimelineHttp>,
}

fn write_string_vec(values: &[String], out: &mut Vec<u8>) {
    encode_varint(values.len(), out);
    for value in values {
        write_string(value, out);
    }
}

fn timeline_alerts_binary(rows: &[FakeTimelineAlert]) -> Vec<u8> {
    let mut out = timeline_alert_header();
    for row in rows {
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.alert_id.to_le_bytes());
        out.extend_from_slice(&row.flow_id.to_le_bytes());
        out.extend_from_slice(&9001u32.to_le_bytes());
        write_string(&row.signature, &mut out);
        write_string("Test Category", &mut out);
        out.push(2);
        write_string("allowed", &mut out);
        write_string("TCP", &mut out);
        write_string("http", &mut out);
        write_string("", &mut out);
    }
    out
}

fn timeline_flows_binary(rows: &[FakeTimelineFlow]) -> Vec<u8> {
    let mut out = timeline_flow_header();
    for row in rows {
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.flow_id.to_le_bytes());
        write_string(&row.flow_state, &mut out);
        out.extend_from_slice(&10u64.to_le_bytes());
        out.extend_from_slice(&20u64.to_le_bytes());
        out.extend_from_slice(&2u64.to_le_bytes());
        out.extend_from_slice(&3u64.to_le_bytes());
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.micros.to_le_bytes());
        write_string("", &mut out);
    }
    out
}

fn timeline_dns_binary(rows: &[FakeTimelineDns]) -> Vec<u8> {
    let mut out = timeline_dns_header();
    for row in rows {
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.flow_id.to_le_bytes());
        write_string(&row.query, &mut out);
        write_string("A", &mut out);
        write_string("NOERROR", &mut out);
        write_string_vec(&row.answers, &mut out);
        write_string("", &mut out);
    }
    out
}

fn timeline_tls_binary(rows: &[FakeTimelineTls]) -> Vec<u8> {
    let mut out = timeline_tls_header();
    for row in rows {
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.flow_id.to_le_bytes());
        write_string(&row.sni, &mut out);
        write_string("TLSv1.3", &mut out);
        write_string("ja3-hash", &mut out);
        write_string("ja4-hash", &mut out);
        write_string("", &mut out);
    }
    out
}

fn timeline_http_binary(rows: &[FakeTimelineHttp]) -> Vec<u8> {
    let mut out = timeline_http_header();
    for row in rows {
        out.extend_from_slice(&row.micros.to_le_bytes());
        out.extend_from_slice(&row.flow_id.to_le_bytes());
        write_string("GET", &mut out);
        write_string(&row.hostname, &mut out);
        write_string(&row.uri, &mut out);
        out.extend_from_slice(&200u16.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        write_string("", &mut out);
    }
    out
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buffer[..pos]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if buffer.len() >= pos + 4 + length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn http_response(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn parse_u64_after(text: &str, needle: &str) -> Option<u64> {
    let rest = &text[text.find(needle)? + needle.len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn parse_i64_after(text: &str, needle: &str) -> Option<i64> {
    let rest = &text[text.find(needle)? + needle.len()..];
    let candidate: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == '-')
        .collect();
    candidate.parse().ok()
}

fn parse_quoted_after(text: &str, needle: &str) -> Option<String> {
    let rest = &text[text.find(needle)? + needle.len()..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_owned())
}

#[derive(Debug, Clone, Copy)]
struct FakeAlert {
    alert_id: u64,
    micros: i64,
    flow_id: u64,
}

struct FakeClickHouse {
    url: String,
    alerts: Arc<Mutex<Vec<FakeAlert>>>,
    related_alerts: Arc<Mutex<Vec<FakeAlert>>>,
    raw_by_alert: Arc<Mutex<HashMap<u64, String>>>,
    response: Arc<Mutex<HashMap<u64, FakeResponseRow>>>,
    compromise: Arc<Mutex<HashMap<u64, FakeCompromiseRow>>>,
    timeline: Arc<Mutex<FakeTimelineData>>,
    fail_raw: Arc<AtomicBool>,
    fail_response: Arc<AtomicBool>,
    fail_compromise: Arc<AtomicBool>,
    fail_timeline: Arc<AtomicBool>,
    related_evidence_delay_ms: Arc<AtomicU64>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FakeClickHouse {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FakeClickHouse {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let alerts = Arc::new(Mutex::new(vec![FakeAlert {
            alert_id: ALERT_ID,
            micros: alert_ts_micros(),
            flow_id: 777,
        }]));
        let related_alerts = Arc::new(Mutex::new(Vec::new()));
        let raw_by_alert: Arc<Mutex<HashMap<u64, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let response_row: Arc<Mutex<HashMap<u64, FakeResponseRow>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let compromise_row: Arc<Mutex<HashMap<u64, FakeCompromiseRow>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let timeline = Arc::new(Mutex::new(FakeTimelineData::default()));
        let fail_raw = Arc::new(AtomicBool::new(false));
        let fail_response = Arc::new(AtomicBool::new(false));
        let fail_compromise = Arc::new(AtomicBool::new(false));
        let fail_timeline = Arc::new(AtomicBool::new(false));
        let related_evidence_delay_ms = Arc::new(AtomicU64::new(0));
        let shared = Arc::clone(&alerts);
        let shared_related = Arc::clone(&related_alerts);
        let shared_raw_by_alert = Arc::clone(&raw_by_alert);
        let shared_response = Arc::clone(&response_row);
        let shared_compromise = Arc::clone(&compromise_row);
        let shared_timeline = Arc::clone(&timeline);
        let shared_fail_raw = Arc::clone(&fail_raw);
        let shared_fail_response = Arc::clone(&fail_response);
        let shared_fail_compromise = Arc::clone(&fail_compromise);
        let shared_fail_timeline = Arc::clone(&fail_timeline);
        let shared_delay = Arc::clone(&related_evidence_delay_ms);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let alerts = Arc::clone(&shared);
                let related_alerts = Arc::clone(&shared_related);
                let raw_by_alert = Arc::clone(&shared_raw_by_alert);
                let response_row = Arc::clone(&shared_response);
                let compromise_row = Arc::clone(&shared_compromise);
                let timeline = Arc::clone(&shared_timeline);
                let fail_raw = Arc::clone(&shared_fail_raw);
                let fail_response = Arc::clone(&shared_fail_response);
                let fail_compromise = Arc::clone(&shared_fail_compromise);
                let fail_timeline = Arc::clone(&shared_fail_timeline);
                let related_delay = Arc::clone(&shared_delay);
                tokio::spawn(async move {
                    let request = read_http_request(&mut stream).await;
                    let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                    let evidence_alert_id = parse_u64_after(body, "alert_id = ");
                    let delay_ms = if evidence_alert_id != Some(ALERT_ID) {
                        related_delay.load(Ordering::SeqCst)
                    } else {
                        0
                    };
                    let response = if body.contains("SELECT raw FROM alerts") {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        if fail_raw.load(Ordering::SeqCst) {
                            http_response(500, "text/plain", b"INJECTED_RAW_QUERY_FAILURE")
                        } else {
                            let alert_id = evidence_alert_id.unwrap_or_default();
                            let payload = match raw_by_alert.lock().unwrap().get(&alert_id) {
                                Some(raw) => raw_row_for(raw),
                                None => raw_row_binary(),
                            };
                            http_response(200, "application/octet-stream", &payload)
                        }
                    } else if body.contains("SELECT count() AS alerts") {
                        http_response(
                            200,
                            "application/octet-stream",
                            &signature_history_row_binary(),
                        )
                    } else if body.contains("SELECT evidence, evidence_snippet") {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        if fail_compromise.load(Ordering::SeqCst) {
                            http_response(500, "text/plain", b"INJECTED_COMPROMISE_QUERY_FAILURE")
                        } else {
                            let alert_id = evidence_alert_id.unwrap_or_default();
                            let payload = match compromise_row.lock().unwrap().get(&alert_id) {
                                Some(row) => compromise_context_row_binary(row),
                                None => compromise_context_header(),
                            };
                            http_response(200, "application/octet-stream", &payload)
                        }
                    } else if body.contains("FROM compromised_alerts") {
                        http_response(200, "application/octet-stream", &compromised_hits_header())
                    } else if body.contains("FROM alert_responses") {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        if fail_response.load(Ordering::SeqCst) {
                            http_response(500, "text/plain", b"INJECTED_RESPONSE_QUERY_FAILURE")
                        } else {
                            let alert_id = evidence_alert_id.unwrap_or_default();
                            let payload = match response_row.lock().unwrap().get(&alert_id) {
                                Some(row) => alert_responses_row_binary(row),
                                None => alert_responses_header(),
                            };
                            http_response(200, "application/octet-stream", &payload)
                        }
                    } else if body.contains("SELECT ts, sensor_id, alert_id") {
                        if body.contains("ORDER BY ts DESC, alert_id DESC") {
                            let payload =
                                alert_rows_binary(&related_alerts.lock().unwrap().clone());
                            http_response(200, "application/octet-stream", &payload)
                        } else {
                            let requested = parse_u64_after(body, "alert_id = ");
                            let sensor = parse_quoted_after(body, "sensor_id = '");
                            let lower = parse_i64_after(body, "ts >= fromUnixTimestamp64Micro(");
                            let upper = parse_i64_after(body, "ts < fromUnixTimestamp64Micro(");
                            let row = alerts.lock().unwrap().iter().copied().find(|alert| {
                                Some(alert.alert_id) == requested
                                    && sensor.as_deref().is_none_or(|value| value == "sensor-test")
                                    && lower.is_none_or(|value| alert.micros >= value)
                                    && upper.is_none_or(|value| alert.micros < value)
                            });
                            match row {
                                Some(alert) => http_response(
                                    200,
                                    "application/octet-stream",
                                    &alert_row_binary(alert.alert_id, alert.micros, alert.flow_id),
                                ),
                                None => {
                                    http_response(200, "application/octet-stream", &alert_header())
                                }
                            }
                        }
                    } else if body.contains("SELECT ts, alert_id, flow_id, signature_id")
                        || body.contains("FROM flows")
                        || body.contains("FROM dns")
                        || body.contains("FROM tls")
                        || body.contains("FROM http")
                    {
                        if fail_timeline.load(Ordering::SeqCst) {
                            http_response(500, "text/plain", b"INJECTED_TIMELINE_QUERY_FAILURE")
                        } else {
                            let timeline = timeline.lock().unwrap().clone();
                            let payload =
                                if body.contains("SELECT ts, alert_id, flow_id, signature_id") {
                                    timeline_alerts_binary(&timeline.alerts)
                                } else if body.contains("FROM flows") {
                                    timeline_flows_binary(&timeline.flows)
                                } else if body.contains("FROM dns") {
                                    timeline_dns_binary(&timeline.dns)
                                } else if body.contains("FROM tls") {
                                    timeline_tls_binary(&timeline.tls)
                                } else {
                                    timeline_http_binary(&timeline.http)
                                };
                            http_response(200, "application/octet-stream", &payload)
                        }
                    } else {
                        http_response(200, "application/octet-stream", &[])
                    };
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            url: format!("http://{addr}"),
            alerts,
            related_alerts,
            raw_by_alert,
            response: response_row,
            compromise: compromise_row,
            timeline,
            fail_raw,
            fail_response,
            fail_compromise,
            fail_timeline,
            related_evidence_delay_ms,
            handle,
        }
    }

    fn set_response(&self, row: FakeResponseRow) {
        self.response.lock().unwrap().insert(ALERT_ID, row);
    }

    fn set_compromise(&self, row: FakeCompromiseRow) {
        self.compromise.lock().unwrap().insert(ALERT_ID, row);
    }

    fn set_related_alert(&self, alert_id: u64) {
        let micros = self
            .alerts
            .lock()
            .unwrap()
            .first()
            .map(|alert| alert.micros - 1_000_000)
            .unwrap_or_else(alert_ts_micros);
        let mut related = self.related_alerts.lock().unwrap();
        if !related.iter().any(|alert| alert.alert_id == alert_id) {
            related.push(FakeAlert {
                alert_id,
                micros,
                flow_id: 777,
            });
        }
    }

    fn base_alert_micros(&self) -> i64 {
        self.alerts
            .lock()
            .unwrap()
            .iter()
            .find(|alert| alert.alert_id == ALERT_ID)
            .map(|alert| alert.micros)
            .expect("base fake alert")
    }

    fn set_raw_for(&self, alert_id: u64, raw: String) {
        self.raw_by_alert.lock().unwrap().insert(alert_id, raw);
    }

    fn set_response_for(&self, alert_id: u64, row: FakeResponseRow) {
        self.response.lock().unwrap().insert(alert_id, row);
    }

    fn set_compromise_for(&self, alert_id: u64, row: FakeCompromiseRow) {
        self.compromise.lock().unwrap().insert(alert_id, row);
    }

    fn set_fail_raw(&self, fail: bool) {
        self.fail_raw.store(fail, Ordering::SeqCst);
    }

    fn set_fail_response(&self, fail: bool) {
        self.fail_response.store(fail, Ordering::SeqCst);
    }

    fn set_fail_compromise(&self, fail: bool) {
        self.fail_compromise.store(fail, Ordering::SeqCst);
    }

    fn set_fail_timeline(&self, fail: bool) {
        self.fail_timeline.store(fail, Ordering::SeqCst);
    }

    fn set_related_evidence_delay_ms(&self, delay_ms: u64) {
        self.related_evidence_delay_ms
            .store(delay_ms, Ordering::SeqCst);
    }

    fn set_timeline_alert(&self, micros: i64, alert_id: u64, signature: &str) {
        self.timeline
            .lock()
            .unwrap()
            .alerts
            .push(FakeTimelineAlert {
                micros,
                alert_id,
                flow_id: 777,
                signature: signature.to_owned(),
            });
    }

    fn set_timeline_flow(&self, micros: i64, flow_state: &str) {
        self.timeline.lock().unwrap().flows.push(FakeTimelineFlow {
            micros,
            flow_id: 777,
            flow_state: flow_state.to_owned(),
        });
    }

    fn set_timeline_dns(&self, micros: i64, query: &str, answers: &[&str]) {
        self.timeline.lock().unwrap().dns.push(FakeTimelineDns {
            micros,
            flow_id: 777,
            query: query.to_owned(),
            answers: answers.iter().map(|value| (*value).to_owned()).collect(),
        });
    }

    fn set_timeline_tls(&self, micros: i64, sni: &str) {
        self.timeline.lock().unwrap().tls.push(FakeTimelineTls {
            micros,
            flow_id: 777,
            sni: sni.to_owned(),
        });
    }

    fn set_timeline_http(&self, micros: i64, hostname: &str, uri: &str) {
        self.timeline.lock().unwrap().http.push(FakeTimelineHttp {
            micros,
            flow_id: 777,
            hostname: hostname.to_owned(),
            uri: uri.to_owned(),
        });
    }

    fn set_alert_flow_id(&self, alert_id: u64, flow_id: u64) {
        let mut alerts = self.alerts.lock().unwrap();
        if let Some(alert) = alerts.iter_mut().find(|alert| alert.alert_id == alert_id) {
            alert.flow_id = flow_id;
        }
    }

    fn add_alert(&self, alert_id: u64) {
        let mut alerts = self.alerts.lock().unwrap();
        if !alerts.iter().any(|alert| alert.alert_id == alert_id) {
            alerts.push(FakeAlert {
                alert_id,
                micros: alert_ts_micros(),
                flow_id: 777,
            });
        }
    }
}

// --- fake OpenAI-compatible upstream --------------------------------------

#[derive(Debug, Clone)]
enum AiScript {
    Json {
        status: u16,
        body: String,
        delay_ms: u64,
    },
    Sse {
        parts: Vec<(String, u64)>,
        /// When set, the response declares this many bytes but closes early
        /// after writing `parts`, simulating an upstream mid-stream disconnect.
        broken_content_length: bool,
    },
    /// Sends one SSE event and holds the stream open until the client closes
    /// the connection (used to observe cancellation on shutdown).
    SseHold { first: String },
}

#[derive(Debug, Clone)]
struct AiRequest {
    path: String,
    authorization: Option<String>,
    body: Value,
}

#[derive(Default)]
struct FakeAiState {
    scripts: VecDeque<AiScript>,
    requests: Vec<AiRequest>,
    cancelled_streams: usize,
    cancel_notify: Arc<tokio::sync::Notify>,
}

struct FakeAi {
    base_url: String,
    state: Arc<Mutex<FakeAiState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FakeAi {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FakeAi {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(FakeAiState::default()));
        let shared = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let state = Arc::clone(&shared);
                tokio::spawn(async move {
                    let request = read_http_request(&mut stream).await;
                    let (headers_part, body_part) =
                        request.split_once("\r\n\r\n").unwrap_or((&request, ""));
                    let first_line = headers_part.lines().next().unwrap_or_default();
                    let path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_owned();
                    let authorization = headers_part.lines().find_map(|line| {
                        line.to_ascii_lowercase()
                            .starts_with("authorization:")
                            .then(|| line.split_once(':').map(|(_, v)| v.trim().to_owned()))
                            .flatten()
                    });
                    let body: Value = serde_json::from_str(body_part).unwrap_or(Value::Null);
                    let script = {
                        let mut guard = state.lock().unwrap();
                        guard.requests.push(AiRequest {
                            path,
                            authorization,
                            body,
                        });
                        guard.scripts.pop_front()
                    };
                    let Some(script) = script else {
                        let body = b"no script queued";
                        let _ = stream
                            .write_all(&http_response(500, "text/plain", body))
                            .await;
                        let _ = stream.shutdown().await;
                        return;
                    };
                    match script {
                        AiScript::Json {
                            status,
                            body,
                            delay_ms,
                        } => {
                            if delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            let _ = stream
                                .write_all(&http_response(
                                    status,
                                    "application/json",
                                    body.as_bytes(),
                                ))
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        AiScript::Sse {
                            parts,
                            broken_content_length,
                        } => {
                            let declared = if broken_content_length {
                                Some(parts.iter().map(|(part, _)| part.len()).sum::<usize>() + 512)
                            } else {
                                None
                            };
                            let header = match declared {
                                Some(length) => format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
                                ),
                                None => {
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                                        .to_owned()
                                }
                            };
                            let _ = stream.write_all(header.as_bytes()).await;
                            for (part, delay_ms) in parts {
                                let _ = stream.write_all(part.as_bytes()).await;
                                let _ = stream.flush().await;
                                if delay_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                }
                            }
                            let _ = stream.shutdown().await;
                        }
                        AiScript::SseHold { first } => {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                            if stream.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            if stream.write_all(first.as_bytes()).await.is_err() {
                                return;
                            }
                            if stream.flush().await.is_err() {
                                return;
                            }
                            // Wait for the client to drop the response stream;
                            // reqwest closes the connection, so read returns 0.
                            let mut buf = [0u8; 64];
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) | Err(_) => {
                                        {
                                            let mut guard = state.lock().unwrap();
                                            guard.cancelled_streams += 1;
                                            guard.cancel_notify.notify_one();
                                        }
                                        return;
                                    }
                                    Ok(_) => {}
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            base_url: format!("http://{addr}/v1"),
            state,
            handle,
        }
    }

    fn push(&self, script: AiScript) {
        self.state.lock().unwrap().scripts.push_back(script);
    }

    fn push_json(&self, content: &str) {
        let body = json!({"choices": [{"message": {"content": content}}]}).to_string();
        self.push(AiScript::Json {
            status: 200,
            body,
            delay_ms: 0,
        });
    }

    fn push_json_status(&self, status: u16, body: &str) {
        self.push(AiScript::Json {
            status,
            body: body.to_owned(),
            delay_ms: 0,
        });
    }

    fn push_json_with_finish(&self, content: &str, finish_reason: Option<&str>) {
        let mut choice = json!({"message": {"content": content}});
        if let Some(reason) = finish_reason {
            choice["finish_reason"] = json!(reason);
        }
        let body = json!({"choices": [choice]}).to_string();
        self.push(AiScript::Json {
            status: 200,
            body,
            delay_ms: 0,
        });
    }

    fn push_json_delayed(&self, content: &str, delay_ms: u64) {
        let body = json!({"choices": [{"message": {"content": content}}]}).to_string();
        self.push(AiScript::Json {
            status: 200,
            body,
            delay_ms,
        });
    }

    fn push_sse(&self, parts: &[(&str, u64)]) {
        self.push(AiScript::Sse {
            parts: parts
                .iter()
                .map(|(text, delay)| ((*text).to_owned(), *delay))
                .collect(),
            broken_content_length: false,
        });
    }

    fn push_sse_broken(&self, parts: &[(&str, u64)]) {
        self.push(AiScript::Sse {
            parts: parts
                .iter()
                .map(|(text, delay)| ((*text).to_owned(), *delay))
                .collect(),
            broken_content_length: true,
        });
    }

    async fn wait_for_cancelled_stream(&self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let (cancelled, notify) = {
                let guard = self.state.lock().unwrap();
                (
                    guard.cancelled_streams > 0,
                    Arc::clone(&guard.cancel_notify),
                )
            };
            if cancelled {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, notify.notified())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    fn requests(&self) -> Vec<AiRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    fn request_count(&self) -> usize {
        self.state.lock().unwrap().requests.len()
    }
}

fn verdict_content(verdict: &str, confidence: u8, summary: &str) -> String {
    json!({
        "verdict": verdict,
        "confidence": confidence,
        "summary": summary,
        "reasons": ["reason one", "reason two"],
        "suggested_action": "check host",
        "missing_context": []
    })
    .to_string()
}

// --- HTTP test helpers -----------------------------------------------------

async fn login(app: &Router, user: &str) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": user, "password": PASSWORD}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {user}");
    let raw = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    raw.split(';').next().unwrap().to_owned()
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

fn json_request(method: &str, uri: &str, body: Value) -> Request<Body> {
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

async fn call(
    app: &Router,
    cookie: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> axum::http::Response<Body> {
    let request = match body {
        Some(body) => json_request(method, uri, body),
        None => empty_request(method, uri),
    };
    app.clone()
        .oneshot(with_cookie(request, cookie))
        .await
        .unwrap()
}

async fn body_json(response: axum::http::Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 10 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn body_text(response: axum::http::Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 10 << 20)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn parse_sse(text: &str) -> Vec<(String, Value)> {
    let mut events = Vec::new();
    let mut event = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    let dispatch =
        |event: &mut String, data_lines: &mut Vec<String>, events: &mut Vec<(String, Value)>| {
            if data_lines.is_empty() {
                event.clear();
                return;
            }
            let data = data_lines.join("\n");
            data_lines.clear();
            let name = std::mem::take(event);
            let value = serde_json::from_str(&data).unwrap_or(Value::String(data));
            events.push((name, value));
        };
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            dispatch(&mut event, &mut data_lines, &mut events);
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(value) = line.strip_prefix("event:") {
            event = value.trim().to_owned();
        } else if let Some(value) = line.strip_prefix("data:") {
            data_lines.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
        }
    }
    dispatch(&mut event, &mut data_lines, &mut events);
    events
}

async fn audit_rows(pool: &sqlx::SqlitePool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT action, result, details FROM audit_log \
         WHERE action LIKE 'alert.ai.%' ORDER BY rowid ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

// --- tests -----------------------------------------------------------------

#[tokio::test]
async fn unconfigured_ai_reports_unavailable() {
    let variants = [
        ("disabled", AiConfig::default(), "AI 研判尚未启用"),
        (
            "missing_base_url",
            AiConfig {
                enabled: true,
                base_url: String::new(),
                model: "gpt-test".to_owned(),
                ..AiConfig::default()
            },
            "缺少 base_url",
        ),
        (
            "missing_model",
            AiConfig {
                enabled: true,
                base_url: "http://127.0.0.1:1/v1".to_owned(),
                model: " ".to_owned(),
                ..AiConfig::default()
            },
            "缺少 model",
        ),
    ];
    for (tag, ai, expected_message) in variants {
        let ch = FakeClickHouse::start().await;
        let test = create_app(&ch.url, ai).await;
        let analyst = login(&test.app, "analyst1").await;
        let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/424242/ai", None).await;
        assert_eq!(response.status(), StatusCode::OK, "{tag}");
        let body = body_json(response).await;
        assert_eq!(body["available"], false, "{tag}: {body}");
        assert_eq!(body["alert_id"], "424242", "{tag}");
        assert!(body["verdict"].is_null(), "{tag}");
        assert_eq!(body["messages"].as_array().unwrap().len(), 0, "{tag}");

        let response = call(
            &test.app,
            &analyst,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{tag}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "unavailable", "{tag}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains(expected_message), "{tag}: {message}");
    }
}

#[tokio::test]
async fn viewer_reads_thread_but_writes_are_forbidden() {
    let ch = FakeClickHouse::start().await;
    let test = create_app(&ch.url, ai_config("http://127.0.0.1:1/v1", 5)).await;
    let viewer = login(&test.app, "viewer1").await;

    let response = call(&test.app, &viewer, "GET", "/api/v1/alerts/424242/ai", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["available"], true);

    for (method, uri, body) in [
        ("POST", "/api/v1/alerts/424242/ai/analyze", None),
        (
            "POST",
            "/api/v1/alerts/424242/ai/messages",
            Some(json!({"question": "为什么？"})),
        ),
        ("DELETE", "/api/v1/alerts/424242/ai", None),
    ] {
        let response = call(&test.app, &viewer, method, uri, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn analyst_analyze_success_persists_verdict_and_context() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("true_positive", 92, "确认存在攻击行为");
    ai.push_json(&raw);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    assert_eq!(body["verdict"]["verdict"], "true_positive");
    assert_eq!(body["verdict"]["confidence"], 92);
    assert_eq!(body["verdict"]["summary"], "确认存在攻击行为");
    assert_eq!(body["raw"], raw);
    assert_eq!(body["message"]["kind"], "verdict");
    assert_eq!(body["message"]["content"], raw);
    assert_eq!(body["message"]["alert_id"], "424242");
    assert_eq!(body["message"]["complete"], true);
    assert!(body["context"]["alert"].get("alert_id").is_none());
    assert!(body["context"]["alert"].get("flow_id").is_none());
    assert!(body["context"]["alert"].get("pcap_ref").is_none());
    assert_eq!(body["context"]["alert"]["signature"], "ET TEST AI Alert");
    assert!(body["context"]["alert"].get("triage_status").is_none());
    let triage = body["context"]["triage"].as_object().unwrap();
    let mut keys: Vec<&str> = triage.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["assignee", "note", "status", "updated_at"]);
    assert!(triage.get("assignee_id").is_none());
    assert_eq!(body["context"]["related"]["window_seconds"], 3600);
    assert_eq!(body["context"]["signature_history"]["window_hours"], 168);
    assert_eq!(body["context"]["signature_history"]["alerts"], 5);

    let context_text = body["context"].to_string();
    assert!(!context_text.contains(RAW_EVE_MARKER), "{context_text}");
    assert!(!context_text.contains("raw"), "{context_text}");

    // Stored context_json is byte-equivalent JSON to the response context.
    let stored_context: String = sqlx::query_scalar(
        "SELECT context_json FROM alert_ai_messages WHERE alert_id = '424242' AND kind = 'verdict'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    let stored_value: Value = serde_json::from_str(&stored_context).unwrap();
    assert_eq!(stored_value, body["context"]);
    assert!(!stored_context.contains(RAW_EVE_MARKER), "{stored_context}");

    // The fake upstream received the key in the Authorization header and a
    // prompt/context payload without any temperature/response_format fields.
    let requests = ai.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some(format!("Bearer {AI_SECRET}").as_str())
    );
    assert_eq!(requests[0].path, "/v1/chat/completions");
    assert_eq!(requests[0].body["stream"], false);
    assert!(requests[0].body.get("temperature").is_none());
    assert!(requests[0].body.get("response_format").is_none());

    // GET returns the stored verdict; viewer can read the same thread.
    let viewer = login(&test.app, "viewer1").await;
    let response = call(&test.app, &viewer, "GET", "/api/v1/alerts/424242/ai", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let thread = body_json(response).await;
    assert_eq!(thread["available"], true);
    assert_eq!(thread["verdict"]["raw"], raw);
    assert_eq!(thread["verdict"]["parsed"]["verdict"], "true_positive");
    assert_eq!(thread["verdict"]["model"], "gpt-test");
    assert!(thread["verdict"]["message_id"].is_string());
    assert!(thread["verdict"].get("id").is_none());
    assert!(thread["verdict"].get("verdict").is_none());
    let messages = thread["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1, "{thread}");
    assert_eq!(messages[0]["kind"], "verdict");
    assert_eq!(messages[0]["content"], raw);
    assert_eq!(messages[0]["actor_id"], Value::Null);
    assert_eq!(messages[0]["actor_name"], Value::Null);
    assert_eq!(messages[0]["context_json"], body["context"]);

    // Invalid alert id follows get_alert's 400 field convention.
    let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/abc/ai", None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "alert_id");
}

#[tokio::test]
async fn analyze_context_includes_sanitized_response_and_compromise() {
    let ch = FakeClickHouse::start().await;
    ch.set_response(FakeResponseRow {
        http_status: 200,
        content_type: "text/plain".to_owned(),
        response_length: 8192,
        excerpt: "uid=0(root)\nAuthorization: Bearer RESP_SECRET\npassword=RESP_PASS".to_owned(),
        truncated: 1,
    });
    ch.set_compromise(FakeCompromiseRow {
        evidence: "id_root,response,-".to_owned(),
        evidence_snippet: "uid=0(root)\nAuthorization: Bearer COMP_SECRET".to_owned(),
    });
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("true_positive", 95, "响应内容命中高危取证特征");
    ai.push_json(&raw);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    let response_ctx = &body["context"]["response"];
    assert_eq!(response_ctx["http_status"], 200, "{response_ctx}");
    assert_eq!(response_ctx["content_type"], "text/plain", "{response_ctx}");
    assert_eq!(response_ctx["response_length"], 8192, "{response_ctx}");
    assert_eq!(response_ctx["db_truncated"], true, "{response_ctx}");
    assert_eq!(response_ctx["context_truncated"], false, "{response_ctx}");
    let excerpt = response_ctx["excerpt"].as_str().unwrap();
    assert!(excerpt.contains("Authorization: [REDACTED]"), "{excerpt}");
    assert!(excerpt.contains("password=[REDACTED]"), "{excerpt}");
    assert!(!excerpt.contains("RESP_SECRET"), "{excerpt}");
    assert!(!excerpt.contains("RESP_PASS"), "{excerpt}");
    assert!(!excerpt.contains("]]"), "{excerpt}");

    let compromise = &body["context"]["compromise"];
    assert_eq!(compromise["host_compromised"], true, "{compromise}");
    assert_eq!(compromise["evidence"], "id_root,response,-", "{compromise}");
    let snippet = compromise["evidence_snippet"].as_str().unwrap();
    assert!(snippet.contains("Authorization: [REDACTED]"), "{snippet}");
    assert!(!snippet.contains("COMP_SECRET"), "{snippet}");
    assert_eq!(
        compromise["evidence_snippet_truncated"], false,
        "{compromise}"
    );

    let context_text = body["context"].to_string();
    assert!(!context_text.contains("RESP_SECRET"), "{context_text}");
    assert!(!context_text.contains("RESP_PASS"), "{context_text}");
    assert!(!context_text.contains("COMP_SECRET"), "{context_text}");

    let stored_context: String = sqlx::query_scalar(
        "SELECT context_json FROM alert_ai_messages WHERE alert_id = '424242' AND kind = 'verdict'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    let stored_value: Value = serde_json::from_str(&stored_context).unwrap();
    assert_eq!(stored_value, body["context"]);

    let requests = ai.requests();
    let system = requests[0].body["messages"][0]["content"].as_str().unwrap();
    let data = requests[0].body["messages"][1]["content"].as_str().unwrap();
    assert!(system.contains("response.excerpt"), "{system}");
    assert!(system.contains("compromise.evidence_snippet"), "{system}");
    assert!(data.contains("<alert_context>"), "{data}");
    for needle in [
        "\"response\"",
        "\"compromise\"",
        "\"http_status\":200",
        "\"db_truncated\":true",
        "id_root,response,-",
        "[REDACTED]",
        "response_length",
        "evidence_snippet",
        "\"timeline\"",
        "\"window_seconds\":3600",
    ] {
        assert!(data.contains(needle), "missing {needle:?} in {data}");
    }
    assert_eq!(body["context"]["timeline"]["counts"]["alerts"], 0);
    assert_eq!(
        body["context"]["timeline"]["events"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(body["context"]["timeline"]["truncated"], false);
    assert!(!system.contains("RESP_SECRET"));
    assert!(!system.contains("COMP_SECRET"));
    assert!(!data.contains("RESP_SECRET"));
    assert!(!data.contains("RESP_PASS"));
    assert!(!data.contains("COMP_SECRET"));
    assert!(!data.contains("]]"), "{data}");
}

#[tokio::test]
async fn analyze_degrades_gracefully_when_response_or_compromise_query_fails() {
    for (fail_response, fail_compromise) in [(true, false), (false, true), (true, true)] {
        let ch = FakeClickHouse::start().await;
        ch.set_response(FakeResponseRow {
            http_status: 200,
            content_type: "text/plain".to_owned(),
            response_length: 1234,
            excerpt: "Authorization: Bearer DEGRADE_RESP_SECRET".to_owned(),
            truncated: 0,
        });
        ch.set_compromise(FakeCompromiseRow {
            evidence: "id_root,response,-".to_owned(),
            evidence_snippet: "Authorization: Bearer DEGRADE_COMP_SECRET".to_owned(),
        });
        ch.set_fail_response(fail_response);
        ch.set_fail_compromise(fail_compromise);
        let ai = FakeAi::start().await;
        let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
        let analyst = login(&test.app, "analyst1").await;

        let raw = verdict_content("uncertain", 60, "证据查询部分失败仍可研判");
        ai.push_json(&raw);
        let response = call(
            &test.app,
            &analyst,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await;
        let status = response.status();
        let debug_body = body_text(response).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "fail_response={fail_response} fail_compromise={fail_compromise}: {debug_body}"
        );
        let body: Value = serde_json::from_str(&debug_body).unwrap();
        assert_eq!(body["verdict"]["verdict"], "uncertain");
        assert_eq!(body["raw"], raw);
        if fail_response {
            assert!(
                body["context"].get("response").is_none(),
                "failed response lookup must omit response key: {body}"
            );
        } else {
            assert!(
                body["context"]["response"].is_object(),
                "successful response lookup must be present: {body}"
            );
        }
        if fail_compromise {
            assert!(
                body["context"].get("compromise").is_none(),
                "failed compromise lookup must omit compromise key: {body}"
            );
        } else {
            assert!(
                body["context"]["compromise"].is_object(),
                "successful compromise lookup must be present: {body}"
            );
        }
        let context_text = body["context"].to_string();
        assert!(!context_text.contains("INJECTED_"), "{context_text}");
        assert!(!context_text.contains("DEGRADE_RESP_SECRET"));
        assert!(!context_text.contains("DEGRADE_COMP_SECRET"));

        let stored_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM alert_ai_messages \
             WHERE alert_id = '424242' AND kind = 'verdict'",
        )
        .fetch_one(test.store.pool())
        .await
        .unwrap();
        assert_eq!(stored_count, 1);

        let requests = ai.requests();
        assert_eq!(requests.len(), 1);
        let messages = requests[0].body["messages"].to_string();
        assert!(messages.contains("<alert_context>"), "{messages}");
        for forbidden in [
            "INJECTED_RESPONSE_QUERY_FAILURE",
            "INJECTED_COMPROMISE_QUERY_FAILURE",
            "failed to query",
            "DEGRADE_RESP_SECRET",
            "DEGRADE_COMP_SECRET",
        ] {
            assert!(
                !messages.contains(forbidden),
                "leaked {forbidden}: {messages}"
            );
        }
    }
}

#[tokio::test]
async fn analyze_degrades_gracefully_when_timeline_query_fails() {
    let ch = FakeClickHouse::start().await;
    ch.set_response(FakeResponseRow {
        http_status: 200,
        content_type: "text/plain".to_owned(),
        response_length: 100,
        excerpt: "Authorization: Bearer TIMELINE_DEGRADE_SECRET".to_owned(),
        truncated: 0,
    });
    ch.set_compromise(FakeCompromiseRow {
        evidence: "id_root,response,-".to_owned(),
        evidence_snippet: "uid=0(root)".to_owned(),
    });
    ch.set_fail_timeline(true);
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("true_positive", 88, "时间线失败不影响主证据");
    ai.push_json(&raw);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    assert!(body["context"].get("timeline").is_none(), "{body}");
    assert!(body["context"]["response"].is_object(), "{body}");
    assert!(body["context"]["compromise"].is_object(), "{body}");
    let context_text = body["context"].to_string();
    assert!(!context_text.contains("INJECTED_TIMELINE_QUERY_FAILURE"));
    assert!(!context_text.contains("timeline query failed"));
    assert!(!context_text.contains("TIMELINE_DEGRADE_SECRET"));

    let stored_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_ai_messages WHERE alert_id = '424242' AND kind = 'verdict'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert_eq!(stored_count, 1);

    let requests = ai.requests();
    let messages = requests[0].body["messages"].to_string();
    assert!(!messages.contains("INJECTED_TIMELINE_QUERY_FAILURE"));
    assert!(!messages.contains("timeline query failed"));
}

#[tokio::test]
async fn analyze_omits_timeline_when_flow_id_is_zero() {
    let ch = FakeClickHouse::start().await;
    ch.set_alert_flow_id(ALERT_ID, 0);
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("uncertain", 50, "无真实 flow id");
    ai.push_json(&raw);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    assert!(body["context"].get("timeline").is_none(), "{body}");
    assert_eq!(body["verdict"]["verdict"], "uncertain");
}

#[tokio::test]
async fn upstream_errors_are_readable_and_hide_secret_and_body() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    for (status, expected_part) in [
        (401, "AI 服务认证失败（上游 401），请管理员检查 AI 配置"),
        (403, "AI 服务认证失败（上游 403），请管理员检查 AI 配置"),
        (500, "AI 服务暂时不可用（上游 500）"),
    ] {
        ai.push_json_status(status, "UPSTREAM_BODY_SECRET");
        let response = call(
            &test.app,
            &analyst,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{status}"
        );
        let text = body_text(response).await;
        assert!(text.contains(expected_part), "{status}: {text}");
        assert!(!text.contains(AI_SECRET), "{status}: {text}");
        assert!(!text.contains("UPSTREAM_BODY_SECRET"), "{status}: {text}");
    }

    // All failed analyze calls also produced failure audit rows.
    let rows = audit_rows(test.store.pool()).await;
    assert!(
        rows.iter()
            .filter(|(action, result, _)| action == "alert.ai.analyze" && result == "failure")
            .count()
            >= 3,
        "{rows:?}"
    );

    // Timeout (dedicated app with ai.timeout_secs = 1; upstream delays 1.5s).
    let ai_timeout = FakeAi::start().await;
    let test_timeout = create_app(&ch.url, ai_config(&ai_timeout.base_url, 1)).await;
    let analyst_timeout = login(&test_timeout.app, "analyst1").await;
    ai_timeout.push(AiScript::Json {
        status: 200,
        body: json!({"choices": [{"message": {"content": "{}"}}]}).to_string(),
        delay_ms: 1500,
    });
    let response = call(
        &test_timeout.app,
        &analyst_timeout,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("AI 服务响应超时"), "{text}");
    assert!(!text.contains(AI_SECRET), "{text}");
    let rows = audit_rows(test_timeout.store.pool()).await;
    assert!(
        rows.iter()
            .any(|(action, result, _)| action == "alert.ai.analyze" && result == "failure"),
        "{rows:?}"
    );
}

#[tokio::test]
async fn follow_up_streams_sse_persists_and_validates_question() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    // No verdict yet: ask is a state conflict.
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": "先问一下"})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "conflict");

    // Empty/oversized/blank questions are 400 before any upstream call.
    for question in [String::new(), "   ".to_owned(), "字".repeat(4001)] {
        let response = call(
            &test.app,
            &analyst,
            "POST",
            "/api/v1/alerts/424242/ai/messages",
            Some(json!({"question": question})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], "question");
    }
    assert_eq!(ai.request_count(), 0, "validation must not call upstream");

    // First verdict succeeds.
    ai.push_json(&verdict_content("uncertain", 55, "需要进一步确认"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Streaming follow-up: two delta events and one done event.
    ai.push_sse(&[
        (
            "data: {\"choices\":[{\"delta\":{\"content\":\"第一段\"}}]}\n\n",
            0,
        ),
        (
            "data: {\"choices\":[{\"delta\":{\"content\":\"第二段\"}}]}\n\n",
            0,
        ),
        ("data: [DONE]\n\n", 0),
    ]);
    let question = "为什么判定为不确定？秘密问题内容";
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": question})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        content_type.starts_with("text/event-stream"),
        "{content_type}"
    );
    assert_eq!(
        response
            .headers()
            .get("x-accel-buffering")
            .and_then(|value| value.to_str().ok()),
        Some("no")
    );
    assert!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("no-cache")),
        "cache-control must disable caching"
    );
    let text = body_text(response).await;
    let events = parse_sse(&text);
    let delta_texts: Vec<String> = events
        .iter()
        .filter(|(name, _)| name == "delta")
        .filter_map(|(_, data)| data["text"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(delta_texts, vec!["第一段", "第二段"], "{events:?}");
    let terminal: Vec<_> = events
        .iter()
        .filter(|(name, _)| name == "done" || name == "error")
        .collect();
    assert_eq!(terminal.len(), 1, "{events:?}");
    assert_eq!(terminal[0].0, "done");
    let done_message = &terminal[0].1["message"];
    assert_eq!(done_message["kind"], "answer");
    assert_eq!(done_message["content"], "第一段第二段");
    assert_eq!(done_message["complete"], true);

    // Refresh shows verdict + question (with asker username) + completed answer.
    let viewer = login(&test.app, "viewer1").await;
    let response = call(&test.app, &viewer, "GET", "/api/v1/alerts/424242/ai", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let thread = body_json(response).await;
    let messages = thread["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3, "{thread}");
    assert_eq!(messages[0]["kind"], "verdict");
    assert_eq!(messages[0]["actor_id"], Value::Null);
    assert_eq!(
        messages[0]["context_json"]["alert"]["signature"],
        "ET TEST AI Alert"
    );
    assert_eq!(messages[1]["kind"], "question");
    assert_eq!(messages[1]["content"], question);
    assert_eq!(messages[1]["actor_name"], "analyst1");
    assert!(messages[1]["actor_id"].is_string());
    assert_eq!(messages[1]["complete"], true);
    assert_eq!(messages[2]["kind"], "answer");
    assert_eq!(messages[2]["content"], "第一段第二段");
    assert_eq!(messages[2]["complete"], true);
    assert_eq!(messages[2]["actor_id"], Value::Null);
    assert_eq!(messages[2]["actor_name"], Value::Null);

    // Prompt sent to the upstream included the stored context and history.
    let requests = ai.requests();
    let ask_request = requests.last().unwrap();
    assert_eq!(ask_request.body["stream"], true);
    let prompt_text = ask_request.body["messages"].to_string();
    assert!(prompt_text.contains("<alert_context>"), "{prompt_text}");
    assert!(prompt_text.contains("ET TEST AI Alert"), "{prompt_text}");
    assert!(prompt_text.contains("需要进一步确认"), "{prompt_text}");
    assert!(prompt_text.contains(question), "{prompt_text}");
}

#[tokio::test]
async fn shutdown_cancels_follow_up_stream_cleans_up_and_audits_once() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 15)).await;
    let analyst = login(&test.app, "analyst1").await;

    ai.push_json(&verdict_content("uncertain", 50, "初步结论"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let question = "关闭流时不应写入审计的问题原文";
    let partial = "部分回答内容";
    let first_delta = format!(
        "data: {}\n\n",
        json!({"choices": [{"delta": {"content": partial}}]})
    );
    ai.push(AiScript::SseHold { first: first_delta });

    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": question})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Read only until the first delta arrives; the mock then holds the stream.
    use tokio_stream::StreamExt;

    let mut body_stream = response.into_body().into_data_stream();
    let mut received = String::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !received.contains(partial) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "first delta never arrived: {received:?}"
        );
        let chunk = tokio::time::timeout(remaining, body_stream.next())
            .await
            .expect("timed out waiting for first delta")
            .expect("SSE response ended before first delta")
            .expect("SSE body read failed");
        received.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(received.contains("event: delta"), "{received:?}");
    assert!(!received.contains("event: done"), "{received:?}");
    assert_eq!(ai.request_count(), 2, "verdict + follow-up upstream calls");

    // Shutdown must end the SSE body promptly without a terminal event.
    test.shutdown.trigger();
    let rest = tokio::time::timeout(Duration::from_secs(2), async {
        let mut rest = String::new();
        while let Some(chunk) = body_stream.next().await {
            rest.push_str(&String::from_utf8_lossy(
                &chunk.expect("SSE body read failed"),
            ));
        }
        rest
    })
    .await
    .expect("SSE response did not end after shutdown");
    assert!(!rest.contains("event: done"), "{rest:?}");
    assert!(!rest.contains("event: error"), "{rest:?}");

    assert!(
        ai.wait_for_cancelled_stream(Duration::from_secs(2)).await,
        "upstream stream was not cancelled on shutdown"
    );

    // The shutdown task drops tx before cleanup; wait for the failure audit
    // row (written after the incomplete answer row is deleted).
    let deadline = Instant::now() + Duration::from_secs(2);
    let rows = loop {
        let rows = audit_rows(test.store.pool()).await;
        if rows
            .iter()
            .any(|(action, result, _)| action == "alert.ai.ask" && result == "failure")
        {
            break rows;
        }
        assert!(
            Instant::now() < deadline,
            "shutdown did not record a failure audit row: {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let ask_failures: Vec<_> = rows
        .iter()
        .filter(|(action, result, _)| action == "alert.ai.ask" && result == "failure")
        .collect();
    assert_eq!(ask_failures.len(), 1, "{rows:?}");
    assert!(
        rows.iter()
            .all(|(action, result, _)| !(action == "alert.ai.ask" && result == "success")),
        "{rows:?}"
    );
    let details = ask_failures[0].2.as_deref().unwrap();
    let parsed: Value = serde_json::from_str(details).unwrap();
    assert_eq!(parsed["question_chars"], question.chars().count());
    assert!(!details.contains(question), "{details}");
    assert!(!details.contains(partial), "{details}");

    // Question row is kept; the incomplete answer row is deleted.
    let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/424242/ai", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let thread = body_json(response).await;
    let messages = thread["messages"].as_array().unwrap();
    assert!(
        messages.iter().all(|message| message["kind"] != "answer"),
        "incomplete answer row must be deleted: {thread}"
    );
    let stored_question = messages
        .iter()
        .find(|message| message["kind"] == "question")
        .expect("question row must be kept");
    assert_eq!(stored_question["content"], question);
}

#[tokio::test]
async fn upstream_mid_stream_disconnect_saves_partial_incomplete_answer() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    ai.push_json(&verdict_content("uncertain", 50, "初步结论"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    ai.push_sse_broken(&[(
        "data: {\"choices\":[{\"delta\":{\"content\":\"部分回答\"}}]}\n\n",
        0,
    )]);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": "继续"})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = parse_sse(&body_text(response).await);
    assert!(events.iter().any(|(name, _)| name == "delta"), "{events:?}");
    let errors: Vec<_> = events.iter().filter(|(name, _)| name == "error").collect();
    assert_eq!(errors.len(), 1, "{events:?}");
    assert_eq!(errors[0].1["error"]["code"], "unavailable");

    let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/424242/ai", None).await;
    let thread = body_json(response).await;
    let messages = thread["messages"].as_array().unwrap();
    let answer = messages
        .iter()
        .find(|message| message["kind"] == "answer")
        .unwrap();
    assert_eq!(answer["content"], "部分回答");
    assert_eq!(answer["complete"], false);

    // Upstream failure path records a failure audit row without question text.
    let rows = audit_rows(test.store.pool()).await;
    let ask_failure = rows
        .iter()
        .find(|(action, result, _)| action == "alert.ai.ask" && result == "failure")
        .expect("ask failure audit row");
    let details = ask_failure.2.as_deref().unwrap();
    assert!(details.contains("question_chars"), "{details}");
    assert!(!details.contains("继续"), "{details}");
}

#[tokio::test]
async fn same_alert_conflict_and_global_concurrency_two() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    // Same-alert conflict while the first analyze is in flight.
    ai.push_json_delayed(&verdict_content("true_positive", 80, "慢响应"), 600);
    let first_app = test.app.clone();
    let first_cookie = analyst.clone();
    let first = tokio::spawn(async move {
        call(
            &first_app,
            &first_cookie,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await
    });
    let deadline = Instant::now() + TEST_WAIT_DEADLINE;
    while ai.request_count() == 0 {
        assert!(
            Instant::now() < deadline,
            "first analyze never reached upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["error"]["message"], "该告警正在研判中，请稍后重试");

    // DELETE shares the same per-alert gate: it conflicts while analyze is in
    // flight and can clear the thread after analyze finishes.
    let response = call(
        &test.app,
        &analyst,
        "DELETE",
        "/api/v1/alerts/424242/ai",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["error"]["message"], "该告警正在研判中，请稍后重试");

    let response = first.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(ai.requests().len(), 1);
    let response = call(
        &test.app,
        &analyst,
        "DELETE",
        "/api/v1/alerts/424242/ai",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["deleted"], 1);

    // Global concurrency: three distinct alerts start together, but only two
    // reach the upstream until one finishes (the global gate holds 2).
    for alert_id in [101u64, 102, 103] {
        ch.add_alert(alert_id);
    }
    let ai2 = FakeAi::start().await;
    let test2 = create_app(&ch.url, ai_config(&ai2.base_url, 5)).await;
    let analyst2 = login(&test2.app, "analyst1").await;
    ai2.push_json_delayed(&verdict_content("uncertain", 50, "并发1"), 700);
    ai2.push_json_delayed(&verdict_content("uncertain", 50, "并发2"), 700);
    ai2.push_json(&verdict_content("uncertain", 50, "并发3"));
    let mut handles = Vec::new();
    for alert_id in [101u64, 102, 103] {
        let app = test2.app.clone();
        let cookie = analyst2.clone();
        handles.push(tokio::spawn(async move {
            call(
                &app,
                &cookie,
                "POST",
                &format!("/api/v1/alerts/{alert_id}/ai/analyze"),
                None,
            )
            .await
        }));
    }
    let deadline = Instant::now() + TEST_WAIT_DEADLINE;
    while ai2.request_count() < 2 {
        assert!(
            Instant::now() < deadline,
            "two concurrent requests never reached upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(ai2.request_count(), 2, "third request must wait for a slot");
    for handle in handles {
        let response = handle.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(ai2.request_count(), 3);
}

#[tokio::test]
async fn delete_clears_thread_and_audit_details_are_minimal() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let admin = login(&test.app, "admin1").await;

    ai.push_json(&verdict_content("false_positive", 88, "正常流量"));
    let response = call(
        &test.app,
        &admin,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    ai.push_sse(&[
        (
            "data: {\"choices\":[{\"delta\":{\"content\":\"回答\"}}]}\n\n",
            0,
        ),
        ("data: [DONE]\n\n", 0),
    ]);
    let question = "审计中不能出现的问题原文";
    let response = call(
        &test.app,
        &admin,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": question})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = parse_sse(&body_text(response).await);
    assert!(events.iter().any(|(name, _)| name == "done"), "{events:?}");

    let response = call(
        &test.app,
        &admin,
        "DELETE",
        "/api/v1/alerts/424242/ai",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["deleted"], 3, "{body}");

    let response = call(&test.app, &admin, "GET", "/api/v1/alerts/424242/ai", None).await;
    let thread = body_json(response).await;
    assert!(thread["verdict"].is_null());
    assert_eq!(thread["messages"].as_array().unwrap().len(), 0);

    let rows = audit_rows(test.store.pool()).await;
    for action in ["alert.ai.analyze", "alert.ai.ask", "alert.ai.clear"] {
        let matching: Vec<_> = rows
            .iter()
            .filter(|(name, result, _)| name == action && result == "success")
            .collect();
        assert!(
            !matching.is_empty(),
            "missing success audit for {action}: {rows:?}"
        );
        let details = matching.last().unwrap().2.as_deref().unwrap();
        let parsed: Value = serde_json::from_str(details).unwrap();
        let keys: Vec<&str> = parsed
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        match action {
            "alert.ai.analyze" => {
                assert_eq!(keys.len(), 3, "{parsed}");
                assert!(parsed.get("model").is_some(), "{parsed}");
                assert!(parsed.get("verdict").is_some(), "{parsed}");
                assert!(parsed.get("duration_ms").is_some(), "{parsed}");
            }
            "alert.ai.ask" => {
                assert_eq!(keys, vec!["question_chars"], "{parsed}");
                assert_eq!(parsed["question_chars"], question.chars().count());
            }
            "alert.ai.clear" => {
                assert_eq!(keys, vec!["deleted"], "{parsed}");
                assert_eq!(parsed["deleted"], 3);
            }
            _ => {}
        }
        assert!(!details.contains(question), "{details}");
        assert!(!details.contains(AI_SECRET), "{details}");
        assert!(!details.contains("RAW_EVE_MARKER"), "{details}");
        assert!(!details.contains("<alert_context>"), "{details}");
    }

    // Every audit row stays free of question/context/key data.
    for (_, _, details) in rows {
        let details = details.unwrap_or_default();
        assert!(!details.contains(question), "{details}");
        assert!(!details.contains(AI_SECRET), "{details}");
        assert!(!details.contains(RAW_EVE_MARKER), "{details}");
        assert!(!details.contains("<alert_context>"), "{details}");
    }
}

#[tokio::test]
async fn window_404_applies_to_all_four_ai_endpoints() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;
    let future =
        (Utc::now() + ChronoDuration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let later =
        (Utc::now() + ChronoDuration::hours(2)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let outside = format!("from={future}&to={later}");

    for (method, uri, body) in [
        ("GET", format!("/api/v1/alerts/424242/ai?{outside}"), None),
        ("GET", "/api/v1/alerts/999999/ai".to_owned(), None),
        (
            "GET",
            "/api/v1/alerts/424242/ai?sensor_id=other-sensor".to_owned(),
            None,
        ),
        (
            "DELETE",
            format!("/api/v1/alerts/424242/ai?{outside}"),
            None,
        ),
        ("DELETE", "/api/v1/alerts/999999/ai".to_owned(), None),
        (
            "POST",
            format!("/api/v1/alerts/424242/ai/analyze?{outside}"),
            None,
        ),
        ("POST", "/api/v1/alerts/999999/ai/analyze".to_owned(), None),
        (
            "POST",
            format!("/api/v1/alerts/424242/ai/messages?{outside}"),
            Some(json!({"question": "为什么？"})),
        ),
        (
            "POST",
            "/api/v1/alerts/999999/ai/messages".to_owned(),
            Some(json!({"question": "为什么？"})),
        ),
    ] {
        let response = call(&test.app, &analyst, method, &uri, body).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "not_found", "{method} {uri}: {body}");
    }
    assert_eq!(ai.request_count(), 0, "404 checks must run before upstream");
}

#[tokio::test]
async fn empty_sse_upstream_reports_error_and_removes_empty_answer() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    ai.push_json(&verdict_content("uncertain", 50, "初步结论"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // 200 SSE with only [DONE] is a protocol error, not an empty success.
    ai.push_sse(&[("data: [DONE]\n\n", 0)]);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/messages",
        Some(json!({"question": "继续"})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = parse_sse(&body_text(response).await);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, "error");
    assert_eq!(events[0].1["error"]["code"], "unavailable");
    assert!(
        events[0].1["error"]["message"]
            .as_str()
            .unwrap()
            .contains("响应格式错误"),
        "{events:?}"
    );

    let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/424242/ai", None).await;
    let thread = body_json(response).await;
    let messages = thread["messages"].as_array().unwrap();
    assert!(messages.iter().any(|m| m["kind"] == "question"));
    assert!(
        messages.iter().all(|m| m["kind"] != "answer"),
        "empty failed answer row must be deleted: {thread}"
    );
}

#[tokio::test]
async fn cancelled_analyze_records_failure_audit_and_releases_gate() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    ai.push_json_delayed(&verdict_content("uncertain", 50, "慢"), 500);
    let app = test.app.clone();
    let cookie = analyst.clone();
    let handle = tokio::spawn(async move {
        call(
            &app,
            &cookie,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await
    });
    let deadline = Instant::now() + TEST_WAIT_DEADLINE;
    while ai.request_count() == 0 {
        assert!(Instant::now() < deadline, "analyze never reached upstream");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle.abort();
    let _ = handle.await;

    let deadline = Instant::now() + TEST_WAIT_DEADLINE;
    loop {
        let rows = audit_rows(test.store.pool()).await;
        if rows
            .iter()
            .any(|(action, result, _)| action == "alert.ai.analyze" && result == "failure")
        {
            let (_, _, details) = rows
                .iter()
                .find(|(action, result, _)| action == "alert.ai.analyze" && result == "failure")
                .unwrap();
            let details = details.as_deref().unwrap();
            let parsed: Value = serde_json::from_str(details).unwrap();
            assert!(parsed.get("model").is_some(), "{details}");
            assert!(parsed.get("verdict").is_some(), "{details}");
            assert!(parsed.get("duration_ms").is_some(), "{details}");
            assert!(!details.contains(AI_SECRET), "{details}");
            break;
        }
        assert!(Instant::now() < deadline, "cancelled analyze did not audit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The cancelled request released both alert reservation and semaphore slot.
    ai.push_json(&verdict_content("true_positive", 90, "恢复"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn truncated_verdict_reports_clear_error_without_saving_row() {
    let ch = FakeClickHouse::start().await;
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let truncated =
        r#"{"verdict":"true_positive","confidence":90,"summary":"TRUNCATED_BODY_MARKER"#;
    ai.push_json_with_finish(truncated, Some("length"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("模型输出达到上限被截断"), "{text}");
    assert!(text.contains("ai.max_output_tokens"), "{text}");
    assert!(!text.contains(AI_SECRET), "{text}");
    assert!(!text.contains("TRUNCATED_BODY_MARKER"), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"]["code"], "unavailable");

    // No verdict row or misleading thread state is persisted.
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alert_ai_messages WHERE alert_id = '424242'")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(count, 0);
    let response = call(&test.app, &analyst, "GET", "/api/v1/alerts/424242/ai", None).await;
    let thread = body_json(response).await;
    assert!(thread["verdict"].is_null());
    assert!(thread["messages"].as_array().unwrap().is_empty());

    // The failure is still audited with only the allowed detail keys.
    let rows = audit_rows(test.store.pool()).await;
    let failure = rows
        .iter()
        .find(|(action, result, _)| action == "alert.ai.analyze" && result == "failure")
        .expect("failure audit row");
    let details = failure.2.as_deref().unwrap();
    let parsed_details: Value = serde_json::from_str(details).unwrap();
    let mut keys: Vec<&str> = parsed_details
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["duration_ms", "model", "verdict"], "{details}");
    assert!(parsed_details["verdict"].is_null(), "{details}");
    assert!(!details.contains(AI_SECRET), "{details}");
    assert!(!details.contains("TRUNCATED_BODY_MARKER"), "{details}");

    // Content filter also yields a clear unavailable error, not a raw format error.
    ai.push_json_with_finish("blocked content", Some("content_filter"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("内容安全策略"), "{text}");
    assert!(!text.contains(AI_SECRET), "{text}");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alert_ai_messages WHERE alert_id = '424242'")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(count, 0);

    // Real OpenAI-compatible content_filter/length responses may carry
    // message.content = null (or omit message entirely); keep finish_reason.
    let null_filter = json!({
        "choices": [{"message": {"content": null}, "finish_reason": "content_filter"}]
    })
    .to_string();
    ai.push(AiScript::Json {
        status: 200,
        body: null_filter,
        delay_ms: 0,
    });
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("内容安全策略"), "{text}");
    assert!(!text.contains(AI_SECRET), "{text}");

    let null_length = json!({
        "choices": [{"message": {"content": null}, "finish_reason": " LENGTH "}]
    })
    .to_string();
    ai.push(AiScript::Json {
        status: 200,
        body: null_length,
        delay_ms: 0,
    });
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("模型输出达到上限被截断"), "{text}");
    assert!(!text.contains(AI_SECRET), "{text}");

    let missing_message = json!({"choices": [{"finish_reason": "length"}]}).to_string();
    ai.push(AiScript::Json {
        status: 200,
        body: missing_message,
        delay_ms: 0,
    });
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_text(response).await;
    assert!(text.contains("模型输出达到上限被截断"), "{text}");

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alert_ai_messages WHERE alert_id = '424242'")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(count, 0);

    // A normal missing-finish_reason parse failure still persists raw with verdict:null.
    ai.push_json_with_finish("not a json verdict", None);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert!(body["verdict"].is_null());
    assert_eq!(body["raw"], "not a json verdict");

    // If the verdict parsed before finish_reason=length, it is still a valid
    // complete verdict and is stored normally.
    let complete_before_length = verdict_content("true_positive", 90, "complete before length");
    ai.push_json_with_finish(&complete_before_length, Some("length"));
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["verdict"]["verdict"], "true_positive");
    assert_eq!(body["raw"], complete_before_length);

    // All analyze failure audit rows keep only the allowed detail keys.
    let rows = audit_rows(test.store.pool()).await;
    for (action, result, details) in &rows {
        if action == "alert.ai.analyze" && result == "failure" {
            let details = details.as_deref().unwrap();
            let parsed: Value = serde_json::from_str(details).unwrap();
            let mut keys: Vec<&str> = parsed
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, vec!["duration_ms", "model", "verdict"], "{details}");
            assert!(!details.contains(AI_SECRET), "{details}");
        }
    }
}

fn configure_related_alert(ch: &FakeClickHouse, alert_id: u64) {
    ch.set_related_alert(alert_id);
    ch.set_raw_for(
        alert_id,
        json!({
            "event_type": "alert",
            "payload_printable": "GET /related?token=related-token HTTP/1.1\r\nAuthorization: Bearer related-secret\r\n\r\n",
        })
        .to_string(),
    );
    ch.set_response_for(
        alert_id,
        FakeResponseRow {
            http_status: 200,
            content_type: "text/plain".to_owned(),
            response_length: 123,
            excerpt: "HTTP/1.1 200 OK\r\nAuthorization: Bearer related-resp-secret\r\n\r\npassword=related-pass".to_owned(),
            truncated: 0,
        },
    );
    ch.set_compromise_for(
        alert_id,
        FakeCompromiseRow {
            evidence: "id_root,response,-".to_owned(),
            evidence_snippet: "uid=0(root)\nAuthorization: Bearer related-comp-secret".to_owned(),
        },
    );
}

#[tokio::test]
async fn analyze_context_includes_related_alerts_metadata_and_evidence_with_failures() {
    let cases = [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ];
    for (fail_raw, fail_response, fail_compromise) in cases {
        let ch = FakeClickHouse::start().await;
        let related_id = 9001u64;
        configure_related_alert(&ch, related_id);
        ch.set_fail_raw(fail_raw);
        ch.set_fail_response(fail_response);
        ch.set_fail_compromise(fail_compromise);
        let ai = FakeAi::start().await;
        let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
        let analyst = login(&test.app, "analyst1").await;

        let raw = verdict_content("uncertain", 70, "关联证据部分失败仍可研判");
        ai.push_json(&raw);
        let response = call(
            &test.app,
            &analyst,
            "POST",
            "/api/v1/alerts/424242/ai/analyze",
            None,
        )
        .await;
        let status = response.status();
        let debug_body = body_text(response).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "fail_raw={fail_raw} fail_response={fail_response} fail_compromise={fail_compromise}: {debug_body}"
        );
        let body: Value = serde_json::from_str(&debug_body).unwrap();
        assert_eq!(body["verdict"]["verdict"], "uncertain");
        let context = &body["context"];
        let related = &context["related_alerts"]["alerts"][0];
        assert_eq!(related["alert_id"], "9001", "{related}");
        assert!(related.get("sensor_id").is_none(), "{related}");
        assert_eq!(related["signature"], "ET TEST AI Alert", "{related}");
        assert_eq!(related["category"], "Test Category", "{related}");
        assert_eq!(related["severity"], 2, "{related}");
        assert_eq!(related["src_ip"], "10.0.0.1", "{related}");
        assert_eq!(
            related["relations"].as_array().unwrap().len(),
            4,
            "all four fake groups should merge into one alert: {related}"
        );
        assert!(
            !context.to_string().contains("424242"),
            "main alert id leaked into context: {context}"
        );

        if fail_raw {
            assert!(related.get("payload").is_none(), "{related}");
        } else {
            let payload = &related["payload"];
            assert_eq!(payload["truncated"], false, "{payload}");
            let text = payload["payload_printable"].as_str().unwrap();
            assert!(text.contains("token=[REDACTED]"), "{text}");
            assert!(!text.contains("related-token"), "{text}");
            assert!(!text.contains("related-secret"), "{text}");
            assert!(text.contains("Authorization: [REDACTED]"), "{text}");
        }
        if fail_response {
            assert!(related.get("response").is_none(), "{related}");
        } else {
            let response = &related["response"];
            assert_eq!(response["http_status"], 200, "{response}");
            let excerpt = response["excerpt"].as_str().unwrap();
            assert!(excerpt.contains("Authorization: [REDACTED]"), "{excerpt}");
            assert!(!excerpt.contains("related-resp-secret"), "{excerpt}");
            assert!(!excerpt.contains("related-pass"), "{excerpt}");
        }
        if fail_compromise {
            assert!(related.get("compromise").is_none(), "{related}");
        } else {
            let compromise = &related["compromise"];
            assert_eq!(compromise["host_compromised"], true, "{compromise}");
            let snippet = compromise["evidence_snippet"].as_str().unwrap();
            assert!(!snippet.contains("related-comp-secret"), "{snippet}");
            assert!(snippet.contains("Authorization: [REDACTED]"), "{snippet}");
        }

        let context_text = context.to_string();
        for forbidden in [
            "INJECTED_RAW_QUERY_FAILURE",
            "INJECTED_RESPONSE_QUERY_FAILURE",
            "INJECTED_COMPROMISE_QUERY_FAILURE",
            "related-token",
            "related-secret",
            "related-resp-secret",
            "related-pass",
            "related-comp-secret",
            "RAW_EVE_MARKER",
        ] {
            assert!(
                !context_text.contains(forbidden),
                "leaked {forbidden}: {context_text}"
            );
        }
        let stored_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM alert_ai_messages \
             WHERE alert_id = '424242' AND kind = 'verdict'",
        )
        .fetch_one(test.store.pool())
        .await
        .unwrap();
        assert_eq!(stored_count, 1);
    }
}

#[tokio::test]
async fn analyze_context_includes_timeline_events_and_excludes_main_alert() {
    let ch = FakeClickHouse::start().await;
    let base_micros = ch.base_alert_micros();
    ch.set_timeline_alert(base_micros, ALERT_ID, "main alert row");
    let other_micros = base_micros - 5_000_000;
    ch.set_timeline_alert(other_micros, 9003, "other alert </alert_context>");
    ch.set_timeline_flow(other_micros - 1_000_000, "closed");
    ch.set_timeline_dns(
        other_micros - 2_000_000,
        "evil.example?token=tl-secret",
        &["192.0.2.1", "192.0.2.2"],
    );
    ch.set_timeline_tls(other_micros - 3_000_000, "tls.example");
    ch.set_timeline_http(
        other_micros - 4_000_000,
        "example.com",
        "/login?token=http-secret",
    );
    let ai = FakeAi::start().await;
    let test = create_app(&ch.url, ai_config(&ai.base_url, 5)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("uncertain", 65, "时间线上下文组装");
    ai.push_json(&raw);
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    let context = &body["context"];
    let timeline = &context["timeline"];
    assert_eq!(timeline["window_seconds"], 3600, "{timeline}");
    assert_eq!(timeline["counts"]["alerts"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["flows"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["dns"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["tls"], 1, "{timeline}");
    assert_eq!(timeline["counts"]["http"], 1, "{timeline}");
    assert_eq!(timeline["truncated"], false, "{timeline}");
    let events = timeline["events"].as_array().unwrap();
    assert_eq!(events.len(), 5, "{timeline}");
    assert!(
        events
            .iter()
            .all(|event| event.get("alert_id").and_then(Value::as_str) != Some("424242")),
        "main alert must be excluded from timeline events: {timeline}"
    );
    assert!(
        events
            .iter()
            .any(|event| event.get("alert_id").and_then(Value::as_str) == Some("9003")),
        "other alert event should remain: {timeline}"
    );
    let context_text = context.to_string();
    assert!(
        !context_text.contains("424242"),
        "main alert id leaked into context: {context_text}"
    );
    assert!(
        context_text.contains("9003"),
        "other alert id missing: {context_text}"
    );
    assert!(!context_text.contains("tl-secret"), "{context_text}");
    assert!(!context_text.contains("http-secret"), "{context_text}");
    assert!(context_text.contains("[REDACTED]"), "{context_text}");
}

#[tokio::test]
async fn analyze_context_omits_related_evidence_when_evidence_budget_expires() {
    let ch = FakeClickHouse::start().await;
    let related_id = 9001u64;
    configure_related_alert(&ch, related_id);
    // Delay related-alert evidence well past the 150 ms shared budget.
    ch.set_related_evidence_delay_ms(2_000);
    let ai = FakeAi::start().await;
    let test = create_app_with_timeout(&ch.url, ai_config(&ai.base_url, 5), Some(150)).await;
    let analyst = login(&test.app, "analyst1").await;

    let raw = verdict_content("uncertain", 60, "关联证据超时降级");
    ai.push_json(&raw);
    let started = Instant::now();
    let response = call(
        &test.app,
        &analyst,
        "POST",
        "/api/v1/alerts/424242/ai/analyze",
        None,
    )
    .await;
    let elapsed = started.elapsed();
    let status = response.status();
    let debug_body = body_text(response).await;
    assert_eq!(status, StatusCode::OK, "{debug_body}");
    let body: Value = serde_json::from_str(&debug_body).unwrap();
    assert_eq!(body["verdict"]["verdict"], "uncertain");
    assert!(
        elapsed < Duration::from_millis(1_500),
        "shared evidence budget should abort before the 2s fake delay (took {elapsed:?})"
    );
    let context = &body["context"];
    let related = &context["related_alerts"]["alerts"][0];
    assert_eq!(related["alert_id"], "9001", "{related}");
    assert_eq!(related["signature"], "ET TEST AI Alert", "{related}");
    assert!(related.get("sensor_id").is_none(), "{related}");
    assert!(related.get("payload").is_none(), "{related}");
    assert!(related.get("response").is_none(), "{related}");
    assert!(related.get("compromise").is_none(), "{related}");
    let context_text = context.to_string();
    assert!(!context_text.contains("related-secret"), "{context_text}");
    assert!(!context_text.contains("INJECTED_"), "{context_text}");
}
