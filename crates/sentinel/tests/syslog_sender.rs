//! End-to-end tests for [`sentinel::syslog`] against local receivers.
//!
//! TCP and UDP listeners are bound on `127.0.0.1:0`; the TLS test drives a
//! `tokio-rustls` server with the test CA and server certificate in
//! `fixtures/syslog/`, which the client trusts through `syslog.tls_ca`.

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use sentinel::config::{Config, SyslogProtocol};
use sentinel::ingest::{AlertRow, TableRow};
use sentinel::rules::{RuleAlert, RuleAlertSink};
use sentinel::store::SqliteStore;
use sentinel::syslog::{AlertFilter, SuppressionFilter, SyslogRuleAlertSink, SyslogService};
use sentinel::telemetry::Telemetry;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::CertificateDer;

const CERT_PEM: &[u8] = include_bytes!("../../../fixtures/syslog/server-cert.pem");
const KEY_PEM: &[u8] = include_bytes!("../../../fixtures/syslog/server-key.pem");

fn fixture_alert(severity: u8, alert_id: u64) -> AlertRow {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().find(|line| line.starts_with('{')).unwrap();
    let event = sentinel_eve::Event::parse_line(line).unwrap();
    let TableRow::Alert(row) = sentinel::ingest::map_event(
        &event,
        "sensor-test",
        sentinel_eve::EventType::Other,
        chrono::Duration::zero(),
    )
    .unwrap() else {
        panic!("the fixture must be an alert");
    };
    let mut row = *row;
    row.severity = severity;
    row.alert_id = alert_id;
    row
}

fn base_config(protocol: SyslogProtocol, port: u16) -> Config {
    let mut config = Config::default();
    config.syslog.enabled = true;
    config.syslog.host = "127.0.0.1".to_owned();
    config.syslog.port = port;
    config.syslog.protocol = protocol;
    config.syslog.timeout_ms = 2_000;
    config
}

fn start(config: &Config) -> SyslogService {
    let telemetry = Arc::new(Telemetry::new(16));
    SyslogService::start(config, telemetry, None).expect("syslog.enabled is true")
}

async fn stop(service: SyslogService) {
    service.shutdown(Duration::from_secs(4)).await;
}

/// Read one RFC 6587 octet-counted frame.
async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut header = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        if byte[0] == b' ' {
            break;
        }
        header.push(byte[0]);
    }
    let len: usize = std::str::from_utf8(&header).unwrap().parse().unwrap();
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.unwrap();
    String::from_utf8(body).unwrap()
}

fn json_of(message: &str) -> serde_json::Value {
    let start = message
        .find('{')
        .unwrap_or_else(|| panic!("no JSON body in {message}"));
    serde_json::from_str(&message[start..])
        .unwrap_or_else(|err| panic!("MSG is not JSON ({err}): {message}"))
}

async fn next_frame(stream: &mut (impl AsyncRead + Unpin)) -> String {
    timeout(Duration::from_secs(5), read_frame(stream))
        .await
        .expect("a syslog frame within 5s")
}

#[tokio::test]
async fn tcp_delivers_rfc5424_frames_with_the_plan_pri_mapping() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = base_config(SyslogProtocol::Tcp, port);
    let service = start(&config);

    let accepted = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    for (severity, alert_id) in [(1u8, 1_001u64), (2, 1_002), (3, 1_003)] {
        assert!(
            service
                .sender()
                .try_forward(&fixture_alert(severity, alert_id))
        );
    }
    let mut stream = timeout(Duration::from_secs(5), accepted)
        .await
        .expect("the collector sees a connection")
        .unwrap();

    let first = next_frame(&mut stream).await;
    let second = next_frame(&mut stream).await;
    let third = next_frame(&mut stream).await;
    assert!(first.starts_with("<130>1 "), "{first}");
    assert!(second.starts_with("<131>1 "), "{second}");
    assert!(third.starts_with("<132>1 "), "{third}");
    assert!(first.contains(" sentinel - alert - "), "{first}");

    let value = json_of(&first);
    assert_eq!(value["kind"], "alert");
    assert_eq!(value["alert_id"], "1001");
    assert_eq!(value["severity"].as_u64(), Some(2));
    assert_eq!(value["suricata_severity"].as_u64(), Some(1));
    assert_eq!(value["severity_label"], "critical");
    assert_eq!(
        value["signature"],
        "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt"
    );
    assert_eq!(value["src_ip"], "192.0.2.10");
    assert_eq!(value["dest_ip"], "198.51.100.20");
    assert_eq!(value["proto"], "TCP");
    assert!(value["event_type"].is_string());
    assert_eq!(value["detail_url"], "http://localhost:8080/alerts/1001");

    // A third rule-update failure reaches the collector through the same
    // queue, behind the alerts.
    let sink = SyslogRuleAlertSink::new(service.sender().clone());
    sink.deliver(&RuleAlert {
        source: "et/open".to_owned(),
        consecutive_failures: 3,
        last_error: "upstream unavailable".to_owned(),
        next_retry: None,
    })
    .await;
    let rule = next_frame(&mut stream).await;
    assert!(rule.starts_with("<131>1 "), "{rule}");
    let value = json_of(&rule);
    assert_eq!(value["kind"], "rule_failure");
    assert_eq!(value["rule_source"], "et/open");
    assert_eq!(value["consecutive_failures"].as_u64(), Some(3));

    stop(service).await;
}

#[tokio::test]
async fn udp_delivers_one_datagram_per_message() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let config = base_config(SyslogProtocol::Udp, port);
    let service = start(&config);

    assert!(service.sender().try_forward(&fixture_alert(2, 2_001)));
    let mut buffer = vec![0u8; 8192];
    let (len, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("a datagram within 5s")
        .unwrap();
    let message = std::str::from_utf8(&buffer[..len]).unwrap().to_owned();
    assert!(message.starts_with("<131>1 "), "{message}");
    assert!(message.contains(" sentinel - alert - "), "{message}");
    assert_eq!(json_of(&message)["alert_id"], "2001");

    stop(service).await;
}

/// rustls server using the checked-in self-signed certificate.
fn tls_acceptor() -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut Cursor::new(CERT_PEM))
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut Cursor::new(KEY_PEM))
        .unwrap()
        .unwrap();
    #[allow(deprecated)] // see the comment in src/syslog.rs
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(server))
}

/// `syslog.protocol = "tls"` pointing at a local TLS listener, trusting the
/// fixture certificate through `tls_ca`.
fn tls_config(port: u16) -> Config {
    let mut config = base_config(SyslogProtocol::Tls, port);
    config.syslog.tls_ca = Some(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/syslog/ca-cert.pem"),
    );
    config
}

#[tokio::test]
async fn tls_delivers_an_alert_to_a_collector_trusted_by_tls_ca() {
    let acceptor = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = start(&tls_config(port));

    let collector = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_frame(&mut tls).await
    });

    assert!(service.sender().try_forward(&fixture_alert(1, 3_001)));
    let message = timeout(Duration::from_secs(10), collector)
        .await
        .expect("the TLS connection completes")
        .unwrap();
    assert!(message.starts_with("<130>1 "), "{message}");
    assert!(message.contains(" sentinel - alert - "), "{message}");
    assert_eq!(json_of(&message)["alert_id"], "3001");

    stop(service).await;
}

#[tokio::test]
async fn send_test_reaches_the_collector_and_surfaces_an_unreachable_one() {
    let acceptor = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = start(&tls_config(port));

    let collector = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_frame(&mut tls).await
    });

    timeout(Duration::from_secs(5), service.sender().send_test())
        .await
        .expect("send_test returns within 5s")
        .expect("the test message must reach the collector");
    let message = timeout(Duration::from_secs(5), collector)
        .await
        .expect("the collector reads the test message")
        .unwrap();
    assert!(message.starts_with("<134>1 "), "{message}");
    assert!(message.contains(" sentinel - test - "), "{message}");
    assert_eq!(json_of(&message)["kind"], "test");
    stop(service).await;

    // Port 1 has no listener; the error must reach the caller.
    let offline = start(&base_config(SyslogProtocol::Tcp, 1));
    let error = offline
        .sender()
        .send_test()
        .await
        .expect_err("an unreachable collector must be an error");
    assert!(
        format!("{error:#}").contains("syslog"),
        "unexpected error: {error:#}"
    );
    stop(offline).await;
}

#[tokio::test]
async fn active_suppressions_filter_matching_alerts_but_not_others() {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    sqlx::query(
        "INSERT INTO suppressions (id, match_type, match_value, reason) \
         VALUES (?, 'category', 'Web Application Attack', 'noise')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .execute(store.pool())
    .await
    .unwrap();
    let filter = SuppressionFilter::load(store.pool().clone()).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = base_config(SyslogProtocol::Tcp, port);
    let service = SyslogService::start(
        &config,
        Arc::new(Telemetry::new(16)),
        Some(Arc::clone(&filter) as Arc<dyn AlertFilter>),
    )
    .expect("syslog.enabled is true");

    let accepted = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let suppressed = fixture_alert(1, 4_001);
    assert!(
        !service.sender().try_forward(&suppressed),
        "the matching alert must be suppressed"
    );
    let mut allowed = fixture_alert(2, 4_002);
    allowed.category = "Not Suppressed".to_owned();
    assert!(
        service.sender().try_forward(&allowed),
        "the non-matching alert must be queued"
    );
    let mut stream = timeout(Duration::from_secs(5), accepted)
        .await
        .expect("collector sees a connection")
        .unwrap();
    let message = next_frame(&mut stream).await;
    assert_eq!(json_of(&message)["alert_id"], "4002");
    // No second frame arrives for the suppressed alert.
    assert!(
        timeout(Duration::from_millis(300), read_frame(&mut stream))
            .await
            .is_err(),
        "the suppressed alert must not be forwarded"
    );
    stop(service).await;
}

#[tokio::test]
async fn extended_suppressions_time_windows_and_refresh_filter_forwarding() {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    let pool = store.pool().clone();
    for (id, match_type, match_value, mask, start, end) in [
        (
            "domain-rule",
            "domain",
            "mail.example.test",
            1 << 4,
            Some(540),
            Some(600),
        ),
        ("bad-cidr", "cidr", "not-a-cidr", 127, None, None),
        ("port-rule", "port", "4444", 127, None, None),
    ] {
        sqlx::query(
            "INSERT INTO suppressions
             (id, match_type, match_value, weekday_mask, start_minute, end_minute, reason)
             VALUES (?, ?, ?, ?, ?, ?, 'test')",
        )
        .bind(id)
        .bind(match_type)
        .bind(match_value)
        .bind(mask)
        .bind(start)
        .bind(end)
        .execute(&pool)
        .await
        .unwrap();
    }

    let concrete_filter = SuppressionFilter::load_with_timezone(pool.clone(), "Asia/Shanghai")
        .await
        .unwrap();
    let filter_utc = SuppressionFilter::load_with_timezone(pool.clone(), "UTC")
        .await
        .unwrap();
    let filter: Arc<dyn AlertFilter> = Arc::clone(&concrete_filter) as Arc<dyn AlertFilter>;

    let mut matched = fixture_alert(1, 6_001);
    matched.ts = chrono::DateTime::parse_from_rfc3339("2026-12-18T01:30:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc); // Friday 09:30 Asia/Shanghai, 01:30 UTC
    matched.raw =
        r#"{"event_type":"alert","dns":{"queries":[{"rrname":"Mail.Example.Test."}]}}"#.to_owned();
    matched.dest_port = 80;
    assert!(
        filter.is_suppressed(&matched),
        "domain + Friday 09:00-10:00 window matches in Asia/Shanghai"
    );
    assert!(
        !filter_utc.is_suppressed(&matched),
        "the same UTC timestamp is outside the local window"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = base_config(SyslogProtocol::Tcp, port);
    let service = SyslogService::start(
        &config,
        Arc::new(Telemetry::new(16)),
        Some(Arc::clone(&filter)),
    )
    .expect("syslog.enabled is true");

    let accepted = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    assert!(
        !service.sender().try_forward(&matched),
        "domain/window suppression must not forward"
    );
    let mut allowed = fixture_alert(2, 6_002);
    allowed.raw = r#"{"event_type":"alert"}"#.to_owned();
    allowed.dest_port = 81;
    assert!(
        service.sender().try_forward(&allowed),
        "non-matching alert must still forward"
    );
    let mut stream = timeout(Duration::from_secs(5), accepted)
        .await
        .expect("collector sees a connection")
        .unwrap();
    let message = next_frame(&mut stream).await;
    assert_eq!(json_of(&message)["alert_id"], "6002");

    // A later rule is picked up by refresh (the 15s loop calls this).
    let mut later = fixture_alert(3, 6_003);
    later.src_ip = std::net::Ipv4Addr::new(203, 0, 113, 9)
        .to_ipv6_mapped()
        .octets();
    later.dest_port = 81;
    later.raw = r#"{"event_type":"alert"}"#.to_owned();
    assert!(!filter.is_suppressed(&later));
    sqlx::query(
        "INSERT INTO suppressions (id, match_type, match_value) \
         VALUES ('src-rule', 'src_ip', '203.0.113.9')",
    )
    .execute(&pool)
    .await
    .unwrap();
    concrete_filter.refresh().await.unwrap();
    assert!(
        filter.is_suppressed(&later),
        "refresh picks up the new rule"
    );
    stop(service).await;
}

#[tokio::test]
async fn shutdown_drains_alerts_queued_before_it() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = base_config(SyslogProtocol::Tcp, port);
    let service = start(&config);

    let collector = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_frame(&mut stream).await
    });
    assert!(service.sender().try_forward(&fixture_alert(1, 5_001)));
    // Shutdown is called right after the enqueue, like the writer's tail
    // flush followed by serve's ordered stop.
    service.shutdown(Duration::from_secs(4)).await;
    let message = timeout(Duration::from_secs(5), collector)
        .await
        .expect("the queued alert is drained")
        .unwrap();
    assert_eq!(json_of(&message)["alert_id"], "5001");
}
