//! Fixture-driven tests for the EVE parser.
//!
//! Each fixture under `fixtures/eve/` mirrors a real Suricata EVE JSONL file;
//! nothing here inlines JSON so the shapes stay reviewable in one place.

use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use sentinel_eve::{Event, EventType, EventTypeMap, ParseError, classify};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/eve")
        .join(name)
}

fn fixture_lines(name: &str) -> Vec<String> {
    fs::read_to_string(fixture_path(name))
        .unwrap_or_else(|error| panic!("read {name}: {error}"))
        .lines()
        .map(str::to_owned)
        .collect()
}

fn parse_all(name: &str) -> Vec<Event> {
    fixture_lines(name)
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| Event::parse_line(line).unwrap_or_else(|error| panic!("parse {name}: {error}")))
        .collect()
}

#[test]
fn alert_fixture_parses_expected_fields() {
    let events = parse_all("alert.jsonl");
    assert_eq!(events.len(), 4);

    let Event::Alert(first) = &events[0] else {
        panic!("first alert line did not parse as an alert");
    };
    assert_eq!(first.alert.action.as_deref(), Some("allowed"));
    assert_eq!(first.alert.gid, Some(1));
    assert_eq!(first.alert.signature_id, Some(2010935));
    assert_eq!(first.alert.rev, Some(3));
    assert_eq!(first.alert.severity, Some(1));
    assert_eq!(
        first.alert.category.as_deref(),
        Some("Web Application Attack")
    );
    assert!(first.alert.signature.as_deref().unwrap().contains("Log4j"));

    let common = &first.common;
    assert_eq!(common.flow_id, Some(1_029_384_756));
    assert_eq!(
        common.community_id.as_deref(),
        Some("1:8Q0dZ3+Jq0kY6rT9vW2xP4mN7sB1cF5hL=")
    );
    assert_eq!(common.src_ip, Some("192.0.2.10".parse::<IpAddr>().unwrap()));
    assert_eq!(common.src_port, Some(54321));
    assert_eq!(
        common.dest_ip,
        Some("198.51.100.20".parse::<IpAddr>().unwrap())
    );
    assert_eq!(common.dest_port, Some(80));
    assert_eq!(common.proto.as_deref(), Some("TCP"));
    assert_eq!(common.app_proto.as_deref(), Some("http"));
    assert_eq!(common.in_iface.as_deref(), Some("dpi0"));
    let expected: DateTime<Utc> = "2026-01-12T08:15:30.123456Z".parse().unwrap();
    assert_eq!(common.timestamp, expected);
    let flow = first.flow.as_ref().expect("alert with a flow object");
    assert_eq!(flow.pkts_toserver, Some(6));
    assert_eq!(flow.bytes_toclient, Some(840));
    assert_eq!(flow.src_ip, Some("192.0.2.10".parse::<IpAddr>().unwrap()));
    assert_eq!(
        flow.dest_ip,
        Some("198.51.100.20".parse::<IpAddr>().unwrap())
    );
    assert_eq!(flow.src_port, Some(54321));
    assert_eq!(flow.dest_port, Some(80));
    assert_eq!(first.direction.as_deref(), Some("to_server"));

    // Suricata 8 alert payload fields are top level on the alert record.
    let payload = first.payload.as_deref().expect("Base64 payload");
    assert!(!payload.is_empty());
    assert_eq!(first.payload_length, Some(200));
    let printable = first
        .payload_printable
        .as_deref()
        .expect("payload_printable");
    assert_eq!(printable.len(), 200);
    assert!(printable.starts_with("POST /api/login HTTP/1.1\r\n"));
    assert!(printable.contains("${jndi:ldap://"));

    let Event::Alert(second) = &events[1] else {
        panic!("second alert line is not an alert");
    };
    assert_eq!(second.payload_length, Some(33));
    assert_eq!(
        second.payload_printable.as_deref(),
        Some(".4...........miner.pool.test.....")
    );

    let Event::Alert(last) = &events[3] else {
        panic!("fourth alert line did not parse as an alert");
    };
    assert!(last.flow.is_none(), "alert without a flow object");
    assert!(last.payload.is_none(), "legacy alert without payload");
    assert!(last.payload_printable.is_none());
    assert!(last.payload_length.is_none());
    assert!(last.direction.is_none());
}

#[test]
fn alert_metadata_handles_arrays_and_strings() {
    let events = parse_all("alert.jsonl");

    let Event::Alert(with_arrays) = &events[0] else {
        panic!("first alert line is not an alert");
    };
    let metadata = &with_arrays.alert.metadata;
    assert_eq!(metadata.attack_target, ["Web_Server"]);
    assert_eq!(metadata.tag, ["Web_Application_Attack", "scan"]);
    assert_eq!(metadata.cve, ["CVE_2021_44228"]);
    assert_eq!(metadata.mitre_tactic_id, ["TA0001"]);
    assert_eq!(metadata.mitre_tactic_name, ["Initial_Access"]);
    assert_eq!(metadata.mitre_technique_id, ["T1190"]);
    assert_eq!(
        metadata.mitre_technique_name,
        ["Exploit_Public-Facing_Application"]
    );
    assert_eq!(metadata.confidence, ["High"]);
    assert_eq!(metadata.signature_severity, ["Major"]);
    assert_eq!(metadata.created_at, ["2021_12_10"]);
    assert_eq!(metadata.updated_at, ["2023_06_01"]);
    assert_eq!(metadata.other["deployment"], ["Perimeter"]);
    assert_eq!(metadata.other["former_category"], ["WEB_SPECIFIC_APPS"]);

    let Event::Alert(with_strings) = &events[1] else {
        panic!("second alert line is not an alert");
    };
    let metadata = &with_strings.alert.metadata;
    assert_eq!(metadata.attack_target, ["Server"]);
    assert_eq!(metadata.tag, ["mining"]);
    assert_eq!(metadata.confidence, ["Medium"]);
    assert_eq!(metadata.created_at, ["2020_01_01"]);
    assert_eq!(metadata.updated_at, ["2022_04_11"]);
    assert_eq!(metadata.signature_severity, ["Minor"]);
    assert!(metadata.cve.is_empty());
}

#[test]
fn flow_fixture_parses_and_keeps_ipv6() {
    let events = parse_all("flow.jsonl");
    assert_eq!(events.len(), 2);

    let Event::Flow(first) = &events[0] else {
        panic!("first flow line is not a flow event");
    };
    assert_eq!(
        first.common.community_id.as_deref(),
        Some("1:F1eD3cB5aZ7yX9wV1uT3sR5qP7oN9mK1jH=")
    );
    assert_eq!(first.flow.pkts_toserver, Some(12));
    assert_eq!(first.flow.pkts_toclient, Some(14));
    assert_eq!(first.flow.bytes_toserver, Some(2400));
    assert_eq!(first.flow.bytes_toclient, Some(9800));
    assert_eq!(first.flow.state.as_deref(), Some("closed"));
    assert_eq!(first.flow.reason.as_deref(), Some("timeout"));
    assert_eq!(first.flow.age, Some(2));
    assert_eq!(first.flow.alerted, Some(true));
    assert!(first.flow.start.is_some());
    assert!(first.flow.end.is_some());

    let Event::Flow(second) = &events[1] else {
        panic!("second flow line is not a flow event");
    };
    assert!(matches!(second.common.src_ip, Some(IpAddr::V6(_))));
    assert!(matches!(second.common.dest_ip, Some(IpAddr::V6(_))));
    assert_eq!(
        second.common.src_ip,
        Some("2001:db8::10".parse::<IpAddr>().unwrap())
    );
    assert_eq!(
        second.common.dest_ip,
        Some("2001:db8::20".parse::<IpAddr>().unwrap())
    );
    assert_eq!(second.common.community_id, None);
    assert_eq!(second.flow.alerted, Some(false));
    assert_eq!(second.flow.age, Some(10));
}

#[test]
fn dns_fixture_parses_queries_and_answers() {
    let events = parse_all("dns.jsonl");
    assert_eq!(events.len(), 3);

    let Event::Dns(query) = &events[0] else {
        panic!("first dns line is not a dns event");
    };
    assert_eq!(query.dns.version, Some(3));
    assert_eq!(query.dns.query_type.as_deref(), Some("request"));
    assert_eq!(query.dns.rcode.as_deref(), Some("NOERROR"));
    assert_eq!(query.dns.flags.as_deref(), Some("0100"));
    assert_eq!(query.dns.authoritative, Some(false));
    assert_eq!(query.dns.id, Some(4660));
    assert_eq!(query.dns.queries.len(), 1);
    let question = &query.dns.queries[0];
    assert_eq!(question.rrname.as_deref(), Some("mail.example.test"));
    assert_eq!(question.rrtype.as_deref(), Some("A"));
    assert_eq!(question.rclass.as_deref(), Some("IN"));
    assert!(query.dns.answers.is_empty());
    assert_eq!(query.common.app_proto.as_deref(), Some("dns"));
    assert_eq!(query.common.dest_port, Some(53));

    let Event::Dns(answer) = &events[1] else {
        panic!("second dns line is not a dns event");
    };
    assert_eq!(answer.dns.query_type.as_deref(), Some("response"));
    assert_eq!(answer.dns.authoritative, Some(true));
    assert_eq!(answer.dns.answers.len(), 1);
    let record = &answer.dns.answers[0];
    assert_eq!(record.rrname.as_deref(), Some("mail.example.test"));
    assert_eq!(record.rrtype.as_deref(), Some("A"));
    assert_eq!(record.ttl, Some(300));

    // One version-2 record stays in the fixture so the old `query`/`answer`
    // spelling keeps a test.
    let Event::Dns(legacy) = &events[2] else {
        panic!("third dns line is not a dns event");
    };
    assert_eq!(legacy.dns.version, Some(2));
    assert_eq!(legacy.dns.query_type.as_deref(), Some("query"));
    assert_eq!(legacy.dns.id, Some(4661));
}

#[test]
fn http_fixture_parses_request_fields() {
    let events = parse_all("http.jsonl");
    assert_eq!(events.len(), 2);

    let Event::Http(first) = &events[0] else {
        panic!("first http line is not an http event");
    };
    assert_eq!(
        first.http.hostname.as_deref(),
        Some("intranet.example.test")
    );
    assert_eq!(first.http.url.as_deref(), Some("/login.php?id=1"));
    assert_eq!(first.http.http_method.as_deref(), Some("GET"));
    assert_eq!(first.http.protocol.as_deref(), Some("HTTP/1.1"));
    assert_eq!(first.http.status, Some(200));
    assert_eq!(first.http.length, Some(512));
    assert!(
        first
            .http
            .user_agent
            .as_deref()
            .unwrap()
            .contains("curl/8.5.0")
    );
    assert_eq!(first.http.xff.as_deref(), Some("198.51.100.99"));
    assert_eq!(
        first.http.referrer.as_deref(),
        Some("http://intranet.example.test/index.html")
    );
    assert_eq!(
        first.http.content_type.as_deref(),
        Some("text/html; charset=utf-8")
    );

    let Event::Http(second) = &events[1] else {
        panic!("second http line is not an http event");
    };
    assert_eq!(second.http.http_method.as_deref(), Some("POST"));
    assert_eq!(second.http.status, Some(302));
    assert_eq!(second.http.length, Some(0));
    assert_eq!(second.http.xff, None);
}

#[test]
fn tls_fixture_parses_certificate_details() {
    let events = parse_all("tls.jsonl");
    assert_eq!(events.len(), 5);

    let Event::Tls(first) = &events[0] else {
        panic!("first tls line is not a tls event");
    };
    assert_eq!(first.tls.sni.as_deref(), Some("www.example.test"));
    assert_eq!(first.tls.version.as_deref(), Some("TLSv1.3"));
    assert_eq!(first.tls.subject.as_deref(), Some("CN=www.example.test"));
    assert_eq!(first.tls.serial.as_deref(), Some("01:23:45:67:89:ab:cd:ef"));
    assert!(first.tls.subjectaltname.is_empty());

    let ja3 = first.tls.ja3.as_ref().expect("client ja3");
    assert_eq!(
        ja3.hash.as_deref(),
        Some("e7d705a3286e19ea42f587b344ee6865")
    );
    assert!(ja3.string.as_deref().unwrap().starts_with("771,"));
    let ja3s = first.tls.ja3s.as_ref().expect("server ja3s");
    assert_eq!(
        ja3s.hash.as_deref(),
        Some("3b5074b1b5d032e5620f69f9f700ff0e")
    );
    let ja4 = first.tls.ja4.as_ref().expect("ja4");
    assert_eq!(
        ja4.hash.as_deref(),
        Some("t13d1516h2_8daaf6152771_b186095e22b6")
    );

    let fingerprint = first.tls.fingerprint.as_ref().expect("fingerprint");
    assert_eq!(
        fingerprint.sha1.as_deref(),
        Some("3f:78:68:50:e3:87:55:0f:da:b8:36:ed:7e:6d:c8:81:de:23:00:1b")
    );
    assert!(fingerprint.sha256.is_none(), "a bare string is SHA-1 only");
    assert_eq!(
        fingerprint.preferred(),
        Some("3f:78:68:50:e3:87:55:0f:da:b8:36:ed:7e:6d:c8:81:de:23:00:1b")
    );
    let notbefore: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
    let notafter: DateTime<Utc> = "2026-12-31T23:59:59Z".parse().unwrap();
    assert_eq!(first.tls.notbefore, Some(notbefore));
    assert_eq!(first.tls.notafter, Some(notafter));

    let Event::Tls(second) = &events[1] else {
        panic!("second tls line is not a tls event");
    };
    assert_eq!(second.tls.sni.as_deref(), Some("mail.example.test"));
    let object = second.tls.fingerprint.as_ref().expect("object fingerprint");
    assert_eq!(
        object.sha1.as_deref(),
        Some("3f:78:68:50:e3:87:55:0f:da:b8:36:ed:7e:6d:c8:81:de:23:00:1b")
    );
    assert_eq!(
        object.preferred(),
        Some("b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c")
    );
    assert!(second.tls.ja4.is_none());

    let Event::Tls(empty) = &events[2] else {
        panic!("empty tls line is not a tls event");
    };
    assert!(empty.tls.sni.is_none());
    assert!(empty.tls.subject.is_none());
    assert!(empty.tls.ja4.is_none());
    assert!(empty.tls.subjectaltname.is_empty());

    let Event::Tls(basic) = &events[3] else {
        panic!("basic tls line is not a tls event");
    };
    assert!(basic.tls.sni.is_none());
    assert_eq!(basic.tls.subject.as_deref(), Some("CN=basic.example.test"));
    assert_eq!(
        basic.tls.issuerdn.as_deref(),
        Some("CN=Example CA, O=Example, C=US")
    );
    assert_eq!(
        basic.tls.subjectaltname,
        vec![
            "basic.example.test".to_owned(),
            "www.basic.example.test".to_owned()
        ]
    );

    let Event::Tls(extended) = &events[4] else {
        panic!("extended tls line is not a tls event");
    };
    assert_eq!(extended.tls.sni.as_deref(), Some("repro.example.test"));
    assert_eq!(extended.tls.version.as_deref(), Some("TLSv1.3"));
    let bare_ja4 = extended.tls.ja4.as_ref().expect("bare-string ja4");
    assert_eq!(
        bare_ja4.hash.as_deref(),
        Some("t12d270800_abc123def456_7890abcdef12")
    );
    assert!(bare_ja4.string.is_none());
    assert_eq!(
        extended.tls.subjectaltname,
        vec!["repro.example.test".to_owned(), "[1, 2, 3, 4]".to_owned()]
    );
}

#[test]
fn anomaly_and_stats_fixtures_parse() {
    let anomalies = parse_all("anomaly.jsonl");
    assert_eq!(anomalies.len(), 2);
    let Event::Anomaly(first) = &anomalies[0] else {
        panic!("first anomaly line is not an anomaly event");
    };
    assert_eq!(first.anomaly.anomaly_type.as_deref(), Some("applayer"));
    assert_eq!(
        first.anomaly.event.as_deref(),
        Some("APPLAYER_PROTO_DETECTION_FAILED")
    );
    assert_eq!(first.anomaly.layer.as_deref(), Some("smb"));

    let stats = parse_all("stats.jsonl");
    assert_eq!(stats.len(), 2);
    let Event::Stats(first) = &stats[0] else {
        panic!("first stats line is not a stats event");
    };
    assert_eq!(first.uptime, Some(86400));
    let tree = first.stats.as_ref().expect("stats tree");
    assert_eq!(tree["capture"]["kernel_packets"], 152340);
    assert_eq!(tree["flow"]["active"], 128);
    assert_eq!(first.common.flow_id, None);
}

#[test]
fn anomaly_suricata8_fixtures_parse_new_fields() {
    let events = parse_all("anomaly-suricata8.jsonl");
    assert_eq!(events.len(), 3);

    let Event::Anomaly(decode) = &events[0] else {
        panic!("first Suricata 8 anomaly line is not an anomaly event");
    };
    assert_eq!(decode.anomaly.anomaly_type.as_deref(), Some("decode"));
    assert_eq!(
        decode.anomaly.event.as_deref(),
        Some("decoder.ipv4.trunc_pkt")
    );
    assert_eq!(decode.anomaly.layer, None);
    assert_eq!(decode.anomaly.code, None);
    assert_eq!(decode.anomaly.app_proto, None);
    assert_eq!(decode.anomaly.description, None);
    assert_eq!(decode.common.flow_id, None);
    assert_eq!(decode.common.src_ip, None);

    let Event::Anomaly(applayer) = &events[1] else {
        panic!("second Suricata 8 anomaly line is not an anomaly event");
    };
    assert_eq!(applayer.anomaly.anomaly_type.as_deref(), Some("applayer"));
    assert_eq!(
        applayer.anomaly.event.as_deref(),
        Some("applayer.proto_detection_failed")
    );
    assert_eq!(applayer.anomaly.layer.as_deref(), Some("proto_detect"));
    assert_eq!(applayer.anomaly.app_proto.as_deref(), Some("http"));
    assert_eq!(applayer.anomaly.code, None);
    assert_eq!(applayer.common.flow_id, Some(6_000_000_003));
    assert_eq!(applayer.common.app_proto.as_deref(), Some("http"));

    let Event::Anomaly(unknown) = &events[2] else {
        panic!("third Suricata 8 anomaly line is not an anomaly event");
    };
    assert_eq!(unknown.anomaly.anomaly_type.as_deref(), Some("unknown"));
    assert_eq!(unknown.anomaly.event, None);
    assert_eq!(unknown.anomaly.code, Some(42));
    assert_eq!(unknown.anomaly.layer, None);
}

#[test]
fn anomaly_fields_default_and_unknown_keys_are_ignored() {
    let line = r#"{"timestamp":"2026-01-12T08:26:03.000000+0000","event_type":"anomaly","anomaly":{"type":"applayer","event":"applayer.proto_detection_failed","layer":"parser","app_proto":"dns","description":"parser stopped","unexpected":123}}"#;
    let event = Event::parse_line(line).expect("anomaly line parses");
    let Event::Anomaly(anomaly) = &event else {
        panic!("line is not an anomaly event");
    };
    assert_eq!(anomaly.anomaly.anomaly_type.as_deref(), Some("applayer"));
    assert_eq!(anomaly.anomaly.layer.as_deref(), Some("parser"));
    assert_eq!(anomaly.anomaly.app_proto.as_deref(), Some("dns"));
    assert_eq!(
        anomaly.anomaly.description.as_deref(),
        Some("parser stopped")
    );
    assert_eq!(anomaly.anomaly.code, None);
    assert_eq!(event.raw(), line);

    let minimal =
        r#"{"timestamp":"2026-01-12T08:26:04.000000+0000","event_type":"anomaly","anomaly":{}}"#;
    let event = Event::parse_line(minimal).expect("minimal anomaly line parses");
    let Event::Anomaly(anomaly) = &event else {
        panic!("minimal line is not an anomaly event");
    };
    assert_eq!(anomaly.anomaly, sentinel_eve::Anomaly::default());
}

#[test]
fn unknown_event_type_is_preserved() {
    let events = parse_all("unknown.jsonl");
    assert_eq!(events.len(), 1);

    let Event::Unknown(unknown) = &events[0] else {
        panic!("fileinfo line should be an unknown event");
    };
    assert_eq!(unknown.event_type, "fileinfo");
    assert_eq!(events[0].event_type(), "fileinfo");
    assert!(events[0].raw().contains("\"fileinfo\":"));
    assert_eq!(unknown.common.src_port, Some(53000));
}

#[test]
fn malformed_fixture_reports_errors_and_continues() {
    let file = fs::File::open(fixture_path("malformed.jsonl")).expect("open malformed fixture");
    let results: Vec<_> = Event::iter_reader(BufReader::new(file)).collect();

    assert_eq!(
        results.len(),
        4,
        "blank lines are skipped, bad lines are kept"
    );
    assert!(matches!(
        &results[0],
        Err(ParseError::Json { line_no: 1, .. })
    ));
    assert!(matches!(
        &results[1],
        Err(ParseError::MissingTimestamp { line_no: 2 })
    ));
    assert!(matches!(
        &results[2],
        Err(ParseError::InvalidTimestamp { line_no: 4, .. })
    ));
    assert!(matches!(&results[3], Ok(Event::Flow(_))));
}

#[test]
fn raw_roundtrip_matches_each_fixture_line() {
    for name in [
        "alert.jsonl",
        "flow.jsonl",
        "dns.jsonl",
        "http.jsonl",
        "tls.jsonl",
        "anomaly.jsonl",
        "anomaly-suricata8.jsonl",
        "stats.jsonl",
        "unknown.jsonl",
    ] {
        for line in fixture_lines(name)
            .iter()
            .filter(|line| !line.trim().is_empty())
        {
            let event =
                Event::parse_line(line).unwrap_or_else(|error| panic!("parse {name}: {error}"));
            assert_eq!(event.raw(), line.as_str(), "{name}: raw line changed");
        }
    }
}

#[test]
fn classify_prefers_category_over_tag_and_mitre() {
    let events = parse_all("alert.jsonl");
    let map = EventTypeMap::default();

    // Category "Web Application Attack" beats its tags.
    assert_eq!(classify(&events[0], &map), EventType::NetworkAttack);
    // Category "Unknown Traffic" is not mapped, so the "mining" tag decides.
    assert_eq!(classify(&events[1], &map), EventType::Mining);
    // Category "Attempted Information Leak" beats the "mining" tag and the
    // TA0011 tactic.
    assert_eq!(classify(&events[2], &map), EventType::ScanProbe);
    // Unmapped category and no tag: the MITRE tactic decides.
    assert_eq!(classify(&events[3], &map), EventType::MalwareC2);

    let unknown = parse_all("unknown.jsonl");
    assert_eq!(classify(&unknown[0], &map), EventType::Other);

    // Anomaly events are mapped by the ingest-side anomaly module, not by
    // alert classification; classify keeps returning Other for non-alerts.
    let anomalies = parse_all("anomaly.jsonl");
    assert_eq!(classify(&anomalies[0], &map), EventType::Other);
}

#[test]
fn classify_custom_rows_override_builtin_table() {
    let events = parse_all("alert.jsonl");

    let mut map = EventTypeMap::default();
    map.insert_category("Attempted Information Leak", EventType::BruteForce);
    assert_eq!(classify(&events[2], &map), EventType::BruteForce);

    let empty = EventTypeMap::empty();
    assert_eq!(classify(&events[0], &empty), EventType::Other);
}

#[test]
fn event_type_ids_and_labels_match_plan() {
    assert_eq!(EventType::ScanProbe.as_str(), "scan_probe");
    assert_eq!(EventType::NetworkAttack.as_str(), "network_attack");
    assert_eq!(EventType::NetworkAttack.label_zh(), "网络攻击 / Web 攻击");
    assert_eq!(EventType::MalwareC2.label_zh(), "恶意软件 / C2");
    assert_eq!(EventType::RemoteAccess.as_str(), "remote_access");
    assert_eq!(EventType::RemoteAccess.label_zh(), "远程访问");
    assert_eq!(EventType::ProtocolAnomaly.as_str(), "protocol_anomaly");
    assert_eq!(EventType::ProtocolAnomaly.label_zh(), "协议异常");
    assert_eq!(EventType::Other.as_str(), "other");
    assert_eq!(EventType::default(), EventType::Other);
}

#[test]
fn classify_maps_remote_access_tool_by_tag_or_signature_prefix() {
    let map = EventTypeMap::default();
    let parse = |line: &str| Event::parse_line(line).expect("classification fixture parses");

    let by_tag = parse(
        r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","alert":{"signature":"vendor remote admin","category":"Misc activity","severity":3,"metadata":{"tag":["remoteaccesstool"]}}}"#,
    );
    assert_eq!(classify(&by_tag, &map), EventType::RemoteAccess);

    let by_prefix = parse(
        r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","alert":{"signature":"ET REMOTE_ACCESS NetSupport Remote Admin Checkin","category":"Misc activity","severity":3,"metadata":{"mitre_tactic_id":["TA0043"]}}}"#,
    );
    assert_eq!(classify(&by_prefix, &map), EventType::RemoteAccess);

    let category_wins = parse(
        r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","alert":{"signature":"ET REMOTE_ACCESS NetSupport Remote Admin Checkin","category":"Web Application Attack","severity":3,"metadata":{"tag":["RemoteAccessTool"]}}}"#,
    );
    assert_eq!(classify(&category_wins, &map), EventType::NetworkAttack);

    let et_info = parse(
        r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","alert":{"signature":"ET INFO HTTP traffic on port 443 (POST)","category":"Misc activity","severity":3,"metadata":{}}}"#,
    );
    assert_eq!(classify(&et_info, &map), EventType::Other);
}
