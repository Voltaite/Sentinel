//! End-to-end PCAP extraction against a live ClickHouse.
//!
//! Ignored by default: it needs a ClickHouse server and uses its own database
//! (`sentinel_p2_pcap_it`) so it never touches `sentinel`.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE_PASSWORD=... \
//!   cargo test -p sentinel --test pcap_extract -- --ignored --nocapture
//! ```
//!
//! The ring is synthetic (classic pcap bytes built in the test), so this file
//! covers the whole write path: ring scan, five-tuple match, zstd file,
//! `pcap` rows, file reuse and retention.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Result;
use chrono::Utc;
use pcap_parser::pcap::LegacyPcapReader;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{PcapBlockOwned, PcapError, PcapHeader};
use sentinel::config::ClickHouseConfig;
use sentinel::pcap::extract::AlertJob;
use sentinel::pcap::retention::{self, RetentionSettings};
use sentinel::pcap::{ClickHousePcapIndex, ExtractResult, ExtractSettings, PcapMetrics, PcapRow};
use sentinel::store::ClickHouseStore;

const TEST_DATABASE: &str = "sentinel_p2_pcap_it";

fn test_config() -> ClickHouseConfig {
    ClickHouseConfig {
        url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
        database: TEST_DATABASE.to_owned(),
        user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
            .unwrap_or_else(|_| "default".to_owned()),
        password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
        ..ClickHouseConfig::default()
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-pcap-it-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ipv4_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1];
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&40u16.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(6);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&sport.to_be_bytes());
    frame.extend_from_slice(&dport.to_be_bytes());
    frame.extend_from_slice(&[0; 12]);
    frame
}

fn pcap_bytes(packets: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    bytes[0..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    bytes[6..8].copy_from_slice(&4u16.to_le_bytes());
    bytes[16..20].copy_from_slice(&262_144u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    for (micros, frame) in packets {
        let seconds = (*micros / 1_000_000) as u32;
        let subsec = (*micros % 1_000_000) as u32;
        bytes.extend_from_slice(&seconds.to_le_bytes());
        bytes.extend_from_slice(&subsec.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes
}

fn scan(path: &Path) -> Vec<(i64, u16, u16)> {
    let compressed = fs::read(path).unwrap();
    let decoded = zstd::stream::decode_all(Cursor::new(compressed)).unwrap();
    let mut reader = LegacyPcapReader::new(65536, Cursor::new(decoded)).unwrap();
    let mut packets = Vec::new();
    let mut header: Option<PcapHeader> = None;
    loop {
        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(parsed) => header = Some(parsed),
                    PcapBlockOwned::Legacy(packet) => {
                        let ts = i64::from(packet.ts_sec) * 1_000_000 + i64::from(packet.ts_usec);
                        let ports = ports_of(packet.data);
                        packets.push((ts, ports.0, ports.1));
                    }
                    PcapBlockOwned::NG(_) => {}
                }
                reader.consume(offset);
            }
            Err(PcapError::Eof | PcapError::UnexpectedEof) => break,
            Err(PcapError::Incomplete(_)) => {
                if reader.refill().is_err() {
                    break;
                }
            }
            Err(err) => panic!("parse error: {err:?}"),
        }
    }
    assert_eq!(header.map(|header| header.network.0), Some(1));
    packets
}

/// Minimal Ethernet/IPv4/TCP port read for the assertion below.
fn ports_of(data: &[u8]) -> (u16, u16) {
    let offset = 14 + 20;
    (
        u16::from_be_bytes([data[offset], data[offset + 1]]),
        u16::from_be_bytes([data[offset + 2], data[offset + 3]]),
    )
}

async fn reset_database(store: &ClickHouseStore) {
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {TEST_DATABASE}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();
}

async fn rows(store: &ClickHouseStore) -> Vec<PcapRow> {
    store
        .client()
        .query(
            "SELECT ts, sensor_id, flow_id, signature_id, path, size, \
             toString(sha256) AS sha256, first_pkt_ts, last_pkt_ts, packets, truncated \
             FROM pcap ORDER BY ts, signature_id",
        )
        .fetch_all::<PcapRow>()
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires ClickHouse; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn extracts_reuses_and_retains_a_flow_capture() -> Result<()> {
    let store = Arc::new(ClickHouseStore::connect(&test_config()).await?);
    reset_database(&store).await;

    let ring = temp_dir("ring");
    let flows = temp_dir("flows");
    let alert_ts = Utc::now();
    let ts = alert_ts.timestamp_micros();
    let ring_file = ring.join(format!("sentinel-alert-1-{}.pcap", alert_ts.timestamp()));
    fs::write(
        &ring_file,
        pcap_bytes(&[
            (
                ts - 1_000_000,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 44444, 7777),
            ),
            (ts, ipv4_frame([10, 0, 0, 2], [10, 0, 0, 1], 7777, 44444)),
        ]),
    )?;

    let settings = ExtractSettings {
        ring_dir: ring.clone(),
        flows_dir: flows.clone(),
        before_sec: 60,
        after_sec: 60,
        per_flow_max_bytes: 50 * 1024 * 1024,
    };
    let job = AlertJob {
        ts: alert_ts,
        sensor_id: "it-sensor".to_owned(),
        flow_id: 4242,
        signature_id: 9000001,
        src_ip: ipv4_mapped([10, 0, 0, 1]),
        src_port: 44444,
        dest_ip: ipv4_mapped([10, 0, 0, 2]),
        dest_port: 7777,
        proto: "TCP".to_owned(),
    };
    let index = ClickHousePcapIndex::new(store.clone());
    let metrics = PcapMetrics::default();

    let result =
        sentinel::pcap::extract::extract_and_record(&settings, &job, &index, &metrics).await?;
    let ExtractResult::Written(first) = result else {
        panic!("first alert must write a capture: {result:?}");
    };
    assert!(first.path.ends_with("4242.pcap.zst"), "{:?}", first.path);
    assert_eq!(first.packets, 2);
    assert!(!first.truncated);
    assert_eq!(first.size, fs::metadata(&first.path)?.len());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&first.path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "captures are owner-only");
        let mut dir = first.path.parent();
        while let Some(path) = dir {
            let mode = fs::metadata(path)?.permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "capture directory {} must be owner-only",
                path.display()
            );
            if path == flows.as_path() {
                break;
            }
            dir = path.parent();
        }
    }

    let packets = scan(&first.path);
    assert_eq!(packets.len(), 2);
    assert!(
        packets
            .iter()
            .any(|(_, sport, dport)| (*sport, *dport) == (44444, 7777))
    );
    assert!(
        packets
            .iter()
            .any(|(_, sport, dport)| (*sport, *dport) == (7777, 44444))
    );

    let stored = rows(&store).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].path, first.path.to_string_lossy());
    assert_eq!(stored[0].packets, 2);
    assert_eq!(stored[0].sha256, first.sha256);
    assert_eq!(stored[0].flow_id, 4242);

    // Second alert for the same flow: same file, second row.
    let mut second = job.clone();
    second.signature_id += 1;
    let result =
        sentinel::pcap::extract::extract_and_record(&settings, &second, &index, &metrics).await?;
    let ExtractResult::Reused(reused) = result else {
        panic!("second alert must reuse the capture: {result:?}");
    };
    assert_eq!(reused.path, first.path);
    let stored = rows(&store).await;
    assert_eq!(stored.len(), 2, "one row per alert");
    assert!(
        stored
            .iter()
            .all(|row| row.path == first.path.to_string_lossy())
    );

    // Running the exact same alert again is a no-op (idempotent retry).
    let result =
        sentinel::pcap::extract::extract_and_record(&settings, &second, &index, &metrics).await?;
    assert!(matches!(result, ExtractResult::Reused(_)));
    assert_eq!(rows(&store).await.len(), 2);

    // Retention with a tiny budget removes both the file and its rows.
    let retention_settings = RetentionSettings {
        flows_dir: flows.clone(),
        configured_flows_dir: None,
        ring_dir: ring.clone(),
        retention_days: 3650,
        max_bytes: 1,
        ring_budget_bytes: u64::MAX,
        disk_high_watermark: 1.0,
        mode: sentinel::config::PcapMode::Alerts,
    };
    let summary = retention::run_once(&retention_settings, &index, &metrics).await?;
    assert_eq!(summary.deleted_files, 1);
    assert_eq!(summary.deleted_bytes, first.size);
    assert!(!first.path.exists());
    assert!(rows(&store).await.is_empty());

    let _ = fs::remove_dir_all(&ring);
    let _ = fs::remove_dir_all(&flows);
    Ok(())
}

fn ipv4_mapped(octets: [u8; 4]) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..16].copy_from_slice(&octets);
    ip
}
