//! Ring scanning and per-flow capture extraction.
//!
//! One alert yields one [`AlertJob`]. [`extract_and_record`] either writes a
//! new `<flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst` or, when that file already
//! exists, only records another `pcap` row for it: the file is never rewritten.
//!
//! The ring is read-only. Suricata may be appending to a file while it is
//! parsed; a record whose header or payload is only partly on disk ends the
//! scan, and the packets decoded before that point are kept. Nothing here
//! deletes or moves ring files.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Datelike, Utc};
use pcap_parser::pcap::LegacyPcapReader;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{PcapBlockOwned, PcapError, PcapHeader};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use crate::config::Config;

use super::PcapMetrics;
use super::store::{PcapIndex, PcapRow, RecordOutcome};

/// Circular buffer for the streaming parser (larger than any jumbo frame).
const READ_BUFFER: usize = 256 * 1024;
/// zstd level for the extracted files.
const ZSTD_LEVEL: i32 = 3;
/// `snaplen` written into every extracted file.
const OUTPUT_SNAPLEN: u32 = 262_144;
/// Only packets this far past the window end stop an in-order scan.
const EARLY_STOP_SLACK_US: i64 = 5_000_000;
/// Ignore an mtime up to one second older than the window start.
const MTIME_SLACK_US: i64 = 1_000_000;

/// Everything the extractor needs, copied out of `[pcap]` at startup.
#[derive(Debug, Clone)]
pub struct ExtractSettings {
    /// Directory holding Suricata's alert-triggered ring.
    pub ring_dir: PathBuf,
    /// Directory for the extracted per-flow captures.
    pub flows_dir: PathBuf,
    /// Seconds of context kept before the trigger packet.
    pub before_sec: u32,
    /// Seconds of context kept after the trigger packet.
    pub after_sec: u32,
    /// Cap for one extracted capture; the scan stops (and sets `truncated`)
    /// once the raw records would exceed it.
    pub per_flow_max_bytes: u64,
}

impl ExtractSettings {
    /// Copy the extraction keys out of the loaded configuration.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            ring_dir: config.pcap_ring_dir().to_path_buf(),
            flows_dir: super::absolute_flows_dir(&config.pcap.flows_dir),
            before_sec: config.pcap.extract_before_sec,
            after_sec: config.pcap.extract_after_sec,
            per_flow_max_bytes: config.pcap.per_flow_max_bytes,
        }
    }
}

/// The fields of an alert the extractor needs.
#[derive(Debug, Clone)]
pub struct AlertJob {
    /// Alert time (EVE timestamp, UTC, microsecond precision).
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Suricata flow id.
    pub flow_id: u64,
    /// Triggering signature id.
    pub signature_id: u32,
    /// Source address as stored in `alerts` (IPv4-mapped for IPv4).
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as stored in `alerts`.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol as EVE spells it (`TCP`, `UDP`, `ICMP`, ...).
    pub proto: String,
}

/// One extracted (or reused) capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// Path of the compressed capture.
    pub path: PathBuf,
    /// Compressed size in bytes.
    pub size: u64,
    /// SHA-256 of the compressed file, lower-case hex.
    pub sha256: String,
    /// First packet timestamp in the file.
    pub first_pkt_ts: DateTime<Utc>,
    /// Last packet timestamp in the file.
    pub last_pkt_ts: DateTime<Utc>,
    /// Packet count in the file.
    pub packets: u32,
    /// Whether the per-flow byte cap stopped the extraction early.
    pub truncated: bool,
}

/// What one alert produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractResult {
    /// No packet matched the flow inside the window.
    NoPackets,
    /// A new capture file was written and recorded.
    Written(Extracted),
    /// The capture file already existed; only a row was added.
    Reused(Extracted),
}

/// Extract (or reuse) the capture for `job` and record it in `pcap`.
///
/// Blocking file work runs on `spawn_blocking`; the caller is a dedicated
/// task, never the EVE consumer.
pub async fn extract_and_record(
    settings: &ExtractSettings,
    job: &AlertJob,
    index: &dyn PcapIndex,
    metrics: &PcapMetrics,
) -> Result<ExtractResult> {
    let path = output_path(settings, job);
    if path.exists() {
        let path_string = path.to_string_lossy().into_owned();
        let metadata = match index.latest_for_path(path_string.clone()).await? {
            Some(row) => from_row(&path, &row),
            None => {
                // The file survived but its row was deleted: describe the file
                // itself instead of scanning the ring again.
                let existing = path.clone();
                tokio::task::spawn_blocking(move || inspect_existing(&existing))
                    .await
                    .map_err(|err| anyhow!("inspect task failed: {err}"))??
            }
        };
        let row = row_for(job, &metadata);
        match index.record(row).await? {
            RecordOutcome::Inserted => metrics.record_row_written(),
            RecordOutcome::Duplicate => {}
        }
        metrics.record_reused();
        return Ok(ExtractResult::Reused(metadata));
    }

    let settings = ExtractSettings::clone(settings);
    let owned_job = AlertJob::clone(job);
    let extracted = tokio::task::spawn_blocking(move || extract_file(&settings, &owned_job))
        .await
        .map_err(|err| anyhow!("extraction task failed: {err}"))??;
    let Some(extracted) = extracted else {
        return Ok(ExtractResult::NoPackets);
    };

    let row = row_for(job, &extracted);
    match index.record(row).await? {
        RecordOutcome::Inserted => metrics.record_row_written(),
        RecordOutcome::Duplicate => {}
    }
    metrics.record_written(extracted.packets, extracted.truncated);
    Ok(ExtractResult::Written(extracted))
}

fn row_for(job: &AlertJob, capture: &Extracted) -> PcapRow {
    PcapRow {
        ts: job.ts,
        sensor_id: job.sensor_id.clone(),
        flow_id: job.flow_id,
        signature_id: job.signature_id,
        path: capture.path.to_string_lossy().into_owned(),
        size: capture.size,
        sha256: capture.sha256.clone(),
        first_pkt_ts: capture.first_pkt_ts,
        last_pkt_ts: capture.last_pkt_ts,
        packets: capture.packets,
        truncated: u8::from(capture.truncated),
    }
}

fn from_row(path: &Path, row: &PcapRow) -> Extracted {
    Extracted {
        path: path.to_path_buf(),
        size: row.size,
        sha256: row.sha256.clone(),
        first_pkt_ts: row.first_pkt_ts,
        last_pkt_ts: row.last_pkt_ts,
        packets: row.packets,
        truncated: row.truncated != 0,
    }
}

/// Synchronous part: scan the ring, write the capture, return its metadata.
///
/// Returns `Ok(None)` when no packet matched or the file appeared meanwhile.
pub fn extract_file(settings: &ExtractSettings, job: &AlertJob) -> Result<Option<Extracted>> {
    let path = output_path(settings, job);
    if path.exists() {
        return Ok(None);
    }

    let Some(matcher) = FlowMatcher::from_job(job) else {
        debug!(
            target: "sentinel::pcap",
            "flow {}: unsupported protocol {}; no capture extracted",
            job.flow_id,
            job.proto
        );
        return Ok(None);
    };

    let start = job.ts.timestamp_micros() - i64::from(settings.before_sec) * 1_000_000;
    let end = job.ts.timestamp_micros() + i64::from(settings.after_sec) * 1_000_000;

    let files = candidate_files(&settings.ring_dir, start, end)
        .with_context(|| format!("cannot list the PCAP ring {}", settings.ring_dir.display()))?;
    let mut collected = Vec::new();
    let mut linktype = None;
    let mut snaplen = 0u32;
    for file in files {
        match scan_ring_file(&file, start, end, &matcher, &mut collected) {
            Ok(Some(header)) => {
                linktype.get_or_insert(header_linktype(&header));
                snaplen = snaplen.max(header.snaplen);
            }
            Ok(None) => {}
            Err(err) => {
                // A ring file can rotate away mid-read; one bad file must not
                // lose the packets already collected from the others.
                warn!(
                    target: "sentinel::pcap",
                    "cannot read ring file {}: {err:#}",
                    file.display()
                );
            }
        }
    }

    if collected.is_empty() {
        return Ok(None);
    }
    collected.sort_by_key(|packet| packet.ts_micros);

    let linktype = linktype.unwrap_or(1);
    let snaplen = if snaplen == 0 {
        OUTPUT_SNAPLEN
    } else {
        snaplen.min(OUTPUT_SNAPLEN)
    };
    let (raw, truncated, packets) =
        encode_pcap(&collected, linktype, snaplen, settings.per_flow_max_bytes);
    let compressed = zstd::stream::encode_all(Cursor::new(raw.as_slice()), ZSTD_LEVEL)
        .context("cannot compress the extracted capture")?;

    write_atomic(
        &path,
        &super::absolute_flows_dir(&settings.flows_dir),
        &compressed,
    )?;

    let first_pkt_ts = packets
        .first()
        .map(|packet| packet.ts_micros)
        .map(datetime_from_micros)
        .unwrap_or(job.ts);
    let last_pkt_ts = packets
        .last()
        .map(|packet| packet.ts_micros)
        .map(datetime_from_micros)
        .unwrap_or(job.ts);

    Ok(Some(Extracted {
        path,
        size: compressed.len() as u64,
        sha256: sha256_hex(&compressed),
        first_pkt_ts,
        last_pkt_ts,
        packets: u32::try_from(packets.len()).unwrap_or(u32::MAX),
        truncated,
    }))
}

/// Read an existing `.pcap.zst` and describe it (fallback when the row is
/// gone). `truncated` cannot be recovered from the file and is reported as
/// `false`.
fn inspect_existing(path: &Path) -> Result<Extracted> {
    let compressed = fs::read(path).context("cannot read an existing capture")?;
    let decoded = zstd::stream::decode_all(Cursor::new(&compressed))
        .context("cannot decompress a capture")?;

    let mut count = 0u32;
    let mut first: Option<i64> = None;
    let mut last: Option<i64> = None;
    scan_reader(
        Cursor::new(decoded.as_slice()),
        |_linktype, ts, _caplen, _origlen, _data| {
            count = count.saturating_add(1);
            first = Some(first.map_or(ts, |value| value.min(ts)));
            last = Some(last.map_or(ts, |value| value.max(ts)));
            true
        },
    )?;

    let first = first.unwrap_or_else(|| Utc::now().timestamp_micros());
    let last = last.unwrap_or(first);
    Ok(Extracted {
        path: path.to_path_buf(),
        size: compressed.len() as u64,
        sha256: sha256_hex(&compressed),
        first_pkt_ts: datetime_from_micros(first),
        last_pkt_ts: datetime_from_micros(last),
        packets: count,
        truncated: false,
    })
}

/// `<flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst`, UTC date of the alert.
///
/// The returned path is always absolute: a relative `flows_dir` is resolved
/// against the process working directory so new `pcap` rows are stored in a
/// form the download API can check without depending on a later CWD.
#[must_use]
pub fn output_path(settings: &ExtractSettings, job: &AlertJob) -> PathBuf {
    let date = job.ts.date_naive();
    super::absolute_flows_dir(&settings.flows_dir)
        .join(format!("{:04}", date.year()))
        .join(format!("{:02}", date.month()))
        .join(format!("{:02}", date.day()))
        .join(format!("{}.pcap.zst", job.flow_id))
}

/// Ring files that may hold packets in `[start, end]` (microseconds).
fn candidate_files(ring: &Path, start: i64, end: i64) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(ring)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("pcap") {
            continue;
        }
        if let Ok(metadata) = entry.metadata()
            && let Ok(modified) = metadata.modified()
        {
            let mtime = system_time_micros(modified);
            if mtime.saturating_add(MTIME_SLACK_US) < start {
                continue;
            }
        }
        if let Some(created) = file_epoch(&path)
            && created.saturating_mul(1_000_000) > end.saturating_add(1_000_000)
        {
            continue;
        }
        files.push(path);
    }
    files.sort();
    Ok(files)
}

/// Epoch seconds from `sentinel-alert-<worker>-<epoch>.pcap`; `%t` is seconds,
/// but tolerate a millisecond value from other `filename` settings.
fn file_epoch(path: &Path) -> Option<i64> {
    let stem = path.file_stem()?.to_str()?;
    let value = stem.rsplit('-').next()?.parse::<u64>().ok()?;
    let value = if value > 10_000_000_000 {
        value / 1_000
    } else {
        value
    };
    i64::try_from(value).ok()
}

fn system_time_micros(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn datetime_from_micros(micros: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(micros).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

#[derive(Debug)]
struct RingPacket {
    ts_micros: i64,
    caplen: u32,
    origlen: u32,
    data: Vec<u8>,
}

fn header_linktype(header: &PcapHeader) -> u32 {
    u32::try_from(header.network.0).unwrap_or(0)
}

/// Scan one ring file, collecting packets that match the flow inside the
/// window. `Ok(None)` means the file was not a classic pcap.
fn scan_ring_file(
    path: &Path,
    start: i64,
    end: i64,
    matcher: &FlowMatcher,
    out: &mut Vec<RingPacket>,
) -> Result<Option<PcapHeader>> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let reader = BufReader::new(file);
    scan_reader(reader, |linktype, ts_micros, caplen, origlen, data| {
        if ts_micros < start {
            return true;
        }
        if ts_micros > end.saturating_add(EARLY_STOP_SLACK_US) {
            return false;
        }
        if ts_micros > end {
            return true;
        }
        let Some(tuple) = packet_tuple(linktype, data) else {
            return true;
        };
        if matcher.matches(&tuple) {
            out.push(RingPacket {
                ts_micros,
                caplen,
                origlen,
                data: data.to_vec(),
            });
        }
        true
    })
}

/// Streaming classic-pcap reader shared by ring scanning and `inspect`.
///
/// Returns the file header (or `None` for an unrecognised/short file). A
/// truncated last record ends the scan; everything decoded before it is
/// visited.
fn scan_reader<R: Read>(
    reader: R,
    mut visit: impl FnMut(u32, i64, u32, u32, &[u8]) -> bool,
) -> Result<Option<PcapHeader>> {
    let mut iter = match LegacyPcapReader::new(READ_BUFFER, reader) {
        Ok(iter) => iter,
        Err(err) => {
            debug!(target: "sentinel::pcap", "not a readable classic pcap: {err:?}");
            return Ok(None);
        }
    };

    let mut header = None;
    let mut linktype = 1u32;
    let mut nanosecond = false;
    'outer: loop {
        match iter.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(parsed) => {
                        linktype = header_linktype(&parsed);
                        nanosecond = parsed.is_nanosecond_precision();
                        header = Some(parsed);
                    }
                    PcapBlockOwned::Legacy(packet) => {
                        let subsec = if nanosecond {
                            i64::from(packet.ts_usec) / 1_000
                        } else {
                            i64::from(packet.ts_usec)
                        };
                        let ts_micros = i64::from(packet.ts_sec) * 1_000_000 + subsec;
                        if !visit(
                            linktype,
                            ts_micros,
                            packet.caplen,
                            packet.origlen,
                            packet.data,
                        ) {
                            iter.consume(offset);
                            break 'outer;
                        }
                    }
                    PcapBlockOwned::NG(_) => {
                        bail!("pcapng block inside a classic pcap file");
                    }
                }
                iter.consume(offset);
            }
            Err(PcapError::Eof | PcapError::UnexpectedEof) => break,
            Err(PcapError::Incomplete(_)) => {
                if iter.reader_exhausted() {
                    break;
                }
                match iter.refill() {
                    Ok(()) => {
                        if iter.reader_exhausted() {
                            break;
                        }
                    }
                    Err(PcapError::Eof | PcapError::UnexpectedEof | PcapError::Incomplete(_)) => {
                        break;
                    }
                    Err(err) => return Err(anyhow!("cannot read a pcap file: {err:?}")),
                }
            }
            Err(err) => return Err(anyhow!("cannot parse a pcap file: {err:?}")),
        }
    }
    Ok(header)
}

// ---------------------------------------------------------------------------
// Flow matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Endpoint {
    ip: [u8; 16],
    port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketTuple {
    src: Endpoint,
    dst: Endpoint,
    proto: u8,
}

/// Five-tuple matcher, bidirectional as PLAN.md §6.4 requires.
#[derive(Debug, Clone, Copy)]
struct FlowMatcher {
    a: Endpoint,
    b: Endpoint,
    proto: u8,
    needs_ports: bool,
}

impl FlowMatcher {
    fn from_job(job: &AlertJob) -> Option<Self> {
        let proto = proto_number(&job.proto)?;
        Some(Self {
            a: Endpoint {
                ip: job.src_ip,
                port: job.src_port,
            },
            b: Endpoint {
                ip: job.dest_ip,
                port: job.dest_port,
            },
            proto,
            needs_ports: !matches!(proto, 1 | 58),
        })
    }

    fn matches(&self, packet: &PacketTuple) -> bool {
        if packet.proto != self.proto {
            return false;
        }
        if self.needs_ports {
            (packet.src == self.a && packet.dst == self.b)
                || (packet.src == self.b && packet.dst == self.a)
        } else {
            (packet.src.ip == self.a.ip && packet.dst.ip == self.b.ip)
                || (packet.src.ip == self.b.ip && packet.dst.ip == self.a.ip)
        }
    }
}

fn proto_number(name: &str) -> Option<u8> {
    Some(match name.to_ascii_uppercase().as_str() {
        "ICMP" => 1,
        "TCP" => 6,
        "UDP" => 17,
        "ICMPV6" | "ICMP6" | "IPV6-ICMP" => 58,
        "SCTP" => 132,
        _ => return None,
    })
}

fn packet_tuple(linktype: u32, data: &[u8]) -> Option<PacketTuple> {
    let (offset, hint) = layer3_offset(linktype, data)?;
    let payload = data.get(offset..)?;
    match hint.unwrap_or_else(|| payload.first().map(|byte| byte >> 4).unwrap_or(0)) {
        4 => ipv4_tuple(payload),
        6 => ipv6_tuple(payload),
        _ => None,
    }
}

fn layer3_offset(linktype: u32, data: &[u8]) -> Option<(usize, Option<u8>)> {
    match linktype {
        0 => {
            // BSD loopback: 4-byte address family in the writer's byte order.
            let header = data.get(..4)?;
            let family = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
            let family = if family == 2 || family == 30 {
                family
            } else {
                u32::from_be_bytes([header[0], header[1], header[2], header[3]])
            };
            match family {
                2 => Some((4, Some(4))),
                24 | 28 | 30 => Some((4, Some(6))),
                _ => None,
            }
        }
        1 => {
            let mut ethertype = u16::from_be_bytes([*data.get(12)?, *data.get(13)?]);
            let mut offset = 14;
            while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
                ethertype = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
                offset += 4;
            }
            match ethertype {
                0x0800 => Some((offset, Some(4))),
                0x86dd => Some((offset, Some(6))),
                _ => None,
            }
        }
        // Linux cooked capture v1/v2.
        113 => Some((
            16,
            match u16::from_be_bytes([*data.get(14)?, *data.get(15)?]) {
                0x0800 => Some(4),
                0x86dd => Some(6),
                _ => return None,
            },
        )),
        276 => Some((
            20,
            match u16::from_be_bytes([*data.first()?, *data.get(1)?]) {
                0x0800 => Some(4),
                0x86dd => Some(6),
                _ => return None,
            },
        )),
        // Raw IP (BSD DLT_RAW, LINKTYPE_RAW, LINKTYPE_IPV4/IPV6).
        101 | 12 => Some((0, None)),
        228 => Some((0, Some(4))),
        229 => Some((0, Some(6))),
        _ => None,
    }
}

fn ipv4_tuple(data: &[u8]) -> Option<PacketTuple> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let proto = data[9];
    let fragment = u16::from_be_bytes([data[6], data[7]]) & 0x1fff;
    let src_ip = v4_mapped(data.get(12..16)?.try_into().ok()?);
    let dest_ip = v4_mapped(data.get(16..20)?.try_into().ok()?);
    let (src_port, dest_port) = transport_ports(data, header_len, proto, fragment)?;
    Some(PacketTuple {
        src: Endpoint {
            ip: src_ip,
            port: src_port,
        },
        dst: Endpoint {
            ip: dest_ip,
            port: dest_port,
        },
        proto,
    })
}

fn ipv6_tuple(data: &[u8]) -> Option<PacketTuple> {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return None;
    }
    let src_ip: [u8; 16] = data.get(8..24)?.try_into().ok()?;
    let dest_ip: [u8; 16] = data.get(24..40)?.try_into().ok()?;
    let mut next = data[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let extension = *data.get(offset)?;
                offset += (usize::from(*data.get(offset + 1)?) + 1) * 8;
                next = extension;
            }
            44 => {
                let fragment = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                next = *data.get(offset)?;
                offset += 8;
            }
            51 => {
                let extension = *data.get(offset)?;
                offset += (usize::from(*data.get(offset + 1)?) + 2) * 4;
                next = extension;
            }
            _ => break,
        }
        if offset >= data.len() {
            return None;
        }
    }
    let (src_port, dest_port) = transport_ports(data, offset, next, 0)?;
    Some(PacketTuple {
        src: Endpoint {
            ip: src_ip,
            port: src_port,
        },
        dst: Endpoint {
            ip: dest_ip,
            port: dest_port,
        },
        proto: next,
    })
}

fn transport_ports(
    data: &[u8],
    offset: usize,
    proto: u8,
    fragment_offset: u16,
) -> Option<(u16, u16)> {
    if !matches!(proto, 6 | 17 | 132) {
        return Some((0, 0));
    }
    if fragment_offset != 0 {
        return None;
    }
    let src = u16::from_be_bytes([*data.get(offset)?, *data.get(offset + 1)?]);
    let dest = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
    Some((src, dest))
}

fn v4_mapped(octets: [u8; 4]) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..16].copy_from_slice(&octets);
    ip
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Build the classic-pcap bytes, stopping at `max_bytes` of raw output.
fn encode_pcap(
    packets: &[RingPacket],
    linktype: u32,
    snaplen: u32,
    max_bytes: u64,
) -> (Vec<u8>, bool, Vec<&RingPacket>) {
    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX).max(24);
    let mut raw = Vec::with_capacity(limit.min(1 << 20));
    raw.extend_from_slice(&classic_header(linktype, snaplen));
    let mut written = Vec::new();
    let mut truncated = false;
    for packet in packets {
        let record_len = 16 + packet.data.len();
        if raw.len() + record_len > limit {
            truncated = true;
            break;
        }
        let (seconds, micros) = split_micros(packet.ts_micros);
        raw.extend_from_slice(&seconds.to_le_bytes());
        raw.extend_from_slice(&micros.to_le_bytes());
        raw.extend_from_slice(&packet.caplen.to_le_bytes());
        raw.extend_from_slice(&packet.origlen.to_le_bytes());
        raw.extend_from_slice(&packet.data);
        written.push(packet);
    }
    (raw, truncated, written)
}

fn classic_header(linktype: u32, snaplen: u32) -> [u8; 24] {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    header[4..6].copy_from_slice(&2u16.to_le_bytes());
    header[6..8].copy_from_slice(&4u16.to_le_bytes());
    header[16..20].copy_from_slice(&snaplen.to_le_bytes());
    header[20..24].copy_from_slice(&linktype.to_le_bytes());
    header
}

fn split_micros(micros: i64) -> (u32, u32) {
    let micros = micros.max(0);
    let seconds = u32::try_from(micros / 1_000_000).unwrap_or(u32::MAX);
    let subsec = u32::try_from(micros % 1_000_000).unwrap_or(0);
    (seconds, subsec)
}

/// Create `path` (and its missing parents) with mode 0700 and tighten any
/// pre-existing directory to 0700 as well.
fn create_private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {} to mode 0700", path.display()))
}

/// Write `bytes` to `<flows_dir>/tmp/...`, fsync, chmod 0600 and rename.
fn write_atomic(path: &Path, flows_dir: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("capture path has no parent"))?;
    // Captures contain packet payloads: every directory from flows_dir down
    // to the date directory is owner-only (0700), like the file itself.
    let mut dirs: Vec<&Path> = parent
        .ancestors()
        .take_while(|dir| dir.starts_with(flows_dir))
        .collect();
    dirs.reverse();
    if dirs.is_empty() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
        create_private_dir(parent)?;
    } else {
        for dir in dirs {
            create_private_dir(dir)?;
        }
    }

    let tmp_dir = flows_dir.join("tmp");
    create_private_dir(&tmp_dir)?;

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let tmp = tmp_dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("flow"),
        std::process::id(),
        unique
    ));

    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot fsync {}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).ok();
        fs::rename(&tmp, path)
            .with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()))?;
        if let Ok(directory) = File::open(parent) {
            directory.sync_all().ok();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn now_ts() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-pcap-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn job(proto: &str, sport: u16, dport: u16) -> AlertJob {
        AlertJob {
            ts: now_ts(),
            sensor_id: "sensor".to_owned(),
            flow_id: 42,
            signature_id: 9000001,
            src_ip: v4_mapped([10, 0, 0, 1]),
            src_port: sport,
            dest_ip: v4_mapped([10, 0, 0, 2]),
            dest_port: dport,
            proto: proto.to_owned(),
        }
    }

    fn settings(ring: &Path, flows: &Path) -> ExtractSettings {
        ExtractSettings {
            ring_dir: ring.to_path_buf(),
            flows_dir: flows.to_path_buf(),
            before_sec: 60,
            after_sec: 60,
            per_flow_max_bytes: 50 * 1024 * 1024,
        }
    }

    fn ipv4_frame(src: [u8; 4], dst: [u8; 4], proto: u8, sport: u16, dport: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let transport = if matches!(proto, 6 | 17) { 20 } else { 8 };
        let total = u16::try_from(20 + transport).unwrap();
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(proto);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        if matches!(proto, 6 | 17) {
            frame.extend_from_slice(&sport.to_be_bytes());
            frame.extend_from_slice(&dport.to_be_bytes());
            frame.extend_from_slice(&[0; 8]);
            frame.push(0x50);
            frame.push(0x18);
            frame.extend_from_slice(&[0; 6]);
        } else {
            frame.extend_from_slice(&[0; 8]);
        }
        frame
    }

    fn pcap_bytes(packets: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = classic_header(1, OUTPUT_SNAPLEN).to_vec();
        for (sec, usec, frame) in packets {
            bytes.extend_from_slice(&sec.to_le_bytes());
            bytes.extend_from_slice(&usec.to_le_bytes());
            bytes.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(frame);
        }
        bytes
    }

    fn write_ring(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn decode_packets(path: &Path) -> Vec<Vec<u8>> {
        let compressed = fs::read(path).unwrap();
        let decoded = zstd::stream::decode_all(Cursor::new(compressed)).unwrap();
        let mut frames = Vec::new();
        scan_reader(
            Cursor::new(decoded.as_slice()),
            |_lt, _ts, _caplen, _origlen, data| {
                frames.push(data.to_vec());
                true
            },
        )
        .unwrap();
        frames
    }

    #[test]
    fn matches_both_directions_and_ignores_other_ports() {
        let ring = temp_dir("ring-bidir");
        let flows = temp_dir("flows-bidir");
        let ts = now_ts().timestamp() as u32;
        let bytes = pcap_bytes(&[
            (
                ts,
                0,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
            ),
            (
                ts,
                1,
                ipv4_frame([10, 0, 0, 2], [10, 0, 0, 1], 6, 2222, 1111),
            ),
            (
                ts,
                2,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 3333),
            ),
            (
                ts,
                3,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 17, 1111, 2222),
            ),
        ]);
        write_ring(&ring, "sentinel-alert-1-1700000000.pcap", &bytes);

        let extracted = extract_file(&settings(&ring, &flows), &job("TCP", 1111, 2222))
            .unwrap()
            .expect("bidirectional packets are extracted");
        assert_eq!(extracted.packets, 2);
        assert!(!extracted.truncated);
        assert_eq!(decode_packets(&extracted.path).len(), 2);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }

    #[test]
    fn time_window_boundaries_are_inclusive() {
        let ring = temp_dir("ring-window");
        let flows = temp_dir("flows-window");
        let ts = now_ts().timestamp();
        let mut job = job("TCP", 1111, 2222);
        job.ts = DateTime::from_timestamp(ts, 0).unwrap();
        let before = (ts - 60) as u32;
        let after = (ts + 60) as u32;
        let bytes = pcap_bytes(&[
            (
                before - 1,
                0,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
            ),
            (
                before,
                0,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
            ),
            (
                after,
                0,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
            ),
            (
                after + 1,
                0,
                ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
            ),
        ]);
        write_ring(&ring, "sentinel-alert-1-1700000000.pcap", &bytes);

        let extracted = extract_file(&settings(&ring, &flows), &job)
            .unwrap()
            .expect("window has two packets");
        assert_eq!(extracted.packets, 2);
        let first = extracted.first_pkt_ts.timestamp();
        let last = extracted.last_pkt_ts.timestamp();
        assert_eq!(first, ts - 60);
        assert_eq!(last, ts + 60);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }

    #[test]
    fn a_truncated_last_record_keeps_the_packets_before_it() {
        let ring = temp_dir("ring-truncated");
        let flows = temp_dir("flows-truncated");
        let ts = now_ts().timestamp() as u32;
        let frame = ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222);
        let mut bytes = pcap_bytes(&[(ts, 0, frame)]);
        // A second record header whose claimed payload is missing.
        bytes.extend_from_slice(&ts.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&100u32.to_le_bytes());
        bytes.extend_from_slice(&100u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 5]);
        write_ring(&ring, "sentinel-alert-1-1700000000.pcap", &bytes);

        let extracted = extract_file(&settings(&ring, &flows), &job("TCP", 1111, 2222))
            .unwrap()
            .expect("the complete packet is kept");
        assert_eq!(extracted.packets, 1);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }

    #[test]
    fn the_per_flow_cap_truncates_and_marks_the_capture() {
        let ring = temp_dir("ring-cap");
        let flows = temp_dir("flows-cap");
        let ts = now_ts().timestamp() as u32;
        let frame = ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222);
        let bytes = pcap_bytes(&[(ts, 0, frame.clone()), (ts, 1, frame)]);
        write_ring(&ring, "sentinel-alert-1-1700000000.pcap", &bytes);

        let mut settings = settings(&ring, &flows);
        // Header plus one packet, so the second record does not fit.
        settings.per_flow_max_bytes = 24 + 16 + u64::try_from(frame_len()).unwrap();
        let extracted = extract_file(&settings, &job("TCP", 1111, 2222))
            .unwrap()
            .expect("one packet fits");
        assert_eq!(extracted.packets, 1);
        assert!(extracted.truncated, "the cap must set the truncated flag");

        let decompressed =
            zstd::stream::decode_all(Cursor::new(fs::read(&extracted.path).unwrap())).unwrap();
        assert!(decompressed.len() as u64 <= settings.per_flow_max_bytes);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }

    fn frame_len() -> usize {
        ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222).len()
    }

    #[test]
    fn capture_directories_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let ring = temp_dir("ring-modes");
        let flows_parent = temp_dir("flows-modes-parent");
        let flows = flows_parent.join("flows");
        let job = job("TCP", 1111, 2222);
        let date = job.ts.date_naive();
        let year = flows.join(format!("{:04}", date.year()));
        let month = year.join(format!("{:02}", date.month()));
        let day = month.join(format!("{:02}", date.day()));
        // Pre-create with loose modes: extraction must tighten every directory
        // from flows_dir down to the date directory.
        fs::create_dir_all(&day).unwrap();
        for dir in [&flows, &year, &month, &day] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ts = now_ts().timestamp() as u32;
        let frame = ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222);
        write_ring(
            &ring,
            "sentinel-alert-1-1700000000.pcap",
            &pcap_bytes(&[(ts, 0, frame)]),
        );

        let extracted = extract_file(&settings(&ring, &flows), &job)
            .unwrap()
            .expect("capture extracted");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&flows), 0o700);
        assert_eq!(mode(&year), 0o700);
        assert_eq!(mode(&month), 0o700);
        assert_eq!(mode(&day), 0o700);
        assert_eq!(mode(&flows.join("tmp")), 0o700);
        assert_eq!(mode(&extracted.path), 0o600);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows_parent);
    }

    #[test]
    fn default_cap_is_fifty_mib() {
        let config = Config::default();
        assert_eq!(
            ExtractSettings::from_config(&config).per_flow_max_bytes,
            50 * 1024 * 1024
        );
    }

    #[test]
    fn relative_flows_dir_becomes_absolute_in_settings_and_output_path() {
        let cwd = std::env::current_dir().unwrap();
        let mut config = Config::default();
        config.pcap.flows_dir = PathBuf::from("relative-flows-test");
        let settings = ExtractSettings::from_config(&config);
        assert!(settings.flows_dir.is_absolute());
        assert_eq!(settings.flows_dir, cwd.join("relative-flows-test"));
        let path = output_path(&settings, &job("TCP", 1111, 2222));
        assert!(path.is_absolute());
        assert!(
            path.starts_with(cwd.join("relative-flows-test")),
            "path={}",
            path.display()
        );

        // Directly constructed relative settings are also made absolute by
        // output_path, so new pcap rows cannot be stored relative.
        let direct = ExtractSettings {
            ring_dir: cwd.join("ring"),
            flows_dir: PathBuf::from("relative-flows-test"),
            before_sec: 60,
            after_sec: 60,
            per_flow_max_bytes: 1024,
        };
        assert_eq!(output_path(&direct, &job("TCP", 1111, 2222)), path);
        assert_eq!(
            super::super::absolute_flows_dir(Path::new("/var/lib/sentinel/pcap/flows")),
            PathBuf::from("/var/lib/sentinel/pcap/flows")
        );
    }

    #[derive(Default)]
    struct RecordingIndex {
        rows: Mutex<Vec<PcapRow>>,
    }

    impl PcapIndex for RecordingIndex {
        fn record(&self, row: PcapRow) -> crate::pcap::store::BoxFuture<'_, Result<RecordOutcome>> {
            Box::pin(async move {
                let mut rows = self.rows.lock().unwrap();
                if rows.iter().any(|existing| {
                    existing.ts == row.ts
                        && existing.signature_id == row.signature_id
                        && existing.path == row.path
                }) {
                    return Ok(RecordOutcome::Duplicate);
                }
                rows.push(row);
                Ok(RecordOutcome::Inserted)
            })
        }

        fn latest_for_path(
            &self,
            path: String,
        ) -> crate::pcap::store::BoxFuture<'_, Result<Option<PcapRow>>> {
            Box::pin(async move {
                Ok(self
                    .rows
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|row| row.path == path)
                    .cloned())
            })
        }

        fn delete_path(&self, path: String) -> crate::pcap::store::BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                self.rows.lock().unwrap().retain(|row| row.path != path);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_second_alert_reuses_the_file_and_adds_a_row() {
        let ring = temp_dir("ring-reuse");
        let flows = temp_dir("flows-reuse");
        let ts = now_ts().timestamp() as u32;
        let bytes = pcap_bytes(&[(
            ts,
            0,
            ipv4_frame([10, 0, 0, 1], [10, 0, 0, 2], 6, 1111, 2222),
        )]);
        write_ring(&ring, "sentinel-alert-1-1700000000.pcap", &bytes);

        let settings = settings(&ring, &flows);
        let index = RecordingIndex::default();
        let metrics = PcapMetrics::default();
        let first = job("TCP", 1111, 2222);
        let result = extract_and_record(&settings, &first, &index, &metrics)
            .await
            .unwrap();
        let ExtractResult::Written(first_capture) = result else {
            panic!("first alert must write the file: {result:?}");
        };
        let original = fs::read(&first_capture.path).unwrap();
        let modified = fs::metadata(&first_capture.path)
            .unwrap()
            .modified()
            .unwrap();

        let mut second = first.clone();
        second.signature_id += 1;
        let result = extract_and_record(&settings, &second, &index, &metrics)
            .await
            .unwrap();
        let ExtractResult::Reused(second_capture) = result else {
            panic!("second alert must reuse the file: {result:?}");
        };
        assert_eq!(second_capture.path, first_capture.path);
        assert_eq!(fs::read(&second_capture.path).unwrap(), original);
        assert_eq!(
            fs::metadata(&second_capture.path)
                .unwrap()
                .modified()
                .unwrap(),
            modified
        );
        let rows = index.rows.lock().unwrap();
        assert_eq!(rows.len(), 2, "one row per alert, same path");
        assert_eq!(rows[0].path, rows[1].path);
        assert_eq!(rows[0].signature_id + 1, rows[1].signature_id);

        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }

    #[test]
    fn an_empty_ring_yields_no_capture() {
        let ring = temp_dir("ring-empty");
        let flows = temp_dir("flows-empty");
        let result = extract_file(&settings(&ring, &flows), &job("TCP", 1111, 2222)).unwrap();
        assert!(result.is_none());
        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&flows);
    }
}
