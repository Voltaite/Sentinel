//! Minimal ring-pcap reader and TCP stream reassembly for one flow.
//!
//! Ring files are ordinary uncompressed pcap files written by Suricata. A
//! file can still be appended while it is read, so a truncated final record
//! ends the scan cleanly and the packets decoded beforehand are kept. Only
//! TCP payloads matching the alert flow (both directions) are retained, with
//! a cap of [`MAX_DIRECTION_BYTES`] and [`MAX_SEGMENTS_PER_DIRECTION`] segments
//! per direction. Payload bytes are only copied after the packet's endpoints
//! match the flow, so unrelated large flows are not copied into memory.

use std::fs::File;
#[cfg(test)]
use std::io::Cursor;
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use pcap_parser::pcap::LegacyPcapReader;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{PcapBlockOwned, PcapError};

use super::content::truncate_utf8;

/// Maximum reassembled payload kept per direction.
pub const MAX_DIRECTION_BYTES: usize = 1024 * 1024;
/// Maximum stored segments per direction. A flow of millions of one-byte
/// segments would otherwise grow `Segments::items` without bound even though
/// the reassembled bytes stay under [`MAX_DIRECTION_BYTES`].
pub const MAX_SEGMENTS_PER_DIRECTION: usize = 4_096;
/// Streaming parser buffer; larger than any jumbo frame.
const READ_BUFFER: usize = 256 * 1024;
/// Upper bound of raw segment bytes kept per direction before reassembly, so a
/// huge flow cannot grow the task's memory without bound. Twice the final cap
/// leaves room for out-of-order segments.
const MAX_STORED_SEGMENT_BYTES: usize = MAX_DIRECTION_BYTES * 2;

#[cfg(test)]
thread_local! {
    /// Bytes copied into a direction's stored segments by `Segments::push`.
    /// This only covers the reassembly layer; `parse_tcp_packet_borrows_payload_without_copying`
    /// separately asserts the parser returns a borrowed slice of the pcap frame,
    /// so a regression that reintroduces `to_vec()` in parsing is still caught.
    static COPIED_PAYLOAD_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// Maximum stored content-type length in bytes.
pub const CONTENT_TYPE_MAX_BYTES: usize = 128;

/// One flow endpoint with IPv4 addresses stored as IPv4-mapped IPv6 bytes,
/// matching `alerts`/`flows` storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub ip: [u8; 16],
    pub port: u16,
}

/// Initiator (client) and responder (server) endpoints of one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTuple {
    pub initiator: Endpoint,
    pub responder: Endpoint,
}

impl FlowTuple {
    /// Build a tuple from textual addresses and ports. Returns `None` when an
    /// address is missing/invalid or a port is zero (flows without transport
    /// ports are not reassembled).
    #[must_use]
    pub fn parse(src_ip: &str, src_port: u16, dest_ip: &str, dest_port: u16) -> Option<Self> {
        if src_port == 0 || dest_port == 0 {
            return None;
        }
        Some(Self {
            initiator: Endpoint {
                ip: ip_to_bytes(src_ip)?,
                port: src_port,
            },
            responder: Endpoint {
                ip: ip_to_bytes(dest_ip)?,
                port: dest_port,
            },
        })
    }
}

/// Parse an address string into the 16-byte representation used in ClickHouse
/// (IPv4 becomes IPv4-mapped IPv6).
#[must_use]
pub fn ip_to_bytes(text: &str) -> Option<[u8; 16]> {
    match text.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => Some(v4_mapped(address.octets())),
        IpAddr::V6(address) => Some(normalize_v6(address)),
    }
}

fn normalize_v6(address: Ipv6Addr) -> [u8; 16] {
    address.octets()
}

fn v4_mapped(octets: [u8; 4]) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..16].copy_from_slice(&octets);
    ip
}

/// Reassembled TCP payloads for one flow. `request` is initiator -> responder
/// and `response` is responder -> initiator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowPayloads {
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    pub request_truncated: bool,
    pub response_truncated: bool,
}

/// Parse one ring file and reassemble the matching TCP flow.
///
/// Returns `Ok(None)` when the file is not a readable classic pcap. IO errors
/// opening/reading the file are returned as `Err` so the caller can warn and
/// skip the alert.
pub fn parse_flow_from_file(path: &Path, tuple: &FlowTuple) -> Result<Option<FlowPayloads>> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    parse_flow_from_reader(BufReader::new(file), tuple)
}

/// Same as [`parse_flow_from_file`] over an in-memory buffer (for tests).
#[cfg(test)]
pub fn parse_flow_from_bytes(bytes: &[u8], tuple: &FlowTuple) -> Result<Option<FlowPayloads>> {
    parse_flow_from_reader(Cursor::new(bytes), tuple)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Request,
    Response,
}

fn parse_flow_from_reader<R: Read>(reader: R, tuple: &FlowTuple) -> Result<Option<FlowPayloads>> {
    let mut iter = match LegacyPcapReader::new(READ_BUFFER, reader) {
        Ok(iter) => iter,
        Err(err) => {
            tracing::debug!(target: "sentinel::compromise", "not a readable classic pcap: {err:?}");
            return Ok(None);
        }
    };
    let mut linktype = 1u32;
    let mut request = Segments::default();
    let mut response = Segments::default();
    loop {
        match iter.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(header) => {
                        linktype = u32::try_from(header.network.0).unwrap_or(1);
                    }
                    PcapBlockOwned::Legacy(packet) => {
                        if let Some(parsed) = parse_tcp_packet(linktype, packet.data)
                            && let Some(direction) = match_direction(tuple, &parsed)
                        {
                            match direction {
                                Direction::Request => request.push(parsed.seq, parsed.payload),
                                Direction::Response => response.push(parsed.seq, parsed.payload),
                            }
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
    let (request_bytes, request_truncated) = request.reassemble();
    let (response_bytes, response_truncated) = response.reassemble();
    Ok(Some(FlowPayloads {
        request: request_bytes,
        response: response_bytes,
        request_truncated,
        response_truncated,
    }))
}

fn match_direction(tuple: &FlowTuple, packet: &TcpPacket) -> Option<Direction> {
    if packet.src == tuple.initiator && packet.dst == tuple.responder {
        Some(Direction::Request)
    } else if packet.src == tuple.responder && packet.dst == tuple.initiator {
        Some(Direction::Response)
    } else {
        None
    }
}

#[derive(Debug, Default)]
struct Segments {
    items: Vec<(u32, Vec<u8>)>,
    total: usize,
    overflow: bool,
}

impl Segments {
    fn push(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        if self.items.len() >= MAX_SEGMENTS_PER_DIRECTION || self.total >= MAX_STORED_SEGMENT_BYTES
        {
            self.overflow = true;
            return;
        }
        let remaining = MAX_STORED_SEGMENT_BYTES - self.total;
        let take = payload.len().min(remaining);
        if take < payload.len() {
            self.overflow = true;
        }
        #[cfg(test)]
        COPIED_PAYLOAD_BYTES.with(|copied| copied.set(copied.get() + take));
        self.items.push((seq, payload[..take].to_vec()));
        self.total += take;
        if self.total >= MAX_STORED_SEGMENT_BYTES {
            self.overflow = true;
        }
    }

    fn reassemble(&self) -> (Vec<u8>, bool) {
        if self.items.is_empty() {
            return (Vec::new(), self.overflow);
        }
        let reference = self.items[0].0;
        let mut ordered: Vec<(i64, &[u8])> = self
            .items
            .iter()
            .map(|(seq, data)| {
                let offset = i64::from(seq.wrapping_sub(reference) as i32);
                (offset, data.as_slice())
            })
            .collect();
        ordered.sort_by_key(|(offset, _)| *offset);
        let base = ordered[0].0;
        let mut end = base;
        for (offset, data) in &ordered {
            end = end.max(*offset + i64::try_from(data.len()).unwrap_or(i64::MAX));
        }
        let span = usize::try_from((end - base).max(0)).unwrap_or(usize::MAX);
        let take = span.min(MAX_DIRECTION_BYTES);
        let truncated = self.overflow || span > MAX_DIRECTION_BYTES;
        let mut buffer = vec![0u8; take];
        for (offset, data) in ordered {
            let start = usize::try_from(offset - base).unwrap_or(usize::MAX);
            if start >= take {
                continue;
            }
            let len = data.len().min(take - start);
            buffer[start..start + len].copy_from_slice(&data[..len]);
        }
        (buffer, truncated)
    }
}

#[derive(Debug, Clone)]
struct TcpPacket<'a> {
    src: Endpoint,
    dst: Endpoint,
    seq: u32,
    payload: &'a [u8],
}

fn parse_tcp_packet<'a>(linktype: u32, data: &'a [u8]) -> Option<TcpPacket<'a>> {
    let (offset, hint) = layer3_offset(linktype, data)?;
    let payload = data.get(offset..)?;
    match hint.unwrap_or_else(|| payload.first().map(|byte| byte >> 4).unwrap_or(0)) {
        4 => parse_ipv4_tcp(payload),
        6 => parse_ipv6_tcp(payload),
        _ => None,
    }
}

fn layer3_offset(linktype: u32, data: &[u8]) -> Option<(usize, Option<u8>)> {
    match linktype {
        0 => {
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
        101 | 12 => Some((0, None)),
        228 => Some((0, Some(4))),
        229 => Some((0, Some(6))),
        _ => None,
    }
}

fn parse_ipv4_tcp(data: &[u8]) -> Option<TcpPacket<'_>> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len || data[9] != 6 {
        return None;
    }
    let fragment = u16::from_be_bytes([data[6], data[7]]) & 0x1fff;
    if fragment != 0 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let ip_end = if total_len >= header_len && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };
    let src_ip = v4_mapped(data.get(12..16)?.try_into().ok()?);
    let dst_ip = v4_mapped(data.get(16..20)?.try_into().ok()?);
    parse_tcp_segment(data, header_len, ip_end, src_ip, dst_ip)
}

fn parse_ipv6_tcp(data: &[u8]) -> Option<TcpPacket<'_>> {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return None;
    }
    let src_ip: [u8; 16] = data.get(8..24)?.try_into().ok()?;
    let dst_ip: [u8; 16] = data.get(24..40)?.try_into().ok()?;
    let payload_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let ip_end = if 40 + payload_len <= data.len() {
        40 + payload_len
    } else {
        data.len()
    };
    let mut next = data[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let extension = *data.get(offset)?;
                let length = (usize::from(*data.get(offset + 1)?) + 1) * 8;
                offset = offset.checked_add(length)?;
                next = extension;
            }
            44 => {
                let fragment = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                next = *data.get(offset)?;
                offset = offset.checked_add(8)?;
            }
            51 => {
                let extension = *data.get(offset)?;
                let length = (usize::from(*data.get(offset + 1)?) + 2) * 4;
                offset = offset.checked_add(length)?;
                next = extension;
            }
            _ => break,
        }
        if offset >= data.len() || offset >= ip_end {
            return None;
        }
    }
    if next != 6 {
        return None;
    }
    parse_tcp_segment(data, offset, ip_end, src_ip, dst_ip)
}

fn parse_tcp_segment<'a>(
    data: &'a [u8],
    offset: usize,
    ip_end: usize,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
) -> Option<TcpPacket<'a>> {
    if offset + 20 > ip_end || offset + 20 > data.len() {
        return None;
    }
    let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let mut seq = u32::from_be_bytes([
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ]);
    let data_offset = usize::from(data[offset + 12] >> 4) * 4;
    if data_offset < 20 || offset + data_offset > ip_end || offset + data_offset > data.len() {
        return None;
    }
    let flags = data[offset + 13];
    let payload_start = offset + data_offset;
    let payload_end = ip_end.min(data.len());
    if payload_end <= payload_start {
        return None;
    }
    let payload = &data[payload_start..payload_end];
    if flags & 0x02 != 0 {
        // A SYN consumes one sequence number before any payload bytes.
        seq = seq.wrapping_add(1);
    }
    Some(TcpPacket {
        src: Endpoint {
            ip: src_ip,
            port: src_port,
        },
        dst: Endpoint {
            ip: dst_ip,
            port: dst_port,
        },
        seq,
        payload,
    })
}

/// Whether a response payload starts with an HTTP status line.
#[must_use]
pub fn is_http_response(payload: &[u8]) -> bool {
    payload.starts_with(b"HTTP/")
}

/// Parse the HTTP status code from the first status line.
///
/// Returns `None` when the payload does not start with `HTTP/` or the status
/// line is incomplete/malformed.
#[must_use]
pub fn parse_http_status(payload: &[u8]) -> Option<u16> {
    let line_end = payload
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(payload.len());
    let line = payload.get(..line_end)?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line
        .split(|&byte| byte == b' ' || byte == b'\t')
        .filter(|part| !part.is_empty());
    let version = parts.next()?;
    if !version.starts_with(b"HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = std::str::from_utf8(code).ok()?.parse::<u16>().ok()?;
    (100..=599).contains(&code).then_some(code)
}

/// Parse and normalize the `Content-Type` header from an HTTP response.
#[must_use]
pub fn parse_http_content_type(payload: &[u8]) -> Option<String> {
    let header_end =
        find_subslice(payload, b"\r\n\r\n").or_else(|| find_subslice(payload, b"\n\n"))?;
    let headers = payload.get(..header_end)?;
    let mut lines = headers.split(|&byte| byte == b'\n');
    lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(b"content-type") {
            let value = trim_ascii(&line[colon + 1..]);
            let text = String::from_utf8_lossy(value);
            let cleaned: String = text.chars().filter(|ch| !ch.is_control()).collect();
            let cleaned = cleaned.trim();
            if cleaned.is_empty() {
                return None;
            }
            let (truncated, _) = truncate_utf8(cleaned, CONTENT_TYPE_MAX_BYTES);
            return Some(truncated);
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap_bytes(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&262_144u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        for (index, frame) in packets.iter().enumerate() {
            bytes.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            bytes.extend_from_slice(&(index as u32).to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(frame);
        }
        bytes
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_header_len = 20usize;
        let total_ip = 20 + tcp_header_len + payload.len();
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(total_ip as u16).to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(6);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(payload);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_frame_v6(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_header_len = 20usize;
        let payload_len = tcp_header_len + payload.len();
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
        frame.push(6);
        frame.push(64);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(&[0; 2]);
        frame.extend_from_slice(payload);
        frame
    }

    fn test_tuple() -> FlowTuple {
        FlowTuple::parse("10.0.0.1", 12345, "10.0.0.2", 80).unwrap()
    }

    #[test]
    fn reassembles_out_of_order_and_retransmitted_segments() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\n";
        let body = b"hello world";
        let req = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let frames = vec![
            tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 12345, 80, 1000, 0x18, req),
            // Response body segment arrives before the header segment.
            tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                5000 + head.len() as u32,
                0x18,
                body,
            ),
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 5000, 0x18, head),
            // Retransmission of the first response segment.
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 5000, 0x18, head),
            // Unrelated flow must be ignored.
            tcp_frame([10, 0, 0, 3], [10, 0, 0, 2], 40000, 80, 9000, 0x18, b"nope"),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .expect("classic pcap");
        assert_eq!(payloads.request, req);
        assert_eq!(
            payloads.response,
            [head.as_slice(), body.as_slice()].concat()
        );
        assert!(!payloads.request_truncated);
        assert!(!payloads.response_truncated);
    }

    #[test]
    fn syn_sequence_consumption_is_accounted_for() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let frames = vec![
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 4999, 0x12, b""),
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 5000, 0x18, head),
        ];
        // The SYN has no payload and is skipped; the data segment starts at 5000.
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response, head);
    }

    #[test]
    fn truncated_tail_keeps_earlier_packets() {
        let frame = tcp_frame(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            12345,
            80,
            1000,
            0x18,
            b"GET /",
        );
        let mut bytes = pcap_bytes(&[frame]);
        // A second record header whose payload is only partly present.
        bytes.extend_from_slice(&1_700_000_001u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&100u32.to_le_bytes());
        bytes.extend_from_slice(&100u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 5]);
        let payloads = parse_flow_from_bytes(&bytes, &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.request, b"GET /");
    }

    #[test]
    fn reassembles_ipv6_flows() {
        let tuple = FlowTuple::parse("2001:db8::1", 12345, "2001:db8::2", 80).unwrap();
        let client = ip_to_bytes("2001:db8::1").unwrap();
        let server = ip_to_bytes("2001:db8::2").unwrap();
        let other = ip_to_bytes("2001:db8::3").unwrap();
        let req = b"GET /v6 HTTP/1.1\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\n\r\nok";
        let frames = vec![
            tcp_frame_v6(client, server, 12345, 80, 1000, 0x18, req),
            tcp_frame_v6(server, client, 80, 12345, 5000, 0x18, resp),
            tcp_frame_v6(other, server, 40000, 80, 9000, 0x18, b"unrelated"),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &tuple)
            .unwrap()
            .unwrap();
        assert_eq!(payloads.request, req);
        assert_eq!(payloads.response, resp);
    }

    #[test]
    fn reassembles_across_sequence_wraparound() {
        let frames = vec![
            tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                u32::MAX - 2,
                0x18,
                b"abc",
            ),
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 0, 0x18, b"def"),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response, b"abcdef");
        assert!(!payloads.response_truncated);
    }

    #[test]
    fn overlapping_segments_same_seq_use_later_bytes() {
        let frames = vec![
            tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                5000,
                0x18,
                b"abcdefghij",
            ),
            tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                5000,
                0x18,
                b"HELLO",
            ),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response, b"HELLOfghij");
        assert!(!payloads.response_truncated);
    }

    #[test]
    fn syn_with_payload_starts_at_next_sequence_number() {
        let frames = vec![
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 1000, 0x12, b"AB"),
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 12345, 1003, 0x18, b"CD"),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response, b"ABCD");
    }

    #[test]
    fn caps_segments_per_direction() {
        let count = MAX_SEGMENTS_PER_DIRECTION + 500;
        let mut frames = Vec::with_capacity(count);
        for index in 0..count {
            frames.push(tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                1000 + index as u32,
                0x18,
                b"a",
            ));
        }
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response.len(), MAX_SEGMENTS_PER_DIRECTION);
        assert!(payloads.response_truncated);
    }

    #[test]
    fn parse_tcp_packet_borrows_payload_without_copying() {
        let frame = tcp_frame(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            12345,
            80,
            1000,
            0x18,
            b"GET /borrow",
        );
        let parsed = parse_tcp_packet(1, &frame).expect("TCP packet parses");
        assert_eq!(parsed.payload, b"GET /borrow");
        let frame_start = frame.as_ptr() as usize;
        let frame_end = frame_start + frame.len();
        let payload_start = parsed.payload.as_ptr() as usize;
        let payload_end = payload_start + parsed.payload.len();
        assert!(
            payload_start >= frame_start && payload_end <= frame_end,
            "payload must borrow the pcap frame slice instead of being copied"
        );
    }

    #[test]
    fn unrelated_large_flow_payload_is_not_copied() {
        COPIED_PAYLOAD_BYTES.with(|copied| copied.set(0));
        let big = vec![b'Z'; 60_000];
        let frames = vec![
            tcp_frame([10, 0, 0, 9], [10, 0, 0, 2], 40000, 80, 9000, 0x18, &big),
            tcp_frame([10, 0, 0, 2], [10, 0, 0, 9], 80, 40000, 9000, 0x18, &big),
            tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 12345, 80, 1000, 0x18, b"GET"),
        ];
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.request, b"GET");
        assert!(payloads.response.is_empty());
        assert!(!payloads.response_truncated);
        let copied = COPIED_PAYLOAD_BYTES.with(|copied| copied.get());
        assert_eq!(copied, 3, "only the matching flow payload may be copied");
    }

    #[test]
    fn caps_each_direction_at_one_mib() {
        let chunk = vec![b'A'; 60_000];
        let mut frames = Vec::new();
        for index in 0..25u32 {
            frames.push(tcp_frame(
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                80,
                12345,
                1000 + index * 60_000,
                0x18,
                &chunk,
            ));
        }
        let payloads = parse_flow_from_bytes(&pcap_bytes(&frames), &test_tuple())
            .unwrap()
            .unwrap();
        assert_eq!(payloads.response.len(), MAX_DIRECTION_BYTES);
        assert!(payloads.response_truncated);
    }

    #[test]
    fn parses_http_status_and_content_type() {
        assert_eq!(parse_http_status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(parse_http_status(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(
            parse_http_status(b"HTTP/1.1 503 Service Unavailable"),
            Some(503)
        );
        assert_eq!(parse_http_status(b"HTTP/1.1 20 Oops"), None);
        assert_eq!(parse_http_status(b"HTTP/1.1\r\n"), None);
        assert_eq!(parse_http_status(b"NOTHTTP 200 OK\r\n"), None);
        assert_eq!(parse_http_status(b""), None);
        assert!(is_http_response(b"HTTP/1.1 200 OK"));
        assert!(!is_http_response(b"GET / HTTP/1.1"));

        let response =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            parse_http_content_type(response).as_deref(),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(parse_http_content_type(b"HTTP/1.1 200 OK\r\n\r\n"), None);
        let long = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\n\r\n",
            "a".repeat(500)
        );
        let parsed = parse_http_content_type(long.as_bytes()).unwrap();
        assert!(parsed.len() <= CONTENT_TYPE_MAX_BYTES);
    }
}
