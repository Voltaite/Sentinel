//! Suricata protocol anomaly (`event_type: anomaly`) alerts.
//!
//! Suricata's EVE `anomaly` records are not rule matches: decode, stream and
//! app-layer diagnostics carry an `anomaly.type` (`decode`, `stream`,
//! `applayer`, or `unknown` on Suricata 8), an `event` name, an optional
//! `layer`, an optional `app_proto` and an optional numeric `code`. This module
//! turns one [`AnomalyEvent`] into an `alerts` row with a fixed contract shared
//! with the API, WebUI and docs:
//!
//! - `event_type = "protocol_anomaly"`, `rule_source = "protocol_anomaly"` and
//!   `action = "allowed"`.
//! - Known events map to fixed signature ids in `9_200_001..=9_200_099`,
//!   severity 3 (medium) or 4 (low) and Chinese signatures of the form
//!   `协议异常：<中文短语>`. Unlisted events keep typed fallback ids
//!   `9_200_091..=9_200_094`.
//! - App-layer parser/detection diagnostics (`type = applayer` with `layer`
//!   `parser`, `proto_parser` or `proto_detect`) are always severity 4 (low) and gain
//!   the extra `解析器诊断` tag; they also deduplicate on a coarse network-pair
//!   key for at least six hours (see [`DIAGNOSTIC_DEDUPE_WINDOW_SECS`]).
//! - `category` describes the layer (`协议异常（解码层）`, `协议异常（流层）`,
//!   `协议异常（应用层）`, `协议异常（未知层）`) and `tags` is
//!   `["协议异常", "<解码/流/应用层/未知>"]`, plus `解析器诊断` for
//!   parser diagnostics.
//! - `raw` keeps the original EVE line, including every anomaly evidence
//!   field.
//!
//! Live ingestion passes events through [`AnomalyGate`] first (type switches,
//! ignore list, fixed-window deduplication and a per-minute cap). The gate is
//! pure Rust with an injected `Instant`, so every rule is unit-testable
//! without I/O and its state survives Suricata reconnects.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use sentinel_eve::{Anomaly, AnomalyEvent, Common};
use sha2::{Digest, Sha256};

use crate::config::AnomalyConfig;
use crate::enrich::Enrichment;
use crate::ingest::{self, AlertRow};

/// `alert.rule_source` value for protocol anomaly alerts.
pub const RULE_SOURCE: &str = "protocol_anomaly";
/// `alert.event_type` value for protocol anomaly alerts.
pub const EVENT_TYPE: &str = "protocol_anomaly";
/// Passive anomaly alerts never rewrite traffic.
pub const ACTION: &str = "allowed";
/// First signature id reserved for protocol anomaly alerts.
pub const SID_MIN: u32 = 9_200_001;
/// Last signature id reserved for protocol anomaly alerts.
pub const SID_MAX: u32 = 9_200_099;
/// Common prefix of every protocol anomaly signature.
pub const SIGNATURE_PREFIX: &str = "协议异常：";
/// Maximum characters of the raw event name embedded in a fallback signature.
pub const MAX_EVENT_DISPLAY_CHARS: usize = 80;
/// Hard bound on the deduplication table.
pub const MAX_DEDUPE_ENTRIES: usize = 50_000;
/// Extra tag applied to app-layer parser/detection diagnostics.
pub const DIAGNOSTIC_TAG: &str = "解析器诊断";
/// Minimum fixed dedupe window for parser/detection diagnostics, in seconds.
pub const DIAGNOSTIC_DEDUPE_WINDOW_SECS: u64 = 21_600;

const MAX_EVENT_LOOKUP_CHARS: usize = 512;
const MAX_TYPE_LOOKUP_CHARS: usize = 128;
const MAX_LAYER_LOOKUP_CHARS: usize = 128;
const MAX_APP_PROTO_LOOKUP_CHARS: usize = 128;
const MAX_DESCRIPTION_HASH_CHARS: usize = 512;
const MAX_PROTO_COLUMN_CHARS: usize = 32;
const MAX_APP_PROTO_COLUMN_CHARS: usize = 64;
// Resource-protection bounds for lookup/hash fields. Overlong inputs are
// truncated at these character limits (event/description 512 chars,
// type/layer/app_proto 128, proto 32); two inputs that differ only past the
// bound can collide in the alert id or dedupe key. This is an intentional
// trade-off to avoid 1 MiB fields amplifying memory/hash work (tracked in
// KNOWN_ISSUES).

const SID_DECODE_FALLBACK: u32 = 9_200_091;
const SID_STREAM_FALLBACK: u32 = 9_200_092;
const SID_APPLAYER_FALLBACK: u32 = 9_200_093;
const SID_UNKNOWN_FALLBACK: u32 = 9_200_094;

const RATE_WINDOW: StdDuration = StdDuration::from_secs(60);

/// One entry of the fixed known-event table.
struct KnownEvent {
    key: &'static str,
    signature_id: u32,
    severity: u8,
    phrase: &'static str,
}

/// Normalised event key to fixed signature id, severity and Chinese phrase.
///
/// Keys are the output of [`normalize_event_key`]; the table is sorted by
/// signature id and stays inside `SID_MIN..=SID_MAX`.
const KNOWN_EVENTS: &[KnownEvent] = &[
    // Decode (severity 3).
    KnownEvent {
        key: "AFP_TRUNC_PKT",
        signature_id: 9_200_001,
        severity: 3,
        phrase: "抓包截断报文",
    },
    KnownEvent {
        key: "IPV4_PKT_TOO_SMALL",
        signature_id: 9_200_002,
        severity: 3,
        phrase: "IPv4 报文过短",
    },
    KnownEvent {
        key: "IPV4_HLEN_TOO_SMALL",
        signature_id: 9_200_003,
        severity: 3,
        phrase: "IPv4 首部长度过短",
    },
    KnownEvent {
        key: "IPV4_IPLEN_SMALLER_THAN_HLEN",
        signature_id: 9_200_004,
        severity: 3,
        phrase: "IPv4 总长度小于首部长度",
    },
    KnownEvent {
        key: "IPV4_TRUNC_PKT",
        signature_id: 9_200_005,
        severity: 3,
        phrase: "IPv4 报文截断",
    },
    KnownEvent {
        key: "IPV4_OPT_INVALID",
        signature_id: 9_200_006,
        severity: 3,
        phrase: "IPv4 选项无效",
    },
    KnownEvent {
        key: "IPV4_OPT_INVALID_LEN",
        signature_id: 9_200_007,
        severity: 3,
        phrase: "IPv4 选项长度无效",
    },
    KnownEvent {
        key: "IPV4_OPT_MALFORMED",
        signature_id: 9_200_008,
        severity: 3,
        phrase: "IPv4 选项格式错误",
    },
    KnownEvent {
        key: "IPV4_OPT_DUPLICATE",
        signature_id: 9_200_009,
        severity: 3,
        phrase: "IPv4 选项重复",
    },
    KnownEvent {
        key: "IPV4_OPT_UNKNOWN",
        signature_id: 9_200_010,
        severity: 3,
        phrase: "未知 IPv4 选项",
    },
    KnownEvent {
        key: "IPV4_WRONG_IP_VER",
        signature_id: 9_200_011,
        severity: 3,
        phrase: "IPv4 报头版本错误",
    },
    KnownEvent {
        key: "IPV4_WITH_ICMPV6",
        signature_id: 9_200_012,
        severity: 3,
        phrase: "IPv4 报文携带 ICMPv6 首部",
    },
    KnownEvent {
        key: "IPV4_FRAG_OVERLAP",
        signature_id: 9_200_013,
        severity: 3,
        phrase: "IPv4 分片重叠",
    },
    KnownEvent {
        key: "IPV4_FRAG_PKT_TOO_LARGE",
        signature_id: 9_200_014,
        severity: 3,
        phrase: "IPv4 分片过大",
    },
    KnownEvent {
        key: "IPV4_FRAG_IGNORED",
        signature_id: 9_200_015,
        severity: 3,
        phrase: "IPv4 分片被忽略",
    },
    KnownEvent {
        key: "IPV6_PKT_TOO_SMALL",
        signature_id: 9_200_016,
        severity: 3,
        phrase: "IPv6 报文过短",
    },
    KnownEvent {
        key: "IPV6_TRUNC_PKT",
        signature_id: 9_200_017,
        severity: 3,
        phrase: "IPv6 报文截断",
    },
    KnownEvent {
        key: "IPV6_TRUNC_EXTHDR",
        signature_id: 9_200_018,
        severity: 3,
        phrase: "IPv6 扩展首部截断",
    },
    KnownEvent {
        key: "IPV6_EXTHDR_DUPL_FH",
        signature_id: 9_200_019,
        severity: 3,
        phrase: "IPv6 分片首部重复",
    },
    KnownEvent {
        key: "IPV6_EXTHDR_DUPL_RH",
        signature_id: 9_200_020,
        severity: 3,
        phrase: "IPv6 路由首部重复",
    },
    KnownEvent {
        key: "IPV6_EXTHDR_INVALID_OPTLEN",
        signature_id: 9_200_021,
        severity: 3,
        phrase: "IPv6 扩展首部选项长度无效",
    },
    KnownEvent {
        key: "IPV6_WRONG_IP_VER",
        signature_id: 9_200_022,
        severity: 3,
        phrase: "IPv6 报头版本错误",
    },
    KnownEvent {
        key: "IPV6_UNKNOWN_NEXT_HEADER",
        signature_id: 9_200_023,
        severity: 3,
        phrase: "IPv6 未知下一首部",
    },
    KnownEvent {
        key: "IPV6_FRAG_OVERLAP",
        signature_id: 9_200_024,
        severity: 3,
        phrase: "IPv6 分片重叠",
    },
    KnownEvent {
        key: "IPV6_FRAG_PKT_TOO_LARGE",
        signature_id: 9_200_025,
        severity: 3,
        phrase: "IPv6 分片过大",
    },
    KnownEvent {
        key: "ICMPV4_PKT_TOO_SMALL",
        signature_id: 9_200_026,
        severity: 3,
        phrase: "ICMPv4 报文过短",
    },
    KnownEvent {
        key: "ICMPV4_UNKNOWN_TYPE",
        signature_id: 9_200_027,
        severity: 3,
        phrase: "ICMPv4 未知类型",
    },
    KnownEvent {
        key: "ICMPV4_UNKNOWN_CODE",
        signature_id: 9_200_028,
        severity: 3,
        phrase: "ICMPv4 未知代码",
    },
    KnownEvent {
        key: "ICMPV4_IPV4_TRUNC_PKT",
        signature_id: 9_200_029,
        severity: 3,
        phrase: "ICMPv4 报文截断",
    },
    KnownEvent {
        key: "ICMPV4_IPV4_UNKNOWN_VER",
        signature_id: 9_200_030,
        severity: 3,
        phrase: "ICMPv4 版本未知",
    },
    KnownEvent {
        key: "ICMPV6_PKT_TOO_SMALL",
        signature_id: 9_200_031,
        severity: 3,
        phrase: "ICMPv6 报文过短",
    },
    KnownEvent {
        key: "ICMPV6_UNKNOWN_TYPE",
        signature_id: 9_200_032,
        severity: 3,
        phrase: "ICMPv6 未知类型",
    },
    KnownEvent {
        key: "ICMPV6_UNKNOWN_CODE",
        signature_id: 9_200_033,
        severity: 3,
        phrase: "ICMPv6 未知代码",
    },
    KnownEvent {
        key: "ICMPV6_IPV6_TRUNC_PKT",
        signature_id: 9_200_034,
        severity: 3,
        phrase: "ICMPv6 报文截断",
    },
    KnownEvent {
        key: "ICMPV6_IPV6_UNKNOWN_VER",
        signature_id: 9_200_035,
        severity: 3,
        phrase: "ICMPv6 版本未知",
    },
    KnownEvent {
        key: "TCP_PKT_TOO_SMALL",
        signature_id: 9_200_036,
        severity: 3,
        phrase: "TCP 报文过短",
    },
    KnownEvent {
        key: "TCP_HLEN_TOO_SMALL",
        signature_id: 9_200_037,
        severity: 3,
        phrase: "TCP 首部长度过短",
    },
    KnownEvent {
        key: "TCP_INVALID_OPTLEN",
        signature_id: 9_200_038,
        severity: 3,
        phrase: "TCP 选项长度无效",
    },
    KnownEvent {
        key: "TCP_OPT_INVALID_LEN",
        signature_id: 9_200_039,
        severity: 3,
        phrase: "TCP 选项长度无效",
    },
    KnownEvent {
        key: "TCP_OPT_DUPLICATE",
        signature_id: 9_200_040,
        severity: 3,
        phrase: "TCP 选项重复",
    },
    KnownEvent {
        key: "TCP_OPT_WSCALE_OVER_MAX",
        signature_id: 9_200_041,
        severity: 3,
        phrase: "TCP 窗口缩放值过大",
    },
    KnownEvent {
        key: "UDP_PKT_TOO_SMALL",
        signature_id: 9_200_042,
        severity: 3,
        phrase: "UDP 报文过短",
    },
    KnownEvent {
        key: "UDP_HLEN_TOO_SMALL",
        signature_id: 9_200_043,
        severity: 3,
        phrase: "UDP 首部长度过短",
    },
    KnownEvent {
        key: "UDP_HLEN_INVALID",
        signature_id: 9_200_044,
        severity: 3,
        phrase: "UDP 首部长度无效",
    },
    KnownEvent {
        key: "UDP_LEN_INVALID",
        signature_id: 9_200_045,
        severity: 3,
        phrase: "UDP 长度字段无效",
    },
    KnownEvent {
        key: "ETHERNET_PKT_TOO_SMALL",
        signature_id: 9_200_046,
        severity: 3,
        phrase: "以太网帧过短",
    },
    KnownEvent {
        key: "ETHERNET_UNKNOWN_ETHERTYPE",
        signature_id: 9_200_047,
        severity: 3,
        phrase: "未知以太网类型",
    },
    KnownEvent {
        key: "VLAN_HEADER_TOO_SMALL",
        signature_id: 9_200_048,
        severity: 3,
        phrase: "VLAN 首部过短",
    },
    KnownEvent {
        key: "VLAN_UNKNOWN_TYPE",
        signature_id: 9_200_049,
        severity: 3,
        phrase: "未知 VLAN 类型",
    },
    KnownEvent {
        key: "VLAN_HEADER_TOO_MANY_LAYERS",
        signature_id: 9_200_050,
        severity: 3,
        phrase: "VLAN 封装层数过多",
    },
    KnownEvent {
        key: "GENERIC_TOO_MANY_LAYERS",
        signature_id: 9_200_051,
        severity: 3,
        phrase: "报文封装层数过多",
    },
    KnownEvent {
        key: "SCTP_PKT_TOO_SMALL",
        signature_id: 9_200_052,
        severity: 3,
        phrase: "SCTP 报文过短",
    },
    KnownEvent {
        key: "ESP_PKT_TOO_SMALL",
        signature_id: 9_200_053,
        severity: 3,
        phrase: "ESP 报文过短",
    },
    KnownEvent {
        key: "GRE_PKT_TOO_SMALL",
        signature_id: 9_200_054,
        severity: 3,
        phrase: "GRE 报文过短",
    },
    KnownEvent {
        key: "GRE_WRONG_VERSION",
        signature_id: 9_200_055,
        severity: 3,
        phrase: "GRE 版本错误",
    },
    // Stream (severity 3).
    KnownEvent {
        key: "STREAM_3WHS_ACK_IN_WRONG_DIR",
        signature_id: 9_200_056,
        severity: 3,
        phrase: "TCP 三次握手确认方向错误",
    },
    KnownEvent {
        key: "STREAM_3WHS_ASYNC_WRONG_SEQ",
        signature_id: 9_200_057,
        severity: 3,
        phrase: "TCP 三次握手序列号异常",
    },
    KnownEvent {
        key: "STREAM_3WHS_ACK_DATA_INJECT",
        signature_id: 9_200_058,
        severity: 3,
        phrase: "TCP 握手阶段数据注入",
    },
    KnownEvent {
        key: "STREAM_3WHS_SYN_FLOOD",
        signature_id: 9_200_059,
        severity: 3,
        phrase: "TCP SYN 泛洪异常",
    },
    KnownEvent {
        key: "STREAM_3WHS_SYNACK_FLOOD",
        signature_id: 9_200_060,
        severity: 3,
        phrase: "TCP SYN-ACK 泛洪异常",
    },
    KnownEvent {
        key: "STREAM_3WHS_WRONG_SEQ_WRONG_ACK",
        signature_id: 9_200_061,
        severity: 3,
        phrase: "TCP 握手序列号与确认号异常",
    },
    KnownEvent {
        key: "STREAM_3WHS_SYNACK_WITH_WRONG_ACK",
        signature_id: 9_200_062,
        severity: 3,
        phrase: "TCP 握手 SYN-ACK 确认号错误",
    },
    KnownEvent {
        key: "STREAM_RST_BUT_NO_SESSION",
        signature_id: 9_200_063,
        severity: 3,
        phrase: "无会话的 TCP RST",
    },
    KnownEvent {
        key: "STREAM_FIN_BUT_NO_SESSION",
        signature_id: 9_200_064,
        severity: 3,
        phrase: "无会话的 TCP FIN",
    },
    KnownEvent {
        key: "STREAM_SUSPECTED_RST_INJECT",
        signature_id: 9_200_065,
        severity: 3,
        phrase: "疑似 TCP RST 注入",
    },
    KnownEvent {
        key: "STREAM_PKT_RETRANSMISSION",
        signature_id: 9_200_066,
        severity: 3,
        phrase: "TCP 报文重传",
    },
    KnownEvent {
        key: "STREAM_PKT_SPURIOUS_RETRANSMISSION",
        signature_id: 9_200_067,
        severity: 3,
        phrase: "TCP 虚假重传",
    },
    KnownEvent {
        key: "STREAM_EST_PACKET_OUT_OF_WINDOW",
        signature_id: 9_200_068,
        severity: 3,
        phrase: "TCP 报文超出窗口",
    },
    KnownEvent {
        key: "STREAM_EST_INVALID_ACK",
        signature_id: 9_200_069,
        severity: 3,
        phrase: "TCP 确认号无效",
    },
    KnownEvent {
        key: "STREAM_PKT_INVALID_ACK",
        signature_id: 9_200_070,
        severity: 3,
        phrase: "TCP 确认号无效",
    },
    KnownEvent {
        key: "STREAM_PKT_INVALID_TIMESTAMP",
        signature_id: 9_200_071,
        severity: 3,
        phrase: "TCP 时间戳无效",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_OVERLAP_DIFFERENT_DATA",
        signature_id: 9_200_072,
        severity: 3,
        phrase: "TCP 流重组重叠数据不一致",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_SEQ_GAP",
        signature_id: 9_200_073,
        severity: 3,
        phrase: "TCP 流重组序列号缺口",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_SEGMENT_BEFORE_BASE_SEQ",
        signature_id: 9_200_074,
        severity: 3,
        phrase: "TCP 重组段位于起始序列之前",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_DEPTH_REACHED",
        signature_id: 9_200_075,
        severity: 3,
        phrase: "TCP 重组深度超限",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_INSERT_MEMCAP",
        signature_id: 9_200_076,
        severity: 3,
        phrase: "TCP 重组缓存超限",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_INSERT_LIMIT",
        signature_id: 9_200_077,
        severity: 3,
        phrase: "TCP 重组段数量超限",
    },
    KnownEvent {
        key: "STREAM_REASSEMBLY_NO_SEGMENT",
        signature_id: 9_200_078,
        severity: 3,
        phrase: "TCP 重组缺少分段",
    },
    KnownEvent {
        key: "STREAM_WRONG_THREAD",
        signature_id: 9_200_079,
        severity: 3,
        phrase: "TCP 流线程归属异常",
    },
    KnownEvent {
        key: "STREAM_FIN_SYN",
        signature_id: 9_200_080,
        severity: 3,
        phrase: "TCP FIN 与 SYN 同时出现",
    },
    // App-layer.
    KnownEvent {
        key: "APPLAYER_PROTO_DETECTION_FAILED",
        signature_id: 9_200_081,
        severity: 4,
        phrase: "协议识别失败",
    },
    KnownEvent {
        key: "APPLAYER_PROTO_DETECTION_SKIPPED",
        signature_id: 9_200_082,
        severity: 4,
        phrase: "跳过协议识别",
    },
    KnownEvent {
        key: "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
        signature_id: 9_200_083,
        severity: 4,
        phrase: "仅单向识别到协议",
    },
    KnownEvent {
        key: "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
        signature_id: 9_200_084,
        severity: 3,
        phrase: "双向流量协议不一致",
    },
    KnownEvent {
        key: "APPLAYER_WRONG_DIRECTION_FIRST_DATA",
        signature_id: 9_200_085,
        severity: 3,
        phrase: "首个数据方向异常",
    },
    KnownEvent {
        key: "APPLAYER_NO_TLS_AFTER_STARTTLS",
        signature_id: 9_200_086,
        severity: 3,
        phrase: "STARTTLS 后未协商 TLS",
    },
    KnownEvent {
        key: "APPLAYER_UNEXPECTED_PROTOCOL",
        signature_id: 9_200_087,
        severity: 3,
        phrase: "意外协议",
    },
];

/// Normalise an EVE anomaly event name for lookup.
///
/// The input is trimmed and ASCII lower-cased, then:
///
/// - `decoder.` is dropped and dots become `_` in upper case
///   (`decoder.ipv4.trunc_pkt` -> `IPV4_TRUNC_PKT`);
/// - `stream.` becomes `STREAM_` and dots become `_` in upper case
///   (`stream.3whs_ack_in_wrong_dir` -> `STREAM_3WHS_ACK_IN_WRONG_DIR`);
/// - everything else has dots replaced with `_` and is upper-cased, so legacy
///   names such as `IPV4_TRUNC_PKT` or `APPLAYER_PROTO_DETECTION_FAILED`
///   already look normalised.
#[must_use]
pub fn normalize_event_key(raw: &str) -> String {
    let trimmed = bounded_chars(raw.trim(), MAX_EVENT_LOOKUP_CHARS).to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix("decoder.") {
        return rest.replace('.', "_").to_ascii_uppercase();
    }
    if let Some(rest) = trimmed.strip_prefix("stream.") {
        return format!("STREAM_{}", rest.replace('.', "_").to_ascii_uppercase());
    }
    trimmed.replace('.', "_").to_ascii_uppercase()
}

/// Truncate `value` on a character boundary to at most `max_chars` chars.
fn bounded_chars(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((index, _)) => &value[..index],
        None => value,
    }
}

fn normalized_lower_bounded(value: Option<&str>, max_chars: usize) -> String {
    bounded_chars(value.unwrap_or_default().trim(), max_chars).to_ascii_lowercase()
}

fn normalized_type(anomaly: &Anomaly) -> String {
    normalized_lower_bounded(anomaly.anomaly_type.as_deref(), MAX_TYPE_LOOKUP_CHARS)
}

fn normalized_layer(anomaly: &Anomaly) -> String {
    normalized_lower_bounded(anomaly.layer.as_deref(), MAX_LAYER_LOOKUP_CHARS)
}

fn lookup_known(key: &str) -> Option<&'static KnownEvent> {
    if key.is_empty() {
        return None;
    }
    KNOWN_EVENTS.iter().find(|entry| entry.key == key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnomalyKind {
    Decode,
    Stream,
    Applayer,
    Unknown,
}

impl AnomalyKind {
    fn from_anomaly(anomaly: &Anomaly) -> Self {
        match normalized_type(anomaly).as_str() {
            "decode" => Self::Decode,
            "stream" => Self::Stream,
            "applayer" => Self::Applayer,
            _ => Self::Unknown,
        }
    }

    fn category(self) -> &'static str {
        match self {
            Self::Decode => "协议异常（解码层）",
            Self::Stream => "协议异常（流层）",
            Self::Applayer => "协议异常（应用层）",
            Self::Unknown => "协议异常（未知层）",
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Decode => "解码",
            Self::Stream => "流",
            Self::Applayer => "应用层",
            Self::Unknown => "未知",
        }
    }

    fn fallback_signature_id(self) -> u32 {
        match self {
            Self::Decode => SID_DECODE_FALLBACK,
            Self::Stream => SID_STREAM_FALLBACK,
            Self::Applayer => SID_APPLAYER_FALLBACK,
            Self::Unknown => SID_UNKNOWN_FALLBACK,
        }
    }
}

fn layer_is_parser(layer: &str) -> bool {
    matches!(
        layer.trim().to_ascii_lowercase().as_str(),
        "parser" | "proto_parser"
    )
}

/// Whether an anomaly is an app-layer parser/detection diagnostic.
///
/// Only `type = applayer` with `layer` `parser`, `proto_parser` or
/// `proto_detect` counts, after trimming and ASCII lower-casing. Decode/stream
/// anomalies, unknown types and other app-layer layers keep their existing
/// severity and dedupe semantics.
fn is_parser_diagnostic(anomaly: &Anomaly) -> bool {
    AnomalyKind::from_anomaly(anomaly) == AnomalyKind::Applayer
        && matches!(
            normalized_layer(anomaly).as_str(),
            "parser" | "proto_parser" | "proto_detect"
        )
}

/// Severity for one anomaly: known table value when the event is listed,
/// otherwise the typed fallback.
///
/// 1 and 2 stay reserved for confirmed attacks; protocol anomalies only land
/// in 3 (medium) or 4 (low).
#[must_use]
fn severity_for(kind: AnomalyKind, layer: &str, known: Option<u8>) -> u8 {
    if let Some(severity) = known {
        return severity;
    }
    match kind {
        AnomalyKind::Decode | AnomalyKind::Stream => 3,
        AnomalyKind::Applayer => {
            if layer_is_parser(layer) {
                3
            } else {
                4
            }
        }
        AnomalyKind::Unknown => 4,
    }
}

/// Whether `ch` is a Unicode bidi control or zero-width/invisible format
/// character that must not appear in display text.
fn is_format_or_bidi_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0001
            | 0xE0020..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// Clean an event name for a fallback signature in one streaming pass:
/// control characters, whitespace and bidi/zero-width format characters
/// collapse to single spaces, and at most [`MAX_EVENT_DISPLAY_CHARS`]
/// characters are collected before stopping.
fn sanitize_event(raw: &str) -> String {
    let mut out = String::with_capacity(MAX_EVENT_DISPLAY_CHARS * 2);
    let mut count = 0usize;
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() || is_format_or_bidi_char(ch) {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            if count + 2 > MAX_EVENT_DISPLAY_CHARS {
                break;
            }
            out.push(' ');
            count += 1;
        }
        pending_space = false;
        if count >= MAX_EVENT_DISPLAY_CHARS {
            break;
        }
        out.push(ch);
        count += 1;
        if count >= MAX_EVENT_DISPLAY_CHARS {
            break;
        }
    }
    out
}

struct ResolvedAnomaly {
    signature_id: u32,
    signature: String,
    severity: u8,
    category: &'static str,
    tag: &'static str,
    diagnostic: bool,
}

fn resolve_anomaly(anomaly: &Anomaly) -> ResolvedAnomaly {
    let kind = AnomalyKind::from_anomaly(anomaly);
    let layer_key = normalized_layer(anomaly);
    let event_key = normalize_event_key(anomaly.event.as_deref().unwrap_or_default());
    let known = lookup_known(&event_key);
    let diagnostic = is_parser_diagnostic(anomaly);
    let mut severity = severity_for(kind, &layer_key, known.map(|entry| entry.severity));
    if diagnostic {
        // Parser diagnostics stay visible for triage but never outrank real
        // protocol anomalies, even when the known table lists severity 3.
        severity = 4;
    }

    let (signature_id, signature) = match known {
        Some(entry) => (
            entry.signature_id,
            format!("{SIGNATURE_PREFIX}{}", entry.phrase),
        ),
        None => {
            let signature_id = kind.fallback_signature_id();
            let event_display = anomaly
                .event
                .as_deref()
                .map(|raw| sanitize_event(bounded_chars(raw.trim(), MAX_EVENT_LOOKUP_CHARS)))
                .filter(|event| !event.is_empty());
            let signature = if let Some(event) = event_display {
                match kind {
                    AnomalyKind::Decode => {
                        format!("{SIGNATURE_PREFIX}解码未归类事件（{event}）")
                    }
                    AnomalyKind::Stream => {
                        format!("{SIGNATURE_PREFIX}流未归类事件（{event}）")
                    }
                    AnomalyKind::Applayer if layer_is_parser(&layer_key) => {
                        format!("{SIGNATURE_PREFIX}应用层解析异常（{event}）")
                    }
                    AnomalyKind::Applayer => {
                        format!("{SIGNATURE_PREFIX}应用层未归类事件（{event}）")
                    }
                    AnomalyKind::Unknown => {
                        format!("{SIGNATURE_PREFIX}未知异常事件（{event}）")
                    }
                }
            } else if let Some(code) = anomaly.code {
                format!("{SIGNATURE_PREFIX}未知异常代码 {code}")
            } else {
                format!("{SIGNATURE_PREFIX}未知异常事件")
            };
            (signature_id, signature)
        }
    };

    ResolvedAnomaly {
        signature_id,
        signature,
        severity,
        category: kind.category(),
        tag: kind.tag(),
        diagnostic,
    }
}

/// Effective app protocol: `anomaly.app_proto` when non-empty after trimming,
/// otherwise the common event value; returned trimmed.
fn effective_app_proto<'a>(anomaly: &'a Anomaly, common: Option<&'a Common>) -> &'a str {
    anomaly
        .app_proto
        .as_deref()
        .map(str::trim)
        .map(|value| bounded_chars(value, MAX_APP_PROTO_LOOKUP_CHARS))
        .filter(|value| !value.is_empty())
        .or_else(|| {
            common
                .and_then(|common| common.app_proto.as_deref())
                .map(str::trim)
                .map(|value| bounded_chars(value, MAX_APP_PROTO_LOOKUP_CHARS))
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_default()
}

fn app_proto_hash_part(anomaly: &Anomaly, common: Option<&Common>) -> String {
    let raw = anomaly
        .app_proto
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            common
                .and_then(|common| common.app_proto.as_deref())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_default();
    bounded_chars(raw, MAX_APP_PROTO_LOOKUP_CHARS).to_ascii_lowercase()
}

fn proto_hash_part(common: &Common) -> String {
    bounded_chars(
        common.proto.as_deref().unwrap_or_default().trim(),
        MAX_PROTO_COLUMN_CHARS,
    )
    .to_ascii_uppercase()
}

fn proto_column(common: &Common) -> String {
    bounded_chars(
        common.proto.as_deref().unwrap_or_default().trim(),
        MAX_PROTO_COLUMN_CHARS,
    )
    .to_owned()
}

fn hash_field(hasher: &mut Sha256, label: &str, value: &str) {
    hasher.update(label.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    hasher.update([0u8]);
}

fn first_u64(digest: &[u8]) -> u64 {
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

/// Stable identity for the alert id of one anomaly event.
///
/// A flow id alone is not enough (decode anomalies often have no flow and one
/// flow can raise several events at the same timestamp), so the identity
/// covers the flow/five-tuple plus the normalised anomaly evidence fields.
///
/// Lookup fields are bounded for resource protection (event/description 512
/// chars, type/layer/app_proto 128, proto 32); overlong inputs differing only
/// past the bound can collide in the identity hash by design.
fn identity_hash(event: &AnomalyEvent) -> u64 {
    let common = &event.common;
    let anomaly = &event.anomaly;
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, "v", "protocol_anomaly-alert-v1");
    hash_field(
        &mut hasher,
        "flow_id",
        &common.flow_id.unwrap_or(0).to_string(),
    );
    hash_field(
        &mut hasher,
        "src_ip",
        &common
            .src_ip
            .map(|address| address.to_string())
            .unwrap_or_default(),
    );
    hash_field(
        &mut hasher,
        "dest_ip",
        &common
            .dest_ip
            .map(|address| address.to_string())
            .unwrap_or_default(),
    );
    hash_field(
        &mut hasher,
        "src_port",
        &common.src_port.unwrap_or(0).to_string(),
    );
    hash_field(
        &mut hasher,
        "dest_port",
        &common.dest_port.unwrap_or(0).to_string(),
    );
    hash_field(&mut hasher, "proto", &proto_hash_part(common));
    hash_field(&mut hasher, "type", &normalized_type(anomaly));
    hash_field(
        &mut hasher,
        "event",
        &normalize_event_key(anomaly.event.as_deref().unwrap_or_default()),
    );
    hash_field(&mut hasher, "layer", &normalized_layer(anomaly));
    hash_field(
        &mut hasher,
        "app_proto",
        &app_proto_hash_part(anomaly, Some(common)),
    );
    hash_field(
        &mut hasher,
        "code",
        &anomaly
            .code
            .map(|code| code.to_string())
            .unwrap_or_default(),
    );
    hash_field(
        &mut hasher,
        "description",
        bounded_chars(
            anomaly.description.as_deref().unwrap_or_default().trim(),
            MAX_DESCRIPTION_HASH_CHARS,
        ),
    );
    let digest = hasher.finalize();
    first_u64(&digest[..])
}

/// Build the `alerts` row for one anomaly event.
///
/// `rule_source` is always forced to [`RULE_SOURCE`] and `rule_direction` is
/// left empty, even when the caller passes an enrichment computed for another
/// path. Asset/GeoIP/pcap columns come from the enrichment when present.
#[must_use]
pub fn alert_row(
    event: &AnomalyEvent,
    sensor_id: &str,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> AlertRow {
    let common = &event.common;
    let anomaly = &event.anomaly;
    let resolved = resolve_anomaly(anomaly);
    let mut enriched = enrichment.cloned().unwrap_or_default();
    enriched.rule_source = RULE_SOURCE.to_owned();
    enriched.rule_direction.clear();
    let mut tags = vec!["协议异常".to_owned(), resolved.tag.to_owned()];
    if resolved.diagnostic {
        tags.push(DIAGNOSTIC_TAG.to_owned());
    }

    AlertRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        alert_id: ingest::alert_id(
            sensor_id,
            identity_hash(event),
            resolved.signature_id,
            common.timestamp,
        ),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: common.community_id.clone().unwrap_or_default(),
        src_ip: ingest::ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ingest::ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: proto_column(common),
        app_proto: bounded_chars(
            effective_app_proto(anomaly, Some(common)),
            MAX_APP_PROTO_COLUMN_CHARS,
        )
        .to_owned(),
        signature_id: resolved.signature_id,
        signature: resolved.signature,
        category: resolved.category.to_owned(),
        severity: resolved.severity,
        action: ACTION.to_owned(),
        event_type: EVENT_TYPE.to_owned(),
        attack_target: String::new(),
        tags,
        cve: Vec::new(),
        confidence: String::new(),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: enriched.rule_source,
        rule_direction: enriched.rule_direction,
        src_asset: enriched.src_asset,
        dst_asset: enriched.dst_asset,
        asset_group: enriched.asset_group,
        criticality: enriched.criticality,
        src_country: enriched.src_country,
        src_asn: enriched.src_asn,
        src_org: enriched.src_org,
        dst_country: enriched.dst_country,
        dst_asn: enriched.dst_asn,
        dst_org: enriched.dst_org,
        pcap_ref: enriched.pcap_ref,
        raw: common.raw().to_owned(),
    }
}

/// Decision returned by [`AnomalyGate::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyDecision {
    /// The anomaly may be queued as an alert.
    Admit,
    /// `anomaly.enabled = false`; counted as filtered by the caller.
    Disabled,
    /// Rejected by a type switch or `ignore_events`.
    Filtered,
    /// Same identity already admitted inside the dedupe window.
    Deduped,
    /// Per-minute alert cap reached.
    RateLimited,
}

type DedupeKey = [u8; 16];

/// Bounded seen-key table for one dedupe window. All entries share the same
/// window duration, so a single chronological queue can prune expired keys
/// without being blocked by a longer-lived category.
#[derive(Debug, Default)]
struct DedupeTable {
    entries: HashMap<DedupeKey, Instant>,
    order: VecDeque<(DedupeKey, Instant)>,
}

impl DedupeTable {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn is_active(&self, key: &DedupeKey, now: Instant, window: StdDuration) -> bool {
        self.entries
            .get(key)
            .is_some_and(|seen_at| now.saturating_duration_since(*seen_at) < window)
    }

    fn prune(&mut self, now: Instant, window: StdDuration) {
        while let Some(&(key, at)) = self.order.front() {
            let current = self.entries.get(&key).copied();
            let stale = current.is_none_or(|seen_at| seen_at != at);
            let expired = current.is_some_and(|seen_at| {
                seen_at == at && now.saturating_duration_since(at) >= window
            });
            if !stale && !expired {
                break;
            }
            self.order.pop_front();
            if current.is_some_and(|seen_at| seen_at == at) && expired {
                self.entries.remove(&key);
            }
        }
    }

    fn insert(&mut self, key: DedupeKey, now: Instant) {
        if self.entries.contains_key(&key) {
            self.entries.remove(&key);
        }
        while self.entries.len() >= MAX_DEDUPE_ENTRIES {
            let Some((old_key, old_at)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_key).copied() == Some(old_at) {
                self.entries.remove(&old_key);
            }
        }
        self.entries.insert(key, now);
        self.order.push_back((key, now));
    }
}

fn has_five_tuple(common: &Common) -> bool {
    common.src_ip.is_some()
        || common.dest_ip.is_some()
        || common.src_port.is_some()
        || common.dest_port.is_some()
        || common.proto.is_some()
}

/// Deduplication key for one anomaly event.
///
/// Uses the same bounded lookup fields as [`identity_hash`]; overlong inputs
/// differing only past the character bounds can collide by design.
fn dedupe_key(sensor_id: &str, anomaly: &Anomaly, common: Option<&Common>) -> DedupeKey {
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, "v", "protocol_anomaly-dedupe-v1");
    hash_field(&mut hasher, "sensor_id", sensor_id);

    let flow_id = common
        .and_then(|common| common.flow_id)
        .filter(|flow_id| *flow_id != 0);
    if let Some(flow_id) = flow_id {
        hash_field(&mut hasher, "scope", "flow");
        hash_field(&mut hasher, "flow_id", &flow_id.to_string());
    } else if let Some(common) = common.filter(|common| has_five_tuple(common)) {
        hash_field(&mut hasher, "scope", "five_tuple");
        hash_field(
            &mut hasher,
            "src_ip",
            &common
                .src_ip
                .map(|address| address.to_string())
                .unwrap_or_default(),
        );
        hash_field(
            &mut hasher,
            "dest_ip",
            &common
                .dest_ip
                .map(|address| address.to_string())
                .unwrap_or_default(),
        );
        hash_field(
            &mut hasher,
            "src_port",
            &common.src_port.unwrap_or(0).to_string(),
        );
        hash_field(
            &mut hasher,
            "dest_port",
            &common.dest_port.unwrap_or(0).to_string(),
        );
        hash_field(&mut hasher, "proto", &proto_hash_part(common));
    } else {
        hash_field(&mut hasher, "scope", "event");
    }

    hash_field(
        &mut hasher,
        "event",
        &normalize_event_key(anomaly.event.as_deref().unwrap_or_default()),
    );
    hash_field(&mut hasher, "type", &normalized_type(anomaly));
    hash_field(&mut hasher, "layer", &normalized_layer(anomaly));
    hash_field(
        &mut hasher,
        "app_proto",
        &app_proto_hash_part(anomaly, common),
    );
    hash_field(
        &mut hasher,
        "code",
        &anomaly
            .code
            .map(|code| code.to_string())
            .unwrap_or_default(),
    );

    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Diagnostic dedupe event key: the normalised event name without an optional
/// `APPLAYER_` prefix, so legacy, prefixed and dotted spellings share one key.
fn diagnostic_event_key(raw: &str) -> String {
    let normalized = normalize_event_key(raw);
    match normalized.strip_prefix("APPLAYER_") {
        Some(rest) => rest.to_owned(),
        None => normalized,
    }
}

/// Coarse address bucket used by parser-diagnostic deduplication.
///
/// IPv4 and IPv4-mapped IPv6 collapse to their `/16` prefix (`a.b`); native
/// IPv6 keeps the full canonical address (conservative, no cross-host merge).
fn diagnostic_ip_bucket(ip: IpAddr) -> String {
    let ipv4 = match ip {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(address) => address.to_ipv4_mapped(),
    };
    if let Some(address) = ipv4 {
        let octets = address.octets();
        format!("v4:{}.{}", octets[0], octets[1])
    } else {
        format!("v6:{ip}")
    }
}

/// Coarse deduplication key for app-layer parser diagnostics.
///
/// Aggregates by sensor, normalised event name (no `APPLAYER_` prefix), type,
/// layer, `app_proto`, `proto` and the unordered `/16` network pair. Flow ids,
/// ports and direction are deliberately excluded: on real captures the raw
/// direction is often reversed and ports are ephemeral. Missing addresses use
/// empty buckets, so events without an IP still share the diagnostic scope
/// key (normalised event name included) instead of falling back to the legacy
/// flow-scoped key; a single present address uses a one-sided bucket.
fn diagnostic_dedupe_key(sensor_id: &str, anomaly: &Anomaly, common: Option<&Common>) -> DedupeKey {
    let src_ip = common.and_then(|common| common.src_ip);
    let dest_ip = common.and_then(|common| common.dest_ip);

    let mut hasher = Sha256::new();
    hash_field(&mut hasher, "v", "protocol_anomaly-dedupe-diagnostic-v1");
    hash_field(&mut hasher, "sensor_id", sensor_id);
    hash_field(&mut hasher, "scope", "diagnostic");
    hash_field(
        &mut hasher,
        "event",
        &diagnostic_event_key(anomaly.event.as_deref().unwrap_or_default()),
    );
    hash_field(&mut hasher, "type", &normalized_type(anomaly));
    hash_field(&mut hasher, "layer", &normalized_layer(anomaly));
    hash_field(
        &mut hasher,
        "app_proto",
        &app_proto_hash_part(anomaly, common),
    );
    hash_field(
        &mut hasher,
        "proto",
        &common.map(proto_hash_part).unwrap_or_default(),
    );
    let mut buckets = [
        src_ip.map(diagnostic_ip_bucket).unwrap_or_default(),
        dest_ip.map(diagnostic_ip_bucket).unwrap_or_default(),
    ];
    buckets.sort();
    hash_field(&mut hasher, "bucket_a", &buckets[0]);
    hash_field(&mut hasher, "bucket_b", &buckets[1]);

    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Live-ingest filter, deduplication and rate-limit gate for anomalies.
///
/// The gate is pure Rust (no I/O); callers pass `now` so tests can drive time.
/// State is bounded: the dedupe table holds at most [`MAX_DEDUPE_ENTRIES`]
/// entries, expired entries are pruned on each check, and the oldest entry is
/// evicted when the table is full.
pub struct AnomalyGate {
    enabled: bool,
    decode_enabled: bool,
    stream_enabled: bool,
    applayer_enabled: bool,
    ignore_raw: HashSet<String>,
    ignore_normalized: HashSet<String>,
    dedupe_window: StdDuration,
    max_alerts_per_minute: u64,
    /// Non-diagnostic events (configured `dedupe_window_secs`).
    dedupe: DedupeTable,
    /// Parser diagnostics (at least six hours). Kept separate so long-lived
    /// diagnostic entries cannot block pruning of short-window entries.
    diagnostic_dedupe: DedupeTable,
    rate_window_start: Option<Instant>,
    rate_count: u64,
}

impl AnomalyGate {
    /// Build a gate from `[anomaly]` configuration, pre-normalising the
    /// ignore list into raw-lowercase and normalised-key sets.
    #[must_use]
    pub fn from_config(config: &AnomalyConfig) -> Self {
        let mut ignore_raw = HashSet::new();
        let mut ignore_normalized = HashSet::new();
        for ignored in &config.ignore_events {
            let trimmed = ignored.trim();
            if trimmed.is_empty() {
                continue;
            }
            ignore_raw.insert(trimmed.to_ascii_lowercase());
            ignore_normalized.insert(normalize_event_key(trimmed).to_ascii_lowercase());
        }
        Self {
            enabled: config.enabled,
            decode_enabled: config.decode_enabled,
            stream_enabled: config.stream_enabled,
            applayer_enabled: config.applayer_enabled,
            ignore_raw,
            ignore_normalized,
            dedupe_window: StdDuration::from_secs(config.dedupe_window_secs),
            max_alerts_per_minute: u64::from(config.max_alerts_per_minute),
            dedupe: DedupeTable::default(),
            diagnostic_dedupe: DedupeTable::default(),
            rate_window_start: None,
            rate_count: 0,
        }
    }

    /// Check one anomaly event and record it when admitted.
    pub fn check(
        &mut self,
        sensor_id: &str,
        event: &AnomalyEvent,
        now: Instant,
    ) -> AnomalyDecision {
        if !self.enabled {
            return AnomalyDecision::Disabled;
        }

        let anomaly = &event.anomaly;
        let common = Some(&event.common);
        let kind = AnomalyKind::from_anomaly(anomaly);
        match kind {
            AnomalyKind::Decode if !self.decode_enabled => return AnomalyDecision::Filtered,
            AnomalyKind::Stream if !self.stream_enabled => return AnomalyDecision::Filtered,
            AnomalyKind::Applayer if !self.applayer_enabled => return AnomalyDecision::Filtered,
            _ => {}
        }

        if self.is_ignored(anomaly) {
            return AnomalyDecision::Filtered;
        }

        let diagnostic = is_parser_diagnostic(anomaly);
        let effective_window = if diagnostic {
            if self.dedupe_window.is_zero() {
                // Respect an explicit `dedupe_window_secs = 0` (disabled).
                StdDuration::ZERO
            } else {
                self.dedupe_window
                    .max(StdDuration::from_secs(DIAGNOSTIC_DEDUPE_WINDOW_SECS))
            }
        } else {
            self.dedupe_window
        };

        let dedupe_entry = if effective_window > StdDuration::ZERO {
            let key = if diagnostic {
                diagnostic_dedupe_key(sensor_id, anomaly, common)
            } else {
                dedupe_key(sensor_id, anomaly, common)
            };
            let table = if diagnostic {
                &mut self.diagnostic_dedupe
            } else {
                &mut self.dedupe
            };
            table.prune(now, effective_window);
            if table.is_active(&key, now, effective_window) {
                return AnomalyDecision::Deduped;
            }
            Some((key, diagnostic))
        } else {
            None
        };

        if self.max_alerts_per_minute > 0 {
            let reset = self
                .rate_window_start
                .is_none_or(|start| now.saturating_duration_since(start) >= RATE_WINDOW);
            if reset {
                self.rate_window_start = Some(now);
                self.rate_count = 0;
            }
            if self.rate_count >= self.max_alerts_per_minute {
                return AnomalyDecision::RateLimited;
            }
        }

        // Admitted: only now record the dedupe entry and consume rate budget,
        // so rate-limited events can still enter after the window resets.
        if self.max_alerts_per_minute > 0 {
            self.rate_count += 1;
        }
        if let Some((key, diagnostic)) = dedupe_entry {
            if diagnostic {
                self.diagnostic_dedupe.insert(key, now);
            } else {
                self.dedupe.insert(key, now);
            }
        }
        AnomalyDecision::Admit
    }

    fn is_ignored(&self, anomaly: &Anomaly) -> bool {
        if self.ignore_raw.is_empty() && self.ignore_normalized.is_empty() {
            return false;
        }
        let Some(event) = anomaly.event.as_deref() else {
            return false;
        };
        let raw = bounded_chars(event.trim(), MAX_EVENT_LOOKUP_CHARS);
        if raw.is_empty() {
            return false;
        }
        if self.ignore_raw.contains(&raw.to_ascii_lowercase()) {
            return true;
        }
        self.ignore_normalized
            .contains(&normalize_event_key(raw).to_ascii_lowercase())
    }

    #[cfg(test)]
    fn prune_dedupe(&mut self, now: Instant) {
        // Kept for tests that drive pruning directly; each table uses its own
        // window (diagnostics are at least six hours, non-diagnostics use the
        // configured window).
        let diagnostic_window = if self.dedupe_window.is_zero() {
            StdDuration::ZERO
        } else {
            self.dedupe_window
                .max(StdDuration::from_secs(DIAGNOSTIC_DEDUPE_WINDOW_SECS))
        };
        self.dedupe.prune(now, self.dedupe_window);
        if diagnostic_window > StdDuration::ZERO {
            self.diagnostic_dedupe.prune(now, diagnostic_window);
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use sentinel_eve::{Anomaly, Event};

    use super::*;

    fn parse_anomaly(line: &str) -> AnomalyEvent {
        match Event::parse_line(line).expect("test anomaly line parses") {
            Event::Anomaly(event) => *event,
            other => panic!("expected an anomaly event, got {other:?}"),
        }
    }

    fn simple(anomaly_type: &str, event: &str, layer: Option<&str>) -> AnomalyEvent {
        let mut anomaly = serde_json::json!({
            "type": anomaly_type,
            "event": event,
        });
        if let Some(layer) = layer {
            anomaly["layer"] = serde_json::json!(layer);
        }
        let line = serde_json::json!({
            "timestamp": "2026-01-12T08:26:00.000000+0000",
            "event_type": "anomaly",
            "anomaly": anomaly,
        });
        parse_anomaly(&line.to_string())
    }

    fn tuple_event(flow_id: Option<u64>, src: &str, dest: &str, event: &str) -> AnomalyEvent {
        let mut line = serde_json::json!({
            "timestamp": "2026-01-12T08:26:00.000000+0000",
            "event_type": "anomaly",
            "src_ip": src,
            "src_port": 40000,
            "dest_ip": dest,
            "dest_port": 443,
            "proto": "TCP",
            "anomaly": {"type": "stream", "event": event},
        });
        if let Some(flow_id) = flow_id {
            line["flow_id"] = serde_json::json!(flow_id);
        }
        parse_anomaly(&line.to_string())
    }

    fn diag_event(
        layer: &str,
        event: &str,
        flow_id: Option<u64>,
        src_ip: Option<&str>,
        dest_ip: Option<&str>,
    ) -> AnomalyEvent {
        let mut line = serde_json::json!({
            "timestamp": "2026-01-12T08:26:00.000000+0000",
            "event_type": "anomaly",
            "src_port": 40000,
            "dest_port": 443,
            "proto": "TCP",
            "anomaly": {
                "type": "applayer",
                "event": event,
                "layer": layer,
                "app_proto": "http",
            },
        });
        if let Some(flow_id) = flow_id {
            line["flow_id"] = serde_json::json!(flow_id);
        }
        if let Some(src_ip) = src_ip {
            line["src_ip"] = serde_json::json!(src_ip);
        }
        if let Some(dest_ip) = dest_ip {
            line["dest_ip"] = serde_json::json!(dest_ip);
        }
        parse_anomaly(&line.to_string())
    }

    fn gate_with(
        enabled: bool,
        decode: bool,
        stream: bool,
        applayer: bool,
        dedupe_window_secs: u64,
        max_per_minute: u32,
    ) -> AnomalyGate {
        AnomalyGate::from_config(&AnomalyConfig {
            enabled,
            decode_enabled: decode,
            stream_enabled: stream,
            applayer_enabled: applayer,
            ignore_events: Vec::new(),
            dedupe_window_secs,
            max_alerts_per_minute: max_per_minute,
        })
    }

    fn open_gate() -> AnomalyGate {
        gate_with(true, true, true, true, 300, 0)
    }

    #[test]
    fn event_keys_normalize_both_suricata_generations() {
        assert_eq!(
            normalize_event_key(" decoder.ipv4.trunc_pkt "),
            "IPV4_TRUNC_PKT"
        );
        assert_eq!(
            normalize_event_key("decoder.ipv4.trunc_pkt"),
            "IPV4_TRUNC_PKT"
        );
        assert_eq!(
            normalize_event_key("stream.3whs_ack_in_wrong_dir"),
            "STREAM_3WHS_ACK_IN_WRONG_DIR"
        );
        assert_eq!(
            normalize_event_key("applayer.proto_detection_failed"),
            "APPLAYER_PROTO_DETECTION_FAILED"
        );
        assert_eq!(normalize_event_key("IPV4_TRUNC_PKT"), "IPV4_TRUNC_PKT");
        assert_eq!(
            normalize_event_key("STREAM_3WHS_ACK_IN_WRONG_DIR"),
            "STREAM_3WHS_ACK_IN_WRONG_DIR"
        );
        assert_eq!(
            normalize_event_key("APPLAYER_PROTO_DETECTION_FAILED"),
            "APPLAYER_PROTO_DETECTION_FAILED"
        );
        assert_eq!(normalize_event_key("  "), "");
    }

    #[test]
    fn known_table_is_unique_in_range_and_never_high_severity() {
        assert_eq!(KNOWN_EVENTS.len(), 87);
        let mut ids: Vec<u32> = KNOWN_EVENTS
            .iter()
            .map(|entry| entry.signature_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), KNOWN_EVENTS.len(), "duplicate signature id");
        let mut keys: Vec<&str> = KNOWN_EVENTS.iter().map(|entry| entry.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), KNOWN_EVENTS.len(), "duplicate event key");
        for entry in KNOWN_EVENTS {
            assert!(
                (SID_MIN..=SID_MAX).contains(&entry.signature_id),
                "{} out of range",
                entry.signature_id
            );
            assert!(
                entry.signature_id < SID_DECODE_FALLBACK,
                "known id {} collides with fallback range",
                entry.signature_id
            );
            assert!(
                (3..=4).contains(&entry.severity),
                "known event must be medium or low"
            );
            assert_eq!(
                lookup_known(entry.key).map(|e| e.signature_id),
                Some(entry.signature_id)
            );
            assert!(!entry.phrase.is_empty());
        }
    }

    #[test]
    fn known_events_map_to_fixed_signatures() {
        let decode = resolve_anomaly(&simple("decode", "decoder.ipv4.trunc_pkt", None).anomaly);
        assert_eq!(decode.signature_id, 9_200_005);
        assert_eq!(decode.signature, "协议异常：IPv4 报文截断");
        assert_eq!(decode.severity, 3);
        assert_eq!(decode.category, "协议异常（解码层）");
        assert_eq!(decode.tag, "解码");

        let stream =
            resolve_anomaly(&simple("stream", "stream.3whs_ack_in_wrong_dir", None).anomaly);
        assert_eq!(stream.signature_id, 9_200_056);
        assert_eq!(stream.signature, "协议异常：TCP 三次握手确认方向错误");
        assert_eq!(stream.severity, 3);
        assert_eq!(stream.category, "协议异常（流层）");
        assert_eq!(stream.tag, "流");

        let failed = resolve_anomaly(
            &simple(
                "applayer",
                "applayer.proto_detection_failed",
                Some("proto_detect"),
            )
            .anomaly,
        );
        assert_eq!(failed.signature_id, 9_200_081);
        assert_eq!(failed.signature, "协议异常：协议识别失败");
        assert_eq!(failed.severity, 4);
        assert_eq!(failed.category, "协议异常（应用层）");
        assert_eq!(failed.tag, "应用层");

        let mismatch_diagnostic = resolve_anomaly(
            &simple(
                "applayer",
                "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
                Some("proto_parser"),
            )
            .anomaly,
        );
        assert_eq!(mismatch_diagnostic.signature_id, 9_200_084);
        assert_eq!(
            mismatch_diagnostic.severity, 4,
            "parser diagnostics override the known-table severity 3"
        );
        assert!(mismatch_diagnostic.diagnostic);

        let mismatch_legacy_parser = resolve_anomaly(
            &simple(
                "applayer",
                "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
                Some("parser"),
            )
            .anomaly,
        );
        assert_eq!(mismatch_legacy_parser.signature_id, 9_200_084);
        assert_eq!(
            mismatch_legacy_parser.severity, 4,
            "legacy parser layer is diagnostic and overrides known severity 3"
        );
        assert!(mismatch_legacy_parser.diagnostic);

        let mismatch_other_layer = resolve_anomaly(
            &simple(
                "applayer",
                "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
                Some("smb"),
            )
            .anomaly,
        );
        assert_eq!(mismatch_other_layer.signature_id, 9_200_084);
        assert_eq!(mismatch_other_layer.severity, 3);
        assert!(!mismatch_other_layer.diagnostic);
    }

    #[test]
    fn fallback_signatures_and_severities_follow_the_layer() {
        let decode = resolve_anomaly(&simple("decode", "custom.decode.event", None).anomaly);
        assert_eq!(decode.signature_id, SID_DECODE_FALLBACK);
        assert_eq!(
            decode.signature,
            "协议异常：解码未归类事件（custom.decode.event）"
        );
        assert_eq!(decode.severity, 3);

        let stream = resolve_anomaly(&simple("stream", "custom.stream.event", None).anomaly);
        assert_eq!(stream.signature_id, SID_STREAM_FALLBACK);
        assert_eq!(
            stream.signature,
            "协议异常：流未归类事件（custom.stream.event）"
        );
        assert_eq!(stream.severity, 3);

        let applayer_parser =
            resolve_anomaly(&simple("applayer", "custom.app.event", Some("parser")).anomaly);
        assert_eq!(applayer_parser.signature_id, SID_APPLAYER_FALLBACK);
        assert_eq!(
            applayer_parser.signature,
            "协议异常：应用层解析异常（custom.app.event）"
        );
        assert_eq!(applayer_parser.severity, 4);
        assert!(applayer_parser.diagnostic);

        let applayer_proto_parser =
            resolve_anomaly(&simple("applayer", "custom.app.event", Some("PROTO_PARSER")).anomaly);
        assert_eq!(applayer_proto_parser.severity, 4);
        assert!(applayer_proto_parser.diagnostic);

        let applayer_other =
            resolve_anomaly(&simple("applayer", "custom.app.event", Some("proto_detect")).anomaly);
        assert_eq!(applayer_other.signature_id, SID_APPLAYER_FALLBACK);
        assert_eq!(
            applayer_other.signature,
            "协议异常：应用层未归类事件（custom.app.event）"
        );
        assert_eq!(applayer_other.severity, 4);
        assert!(applayer_other.diagnostic);

        let unknown_type = resolve_anomaly(&simple("weird", "custom.event", None).anomaly);
        assert_eq!(unknown_type.signature_id, SID_UNKNOWN_FALLBACK);
        assert_eq!(
            unknown_type.signature,
            "协议异常：未知异常事件（custom.event）"
        );
        assert_eq!(unknown_type.severity, 4);
        assert_eq!(unknown_type.category, "协议异常（未知层）");
        assert_eq!(unknown_type.tag, "未知");

        let coded = resolve_anomaly(&Anomaly {
            anomaly_type: Some("unknown".to_owned()),
            code: Some(77),
            ..Anomaly::default()
        });
        assert_eq!(coded.signature_id, SID_UNKNOWN_FALLBACK);
        assert_eq!(coded.signature, "协议异常：未知异常代码 77");
        assert_eq!(coded.severity, 4);

        let bare = resolve_anomaly(&Anomaly::default());
        assert_eq!(bare.signature_id, SID_UNKNOWN_FALLBACK);
        assert_eq!(bare.signature, "协议异常：未知异常事件");
        assert_eq!(bare.severity, 4);
        assert_eq!(bare.category, "协议异常（未知层）");
    }

    #[test]
    fn fallback_event_names_are_sanitized_and_truncated() {
        let long = format!("bad\nname\t{}", "x".repeat(120));
        let resolved = resolve_anomaly(&Anomaly {
            anomaly_type: Some("decode".to_owned()),
            event: Some(long),
            ..Anomaly::default()
        });
        let inner = resolved
            .signature
            .strip_prefix("协议异常：解码未归类事件（")
            .and_then(|rest| rest.strip_suffix('）'))
            .expect("fallback signature shape");
        assert!(!inner.contains('\n'));
        assert!(!inner.contains('\t'));
        assert!(inner.starts_with("bad name "));
        assert_eq!(inner.chars().count(), MAX_EVENT_DISPLAY_CHARS);
    }

    #[test]
    fn severity_function_is_pure_and_keeps_1_and_2_reserved() {
        assert_eq!(severity_for(AnomalyKind::Decode, "", Some(3)), 3);
        assert_eq!(severity_for(AnomalyKind::Decode, "", Some(4)), 4);
        assert_eq!(severity_for(AnomalyKind::Decode, "", None), 3);
        assert_eq!(severity_for(AnomalyKind::Stream, "", None), 3);
        assert_eq!(severity_for(AnomalyKind::Applayer, "parser", None), 3);
        assert_eq!(severity_for(AnomalyKind::Applayer, "proto_parser", None), 3);
        assert_eq!(severity_for(AnomalyKind::Applayer, "proto_detect", None), 4);
        assert_eq!(severity_for(AnomalyKind::Applayer, "smb", None), 4);
        assert_eq!(severity_for(AnomalyKind::Unknown, "parser", None), 4);
        for kind in [
            AnomalyKind::Decode,
            AnomalyKind::Stream,
            AnomalyKind::Applayer,
            AnomalyKind::Unknown,
        ] {
            let severity = severity_for(kind, "parser", None);
            assert!((3..=4).contains(&severity));
        }
    }

    #[test]
    fn sanitize_event_is_streaming_bounded_and_strips_format_characters() {
        let mut raw = String::from("  \u{202e}bad\u{200b}   name\u{feff}\t\n ");
        raw.push_str(&"x".repeat(120_000));
        let clean = sanitize_event(&raw);
        assert!(clean.chars().count() <= MAX_EVENT_DISPLAY_CHARS);
        assert!(clean.starts_with("bad name "), "clean={clean:?}");
        assert!(
            clean
                .chars()
                .all(|ch| !ch.is_control() && !is_format_or_bidi_char(ch)),
            "clean={clean:?}"
        );
        assert!(!clean.contains("  "), "whitespace must collapse: {clean:?}");

        let resolved = resolve_anomaly(&Anomaly {
            anomaly_type: Some("stream".to_owned()),
            event: Some(raw),
            ..Anomaly::default()
        });
        assert!(
            resolved
                .signature
                .starts_with("协议异常：流未归类事件（bad name ")
        );
        assert!(
            resolved.signature.chars().count()
                <= "协议异常：流未归类事件（）".chars().count() + MAX_EVENT_DISPLAY_CHARS
        );
    }

    #[test]
    fn long_lookup_fields_are_bounded_and_identity_is_stable() {
        let long_prefix = "a".repeat(MAX_EVENT_LOOKUP_CHARS);
        let event_a = simple(
            "decode",
            &format!("{long_prefix}A{}", "b".repeat(100_000)),
            None,
        );
        let event_b = simple(
            "decode",
            &format!("{long_prefix}B{}", "c".repeat(100_000)),
            None,
        );
        assert_eq!(
            normalize_event_key(event_a.anomaly.event.as_deref().unwrap())
                .chars()
                .count(),
            MAX_EVENT_LOOKUP_CHARS
        );
        let row_a = alert_row(&event_a, "s", Duration::zero(), None);
        let row_b = alert_row(&event_b, "s", Duration::zero(), None);
        assert_eq!(
            row_a.alert_id, row_b.alert_id,
            "identity hashes only the bounded event prefix"
        );

        // Whitespace and case normalisation are shared by alert_id and dedupe.
        let mut lower = simple("decode", "decoder.ipv4.trunc_pkt", None);
        lower.common.proto = Some("tcp".to_owned());
        lower.anomaly.app_proto = Some("http".to_owned());
        let mut upper = lower.clone();
        upper.common.proto = Some("  TCP  ".to_owned());
        upper.anomaly.app_proto = Some("  http  ".to_owned());
        let lower_row = alert_row(&lower, "s", Duration::zero(), None);
        let upper_row = alert_row(&upper, "s", Duration::zero(), None);
        assert_eq!(lower_row.proto, "tcp");
        assert_eq!(upper_row.proto, "TCP");
        assert_eq!(lower_row.app_proto, "http");
        assert_eq!(upper_row.app_proto, "http");
        assert_eq!(lower_row.alert_id, upper_row.alert_id);

        let mut gate = open_gate();
        let now = Instant::now();
        assert_eq!(gate.check("s", &lower, now), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &upper, now), AnomalyDecision::Deduped);

        // Written proto/app_proto columns are trimmed and capped; lookups are
        // bounded to their per-field limits.
        let mut long = simple("decode", "decoder.ipv4.trunc_pkt", None);
        long.common.proto = Some(format!("  {}  ", "t".repeat(200)));
        long.anomaly.app_proto = Some(format!("  {}  ", "A".repeat(200)));
        long.anomaly.layer = Some(format!("  {}  ", "L".repeat(200)));
        let row = alert_row(&long, "s", Duration::zero(), None);
        assert_eq!(row.proto.chars().count(), MAX_PROTO_COLUMN_CHARS);
        assert_eq!(row.app_proto.chars().count(), MAX_APP_PROTO_COLUMN_CHARS);
        assert!(row.proto.chars().all(|ch| ch == 't'));
        assert!(row.app_proto.chars().all(|ch| ch == 'A'));
        assert!(normalized_layer(&long.anomaly).chars().count() <= MAX_LAYER_LOOKUP_CHARS);
        assert!(
            app_proto_hash_part(&long.anomaly, Some(&long.common))
                .chars()
                .count()
                <= MAX_APP_PROTO_LOOKUP_CHARS
        );

        let mut long_type = long.clone();
        long_type.anomaly.anomaly_type = Some(format!("DECODE{}", "X".repeat(200)));
        assert_eq!(
            normalized_type(&long_type.anomaly).chars().count(),
            MAX_TYPE_LOOKUP_CHARS
        );
    }

    #[test]
    fn alert_row_maps_contract_fields_and_is_stable_across_replays() {
        let event = parse_anomaly(
            r#"{"timestamp":"2026-01-12T08:26:00.000000+0000","event_type":"anomaly","anomaly":{"type":"decode","event":"decoder.ipv4.trunc_pkt"}}"#,
        );
        let ts = Utc.with_ymd_and_hms(2026, 1, 12, 8, 26, 0).unwrap();
        let row = alert_row(&event, "sensor-a", Duration::zero(), None);
        assert_eq!(row.ts, ts);
        assert_eq!(row.sensor_id, "sensor-a");
        assert_eq!(row.event_type, "protocol_anomaly");
        assert_eq!(row.rule_source, "protocol_anomaly");
        assert_eq!(row.rule_direction, "");
        assert_eq!(row.signature_id, 9_200_005);
        assert_eq!(row.signature, "协议异常：IPv4 报文截断");
        assert_eq!(row.category, "协议异常（解码层）");
        assert_eq!(row.severity, 3);
        assert_eq!(row.action, "allowed");
        assert_eq!(row.tags, vec!["协议异常".to_owned(), "解码".to_owned()]);
        assert_eq!(row.flow_id, 0);
        assert_eq!(row.community_id, "");
        assert_eq!(row.src_ip, [0u8; 16]);
        assert_eq!(row.src_port, 0);
        assert_eq!(row.dest_ip, [0u8; 16]);
        assert_eq!(row.dest_port, 0);
        assert_eq!(row.proto, "");
        assert_eq!(row.app_proto, "");
        assert_eq!(row.attack_target, "");
        assert!(row.cve.is_empty());
        assert_eq!(row.confidence, "");
        assert_eq!(row.signature_severity, "");
        assert_eq!(row.mitre_tactic_id, "");
        assert_eq!(row.mitre_tactic_name, "");
        assert_eq!(row.mitre_technique_id, "");
        assert_eq!(row.mitre_technique_name, "");
        assert_eq!(row.raw, event.common.raw());
        assert!(row.raw.contains("\"decoder.ipv4.trunc_pkt\""));

        let replay = alert_row(&event, "sensor-a", Duration::zero(), None);
        assert_eq!(row.alert_id, replay.alert_id);
        let shifted = alert_row(&event, "sensor-a", Duration::hours(2), None);
        assert_eq!(shifted.alert_id, row.alert_id);
        assert_eq!(shifted.ts, row.ts + Duration::hours(2));
    }

    #[test]
    fn alert_row_uses_app_proto_and_enrichment_but_forces_rule_source() {
        let event = parse_anomaly(
            r#"{"timestamp":"2026-01-12T08:26:01.000000+0000","flow_id":6000000003,"event_type":"anomaly","src_ip":"192.0.2.70","src_port":55555,"dest_ip":"198.51.100.70","dest_port":443,"proto":"TCP","app_proto":"tls","community_id":"1:test","anomaly":{"type":"applayer","event":"applayer.proto_detection_failed","layer":"proto_detect","app_proto":"http"}}"#,
        );
        let enrichment = Enrichment {
            rule_source: "et/open".to_owned(),
            rule_direction: "to_server".to_owned(),
            src_asset: "src-asset".to_owned(),
            dst_asset: "dst-asset".to_owned(),
            asset_group: "dmz".to_owned(),
            criticality: "high".to_owned(),
            src_country: "US".to_owned(),
            src_asn: 64500,
            dst_country: "JP".to_owned(),
            dst_asn: 64501,
            pcap_ref: "ring/x.pcap".to_owned(),
            ..Enrichment::default()
        };
        let row = alert_row(&event, "s", Duration::zero(), Some(&enrichment));
        assert_eq!(row.app_proto, "http", "anomaly.app_proto wins over common");
        assert_eq!(row.rule_source, "protocol_anomaly");
        assert_eq!(row.rule_direction, "");
        assert_eq!(row.src_asset, "src-asset");
        assert_eq!(row.dst_asset, "dst-asset");
        assert_eq!(row.asset_group, "dmz");
        assert_eq!(row.criticality, "high");
        assert_eq!(row.src_country, "US");
        assert_eq!(row.src_asn, 64500);
        assert_eq!(row.dst_country, "JP");
        assert_eq!(row.dst_asn, 64501);
        assert_eq!(row.pcap_ref, "ring/x.pcap");
        assert_eq!(row.flow_id, 6_000_000_003);
        assert_eq!(row.community_id, "1:test");
        assert_eq!(row.proto, "TCP");
        assert_eq!(row.src_port, 55_555);
        assert_eq!(row.dest_port, 443);
        assert_eq!(row.signature_id, 9_200_081);
        assert_eq!(row.signature, "协议异常：协议识别失败");
        assert_eq!(row.severity, 4);
        assert_eq!(row.category, "协议异常（应用层）");
        assert_eq!(
            row.tags,
            vec![
                "协议异常".to_owned(),
                "应用层".to_owned(),
                DIAGNOSTIC_TAG.to_owned(),
            ]
        );

        let without_anomaly_app_proto = parse_anomaly(
            r#"{"timestamp":"2026-01-12T08:26:01.000000+0000","event_type":"anomaly","app_proto":"tls","anomaly":{"type":"stream","event":"stream.pkt_retransmission"}}"#,
        );
        let row = alert_row(
            &without_anomaly_app_proto,
            "s",
            Duration::zero(),
            Some(&enrichment),
        );
        assert_eq!(row.app_proto, "tls");
    }

    #[test]
    fn alert_ids_distinguish_events_on_the_same_flow_and_timestamp() {
        let base = r#"{"timestamp":"2026-01-12T08:26:00.000000+0000","flow_id":7,"event_type":"anomaly","src_ip":"192.0.2.1","src_port":1234,"dest_ip":"198.51.100.1","dest_port":80,"proto":"TCP","anomaly":{"type":"stream","event":"stream.pkt_retransmission"}}"#;
        let other_event = r#"{"timestamp":"2026-01-12T08:26:00.000000+0000","flow_id":7,"event_type":"anomaly","src_ip":"192.0.2.1","src_port":1234,"dest_ip":"198.51.100.1","dest_port":80,"proto":"TCP","anomaly":{"type":"stream","event":"stream.fin_syn"}}"#;
        let a = alert_row(&parse_anomaly(base), "s", Duration::zero(), None);
        let b = alert_row(&parse_anomaly(other_event), "s", Duration::zero(), None);
        assert_ne!(a.alert_id, b.alert_id);

        let other_layer = r#"{"timestamp":"2026-01-12T08:26:00.000000+0000","event_type":"anomaly","anomaly":{"type":"applayer","event":"custom.app","layer":"parser"}}"#;
        let other_layer2 = r#"{"timestamp":"2026-01-12T08:26:00.000000+0000","event_type":"anomaly","anomaly":{"type":"applayer","event":"custom.app","layer":"proto_parser"}}"#;
        let c = alert_row(&parse_anomaly(other_layer), "s", Duration::zero(), None);
        let d = alert_row(&parse_anomaly(other_layer2), "s", Duration::zero(), None);
        assert_ne!(c.alert_id, d.alert_id);
        assert_eq!(
            c.signature_id, d.signature_id,
            "same fallback sid, distinct id"
        );
    }

    #[test]
    fn gate_rejects_when_disabled_or_type_switch_is_off() {
        let now = Instant::now();
        let decode = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let stream = simple("stream", "stream.fin_syn", None);
        let applayer = simple("applayer", "applayer.proto_detection_failed", None);
        let unknown = simple("weird", "custom.event", None);

        let mut disabled = gate_with(false, true, true, true, 0, 0);
        assert_eq!(disabled.check("s", &decode, now), AnomalyDecision::Disabled);

        let mut only_decode = gate_with(true, true, false, false, 0, 0);
        assert_eq!(only_decode.check("s", &decode, now), AnomalyDecision::Admit);
        assert_eq!(
            only_decode.check("s", &stream, now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            only_decode.check("s", &applayer, now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            only_decode.check("s", &unknown, now),
            AnomalyDecision::Admit,
            "unknown types are not governed by the three type switches"
        );

        let mut only_stream = gate_with(true, false, true, false, 0, 0);
        assert_eq!(
            only_stream.check("s", &decode, now),
            AnomalyDecision::Filtered
        );
        assert_eq!(only_stream.check("s", &stream, now), AnomalyDecision::Admit);
        assert_eq!(
            only_stream.check("s", &applayer, now),
            AnomalyDecision::Filtered
        );

        let mut only_applayer = gate_with(true, false, false, true, 0, 0);
        assert_eq!(
            only_applayer.check("s", &decode, now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            only_applayer.check("s", &stream, now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            only_applayer.check("s", &applayer, now),
            AnomalyDecision::Admit
        );
    }

    #[test]
    fn gate_ignore_matches_raw_and_normalized_names_case_insensitively() {
        let now = Instant::now();
        let legacy = simple("decode", " IPV4_TRUNC_PKT ", None);
        let dotted = simple("decode", "decoder.ipv4.trunc_pkt", None);

        let config = AnomalyConfig {
            decode_enabled: true,
            stream_enabled: true,
            dedupe_window_secs: 0,
            max_alerts_per_minute: 0,
            ignore_events: vec!["decoder.ipv4.trunc_pkt".to_owned()],
            ..AnomalyConfig::default()
        };
        let mut gate = AnomalyGate::from_config(&config);
        assert_eq!(gate.check("s", &dotted, now), AnomalyDecision::Filtered);
        assert_eq!(gate.check("s", &legacy, now), AnomalyDecision::Filtered);

        let config = AnomalyConfig {
            decode_enabled: true,
            stream_enabled: true,
            dedupe_window_secs: 0,
            max_alerts_per_minute: 0,
            ignore_events: vec![" ipv4_trunc_pkt ".to_owned()],
            ..AnomalyConfig::default()
        };
        let mut gate = AnomalyGate::from_config(&config);
        assert_eq!(gate.check("s", &legacy, now), AnomalyDecision::Filtered);
        assert_eq!(gate.check("s", &dotted, now), AnomalyDecision::Filtered);

        // A non-matching event is admitted.
        let other = simple("decode", "decoder.ipv4.opt_invalid", None);
        assert_eq!(gate.check("s", &other, now), AnomalyDecision::Admit);
    }

    #[test]
    fn gate_precomputes_multiple_ignore_entries() {
        let now = Instant::now();
        let config = AnomalyConfig {
            decode_enabled: true,
            stream_enabled: true,
            dedupe_window_secs: 0,
            max_alerts_per_minute: 0,
            ignore_events: vec![
                " decoder.ipv4.trunc_pkt ".to_owned(),
                " IPV4_OPT_INVALID ".to_owned(),
                "stream.fin_syn".to_owned(),
            ],
            ..AnomalyConfig::default()
        };
        let mut gate = AnomalyGate::from_config(&config);
        for event in [
            simple("decode", "IPV4_TRUNC_PKT", None),
            simple("decode", "decoder.ipv4.trunc_pkt", None),
            simple("decode", "decoder.ipv4.opt_invalid", None),
            simple("decode", "IPV4_OPT_INVALID", None),
            simple("stream", "stream.fin_syn", None),
            simple("stream", "STREAM_FIN_SYN", None),
        ] {
            assert_eq!(gate.check("s", &event, now), AnomalyDecision::Filtered);
        }
        let admitted = simple("stream", "stream.rst_but_no_session", None);
        assert_eq!(gate.check("s", &admitted, now), AnomalyDecision::Admit);
    }

    #[test]
    fn default_gate_ignores_high_noise_applayer_events_but_not_parse_failures() {
        let now = Instant::now();
        let mut gate = AnomalyGate::from_config(&AnomalyConfig::default());
        for event in [
            "applayer.detect_protocol_only_one_direction",
            "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
            "detect_protocol_only_one_direction",
            "response_header_repetition",
            "applayer.response_header_repetition",
            "APPLAYER_RESPONSE_HEADER_REPETITION",
            "applayer.wrong_direction_first_data",
            "wrong_direction_first_data",
            "APPLAYER_WRONG_DIRECTION_FIRST_DATA",
            "unable_to_match_response_to_request",
            "applayer.unable_to_match_response_to_request",
            "APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
        ] {
            let anomaly = simple("applayer", event, Some("parser"));
            assert_eq!(
                gate.check("s", &anomaly, now),
                AnomalyDecision::Filtered,
                "default ignore list must filter {event}"
            );
        }
        for event in [
            "applayer.proto_detection_failed",
            "applayer.unexpected_protocol",
            "applayer.no_tls_after_starttls",
            "INVALID_GAP",
            "APPLAYER_INVALID_GAP",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            "custom.app.event",
        ] {
            let anomaly = simple("applayer", event, Some("parser"));
            // Use a fresh gate per event: prefixed/bare spellings now share
            // one diagnostic dedupe key and would otherwise return Deduped.
            let mut fresh_gate = AnomalyGate::from_config(&AnomalyConfig::default());
            assert_eq!(
                fresh_gate.check("s", &anomaly, now),
                AnomalyDecision::Admit,
                "default ignore list must admit {event}"
            );
        }
    }

    #[test]
    fn default_gate_only_accepts_applayer_but_still_passes_unknown_types() {
        let now = Instant::now();
        let mut gate = AnomalyGate::from_config(&AnomalyConfig::default());
        assert_eq!(
            gate.check("s", &simple("decode", "decoder.ipv4.trunc_pkt", None), now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            gate.check("s", &simple("stream", "stream.fin_syn", None), now),
            AnomalyDecision::Filtered
        );
        assert_eq!(
            gate.check(
                "s",
                &simple(
                    "applayer",
                    "applayer.proto_detection_failed",
                    Some("proto_detect")
                ),
                now
            ),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &simple("weird", "custom.event", None), now),
            AnomalyDecision::Admit,
            "unknown types are not governed by the three type switches"
        );
    }

    #[test]
    fn default_gate_caps_applayer_alerts_at_twenty_per_minute() {
        let start = Instant::now();
        let mut gate = AnomalyGate::from_config(&AnomalyConfig::default());
        for index in 0..25u64 {
            let mut event = simple(
                "applayer",
                &format!("custom.app.event.{index}"),
                Some("parser"),
            );
            event.common.flow_id = Some(index + 1);
            let expected = if index < 20 {
                AnomalyDecision::Admit
            } else {
                AnomalyDecision::RateLimited
            };
            assert_eq!(
                gate.check("s", &event, start),
                expected,
                "event index {index}"
            );
        }
    }

    #[test]
    fn dedupe_is_isolated_per_sensor() {
        let now = Instant::now();
        let mut gate = open_gate();
        let event = simple("decode", "decoder.ipv4.trunc_pkt", None);
        assert_eq!(gate.check("sensor-a", &event, now), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("sensor-a", &event, now),
            AnomalyDecision::Deduped
        );
        assert_eq!(gate.check("sensor-b", &event, now), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("sensor-b", &event, now),
            AnomalyDecision::Deduped
        );
    }

    #[test]
    fn dedupe_uses_flow_then_five_tuple_then_event_identity() {
        let now = Instant::now();

        // Same flow id: deduped even when the five-tuple matches.
        let mut gate = open_gate();
        let a = tuple_event(Some(42), "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        let b = tuple_event(Some(42), "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        assert_eq!(gate.check("s", &a, now), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &b, now), AnomalyDecision::Deduped);

        // Different flow ids do not collapse even with the same event.
        let c = tuple_event(Some(43), "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        assert_eq!(gate.check("s", &c, now), AnomalyDecision::Admit);

        // No flow id but a five-tuple: tuple identity distinguishes peers.
        let mut gate = open_gate();
        let a = tuple_event(None, "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        let same_tuple = tuple_event(None, "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        let other_peer = tuple_event(None, "192.0.2.2", "198.51.100.1", "stream.fin_syn");
        assert_eq!(gate.check("s", &a, now), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &same_tuple, now), AnomalyDecision::Deduped);
        assert_eq!(gate.check("s", &other_peer, now), AnomalyDecision::Admit);

        // No flow and no five-tuple: identity is only the event identity.
        let mut gate = open_gate();
        let decode = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let again = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let different = simple("decode", "decoder.ipv4.opt_invalid", None);
        assert_eq!(gate.check("s", &decode, now), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &again, now), AnomalyDecision::Deduped);
        assert_eq!(gate.check("s", &different, now), AnomalyDecision::Admit);
    }

    #[test]
    fn dedupe_window_is_fixed_and_different_events_are_independent() {
        let start = Instant::now();
        let mut gate = open_gate();
        let first = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let other = simple("decode", "decoder.ipv4.opt_invalid", None);

        assert_eq!(gate.check("s", &first, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &other, start),
            AnomalyDecision::Admit,
            "a different event on the same scope is independent"
        );
        assert_eq!(
            gate.check("s", &first, start + StdDuration::from_secs(299)),
            AnomalyDecision::Deduped
        );
        // Deduped checks do not extend the window: exactly 300s after the
        // first admission the key is expired and can be admitted again.
        assert_eq!(
            gate.check("s", &first, start + StdDuration::from_secs(300)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &first, start + StdDuration::from_secs(301)),
            AnomalyDecision::Deduped
        );
    }

    #[test]
    fn zero_dedupe_window_disables_deduplication() {
        let now = Instant::now();
        let mut gate = gate_with(true, true, true, true, 0, 0);
        let event = simple("decode", "decoder.ipv4.trunc_pkt", None);
        for _ in 0..5 {
            assert_eq!(gate.check("s", &event, now), AnomalyDecision::Admit);
        }
    }

    #[test]
    fn dedupe_entries_expire_without_traffic() {
        let start = Instant::now();
        let mut gate = open_gate();
        let event = simple("decode", "decoder.ipv4.trunc_pkt", None);
        assert_eq!(gate.check("s", &event, start), AnomalyDecision::Admit);
        assert_eq!(gate.dedupe.len(), 1);
        gate.prune_dedupe(start + StdDuration::from_secs(301));
        assert!(gate.dedupe.is_empty());
        assert!(gate.dedupe.order.is_empty());
    }

    #[test]
    fn per_minute_cap_resets_after_sixty_seconds() {
        let start = Instant::now();
        let mut gate = gate_with(true, true, true, true, 0, 2);
        let event = simple("decode", "decoder.ipv4.trunc_pkt", None);
        assert_eq!(gate.check("s", &event, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(1)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(2)),
            AnomalyDecision::RateLimited
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(59)),
            AnomalyDecision::RateLimited
        );
        // The window is fixed from the first admitted event.
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(60)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(61)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(62)),
            AnomalyDecision::RateLimited
        );
    }

    #[test]
    fn zero_per_minute_cap_means_unlimited() {
        let now = Instant::now();
        let mut gate = gate_with(true, true, true, true, 0, 0);
        let event = simple("decode", "decoder.ipv4.trunc_pkt", None);
        for _ in 0..100 {
            assert_eq!(gate.check("s", &event, now), AnomalyDecision::Admit);
        }
    }

    #[test]
    fn rate_limited_events_are_not_recorded_for_deduplication() {
        let start = Instant::now();
        let mut gate = gate_with(true, true, true, true, 300, 1);
        let first = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let second = simple("decode", "decoder.ipv4.opt_invalid", None);

        assert_eq!(gate.check("s", &first, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &second, start + StdDuration::from_secs(1)),
            AnomalyDecision::RateLimited
        );
        // If the rate-limited event had been written to the dedupe table it
        // would still be inside the 300s window and return Deduped here.
        assert_eq!(
            gate.check("s", &second, start + StdDuration::from_secs(60)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &second, start + StdDuration::from_secs(61)),
            AnomalyDecision::Deduped
        );
    }

    #[test]
    fn dedupe_table_is_bounded_and_evicts_the_oldest_entry() {
        let now = Instant::now();
        let mut gate = gate_with(true, true, true, true, 3_600, 0);
        let base = simple("decode", "placeholder", None);
        for index in 0..=MAX_DEDUPE_ENTRIES {
            let mut event = base.clone();
            event.anomaly.event = Some(format!("custom.event.{index}"));
            assert_eq!(gate.check("s", &event, now), AnomalyDecision::Admit);
        }
        assert_eq!(gate.dedupe.len(), MAX_DEDUPE_ENTRIES);
        assert!(gate.dedupe.order.len() <= MAX_DEDUPE_ENTRIES);

        let newest = {
            let mut event = base.clone();
            event.anomaly.event = Some(format!("custom.event.{MAX_DEDUPE_ENTRIES}"));
            event
        };
        assert_eq!(gate.check("s", &newest, now), AnomalyDecision::Deduped);

        // The oldest entry was evicted, so it can be admitted again.
        let mut oldest = base.clone();
        oldest.anomaly.event = Some("custom.event.0".to_owned());
        assert_eq!(gate.check("s", &oldest, now), AnomalyDecision::Admit);
        assert_eq!(gate.dedupe.len(), MAX_DEDUPE_ENTRIES);
    }

    #[test]
    fn parser_diagnostics_are_severity_four_and_tagged_without_touching_other_anomalies() {
        for (layer, event) in [
            ("parser", "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS"),
            (" Parser ", "applayer.request_auth_unrecognized"),
            ("proto_parser", "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS"),
            ("PROTO_PARSER", "applayer.request_auth_unrecognized"),
            (" Proto_Parser ", "custom.app.event"),
            ("proto_detect", "applayer.proto_detection_failed"),
            ("PROTO_DETECT", "applayer.unexpected_protocol"),
        ] {
            let event = simple("applayer", event, Some(layer));
            let resolved = resolve_anomaly(&event.anomaly);
            assert!(resolved.diagnostic, "layer {layer:?} must be diagnostic");
            assert_eq!(resolved.severity, 4, "layer {layer:?} must be low");
            assert_eq!(resolved.category, "协议异常（应用层）");
            assert_eq!(resolved.tag, "应用层");
            let row = alert_row(&event, "s", Duration::zero(), None);
            assert_eq!(row.severity, 4);
            assert_eq!(
                row.tags,
                vec![
                    "协议异常".to_owned(),
                    "应用层".to_owned(),
                    DIAGNOSTIC_TAG.to_owned(),
                ]
            );
        }

        // Diagnose only app-layer parser/proto_parser/proto_detect: other
        // types and layers keep their previous severity, tags and diagnostic
        // flag.
        let non_diagnostic = [
            (simple("decode", "decoder.ipv4.trunc_pkt", None), 3),
            (simple("stream", "stream.3whs_ack_in_wrong_dir", None), 3),
            (
                simple("decode", "decoder.ipv4.trunc_pkt", Some("parser")),
                3,
            ),
            (
                simple("applayer", "applayer.proto_detection_failed", Some("smb")),
                4,
            ),
            (simple("applayer", "custom.app.event", None), 4),
            (simple("applayer", "custom.app.event", Some("other")), 4),
            (simple("applayer", "custom.app.event", Some("stream")), 4),
            (simple("stream", "custom.event", Some("proto_parser")), 3),
            (simple("stream", "custom.event", Some("parser")), 3),
            (simple("weird", "custom.event", Some("proto_detect")), 4),
        ];
        for (event, expected_severity) in non_diagnostic {
            let resolved = resolve_anomaly(&event.anomaly);
            assert!(!resolved.diagnostic);
            assert_eq!(resolved.severity, expected_severity);
            let row = alert_row(&event, "s", Duration::zero(), None);
            assert!(
                !row.tags.iter().any(|tag| tag == DIAGNOSTIC_TAG),
                "non-diagnostic tags must not include the diagnostic tag: {:?}",
                row.tags
            );
        }
    }

    #[test]
    fn diagnostic_dedupe_aggregates_by_network_pair_event_and_sensor() {
        let start = Instant::now();
        let mut gate = open_gate();
        let base = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(gate.check("s", &base, start), AnomalyDecision::Admit);

        // Same event and /16 pair, different host IPs, ports and flow id.
        let mut other_hosts = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(2),
            Some("192.0.200.77"),
            Some("198.51.100.99"),
        );
        other_hosts.common.src_port = Some(55_555);
        other_hosts.common.dest_port = Some(8443);
        assert_eq!(
            gate.check("s", &other_hosts, start + StdDuration::from_secs(1)),
            AnomalyDecision::Deduped
        );

        // Reversed direction with swapped /16 pair.
        let reversed = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(3),
            Some("198.51.100.9"),
            Some("192.0.2.9"),
        );
        assert_eq!(gate.check("s", &reversed, start), AnomalyDecision::Deduped);

        // IPv4-mapped IPv6 addresses map to the same IPv4 /16 buckets.
        let mapped = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(4),
            Some("::ffff:192.0.2.44"),
            Some("::ffff:198.51.100.44"),
        );
        assert_eq!(gate.check("s", &mapped, start), AnomalyDecision::Deduped);

        // Native IPv6 addresses keep the full canonical address as bucket:
        // the same pair dedupes regardless of flow/ports, but different hosts
        // in the same /16 (or even adjacent addresses) do not merge.
        let native_v6 = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(10),
            Some("2001:db8::1"),
            Some("2001:db8:1::1"),
        );
        assert_eq!(gate.check("s", &native_v6, start), AnomalyDecision::Admit);
        let native_v6_same = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(11),
            Some("2001:db8::1"),
            Some("2001:db8:1::1"),
        );
        assert_eq!(
            gate.check("s", &native_v6_same, start),
            AnomalyDecision::Deduped
        );
        let native_v6_other_host = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(12),
            Some("2001:db8::2"),
            Some("2001:db8:1::1"),
        );
        assert_eq!(
            gate.check("s", &native_v6_other_host, start),
            AnomalyDecision::Admit,
            "native IPv6 addresses must not be merged across hosts"
        );
        let native_v6_other_dest = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(13),
            Some("2001:db8::1"),
            Some("2001:db8:1::2"),
        );
        assert_eq!(
            gate.check("s", &native_v6_other_dest, start),
            AnomalyDecision::Admit,
            "native IPv6 destinations must not be merged across hosts"
        );

        // A different /16 on either side is a distinct bucket.
        let other_src_net = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(5),
            Some("192.1.3.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(
            gate.check("s", &other_src_net, start),
            AnomalyDecision::Admit
        );
        let other_dst_net = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(6),
            Some("192.0.2.1"),
            Some("198.52.101.1"),
        );
        assert_eq!(
            gate.check("s", &other_dst_net, start),
            AnomalyDecision::Admit
        );

        // Different event, layer, app_proto or proto are distinct keys.
        let other_event = diag_event(
            "proto_parser",
            "APPLAYER_UNEXPECTED_PROTOCOL",
            Some(7),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(gate.check("s", &other_event, start), AnomalyDecision::Admit);
        let other_layer = diag_event(
            "proto_detect",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(8),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(gate.check("s", &other_layer, start), AnomalyDecision::Admit);
        let mut other_app_proto = base.clone();
        other_app_proto.anomaly.app_proto = Some("tls".to_owned());
        assert_eq!(
            gate.check("s", &other_app_proto, start),
            AnomalyDecision::Admit
        );
        let mut other_proto = base.clone();
        other_proto.common.proto = Some("UDP".to_owned());
        assert_eq!(gate.check("s", &other_proto, start), AnomalyDecision::Admit);

        // Dedupe state is isolated per sensor.
        assert_eq!(
            gate.check("other-sensor", &base, start),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("other-sensor", &other_hosts, start),
            AnomalyDecision::Deduped
        );
    }

    #[test]
    fn diagnostic_dedupe_normalizes_event_name_prefix_and_dotted_forms() {
        let start = Instant::now();
        let mut gate = open_gate();
        let legacy = diag_event(
            "proto_parser",
            "APPLAYER_REQUEST_AUTH_UNRECOGNIZED",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        let bare = diag_event(
            "proto_parser",
            "REQUEST_AUTH_UNRECOGNIZED",
            Some(2),
            Some("192.0.2.5"),
            Some("198.51.100.5"),
        );
        let dotted = diag_event(
            "proto_parser",
            "applayer.request_auth_unrecognized",
            Some(3),
            Some("192.0.2.6"),
            Some("198.51.100.6"),
        );
        assert_eq!(
            diagnostic_event_key("APPLAYER_REQUEST_AUTH_UNRECOGNIZED"),
            "REQUEST_AUTH_UNRECOGNIZED"
        );
        assert_eq!(
            diagnostic_event_key("applayer.request_auth_unrecognized"),
            "REQUEST_AUTH_UNRECOGNIZED"
        );
        assert_eq!(
            diagnostic_event_key("REQUEST_AUTH_UNRECOGNIZED"),
            "REQUEST_AUTH_UNRECOGNIZED"
        );
        assert_eq!(gate.check("s", &legacy, start), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &bare, start), AnomalyDecision::Deduped);
        assert_eq!(gate.check("s", &dotted, start), AnomalyDecision::Deduped);
    }

    #[test]
    fn diagnostic_dedupe_window_is_six_hours_and_respects_zero_disable() {
        let start = Instant::now();
        let mut gate = gate_with(true, true, true, true, 300, 0);
        let event = diag_event(
            "proto_parser",
            "custom.diag.event",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(gate.check("s", &event, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(299)),
            AnomalyDecision::Deduped
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(300)),
            AnomalyDecision::Deduped,
            "the configured 300s window must not shorten diagnostics"
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(21_599)),
            AnomalyDecision::Deduped
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(21_600)),
            AnomalyDecision::Admit
        );
        assert_eq!(
            gate.check("s", &event, start + StdDuration::from_secs(21_601)),
            AnomalyDecision::Deduped
        );

        // A configured window longer than six hours applies to diagnostics too.
        let mut longer = gate_with(true, true, true, true, 30_000, 0);
        assert_eq!(longer.check("s", &event, start), AnomalyDecision::Admit);
        assert_eq!(
            longer.check("s", &event, start + StdDuration::from_secs(25_000)),
            AnomalyDecision::Deduped
        );
        assert_eq!(
            longer.check("s", &event, start + StdDuration::from_secs(30_000)),
            AnomalyDecision::Admit
        );

        // Explicit `dedupe_window_secs = 0` disables diagnostics dedupe too.
        let mut disabled = gate_with(true, true, true, true, 0, 0);
        for _ in 0..5 {
            assert_eq!(disabled.check("s", &event, start), AnomalyDecision::Admit);
        }
    }

    #[test]
    fn diagnostic_dedupe_handles_missing_and_single_sided_addresses() {
        let start = Instant::now();

        // Both addresses missing: still uses the diagnostic scope key (empty
        // buckets), so flow ids do not split the key and all event-name
        // spellings share one key. The six-hour window still applies.
        let mut gate = open_gate();
        let no_ip = diag_event(
            "proto_parser",
            "APPLAYER_REQUEST_AUTH_UNRECOGNIZED",
            Some(77),
            None,
            None,
        );
        let same_flow = diag_event(
            "proto_parser",
            "APPLAYER_REQUEST_AUTH_UNRECOGNIZED",
            Some(77),
            None,
            None,
        );
        let other_flow = diag_event(
            "proto_parser",
            "APPLAYER_REQUEST_AUTH_UNRECOGNIZED",
            Some(78),
            None,
            None,
        );
        let bare_no_ip = diag_event(
            "proto_parser",
            "REQUEST_AUTH_UNRECOGNIZED",
            Some(79),
            None,
            None,
        );
        let dotted_no_ip = diag_event(
            "proto_parser",
            "applayer.request_auth_unrecognized",
            Some(80),
            None,
            None,
        );
        assert_eq!(gate.check("s", &no_ip, start), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &same_flow, start), AnomalyDecision::Deduped);
        assert_eq!(
            gate.check("s", &other_flow, start),
            AnomalyDecision::Deduped,
            "missing IP must not fall back to a flow-scoped key"
        );
        assert_eq!(
            gate.check("s", &bare_no_ip, start),
            AnomalyDecision::Deduped,
            "prefixed and bare event names must share the no-IP diagnostic key"
        );
        assert_eq!(
            gate.check("s", &dotted_no_ip, start),
            AnomalyDecision::Deduped,
            "dotted and legacy spellings must share the no-IP diagnostic key"
        );
        assert_eq!(
            gate.check("s", &same_flow, start + StdDuration::from_secs(301)),
            AnomalyDecision::Deduped
        );
        // A different no-IP event stays distinct and is admitted.
        let other_event = diag_event(
            "proto_parser",
            "APPLAYER_UNEXPECTED_PROTOCOL",
            Some(81),
            None,
            None,
        );
        assert_eq!(gate.check("s", &other_event, start), AnomalyDecision::Admit);

        // Only one address present: a one-sided bucket independent of side.
        let mut gate = open_gate();
        let src_only = diag_event(
            "proto_parser",
            "custom.diag.event",
            Some(1),
            Some("192.0.2.1"),
            None,
        );
        let dest_only_same_net = diag_event(
            "proto_parser",
            "custom.diag.event",
            Some(2),
            None,
            Some("192.0.2.99"),
        );
        let dest_only_other_net = diag_event(
            "proto_parser",
            "custom.diag.event",
            Some(3),
            None,
            Some("192.1.3.99"),
        );
        let both_sides = diag_event(
            "proto_parser",
            "custom.diag.event",
            Some(4),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(gate.check("s", &src_only, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &dest_only_same_net, start),
            AnomalyDecision::Deduped
        );
        assert_eq!(
            gate.check("s", &dest_only_other_net, start),
            AnomalyDecision::Admit
        );
        assert_eq!(gate.check("s", &both_sides, start), AnomalyDecision::Admit);
    }

    #[test]
    fn non_diagnostic_dedupe_keeps_five_tuple_scope_and_short_window() {
        let start = Instant::now();
        let mut gate = open_gate();
        let base = tuple_event(None, "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        let same_tuple = tuple_event(None, "192.0.2.1", "198.51.100.1", "stream.fin_syn");
        let other_host_same_net = tuple_event(None, "192.0.2.2", "198.51.100.1", "stream.fin_syn");
        assert_eq!(gate.check("s", &base, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &other_host_same_net, start),
            AnomalyDecision::Admit,
            "non-diagnostics must not be aggregated by /16"
        );
        assert_eq!(
            gate.check("s", &same_tuple, start + StdDuration::from_secs(299)),
            AnomalyDecision::Deduped
        );
        assert_eq!(
            gate.check("s", &same_tuple, start + StdDuration::from_secs(300)),
            AnomalyDecision::Admit,
            "non-diagnostic dedupe still expires at the configured 300s"
        );

        // A non-diagnostic event with no five-tuple keeps event identity only.
        let decode = simple("decode", "decoder.ipv4.trunc_pkt", None);
        let mut gate = open_gate();
        assert_eq!(gate.check("s", &decode, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &decode, start + StdDuration::from_secs(300)),
            AnomalyDecision::Admit
        );
    }

    #[test]
    fn mixed_window_tables_prune_independently_and_stay_bounded() {
        let start = Instant::now();
        let mut gate = gate_with(true, true, true, true, 300, 0);
        let diagnostic = diag_event(
            "parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        let regular = simple("decode", "decoder.ipv4.trunc_pkt", None);
        assert_eq!(gate.check("s", &diagnostic, start), AnomalyDecision::Admit);
        assert_eq!(gate.check("s", &regular, start), AnomalyDecision::Admit);
        assert_eq!(gate.diagnostic_dedupe.len(), 1);
        assert_eq!(gate.dedupe.len(), 1);

        // Short-window entry expires on schedule even though the diagnostic
        // entry ahead of it is still active.
        let after_short = start + StdDuration::from_secs(301);
        assert_eq!(
            gate.check("s", &regular, after_short),
            AnomalyDecision::Admit,
            "non-diagnostic entry must be pruned and re-admitted after 300s"
        );
        assert_eq!(gate.dedupe.len(), 1);
        assert_eq!(
            gate.check("s", &diagnostic, after_short),
            AnomalyDecision::Deduped,
            "diagnostic entry must stay active for six hours"
        );
        assert_eq!(gate.diagnostic_dedupe.len(), 1);

        // Diagnostic entry expires at the six-hour boundary and is re-admitted.
        let after_diagnostic = start + StdDuration::from_secs(21_600);
        assert_eq!(
            gate.check("s", &diagnostic, after_diagnostic),
            AnomalyDecision::Admit
        );
        assert_eq!(gate.diagnostic_dedupe.len(), 1);

        // Both tables independently enforce MAX_DEDUPE_ENTRIES and their
        // queues never exceed the map bound.
        let now = Instant::now();
        let mut bounded = gate_with(true, true, true, true, 3_600, 0);
        let regular_base = simple("decode", "placeholder", None);
        let diagnostic_base = diag_event(
            "parser",
            "placeholder",
            None,
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        for index in 0..=MAX_DEDUPE_ENTRIES {
            let mut event = regular_base.clone();
            event.anomaly.event = Some(format!("custom.regular.{index}"));
            assert_eq!(bounded.check("s", &event, now), AnomalyDecision::Admit);
        }
        assert_eq!(bounded.dedupe.len(), MAX_DEDUPE_ENTRIES);
        assert!(bounded.dedupe.order.len() <= MAX_DEDUPE_ENTRIES);
        assert_eq!(bounded.diagnostic_dedupe.len(), 0);
        for index in 0..=MAX_DEDUPE_ENTRIES {
            let mut event = diagnostic_base.clone();
            event.anomaly.event = Some(format!("custom.diagnostic.{index}"));
            assert_eq!(bounded.check("s", &event, now), AnomalyDecision::Admit);
        }
        assert_eq!(
            bounded.diagnostic_dedupe.len(),
            MAX_DEDUPE_ENTRIES,
            "diagnostic table must have its own bound"
        );
        assert!(bounded.diagnostic_dedupe.order.len() <= MAX_DEDUPE_ENTRIES);
        assert_eq!(
            bounded.dedupe.len(),
            MAX_DEDUPE_ENTRIES,
            "filling diagnostic table must not evict non-diagnostic entries"
        );
    }

    #[test]
    fn parser_layer_diagnostics_dedupe_on_diagnostic_scope() {
        let start = Instant::now();
        let mut gate = open_gate();
        let first = diag_event(
            "parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        let other_host = diag_event(
            "parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(2),
            Some("192.0.2.99"),
            Some("198.51.100.99"),
        );
        assert_eq!(gate.check("s", &first, start), AnomalyDecision::Admit);
        assert_eq!(
            gate.check("s", &other_host, start + StdDuration::from_secs(301)),
            AnomalyDecision::Deduped,
            "legacy parser layer must use the six-hour diagnostic dedupe"
        );
        assert_eq!(gate.diagnostic_dedupe.len(), 1);
        assert!(gate.dedupe.is_empty());
    }

    #[test]
    fn diagnostic_ignore_filter_and_rate_limit_keep_pre_dedupe_order() {
        let start = Instant::now();
        let config = AnomalyConfig {
            decode_enabled: true,
            stream_enabled: true,
            dedupe_window_secs: 300,
            max_alerts_per_minute: 0,
            ignore_events: vec!["APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS".to_owned()],
            ..AnomalyConfig::default()
        };
        let mut ignored_gate = AnomalyGate::from_config(&config);
        let ignored = diag_event(
            "proto_parser",
            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(
            ignored_gate.check("s", &ignored, start),
            AnomalyDecision::Filtered
        );
        assert!(
            ignored_gate.diagnostic_dedupe.is_empty(),
            "filtered diagnostics must not enter the dedupe table"
        );

        // Rate-limited diagnostics must not enter the dedupe table either.
        let mut limited = gate_with(true, true, true, true, 300, 1);
        let first = diag_event(
            "proto_parser",
            "custom.diag.first",
            Some(1),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        let second = diag_event(
            "proto_parser",
            "custom.diag.second",
            Some(2),
            Some("192.0.2.1"),
            Some("198.51.100.1"),
        );
        assert_eq!(limited.check("s", &first, start), AnomalyDecision::Admit);
        assert_eq!(
            limited.check("s", &second, start + StdDuration::from_secs(1)),
            AnomalyDecision::RateLimited
        );
        assert_eq!(limited.diagnostic_dedupe.len(), 1);
        assert_eq!(limited.dedupe.len(), 0);
        assert_eq!(
            limited.check("s", &second, start + StdDuration::from_secs(60)),
            AnomalyDecision::Admit,
            "rate-limited event was not written to dedupe"
        );
        assert_eq!(
            limited.check("s", &second, start + StdDuration::from_secs(61)),
            AnomalyDecision::Deduped
        );
    }
}
