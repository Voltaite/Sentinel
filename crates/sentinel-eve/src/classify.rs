//! Alert classification: Suricata category, rule tag, or MITRE tactic to the
//! event type stored in ClickHouse.
//!
//! PLAN appendix B defines the eleven event types and says a mapping row may
//! match on category, tag, or MITRE tactic, with category winning when several
//! apply. This module implements that precedence, plus a built-in signature
//! prefix fallback for `ET REMOTE_ACCESS ` rules between tags and MITRE
//! tactics, and ships a built-in table covering Suricata's default
//! `classification.config` categories plus common tags and MITRE tactics.
//! Callers can start from [`EventTypeMap::default`] (the built-in table) and
//! insert rows from SQLite `event_type_map`; a later insert wins over an
//! earlier one.

use crate::model::Event;

/// Event type stored in the ClickHouse `event_type` column.
///
/// The variants cover PLAN appendix B's eleven Chinese labels plus the
/// protocol-anomaly kind written by the anomaly ingest path; [`EventType::label_zh`]
/// returns the label itself and [`EventType::as_str`] a stable snake_case id
/// for logs and configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum EventType {
    /// 扫描探测: scans, probes, reconnaissance.
    ScanProbe,
    /// 网络攻击 / Web 攻击: exploits, web application attacks, DoS.
    NetworkAttack,
    /// 暴力破解: SSH/FTP/RDP and other credential brute force.
    BruteForce,
    /// 恶意软件 / C2: malware, trojans, botnets, command and control.
    MalwareC2,
    /// 异常服务: unexpected ports, protocols, or service identification.
    AnomalousService,
    /// 异常通讯: suspicious user agents, unusual DNS/HTTP patterns.
    AnomalousTraffic,
    /// DNS 事件: tunneling, DGA, malicious domains.
    DnsEvent,
    /// 挖矿: mining pools and crypto-miner traffic.
    Mining,
    /// 数据外传: large or abnormal outbound transfers.
    Exfiltration,
    /// 远程访问: remote administration tools.
    RemoteAccess,
    /// 协议异常: Suricata protocol anomaly events.
    ProtocolAnomaly,
    /// Anything the map did not match.
    #[default]
    Other,
}

impl EventType {
    /// Stable snake_case identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::ScanProbe => "scan_probe",
            EventType::NetworkAttack => "network_attack",
            EventType::BruteForce => "brute_force",
            EventType::MalwareC2 => "malware_c2",
            EventType::AnomalousService => "anomalous_service",
            EventType::AnomalousTraffic => "anomalous_traffic",
            EventType::DnsEvent => "dns_event",
            EventType::Mining => "mining",
            EventType::Exfiltration => "exfiltration",
            EventType::RemoteAccess => "remote_access",
            EventType::ProtocolAnomaly => "protocol_anomaly",
            EventType::Other => "other",
        }
    }

    /// Chinese label exactly as written in PLAN appendix B.
    #[must_use]
    pub fn label_zh(self) -> &'static str {
        match self {
            EventType::ScanProbe => "扫描探测",
            EventType::NetworkAttack => "网络攻击 / Web 攻击",
            EventType::BruteForce => "暴力破解",
            EventType::MalwareC2 => "恶意软件 / C2",
            EventType::AnomalousService => "异常服务",
            EventType::AnomalousTraffic => "异常通讯",
            EventType::DnsEvent => "DNS 事件",
            EventType::Mining => "挖矿",
            EventType::Exfiltration => "数据外传",
            EventType::RemoteAccess => "远程访问",
            EventType::ProtocolAnomaly => "协议异常",
            EventType::Other => "其他",
        }
    }
}

/// Category matches, keyed by the alert `category` text.
///
/// Source: PLAN appendix B's typical sources plus the category names in
/// Suricata's default `classification.config` (the text EVE reports comes from
/// `classtype`). The table is deliberately small and exact-match; operators
/// override it from SQLite.
pub const DEFAULT_CATEGORY_MAP: &[(&str, EventType)] = &[
    // ET SCAN / reconnaissance rules use the `attempted-recon` classtype.
    ("Attempted Information Leak", EventType::ScanProbe),
    ("Web Application Attack", EventType::NetworkAttack),
    ("Attempted User Privilege Gain", EventType::NetworkAttack),
    (
        "Attempted Administrator Privilege Gain",
        EventType::NetworkAttack,
    ),
    ("Successful User Privilege Gain", EventType::NetworkAttack),
    (
        "Successful Administrator Privilege Gain",
        EventType::NetworkAttack,
    ),
    ("Attempted Denial of Service", EventType::NetworkAttack),
    ("Denial of Service", EventType::NetworkAttack),
    ("Misc attack", EventType::NetworkAttack),
    ("A Network Trojan was detected", EventType::MalwareC2),
    ("Potentially Bad Traffic", EventType::AnomalousTraffic),
    ("Bad Unknown Traffic", EventType::AnomalousTraffic),
    ("Unusual Client Port", EventType::AnomalousService),
    (
        "Generic Protocol Command Decode",
        EventType::AnomalousService,
    ),
    ("Information Leak", EventType::Exfiltration),
    (
        "Potential Corporate Privacy Violation",
        EventType::Exfiltration,
    ),
];

/// Chinese display labels for Suricata categories (`alert.category`) and
/// common ET classtype names.
///
/// Keys are normalised (`normalize_category_key`: ASCII lowercase, `-`/`_`
/// and repeated whitespace collapsed to single spaces). [`category_label_zh`]
/// applies the same normalisation to its input, so display text ("Web
/// Application Attack") and slug form ("web-application-attack") both match.
pub const CATEGORY_ZH: &[(&str, &str)] = &[
    // Built-in classification.config categories (DEFAULT_CATEGORY_MAP keys).
    ("attempted information leak", "尝试信息泄露"),
    ("web application attack", "Web 应用攻击"),
    ("attempted user privilege gain", "尝试获取用户权限"),
    (
        "attempted administrator privilege gain",
        "尝试获取管理员权限",
    ),
    ("unsuccessful user privilege gain", "未成功获取用户权限"),
    (
        "unsuccessful administrator privilege gain",
        "未成功获取管理员权限",
    ),
    ("successful user privilege gain", "成功获取用户权限"),
    (
        "successful administrator privilege gain",
        "成功获取管理员权限",
    ),
    ("attempted denial of service", "尝试拒绝服务"),
    ("denial of service", "拒绝服务"),
    ("misc attack", "杂项攻击"),
    ("misc activity", "杂项活动"),
    ("a network trojan was detected", "检测到网络木马"),
    ("potentially bad traffic", "潜在恶意流量"),
    ("bad unknown traffic", "可疑未知流量"),
    ("unusual client port", "异常客户端端口"),
    ("generic protocol command decode", "通用协议命令解码"),
    ("information leak", "信息泄露"),
    ("potential corporate privacy violation", "潜在企业隐私泄露"),
    // Other common ET / classification.config categories.
    ("unknown traffic", "未知流量"),
    ("not suspicious traffic", "非可疑流量"),
    ("not suspicious", "非可疑流量"),
    ("unknown", "未知流量"),
    ("bad unknown", "可疑未知流量"),
    ("potential bad unknown", "潜在恶意流量"),
    ("trojan activity", "木马活动"),
    (
        "malware command and control activity detected",
        "检测到恶意软件命令与控制活动",
    ),
    ("executable code was detected", "检测到可执行代码"),
    ("shellcode detected", "检测到 Shellcode"),
    ("shellcode detect", "检测到 Shellcode"),
    ("exploit kit", "漏洞利用工具包"),
    ("explot kit", "漏洞利用工具包"),
    ("default login attempt", "默认登录尝试"),
    ("detection of a protocol anomaly", "检测到协议异常"),
    (
        "access to a potentially vulnerable web application",
        "访问潜在易受攻击的 Web 应用",
    ),
    ("policy violation", "违反策略"),
    ("large scale information leak", "大规模信息泄露"),
    ("inappropriate content", "不当内容"),
    ("social engineering", "社会工程"),
    (
        "targeted malicious activity was detected",
        "检测到定向恶意活动",
    ),
    ("icmp event", "ICMP 事件"),
    ("generic protocol event", "通用协议事件"),
    ("domain name overly long", "域名过长"),
    ("kiddie script", "脚本小子工具"),
    ("suspicious filename", "可疑文件名"),
    ("suspicious filename detect", "检测到可疑文件名"),
    ("a suspicious filename was detected", "检测到可疑文件名"),
    ("string detect", "检测到可疑字符串"),
    ("a suspicious string was detected", "检测到可疑字符串"),
    ("suspicious login", "可疑用户名登录尝试"),
    (
        "an attempted login using a suspicious username was detected",
        "检测到使用可疑用户名的登录尝试",
    ),
    ("system call detect", "检测到系统调用"),
    ("a system call was detected", "检测到系统调用"),
    ("tcp connection", "检测到 TCP 连接"),
    ("a tcp connection was detected", "检测到 TCP 连接"),
    ("rpc portmap decode", "RPC Portmap 查询解码"),
    ("decode of an rpc query", "RPC 查询解码"),
    ("network scan", "检测到网络扫描"),
    ("detection of a network scan", "检测到网络扫描"),
    ("denial of service attack", "检测到拒绝服务攻击"),
    (
        "detection of a denial of service attack",
        "检测到拒绝服务攻击",
    ),
    ("non standard protocol", "检测到非标准协议或事件"),
    (
        "detection of a non standard protocol or event",
        "检测到非标准协议或事件",
    ),
    ("web application activity", "访问潜在易受攻击的 Web 应用"),
    // classification.config short names (slug forms) that differ from the
    // display text enough that normalisation alone does not match.
    ("attempted recon", "尝试侦察"),
    ("successful recon limited", "有限信息泄露"),
    ("successful recon largescale", "大规模信息泄露"),
    ("attempted dos", "尝试拒绝服务"),
    ("successful dos", "拒绝服务"),
    ("attempted user", "尝试获取用户权限"),
    ("unsuccessful user", "未成功获取用户权限"),
    ("successful user", "成功获取用户权限"),
    ("attempted admin", "尝试获取管理员权限"),
    ("successful admin", "成功获取管理员权限"),
    ("trend micro", "趋势科技检测"),
];

/// Normalise a category value or slug for [`category_label_zh`] lookup.
fn normalize_category_key(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.trim().chars() {
        let ch = match ch {
            '-' | '_' => ' ',
            other => other.to_ascii_lowercase(),
        };
        if ch.is_ascii_whitespace() {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out.trim_end().to_owned()
}

/// Chinese display label for a Suricata category or classtype name.
///
/// Matching is ASCII case-insensitive and accepts slug form (`-`/`_`
/// separators): both `"Web Application Attack"` and
/// `"web-application-attack"` return `Some("Web 应用攻击")`. Unknown values
/// return `None` so callers fall back to the English original.
#[must_use]
pub fn category_label_zh(value: &str) -> Option<&'static str> {
    let key = normalize_category_key(value);
    if key.is_empty() {
        return None;
    }
    CATEGORY_ZH
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, label)| *label)
}

/// Tag matches, keyed by one value of the alert `metadata.tag` array.
///
/// Source: PLAN appendix B. This part of the table is a heuristic starting
/// point (rule tags are not standardized), so expect operators to refine it.
pub const DEFAULT_TAG_MAP: &[(&str, EventType)] = &[
    ("scan", EventType::ScanProbe),
    ("brute_force", EventType::BruteForce),
    ("bruteforce", EventType::BruteForce),
    ("malware", EventType::MalwareC2),
    ("c2", EventType::MalwareC2),
    ("botnet", EventType::MalwareC2),
    ("mining", EventType::Mining),
    ("cryptomining", EventType::Mining),
    ("xmrig", EventType::Mining),
    ("dns_tunnel", EventType::DnsEvent),
    ("dga", EventType::DnsEvent),
    ("exfiltration", EventType::Exfiltration),
    ("RemoteAccessTool", EventType::RemoteAccess),
];

/// MITRE tactic matches, keyed by the alert `metadata.mitre_tactic_id` value.
///
/// Source: PLAN appendix B names MITRE tactics as the third match kind; the
/// tactic ids are MITRE ATT&CK's. The chosen event types are a heuristic.
pub const DEFAULT_MITRE_TACTIC_MAP: &[(&str, EventType)] = &[
    ("TA0043", EventType::ScanProbe),     // Reconnaissance
    ("TA0007", EventType::ScanProbe),     // Discovery
    ("TA0001", EventType::NetworkAttack), // Initial Access
    ("TA0002", EventType::NetworkAttack), // Execution
    ("TA0004", EventType::NetworkAttack), // Privilege Escalation
    ("TA0040", EventType::NetworkAttack), // Impact
    ("TA0006", EventType::BruteForce),    // Credential Access
    ("TA0011", EventType::MalwareC2),     // Command and Control
    ("TA0010", EventType::Exfiltration),  // Exfiltration
];

/// A classification table.
///
/// [`EventTypeMap::default`] contains the built-in mappings. Inserting a row
/// with the same key again overrides the earlier one (including built-ins),
/// which is how SQLite `event_type_map` rows take precedence. Keys match
/// ASCII case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventTypeMap {
    category: Vec<(String, EventType)>,
    tag: Vec<(String, EventType)>,
    mitre_tactic: Vec<(String, EventType)>,
}

impl EventTypeMap {
    /// A map with the built-in category, tag, and MITRE tables.
    #[must_use]
    pub fn builtin() -> Self {
        let mut map = EventTypeMap::empty();
        for &(key, event_type) in DEFAULT_CATEGORY_MAP {
            map.insert_category(key, event_type);
        }
        for &(key, event_type) in DEFAULT_TAG_MAP {
            map.insert_tag(key, event_type);
        }
        for &(key, event_type) in DEFAULT_MITRE_TACTIC_MAP {
            map.insert_mitre_tactic(key, event_type);
        }
        map
    }

    /// An empty map. Every alert classifies as [`EventType::Other`] until rows
    /// are inserted.
    #[must_use]
    pub fn empty() -> Self {
        EventTypeMap {
            category: Vec::new(),
            tag: Vec::new(),
            mitre_tactic: Vec::new(),
        }
    }

    /// Add or override a category mapping.
    pub fn insert_category(&mut self, key: impl Into<String>, event_type: EventType) {
        self.category.push((key.into().to_lowercase(), event_type));
    }

    /// Add or override a metadata tag mapping.
    pub fn insert_tag(&mut self, key: impl Into<String>, event_type: EventType) {
        self.tag.push((key.into().to_lowercase(), event_type));
    }

    /// Add or override a MITRE tactic id mapping.
    pub fn insert_mitre_tactic(&mut self, key: impl Into<String>, event_type: EventType) {
        self.mitre_tactic
            .push((key.into().to_lowercase(), event_type));
    }

    fn lookup(&self, value: &str, kind: Kind) -> Option<EventType> {
        let entries = match kind {
            Kind::Category => &self.category,
            Kind::Tag => &self.tag,
            Kind::MitreTactic => &self.mitre_tactic,
        };
        entries
            .iter()
            .rev()
            .find(|(key, _)| key.eq_ignore_ascii_case(value))
            .map(|(_, event_type)| *event_type)
    }
}

// `EventTypeMap::default()` must contain the built-in table, not an empty map.
impl Default for EventTypeMap {
    fn default() -> Self {
        EventTypeMap::builtin()
    }
}

enum Kind {
    Category,
    Tag,
    MitreTactic,
}

/// Classify an event into the ClickHouse `event_type` value.
///
/// Only `alert` events carry the inputs (category, metadata tags, MITRE
/// tactic), matching PLAN section 6.2 where the value is computed on alert
/// ingest. Other event kinds return [`EventType::Other`].
///
/// Precedence follows PLAN appendix B: category first, then tag, then the
/// built-in `ET REMOTE_ACCESS ` signature prefix (for rules without a tag),
/// then MITRE tactic id; the first match wins and nothing matched yields
/// [`EventType::Other`].
#[must_use]
pub fn classify(event: &Event, map: &EventTypeMap) -> EventType {
    let Some(alert) = event.alert() else {
        return EventType::Other;
    };

    if let Some(category) = alert.category.as_deref()
        && let Some(event_type) = map.lookup(category, Kind::Category)
    {
        return event_type;
    }

    for tag in &alert.metadata.tag {
        if let Some(event_type) = map.lookup(tag, Kind::Tag) {
            return event_type;
        }
    }

    if alert
        .signature
        .as_deref()
        .is_some_and(|signature| signature.starts_with("ET REMOTE_ACCESS "))
    {
        return EventType::RemoteAccess;
    }

    for tactic in &alert.metadata.mitre_tactic_id {
        if let Some(event_type) = map.lookup(tactic, Kind::MitreTactic) {
            return event_type;
        }
    }

    EventType::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_category_has_a_chinese_label() {
        for &(category, _) in DEFAULT_CATEGORY_MAP {
            assert!(
                category_label_zh(category).is_some(),
                "missing Chinese label for built-in category {category:?}"
            );
        }
    }

    #[test]
    fn required_et_categories_have_chinese_labels() {
        for category in [
            "Attempted Administrator Privilege Gain",
            "Web Application Attack",
            "Unknown Traffic",
            "Attempted Information Leak",
            "Trojan Activity",
            "Malware Command and Control Activity Detected",
            "A Network Trojan was detected",
            "Detection of a Network Scan",
            "Attempted Denial of Service",
            "Misc Attack",
            "Executable code was detected",
            "Explot Kit",
            "Potentially Bad Traffic",
            "Not Suspicious Traffic",
            "Default Login Attempt",
            "Detection of a Protocol Anomaly",
            "Bad Unknown Traffic",
            "Access to a Potentially Vulnerable Web Application",
            "Successful Administrator Privilege Gain",
            "Attempted User Privilege Gain",
            "Unsuccessful User Privilege Gain",
            "Policy Violation",
            "Potential Corporate Privacy Violation",
            "Large Scale Information Leak",
            "Inappropriate Content",
            "Social Engineering",
            "Targeted Malicious Activity was Detected",
            "ICMP Event",
            "Generic Protocol Command Decode",
            "Domain Name Overly Long",
            "Kiddie Script",
            "Misc activity",
            "Shellcode Detected",
            "Suspicious Filename",
            "Trend Micro",
        ] {
            assert!(
                category_label_zh(category).is_some(),
                "missing Chinese label for {category:?}"
            );
        }
    }

    #[test]
    fn category_lookup_is_case_insensitive_and_accepts_slug_form() {
        assert_eq!(
            category_label_zh("Web Application Attack"),
            Some("Web 应用攻击")
        );
        assert_eq!(
            category_label_zh("web application attack"),
            Some("Web 应用攻击")
        );
        assert_eq!(
            category_label_zh("web-application-attack"),
            Some("Web 应用攻击")
        );
        assert_eq!(
            category_label_zh("WEB_APPLICATION_ATTACK"),
            Some("Web 应用攻击")
        );
        assert_eq!(category_label_zh("attempted-recon"), Some("尝试侦察"));
        assert_eq!(category_label_zh("  Attempted   Recon  "), Some("尝试侦察"));
        assert_eq!(category_label_zh("misc-activity"), Some("杂项活动"));
    }

    #[test]
    fn unknown_or_empty_categories_return_none() {
        assert_eq!(category_label_zh(""), None);
        assert_eq!(category_label_zh("   "), None);
        assert_eq!(category_label_zh("No Such Category"), None);
        assert_eq!(category_label_zh("flow"), None);
    }

    fn alert_event(signature: &str, category: &str, tags: &[&str], tactics: &[&str]) -> Event {
        let tags = tags
            .iter()
            .map(|tag| format!("\"{tag}\""))
            .collect::<Vec<_>>()
            .join(",");
        let tactics = tactics
            .iter()
            .map(|tactic| format!("\"{tactic}\""))
            .collect::<Vec<_>>()
            .join(",");
        let line = format!(
            "{{\"timestamp\":\"2026-01-12T08:15:30.000000+0000\",\
             \"event_type\":\"alert\",\"alert\":{{\"signature\":\"{signature}\",\
             \"category\":\"{category}\",\"severity\":3,\
             \"metadata\":{{\"tag\":[{tags}],\"mitre_tactic_id\":[{tactics}]}}}}}}"
        );
        Event::parse_line(&line).expect("test alert line parses")
    }

    #[test]
    fn remote_access_tool_tag_matches_case_insensitively() {
        let map = EventTypeMap::default();
        for tag in ["RemoteAccessTool", "remoteaccesstool", "REMOTEACCESSTOOL"] {
            let event = alert_event("Some vendor rule", "Misc activity", &[tag], &[]);
            assert_eq!(classify(&event, &map), EventType::RemoteAccess, "{tag}");
        }
    }

    #[test]
    fn et_remote_access_signature_prefix_falls_back_after_category_and_tag() {
        let map = EventTypeMap::default();

        // The prefix applies when no category or tag matched, and beats MITRE.
        let event = alert_event(
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "Misc activity",
            &[],
            &["TA0043"],
        );
        assert_eq!(classify(&event, &map), EventType::RemoteAccess);

        // A mapped category still wins.
        let event = alert_event(
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "Web Application Attack",
            &["RemoteAccessTool"],
            &[],
        );
        assert_eq!(classify(&event, &map), EventType::NetworkAttack);

        // A mapped tag still wins over the signature prefix.
        let event = alert_event(
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "Misc activity",
            &["mining"],
            &[],
        );
        assert_eq!(classify(&event, &map), EventType::Mining);

        // Requires the trailing space: similar prefixes are not matched.
        for signature in [
            "ET REMOTE_ACCESS",
            "ET REMOTE_ACCESSX something",
            "ET INFO HTTP traffic on port 443 (POST)",
        ] {
            let event = alert_event(signature, "Misc activity", &[], &[]);
            assert_eq!(classify(&event, &map), EventType::Other, "{signature}");
        }
    }

    #[test]
    fn et_info_signature_is_not_misclassified() {
        let map = EventTypeMap::default();
        let info = alert_event(
            "ET INFO HTTP traffic on port 443 (POST)",
            "Misc activity",
            &[],
            &[],
        );
        assert_eq!(classify(&info, &map), EventType::Other);

        // A mapped category or tag still wins for ET INFO alerts.
        let by_category = alert_event(
            "ET INFO HTTP traffic on port 443 (POST)",
            "Web Application Attack",
            &[],
            &[],
        );
        assert_eq!(classify(&by_category, &map), EventType::NetworkAttack);
        let by_tag = alert_event(
            "ET INFO HTTP traffic on port 443 (POST)",
            "Misc activity",
            &["scan"],
            &[],
        );
        assert_eq!(classify(&by_tag, &map), EventType::ScanProbe);
    }
}
