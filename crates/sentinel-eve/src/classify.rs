//! Alert classification: Suricata category, rule tag, or MITRE tactic to the
//! event type stored in ClickHouse.
//!
//! PLAN appendix B defines the ten event types and says a mapping row may
//! match on category, tag, or MITRE tactic, with category winning when several
//! apply. This module implements that precedence and ships a built-in table
//! covering Suricata's default `classification.config` categories plus common
//! tags and MITRE tactics. Callers can start from [`EventTypeMap::default`]
//! (the built-in table) and insert rows from SQLite `event_type_map`; a later
//! insert wins over an earlier one.

use crate::model::Event;

/// Event type stored in the ClickHouse `event_type` column.
///
/// The variants cover PLAN appendix B's ten Chinese labels; [`EventType::label_zh`]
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
/// Precedence follows PLAN appendix B: category first, then tag, then MITRE
/// tactic id; the first match wins and nothing matched yields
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

    for tactic in &alert.metadata.mitre_tactic_id {
        if let Some(event_type) = map.lookup(tactic, Kind::MitreTactic) {
            return event_type;
        }
    }

    EventType::Other
}
