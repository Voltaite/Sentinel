//! Watchlist domain rules: normalization, validation, CSV/JSON exchange and
//! the pure import planner.
//!
//! The HTTP handlers in [`crate::api::watchlist`] own the SQLite queries and
//! the audit trail; everything that can be decided from a value alone lives
//! here so it can be unit-tested without a database.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::enrich::asset::{canonical_cidr, canonical_ip};

pub mod stats;

/// Maximum number of stored watchlist targets.
pub const MAX_TARGETS: usize = 1000;
/// Maximum number of stored watchlist groups.
pub const MAX_GROUPS: usize = 100;
/// Maximum UTF-8 bytes accepted for one import payload.
pub const MAX_IMPORT_BYTES: usize = 256 * 1024;
/// Maximum number of data rows accepted by one import.
pub const MAX_IMPORT_ROWS: usize = 500;
/// Maximum number of tags on one target.
pub const MAX_TAGS: usize = 10;
/// Maximum characters of one tag.
pub const MAX_TAG_CHARS: usize = 32;
/// Maximum characters of a target name.
pub const MAX_NAME_CHARS: usize = 128;
/// Maximum characters of a target note.
pub const MAX_NOTE_CHARS: usize = 500;
/// Maximum characters of a group name.
pub const MAX_GROUP_NAME_CHARS: usize = 64;
/// Maximum characters of a group description.
pub const MAX_GROUP_DESCRIPTION_CHARS: usize = 200;
/// Maximum characters of the list/search `q` parameter.
pub const MAX_Q_CHARS: usize = 128;

/// Target kinds accepted by the watchlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetType {
    /// Single IPv4 or IPv6 address.
    Ip,
    /// IPv4 or IPv6 CIDR with a non-zero prefix length.
    Cidr,
    /// TCP/UDP port number, 1-65535.
    Port,
    /// Domain name matched against itself and its subdomains.
    Domain,
}

impl TargetType {
    /// Stable API/database spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            TargetType::Ip => "ip",
            TargetType::Cidr => "cidr",
            TargetType::Port => "port",
            TargetType::Domain => "domain",
        }
    }

    /// Parse a target kind, trimming and lowercasing the input.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ip" => Ok(TargetType::Ip),
            "cidr" => Ok(TargetType::Cidr),
            "port" => Ok(TargetType::Port),
            "domain" => Ok(TargetType::Domain),
            _ => Err("target_type must be one of ip, cidr, port or domain".to_owned()),
        }
    }
}

/// Target priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// Low.
    Low,
    /// Normal (default).
    Normal,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Priority {
    /// Stable API/database spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Normal => "normal",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }

    /// Parse a priority value, trimming and lowercasing the input.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Priority::Low),
            "normal" => Ok(Priority::Normal),
            "high" => Ok(Priority::High),
            "critical" => Ok(Priority::Critical),
            _ => Err("priority must be one of low, normal, high or critical".to_owned()),
        }
    }
}

/// Normalize `value` for the given target kind.
pub fn normalize_target_value(target_type: TargetType, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("value must not be empty".to_owned());
    }
    match target_type {
        TargetType::Ip => {
            let address: IpAddr = trimmed
                .parse()
                .map_err(|_| "value must be a valid IPv4 or IPv6 address".to_owned())?;
            Ok(canonical_ip(address).to_string())
        }
        TargetType::Cidr => {
            let canonical = canonical_cidr(trimmed).map_err(|_| {
                "value must be a valid IPv4 or IPv6 CIDR (or an IP address)".to_owned()
            })?;
            let prefix = canonical
                .split_once('/')
                .map(|(_, prefix)| prefix)
                .unwrap_or_default();
            if prefix == "0" {
                return Err("value must not use a zero-length prefix".to_owned());
            }
            Ok(canonical)
        }
        TargetType::Port => {
            if !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("value must be an integer between 1 and 65535 for port".to_owned());
            }
            let port: u16 = trimmed
                .parse()
                .map_err(|_| "value must be an integer between 1 and 65535 for port".to_owned())?;
            if port == 0 {
                return Err("value must be an integer between 1 and 65535 for port".to_owned());
            }
            Ok(port.to_string())
        }
        TargetType::Domain => normalize_domain(trimmed),
    }
}

/// Normalize a domain: trim, lower-case, drop one trailing dot and validate
/// labels (`[a-z0-9-]`, 1-63 chars, no leading/trailing hyphen). A single
/// label is allowed so internal hostnames work.
pub fn normalize_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("value must not be an empty domain".to_owned());
    }
    if trimmed.contains('*') {
        return Err("domain wildcards are not supported".to_owned());
    }
    let lowered = trimmed.to_ascii_lowercase();
    let normalized = lowered.strip_suffix('.').unwrap_or(&lowered);
    if normalized.is_empty() {
        return Err("value must not be an empty domain".to_owned());
    }
    if normalized.starts_with('.') {
        return Err("domain must not start with a dot".to_owned());
    }
    if normalized.chars().count() > 253 {
        return Err("domain must be at most 253 characters".to_owned());
    }
    for label in normalized.split('.') {
        if label.is_empty() {
            return Err("domain must not contain empty labels".to_owned());
        }
        if label.chars().count() > 63 {
            return Err("domain labels must be at most 63 characters".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err("domain must contain only ASCII letters, digits and hyphens".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain labels must not start or end with a hyphen".to_owned());
        }
    }
    Ok(normalized.to_owned())
}

/// Default display name for a target whose name was omitted: the canonical
/// value truncated character-safely to [`MAX_NAME_CHARS`] (valid long domains
/// can exceed 128 characters).
#[must_use]
pub fn default_name_from_value(value: &str) -> String {
    value.chars().take(MAX_NAME_CHARS).collect()
}

/// Normalize a target name (trimmed, 1-128 characters, no ASCII control
/// characters).
pub fn normalize_name(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("name must not contain ASCII control characters".to_owned());
    }
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_NAME_CHARS {
        return Err(format!("name must be 1 to {MAX_NAME_CHARS} characters"));
    }
    Ok(trimmed.to_owned())
}

/// Validate a note (at most 500 characters; newlines and tabs are allowed,
/// NUL is rejected).
pub fn normalize_note(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("note must not contain NUL characters".to_owned());
    }
    if raw.chars().count() > MAX_NOTE_CHARS {
        return Err(format!("note must be at most {MAX_NOTE_CHARS} characters"));
    }
    Ok(raw.to_owned())
}

/// Normalize tags: reject `;` (the CSV separator) and ASCII control
/// characters, trim, drop empty, deduplicate preserving order, bound the
/// count and each tag's length.
pub fn normalize_tags(raw: &[String]) -> Result<Vec<String>, String> {
    let mut tags: Vec<String> = Vec::new();
    for item in raw {
        if item.contains(';') || item.bytes().any(|byte| byte.is_ascii_control()) {
            return Err("tags must not contain ';' or ASCII control characters".to_owned());
        }
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().count() > MAX_TAG_CHARS {
            return Err(format!(
                "each tag must be at most {MAX_TAG_CHARS} characters"
            ));
        }
        if !tags.iter().any(|tag| tag == trimmed) {
            tags.push(trimmed.to_owned());
            if tags.len() > MAX_TAGS {
                return Err(format!("at most {MAX_TAGS} tags are allowed"));
            }
        }
    }
    Ok(tags)
}

/// Parse a priority, defaulting blank/absent input to `normal`.
pub fn normalize_priority(raw: Option<&str>) -> Result<Priority, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => Priority::parse(value),
        None => Ok(Priority::Normal),
    }
}

/// Normalize a group name (trimmed, 1-64 characters).
pub fn normalize_group_name(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("group name must not contain ASCII control characters".to_owned());
    }
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_GROUP_NAME_CHARS {
        return Err(format!(
            "group name must be 1 to {MAX_GROUP_NAME_CHARS} characters"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Normalize a group description (trimmed, at most 200 characters; newlines
/// and tabs are allowed, NUL is rejected).
pub fn normalize_group_description(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("description must not contain NUL characters".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_GROUP_DESCRIPTION_CHARS {
        return Err(format!(
            "description must be at most {MAX_GROUP_DESCRIPTION_CHARS} characters"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Escape `%`, `_` and `\` for a SQLite `LIKE ... ESCAPE '\'` pattern.
#[must_use]
pub fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            other => out.push(other),
        }
    }
    out
}

/// Export/import format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    /// RFC 4180 CSV with the export header.
    Csv,
    /// JSON array or export object.
    Json,
}

impl ImportFormat {
    /// Parse `csv` or `json` case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(ImportFormat::Csv),
            "json" => Some(ImportFormat::Json),
            _ => None,
        }
    }

    /// Stable API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ImportFormat::Csv => "csv",
            ImportFormat::Json => "json",
        }
    }
}

/// One target in the JSON export document and in the CSV rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct WatchExportTarget {
    /// Target kind.
    #[schema(example = "ip")]
    pub target_type: String,
    /// Canonical value.
    #[schema(example = "192.0.2.10")]
    pub value: String,
    /// Display name.
    pub name: String,
    /// Operator note.
    pub note: String,
    /// Group name, or `null` when the target is ungrouped.
    pub group: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// `low`, `normal`, `high` or `critical`.
    pub priority: String,
    /// Whether the target is enabled.
    pub enabled: bool,
}

/// JSON export envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct WatchExportFile {
    /// Export format version, currently `1`.
    pub version: u32,
    /// Export time, RFC 3339 UTC.
    pub exported_at: String,
    /// Exported targets.
    pub targets: Vec<WatchExportTarget>,
}

/// Render targets as RFC 4180 CSV with CRLF line endings and the fixed header
/// `target_type,value,name,note,group,tags,priority,enabled`.
#[must_use]
pub fn write_csv(targets: &[WatchExportTarget]) -> String {
    let mut out = String::from("target_type,value,name,note,group,tags,priority,enabled\r\n");
    for target in targets {
        let tags = target.tags.join(";");
        let group = target.group.as_deref().unwrap_or("");
        let enabled = if target.enabled { "true" } else { "false" };
        let fields = [
            target.target_type.as_str(),
            target.value.as_str(),
            target.name.as_str(),
            target.note.as_str(),
            group,
            tags.as_str(),
            target.priority.as_str(),
            enabled,
        ];
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&csv_field(field));
        }
        out.push_str("\r\n");
    }
    out
}

fn csv_field(raw: &str) -> String {
    if raw.chars().any(|ch| matches!(ch, ',' | '"' | '\r' | '\n')) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_owned()
    }
}

/// One per-row validation problem or skip reported by the import endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ImportIssue {
    /// Data row number: CSV rows start at 2 (after the header), JSON at 1.
    pub row: u64,
    /// Field that caused the issue.
    pub field: String,
    /// Stable issue code such as `invalid_value` or `duplicate_existing`.
    pub code: String,
    /// English explanation.
    pub message: String,
    /// Offending value, when one applies.
    pub value: String,
}

/// One validated target ready to be inserted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportTarget {
    /// Source data row number (kept for late unique-conflict issues).
    pub row: u64,
    /// Target kind.
    pub target_type: String,
    /// Canonical value.
    pub value: String,
    /// Display name.
    pub name: String,
    /// Note.
    pub note: String,
    /// Resolved group id.
    pub group_id: Option<String>,
    /// Normalized tags.
    pub tags: Vec<String>,
    /// Priority.
    pub priority: String,
    /// Enabled flag.
    pub enabled: bool,
}

/// Result of planning one import payload.
#[derive(Debug, Clone)]
pub struct ImportOutcome {
    /// Number of data rows parsed.
    pub total_rows: u64,
    /// Rows that passed validation, deduplication and capacity checks.
    pub created: u64,
    /// Rows skipped as duplicates of existing targets or earlier rows.
    pub skipped: u64,
    /// Rows that failed validation, group lookup or the total limit.
    pub failed: u64,
    /// Issues in row order (failed rows and skipped duplicates).
    pub issues: Vec<ImportIssue>,
    /// Valid targets to insert when the import is not a dry run.
    pub targets: Vec<ImportTarget>,
}

#[derive(Debug, Clone)]
struct RawImportTarget {
    target_type: String,
    value: String,
    name: String,
    note: String,
    group: String,
    tags: Vec<String>,
    priority: String,
    enabled: Result<bool, String>,
}

#[derive(Debug, Clone)]
struct ParsedImportRow {
    row: u64,
    result: Result<RawImportTarget, ImportIssue>,
}

fn issue(
    row: u64,
    field: &str,
    code: &str,
    message: impl Into<String>,
    value: impl Into<String>,
) -> ImportIssue {
    ImportIssue {
        row,
        field: field.to_owned(),
        code: code.to_owned(),
        message: message.into(),
        value: value.into(),
    }
}

/// Validate, deduplicate and capacity-check every row of an import payload.
///
/// `existing_keys` is the set of stored `(target_type, value)` pairs, `groups`
/// maps lowercased existing group names to their ids, and `existing_total` is
/// the current number of stored targets. Top-level parse failures (invalid
/// JSON, missing CSV header, too many rows, empty content) return `Err`; row
/// problems are reported in [`ImportOutcome::issues`].
pub fn process_import(
    format: ImportFormat,
    content: &str,
    existing_keys: &HashSet<(String, String)>,
    groups: &HashMap<String, String>,
    existing_total: usize,
) -> Result<ImportOutcome, String> {
    let parsed = match format {
        ImportFormat::Csv => parse_csv_rows(content)?,
        ImportFormat::Json => parse_json_rows(content)?,
    };
    let total_rows = parsed.len() as u64;
    let mut issues = Vec::new();
    let mut targets = Vec::new();
    let mut skipped = 0_u64;
    let mut failed = 0_u64;
    let mut seen_in_file: HashSet<(String, String)> = HashSet::new();
    for row in parsed {
        let row_number = row.row;
        let raw = match row.result {
            Ok(raw) => raw,
            Err(problem) => {
                failed += 1;
                issues.push(problem);
                continue;
            }
        };
        let (target, key) = match validate_raw_row(row_number, raw, groups) {
            Ok(valid) => valid,
            Err(problem) => {
                failed += 1;
                issues.push(problem);
                continue;
            }
        };
        if existing_keys.contains(&key) {
            skipped += 1;
            issues.push(issue(
                row_number,
                "value",
                "duplicate_existing",
                format!(
                    "target {} {:?} already exists",
                    target.target_type, target.value
                ),
                target.value.clone(),
            ));
            continue;
        }
        if !seen_in_file.insert(key) {
            skipped += 1;
            issues.push(issue(
                row_number,
                "value",
                "duplicate_in_file",
                "duplicate target in the same import file",
                target.value.clone(),
            ));
            continue;
        }
        if existing_total + targets.len() >= MAX_TARGETS {
            failed += 1;
            issues.push(issue(
                row_number,
                "value",
                "limit_exceeded",
                format!("watchlist target limit of {MAX_TARGETS} reached"),
                target.value.clone(),
            ));
            continue;
        }
        targets.push(target);
    }
    let created = targets.len() as u64;
    Ok(ImportOutcome {
        total_rows,
        created,
        skipped,
        failed,
        issues,
        targets,
    })
}

fn validate_raw_row(
    row: u64,
    raw: RawImportTarget,
    groups: &HashMap<String, String>,
) -> Result<(ImportTarget, (String, String)), ImportIssue> {
    let target_type = TargetType::parse(&raw.target_type).map_err(|message| {
        issue(
            row,
            "target_type",
            "invalid_type",
            message,
            raw.target_type.clone(),
        )
    })?;
    let value = normalize_target_value(target_type, &raw.value)
        .map_err(|message| issue(row, "value", "invalid_value", message, raw.value.clone()))?;
    let name = if raw.name.trim().is_empty() {
        default_name_from_value(&value)
    } else {
        normalize_name(&raw.name)
            .map_err(|message| issue(row, "name", "invalid_name", message, raw.name.clone()))?
    };
    let note = normalize_note(&raw.note)
        .map_err(|message| issue(row, "note", "invalid_note", message, raw.note.clone()))?;
    let group_raw = raw.group.trim();
    let group_id = if group_raw.is_empty() {
        None
    } else {
        match groups.get(&group_raw.to_ascii_lowercase()) {
            Some(id) => Some(id.clone()),
            None => {
                return Err(issue(
                    row,
                    "group",
                    "group_not_found",
                    format!("group {group_raw:?} was not found"),
                    raw.group.clone(),
                ));
            }
        }
    };
    let tags = normalize_tags(&raw.tags)
        .map_err(|message| issue(row, "tags", "invalid_tags", message, raw.tags.join(";")))?;
    let priority = normalize_priority(Some(&raw.priority))
        .map_err(|message| {
            issue(
                row,
                "priority",
                "invalid_priority",
                message,
                raw.priority.clone(),
            )
        })?
        .as_str()
        .to_owned();
    let enabled = raw.enabled.map_err(|bad| {
        issue(
            row,
            "enabled",
            "invalid_enabled",
            "enabled must be true or false",
            bad,
        )
    })?;
    let key = (target_type.as_str().to_owned(), value.clone());
    Ok((
        ImportTarget {
            row,
            target_type: target_type.as_str().to_owned(),
            value,
            name,
            note,
            group_id,
            tags,
            priority,
            enabled,
        },
        key,
    ))
}

fn parse_csv_rows(content: &str) -> Result<Vec<ParsedImportRow>, String> {
    let content = strip_bom(content);
    let records = parse_csv_records(content)?;
    let mut records: Vec<Vec<String>> = records
        .into_iter()
        .filter(|record| !(record.len() == 1 && record[0].trim().is_empty()))
        .collect();
    if records.is_empty() {
        return Err("content must not be empty".to_owned());
    }
    let header = records.remove(0);
    let mut columns: HashMap<String, usize> = HashMap::new();
    for (index, name) in header.iter().enumerate() {
        columns
            .entry(name.trim().to_ascii_lowercase())
            .or_insert(index);
    }
    if !columns.contains_key("target_type") || !columns.contains_key("value") {
        return Err("CSV header must include target_type and value columns".to_owned());
    }
    if records.len() > MAX_IMPORT_ROWS {
        return Err(format!(
            "import must contain at most {MAX_IMPORT_ROWS} rows"
        ));
    }
    let field = |record: &[String], column: &str| -> String {
        columns
            .get(column)
            .and_then(|index| record.get(*index))
            .cloned()
            .unwrap_or_default()
    };
    let mut rows = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let row = index as u64 + 2;
        let enabled_raw = field(record, "enabled");
        let enabled = match enabled_raw.trim() {
            "" => Ok(true),
            value if value.eq_ignore_ascii_case("true") => Ok(true),
            value if value.eq_ignore_ascii_case("false") => Ok(false),
            value => Err(value.to_owned()),
        };
        let raw = RawImportTarget {
            target_type: field(record, "target_type"),
            value: field(record, "value"),
            name: field(record, "name"),
            note: field(record, "note"),
            group: field(record, "group"),
            tags: field(record, "tags")
                .split(';')
                .map(str::to_owned)
                .collect(),
            priority: field(record, "priority"),
            enabled,
        };
        rows.push(ParsedImportRow {
            row,
            result: Ok(raw),
        });
    }
    Ok(rows)
}

fn parse_csv_records(input: &str) -> Result<Vec<Vec<String>>, String> {
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if field.is_empty() && !field_started => {
                in_quotes = true;
                field_started = true;
            }
            '"' => {
                field.push('"');
                field_started = true;
            }
            ',' => {
                record.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                field_started = false;
                records.push(std::mem::take(&mut record));
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                field_started = false;
                records.push(std::mem::take(&mut record));
            }
            other => {
                field.push(other);
                field_started = true;
            }
        }
    }
    if in_quotes {
        return Err("content is not valid CSV: unterminated quoted field".to_owned());
    }
    if field_started || !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}

fn parse_json_rows(content: &str) -> Result<Vec<ParsedImportRow>, String> {
    let content = strip_bom(content);
    let parsed: serde_json::Value =
        serde_json::from_str(content).map_err(|err| format!("content is not valid JSON: {err}"))?;
    let items = match parsed {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(mut map) => match map.remove("targets") {
            Some(serde_json::Value::Array(items)) => items,
            _ => {
                return Err(
                    "JSON import must be an array or an object with a targets array".to_owned(),
                );
            }
        },
        _ => {
            return Err(
                "JSON import must be an array or an object with a targets array".to_owned(),
            );
        }
    };
    if items.len() > MAX_IMPORT_ROWS {
        return Err(format!(
            "import must contain at most {MAX_IMPORT_ROWS} rows"
        ));
    }
    let mut rows = Vec::with_capacity(items.len());
    for (index, item) in items.into_iter().enumerate() {
        let row = index as u64 + 1;
        rows.push(ParsedImportRow {
            row,
            result: parse_json_row(row, item),
        });
    }
    Ok(rows)
}

fn json_issue_value(value: Option<&serde_json::Value>) -> String {
    match value {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

fn parse_json_row(row: u64, item: serde_json::Value) -> Result<RawImportTarget, ImportIssue> {
    let map = match item {
        serde_json::Value::Object(map) => map,
        other => {
            return Err(issue(
                row,
                "row",
                "invalid_value",
                "each JSON target must be an object",
                other.to_string(),
            ));
        }
    };
    let target_type = match map.get("target_type") {
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "target_type",
                "invalid_type",
                "target_type must be a string",
                json_issue_value(other),
            ));
        }
    };
    let value = match map.get("value") {
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "value",
                "invalid_value",
                "value must be a string",
                json_issue_value(other),
            ));
        }
    };
    let name = match map.get("name") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "name",
                "invalid_name",
                "name must be a string",
                json_issue_value(other),
            ));
        }
    };
    let note = match map.get("note") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "note",
                "invalid_note",
                "note must be a string",
                json_issue_value(other),
            ));
        }
    };
    let group = match map.get("group") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "group",
                "invalid_group",
                "group must be a string or null",
                json_issue_value(other),
            ));
        }
    };
    let tags = match map.get("tags") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut tags = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(text) => tags.push(text.clone()),
                    other => {
                        return Err(issue(
                            row,
                            "tags",
                            "invalid_tags",
                            "tags must be an array of strings",
                            other.to_string(),
                        ));
                    }
                }
            }
            tags
        }
        other => {
            return Err(issue(
                row,
                "tags",
                "invalid_tags",
                "tags must be an array of strings",
                json_issue_value(other),
            ));
        }
    };
    let priority = match map.get("priority") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        other => {
            return Err(issue(
                row,
                "priority",
                "invalid_priority",
                "priority must be a string",
                json_issue_value(other),
            ));
        }
    };
    let enabled = match map.get("enabled") {
        None | Some(serde_json::Value::Null) => Ok(true),
        Some(serde_json::Value::Bool(flag)) => Ok(*flag),
        other => {
            return Err(issue(
                row,
                "enabled",
                "invalid_enabled",
                "enabled must be a boolean",
                json_issue_value(other),
            ));
        }
    };
    Ok(RawImportTarget {
        target_type,
        value,
        name,
        note,
        group,
        tags,
        priority,
        enabled,
    })
}

fn strip_bom(content: &str) -> &str {
    content.strip_prefix('\u{feff}').unwrap_or(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_keys() -> HashSet<(String, String)> {
        HashSet::new()
    }

    fn no_groups() -> HashMap<String, String> {
        HashMap::new()
    }

    #[test]
    fn target_values_are_normalized_and_invalid_ones_rejected() {
        assert_eq!(
            normalize_target_value(TargetType::Ip, " ::ffff:10.0.0.1 ").unwrap(),
            "10.0.0.1"
        );
        assert_eq!(
            normalize_target_value(TargetType::Ip, "2001:0DB8::0001").unwrap(),
            "2001:db8::1"
        );
        assert!(normalize_target_value(TargetType::Ip, "10.0.0.0/8").is_err());

        assert_eq!(
            normalize_target_value(TargetType::Cidr, "10.1.2.3/16").unwrap(),
            "10.1.0.0/16"
        );
        assert_eq!(
            normalize_target_value(TargetType::Cidr, "::ffff:192.0.2.0/120").unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(
            normalize_target_value(TargetType::Cidr, "2001:db8::/32").unwrap(),
            "2001:db8::/32"
        );
        for bad in ["0.0.0.0/0", "::/0", "10.0.0.0/33", "nonsense", ""] {
            assert!(
                normalize_target_value(TargetType::Cidr, bad).is_err(),
                "{bad}"
            );
        }

        assert_eq!(
            normalize_target_value(TargetType::Port, " 0080 ").unwrap(),
            "80"
        );
        assert_eq!(
            normalize_target_value(TargetType::Port, "65535").unwrap(),
            "65535"
        );
        for bad in ["0", "-1", "65536", "http", ""] {
            assert!(
                normalize_target_value(TargetType::Port, bad).is_err(),
                "{bad}"
            );
        }

        assert_eq!(
            normalize_target_value(TargetType::Domain, " Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_target_value(TargetType::Domain, "intranet-host").unwrap(),
            "intranet-host"
        );
        assert_eq!(
            normalize_target_value(TargetType::Domain, "a-b.example.com").unwrap(),
            "a-b.example.com"
        );
        let long_label = format!("{}.com", "a".repeat(64));
        let long_domain = format!("{}.com", "a".repeat(250));
        for bad in [
            "",
            "*",
            "*.example.com",
            ".example.com",
            "example.com..",
            "bad/example.com",
            "a b.example.com",
            "bad_domain.example.com",
            "-bad.example.com",
            "bad-.example.com",
            long_label.as_str(),
            long_domain.as_str(),
        ] {
            assert!(
                normalize_target_value(TargetType::Domain, bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn names_notes_tags_priorities_and_groups_validate() {
        assert_eq!(normalize_name("  网关  ").unwrap(), "网关");
        assert!(normalize_name(" ").is_err());
        assert!(normalize_name(&"名".repeat(129)).is_err());
        for bad in [
            "line\nbreak",
            "tab\there",
            "carriage\rreturn",
            "nul\0byte",
            "del\x7fbyte",
        ] {
            assert!(normalize_name(bad).is_err(), "{bad:?}");
        }
        let long_value = format!("{}.com", "a".repeat(200));
        let default = default_name_from_value(&long_value);
        assert_eq!(default.chars().count(), MAX_NAME_CHARS);
        assert_eq!(
            default,
            long_value.chars().take(MAX_NAME_CHARS).collect::<String>()
        );
        let multibyte = "é".repeat(200);
        let default_mb = default_name_from_value(&multibyte);
        assert_eq!(default_mb.chars().count(), MAX_NAME_CHARS);
        assert_eq!(default_mb, "é".repeat(MAX_NAME_CHARS));

        assert!(normalize_note(&"n".repeat(500)).is_ok());
        assert!(normalize_note(&"n".repeat(501)).is_err());
        assert!(normalize_note("line1\nline2\ttab").is_ok());
        assert!(normalize_note("bad\0note").is_err());
        assert!(normalize_name("ok").is_ok());

        let tags = normalize_tags(&[
            " a ".to_owned(),
            "".to_owned(),
            "b".to_owned(),
            "a".to_owned(),
            "  ".to_owned(),
        ])
        .unwrap();
        assert_eq!(tags, vec!["a", "b"]);
        let many_distinct: Vec<String> = (0..11).map(|index| format!("t{index}")).collect();
        assert!(normalize_tags(&many_distinct).is_err());
        assert!(normalize_tags(&vec!["a".to_owned(); 11]).is_ok());
        assert!(normalize_tags(&["x".repeat(33)]).is_err());
        for bad in ["a;b", "a\tb", "a\nb", "a\0b", "a\x7fb"] {
            assert!(
                normalize_tags(&[bad.to_owned()]).is_err(),
                "tag {bad:?} must be rejected"
            );
        }
        assert_eq!(
            normalize_tags(&[
                " comma, tag ".to_owned(),
                "say \"hi\"".to_owned(),
                "with space".to_owned()
            ])
            .unwrap(),
            vec!["comma, tag", "say \"hi\"", "with space"]
        );

        assert_eq!(normalize_priority(None).unwrap(), Priority::Normal);
        assert_eq!(normalize_priority(Some("")).unwrap(), Priority::Normal);
        assert_eq!(normalize_priority(Some(" HIGH ")).unwrap(), Priority::High);
        assert!(normalize_priority(Some("urgent")).is_err());

        assert_eq!(normalize_group_name(" 核心 ").unwrap(), "核心");
        assert!(normalize_group_name(" ").is_err());
        assert!(normalize_group_name("bad\nname").is_err());
        assert!(normalize_group_name("bad\x7fname").is_err());
        assert!(normalize_group_name(&"g".repeat(65)).is_err());
        assert!(normalize_group_description(&"d".repeat(200)).is_ok());
        assert!(normalize_group_description(&"d".repeat(201)).is_err());
        assert!(normalize_group_description("bad\0desc").is_err());
        assert_eq!(
            normalize_group_description(" line1\nline2\ttab ").unwrap(),
            "line1\nline2\ttab"
        );

        assert_eq!(escape_like("50%_a\\b"), "50\\%\\_a\\\\b");
    }

    #[test]
    fn csv_writer_quotes_and_uses_crlf() {
        let targets = vec![
            WatchExportTarget {
                target_type: "ip".to_owned(),
                value: "10.0.0.1".to_owned(),
                name: "gw".to_owned(),
                note: "line1\nline2".to_owned(),
                group: Some("核心".to_owned()),
                tags: vec!["a".to_owned(), "b,c".to_owned()],
                priority: "high".to_owned(),
                enabled: true,
            },
            WatchExportTarget {
                target_type: "domain".to_owned(),
                value: "example.com".to_owned(),
                name: "say \"hi\"".to_owned(),
                note: String::new(),
                group: None,
                tags: Vec::new(),
                priority: "normal".to_owned(),
                enabled: false,
            },
        ];
        let csv = write_csv(&targets);
        assert!(csv.starts_with("target_type,value,name,note,group,tags,priority,enabled\r\n"));
        assert!(csv.ends_with("\r\n"));
        assert!(csv.contains("\"line1\nline2\""));
        assert!(csv.contains("\"say \"\"hi\"\"\""));
        assert!(csv.contains("\"a;b,c\""));
        assert!(csv.contains(",high,true\r\n"));
        assert!(csv.contains(",false\r\n"));
    }

    #[test]
    fn csv_parser_handles_quotes_commas_newlines_crlf_and_bom() {
        let content = "\u{feff} VALUE , target_type , name ,note,group,tags,priority,enabled\r\n\
                       \"1,2\",ip,\"a \"\"quoted\"\" name\",\"line1\r\nline2\",核心,\"x; y\",high,false\n\
                       \r\n\
                       3,port,,,,\n";
        let rows = parse_csv_rows(content).unwrap();
        assert_eq!(rows.len(), 2);
        let first = rows[0].result.as_ref().unwrap();
        assert_eq!(rows[0].row, 2);
        assert_eq!(first.target_type, "ip");
        assert_eq!(first.value, "1,2");
        assert_eq!(first.name, "a \"quoted\" name");
        assert_eq!(first.note, "line1\r\nline2");
        assert_eq!(first.group, "核心");
        assert_eq!(first.tags, vec!["x", " y"]);
        assert_eq!(first.priority, "high");
        assert_eq!(first.enabled, Ok(false));
        let second = rows[1].result.as_ref().unwrap();
        assert_eq!(rows[1].row, 3);
        assert_eq!(second.target_type, "port");
        assert_eq!(second.value, "3");
        assert_eq!(second.enabled, Ok(true));
    }

    #[test]
    fn csv_parser_rejects_bad_input() {
        assert!(parse_csv_rows("").is_err());
        assert!(parse_csv_rows("  \r\n \r\n").is_err());
        assert!(parse_csv_rows("name,value\na,b\n").is_err());
        assert!(parse_csv_rows("target_type,value\n\"unterminated,a\n").is_err());
        let many = format!(
            "target_type,value\n{}",
            "ip,10.0.0.1\n".repeat(MAX_IMPORT_ROWS + 1)
        );
        assert!(parse_csv_rows(&many).is_err());
    }

    #[test]
    fn csv_import_validates_dedups_and_reports_rows() {
        let existing_keys = HashSet::from([("ip".to_owned(), "10.0.0.1".to_owned())]);
        let groups = HashMap::from([("核心".to_owned(), "g-1".to_owned())]);
        let content = "target_type,value,name,note,group,tags,priority,enabled\r\n\
                       ip,10.0.0.1,dup-existing,,,a;b,high,true\n\
                       ip,10.0.0.2,first,,核心,\"x; y\",low,false\n\
                       ip,10.0.0.2,second-dup,,,,,\n\
                       url,nope,bad-type,,,,\n\
                       port,0,bad-port,,,,\n\
                       domain,Example.COM.,,,,,,TRUE\n\
                       ip,10.0.0.3,,,unknown-group,,,\n\
                       ip,10.0.0.4,,,,\"\",bad-priority,maybe\n";
        let outcome =
            process_import(ImportFormat::Csv, content, &existing_keys, &groups, 1).unwrap();
        assert_eq!(outcome.total_rows, 8);
        assert_eq!(outcome.created, 2);
        assert_eq!(outcome.skipped, 2);
        assert_eq!(outcome.failed, 4);
        assert_eq!(outcome.targets.len(), 2);
        assert_eq!(outcome.targets[0].value, "10.0.0.2");
        assert_eq!(outcome.targets[0].group_id.as_deref(), Some("g-1"));
        assert_eq!(outcome.targets[0].tags, vec!["x", "y"]);
        assert!(!outcome.targets[0].enabled);
        assert_eq!(outcome.targets[1].value, "example.com");
        assert_eq!(outcome.targets[1].name, "example.com");
        let codes: Vec<(u64, &str)> = outcome
            .issues
            .iter()
            .map(|issue| (issue.row, issue.code.as_str()))
            .collect();
        assert_eq!(
            codes,
            vec![
                (2, "duplicate_existing"),
                (4, "duplicate_in_file"),
                (5, "invalid_type"),
                (6, "invalid_value"),
                (8, "group_not_found"),
                (9, "invalid_priority"),
            ]
        );
        assert!(outcome.issues.iter().all(|issue| issue.value != "\u{0}"));
    }

    #[test]
    fn json_import_accepts_export_object_and_bare_array() {
        let groups = HashMap::from([("core".to_owned(), "g-core".to_owned())]);
        let object = serde_json::json!({
            "version": 1,
            "exported_at": "2026-12-24T00:00:00Z",
            "targets": [
                { "target_type": "cidr", "value": "10.1.2.3/16", "name": "net", "note": "n",
                  "group": "CORE", "tags": ["a", "a", " "], "priority": "critical", "enabled": false },
                { "target_type": "port", "value": "443" }
            ]
        });
        let outcome = process_import(
            ImportFormat::Json,
            &object.to_string(),
            &no_keys(),
            &groups,
            0,
        )
        .unwrap();
        assert_eq!(outcome.total_rows, 2);
        assert_eq!(outcome.created, 2);
        assert!(outcome.issues.is_empty());
        assert_eq!(outcome.targets[0].value, "10.1.0.0/16");
        assert_eq!(outcome.targets[0].tags, vec!["a"]);
        assert_eq!(outcome.targets[0].priority, "critical");
        assert!(!outcome.targets[0].enabled);
        assert_eq!(outcome.targets[0].group_id.as_deref(), Some("g-core"));
        assert_eq!(outcome.targets[1].name, "443");
        assert_eq!(outcome.targets[1].priority, "normal");
        assert!(outcome.targets[1].enabled);

        let array = serde_json::json!([
            { "target_type": "domain", "value": "Example.com" },
            { "target_type": "ip" },
            { "target_type": "ip", "value": 42 },
            "not-an-object"
        ]);
        let outcome = process_import(
            ImportFormat::Json,
            &array.to_string(),
            &no_keys(),
            &no_groups(),
            0,
        )
        .unwrap();
        assert_eq!(outcome.total_rows, 4);
        assert_eq!(outcome.created, 1);
        assert_eq!(outcome.failed, 3);
        let summary: Vec<(u64, &str, &str)> = outcome
            .issues
            .iter()
            .map(|issue| (issue.row, issue.field.as_str(), issue.code.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (2, "value", "invalid_value"),
                (3, "value", "invalid_value"),
                (4, "row", "invalid_value"),
            ]
        );
    }

    #[test]
    fn json_import_reports_type_errors_and_limit() {
        let rows = serde_json::json!([
            { "target_type": "ip", "value": "10.0.0.1", "tags": "a" },
            { "target_type": "ip", "value": "10.0.0.2", "priority": 1 },
            { "target_type": "ip", "value": "10.0.0.3", "enabled": "yes" },
            { "target_type": "ip", "value": "10.0.0.4", "name": 5 },
            { "target_type": "ip", "value": "10.0.0.5", "note": 5 },
            { "target_type": "ip", "value": "10.0.0.6", "group": 5 }
        ]);
        let outcome = process_import(
            ImportFormat::Json,
            &rows.to_string(),
            &no_keys(),
            &no_groups(),
            0,
        )
        .unwrap();
        assert_eq!(outcome.created, 0);
        assert_eq!(outcome.failed, 6);
        let codes: Vec<&str> = outcome.issues.iter().map(|i| i.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "invalid_tags",
                "invalid_priority",
                "invalid_enabled",
                "invalid_name",
                "invalid_note",
                "invalid_group"
            ]
        );

        assert!(
            process_import(ImportFormat::Json, "{not json", &no_keys(), &no_groups(), 0).is_err()
        );
        assert!(
            process_import(
                ImportFormat::Json,
                "{\"targets\": 3}",
                &no_keys(),
                &no_groups(),
                0
            )
            .is_err()
        );

        let rows = serde_json::json!([
            { "target_type": "ip", "value": "10.0.0.1" },
            { "target_type": "ip", "value": "10.0.0.2" },
            { "target_type": "ip", "value": "10.0.0.3" }
        ]);
        let outcome = process_import(
            ImportFormat::Json,
            &rows.to_string(),
            &no_keys(),
            &no_groups(),
            MAX_TARGETS - 1,
        )
        .unwrap();
        assert_eq!(outcome.created, 1);
        assert_eq!(outcome.failed, 2);
        assert_eq!(outcome.issues[0].code, "limit_exceeded");
        assert_eq!(outcome.issues[1].code, "limit_exceeded");
    }

    #[test]
    fn csv_roundtrip_preserves_commas_quotes_and_allows_multiline_notes() {
        let targets = vec![WatchExportTarget {
            target_type: "ip".to_owned(),
            value: "10.0.0.1".to_owned(),
            name: "say \"hi\", gw".to_owned(),
            note: "line1\nline2, \"quoted\"\tcol".to_owned(),
            group: None,
            tags: vec![
                "comma, tag".to_owned(),
                "say \"hi\"".to_owned(),
                "with space".to_owned(),
            ],
            priority: "high".to_owned(),
            enabled: true,
        }];
        let csv = write_csv(&targets);
        let outcome = process_import(ImportFormat::Csv, &csv, &no_keys(), &no_groups(), 0).unwrap();
        assert_eq!(outcome.created, 1, "{:?}", outcome.issues);
        let target = &outcome.targets[0];
        assert_eq!(target.name, "say \"hi\", gw");
        assert_eq!(target.note, "line1\nline2, \"quoted\"\tcol");
        assert_eq!(target.tags, vec!["comma, tag", "say \"hi\"", "with space"]);
    }

    #[test]
    fn import_default_name_truncates_long_domain_and_rejects_semicolon_tags() {
        let domain = format!(
            "{}.{}.{}.com",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(20)
        );
        assert!(domain.chars().count() > MAX_NAME_CHARS);
        let rows = serde_json::json!([
            { "target_type": "domain", "value": domain },
            { "target_type": "ip", "value": "10.0.0.1", "tags": ["a;b"] }
        ]);
        let outcome = process_import(
            ImportFormat::Json,
            &rows.to_string(),
            &no_keys(),
            &no_groups(),
            0,
        )
        .unwrap();
        assert_eq!(outcome.created, 1);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.targets[0].name.chars().count(), MAX_NAME_CHARS);
        assert_eq!(
            outcome.targets[0].name,
            domain.chars().take(MAX_NAME_CHARS).collect::<String>()
        );
        assert_eq!(outcome.issues[0].code, "invalid_tags");
    }
}
