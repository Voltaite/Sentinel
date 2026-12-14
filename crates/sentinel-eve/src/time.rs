//! Timestamp handling for EVE's several ISO-8601 shapes.
//!
//! Suricata writes timestamps as `2026-01-12T08:15:30.123456+0000` in its
//! default configuration, but other deployments emit `+00:00`, `Z`, or a
//! naive timestamp without an offset. All of them are accepted; a naive value
//! is interpreted as UTC.

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Deserializer};

/// Parse one EVE timestamp into UTC, accepting the common offset and naive
/// forms. Returns `None` when nothing matches.
pub(crate) fn parse(value: &str) -> Option<DateTime<Utc>> {
    // Offset forms: RFC 3339 first (`+00:00`, `Z`), then Suricata's compact
    // `+0000` offset and the space-separated variant seen in older logs.
    const OFFSET_FORMATS: [&str; 2] = ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"];
    const NAIVE_FORMATS: [&str; 2] = ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"];

    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
        return Some(timestamp.with_timezone(&Utc));
    }
    for format in OFFSET_FORMATS {
        if let Ok(timestamp) = DateTime::parse_from_str(value, format) {
            return Some(timestamp.with_timezone(&Utc));
        }
    }

    // Naive values (TLS `notbefore`/`notafter` are often written this way).
    let naive = value.strip_suffix('Z').unwrap_or(value);
    for format in NAIVE_FORMATS {
        if let Ok(timestamp) = NaiveDateTime::parse_from_str(naive, format) {
            return Some(timestamp.and_utc());
        }
    }
    None
}

/// Deserialize an optional timestamp field, yielding `None` for a missing,
/// null, or unparseable value. EVE timestamp errors must not cost the whole
/// record when the field is informational (flow start/end, certificate
/// validity); the raw line still carries the original text.
pub(crate) fn deserialize_optional<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.as_deref().and_then(parse))
}
