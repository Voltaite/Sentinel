//! Human-readable time formatting for CLI output.
//!
//! Terminal output shows user-facing timestamps as Beijing time
//! (`Asia/Shanghai`, UTC+8) in `YYYY-MM-DD HH:mm:ss` form, without a timezone
//! suffix. Storage, API/JSON payloads, logs and identifiers (rule version
//! directories, default token names, generated file comments) keep UTC.
//!
//! The conversion uses the explicit `chrono_tz` timezone rather than the
//! process `TZ` or the host's local timezone, so the output is stable on every
//! host.

use chrono::{DateTime, Utc};
use chrono_tz::Asia::Shanghai;

/// Format a UTC instant as Beijing time: `YYYY-MM-DD HH:mm:ss`.
#[must_use]
pub fn format_datetime(value: DateTime<Utc>) -> String {
    value
        .with_timezone(&Shanghai)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// Parse an RFC 3339 timestamp and format it as Beijing time.
///
/// Returns `None` when the string is not valid RFC 3339, letting callers keep
/// their previous fallback for unparseable values.
#[must_use]
pub fn try_format_rfc3339(value: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|parsed| format_datetime(parsed.with_timezone(&Utc)))
}

/// Format an RFC 3339 timestamp as Beijing time, returning the original
/// string unchanged when it cannot be parsed.
#[must_use]
pub fn format_rfc3339_or_original(value: &str) -> String {
    try_format_rfc3339(value).unwrap_or_else(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn formats_utc_as_beijing_time_across_the_day_boundary() {
        let instant = Utc.with_ymd_and_hms(2026, 12, 16, 17, 30, 0).unwrap();
        assert_eq!(format_datetime(instant), "2026-12-17 01:30:00");

        let midnight = Utc.with_ymd_and_hms(2026, 12, 16, 16, 0, 0).unwrap();
        assert_eq!(format_datetime(midnight), "2026-12-17 00:00:00");
    }

    #[test]
    fn formats_rfc3339_strings_as_beijing_time() {
        assert_eq!(
            try_format_rfc3339("2026-12-16T17:30:00Z").as_deref(),
            Some("2026-12-17 01:30:00")
        );
        assert_eq!(
            format_rfc3339_or_original("2026-12-16T17:30:00.750Z"),
            "2026-12-17 01:30:00"
        );
        // Non-UTC offsets are converted through the instant, not the wall clock.
        assert_eq!(
            format_rfc3339_or_original("2026-12-16T19:30:00+02:00"),
            "2026-12-17 01:30:00"
        );
        assert_eq!(
            format_rfc3339_or_original("2026-12-16T12:30:00-05:00"),
            "2026-12-17 01:30:00"
        );
    }

    #[test]
    fn unparseable_values_fall_back_to_the_original_string() {
        assert_eq!(try_format_rfc3339("not a timestamp"), None::<String>);
        assert_eq!(
            format_rfc3339_or_original("not a timestamp"),
            "not a timestamp"
        );
        assert_eq!(format_rfc3339_or_original(""), "");
    }
}
