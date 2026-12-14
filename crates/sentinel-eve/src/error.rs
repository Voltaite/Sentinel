//! Errors returned by the EVE parser.

use std::io;

/// A line that could not be turned into an [`crate::Event`].
///
/// Unknown `event_type` values and unknown fields are not errors: they produce
/// [`crate::Event::Unknown`] and silently ignored fields respectively. Only
/// broken JSON, a missing/invalid `timestamp`, a missing `event_type`, or an
/// unusable top-level field (for example an unparseable `src_ip`) fails a
/// line.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The line is not valid JSON.
    #[error("line {line_no}: invalid EVE JSON: {source}")]
    Json {
        /// 1-based line number inside the input; `1` for a single
        /// [`crate::Event::parse_line`] call.
        line_no: u64,
        /// The `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// The line is valid JSON but has no `timestamp` key.
    #[error("line {line_no}: missing `timestamp`")]
    MissingTimestamp {
        /// 1-based line number inside the input.
        line_no: u64,
    },

    /// The `timestamp` key is present but is not a timestamp this parser
    /// understands.
    #[error("line {line_no}: invalid `timestamp` value {value:?}")]
    InvalidTimestamp {
        /// 1-based line number inside the input.
        line_no: u64,
        /// The raw value that failed to parse.
        value: String,
    },

    /// The line is valid JSON but has no `event_type` key.
    #[error("line {line_no}: missing `event_type`")]
    MissingEventType {
        /// 1-based line number inside the input.
        line_no: u64,
    },

    /// A top-level or nested field holds a value the parser cannot use.
    ///
    /// This covers unparseable IP addresses, wrong JSON types for typed
    /// fields, and a missing payload object for a known `event_type` (for
    /// example `"event_type":"alert"` without an `alert` object).
    #[error("line {line_no}: invalid value for `{field}`: {value}")]
    InvalidField {
        /// 1-based line number inside the input.
        line_no: u64,
        /// Name of the offending JSON key.
        field: &'static str,
        /// Short description or JSON rendering of the offending value.
        value: String,
    },

    /// Reading from the caller-provided reader failed.
    #[error("line {line_no}: read error: {source}")]
    Io {
        /// 1-based line number where the read failed.
        line_no: u64,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },
}
