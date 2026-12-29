//! Line and reader parsing for [`Event`].

use std::io::BufRead;
use std::net::IpAddr;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::ParseError;
use crate::model::{
    Alert, AlertEvent, Anomaly, AnomalyEvent, Common, Dns, DnsEvent, Event, Flow, FlowEvent, Http,
    HttpEvent, StatsEvent, Tls, TlsEvent, UnknownEvent,
};
use crate::time;

impl Event {
    /// Parse one EVE JSON line.
    ///
    /// `line` is expected without its newline terminator; the string is kept
    /// verbatim as [`Event::raw`]. Unknown `event_type` values become
    /// [`Event::Unknown`], unknown fields are ignored, and absent optional
    /// fields become `None` or empty collections. Broken JSON, a missing
    /// `event_type`, or a missing/invalid `timestamp` return
    /// [`ParseError`].
    pub fn parse_line(line: &str) -> Result<Self, ParseError> {
        parse_line_at(1, line)
    }

    /// Parse every non-empty line of `reader` as an EVE record.
    ///
    /// Empty and whitespace-only lines are skipped. Malformed lines yield
    /// `Err` and iteration continues with the next line, so a replay can
    /// report bad records and keep going. A read error ends iteration after
    /// yielding it once: the reader may be unable to recover, and retrying
    /// would report the same failure indefinitely. Line numbers are 1-based
    /// and count skipped blank lines.
    pub fn iter_reader<R: BufRead>(reader: R) -> EventReader<R> {
        EventReader {
            reader,
            line_no: 0,
            buffer: String::new(),
            failed: false,
        }
    }
}

/// Iterator over the events of a [`BufRead`], returned by
/// [`Event::iter_reader`].
///
/// Each item is one line's result. See [`Event::iter_reader`] for the
/// line-numbering and error rules.
#[derive(Debug)]
pub struct EventReader<R> {
    reader: R,
    line_no: u64,
    buffer: String,
    /// Set after an I/O error. A broken reader cannot recover, and retrying
    /// would report the same failure forever, so iteration ends after one
    /// error.
    failed: bool,
}

impl<R: BufRead> Iterator for EventReader<R> {
    type Item = Result<Event, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            self.buffer.clear();
            match self.reader.read_line(&mut self.buffer) {
                Ok(0) => return None,
                Ok(_) => {
                    self.line_no += 1;
                    // Strip only the terminator; everything else is raw.
                    let line = self.buffer.trim_end_matches(['\n', '\r']);
                    if line.trim().is_empty() {
                        continue;
                    }
                    return Some(parse_line_at(self.line_no, line));
                }
                Err(source) => {
                    self.line_no += 1;
                    self.failed = true;
                    return Some(Err(ParseError::Io {
                        line_no: self.line_no,
                        source,
                    }));
                }
            }
        }
    }
}

pub(crate) fn parse_line_at(line_no: u64, raw: &str) -> Result<Event, ParseError> {
    let value: Value =
        serde_json::from_str(raw).map_err(|source| ParseError::Json { line_no, source })?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid(line_no, "event", "root value is not a JSON object"))?;

    let timestamp = match object.get("timestamp") {
        Some(Value::String(text)) => {
            time::parse(text).ok_or_else(|| ParseError::InvalidTimestamp {
                line_no,
                value: text.clone(),
            })?
        }
        Some(other) => return Err(invalid(line_no, "timestamp", other.to_string())),
        None => return Err(ParseError::MissingTimestamp { line_no }),
    };

    let event_type = match object.get("event_type") {
        Some(Value::String(text)) => text.clone(),
        Some(other) => return Err(invalid(line_no, "event_type", other.to_string())),
        None => return Err(ParseError::MissingEventType { line_no }),
    };

    let common = Common {
        timestamp,
        flow_id: u64_field(object, "flow_id"),
        community_id: string_field(object, "community_id"),
        src_ip: ip_field(object, "src_ip", line_no)?,
        dest_ip: ip_field(object, "dest_ip", line_no)?,
        src_port: port_field(object, "src_port"),
        dest_port: port_field(object, "dest_port"),
        proto: string_field(object, "proto"),
        app_proto: string_field(object, "app_proto"),
        in_iface: string_field(object, "in_iface"),
        host: string_field(object, "host"),
        raw: raw.to_owned(),
    };

    let event = match event_type.as_str() {
        "alert" => Event::Alert(Box::new(AlertEvent {
            alert: required_nested::<Alert>(object, "alert", line_no)?,
            flow: nested::<Flow>(object, "flow", line_no)?,
            payload: string_field(object, "payload"),
            payload_printable: string_field(object, "payload_printable"),
            payload_length: u64_field(object, "payload_length"),
            direction: string_field(object, "direction"),
            common,
        })),
        "flow" => Event::Flow(Box::new(FlowEvent {
            flow: required_nested::<Flow>(object, "flow", line_no)?,
            common,
        })),
        "dns" => Event::Dns(Box::new(DnsEvent {
            dns: required_nested::<Dns>(object, "dns", line_no)?,
            common,
        })),
        "http" => Event::Http(Box::new(HttpEvent {
            http: required_nested::<Http>(object, "http", line_no)?,
            common,
        })),
        "tls" => Event::Tls(Box::new(TlsEvent {
            tls: required_nested::<Tls>(object, "tls", line_no)?,
            common,
        })),
        "anomaly" => Event::Anomaly(Box::new(AnomalyEvent {
            anomaly: required_nested::<Anomaly>(object, "anomaly", line_no)?,
            common,
        })),
        "stats" => {
            let stats = object.get("stats").cloned();
            // Suricata nests uptime in `stats`; older/other builds put it at
            // the top level, so accept either.
            let uptime = u64_field(object, "uptime").or_else(|| {
                stats
                    .as_ref()
                    .and_then(|tree| tree.get("uptime"))
                    .and_then(Value::as_u64)
            });
            Event::Stats(Box::new(StatsEvent {
                uptime,
                stats,
                common,
            }))
        }
        _ => Event::Unknown(Box::new(UnknownEvent {
            event_type: event_type.clone(),
            common,
        })),
    };
    Ok(event)
}

/// A required nested payload object, for example `alert` on an alert event.
fn required_nested<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &'static str,
    line_no: u64,
) -> Result<T, ParseError> {
    nested(object, key, line_no)?
        .ok_or_else(|| invalid(line_no, key, format!("missing `{key}` object")))
}

/// An optional nested payload object.
fn nested<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &'static str,
    line_no: u64,
) -> Result<Option<T>, ParseError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|_| invalid(line_no, key, value.to_string())),
    }
}

fn string_field(object: &Map<String, Value>, key: &str) -> Option<String> {
    object.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn u64_field(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key).and_then(Value::as_u64)
}

/// Ports outside `u16` are ignored rather than failing the line; they carry no
/// usable value for the fixed-width ClickHouse column.
fn port_field(object: &Map<String, Value>, key: &str) -> Option<u16> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
}

/// IP addresses are parsed to distinguish IPv4 from IPv6. A value that is
/// present but cannot be parsed is an error: it is part of the five-tuple and
/// silently dropping it would break flow correlation.
fn ip_field(
    object: &Map<String, Value>,
    key: &'static str,
    line_no: u64,
) -> Result<Option<IpAddr>, ParseError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => text
            .parse::<IpAddr>()
            .map(Some)
            .map_err(|_| invalid(line_no, key, text.clone())),
        Some(other) => Err(invalid(line_no, key, other.to_string())),
    }
}

fn invalid(line_no: u64, field: &'static str, value: impl Into<String>) -> ParseError {
    ParseError::InvalidField {
        line_no,
        field,
        value: value.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, BufReader, Read};

    use super::*;

    /// A reader that fails every `read`, standing in for a device that keeps
    /// returning errors (the case that used to loop forever).
    struct AlwaysFails;

    impl Read for AlwaysFails {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("persistent read failure"))
        }
    }

    #[test]
    fn a_persistent_io_error_ends_iteration() {
        let mut events = Event::iter_reader(BufReader::new(AlwaysFails));

        let first = events.next().expect("the error itself is yielded");
        assert!(
            matches!(first, Err(ParseError::Io { line_no: 1, .. })),
            "expected an I/O error, got {first:?}"
        );
        assert!(
            events.next().is_none(),
            "iteration must stop after an I/O error"
        );
        assert!(events.next().is_none(), "and stay stopped");
    }
}
