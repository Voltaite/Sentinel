//! Resident EVE consumer.
//!
//! Suricata's `unix_stream` EVE output is a **client**: Suricata connects to a
//! UNIX stream socket that already has a listener and retries until one
//! appears (verified against Suricata 8.0.8: it logs `logopenfile: Error
//! connecting to socket ... (will keep trying)` when the listener is missing).
//! Sentinel therefore binds `suricata.eve_socket` and accepts Suricata's
//! connection, then reads one JSON line per event.
//!
//! The listener is recreated when Suricata disconnects (restart, socket
//! error), so a Suricata restart is transparent. A stale socket file left by a
//! killed Sentinel is detected by trying to connect: a refused connection
//! means nobody listens and the file is removed before binding; a successful
//! connection means another consumer is alive and startup retries instead of
//! stealing the path.
//!
//! Every line is bounded by `ingest.eve_max_line_bytes`: the reader drains an
//! oversized line without buffering it, so a malformed record can neither
//! exhaust memory nor shift the stream into an unrecoverable state. Oversized
//! lines are counted and skipped.
//!
//! Mapped rows go to the bounded channel owned by
//! [`crate::store::clickhouse_writer`]. Alerts apply backpressure (they must
//! not be dropped by this stage); other event kinds are dropped when the queue
//! is full, which is the documented behaviour for flow-heavy traffic.
//!
//! Alert events pass through [`crate::enrich::Enricher`]: `event_type` comes
//! from the current `event_type_map`, and the alert gets its asset, GeoIP and
//! rule metadata values. `stats` records are handled before that point (their
//! counters feed `/sensor`), and every other kind returns an empty enrichment,
//! so only alerts pay for the lookups. Enrichment never drops an event; a
//! missing source only leaves its columns empty. GeoIP lookups without a
//! database, or with an undecodable record, are counted and the totals are
//! logged when the consumer stops; a failed asset or rule load is logged and
//! retried. A background refresh loop re-reads the SQLite tables and the GeoIP
//! directory, so an operator's edit reaches a running sensor without a restart.

use std::path::Path;
use std::sync::Arc;

use sentinel_eve::Event;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, sleep};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::enrich::{self, Enricher};
use crate::ingest::{self, TableRow};
use crate::telemetry::{CaptureCounters, Telemetry};

/// Delay between attempts to bind or rebind the EVE socket.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// How many parse errors are logged at `warn`; the rest go to `debug`.
const REPORTED_PARSE_ERRORS: u64 = 20;

/// Consume EVE JSON until `shutdown` flips or the sender is dropped.
///
/// Returns when the shutdown flag is set; the caller then drops the channel
/// sender so the writer can drain and flush.
pub async fn run(
    config: Arc<Config>,
    sender: mpsc::Sender<TableRow>,
    telemetry: Arc<Telemetry>,
    mut shutdown: watch::Receiver<bool>,
) {
    let enricher = Enricher::load(&config).await;
    let refresher = tokio::spawn(enrich::refresh_loop(
        Arc::clone(&enricher),
        shutdown.clone(),
    ));
    let max_line = usize::try_from(config.ingest.eve_max_line_bytes).unwrap_or(usize::MAX);
    let socket = &config.suricata.eve_socket;
    let mut reported_errors = 0u64;
    let mut events_since_stats = 0u64;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let listener = match bind_eve_socket(socket).await {
            Ok(listener) => listener,
            Err(err) => {
                warn!(
                    target: "sentinel::consumer",
                    "cannot listen on {}: {err}; retrying in {}s",
                    socket.display(),
                    RECONNECT_DELAY.as_secs()
                );
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = sleep(RECONNECT_DELAY) => {}
                }
                continue;
            }
        };

        info!(
            target: "sentinel::consumer",
            "listening for Suricata EVE on {}",
            socket.display()
        );

        // Accept one Suricata connection at a time; unix_stream is a
        // single-client transport.
        let stream = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            result = listener.accept() => result,
        };
        let stream = match stream {
            Ok((stream, _)) => stream,
            Err(err) => {
                warn!(
                    target: "sentinel::consumer",
                    "accept on {} failed: {err}; retrying",
                    socket.display()
                );
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = sleep(RECONNECT_DELAY) => {}
                }
                continue;
            }
        };

        telemetry.set_eve_connected(true);
        info!(
            target: "sentinel::consumer",
            "Suricata connected to the EVE socket {}",
            socket.display()
        );

        let mut reader = BufReader::new(stream);
        loop {
            let line = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                line = read_limited_line(&mut reader, max_line) => line,
            };

            match line {
                Ok(Line::Eof) => {
                    info!(
                        target: "sentinel::consumer",
                        "EVE connection on {} closed; waiting for Suricata to reconnect",
                        socket.display()
                    );
                    break;
                }
                Ok(Line::TooLong) => {
                    telemetry.record_truncated_line();
                    if telemetry.truncated_total() <= REPORTED_PARSE_ERRORS {
                        warn!(
                            target: "sentinel::consumer",
                            "dropped an EVE line longer than {} bytes",
                            config.ingest.eve_max_line_bytes
                        );
                    }
                }
                Err(err) => {
                    warn!(
                        target: "sentinel::consumer",
                        "read from {} failed: {err}; waiting for Suricata to reconnect",
                        socket.display()
                    );
                    break;
                }
                Ok(Line::Data(bytes)) => {
                    let line = String::from_utf8_lossy(&bytes);
                    let line = line.trim_end_matches(['\n', '\r']);
                    let event = match Event::parse_line(line) {
                        Ok(event) => event,
                        Err(err) => {
                            telemetry.record_parse_error();
                            reported_errors += 1;
                            if reported_errors <= REPORTED_PARSE_ERRORS {
                                warn!(target: "sentinel::consumer", "{err}");
                            } else {
                                debug!(target: "sentinel::consumer", "{err}");
                            }
                            continue;
                        }
                    };

                    telemetry.record_event();
                    events_since_stats += 1;

                    if let Event::Stats(stats) = &event {
                        let mut row =
                            ingest::map_stats(stats, &config.sensor.id, chrono::Duration::zero());
                        row.eve_events = events_since_stats;
                        events_since_stats = 0;
                        row.eve_lag_ms = lag_millis(&event);
                        row.insert_queue_depth = queue_depth(&sender);
                        telemetry.record_stats_event();
                        telemetry
                            .record_capture(CaptureCounters {
                                observed_at: chrono::Utc::now(),
                                uptime_seconds: stats.uptime.unwrap_or(0),
                                kernel_packets: row.capture_kernel_packets,
                                kernel_drops: row.capture_kernel_drops,
                                kernel_ifdrops: row.capture_kernel_ifdrops,
                                decode_errors: row.decode_errors,
                                capture_errors: row.stream_errors,
                                eve_events: row.eve_events,
                            })
                            .await;
                        submit(&sender, TableRow::Stats(Box::new(row)), &telemetry).await;
                        continue;
                    }

                    let event_type = enricher.event_type(&event);
                    let enrichment = enricher.enrich(&event);
                    let Some(row) = ingest::map_event_with(
                        &event,
                        &config.sensor.id,
                        event_type,
                        chrono::Duration::zero(),
                        Some(&enrichment),
                    ) else {
                        continue;
                    };
                    match &row {
                        TableRow::Alert(_) => telemetry.record_alert(),
                        TableRow::Flow(_) => telemetry.record_flow(),
                        _ => {}
                    }
                    submit(&sender, row, &telemetry).await;
                }
            }
        }

        telemetry.set_eve_connected(false);
    }

    telemetry.set_eve_connected(false);
    remove_socket(socket);

    refresher.abort();
    let stats = enricher.stats();
    info!(
        target: "sentinel::consumer",
        "enrichment: {} alerts, {} GeoIP lookups degraded (no database), {} GeoIP lookups failed",
        stats.alerts,
        stats.geoip_degraded,
        stats.geoip_errors
    );
    debug!(target: "sentinel::consumer", "consumer stopped");
}

/// Bind the EVE listening socket, removing a stale socket file first.
async fn bind_eve_socket(socket: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = socket.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    if socket.exists() {
        match UnixStream::connect(socket).await {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "another process is already listening on the EVE socket",
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                // Stale socket left by a killed consumer.
                std::fs::remove_file(socket)?;
            }
            Err(err) => return Err(err),
        }
    }

    let listener = UnixListener::bind(socket)?;
    let _ = std::fs::set_permissions(socket, std::os::unix::fs::PermissionsExt::from_mode(0o660));
    Ok(listener)
}

fn remove_socket(socket: &Path) {
    if let Err(err) = std::fs::remove_file(socket)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        debug!(
            target: "sentinel::consumer",
            "cannot remove {} on shutdown: {err}",
            socket.display()
        );
    }
}

/// One line from the socket.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A complete line, newline stripped.
    Data(Vec<u8>),
    /// A line longer than the cap; it was drained and is not returned.
    TooLong,
    /// The peer closed the socket.
    Eof,
}

/// Read one newline-terminated line, holding at most `max` bytes.
///
/// The loop consumes the buffer as it goes, so an oversized line costs one
/// buffer pass and no growth. A final line without a trailing newline is
/// returned as-is; the next call then reports [`Line::Eof`].
async fn read_limited_line<R>(reader: &mut R, max: usize) -> std::io::Result<Line>
where
    R: AsyncBufRead + Unpin,
{
    let mut out: Vec<u8> = Vec::new();
    let mut overflow = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if overflow {
                Line::TooLong
            } else if out.is_empty() {
                Line::Eof
            } else {
                Line::Data(out)
            });
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let (chunk, consumed) = match newline {
            Some(position) => (&available[..position], position + 1),
            None => (available, available.len()),
        };

        if !overflow {
            if out.len().saturating_add(chunk.len()) > max {
                overflow = true;
                out = Vec::new();
            } else {
                out.extend_from_slice(chunk);
            }
        }

        reader.consume(consumed);
        if newline.is_some() {
            return Ok(if overflow {
                Line::TooLong
            } else {
                Line::Data(out)
            });
        }
    }
}

/// Queue the row: alerts wait for space, everything else is dropped when the
/// queue is full (documented as acceptable for flow-heavy traffic).
async fn submit(sender: &mpsc::Sender<TableRow>, row: TableRow, telemetry: &Telemetry) {
    if matches!(row, TableRow::Alert(_)) {
        if sender.send(row).await.is_err() {
            debug!(target: "sentinel::consumer", "writer stopped; dropping a late alert");
        }
        return;
    }

    match sender.try_send(row) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            telemetry.record_pressure_drop();
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!(target: "sentinel::consumer", "writer stopped; dropping a late event");
        }
    }
}

fn queue_depth(sender: &mpsc::Sender<TableRow>) -> u32 {
    let depth = sender.max_capacity().saturating_sub(sender.capacity());
    u32::try_from(depth.min(1 << 31)).unwrap_or(u32::MAX)
}

/// Milliseconds between the event's timestamp and now, saturated to `u32`.
fn lag_millis(event: &Event) -> u32 {
    let now = chrono::Utc::now();
    let lag = now.signed_duration_since(event.common().timestamp);
    u32::try_from(lag.num_milliseconds().max(0)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn read_all(input: &[u8], max: usize) -> Vec<Line> {
        let mut reader = BufReader::new(input);
        let mut lines = Vec::new();
        loop {
            let line = read_limited_line(&mut reader, max).await.unwrap();
            let done = matches!(line, Line::Eof);
            lines.push(line);
            if done {
                return lines;
            }
        }
    }

    #[tokio::test]
    async fn lines_are_split_on_newlines() {
        let lines = read_all(b"one\ntwo\r\nthree", 1024).await;
        assert_eq!(
            lines,
            vec![
                Line::Data(b"one".to_vec()),
                Line::Data(b"two\r".to_vec()),
                Line::Data(b"three".to_vec()),
                Line::Eof,
            ]
        );
    }

    #[tokio::test]
    async fn lines_over_the_cap_are_drained_and_flagged() {
        let input = b"short\n0123456789\nnext\n";
        let lines = read_all(input, 5).await;
        assert_eq!(
            lines,
            vec![
                Line::Data(b"short".to_vec()),
                Line::TooLong,
                Line::Data(b"next".to_vec()),
                Line::Eof,
            ]
        );
    }

    #[tokio::test]
    async fn a_line_exactly_at_the_cap_is_kept() {
        let lines = read_all(b"12345\n", 5).await;
        assert_eq!(lines, vec![Line::Data(b"12345".to_vec()), Line::Eof]);
    }

    #[tokio::test]
    async fn empty_input_is_eof() {
        assert_eq!(read_all(b"", 10).await, vec![Line::Eof]);
    }

    fn flow_row() -> TableRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/flow.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        crate::ingest::map_event(
            &event,
            "s",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn non_alert_events_are_dropped_when_the_queue_is_full() {
        let telemetry = Telemetry::new(1);
        let (sender, mut receiver) = mpsc::channel(1);

        submit(&sender, flow_row(), &telemetry).await;
        submit(&sender, flow_row(), &telemetry).await;
        assert_eq!(telemetry.snapshot().await.dropped_under_pressure, 1);

        // The first event still made it through.
        assert!(receiver.try_recv().is_ok());
    }
}
