//! Host-compromise judgement task.
//!
//! An alert is marked compromised when its linked flow (`same sensor_id and
//! flow_id`) has an `established` or `closed` record and at least one end
//! matches an asset. Judgements are persisted in the ClickHouse
//! `compromised_alerts` table so alerts stay marked after `flows` expires.
//!
//! The background task scans the last 15 minutes every 60 seconds and
//! backfills 14 days on startup (or when the table is empty). Queries and
//! writes live in [`queries`]; all limits are compile-time constants because
//! there is no configuration section for this task.

mod queries;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::store::ClickHouseStore;

/// How often a rolling scan runs.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// Overlap re-scanned on every round.
pub const LOOKBACK: Duration = Duration::from_secs(15 * 60);
/// Extra time added to the right edge of the `flows` window so late flow
/// records still count for an alert.
pub const FLOW_MARGIN: Duration = Duration::from_secs(10 * 60);
/// Backfill window used when the persisted table is empty.
pub const BACKFILL: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// Chunk width for backfill and catch-up scans.
pub const CHUNK: Duration = Duration::from_secs(24 * 60 * 60);
/// Maximum candidate alerts returned by one ClickHouse query.
pub const CANDIDATE_LIMIT: usize = 50_000;

fn chrono_span(span: Duration) -> ChronoDuration {
    ChronoDuration::seconds(i64::try_from(span.as_secs()).unwrap_or(i64::MAX))
}

/// Summary of one scan round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundOutcome {
    /// New rows written to `compromised_alerts`.
    pub inserted: usize,
    /// Number of time chunks scanned.
    pub chunks: usize,
}

/// Scan one round ending at `now`, updating `cursor` only after every chunk
/// succeeds.
///
/// When `cursor` is `None` the starting point comes from
/// `max(compromised_alerts.ts)`, or `now - BACKFILL` for an empty table. Both
/// that value and an existing cursor are clamped to `now - BACKFILL` because
/// `flows` is only retained for 14 days. Each round covers
/// `min(cursor, now - LOOKBACK)` up to `now` in `CHUNK` slices.
pub async fn run_round(
    store: &ClickHouseStore,
    sensor_id: &str,
    cursor: &mut Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<RoundOutcome> {
    let backfill_start = now - chrono_span(BACKFILL);
    let start_cursor = match *cursor {
        Some(cursor) => cursor,
        None => queries::max_hit_ts(store).await?.unwrap_or(backfill_start),
    }
    .max(backfill_start);
    let lookback_start = now - chrono_span(LOOKBACK);
    let mut start = start_cursor.min(lookback_start);
    let mut outcome = RoundOutcome::default();
    while start < now {
        let mut end = start + chrono_span(CHUNK);
        if end > now {
            end = now;
        }
        let inserted = queries::scan_and_write_range(store, sensor_id, start, end).await?;
        outcome.inserted += inserted;
        outcome.chunks += 1;
        start = end;
    }
    *cursor = Some(now);
    Ok(outcome)
}

/// Long-running task started by `sentinel serve` (always enabled).
///
/// The first round runs immediately (14-day backfill on an empty table), then
/// every [`INTERVAL`]. Failures only log a warning and keep the previous
/// cursor, so the next round retries the same range.
pub async fn supervise(
    store: Arc<ClickHouseStore>,
    sensor_id: String,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut cursor: Option<DateTime<Utc>> = None;
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let now = Utc::now();
        match run_round(&store, &sensor_id, &mut cursor, now).await {
            Ok(outcome) if outcome.inserted > 0 => info!(
                target: "sentinel::compromise",
                "host-compromise scan wrote {} new hit(s) in {} chunk(s)",
                outcome.inserted,
                outcome.chunks
            ),
            Ok(_) => {}
            Err(err) => warn!(
                target: "sentinel::compromise",
                "host-compromise scan failed; keeping the previous cursor: {err:#}"
            ),
        }
        let stopping = tokio::select! {
            biased;
            changed = stop_rx.changed() => changed.is_err() || *stop_rx.borrow(),
            () = sleep(INTERVAL) => false,
        };
        if stopping {
            break;
        }
    }
    debug!(target: "sentinel::compromise", "host-compromise task stopped");
}
