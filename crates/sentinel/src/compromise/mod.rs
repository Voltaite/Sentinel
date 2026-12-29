//! Host-compromise judgement task.
//!
//! An alert is marked compromised only when the actual content of its linked
//! flow hits a high-risk rule: a successful (2xx) HTTP response or non-HTTP
//! response payload contains credentials/secrets, or the flow initiator is an
//! asset and its request payload leaks them. Alerts must have a real asset end
//! and a Suricata `capture_file` pointing at a ring pcap file that still
//! exists. The task reassembles the flow's TCP payloads from that ring file and
//! persists:
//!
//! - `compromised_alerts` rows (with `evidence` and `evidence_snippet`) for
//!   alerts whose content matched a high-risk rule;
//! - `alert_responses` rows (response excerpt, status, content type, length)
//!   for every alert whose ring file yielded a response, whether or not it hit.
//!
//! The task runs every 60 seconds over the last 15 minutes (no 14-day
//! backfill) and performs a one-time startup catch-up over ring files that are
//! still present. Alerts without an `alert_responses` row are retried on later
//! rounds until the window slides past them; an existing `compromised_alerts`
//! hit is kept without re-inserting it, so a partial write can be completed.
//! A request-direction hit with no response still records the hit but writes
//! no `alert_responses` row. Queries and writes live in [`queries`], pcap
//! parsing in [`pcap`], and the high-risk content rules in [`content`].

mod content;
mod pcap;
mod queries;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::store::ClickHouseStore;

use self::pcap::FlowTuple;
use self::queries::{CandidateRow, ExistingIds, FlowMeta, HitRow, ResponseRow};

/// How often a rolling scan runs.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// Overlap re-scanned on every round.
pub const LOOKBACK: Duration = Duration::from_secs(15 * 60);
/// Extra time added to either side of the alert window when reading `flows`.
pub const FLOW_MARGIN: Duration = Duration::from_secs(10 * 60);
/// Maximum candidate alerts returned by one ClickHouse query. Candidates carry
/// metadata and `capture_file` only; full `raw` rows are loaded afterwards for
/// the still-pending alerts in small batches. Larger windows continue with
/// `(ts, alert_id)` keyset pages.
pub const CANDIDATE_LIMIT: usize = 2_000;
/// Page size for the startup catch-up so each ring file's alerts are processed
/// in bounded chunks.
pub const CATCHUP_PAGE_LIMIT: usize = 2_000;
/// Pending hit/response rows flushed per insert batch.
const FLUSH_BATCH: usize = 64;

fn chrono_span(span: Duration) -> ChronoDuration {
    ChronoDuration::seconds(i64::try_from(span.as_secs()).unwrap_or(i64::MAX))
}

/// Summary of one scan round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundOutcome {
    /// New rows written to `compromised_alerts`.
    pub inserted: usize,
    /// New rows written to `alert_responses`.
    pub responses: usize,
    /// Candidates skipped because the pcap was missing, unreadable or had no
    /// response yet (they are retried on later rounds while in the window).
    pub skipped: usize,
}

/// Scan one round ending at `now` over `[now - LOOKBACK, now)`.
///
/// Alerts already present in `alert_responses` are skipped entirely; alerts
/// with only a `compromised_alerts` row keep their hit and only fill in the
/// missing response row (or re-check a request-only hit). A failure is
/// returned and nothing in the caller's state advances; the next round retries
/// the same window.
pub async fn run_round(
    store: &ClickHouseStore,
    sensor_id: &str,
    ring_dir: &Path,
    now: DateTime<Utc>,
) -> Result<RoundOutcome> {
    let from = now - chrono_span(LOOKBACK);
    let to = now;
    let mut existing = queries::load_existing_ids(store, sensor_id, from, to).await?;
    let mut outcome = RoundOutcome::default();
    let mut after: Option<(DateTime<Utc>, u64)> = None;
    loop {
        let candidates = queries::find_candidates(store, sensor_id, from, to, after).await?;
        if candidates.is_empty() {
            break;
        }
        let full_page = candidates.len() >= CANDIDATE_LIMIT;
        let last = candidates
            .last()
            .map(|row| (row.ts, row.alert_id))
            .unwrap_or((to, 0));
        process_page(
            store,
            sensor_id,
            ring_dir,
            &candidates,
            &mut existing,
            &mut outcome,
        )
        .await?;
        if !full_page {
            break;
        }
        after = Some(last);
    }
    Ok(outcome)
}

/// One-time catch-up over ring files that still exist at startup.
///
/// Each ring file is processed separately so a large ring never loads all
/// alerts into memory at once. Alerts already processed are skipped through
/// the same existing-id sets as the rolling round. A failure for one file is
/// warned and does not abort catch-up for the remaining files.
pub async fn run_startup_catchup(
    store: &ClickHouseStore,
    sensor_id: &str,
    ring_dir: &Path,
) -> Result<RoundOutcome> {
    let files = list_ring_files(ring_dir);
    let outcome = run_ring_files(files, |path| {
        catch_up_ring_file(store, sensor_id, ring_dir, path)
    })
    .await;
    Ok(outcome)
}

async fn run_ring_files<F, Fut>(files: Vec<PathBuf>, mut process: F) -> RoundOutcome
where
    F: FnMut(PathBuf) -> Fut,
    Fut: Future<Output = (RoundOutcome, Result<()>)>,
{
    let mut outcome = RoundOutcome::default();
    for path in files {
        let (file_outcome, result) = process(path.clone()).await;
        outcome.inserted += file_outcome.inserted;
        outcome.responses += file_outcome.responses;
        outcome.skipped += file_outcome.skipped;
        if let Err(err) = result {
            warn!(
                target: "sentinel::compromise",
                "host-compromise startup catch-up failed for {}; continuing with remaining ring files: {err:#}",
                path.display()
            );
        }
    }
    outcome
}

async fn catch_up_ring_file(
    store: &ClickHouseStore,
    sensor_id: &str,
    ring_dir: &Path,
    path: PathBuf,
) -> (RoundOutcome, Result<()>) {
    let mut outcome = RoundOutcome::default();
    let result = catch_up_ring_file_into(store, sensor_id, ring_dir, &path, &mut outcome).await;
    (outcome, result)
}

async fn catch_up_ring_file_into(
    store: &ClickHouseStore,
    sensor_id: &str,
    ring_dir: &Path,
    path: &Path,
    outcome: &mut RoundOutcome,
) -> Result<()> {
    let mut path_strings = vec![path.to_string_lossy().into_owned()];
    if let Ok(canonical) = path.canonicalize() {
        let canonical = canonical.to_string_lossy().into_owned();
        if !path_strings.contains(&canonical) {
            path_strings.push(canonical);
        }
    }
    let mut after: Option<(DateTime<Utc>, u64)> = None;
    loop {
        let candidates =
            queries::find_candidates_for_paths(store, sensor_id, &path_strings, after).await?;
        if candidates.is_empty() {
            break;
        }
        let full_page = candidates.len() >= CATCHUP_PAGE_LIMIT;
        let last = candidates
            .last()
            .map(|row| (row.ts, row.alert_id))
            .unwrap_or((Utc::now(), 0));
        let min_ts = candidates
            .iter()
            .map(|row| row.ts)
            .min()
            .expect("candidates is not empty");
        let max_ts = candidates
            .iter()
            .map(|row| row.ts)
            .max()
            .expect("candidates is not empty");
        let mut existing = queries::load_existing_ids(
            store,
            sensor_id,
            min_ts,
            max_ts + ChronoDuration::microseconds(1),
        )
        .await?;
        process_page(
            store,
            sensor_id,
            ring_dir,
            &candidates,
            &mut existing,
            outcome,
        )
        .await?;
        if !full_page {
            break;
        }
        after = Some(last);
    }
    Ok(())
}

fn list_ring_files(ring_dir: &Path) -> Vec<PathBuf> {
    let entries = match std::fs::read_dir(ring_dir) {
        Ok(entries) => entries,
        Err(err) => {
            debug!(
                target: "sentinel::compromise",
                "cannot list ring directory {}: {err}",
                ring_dir.display()
            );
            return Vec::new();
        }
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("pcap") {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        files.push(path);
    }
    files.sort();
    files
}

async fn process_page(
    store: &ClickHouseStore,
    sensor_id: &str,
    ring_dir: &Path,
    candidates: &[CandidateRow],
    existing: &mut ExistingIds,
    outcome: &mut RoundOutcome,
) -> Result<()> {
    let pending: Vec<&CandidateRow> = candidates
        .iter()
        .filter(|row| !existing.responses.contains(&row.alert_id.to_string()))
        .collect();
    outcome.skipped += candidates.len() - pending.len();
    if pending.is_empty() {
        return Ok(());
    }
    let flow_ids: Vec<u64> = pending.iter().map(|row| row.flow_id).collect();
    let pending_ids: Vec<u64> = pending.iter().map(|row| row.alert_id).collect();
    let min_ts = pending
        .iter()
        .map(|row| row.ts)
        .min()
        .expect("pending is not empty");
    let max_ts = pending
        .iter()
        .map(|row| row.ts)
        .max()
        .expect("pending is not empty");
    let flow_meta = queries::load_flow_meta(
        store,
        sensor_id,
        &flow_ids,
        min_ts - chrono_span(FLOW_MARGIN),
        max_ts + chrono_span(FLOW_MARGIN),
    )
    .await?;
    let raws = queries::load_raws(store, sensor_id, &pending_ids, min_ts, max_ts).await?;

    let mut hits: Vec<HitRow> = Vec::new();
    let mut responses: Vec<ResponseRow> = Vec::new();
    let mut hit_ids: Vec<String> = Vec::new();
    let mut response_ids: Vec<String> = Vec::new();

    for candidate in pending {
        let id = candidate.alert_id.to_string();
        let raw = raws.get(&candidate.alert_id).map(String::as_str);
        match process_alert(candidate, ring_dir, flow_meta.get(&candidate.flow_id), raw).await {
            Ok(Some(processed)) => {
                let hit_exists = existing.hits.contains(&id);
                let response_exists = existing.responses.contains(&id);
                let mut wrote = false;
                if let Some(hit) = processed.hit
                    && !hit_exists
                {
                    hits.push(hit);
                    hit_ids.push(id.clone());
                    wrote = true;
                }
                if let Some(response) = processed.response
                    && !response_exists
                {
                    responses.push(response);
                    response_ids.push(id.clone());
                    wrote = true;
                }
                if !wrote {
                    outcome.skipped += 1;
                }
            }
            Ok(None) => {
                outcome.skipped += 1;
            }
            Err(err) => {
                // One bad file or parse failure must not abort the whole page.
                warn!(
                    target: "sentinel::compromise",
                    "skip alert {} during compromise scan: {err:#}",
                    candidate.alert_id
                );
                outcome.skipped += 1;
            }
        }
        if hits.len() >= FLUSH_BATCH || responses.len() >= FLUSH_BATCH {
            flush_batch(
                store,
                existing,
                outcome,
                &mut hits,
                &mut responses,
                &mut hit_ids,
                &mut response_ids,
            )
            .await?;
        }
    }
    flush_batch(
        store,
        existing,
        outcome,
        &mut hits,
        &mut responses,
        &mut hit_ids,
        &mut response_ids,
    )
    .await
}

async fn flush_batch(
    store: &ClickHouseStore,
    existing: &mut ExistingIds,
    outcome: &mut RoundOutcome,
    hits: &mut Vec<HitRow>,
    responses: &mut Vec<ResponseRow>,
    hit_ids: &mut Vec<String>,
    response_ids: &mut Vec<String>,
) -> Result<()> {
    if hits.is_empty() && responses.is_empty() {
        return Ok(());
    }
    queries::insert_hits(store, hits).await?;
    queries::insert_responses(store, responses).await?;
    outcome.inserted += hits.len();
    outcome.responses += responses.len();
    for id in hit_ids.drain(..) {
        existing.hits.insert(id);
    }
    for id in response_ids.drain(..) {
        existing.responses.insert(id);
    }
    hits.clear();
    responses.clear();
    Ok(())
}

struct ProcessedAlert {
    response: Option<ResponseRow>,
    hit: Option<HitRow>,
}

#[derive(Default)]
struct RawMeta {
    capture_file: Option<String>,
    flow: Option<FlowTuple>,
}

fn parse_raw_meta(raw: &str) -> RawMeta {
    let Ok(serde_json::Value::Object(object)) = serde_json::from_str::<serde_json::Value>(raw)
    else {
        return RawMeta::default();
    };
    let capture_file = object
        .get("capture_file")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let flow = object
        .get("flow")
        .and_then(serde_json::Value::as_object)
        .and_then(|flow| {
            let src_ip = flow.get("src_ip")?.as_str()?;
            let dest_ip = flow.get("dest_ip")?.as_str()?;
            let src_port = flow
                .get("src_port")?
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())?;
            let dest_port = flow
                .get("dest_port")?
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())?;
            FlowTuple::parse(src_ip, src_port, dest_ip, dest_port)
        });
    RawMeta { capture_file, flow }
}

fn resolve_capture_path(ring_dir: &Path, raw_path: &str) -> Option<PathBuf> {
    if raw_path.contains('\0') {
        return None;
    }
    let candidate = PathBuf::from(raw_path);
    if !candidate.is_absolute() {
        return None;
    }
    let ring_canonical = ring_dir.canonicalize().ok()?;
    let file_canonical = candidate.canonicalize().ok()?;
    if !file_canonical.starts_with(&ring_canonical) {
        return None;
    }
    if !std::fs::metadata(&file_canonical).ok()?.is_file() {
        return None;
    }
    Some(file_canonical)
}

fn asset_for_endpoint(candidate: &CandidateRow, initiator_ip: [u8; 16]) -> String {
    let src_match = pcap::ip_to_bytes(&candidate.src_ip) == Some(initiator_ip);
    let dst_match = pcap::ip_to_bytes(&candidate.dest_ip) == Some(initiator_ip);
    if src_match && !candidate.src_asset.is_empty() {
        return candidate.src_asset.clone();
    }
    if dst_match && !candidate.dst_asset.is_empty() {
        return candidate.dst_asset.clone();
    }
    String::new()
}

fn hit_row_for(
    candidate: &CandidateRow,
    flow_state: &str,
    (label, direction, detail, snippet): (&'static str, &'static str, String, String),
) -> HitRow {
    HitRow {
        ts: candidate.ts,
        sensor_id: candidate.sensor_id.clone(),
        alert_id: candidate.alert_id,
        flow_id: candidate.flow_id,
        flow_state: flow_state.to_owned(),
        src_asset: candidate.src_asset.clone(),
        dst_asset: candidate.dst_asset.clone(),
        evidence: format!("{label},{direction},{detail}"),
        evidence_snippet: snippet,
    }
}

async fn process_alert(
    candidate: &CandidateRow,
    ring_dir: &Path,
    flow_meta: Option<&FlowMeta>,
    raw: Option<&str>,
) -> Result<Option<ProcessedAlert>> {
    if !candidate.proto.eq_ignore_ascii_case("tcp") {
        return Ok(None);
    }
    let raw_meta = raw.map(parse_raw_meta).unwrap_or_default();
    let RawMeta {
        capture_file: raw_capture_file,
        flow: raw_flow,
    } = raw_meta;
    let capture_file = if candidate.capture_file.trim().is_empty() {
        match raw_capture_file {
            Some(value) => value,
            None => return Ok(None),
        }
    } else {
        candidate.capture_file.trim().to_owned()
    };
    let Some(path) = resolve_capture_path(ring_dir, &capture_file) else {
        debug!(
            target: "sentinel::compromise",
            "alert {}: ring file {} is missing or outside the ring directory",
            candidate.alert_id,
            capture_file
        );
        return Ok(None);
    };
    let tuple = match raw_flow {
        Some(tuple) => tuple,
        None => match flow_meta {
            Some(meta) => {
                match FlowTuple::parse(&meta.src_ip, meta.src_port, &meta.dest_ip, meta.dest_port) {
                    Some(tuple) => tuple,
                    None => return Ok(None),
                }
            }
            None => return Ok(None),
        },
    };
    let flow_state = flow_meta
        .map(|meta| meta.flow_state.clone())
        .unwrap_or_default();

    let path_for_task = path.clone();
    let parsed =
        tokio::task::spawn_blocking(move || pcap::parse_flow_from_file(&path_for_task, &tuple))
            .await
            .map_err(|err| anyhow!("pcap parse task failed: {err}"))?;
    let payloads = match parsed {
        Ok(Some(payloads)) => payloads,
        Ok(None) => {
            debug!(
                target: "sentinel::compromise",
                "alert {}: {} is not a readable classic pcap",
                candidate.alert_id,
                path.display()
            );
            return Ok(None);
        }
        Err(err) => {
            warn!(
                target: "sentinel::compromise",
                "alert {}: cannot read ring file {}: {err:#}",
                candidate.alert_id,
                path.display()
            );
            return Ok(None);
        }
    };

    let initiator_is_asset = !asset_for_endpoint(candidate, tuple.initiator.ip).is_empty();
    let request_hit = if initiator_is_asset && !payloads.request.is_empty() {
        content::match_content(&payloads.request)
            .map(|found| (found.label, "request", "-".to_owned(), found.snippet))
    } else {
        None
    };

    if payloads.response.is_empty() {
        // A request-direction hit is a compromise even without a response;
        // there is still no `alert_responses` row because no response exists.
        return Ok(request_hit.map(|hit| ProcessedAlert {
            response: None,
            hit: Some(hit_row_for(candidate, &flow_state, hit)),
        }));
    }

    let is_http = pcap::is_http_response(&payloads.response);
    let parsed_status = if is_http {
        pcap::parse_http_status(&payloads.response)
    } else {
        None
    };
    let content_type = if is_http {
        pcap::parse_http_content_type(&payloads.response).unwrap_or_default()
    } else {
        String::new()
    };
    let http_status = parsed_status.unwrap_or(0);
    let status_ok = parsed_status.is_some_and(|code| (200..=299).contains(&code));

    let response_hit = if !is_http || status_ok {
        content::match_content(&payloads.response)
    } else {
        None
    };
    let hit = if let Some(found) = response_hit {
        let detail = if is_http {
            parsed_status
                .map(|code| code.to_string())
                .unwrap_or_else(|| "-".to_owned())
        } else {
            "-".to_owned()
        };
        Some((found.label, "response", detail, found.snippet))
    } else {
        request_hit
    };

    let (excerpt, excerpt_truncated) =
        content::printable_excerpt(&payloads.response, content::EXCERPT_MAX_BYTES);
    let truncated = excerpt_truncated || payloads.response_truncated;
    let response_length = u32::try_from(payloads.response.len()).unwrap_or(u32::MAX);
    let response_row = ResponseRow {
        ts: candidate.ts,
        sensor_id: candidate.sensor_id.clone(),
        alert_id: candidate.alert_id,
        flow_id: candidate.flow_id,
        http_status,
        content_type,
        response_length,
        excerpt,
        truncated: u8::from(truncated),
    };
    let hit_row = hit.map(|hit| hit_row_for(candidate, &flow_state, hit));
    Ok(Some(ProcessedAlert {
        response: Some(response_row),
        hit: hit_row,
    }))
}

/// Long-running task started by `sentinel serve` (always enabled).
///
/// A one-time startup catch-up processes alerts whose ring files are still
/// present, then a rolling round runs every [`INTERVAL`]. Failures only log a
/// warning and are retried on the next round.
pub async fn supervise(
    store: Arc<ClickHouseStore>,
    sensor_id: String,
    ring_dir: PathBuf,
    mut stop_rx: watch::Receiver<bool>,
) {
    if *stop_rx.borrow() {
        return;
    }
    match run_startup_catchup(&store, &sensor_id, &ring_dir).await {
        Ok(outcome) if outcome.inserted > 0 || outcome.responses > 0 => info!(
            target: "sentinel::compromise",
            "host-compromise startup catch-up wrote {} hit(s) and {} response(s), skipped {}",
            outcome.inserted,
            outcome.responses,
            outcome.skipped
        ),
        Ok(_) => {}
        Err(err) => warn!(
            target: "sentinel::compromise",
            "host-compromise startup ring catch-up failed: {err:#}"
        ),
    }
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let now = Utc::now();
        match run_round(&store, &sensor_id, &ring_dir, now).await {
            Ok(outcome) if outcome.inserted > 0 || outcome.responses > 0 => info!(
                target: "sentinel::compromise",
                "host-compromise scan wrote {} hit(s) and {} response(s), skipped {}",
                outcome.inserted,
                outcome.responses,
                outcome.skipped
            ),
            Ok(_) => {}
            Err(err) => warn!(
                target: "sentinel::compromise",
                "host-compromise scan failed; retrying next round: {err:#}"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_meta_prefers_capture_file_and_flow_object() {
        let raw = serde_json::json!({
            "capture_file": "/var/lib/sentinel/pcap/ring/sentinel-alert-6-1.pcap",
            "flow": {
                "src_ip": "45.194.92.200",
                "src_port": 51088,
                "dest_ip": "103.238.187.8",
                "dest_port": 80
            }
        })
        .to_string();
        let meta = parse_raw_meta(&raw);
        assert_eq!(
            meta.capture_file.as_deref(),
            Some("/var/lib/sentinel/pcap/ring/sentinel-alert-6-1.pcap")
        );
        let tuple = meta.flow.expect("flow object");
        assert_eq!(tuple.initiator.port, 51088);
        assert_eq!(tuple.responder.port, 80);

        let no_flow = parse_raw_meta(r#"{"capture_file":""}"#);
        assert!(no_flow.capture_file.is_none());
        assert!(no_flow.flow.is_none());
        assert!(parse_raw_meta("not json").capture_file.is_none());
    }

    #[tokio::test]
    async fn ring_file_failures_do_not_abort_remaining_files() {
        use std::sync::{Arc, Mutex};

        let files = vec![
            PathBuf::from("/tmp/first.pcap"),
            PathBuf::from("/tmp/second.pcap"),
        ];
        let seen = Arc::new(Mutex::new(Vec::new()));
        let outcome = run_ring_files(files, |path| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock()
                    .unwrap()
                    .push(path.to_string_lossy().into_owned());
                if path.ends_with("first.pcap") {
                    (
                        RoundOutcome {
                            inserted: 2,
                            responses: 1,
                            skipped: 4,
                        },
                        Err(anyhow!("simulated query failure")),
                    )
                } else {
                    (
                        RoundOutcome {
                            inserted: 1,
                            responses: 2,
                            skipped: 3,
                        },
                        Ok(()),
                    )
                }
            }
        })
        .await;
        assert_eq!(seen.lock().unwrap().len(), 2, "second file must still run");
        assert_eq!(
            outcome,
            RoundOutcome {
                inserted: 3,
                responses: 3,
                skipped: 7,
            },
            "outcome accumulated before a file failure must still be reported"
        );
    }
}
