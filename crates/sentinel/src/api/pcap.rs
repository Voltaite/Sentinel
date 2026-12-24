//! PCAP index listing and per-flow capture download (PLAN.md §6.4).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use axum::Extension;
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;

use super::{
    ApiError, Bind, bind_all, parse_limit, parse_text, rfc3339, serialize_u64_as_string, timed,
};

/// Rows read when the caller does not page.
const PCAP_DEFAULT_LIMIT: u32 = 50;

/// One `pcap` row.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct PcapItem {
    /// Event time of the alert that triggered the extraction.
    pub ts: String,
    /// Sensor that captured the traffic.
    pub sensor_id: String,
    /// Suricata flow id, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub flow_id: u64,
    /// Signature of the triggering alert.
    pub signature_id: u32,
    /// Path of the `.pcap.zst` relative to `pcap.flows_dir`.
    pub path: String,
    /// Compressed size in bytes.
    pub size: u64,
    /// SHA-256 of the compressed file, lower-case hex.
    pub sha256: String,
    /// Timestamp of the first packet in the file.
    pub first_pkt_ts: String,
    /// Timestamp of the last packet in the file.
    pub last_pkt_ts: String,
    /// Packets written to the file.
    pub packets: u32,
    /// Whether `pcap.per_flow_max_bytes` stopped the extraction early.
    pub truncated: bool,
}

/// `GET /api/v1/pcap` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct PcapListResponse {
    /// Captures, newest first.
    pub items: Vec<PcapItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct PcapRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    signature_id: u32,
    path: String,
    size: u64,
    sha256: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_pkt_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_pkt_ts: DateTime<Utc>,
    packets: u32,
    truncated: u8,
}

impl PcapRow {
    fn into_item(self, flows_dir: &Path) -> PcapItem {
        PcapItem {
            path: relative_capture_path(&self.path, flows_dir),
            ts: rfc3339(self.ts),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            signature_id: self.signature_id,
            size: self.size,
            sha256: self.sha256,
            first_pkt_ts: rfc3339(self.first_pkt_ts),
            last_pkt_ts: rfc3339(self.last_pkt_ts),
            packets: self.packets,
            truncated: self.truncated != 0,
        }
    }
}

const PCAP_COLUMNS: &str = "ts, sensor_id, flow_id, signature_id, path, size, \
     toString(sha256) AS sha256, first_pkt_ts, last_pkt_ts, packets, truncated";

/// Captures by flow id or by the alert that triggered them.
#[utoipa::path(
    get,
    path = "/api/v1/pcap",
    tag = "pcap",
    params(
        ("flow_id" = Option<String>, Query, description = "Only rows for this flow (decimal u64 string)"),
        ("alert_id" = Option<String>, Query, description = "Resolve the alert's flow first, then list its captures (decimal u64 string). The alert lookup defaults to the last 7 days when `sensor_id` is omitted; older alerts need `sensor_id` or `/alerts/{id}` with `from`/`to`. An existing alert with no capture yields an empty list"),
        ("sensor_id" = Option<String>, Query, description = "Narrow to one sensor; also disables the default 7-day window for `alert_id`"),
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page")
    ),
    responses(
        (status = 200, description = "Captures, newest first; empty when the alert has no extracted capture", body = PcapListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "The alert named by `alert_id` was not found in the lookup window", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_pcap(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PcapListResponse>, ApiError> {
    let limit = parse_limit(&params, PCAP_DEFAULT_LIMIT)?;
    let flow_id = super::parse_u64(&params, "flow_id")?;
    let alert_id = super::parse_u64(&params, "alert_id")?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_pcap_cursor(raw))
        .transpose()?;

    if flow_id.is_some() && alert_id.is_some() {
        return Err(ApiError::invalid_argument(
            "alert_id",
            "use either flow_id or alert_id, not both",
        ));
    }

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();

    // `alerts.pcap_ref` is empty (extraction runs after the insert), so the
    // link is `(sensor, flow, ts)` against the `pcap` table.
    if let Some(alert_id) = alert_id {
        let alert = super::alerts::fetch_alert(&state, alert_id, sensor_id.as_deref(), None, None)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        // Behavior alerts have flow_id = 0, which is not a real flow. Return
        // an empty list directly instead of querying pcap rows that happen to
        // carry the placeholder 0.
        if alert.flow_id == 0 {
            return Ok(Json(PcapListResponse {
                items: Vec::new(),
                next_cursor: None,
            }));
        }
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(alert.sensor_id.clone()));
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(alert.flow_id));
        conditions.push(
            "ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') AND fromUnixTimestamp64Micro(?, 'UTC')"
                .to_owned(),
        );
        binds.push(Bind::Micros(alert.ts.timestamp_micros() - 1_000_000));
        binds.push(Bind::Micros(alert.ts.timestamp_micros() + 1_000_000));
    } else if let Some(flow_id) = flow_id {
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(flow_id));
    }
    if let Some(sensor_id) = &sensor_id
        && alert_id.is_none()
    {
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(sensor_id.clone()));
    }
    if let Some(cursor) = cursor {
        conditions.push(
            "(toUnixTimestamp64Micro(ts), flow_id, signature_id, sensor_id) < (?, ?, ?, ?)"
                .to_owned(),
        );
        binds.push(Bind::Micros(cursor.micros));
        binds.push(Bind::U64(cursor.flow_id));
        binds.push(Bind::U32(cursor.signature_id));
        binds.push(Bind::Text(cursor.sensor_id));
    }

    let where_sql = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    let sql = format!(
        "SELECT {PCAP_COLUMNS} FROM pcap{where_sql} \
         ORDER BY ts DESC, flow_id DESC, signature_id DESC, sensor_id DESC LIMIT ?"
    );
    binds.push(Bind::U64(u64::from(limit)));
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query pcap rows", async move {
        query.fetch_all::<PcapRow>().await
    })
    .await?;

    let next_cursor = if rows.len() as u32 == limit {
        rows.last().map(|row| {
            encode_pcap_cursor(&PcapCursor {
                micros: row.ts.timestamp_micros(),
                flow_id: row.flow_id,
                signature_id: row.signature_id,
                sensor_id: row.sensor_id.clone(),
            })
        })
    } else {
        None
    };

    let flows_dir = state.settings.pcap_flows_dir();
    Ok(Json(PcapListResponse {
        items: rows
            .into_iter()
            .map(|row| row.into_item(&flows_dir))
            .collect(),
        next_cursor,
    }))
}

/// Metadata rows for the captures linked to one alert's `(sensor, flow, ts)`
/// window. Shared by the alert export report; `truncated` is true when the
/// row limit was reached.
pub(crate) async fn alert_pcap_items(
    state: &AppState,
    sensor_id: &str,
    flow_id: u64,
    alert_ts_micros: i64,
    limit: u32,
) -> Result<(Vec<PcapItem>, bool), ApiError> {
    if flow_id == 0 {
        return Ok((Vec::new(), false));
    }
    let sql = format!(
        "SELECT {PCAP_COLUMNS} FROM pcap WHERE sensor_id = ? AND flow_id = ? \
         AND ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') AND fromUnixTimestamp64Micro(?, 'UTC') \
         ORDER BY ts DESC, flow_id DESC, signature_id DESC, sensor_id DESC LIMIT ?"
    );
    let binds = vec![
        Bind::Text(sensor_id.to_owned()),
        Bind::U64(flow_id),
        Bind::Micros(alert_ts_micros - 1_000_000),
        Bind::Micros(alert_ts_micros + 1_000_000),
        Bind::U64(u64::from(limit)),
    ];
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query alert pcap rows", async move {
        query.fetch_all::<PcapRow>().await
    })
    .await?;
    let truncated = rows.len() as u32 == limit;
    let flows_dir = state.settings.pcap_flows_dir();
    Ok((
        rows.into_iter()
            .map(|row| row.into_item(&flows_dir))
            .collect(),
        truncated,
    ))
}

/// Download the extracted capture of one flow as `.pcap.zst`.
///
/// The file is read from `pcap.flows_dir`. New captures store absolute
/// `pcap.path` values; historical relative rows are resolved against the
/// process working directory (the pre-P4 behaviour) and must still resolve
/// inside the canonical `flows_dir`, so a tampered row cannot serve
/// `/etc/passwd`. Downloading is audited in `audit_log`.
#[utoipa::path(
    get,
    path = "/api/v1/pcap/{flow_id}",
    tag = "pcap",
    params(
        ("flow_id" = String, Path, description = "Suricata flow id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Disambiguate when more than one sensor saw the flow")
    ),
    responses(
        (status = 200, description = "zstd-compressed pcap", content_type = "application/zstd"),
        (status = 400, description = "flow_id is not a decimal number", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No capture for this flow, or the file is gone", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query or file read failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn download_pcap(
    State(state): State<AppState>,
    AxumPath(flow_id): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Response, ApiError> {
    // The path segment is parsed rather than trusted: `..%2Fetc%2Fpasswd`
    // matches a single segment and fails here with a 400 envelope.
    let flow_id = flow_id
        .parse::<u64>()
        .map_err(|_| ApiError::invalid_argument("flow_id", "flow_id must be a decimal flow id"))?;
    let sensor_id = parse_text(&params, "sensor_id")?;

    let mut conditions = vec!["flow_id = ?".to_owned()];
    let mut binds = vec![Bind::U64(flow_id)];
    if let Some(sensor_id) = &sensor_id {
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(sensor_id.clone()));
    }
    let sql = format!(
        "SELECT {PCAP_COLUMNS} FROM pcap WHERE {} ORDER BY ts DESC LIMIT 1",
        conditions.join(" AND ")
    );
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to look up the capture", async move {
        query.fetch_all::<PcapRow>().await
    })
    .await?;
    let row = rows
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::not_found(format!("no capture for flow {flow_id}")))?;

    let flows_dir = state.settings.pcap_flows_dir();
    let (file, size) = open_capture(&flows_dir, &row.path, flow_id).await?;

    super::audit(
        &state,
        &principal,
        &ip,
        "pcap.download",
        "pcap",
        Some(&flow_id.to_string()),
    )
    .await;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::spawn(stream_file(file, tx));

    let headers = [
        (header::CONTENT_TYPE, "application/zstd".to_owned()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{flow_id}.pcap.zst\""),
        ),
        (header::CONTENT_LENGTH, size.to_string()),
    ];
    let mut response = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *response.status_mut() = StatusCode::OK;
    for (name, value) in headers {
        match value.parse() {
            Ok(value) => {
                response.headers_mut().insert(name, value);
            }
            Err(err) => {
                return Err(ApiError::internal(
                    "cannot build the download headers",
                    &err,
                ));
            }
        }
    }
    Ok(response.into_response())
}

/// Render a stored capture path relative to `flows_dir` so the list response
/// never discloses the sensor's absolute filesystem layout.
///
/// Both shapes are normalised to the same relative display string: absolute
/// paths under `flows_dir`, and historical relative rows resolved against the
/// process CWD (matching the pre-P4 extractor, where a relative `flows_dir`
/// produced rows like `flows/YYYY/MM/DD/<flow>.pcap.zst`). Rows already
/// relative to `flows_dir` stay as-is when they do not resolve inside it;
/// absolute paths outside it are reduced to their file name.
fn relative_capture_path(stored: &str, flows_dir: &Path) -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    relative_capture_path_in(stored, flows_dir, &cwd)
}

fn relative_capture_path_in(stored: &str, flows_dir: &Path, cwd: &Path) -> String {
    let stored_path = Path::new(stored);
    let flows_abs = if flows_dir.is_absolute() {
        flows_dir.to_path_buf()
    } else {
        cwd.join(flows_dir)
    };
    let candidate = if stored_path.is_absolute() {
        stored_path.to_path_buf()
    } else {
        cwd.join(stored_path)
    };
    if let Ok(relative) = candidate.strip_prefix(&flows_abs) {
        return relative.to_string_lossy().into_owned();
    }
    if let (Ok(root), Ok(canonical)) = (
        std::fs::canonicalize(&flows_abs),
        std::fs::canonicalize(&candidate),
    ) && let Ok(relative) = canonical.strip_prefix(&root)
    {
        return relative.to_string_lossy().into_owned();
    }
    if !stored_path.is_absolute() {
        return stored.to_owned();
    }
    stored_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Resolve `stored` to a canonical path inside `flows_dir`.
///
/// New rows store absolute paths. Historical rows may be relative; those are
/// resolved against `cwd` (the process working directory at download time,
/// matching the pre-P4 extractor) before canonicalisation. Both `flows_dir`
/// and the candidate are canonicalised, and any canonical result outside
/// `flows_dir` (`..` traversal, absolute `/etc/passwd`, or a symlink escape)
/// is rejected.
fn resolve_capture_path(stored: &str, flows_dir: &Path, cwd: &Path) -> Option<PathBuf> {
    if stored.trim().is_empty() {
        return None;
    }
    let flows_abs = if flows_dir.is_absolute() {
        flows_dir.to_path_buf()
    } else {
        cwd.join(flows_dir)
    };
    let root = std::fs::canonicalize(flows_abs).ok()?;
    let candidate = if Path::new(stored).is_absolute() {
        PathBuf::from(stored)
    } else {
        cwd.join(stored)
    };
    let canonical = std::fs::canonicalize(candidate).ok()?;
    if !std::fs::metadata(&canonical).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    canonical.starts_with(&root).then_some(canonical)
}

/// Open a stored capture read-only after checking it stays in `flows_dir`.
///
/// Absolute stored paths are used directly; historical relative paths are
/// resolved against the process working directory and then canonicalised.
/// The canonical result must stay inside the canonical `flows_dir`; anything
/// else (tampered row, `..` traversal or symlink escape) is refused with a
/// 404 so the error does not disclose the real location.
async fn open_capture(
    flows_dir: &Path,
    stored: &str,
    flow_id: u64,
) -> Result<(tokio::fs::File, u64), ApiError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let flows_owned = flows_dir.to_path_buf();
    let stored_owned = stored.to_owned();
    let canonical = match tokio::task::spawn_blocking(move || {
        resolve_capture_path(&stored_owned, &flows_owned, &cwd)
    })
    .await
    {
        Ok(Some(path)) => path,
        _ => {
            tracing::warn!(
                target: "sentinel::api",
                "refusing capture path {stored:?} outside pcap.flows_dir {}",
                flows_dir.display()
            );
            return Err(ApiError::not_found(format!(
                "no capture for flow {flow_id}"
            )));
        }
    };

    let file = tokio::fs::File::open(&canonical)
        .await
        .map_err(|err| ApiError::internal("failed to open the capture", &err))?;
    let opened = file
        .metadata()
        .await
        .map_err(|err| ApiError::internal("failed to stat the capture", &err))?;
    let path_meta = tokio::fs::metadata(&canonical)
        .await
        .map_err(|_| ApiError::not_found(format!("no capture for flow {flow_id}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != path_meta.dev() || opened.ino() != path_meta.ino() {
            tracing::warn!(
                target: "sentinel::api",
                "capture path {} changed while it was opened",
                canonical.display()
            );
            return Err(ApiError::not_found(format!(
                "no capture for flow {flow_id}"
            )));
        }
    }
    Ok((file, opened.len()))
}

/// Copy the file into the response body in 64 KiB chunks.
async fn stream_file(
    mut file: tokio::fs::File,
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        match file.read(&mut buffer).await {
            Ok(0) => return,
            Ok(read) => {
                if tx
                    .send(Ok(Bytes::copy_from_slice(&buffer[..read])))
                    .await
                    .is_err()
                {
                    // The client went away; stop reading.
                    return;
                }
            }
            Err(err) => {
                let _ = tx.send(Err(err)).await;
                return;
            }
        }
    }
}

/// `micros:flow_id:signature_id:sensor_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PcapCursor {
    micros: i64,
    flow_id: u64,
    signature_id: u32,
    sensor_id: String,
}

fn encode_pcap_cursor(cursor: &PcapCursor) -> String {
    format!(
        "{}:{}:{}:{}",
        cursor.micros, cursor.flow_id, cursor.signature_id, cursor.sensor_id
    )
}

fn parse_pcap_cursor(raw: &str) -> Result<PcapCursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    let mut parts = raw.splitn(4, ':');
    let micros = parts
        .next()
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(invalid)?;
    let flow_id = parts
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let signature_id = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(invalid)?;
    let sensor_id = parts.next().ok_or_else(invalid)?.to_owned();
    Ok(PcapCursor {
        micros,
        flow_id,
        signature_id,
        sensor_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_keep_four_components() {
        let cursor = PcapCursor {
            micros: 1_766_000_000_123_456,
            flow_id: 7,
            signature_id: 9001,
            sensor_id: "sensor-a".to_owned(),
        };
        let encoded = encode_pcap_cursor(&cursor);
        assert_eq!(parse_pcap_cursor(&encoded).unwrap(), cursor);
        assert!(parse_pcap_cursor("1:2").is_err());
        assert!(parse_pcap_cursor("1:2:3").is_err());
        assert_eq!(
            parse_pcap_cursor("1:2:3:sensor:b").unwrap().sensor_id,
            "sensor:b"
        );
    }

    #[test]
    fn pcap_flow_ids_serialize_as_decimal_strings() {
        let item = PcapItem {
            ts: "2026-12-16T03:04:05.123456Z".to_owned(),
            sensor_id: "sensor-a".to_owned(),
            flow_id: 1_234_567_890_123_456_789,
            signature_id: 9001,
            path: "2026/12/16/1.pcap.zst".to_owned(),
            size: 10,
            sha256: "00".repeat(32),
            first_pkt_ts: "2026-12-16T03:04:05.123456Z".to_owned(),
            last_pkt_ts: "2026-12-16T03:04:06.123456Z".to_owned(),
            packets: 3,
            truncated: false,
        };
        let value = serde_json::to_value(item).unwrap();
        assert_eq!(value["flow_id"], "1234567890123456789");
    }

    #[test]
    fn listed_paths_are_relative_to_flows_dir() {
        let flows = Path::new("/var/lib/sentinel/pcap/flows");
        assert_eq!(
            relative_capture_path("/var/lib/sentinel/pcap/flows/2026/12/15/7.pcap.zst", flows),
            "2026/12/15/7.pcap.zst"
        );
        assert_eq!(
            relative_capture_path("2026/12/15/7.pcap.zst", flows),
            "2026/12/15/7.pcap.zst"
        );
        assert_eq!(
            relative_capture_path("/etc/passwd", flows),
            "passwd",
            "an outside path must not disclose its directory"
        );
    }

    #[test]
    fn listed_paths_normalise_historical_relative_rows_with_absolute_flows_dir() {
        let cwd = Path::new("/var/lib/sentinel");
        let flows = Path::new("/var/lib/sentinel/pcap/flows");
        assert_eq!(
            relative_capture_path_in("pcap/flows/2026/12/15/7.pcap.zst", flows, cwd),
            "2026/12/15/7.pcap.zst",
            "relative stored path under CWD is shown like an absolute row"
        );
        assert_eq!(
            relative_capture_path_in(
                "/var/lib/sentinel/pcap/flows/2026/12/15/7.pcap.zst",
                flows,
                cwd
            ),
            "2026/12/15/7.pcap.zst"
        );
        assert_eq!(
            relative_capture_path_in("2026/12/15/7.pcap.zst", flows, cwd),
            "2026/12/15/7.pcap.zst",
            "an already-relative row that does not resolve under CWD stays as-is"
        );
        assert_eq!(
            relative_capture_path_in("/etc/passwd", flows, cwd),
            "passwd"
        );
    }

    #[test]
    fn previous_relative_flows_dir_paths_display_consistently() {
        let cwd = Path::new("/var/lib/sentinel");
        let flows = Path::new("pcap/flows");
        assert_eq!(
            relative_capture_path_in("pcap/flows/2026/12/15/7.pcap.zst", flows, cwd),
            "2026/12/15/7.pcap.zst"
        );
    }

    #[tokio::test]
    async fn a_capture_outside_the_flow_directory_is_refused() {
        let base = std::env::temp_dir().join(format!(
            "sentinel-pcap-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let flows = base.join("flows");
        tokio::fs::create_dir_all(&flows).await.unwrap();
        let outside = base.join("secret");
        tokio::fs::write(&outside, b"secret").await.unwrap();

        let inside = flows.join("1.pcap.zst");
        tokio::fs::write(&inside, b"pcap").await.unwrap();

        let (_, size) = open_capture(&flows, inside.to_str().unwrap(), 1)
            .await
            .unwrap();
        assert_eq!(size, 4);
        assert!(
            open_capture(&flows, outside.to_str().unwrap(), 1)
                .await
                .is_err()
        );

        tokio::fs::remove_dir_all(&base).await.unwrap();
    }

    #[test]
    fn relative_stored_paths_resolve_against_cwd_inside_flows_dir() {
        let base = std::env::temp_dir().join(format!(
            "sentinel-pcap-resolve-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let flows = base.join("flows");
        let nested = flows.join("2026").join("12");
        std::fs::create_dir_all(&nested).unwrap();
        let outside = base.join("secret");
        std::fs::write(&outside, b"secret").unwrap();
        let inside = nested.join("7.pcap.zst");
        std::fs::write(&inside, b"pcap").unwrap();

        // Historical relative stored path resolved against the process CWD
        // (`flows` here), matching the pre-P4 extractor when flows_dir was
        // itself relative.
        let resolved = resolve_capture_path("2026/12/7.pcap.zst", &flows, &flows)
            .expect("relative path inside cwd/flows must resolve");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&inside).unwrap(),
            "resolved path must be canonical"
        );

        // Relative and absolute escapes are refused.
        assert!(resolve_capture_path("../secret", &flows, &flows).is_none());
        assert!(resolve_capture_path("2026/../../secret", &flows, &flows).is_none());
        assert!(resolve_capture_path("/etc/passwd", &flows, &flows).is_none());
        assert!(resolve_capture_path(outside.to_str().unwrap(), &flows, &flows).is_none());

        // Absolute traversal that names a real outside file is refused.
        let traversal = nested.join("../../../secret");
        assert!(traversal.exists(), "fixture path: {}", traversal.display());
        assert!(
            resolve_capture_path(traversal.to_str().unwrap(), &flows, &flows).is_none(),
            "absolute traversal must not escape flows_dir"
        );

        #[cfg(unix)]
        {
            let link = flows.join("link.pcap.zst");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(
                resolve_capture_path(link.to_str().unwrap(), &flows, &flows).is_none(),
                "an absolute symlink outside must be refused"
            );
            assert!(
                resolve_capture_path("link.pcap.zst", &flows, &flows).is_none(),
                "a relative symlink outside must be refused"
            );
        }

        // Absolute inside path still works.
        assert_eq!(
            resolve_capture_path(inside.to_str().unwrap(), &flows, &flows),
            Some(std::fs::canonicalize(&inside).unwrap())
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn relative_flows_dir_resolves_historical_relative_stored_paths() {
        let base = std::env::temp_dir().join(format!(
            "sentinel-pcap-relflows-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let nested = base.join("flows").join("2026").join("12");
        std::fs::create_dir_all(&nested).unwrap();
        let inside = nested.join("7.pcap.zst");
        std::fs::write(&inside, b"pcap").unwrap();

        let resolved = resolve_capture_path("flows/2026/12/7.pcap.zst", Path::new("flows"), &base)
            .expect("relative flows_dir and CWD-relative stored path must resolve");
        assert_eq!(resolved, std::fs::canonicalize(&inside).unwrap());

        // Empty, directory and ".", stored paths are refused.
        assert!(resolve_capture_path("", Path::new("flows"), &base).is_none());
        assert!(resolve_capture_path(".", Path::new("flows"), &base).is_none());
        assert!(resolve_capture_path("flows", Path::new("flows"), &base).is_none());
        assert!(
            resolve_capture_path(
                base.join("flows").to_str().unwrap(),
                Path::new("flows"),
                &base
            )
            .is_none(),
            "a directory stored path must be rejected"
        );

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn absolute_traversal_and_symlinks_cannot_escape_the_flow_directory() {
        let base = std::env::temp_dir().join(format!(
            "sentinel-pcap-escape-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let flows = base.join("flows");
        let nested = flows.join("nested");
        tokio::fs::create_dir_all(&nested).await.unwrap();
        let outside = base.join("secret");
        tokio::fs::write(&outside, b"secret").await.unwrap();
        let inside = flows.join("1.pcap.zst");
        tokio::fs::write(&inside, b"pcap").await.unwrap();

        // `flows/nested/../../secret` resolves to `base/secret`; without the
        // canonical prefix guard this would open the outside file.
        let traversal = nested.join("../../secret");
        assert!(
            traversal.exists(),
            "fixture must resolve to the outside file: {}",
            traversal.display()
        );
        assert!(
            open_capture(&flows, traversal.to_str().unwrap(), 1)
                .await
                .is_err(),
            "absolute traversal must not escape flows_dir"
        );

        #[cfg(unix)]
        {
            let link = flows.join("link.pcap.zst");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(
                open_capture(&flows, link.to_str().unwrap(), 1)
                    .await
                    .is_err(),
                "a symlink pointing outside must be refused"
            );
        }

        // The absolute path inside flows_dir still works.
        let (_, size) = open_capture(&flows, inside.to_str().unwrap(), 1)
            .await
            .unwrap();
        assert_eq!(size, 4);

        tokio::fs::remove_dir_all(&base).await.unwrap();
    }
}
