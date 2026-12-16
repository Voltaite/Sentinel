//! Flow search and application-layer events (`dns`, `tls`, `http`).

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::server::AppState;

use super::{
    ApiError, Bind, bind_all, display_ip, parse_limit, parse_text, parse_time, parse_u64, rfc3339,
    serialize_u64_as_string, timed,
};

/// One row of the `flows` table.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct FlowItem {
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// Sensor that recorded the flow.
    pub sensor_id: String,
    /// Suricata flow id, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Suricata flow state (`new`, `established`, `closed`, ...).
    pub flow_state: String,
    /// Bytes client → server.
    pub bytes_toserver: u64,
    /// Bytes server → client.
    pub bytes_toclient: u64,
    /// Packets client → server.
    pub packets_toserver: u64,
    /// Packets server → client.
    pub packets_toclient: u64,
    /// First packet of the flow.
    pub flow_start: String,
    /// Last packet of the flow.
    pub flow_end: String,
    /// Capture reference, empty when no capture exists.
    pub pcap_ref: String,
}

/// `GET /api/v1/flows` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct FlowListResponse {
    /// Flows, newest first.
    pub items: Vec<FlowItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One application-layer event, with the fields of the requested type filled.
///
/// `dns`, `tls` and `http` share the address columns, so one schema with
/// optional type-specific fields keeps the contract small; `skip_serializing_if`
/// means a client only sees the keys the row actually has.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct EventItem {
    /// `dns`, `tls` or `http`.
    pub kind: String,
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// Sensor that recorded the event.
    pub sensor_id: String,
    /// Suricata flow id, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub flow_id: u64,
    /// Source address.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// DNS query name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// DNS record type (`A`, `AAAA`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_type: Option<String>,
    /// DNS response code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    /// DNS answers as EVE rdata strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers: Option<Vec<String>>,
    /// TLS server name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// TLS version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    /// JA3 client fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3: Option<String>,
    /// JA4 fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    /// Certificate subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Certificate issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// HTTP `Host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// HTTP request URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// HTTP method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// HTTP `User-Agent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// HTTP response status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// `GET /api/v1/events/{type}` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct EventListResponse {
    /// Events, newest first.
    pub items: Vec<EventItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

// --- keyset cursor --------------------------------------------------------

/// Keyset position of a flows/events list: `(ts, flow_id, sensor_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowCursor {
    micros: i64,
    flow_id: u64,
    sensor_id: String,
}

fn encode_flow_cursor(micros: i64, flow_id: u64, sensor_id: &str) -> String {
    format!("{micros}:{flow_id}:{sensor_id}")
}

fn parse_flow_cursor(raw: &str) -> Result<FlowCursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    let mut parts = raw.splitn(3, ':');
    let micros = parts
        .next()
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(invalid)?;
    let flow_id = parts
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let sensor_id = parts.next().ok_or_else(invalid)?.to_owned();
    Ok(FlowCursor {
        micros,
        flow_id,
        sensor_id,
    })
}

fn push_flow_cursor(cursor: FlowCursor, conditions: &mut Vec<String>, binds: &mut Vec<Bind>) {
    conditions.push("(toUnixTimestamp64Micro(ts), flow_id, sensor_id) < (?, ?, ?)".to_owned());
    binds.push(Bind::Micros(cursor.micros));
    binds.push(Bind::U64(cursor.flow_id));
    binds.push(Bind::Text(cursor.sensor_id));
}

/// Flow rows, newest first, keyset paginated.
#[utoipa::path(
    get,
    path = "/api/v1/flows",
    tag = "events",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339"),
        ("sensor_id" = Option<String>, Query, description = "Narrow to one sensor"),
        ("flow_id" = Option<String>, Query, description = "Only this flow (decimal u64 string)")
    ),
    responses(
        (status = 200, description = "Flows, newest first", body = FlowListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_flows(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<FlowListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    push_time_and_identity(&params, &mut conditions, &mut binds)?;
    if let Some(flow_id) = parse_u64(&params, "flow_id")? {
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(flow_id));
    }
    if let Some(cursor) = params
        .get("cursor")
        .map(|raw| parse_flow_cursor(raw))
        .transpose()?
    {
        push_flow_cursor(cursor, &mut conditions, &mut binds);
    }
    let where_sql = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    let sql = format!(
        "SELECT ts, sensor_id, flow_id, community_id, toString(src_ip) AS src_ip, src_port, \
                toString(dest_ip) AS dest_ip, dest_port, proto, app_proto, flow_state, \
                bytes_toserver, bytes_toclient, packets_toserver, packets_toclient, \
                flow_start, flow_end, pcap_ref \
         FROM flows{where_sql} ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?"
    );
    binds.push(Bind::U64(u64::from(limit)));
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query flows", async move {
        query.fetch_all::<FlowRow>().await
    })
    .await?;

    let next_cursor = if rows.len() as u32 == limit {
        rows.last()
            .map(|row| encode_flow_cursor(row.ts.timestamp_micros(), row.flow_id, &row.sensor_id))
    } else {
        None
    };
    Ok(Json(FlowListResponse {
        items: rows.into_iter().map(FlowRow::into_item).collect(),
        next_cursor,
    }))
}

/// DNS, TLS or HTTP events, newest first, keyset paginated.
#[utoipa::path(
    get,
    path = "/api/v1/events/{event_type}",
    tag = "events",
    params(
        ("event_type" = String, Path, description = "dns, tls or http"),
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339"),
        ("sensor_id" = Option<String>, Query, description = "Narrow to one sensor"),
        ("flow_id" = Option<String>, Query, description = "Only this flow (decimal u64 string)")
    ),
    responses(
        (status = 200, description = "Events, newest first", body = EventListResponse),
        (status = 400, description = "Unknown event type or invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_events(
    State(state): State<AppState>,
    Path(event_type): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<EventListResponse>, ApiError> {
    let kind = event_type.to_ascii_lowercase();
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    push_time_and_identity(&params, &mut conditions, &mut binds)?;
    if let Some(flow_id) = parse_u64(&params, "flow_id")? {
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(flow_id));
    }
    if let Some(cursor) = params
        .get("cursor")
        .map(|raw| parse_flow_cursor(raw))
        .transpose()?
    {
        push_flow_cursor(cursor, &mut conditions, &mut binds);
    }
    let where_sql = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    const ADDRESS: &str = "ts, sensor_id, flow_id, toString(src_ip) AS src_ip, src_port, \
                           toString(dest_ip) AS dest_ip, dest_port, proto, app_proto";

    let (items, next_cursor) = match kind.as_str() {
        "dns" => {
            let sql = format!(
                "SELECT {ADDRESS}, query, query_type, rcode, answers FROM dns{where_sql} \
                 ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?"
            );
            binds.push(Bind::U64(u64::from(limit)));
            let query = bind_all(state.store.client().query(&sql), binds);
            let rows = timed(&state, "failed to query dns events", async move {
                query.fetch_all::<DnsRow>().await
            })
            .await?;
            let next_cursor = page_cursor(
                rows.len(),
                limit,
                rows.last().map(|row| {
                    encode_flow_cursor(row.ts.timestamp_micros(), row.flow_id, &row.sensor_id)
                }),
            );
            (
                rows.into_iter().map(DnsRow::into_item).collect(),
                next_cursor,
            )
        }
        "tls" => {
            let sql = format!(
                "SELECT {ADDRESS}, sni, tls_version, ja3, ja4, subject, issuer FROM tls{where_sql} \
                 ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?"
            );
            binds.push(Bind::U64(u64::from(limit)));
            let query = bind_all(state.store.client().query(&sql), binds);
            let rows = timed(&state, "failed to query tls events", async move {
                query.fetch_all::<TlsRow>().await
            })
            .await?;
            let next_cursor = page_cursor(
                rows.len(),
                limit,
                rows.last().map(|row| {
                    encode_flow_cursor(row.ts.timestamp_micros(), row.flow_id, &row.sensor_id)
                }),
            );
            (
                rows.into_iter().map(TlsRow::into_item).collect(),
                next_cursor,
            )
        }
        "http" => {
            let sql = format!(
                "SELECT {ADDRESS}, hostname, url, method, user_agent, status FROM http{where_sql} \
                 ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?"
            );
            binds.push(Bind::U64(u64::from(limit)));
            let query = bind_all(state.store.client().query(&sql), binds);
            let rows = timed(&state, "failed to query http events", async move {
                query.fetch_all::<HttpRow>().await
            })
            .await?;
            let next_cursor = page_cursor(
                rows.len(),
                limit,
                rows.last().map(|row| {
                    encode_flow_cursor(row.ts.timestamp_micros(), row.flow_id, &row.sensor_id)
                }),
            );
            (
                rows.into_iter().map(HttpRow::into_item).collect(),
                next_cursor,
            )
        }
        other => {
            return Err(ApiError::invalid_argument(
                "event_type",
                format!("unknown event type {other:?}; expected dns, tls or http"),
            ));
        }
    };

    Ok(Json(EventListResponse { items, next_cursor }))
}

fn page_cursor(rows: usize, limit: u32, last: Option<String>) -> Option<String> {
    if rows as u32 == limit { last } else { None }
}

/// `from`, `to` and `sensor_id` are shared by flows and event queries.
fn push_time_and_identity(
    params: &HashMap<String, String>,
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) -> Result<(), ApiError> {
    let from = parse_time(params, "from")?;
    let to = parse_time(params, "to")?;
    if let (Some(from), Some(to)) = (from, to)
        && from >= to
    {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    if let Some(from) = from {
        conditions.push("ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(from.timestamp_micros()));
    }
    if let Some(to) = to {
        conditions.push("ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(to.timestamp_micros()));
    }
    if let Some(sensor_id) = parse_text(params, "sensor_id")? {
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(sensor_id));
    }
    Ok(())
}

// --- rows -----------------------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct FlowRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    community_id: String,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    flow_state: String,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_start: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_end: DateTime<Utc>,
    pcap_ref: String,
}

impl FlowRow {
    fn into_item(self) -> FlowItem {
        FlowItem {
            ts: rfc3339(self.ts),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            community_id: self.community_id,
            src_ip: display_ip(&self.src_ip),
            src_port: self.src_port,
            dest_ip: display_ip(&self.dest_ip),
            dest_port: self.dest_port,
            proto: self.proto,
            app_proto: self.app_proto,
            flow_state: self.flow_state,
            bytes_toserver: self.bytes_toserver,
            bytes_toclient: self.bytes_toclient,
            packets_toserver: self.packets_toserver,
            packets_toclient: self.packets_toclient,
            flow_start: rfc3339(self.flow_start),
            flow_end: rfc3339(self.flow_end),
            pcap_ref: self.pcap_ref,
        }
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DnsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    query: String,
    query_type: String,
    rcode: String,
    answers: Vec<String>,
}

impl DnsRow {
    fn into_item(self) -> EventItem {
        EventItem {
            kind: "dns".to_owned(),
            ts: rfc3339(self.ts),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            src_ip: display_ip(&self.src_ip),
            src_port: self.src_port,
            dest_ip: display_ip(&self.dest_ip),
            dest_port: self.dest_port,
            proto: self.proto,
            app_proto: self.app_proto,
            query: Some(self.query),
            query_type: Some(self.query_type),
            rcode: Some(self.rcode),
            answers: Some(self.answers),
            sni: None,
            tls_version: None,
            ja3: None,
            ja4: None,
            subject: None,
            issuer: None,
            hostname: None,
            url: None,
            method: None,
            user_agent: None,
            status: None,
        }
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TlsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    sni: String,
    tls_version: String,
    ja3: String,
    ja4: String,
    subject: String,
    issuer: String,
}

impl TlsRow {
    fn into_item(self) -> EventItem {
        EventItem {
            kind: "tls".to_owned(),
            ts: rfc3339(self.ts),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            src_ip: display_ip(&self.src_ip),
            src_port: self.src_port,
            dest_ip: display_ip(&self.dest_ip),
            dest_port: self.dest_port,
            proto: self.proto,
            app_proto: self.app_proto,
            query: None,
            query_type: None,
            rcode: None,
            answers: None,
            sni: Some(self.sni),
            tls_version: Some(self.tls_version),
            ja3: Some(self.ja3),
            ja4: Some(self.ja4),
            subject: Some(self.subject),
            issuer: Some(self.issuer),
            hostname: None,
            url: None,
            method: None,
            user_agent: None,
            status: None,
        }
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct HttpRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    flow_id: u64,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    hostname: String,
    url: String,
    method: String,
    user_agent: String,
    status: u16,
}

impl HttpRow {
    fn into_item(self) -> EventItem {
        EventItem {
            kind: "http".to_owned(),
            ts: rfc3339(self.ts),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            src_ip: display_ip(&self.src_ip),
            src_port: self.src_port,
            dest_ip: display_ip(&self.dest_ip),
            dest_port: self.dest_port,
            proto: self.proto,
            app_proto: self.app_proto,
            query: None,
            query_type: None,
            rcode: None,
            answers: None,
            sni: None,
            tls_version: None,
            ja3: None,
            ja4: None,
            subject: None,
            issuer: None,
            hostname: Some(self.hostname),
            url: Some(self.url),
            method: Some(self.method),
            user_agent: Some(self.user_agent),
            status: Some(self.status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_cursors_include_the_sensor_id() {
        let encoded = encode_flow_cursor(1_766_000_000_123_456, 7, "sensor-a");
        let parsed = parse_flow_cursor(&encoded).unwrap();
        assert_eq!(parsed.micros, 1_766_000_000_123_456);
        assert_eq!(parsed.flow_id, 7);
        assert_eq!(parsed.sensor_id, "sensor-a");
        assert!(parse_flow_cursor("1:2").is_err());
        assert!(parse_flow_cursor("1:x:s").is_err());
    }

    #[test]
    fn flow_ids_serialize_as_decimal_strings() {
        let flow = FlowItem {
            ts: "2026-12-16T03:04:05.123456Z".to_owned(),
            sensor_id: "sensor-a".to_owned(),
            flow_id: 18_446_744_073_709_551_615,
            community_id: "1:test".to_owned(),
            src_ip: "10.0.0.1".to_owned(),
            src_port: 12345,
            dest_ip: "10.0.0.2".to_owned(),
            dest_port: 443,
            proto: "TCP".to_owned(),
            app_proto: "tls".to_owned(),
            flow_state: "closed".to_owned(),
            bytes_toserver: 1,
            bytes_toclient: 2,
            packets_toserver: 1,
            packets_toclient: 1,
            flow_start: "2026-12-16T03:04:05.123456Z".to_owned(),
            flow_end: "2026-12-16T03:04:06.123456Z".to_owned(),
            pcap_ref: String::new(),
        };
        assert_eq!(
            serde_json::to_value(flow).unwrap()["flow_id"],
            "18446744073709551615"
        );
        let event = EventItem {
            kind: "dns".to_owned(),
            ts: "2026-12-16T03:04:05.123456Z".to_owned(),
            sensor_id: "sensor-a".to_owned(),
            flow_id: 1_234_567_890_123_456_789,
            src_ip: "10.0.0.1".to_owned(),
            src_port: 12345,
            dest_ip: "10.0.0.2".to_owned(),
            dest_port: 53,
            proto: "UDP".to_owned(),
            app_proto: "dns".to_owned(),
            query: None,
            query_type: None,
            rcode: None,
            answers: None,
            sni: None,
            tls_version: None,
            ja3: None,
            ja4: None,
            subject: None,
            issuer: None,
            hostname: None,
            url: None,
            method: None,
            user_agent: None,
            status: None,
        };
        assert_eq!(
            serde_json::to_value(event).unwrap()["flow_id"],
            "1234567890123456789"
        );
    }

    #[test]
    fn reversed_time_ranges_are_rejected() {
        let params = HashMap::from([
            ("from".to_owned(), "2026-12-14T02:00:00Z".to_owned()),
            ("to".to_owned(), "2026-12-14T01:00:00Z".to_owned()),
        ]);
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        let error = push_time_and_identity(&params, &mut conditions, &mut binds).unwrap_err();
        assert_eq!(error.status(), axum::http::StatusCode::BAD_REQUEST);
    }
}
