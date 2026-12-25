//! Flow search and application-layer events (`dns`, `tls`, `http`).

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::server::AppState;

use super::{
    ApiError, Bind, CidrRange, bind_all, display_ip, parse_cidr_param, parse_ip_filter,
    parse_limit, parse_port_filter, parse_text, parse_text_bounded, parse_time, parse_u64, rfc3339,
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

/// Address and port filters shared by flows and events.
#[derive(Debug, Default, Clone)]
struct AddressPortFilters {
    /// Matches `src_ip` or `dest_ip`.
    ip: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    /// Matches `src_port` or `dest_port`.
    port: Option<u16>,
}

impl AddressPortFilters {
    fn from_params(params: &HashMap<String, String>) -> Result<Self, ApiError> {
        Ok(Self {
            ip: parse_ip_filter(params, "ip")?,
            src_ip: parse_ip_filter(params, "src_ip")?,
            dst_ip: parse_ip_filter(params, "dst_ip")?,
            src_port: parse_port_filter(params, "src_port")?,
            dst_port: parse_port_filter(params, "dst_port")?,
            port: parse_port_filter(params, "port")?,
        })
    }

    /// Append the conditions and their binds, in the same order. Columns are
    /// qualified with the table name so the `toString(src_ip) AS src_ip`
    /// projection alias cannot shadow them in `WHERE`.
    fn push(&self, table: &str, conditions: &mut Vec<String>, binds: &mut Vec<Bind>) {
        if let Some(ip) = &self.ip {
            conditions.push(format!(
                "({table}.src_ip = toIPv6(?) OR {table}.dest_ip = toIPv6(?))"
            ));
            binds.push(Bind::Text(ip.clone()));
            binds.push(Bind::Text(ip.clone()));
        }
        if let Some(src_ip) = &self.src_ip {
            conditions.push(format!("{table}.src_ip = toIPv6(?)"));
            binds.push(Bind::Text(src_ip.clone()));
        }
        if let Some(dst_ip) = &self.dst_ip {
            conditions.push(format!("{table}.dest_ip = toIPv6(?)"));
            binds.push(Bind::Text(dst_ip.clone()));
        }
        if let Some(src_port) = self.src_port {
            conditions.push(format!("{table}.src_port = ?"));
            binds.push(Bind::U16(src_port));
        }
        if let Some(dst_port) = self.dst_port {
            conditions.push(format!("{table}.dest_port = ?"));
            binds.push(Bind::U16(dst_port));
        }
        if let Some(port) = self.port {
            conditions.push(format!("({table}.src_port = ? OR {table}.dest_port = ?)"));
            binds.push(Bind::U16(port));
            binds.push(Bind::U16(port));
        }
    }
}

/// Maximum UTF-8 byte length of the `proto` and `app_proto` filters.
const MAX_PROTO_BYTES: usize = 64;
/// Maximum UTF-8 byte length of the `domain` filter (RFC 1035 name limit).
const MAX_DOMAIN_BYTES: usize = 253;

/// Filters accepted by `GET /api/v1/flows` besides the shared time/identity
/// parameters. `proto` and `app_proto` are exact-match and case-sensitive.
#[derive(Debug, Default, Clone)]
struct FlowFilters {
    address: AddressPortFilters,
    proto: Option<String>,
    app_proto: Option<String>,
    /// Single CIDR range; matches flows whose src or dst address falls inside.
    cidr: Option<CidrRange>,
}

impl FlowFilters {
    fn from_params(params: &HashMap<String, String>) -> Result<Self, ApiError> {
        Ok(Self {
            address: AddressPortFilters::from_params(params)?,
            proto: parse_text_bounded(params, "proto", MAX_PROTO_BYTES)?,
            app_proto: parse_text_bounded(params, "app_proto", MAX_PROTO_BYTES)?,
            cidr: parse_cidr_param(params, "cidr")?,
        })
    }

    fn push(&self, conditions: &mut Vec<String>, binds: &mut Vec<Bind>) {
        self.address.push("flows", conditions, binds);
        if let Some(cidr) = &self.cidr {
            conditions.push(
                "((flows.src_ip >= toIPv6(?) AND flows.src_ip <= toIPv6(?)) \
                 OR (flows.dest_ip >= toIPv6(?) AND flows.dest_ip <= toIPv6(?)))"
                    .to_owned(),
            );
            binds.push(Bind::Text(cidr.start.clone()));
            binds.push(Bind::Text(cidr.end.clone()));
            binds.push(Bind::Text(cidr.start.clone()));
            binds.push(Bind::Text(cidr.end.clone()));
        }
        if let Some(proto) = &self.proto {
            conditions.push("proto = ?".to_owned());
            binds.push(Bind::Text(proto.clone()));
        }
        if let Some(app_proto) = &self.app_proto {
            conditions.push("app_proto = ?".to_owned());
            binds.push(Bind::Text(app_proto.clone()));
        }
    }
}

/// Filters accepted by `GET /api/v1/events/{event_type}` besides the shared
/// time/identity parameters. `domain` maps to the table's own name column
/// case-insensitively: DNS `query`, TLS `sni` or HTTP `hostname`.
#[derive(Debug, Default, Clone)]
struct EventFilters {
    address: AddressPortFilters,
    domain: Option<String>,
}

impl EventFilters {
    fn from_params(params: &HashMap<String, String>) -> Result<Self, ApiError> {
        Ok(Self {
            address: AddressPortFilters::from_params(params)?,
            domain: parse_text_bounded(params, "domain", MAX_DOMAIN_BYTES)?,
        })
    }

    fn push(
        &self,
        table: &str,
        domain_column: &str,
        conditions: &mut Vec<String>,
        binds: &mut Vec<Bind>,
    ) {
        self.address.push(table, conditions, binds);
        if let Some(domain) = &self.domain {
            conditions.push(format!("lower({domain_column}) = lower(?)"));
            binds.push(Bind::Text(domain.clone()));
        }
    }
}

/// Static query text plus its ordered binds and page size. Kept separate from
/// the handler so construction, placeholder order and parameterization can be
/// unit tested without ClickHouse.
#[derive(Debug)]
struct BuiltQuery {
    sql: String,
    binds: Vec<Bind>,
    limit: u32,
}

fn build_flows_query(params: &HashMap<String, String>) -> Result<BuiltQuery, ApiError> {
    let limit = parse_limit(params, super::DEFAULT_LIMIT)?;
    let filters = FlowFilters::from_params(params)?;
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    push_time_and_identity(params, &mut conditions, &mut binds)?;
    if let Some(flow_id) = parse_u64(params, "flow_id")? {
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(flow_id));
    }
    filters.push(&mut conditions, &mut binds);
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
    Ok(BuiltQuery { sql, binds, limit })
}

/// Table-specific projection and domain column for each event kind.
fn event_kind(kind: &str) -> Result<(&'static str, &'static str, &'static str), ApiError> {
    match kind {
        "dns" => Ok(("dns", "query, query_type, rcode, answers", "query")),
        "tls" => Ok(("tls", "sni, tls_version, ja3, ja4, subject, issuer", "sni")),
        "http" => Ok((
            "http",
            "hostname, url, method, user_agent, status",
            "hostname",
        )),
        other => Err(ApiError::invalid_argument(
            "event_type",
            format!("unknown event type {other:?}; expected dns, tls or http"),
        )),
    }
}

fn build_events_query(
    kind: &str,
    params: &HashMap<String, String>,
) -> Result<BuiltQuery, ApiError> {
    let (table, columns, domain_column) = event_kind(kind)?;
    let limit = parse_limit(params, super::DEFAULT_LIMIT)?;
    let filters = EventFilters::from_params(params)?;
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    push_time_and_identity(params, &mut conditions, &mut binds)?;
    if let Some(flow_id) = parse_u64(params, "flow_id")? {
        conditions.push("flow_id = ?".to_owned());
        binds.push(Bind::U64(flow_id));
    }
    filters.push(table, domain_column, &mut conditions, &mut binds);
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
    let sql = format!(
        "SELECT {ADDRESS}, {columns} FROM {table}{where_sql} \
         ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?"
    );
    binds.push(Bind::U64(u64::from(limit)));
    Ok(BuiltQuery { sql, binds, limit })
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
        ("flow_id" = Option<String>, Query, description = "Only this flow (decimal u64 string)"),
        ("ip" = Option<String>, Query, description = "Exact address matching src_ip or dest_ip (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("cidr" = Option<String>, Query, description = "Single IPv4 or IPv6 address or CIDR; matches flows whose src_ip or dest_ip falls inside the range (bare address means /32 or /128; zero-length prefixes are rejected); ANDed with other filters"),
        ("src_port" = Option<u16>, Query, description = "Exact source port, 0-65535", minimum = 0, maximum = 65535),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535", minimum = 0, maximum = 65535),
        ("port" = Option<u16>, Query, description = "Exact port matching src_port or dest_port, 0-65535", minimum = 0, maximum = 65535),
        ("proto" = Option<String>, Query, description = "Exact, case-sensitive transport protocol, e.g. TCP or UDP; at most 64 UTF-8 bytes"),
        ("app_proto" = Option<String>, Query, description = "Exact, case-sensitive application protocol, e.g. tls or http; at most 64 UTF-8 bytes")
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
    let built = build_flows_query(&params)?;
    let limit = built.limit;
    let query = bind_all(state.store.client().query(&built.sql), built.binds);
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
        ("flow_id" = Option<String>, Query, description = "Only this flow (decimal u64 string)"),
        ("ip" = Option<String>, Query, description = "Exact address matching src_ip or dest_ip (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("src_port" = Option<u16>, Query, description = "Exact source port, 0-65535", minimum = 0, maximum = 65535),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535", minimum = 0, maximum = 65535),
        ("port" = Option<u16>, Query, description = "Exact port matching src_port or dest_port, 0-65535", minimum = 0, maximum = 65535),
        ("domain" = Option<String>, Query, description = "Domain matching the table's name column case-insensitively: DNS query, TLS SNI or HTTP hostname; at most 253 UTF-8 bytes")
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
    let built = build_events_query(&kind, &params)?;
    let limit = built.limit;
    let sql = built.sql;

    let (items, next_cursor) = match kind.as_str() {
        "dns" => {
            let query = bind_all(state.store.client().query(&sql), built.binds);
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
            let query = bind_all(state.store.client().query(&sql), built.binds);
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
            let query = bind_all(state.store.client().query(&sql), built.binds);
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
            // `build_events_query` already rejected unknown kinds; this keeps
            // the match exhaustive without a second validation branch.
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

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn expect_text(bind: &Bind, expected: &str) {
        match bind {
            Bind::Text(value) => assert_eq!(value, expected),
            other => panic!("expected text bind {expected:?}, got {other:?}"),
        }
    }

    fn expect_u16(bind: &Bind, expected: u16) {
        match bind {
            Bind::U16(value) => assert_eq!(*value, expected),
            other => panic!("expected u16 bind {expected}, got {other:?}"),
        }
    }

    fn assert_invalid_field(error: ApiError, field: &str) {
        assert_eq!(error.status(), axum::http::StatusCode::BAD_REQUEST);
        let rendered = format!("{error:?}");
        assert!(
            rendered.contains(&format!("field: Some(\"{field}\")")),
            "expected field {field}, got {rendered}"
        );
    }

    #[test]
    fn cidr_filter_is_validated_and_anded_with_flow_filters() {
        let built =
            build_flows_query(&params(&[("cidr", "10.1.2.3/16"), ("ip", "10.1.0.5")])).unwrap();
        assert!(
            built.sql.contains(
                "((flows.src_ip >= toIPv6(?) AND flows.src_ip <= toIPv6(?)) OR (flows.dest_ip >= toIPv6(?) AND flows.dest_ip <= toIPv6(?)))"
            ),
            "{}",
            built.sql
        );
        assert!(
            built
                .sql
                .contains("(flows.src_ip = toIPv6(?) OR flows.dest_ip = toIPv6(?))"),
            "{}",
            built.sql
        );
        // limits + ip(2) + cidr(4)
        assert_eq!(built.binds.len(), 1 + 2 + 4);
        for bad in ["", "not-a-cidr", "10.0.0.0/0", "::/0", "10.0.0.0/33"] {
            let error = build_flows_query(&params(&[("cidr", bad)])).unwrap_err();
            assert_invalid_field(error, "cidr");
        }
    }

    #[test]
    fn flow_filters_are_parameterized_and_bound_in_order() {
        let query = params(&[
            ("from", "2026-12-14T01:00:00Z"),
            ("to", "2026-12-14T02:00:00Z"),
            ("sensor_id", "sensor-a"),
            ("flow_id", "123"),
            ("ip", "::ffff:10.0.0.1"),
            ("src_ip", "10.0.0.2"),
            ("dst_ip", "2001:0DB8::1"),
            ("src_port", "12345"),
            ("dst_port", "443"),
            ("port", "53"),
            ("proto", "TCP"),
            ("app_proto", "tls"),
            ("cursor", "1765680000123456:7:sensor-a"),
            ("limit", "25"),
        ]);
        let built = build_flows_query(&query).unwrap();
        for fragment in [
            "FROM flows WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC')",
            "ts < fromUnixTimestamp64Micro(?, 'UTC')",
            "sensor_id = ?",
            "flow_id = ?",
            "(flows.src_ip = toIPv6(?) OR flows.dest_ip = toIPv6(?))",
            "flows.src_ip = toIPv6(?)",
            "flows.dest_ip = toIPv6(?)",
            "flows.src_port = ?",
            "flows.dest_port = ?",
            "(flows.src_port = ? OR flows.dest_port = ?)",
            "proto = ?",
            "app_proto = ?",
            "(toUnixTimestamp64Micro(ts), flow_id, sensor_id) < (?, ?, ?)",
            "ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT ?",
        ] {
            assert!(
                built.sql.contains(fragment),
                "missing {fragment}: {}",
                built.sql
            );
        }
        assert_eq!(built.limit, 25);
        assert_eq!(built.binds.len(), 18);
        let from_micros = DateTime::parse_from_rfc3339("2026-12-14T01:00:00Z")
            .unwrap()
            .timestamp_micros();
        let to_micros = DateTime::parse_from_rfc3339("2026-12-14T02:00:00Z")
            .unwrap()
            .timestamp_micros();
        assert!(matches!(built.binds[0], Bind::Micros(value) if value == from_micros));
        assert!(matches!(built.binds[1], Bind::Micros(value) if value == to_micros));
        expect_text(&built.binds[2], "sensor-a");
        assert!(matches!(built.binds[3], Bind::U64(123)));
        // IPv4-mapped IPv6 canonicalizes to dotted IPv4; IPv6 is compressed.
        expect_text(&built.binds[4], "10.0.0.1");
        expect_text(&built.binds[5], "10.0.0.1");
        expect_text(&built.binds[6], "10.0.0.2");
        expect_text(&built.binds[7], "2001:db8::1");
        expect_u16(&built.binds[8], 12345);
        expect_u16(&built.binds[9], 443);
        expect_u16(&built.binds[10], 53);
        expect_u16(&built.binds[11], 53);
        expect_text(&built.binds[12], "TCP");
        expect_text(&built.binds[13], "tls");
        assert!(matches!(
            built.binds[14],
            Bind::Micros(1_765_680_000_123_456)
        ));
        assert!(matches!(built.binds[15], Bind::U64(7)));
        expect_text(&built.binds[16], "sensor-a");
        assert!(matches!(built.binds[17], Bind::U64(25)));
    }

    #[test]
    fn filter_values_are_bound_and_never_interpolated_into_sql() {
        let query = params(&[
            ("proto", "TCP' OR 1=1 --"),
            ("app_proto", "http) OR (1=1"),
            ("port", "0"),
        ]);
        let built = build_flows_query(&query).unwrap();
        assert!(!built.sql.contains("OR 1=1"), "{}", built.sql);
        assert!(!built.sql.contains("TCP'"), "{}", built.sql);
        assert!(!built.sql.contains("http)"), "{}", built.sql);
        expect_u16(&built.binds[0], 0);
        expect_u16(&built.binds[1], 0);
        expect_text(&built.binds[2], "TCP' OR 1=1 --");
        expect_text(&built.binds[3], "http) OR (1=1");
        assert!(matches!(built.binds[4], Bind::U64(50)));

        let error = build_flows_query(&params(&[("src_ip", "10.0.0.1' OR 1=1 --")])).unwrap_err();
        assert_invalid_field(error, "src_ip");
    }

    #[test]
    fn event_domain_maps_to_each_table_column() {
        let query = params(&[
            ("ip", "10.0.0.1"),
            ("port", "443"),
            ("domain", "example.com"),
            ("limit", "10"),
        ]);
        for (kind, column) in [
            ("dns", "lower(query) = lower(?)"),
            ("tls", "lower(sni) = lower(?)"),
            ("http", "lower(hostname) = lower(?)"),
        ] {
            let built = build_events_query(kind, &query).unwrap();
            assert!(
                built.sql.contains(&format!("FROM {kind} WHERE")),
                "{}",
                built.sql
            );
            assert!(built.sql.contains(&format!(
                "({kind}.src_ip = toIPv6(?) OR {kind}.dest_ip = toIPv6(?))"
            )));
            assert!(
                built
                    .sql
                    .contains(&format!("({kind}.src_port = ? OR {kind}.dest_port = ?)"))
            );
            assert!(built.sql.contains(column), "{kind}: {}", built.sql);
            assert!(built.sql.ends_with("LIMIT ?"));
            assert_eq!(built.limit, 10);
            assert_eq!(built.binds.len(), 6);
            expect_text(&built.binds[0], "10.0.0.1");
            expect_text(&built.binds[1], "10.0.0.1");
            expect_u16(&built.binds[2], 443);
            expect_u16(&built.binds[3], 443);
            expect_text(&built.binds[4], "example.com");
            assert!(matches!(built.binds[5], Bind::U64(10)));
        }

        let error = build_events_query("ssh", &query).unwrap_err();
        assert_invalid_field(error, "event_type");
    }

    #[test]
    fn event_address_port_and_cursor_filters_use_placeholders() {
        let query = params(&[
            ("src_ip", "10.0.0.2"),
            ("dst_ip", "10.0.0.3"),
            ("src_port", "1234"),
            ("dst_port", "80"),
            ("flow_id", "9"),
            ("cursor", "10:11:sensor-a"),
            ("limit", "500"),
        ]);
        let built = build_events_query("dns", &query).unwrap();
        for fragment in [
            "dns.src_ip = toIPv6(?)",
            "dns.dest_ip = toIPv6(?)",
            "dns.src_port = ?",
            "dns.dest_port = ?",
            "flow_id = ?",
            "(toUnixTimestamp64Micro(ts), flow_id, sensor_id) < (?, ?, ?)",
        ] {
            assert!(
                built.sql.contains(fragment),
                "missing {fragment}: {}",
                built.sql
            );
        }
        assert_eq!(built.limit, 500);
        assert_eq!(built.binds.len(), 9);
        assert!(matches!(built.binds[0], Bind::U64(9)));
        expect_text(&built.binds[1], "10.0.0.2");
        expect_text(&built.binds[2], "10.0.0.3");
        expect_u16(&built.binds[3], 1234);
        expect_u16(&built.binds[4], 80);
        assert!(matches!(built.binds[5], Bind::Micros(10)));
        assert!(matches!(built.binds[6], Bind::U64(11)));
        expect_text(&built.binds[7], "sensor-a");
        assert!(matches!(built.binds[8], Bind::U64(500)));
    }

    #[test]
    fn invalid_flow_and_event_filters_are_rejected() {
        let common = [
            ("ip", "not-an-ip"),
            ("ip", "10.0.0.0/24"),
            ("ip", ""),
            ("ip", "   "),
            ("src_ip", "2001:::1"),
            ("src_ip", ""),
            ("dst_ip", "999.1.1.1"),
            ("dst_ip", " "),
            ("src_port", "65536"),
            ("src_port", "abc"),
            ("src_port", ""),
            ("dst_port", "-1"),
            ("port", "65536"),
            ("port", "?80"),
            ("limit", "0"),
            ("cursor", "1:2"),
        ];
        for (field, value) in common {
            let query = params(&[(field, value)]);
            let error = build_flows_query(&query).unwrap_err();
            assert_invalid_field(error, field);
            let error = build_events_query("dns", &query).unwrap_err();
            assert_invalid_field(error, field);
        }
        for (field, value) in [("proto", ""), ("proto", "   "), ("app_proto", "")] {
            let error = build_flows_query(&params(&[(field, value)])).unwrap_err();
            assert_invalid_field(error, field);
        }
        let error = build_events_query("dns", &params(&[("domain", "  ")])).unwrap_err();
        assert_invalid_field(error, "domain");
        let error = build_events_query("dns", &params(&[("domain", "")])).unwrap_err();
        assert_invalid_field(error, "domain");
        let error = build_flows_query(&params(&[("proto", " ")])).unwrap_err();
        assert_invalid_field(error, "proto");
    }

    #[test]
    fn text_filter_lengths_are_utf8_byte_limits() {
        // 64-byte proto/app_proto limit, including multi-byte characters.
        for field in ["proto", "app_proto"] {
            let ok64 = "a".repeat(MAX_PROTO_BYTES);
            let too_long65 = "a".repeat(MAX_PROTO_BYTES + 1);
            assert!(build_flows_query(&params(&[(field, &ok64)])).is_ok());
            let error = build_flows_query(&params(&[(field, &too_long65)])).unwrap_err();
            assert_invalid_field(error, field);
            let ok_multibyte = "é".repeat(MAX_PROTO_BYTES / 2);
            let too_long_multibyte = "é".repeat(MAX_PROTO_BYTES / 2 + 1);
            assert!(build_flows_query(&params(&[(field, &ok_multibyte)])).is_ok());
            let error = build_flows_query(&params(&[(field, &too_long_multibyte)])).unwrap_err();
            assert_invalid_field(error, field);
        }
        // 253-byte domain limit, counted in UTF-8 bytes.
        let ok_domain = "a".repeat(MAX_DOMAIN_BYTES);
        let too_long_domain = "a".repeat(MAX_DOMAIN_BYTES + 1);
        for kind in ["dns", "tls", "http"] {
            assert!(build_events_query(kind, &params(&[("domain", &ok_domain)])).is_ok());
            let error =
                build_events_query(kind, &params(&[("domain", &too_long_domain)])).unwrap_err();
            assert_invalid_field(error, "domain");
            let ok_multibyte = "域".repeat(MAX_DOMAIN_BYTES / 3);
            let too_long_multibyte = "域".repeat(MAX_DOMAIN_BYTES / 3 + 1);
            assert!(build_events_query(kind, &params(&[("domain", &ok_multibyte)])).is_ok());
            let error =
                build_events_query(kind, &params(&[("domain", &too_long_multibyte)])).unwrap_err();
            assert_invalid_field(error, "domain");
        }
    }

    #[test]
    fn page_cursor_is_only_emitted_when_the_page_is_full() {
        let cursor = Some("10:11:sensor-a".to_owned());
        assert_eq!(page_cursor(2, 2, cursor.clone()), cursor);
        assert_eq!(page_cursor(1, 2, cursor.clone()), None);
        assert_eq!(page_cursor(0, 50, cursor), None);
    }
}
