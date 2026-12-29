//! Read helpers for host-compromise judgements (`compromised_alerts`).
//!
//! A host is marked compromised when the actual content of an alert's linked
//! flow (`same sensor_id` and `flow_id`) matches a high-risk rule: a response
//! payload hit (HTTP must be 2xx; non-HTTP is matched directly), or a request
//! payload hit when the flow initiator is an asset. Persisted judgements
//! exclude alerts whose current triage state is `false_positive`; the
//! false-positive ids come from the same capped `load_non_open_states` map
//! used by the dashboard (5000 rows).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use clickhouse::Row;
use serde::Deserialize;

use crate::server::AppState;

use super::alert_groups::{AlertGroupIdentity, push_group_key_predicates};
use super::alerts::AlertItem;
use super::{ApiError, Bind, bind_all, clickhouse_query_settings, dashboard, timed};

/// Alert ids whose current state is `false_positive`.
pub(crate) fn false_positive_ids(status_by_alert: &HashMap<String, String>) -> Vec<String> {
    let mut ids: Vec<String> = status_by_alert
        .iter()
        .filter(|(_, status)| status.as_str() == "false_positive")
        .map(|(alert_id, _)| alert_id.clone())
        .collect();
    ids.sort();
    ids
}

fn push_false_positive_condition(
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
    false_positive_ids: &[String],
) {
    if false_positive_ids.is_empty() {
        return;
    }
    let placeholders = vec!["?"; false_positive_ids.len()].join(", ");
    conditions.push(format!("toString(alert_id) NOT IN ({placeholders})"));
    binds.extend(false_positive_ids.iter().cloned().map(Bind::Text));
}

#[derive(Debug, Row, Deserialize)]
struct CountRow {
    n: u64,
}

/// Unique compromised assets in the overview window (no alert filters).
pub(crate) async fn count_compromised_hosts(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    false_positive_ids: &[String],
) -> Result<u64, ApiError> {
    let mut sql = String::from(
        "SELECT uniqExact(asset) AS n FROM compromised_alerts \
         ARRAY JOIN [src_asset, dst_asset] AS asset \
         WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
           AND asset != ''",
    );
    let mut binds = vec![
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
    ];
    if !false_positive_ids.is_empty() {
        let placeholders = vec!["?"; false_positive_ids.len()].join(", ");
        sql.push_str(&format!(" AND toString(alert_id) NOT IN ({placeholders})"));
        binds.extend(false_positive_ids.iter().cloned().map(Bind::Text));
    }
    sql.push_str(&clickhouse_query_settings(
        state.config.storage.clickhouse.operation_timeout_ms,
    ));
    let query = bind_all(state.store.client().query(&sql), binds);
    let row = timed(state, "failed to count compromised hosts", async move {
        query.fetch_one::<CountRow>().await
    })
    .await?;
    Ok(row.n)
}

/// Unique compromised assets for the dashboard filters and window.
pub(crate) async fn count_compromised_hosts_filtered(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    false_positive_ids: &[String],
) -> Result<u64, ApiError> {
    let mut inner_conditions = conditions.to_vec();
    let mut query_binds = binds.to_vec();
    push_false_positive_condition(&mut inner_conditions, &mut query_binds, false_positive_ids);
    query_binds.push(Bind::Micros(from.timestamp_micros()));
    query_binds.push(Bind::Micros(to.timestamp_micros()));
    let sql = format!(
        "SELECT uniqExact(asset) AS n FROM ( \
             SELECT arrayJoin(arrayConcat( \
                 if(c.src_asset != '', [c.src_asset], []), \
                 if(c.dst_asset != '', [c.dst_asset], []) \
             )) AS asset \
             FROM (SELECT alert_id, sensor_id FROM alerts{}) AS a \
             INNER JOIN ( \
                 SELECT sensor_id, alert_id, src_asset, dst_asset FROM compromised_alerts \
                 WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
                   AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
                   AND (src_asset != '' OR dst_asset != '') \
             ) AS c ON a.sensor_id = c.sensor_id AND a.alert_id = c.alert_id \
         ){settings}",
        dashboard::where_clause(&inner_conditions),
        settings = clickhouse_query_settings(state.config.storage.clickhouse.operation_timeout_ms)
    );
    let query = bind_all(state.store.client().query(&sql), query_binds);
    let row = timed(
        state,
        "failed to count filtered compromised hosts",
        async move { query.fetch_one::<CountRow>().await },
    )
    .await?;
    Ok(row.n)
}

#[derive(Debug, Row, Deserialize)]
struct GroupRow {
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dest_port: u16,
    proto: String,
}

/// Group keys on the current page that contain at least one compromised
/// (non-false-positive) alert.
pub(crate) async fn compromised_group_keys(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    page_keys: &[AlertGroupIdentity],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    false_positive_ids: &[String],
) -> Result<HashSet<AlertGroupIdentity>, ApiError> {
    if page_keys.is_empty() {
        return Ok(HashSet::new());
    }
    let mut inner_conditions = conditions.to_vec();
    let mut query_binds = binds.to_vec();
    push_group_key_predicates(page_keys, &mut inner_conditions, &mut query_binds);
    push_false_positive_condition(&mut inner_conditions, &mut query_binds, false_positive_ids);
    query_binds.push(Bind::Micros(from.timestamp_micros()));
    query_binds.push(Bind::Micros(to.timestamp_micros()));
    let sql = format!(
        "SELECT sensor_id, toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, \
         dest_port, proto FROM ( \
             SELECT a.sensor_id AS sensor_id, a.src_ip AS src_ip, a.dst_ip AS dst_ip, \
                    a.dest_port AS dest_port, a.proto AS proto \
             FROM ( \
                 SELECT alert_id, sensor_id, src_ip, dest_ip AS dst_ip, dest_port, proto \
                 FROM alerts{} \
             ) AS a \
             INNER JOIN ( \
                 SELECT sensor_id, alert_id FROM compromised_alerts \
                 WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
                   AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
             ) AS c ON a.sensor_id = c.sensor_id AND a.alert_id = c.alert_id \
         ) GROUP BY sensor_id, src_ip, dst_ip, dest_port, proto{settings}",
        dashboard::where_clause(&inner_conditions),
        settings = clickhouse_query_settings(state.config.storage.clickhouse.operation_timeout_ms)
    );
    let query = bind_all(state.store.client().query(&sql), query_binds);
    let rows = timed(
        state,
        "failed to query compromised alert groups",
        async move { query.fetch_all::<GroupRow>().await },
    )
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            AlertGroupIdentity::from_parts(
                &row.sensor_id,
                &row.src_ip,
                &row.dst_ip,
                row.dest_port,
                &row.proto,
            )
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct HitRow {
    sensor_id: String,
    alert_id: String,
}

/// Mark `AlertItem`s with persisted judgements, forcing `false` for alerts
/// whose triage status is `false_positive`.
pub(crate) async fn attach_compromise_to_items(
    state: &AppState,
    items: &mut [AlertItem],
) -> Result<(), ApiError> {
    let mut slices = [items];
    attach_compromise_to_slices(state, &mut slices).await
}

/// Batch version used by related-alert groups so one query covers every row.
pub(crate) async fn attach_compromise_to_slices(
    state: &AppState,
    slices: &mut [&mut [AlertItem]],
) -> Result<(), ApiError> {
    let mut sensors: Vec<String> = Vec::new();
    let mut sensor_seen: HashSet<String> = HashSet::new();
    let mut alert_ids: Vec<u64> = Vec::new();
    let mut alert_seen: HashSet<u64> = HashSet::new();
    let mut min_micros: Option<i64> = None;
    let mut max_micros: Option<i64> = None;
    for slice in slices.iter() {
        for item in slice.iter() {
            if sensor_seen.insert(item.sensor_id.clone()) {
                sensors.push(item.sensor_id.clone());
            }
            if alert_seen.insert(item.alert_id) {
                alert_ids.push(item.alert_id);
            }
            if let Ok(ts) = DateTime::parse_from_rfc3339(&item.ts) {
                let micros = ts.with_timezone(&Utc).timestamp_micros();
                min_micros = Some(min_micros.map_or(micros, |value| value.min(micros)));
                max_micros = Some(max_micros.map_or(micros, |value| value.max(micros)));
            }
        }
    }
    if sensors.is_empty() || alert_ids.is_empty() {
        return Ok(());
    }
    let Some((min_micros, max_micros)) = min_micros.zip(max_micros) else {
        for slice in slices.iter_mut() {
            for item in slice.iter_mut() {
                item.host_compromised = false;
            }
        }
        return Ok(());
    };
    sensors.sort();
    alert_ids.sort_unstable();
    let sensor_placeholders = vec!["?"; sensors.len()].join(", ");
    let alert_placeholders = vec!["?"; alert_ids.len()].join(", ");
    let sql = format!(
        "SELECT sensor_id, toString(alert_id) AS alert_id FROM compromised_alerts \
         WHERE sensor_id IN ({sensor_placeholders}) \
           AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
           AND alert_id IN ({alert_placeholders}){settings}",
        settings = clickhouse_query_settings(state.config.storage.clickhouse.operation_timeout_ms)
    );
    let mut binds: Vec<Bind> = sensors.into_iter().map(Bind::Text).collect();
    binds.push(Bind::Micros(min_micros));
    binds.push(Bind::Micros(max_micros));
    binds.extend(alert_ids.into_iter().map(Bind::U64));
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query compromised alerts", async move {
        query.fetch_all::<HitRow>().await
    })
    .await?;
    let hits: HashSet<(String, String)> = rows
        .into_iter()
        .map(|row| (row.sensor_id, row.alert_id))
        .collect();
    for slice in slices.iter_mut() {
        for item in slice.iter_mut() {
            let key = (item.sensor_id.clone(), item.alert_id.to_string());
            item.host_compromised =
                item.triage_status.as_deref() != Some("false_positive") && hits.contains(&key);
        }
    }
    Ok(())
}
