//! Server-sent events for new alerts (`GET /api/v1/stream/alerts`).
//!
//! # Why it polls ClickHouse
//!
//! The canonical trigger is "after the alert insert succeeded", which lives in
//! `store::clickhouse_writer`. That file is owned by the syslog slice, so this
//! module does not touch it and does not ask `server::serve` for a channel
//! either. Instead one poller per process reads the newest rows with a keyset
//! cursor every [`POLL_INTERVAL`] and fans them out to every subscriber
//! through a `broadcast` channel.
//!
//! The cost is bounded on purpose: one query per interval for the whole
//! process (not one per connection), it only reads rows newer than the cursor
//! and the added `ts >= cursor` predicate keeps ClickHouse on the current
//! partition. The trade-off against a writer callback is up to one interval
//! of latency and one small query per two seconds; a later slice can hand the
//! writer's post-insert hook a sender and delete the poller.
//!
//! Reconnecting clients pass `Last-Event-ID`; the last [`BUFFER_SIZE`] alerts
//! are kept in memory so a short disconnect does not lose events. A client
//! that falls further behind gets a `lag` event and must refetch the list
//! endpoint.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::server::AppState;
use crate::store::ClickHouseStore;

use super::alerts::{ALERT_COLUMNS, AlertItem, AlertRow};
use super::{Bind, bind_all};

/// How often the poller asks ClickHouse for new alerts.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Rows one poll may return; a full batch is followed immediately by another.
const POLL_BATCH: u64 = 200;
/// Alerts kept for `Last-Event-ID` replay and the broadcast channel depth.
const BUFFER_SIZE: usize = 256;
/// Comment interval so intermediaries keep the connection open.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// One alert plus the sort key used to detect duplicates on reconnect.
#[derive(Clone)]
struct StreamItem {
    micros: i64,
    item: Arc<AlertItem>,
}

/// Shared state of the process-wide stream.
struct Shared {
    sender: broadcast::Sender<StreamItem>,
    buffer: Mutex<VecDeque<StreamItem>>,
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

/// The process-wide stream, started on the first subscriber.
fn shared(state: &AppState) -> Arc<Shared> {
    SHARED
        .get_or_init(|| {
            let (sender, _) = broadcast::channel(BUFFER_SIZE);
            let shared = Arc::new(Shared {
                sender,
                buffer: Mutex::new(VecDeque::with_capacity(BUFFER_SIZE)),
            });
            tokio::spawn(poll(
                Arc::clone(&state.store),
                super::query_timeout(state),
                Arc::clone(&shared),
            ));
            shared
        })
        .clone()
}

/// Keep the newest `BUFFER_SIZE` alerts and hand each one to the subscribers.
fn publish(shared: &Shared, item: StreamItem) {
    if let Ok(mut buffer) = shared.buffer.lock() {
        if buffer.len() >= BUFFER_SIZE {
            buffer.pop_front();
        }
        buffer.push_back(item.clone());
    }
    // `send` fails when nobody is listening; that is the normal idle state.
    let _ = shared.sender.send(item);
}

/// Poll `alerts` for rows newer than the cursor and publish them in order.
async fn poll(store: Arc<ClickHouseStore>, timeout: Duration, shared: Arc<Shared>) {
    // Seed at the current time so only alerts inserted after the stream
    // started are pushed; existing alerts are fetched through `/alerts`.
    let mut last = (chrono::Utc::now().timestamp_micros(), 0_u64);
    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts \
         WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND (toUnixTimestamp64Micro(ts), alert_id) > (?, ?) \
         ORDER BY ts ASC, alert_id ASC LIMIT {POLL_BATCH}"
    );

    loop {
        let query = bind_all(
            store.client().query(&sql),
            vec![
                Bind::Micros(last.0),
                Bind::Micros(last.0),
                Bind::U64(last.1),
            ],
        );
        let rows = match tokio::time::timeout(timeout, query.fetch_all::<AlertRow>()).await {
            Ok(Ok(rows)) => rows,
            Ok(Err(err)) => {
                tracing::debug!(target: "sentinel::api", "alert stream poll failed: {err}");
                Vec::new()
            }
            Err(_) => {
                tracing::debug!(
                    target: "sentinel::api",
                    "alert stream poll timed out after {} ms",
                    timeout.as_millis()
                );
                Vec::new()
            }
        };

        let full_batch = rows.len() as u64 == POLL_BATCH;
        for row in rows {
            let micros = row.ts.timestamp_micros();
            last = (micros, row.alert_id);
            publish(
                &shared,
                StreamItem {
                    micros,
                    item: Arc::new(row.into_item()),
                },
            );
        }

        if !full_batch {
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

/// Events to replay for a reconnecting client.
fn replay(shared: &Shared, last_event_id: Option<u64>) -> Vec<StreamItem> {
    let Ok(buffer) = shared.buffer.lock() else {
        return Vec::new();
    };
    let start = match last_event_id {
        // The id is still buffered: continue right after it.
        Some(id) => buffer
            .iter()
            .position(|item| item.item.alert_id == id)
            .map_or(0, |position| position + 1),
        // No id: the client is new and only wants what happens next; the
        // buffer is not replayed for a fresh connection.
        None => return Vec::new(),
    };
    buffer.iter().skip(start).cloned().collect()
}

fn event(item: &StreamItem) -> Event {
    Event::default()
        .id(item.item.alert_id.to_string())
        .event("alert")
        .data(serde_json::to_string(&*item.item).unwrap_or_else(|_| "{}".to_owned()))
}

/// `GET /api/v1/stream/alerts`.
///
/// Two SSE event types are emitted: `alert` with an [`AlertItem`] body and
/// `lag` with `{"skipped": n}` when a subscriber missed events. The `id` of an
/// `alert` event is its `alert_id`, which is what `Last-Event-ID` sends back.
#[utoipa::path(
    get,
    path = "/api/v1/stream/alerts",
    tag = "stream",
    params(
        ("Last-Event-ID" = Option<String>, Header, description = "Last alert id received; buffered alerts after it are replayed")
    ),
    responses(
        (status = 200, description = "SSE stream of `alert` and `lag` events", content_type = "text/event-stream"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn alerts_stream(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());

    let shared = shared(&state);
    let mut receiver = shared.sender.subscribe();
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    let pending = replay(&shared, last_event_id);

    tokio::spawn(async move {
        let mut last_sent: Option<(i64, u64)> = None;
        let emit = |item: StreamItem, last_sent: &mut Option<(i64, u64)>| {
            let key = (item.micros, item.item.alert_id);
            if last_sent.is_some_and(|last| key <= last) {
                return None;
            }
            *last_sent = Some(key);
            Some(event(&item))
        };

        for item in pending {
            let Some(event) = emit(item, &mut last_sent) else {
                continue;
            };
            if tx.send(Ok(event)).await.is_err() {
                return;
            }
        }

        loop {
            match receiver.recv().await {
                Ok(item) => {
                    let Some(event) = emit(item, &mut last_sent) else {
                        continue;
                    };
                    if tx.send(Ok(event)).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let lag = Event::default()
                        .event("lag")
                        .data(format!("{{\"skipped\":{skipped}}}"));
                    if tx.send(Ok(lag)).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });

    let mut response = Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE).text("keep-alive"))
        .into_response();
    // nginx and friends buffer proxied responses by default.
    response.headers_mut().insert(
        "x-accel-buffering",
        axum::http::HeaderValue::from_static("no"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(alert_id: u64, micros: i64) -> StreamItem {
        StreamItem {
            micros,
            item: Arc::new(AlertItem {
                alert_id,
                ts: "2026-12-14T03:04:05.000000Z".to_owned(),
                sensor_id: "s".to_owned(),
                flow_id: 1,
                community_id: String::new(),
                src_ip: "10.0.0.1".to_owned(),
                src_port: 1,
                dest_ip: "10.0.0.2".to_owned(),
                dest_port: 2,
                proto: "TCP".to_owned(),
                app_proto: "http".to_owned(),
                signature_id: 1,
                signature: "sig".to_owned(),
                category: "cat".to_owned(),
                severity: 2,
                action: "allowed".to_owned(),
                event_type: "other".to_owned(),
                src_country: String::new(),
                src_asn: 0,
                dst_country: String::new(),
                dst_asn: 0,
                mitre_tactic_id: String::new(),
                mitre_tactic_name: String::new(),
                mitre_technique_id: String::new(),
                mitre_technique_name: String::new(),
                tags: Vec::new(),
                cve: Vec::new(),
                src_asset: String::new(),
                dst_asset: String::new(),
                asset_group: String::new(),
                criticality: String::new(),
                pcap_ref: String::new(),
            }),
        }
    }

    fn buffer(ids: &[u64]) -> Shared {
        let (sender, _) = broadcast::channel(BUFFER_SIZE);
        let shared = Shared {
            sender,
            buffer: Mutex::new(VecDeque::new()),
        };
        for (index, id) in ids.iter().enumerate() {
            publish(&shared, item(*id, index as i64));
        }
        shared
    }

    #[test]
    fn a_new_client_gets_no_history() {
        let shared = buffer(&[1, 2, 3]);
        assert!(replay(&shared, None).is_empty());
    }

    #[test]
    fn last_event_id_continues_right_after_the_id() {
        let shared = buffer(&[1, 2, 3]);
        let replayed = replay(&shared, Some(2));
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].item.alert_id, 3);
    }

    #[test]
    fn an_unknown_last_event_id_replays_the_buffer() {
        let shared = buffer(&[1, 2, 3]);
        let replayed = replay(&shared, Some(99));
        assert_eq!(replayed.len(), 3);
    }

    #[test]
    fn the_buffer_keeps_only_the_newest_entries() {
        let ids: Vec<u64> = (0..(BUFFER_SIZE as u64 + 10)).collect();
        let shared = buffer(&ids);
        let buffer = shared.buffer.lock().unwrap();
        assert_eq!(buffer.len(), BUFFER_SIZE);
        assert_eq!(buffer.front().unwrap().item.alert_id, 10);
    }
}
