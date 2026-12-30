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
//! are kept in memory so a short disconnect does not lose events. When the id
//! is no longer in the buffer the client gets a `lag` event first and then the
//! buffered alerts, so it knows to refetch the list endpoint for the gap.
//!
//! # Cursor and late arrivals
//!
//! The poller tracks a timestamp watermark and re-scans a [`LATE_GRACE`]
//! window behind it on every poll, deduplicating `(ts, sensor_id, alert_id)`
//! keys. Starting the clock at `now - LATE_GRACE` and keeping the window
//! catches alerts inserted late (spool replay, small clock skew) up to
//! [`LATE_GRACE`] old. Events older than the grace window are not recovered by
//! the stream and are meant to be fetched through `/api/v1/alerts`.
//!
//! Each connection re-checks its session/token against SQLite every
//! [`AUTH_RECHECK`], so a logout, revocation or account disable closes the
//! stream within that interval.

use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Extension;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use chrono::SecondsFormat;
use sqlx::SqlitePool;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::auth::{AuthVia, Principal};
use crate::labels::SignatureLabels;
use crate::server::{AppState, Shutdown};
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
/// How far behind the watermark the poller re-scans for late arrivals.
const LATE_GRACE: Duration = Duration::from_secs(30);
/// How often an open stream re-checks that its credential is still valid.
const AUTH_RECHECK: Duration = Duration::from_secs(30);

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
                Arc::clone(&state.labels),
                POLL_INTERVAL,
                state.shutdown.clone(),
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

/// Poll `alerts` with a watermark and a grace window, publishing new rows.
async fn poll(
    store: Arc<ClickHouseStore>,
    timeout: Duration,
    shared: Arc<Shared>,
    labels: Arc<SignatureLabels>,
    interval: Duration,
    shutdown: Shutdown,
) {
    // Start one grace window in the past so delayed/replayed alerts that
    // landed just before the stream started are not lost. Existing alerts
    // older than that are fetched through `/alerts`.
    let mut watermark = chrono::Utc::now().timestamp_micros();
    let grace = i64::try_from(LATE_GRACE.as_micros()).unwrap_or(30_000_000);
    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts \
         WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
           AND (toUnixTimestamp64Micro(ts), alert_id, sensor_id) > (?, ?, ?) \
         ORDER BY ts ASC, alert_id ASC, sensor_id ASC LIMIT {POLL_BATCH}"
    );
    let mut seen: HashSet<(i64, String, u64)> = HashSet::new();

    loop {
        if shutdown.is_triggered() {
            return;
        }
        let scan_from = watermark.saturating_sub(grace);
        // First cursor of a scan is just before `scan_from`, so rows whose ts
        // equals the boundary are included.
        let mut cursor = (scan_from.saturating_sub(1), u64::MAX, String::new());
        loop {
            let query = bind_all(
                store.client().query(&sql),
                vec![
                    Bind::Micros(scan_from),
                    Bind::Micros(cursor.0),
                    Bind::U64(cursor.1),
                    Bind::Text(cursor.2.clone()),
                ],
            );
            let rows = tokio::select! {
                biased;
                () = shutdown.wait() => return,
                result = tokio::time::timeout(timeout, query.fetch_all::<AlertRow>()) => match result {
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
                }
            };

            let full_batch = rows.len() as u64 == POLL_BATCH;
            for row in rows {
                if shutdown.is_triggered() {
                    return;
                }
                let micros = row.ts.timestamp_micros();
                let sensor_id = row.sensor_id.clone();
                let key = (micros, sensor_id.clone(), row.alert_id);
                cursor = (micros, row.alert_id, sensor_id);
                if micros > watermark {
                    watermark = micros;
                }
                if !seen.insert(key) {
                    continue;
                }
                publish(
                    &shared,
                    StreamItem {
                        micros,
                        item: Arc::new(row.into_item(&labels)),
                    },
                );
            }
            if !full_batch {
                break;
            }
        }
        // Keys older than the next scan window can never be returned again.
        seen.retain(|key| key.0 >= scan_from);

        tokio::select! {
            biased;
            () = shutdown.wait() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

/// Result of looking up a reconnecting client's `Last-Event-ID`.
struct Replay {
    /// `Some(skipped)` when the id is no longer in the buffer.
    lag: Option<u64>,
    items: Vec<StreamItem>,
}

/// Events to replay for a reconnecting client.
fn replay(shared: &Shared, last_event_id: Option<u64>) -> Replay {
    let Ok(buffer) = shared.buffer.lock() else {
        return Replay {
            lag: None,
            items: Vec::new(),
        };
    };
    let Some(id) = last_event_id else {
        // No id: the client is new and only wants what happens next; the
        // buffer is not replayed for a fresh connection.
        return Replay {
            lag: None,
            items: Vec::new(),
        };
    };
    if let Some(position) = buffer.iter().position(|item| item.item.alert_id == id) {
        // The id is still buffered: continue right after it.
        return Replay {
            lag: None,
            items: buffer.iter().skip(position + 1).cloned().collect(),
        };
    }
    // The id fell out of the buffer (or was never seen): there is a gap of at
    // least the buffered length. Emit `lag` first, then replay what remains.
    Replay {
        lag: Some(buffer.len() as u64),
        items: buffer.iter().cloned().collect(),
    }
}

/// Deduplication key for one stream item, including `sensor_id` so two
/// sensors with the same `(ts, alert_id)` are both delivered.
fn stream_key(item: &StreamItem) -> (i64, String, u64) {
    (item.micros, item.item.sensor_id.clone(), item.item.alert_id)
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
/// An unknown/expired `Last-Event-ID` emits `lag` before replaying the buffer.
/// The connection is closed when its session or token stops being valid.
///
/// Delayed alerts are recovered up to 30 seconds behind the poller watermark;
/// older ones must be fetched from `/api/v1/alerts`.
#[utoipa::path(
    get,
    path = "/api/v1/stream/alerts",
    tag = "stream",
    params(
        ("Last-Event-ID" = Option<String>, Header, description = "Last alert id received; buffered alerts after it are replayed, and an unknown id emits a `lag` event first")
    ),
    responses(
        (status = 200, description = "SSE stream of `alert` and `lag` events", content_type = "text/event-stream"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn alerts_stream(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
) -> Response {
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());

    let shared = shared(&state);
    let receiver = shared.sender.subscribe();
    stream_response(
        shared,
        receiver,
        state.auth.pool().clone(),
        principal,
        last_event_id,
        state.shutdown.clone(),
    )
}

/// Build the SSE response for one subscriber and spawn its forwarding task.
///
/// The task exits on shutdown too, dropping `tx` so axum sees the response
/// body end instead of holding graceful shutdown open until the watchdog
/// aborts the server.
fn stream_response(
    shared: Arc<Shared>,
    mut receiver: broadcast::Receiver<StreamItem>,
    pool: SqlitePool,
    principal: Principal,
    last_event_id: Option<u64>,
    shutdown: Shutdown,
) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(64);
    let Replay {
        lag,
        items: pending,
    } = replay(&shared, last_event_id);

    tokio::spawn(async move {
        let mut last_sent: Option<(i64, String, u64)> = None;
        let emit = |item: StreamItem, last_sent: &mut Option<(i64, String, u64)>| {
            let key = stream_key(&item);
            if last_sent.as_ref().is_some_and(|last| &key <= last) {
                return None;
            }
            *last_sent = Some(key);
            Some(event(&item))
        };

        if let Some(skipped) = lag {
            let lag_event = Event::default()
                .event("lag")
                .data(format!("{{\"skipped\":{skipped}}}"));
            if !send_stream_event(&tx, lag_event, &shutdown).await {
                return;
            }
        }

        for item in pending {
            let Some(event) = emit(item, &mut last_sent) else {
                continue;
            };
            if !send_stream_event(&tx, event, &shutdown).await {
                return;
            }
        }

        let mut recheck = tokio::time::interval(AUTH_RECHECK);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick; validity was just checked by the
        // request middleware.
        recheck.tick().await;

        let shutdown_wait = shutdown.wait();
        tokio::pin!(shutdown_wait);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown_wait => return,
                _ = recheck.tick() => {
                    if !principal_still_valid(&pool, &principal).await {
                        return;
                    }
                }
                received = receiver.recv() => {
                    match received {
                        Ok(item) => {
                            let Some(event) = emit(item, &mut last_sent) else {
                                continue;
                            };
                            if !send_stream_event(&tx, event, &shutdown).await {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let lag = Event::default()
                                .event("lag")
                                .data(format!("{{\"skipped\":{skipped}}}"));
                            if !send_stream_event(&tx, lag, &shutdown).await {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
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

/// Send one SSE event unless shutdown is triggered or the client went away.
async fn send_stream_event(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    event: Event,
    shutdown: &Shutdown,
) -> bool {
    tokio::select! {
        biased;
        () = shutdown.wait() => false,
        sent = tx.send(Ok(event)) => sent.is_ok(),
    }
}

/// Re-check a stream's credential against SQLite.
///
/// Session-mode principals need their session row to exist and be unexpired
/// with an enabled user; token-mode principals need an unexpired token and an
/// enabled user. Anonymous (open mode) streams stay valid.
async fn principal_still_valid(pool: &SqlitePool, principal: &Principal) -> bool {
    let now = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    match principal.via {
        AuthVia::Anonymous => true,
        AuthVia::Session => {
            let Some(session_id) = principal.session_id.as_deref() else {
                return false;
            };
            let row = sqlx::query_as::<_, (String, i64)>(
                "SELECT s.expires_at, u.disabled FROM sessions s \
                 JOIN users u ON u.id = s.user_id \
                 WHERE s.id = ? AND s.user_id = ?",
            )
            .bind(session_id)
            .bind(&principal.user_id)
            .fetch_optional(pool)
            .await;
            matches!(row, Ok(Some((expires_at, disabled))) if disabled == 0 && expires_at > now)
        }
        AuthVia::Token => {
            let Some(token_id) = principal.token_id.as_deref() else {
                return false;
            };
            let row = sqlx::query_as::<_, (Option<String>, i64)>(
                "SELECT t.expires_at, u.disabled FROM api_tokens t \
                 JOIN users u ON u.id = t.user_id \
                 WHERE t.id = ? AND t.user_id = ?",
            )
            .bind(token_id)
            .bind(&principal.user_id)
            .fetch_optional(pool)
            .await;
            match row {
                Ok(Some((expires_at, disabled))) => {
                    disabled == 0
                        && expires_at
                            .as_deref()
                            .is_none_or(|expires_at| expires_at > now.as_str())
                }
                _ => false,
            }
        }
    }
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
                signature_zh: None,
                category: "cat".to_owned(),
                category_zh: None,
                severity: 2,
                action: "allowed".to_owned(),
                event_type: "other".to_owned(),
                rule_source: String::new(),
                rule_direction: String::new(),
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
                flow_summary: None,
                host_compromised: false,
                triage_status: None,
                alert_count: None,
                assignee_id: None,
                triage_updated_at: None,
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
        let replayed = replay(&shared, None);
        assert!(replayed.lag.is_none());
        assert!(replayed.items.is_empty());
    }

    #[test]
    fn last_event_id_continues_right_after_the_id() {
        let shared = buffer(&[1, 2, 3]);
        let replayed = replay(&shared, Some(2));
        assert!(replayed.lag.is_none());
        assert_eq!(replayed.items.len(), 1);
        assert_eq!(replayed.items[0].item.alert_id, 3);
    }

    #[test]
    fn an_unknown_last_event_id_emits_lag_then_replays_the_buffer() {
        let shared = buffer(&[1, 2, 3]);
        let replayed = replay(&shared, Some(99));
        assert_eq!(replayed.lag, Some(3));
        assert_eq!(replayed.items.len(), 3);
    }

    #[test]
    fn the_buffer_keeps_only_the_newest_entries() {
        let ids: Vec<u64> = (0..(BUFFER_SIZE as u64 + 10)).collect();
        let shared = buffer(&ids);
        let buffer = shared.buffer.lock().unwrap();
        assert_eq!(buffer.len(), BUFFER_SIZE);
        assert_eq!(buffer.front().unwrap().item.alert_id, 10);
    }

    #[test]
    fn the_dedup_key_includes_the_sensor_id() {
        let a = item(7, 1000);
        let mut b = item(7, 1000);
        Arc::make_mut(&mut b.item).sensor_id = "other-sensor".to_owned();
        assert_eq!(stream_key(&a), stream_key(&a));
        assert_ne!(stream_key(&a), stream_key(&b));
        assert_eq!(stream_key(&a).0, 1000);
        assert_eq!(stream_key(&a).2, 7);
    }

    #[tokio::test]
    async fn alert_stream_response_ends_when_shutdown_is_triggered() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        let shared = Arc::new(buffer(&[]));
        let receiver = shared.sender.subscribe();
        let shutdown = Shutdown::new();
        let response = stream_response(
            shared,
            receiver,
            store.pool().clone(),
            Principal::anonymous(),
            None,
            shutdown.clone(),
        );
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            shutdown.trigger();
        });
        let body = tokio::time::timeout(
            Duration::from_secs(2),
            axum::body::to_bytes(response.into_body(), usize::MAX),
        )
        .await
        .expect("SSE response did not end after shutdown")
        .unwrap();
        assert!(body.is_empty(), "no events were expected before shutdown");
    }

    #[tokio::test]
    async fn poller_exits_when_shutdown_is_triggered() {
        let cfg = crate::config::ClickHouseConfig {
            url: "http://127.0.0.1:1".to_owned(),
            ..Default::default()
        };
        let store = Arc::new(ClickHouseStore::connect(&cfg).await.unwrap());
        let shared = Arc::new(buffer(&[]));
        let shutdown = Shutdown::new();
        let trigger = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.trigger();
        });
        tokio::time::timeout(
            Duration::from_secs(2),
            poll(
                store,
                Duration::from_millis(100),
                shared,
                SignatureLabels::empty_shared(),
                Duration::from_secs(30),
                shutdown,
            ),
        )
        .await
        .expect("poller did not stop after shutdown");
    }

    #[tokio::test]
    async fn a_revoked_session_token_or_disabled_user_fails_the_recheck() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let user = crate::auth::create_user(
            store.pool(),
            "stream-user",
            "password123",
            crate::auth::Role::Viewer,
            crate::auth::PasswordConfig {
                memory_kib: 8,
                iterations: 1,
            },
        )
        .await
        .unwrap();
        let session =
            crate::auth::session::create_session(store.pool(), &user.id, 60, chrono::Utc::now())
                .await
                .unwrap();
        let session_principal = Principal {
            user_id: user.id.clone(),
            username: user.username.clone(),
            role: crate::auth::Role::Viewer,
            via: AuthVia::Session,
            token_scope: None,
            session_id: Some(session.id.clone()),
            token_id: None,
        };
        assert!(principal_still_valid(store.pool(), &session_principal).await);
        sqlx::query("DELETE FROM sessions WHERE id = ?")
            .bind(&session.id)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(!principal_still_valid(store.pool(), &session_principal).await);

        let created = crate::auth::token::create_api_token(
            store.pool(),
            &user.id,
            "stream-token",
            crate::auth::Scope::Read,
            1,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let token_principal = Principal {
            user_id: user.id.clone(),
            username: user.username.clone(),
            role: crate::auth::Role::Viewer,
            via: AuthVia::Token,
            token_scope: Some(crate::auth::Scope::Read),
            session_id: None,
            token_id: Some(created.summary.id.clone()),
        };
        assert!(principal_still_valid(store.pool(), &token_principal).await);
        sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?")
            .bind(&user.id)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(!principal_still_valid(store.pool(), &token_principal).await);
        assert!(principal_still_valid(store.pool(), &Principal::anonymous()).await);
    }
}
