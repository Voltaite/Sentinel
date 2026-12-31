//! Daily schedule and failure backoff (PLAN.md §6.3).
//!
//! The daily run is `rules.daily_at` in `rules.timezone`, plus up to
//! `rules.jitter_secs` of random delay so a fleet does not hit the feeds at the
//! same second. A failed update is retried after 15 minutes, 1 hour and 6
//! hours; after that the status stays `error` and the next attempt is the
//! normal daily run. The live ruleset keeps serving the last good version
//! throughout.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, LocalResult, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use tokio::sync::watch;
use tokio::time::{Duration, sleep};
use tracing::{error, info, warn};

use crate::config::Config;
use crate::store::ClickHouseStore;
use crate::store::SqliteStore;
use crate::telemetry::{RuleAlert, RuleSourceState, RuleState, Telemetry};

use super::reload::CommandSocket;
use super::source::HttpFetcher;
use super::{RuleAlertSink, UpdateOptions, read_status, run_update, write_status};

/// Delays for the 2nd, 3rd and 4th attempt (initial failure = attempt 1).
pub const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(6 * 60 * 60),
];

/// Consecutive failures at which the source set is marked `error`.
pub const ERROR_AFTER_FAILURES: u32 = 3;

/// How often the scheduler re-reads `status.json` while waiting so a manual
/// update failure's `next_retry` is noticed before the next daily slot.
const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Retry deadline from a persisted status, or `None` when there is no active
/// retry (expired, absent, or the backoff list is exhausted).
fn retry_deadline(status: &super::RuleStatus, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    status
        .next_retry
        .filter(|retry| *retry > now && status.consecutive_failures < ERROR_AFTER_FAILURES + 1)
}

/// Effective next wake-up: a retry only pulls the daily slot earlier, never
/// postpones it when the retry deadline is later than the scheduled daily run.
fn effective_next(scheduled: DateTime<Utc>, retry: Option<DateTime<Utc>>) -> DateTime<Utc> {
    retry.map_or(scheduled, |retry| retry.min(scheduled))
}

/// Refresh the retry deadline from a polled status. A failed status read keeps
/// the previous deadline instead of treating the source as cleared.
fn refreshed_retry(
    previous: Option<DateTime<Utc>>,
    latest: Option<&super::RuleStatus>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    match latest {
        Some(status) => retry_deadline(status, now),
        None => previous,
    }
}

/// The parsed daily schedule.
#[derive(Debug, Clone)]
pub struct Schedule {
    timezone: Tz,
    seconds_of_day: u32,
    jitter_secs: u64,
}

impl Schedule {
    /// Parse `rules.daily_at`, `rules.timezone` and `rules.jitter_secs`.
    ///
    /// # Errors
    ///
    /// [`ScheduleError`] when the time of day or timezone is invalid (the
    /// configuration validator normally catches both earlier).
    pub fn from_config(config: &crate::config::RulesConfig) -> Result<Self, ScheduleError> {
        let timezone: Tz = config
            .timezone
            .parse()
            .map_err(|_| ScheduleError::Timezone(config.timezone.clone()))?;
        let seconds_of_day = crate::config::parse_time_of_day(&config.daily_at)
            .ok_or_else(|| ScheduleError::TimeOfDay(config.daily_at.clone()))?;
        Ok(Self {
            timezone,
            seconds_of_day,
            jitter_secs: config.jitter_secs,
        })
    }

    /// Next daily slot strictly after `after`, with the configured jitter.
    #[must_use]
    pub fn next(&self, after: DateTime<Utc>) -> DateTime<Utc> {
        let jitter = if self.jitter_secs == 0 {
            0
        } else {
            fastrand::u64(0..=self.jitter_secs)
        };
        self.next_with_jitter(after, jitter)
    }

    /// Next daily slot with an explicit jitter, for tests.
    #[must_use]
    pub fn next_with_jitter(&self, after: DateTime<Utc>, jitter: u64) -> DateTime<Utc> {
        let local = after.with_timezone(&self.timezone);
        let hour = self.seconds_of_day / 3600;
        let minute = (self.seconds_of_day % 3600) / 60;
        let mut date = local.date_naive();
        loop {
            if let Some(candidate) = resolve_local(self.timezone, date, hour, minute)
                && candidate > after
            {
                return candidate + ChronoDuration::seconds(jitter.min(self.jitter_secs) as i64);
            }
            date = match date.succ_opt() {
                Some(next) => next,
                None => return after + ChronoDuration::days(1),
            };
        }
    }

    /// Retry moment after `failures` consecutive failures, or `None` once the
    /// backoff list is exhausted.
    #[must_use]
    pub fn retry_at(&self, failures: u32, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        retry_delay(failures)
            .map(|delay| after + ChronoDuration::from_std(delay).unwrap_or_default())
    }
}

fn resolve_local(tz: Tz, date: NaiveDate, hour: u32, minute: u32) -> Option<DateTime<Utc>> {
    let naive = date.and_hms_opt(hour, minute, 0)?;
    // DST spring-forward can make the wall-clock time nonexistent; try the
    // next few minutes before giving up and moving to the next day.
    for offset in 0..180 {
        let candidate = naive + ChronoDuration::minutes(offset);
        match tz.from_local_datetime(&candidate) {
            LocalResult::Single(time) => return Some(time.with_timezone(&Utc)),
            LocalResult::Ambiguous(earlier, _) => return Some(earlier.with_timezone(&Utc)),
            LocalResult::None => continue,
        }
    }
    None
}

/// Retry delay for the attempt after `failures` failures.
#[must_use]
pub fn retry_delay(failures: u32) -> Option<Duration> {
    RETRY_DELAYS
        .get(usize::try_from(failures).ok()?.checked_sub(1)?)
        .copied()
}

/// Schedule computation failure.
#[derive(Debug, thiserror::Error)]
pub enum ScheduleError {
    /// Unknown IANA timezone.
    #[error("rules.timezone: {0:?} is not an IANA timezone name")]
    Timezone(String),
    /// `daily_at` is not `HH:MM`.
    #[error("rules.daily_at: {0:?} is not an HH:MM time")]
    TimeOfDay(String),
}

/// The task `sentinel serve` spawns when `rules.enabled` is true.
///
/// It opens its own SQLite pool (the API pool belongs to the server task) and
/// runs the same [`run_update`] as the CLI. Every outcome is written to the
/// status file, which survives a restart and backs `sentinel rules status`.
pub async fn run(
    config: Arc<Config>,
    clickhouse: Arc<ClickHouseStore>,
    telemetry: Arc<Telemetry>,
    alert_sink: Arc<dyn RuleAlertSink>,
    mut stop: watch::Receiver<bool>,
) {
    let schedule = match Schedule::from_config(&config.rules) {
        Ok(schedule) => schedule,
        Err(err) => {
            error!(target: "sentinel::rules", "rule scheduler disabled: {err}");
            return;
        }
    };
    let sqlite = match SqliteStore::connect(&config.storage.sqlite.path).await {
        Ok(store) => {
            if let Err(err) = store.migrate().await {
                error!(target: "sentinel::rules", "cannot migrate SQLite: {err:#}");
                return;
            }
            store
        }
        Err(err) => {
            error!(target: "sentinel::rules", "cannot open SQLite: {err:#}");
            return;
        }
    };
    let fetcher = match HttpFetcher::new(config.rules.allow_insecure_http) {
        Ok(fetcher) => fetcher,
        Err(err) => {
            error!(target: "sentinel::rules", "cannot build the HTTP client: {err}");
            return;
        }
    };
    let sender = CommandSocket::new(&config.suricata.command_socket);
    match super::verify_current(&config, &sender).await {
        Ok(Some(version)) => {
            info!(target: "sentinel::rules", "verified pending current ruleset {version}");
        }
        Ok(None) => {}
        Err(err) => warn!(target: "sentinel::rules", "cannot verify pending ruleset: {err:#}"),
    }
    telemetry
        .set_rules_state(telemetry_state(
            &config,
            &read_status(&config.rules).unwrap_or_default(),
            None,
        ))
        .await;
    let mut alerted = false;
    let mut alerted_sources: HashSet<String> = HashSet::new();

    loop {
        if *stop.borrow() {
            return;
        }
        let status = read_status(&config.rules).unwrap_or_default();
        let now = Utc::now();
        let scheduled = schedule.next(now);
        let mut retry_next = retry_deadline(&status, now);
        let mut next = effective_next(scheduled, retry_next);
        telemetry.set_rules_next_run(Some(next)).await;
        info!(
            target: "sentinel::rules",
            "next rule update at {}",
            next.to_rfc3339()
        );
        loop {
            let wait = (next - Utc::now()).to_std().unwrap_or_default();
            if wait.is_zero() {
                break;
            }
            let sleep_for = wait.min(STATUS_POLL_INTERVAL);
            tokio::select! {
                _ = stop.changed() => return,
                () = sleep(sleep_for) => {}
            }
            if *stop.borrow() {
                return;
            }
            if sleep_for == wait {
                break;
            }
            // A manual CLI/API update may have written next_retry (or cleared
            // it) while the daily sleep was in progress; follow status.json.
            let latest = read_status(&config.rules).ok();
            let latest_retry = refreshed_retry(retry_next, latest.as_ref(), Utc::now());
            if latest_retry != retry_next {
                retry_next = latest_retry;
                next = effective_next(scheduled, retry_next);
                telemetry.set_rules_next_run(Some(next)).await;
                info!(
                    target: "sentinel::rules",
                    "next rule update moved to {}",
                    next.to_rfc3339()
                );
            }
        }
        if *stop.borrow() {
            return;
        }

        let outcome = run_update(
            &config,
            Some(sqlite.pool()),
            Some(clickhouse.as_ref()),
            &fetcher,
            &sender,
            UpdateOptions::default(),
        )
        .await;

        let mut status = read_status(&config.rules).unwrap_or_default();
        let next_after = schedule.next(Utc::now());
        status.next_scheduled = Some(next_after);
        let _ = write_status(&config.rules, &status);
        telemetry
            .set_rules_state(telemetry_state(&config, &status, Some(next_after)))
            .await;

        let source_alerts = collect_source_alerts(&status, &mut alerted_sources);
        for alert in &source_alerts {
            error!(
                target: "sentinel::rules",
                "{}: {} consecutive failures: {}",
                alert.source,
                alert.consecutive_failures,
                alert.last_error
            );
            telemetry.record_rule_alert(alert.clone()).await;
            alert_sink.deliver(alert).await;
        }

        match outcome {
            Ok(outcome) => {
                alerted = false;
                info!(
                    target: "sentinel::rules",
                    "rule update finished: version {} ({} rules, {} changes)",
                    outcome.version.as_deref().unwrap_or("-"),
                    outcome.rules,
                    outcome.added + outcome.removed + outcome.changed
                );
            }
            Err(err) => {
                warn!(target: "sentinel::rules", "rule update failed: {err:#}");
                let failures = status.consecutive_failures;
                if source_alerts.is_empty() && failures >= ERROR_AFTER_FAILURES && !alerted {
                    let alert = build_alert(&status, &err);
                    error!(
                        target: "sentinel::rules",
                        "rule source failed {} consecutive times: {}",
                        alert.consecutive_failures,
                        alert.last_error
                    );
                    telemetry.record_rule_alert(alert.clone()).await;
                    alert_sink.deliver(&alert).await;
                    alerted = true;
                }
            }
        }
    }
}

fn collect_source_alerts(
    status: &super::RuleStatus,
    alerted: &mut HashSet<String>,
) -> Vec<RuleAlert> {
    let mut alerts = Vec::new();
    for source in &status.sources {
        if source.consecutive_failures >= ERROR_AFTER_FAILURES {
            if alerted.insert(source.name.clone()) {
                alerts.push(RuleAlert {
                    source: source.name.clone(),
                    consecutive_failures: source.consecutive_failures,
                    last_error: source
                        .message
                        .clone()
                        .unwrap_or_else(|| "source failed".to_owned()),
                    next_retry: source.next_retry,
                });
            }
        } else {
            alerted.remove(&source.name);
        }
    }
    alerts
}

fn build_alert(status: &super::RuleStatus, error: &anyhow::Error) -> RuleAlert {
    let source = status
        .sources
        .iter()
        .find(|source| source.status == "failed")
        .map(|source| source.name.clone())
        .unwrap_or_else(|| "pipeline".to_owned());
    RuleAlert {
        source,
        consecutive_failures: status.consecutive_failures,
        last_error: error.to_string(),
        next_retry: status.next_retry,
    }
}

/// Supervise [`run`]: if the task panics or returns, log it and restart once
/// with a 30 second pause. A second exit stops the supervisor.
pub async fn supervise(
    config: Arc<Config>,
    clickhouse: Arc<ClickHouseStore>,
    telemetry: Arc<Telemetry>,
    alert_sink: Arc<dyn RuleAlertSink>,
    mut stop: watch::Receiver<bool>,
) {
    let mut restarts = 0u32;
    loop {
        let mut task = tokio::spawn(run(
            Arc::clone(&config),
            Arc::clone(&clickhouse),
            Arc::clone(&telemetry),
            Arc::clone(&alert_sink),
            stop.clone(),
        ));
        tokio::select! {
            _ = stop.changed() => {
                task.abort();
                let _ = task.await;
                return;
            }
            result = &mut task => {
                if *stop.borrow() {
                    return;
                }
                match result {
                    Ok(()) => error!(target: "sentinel::rules", "rule scheduler stopped unexpectedly"),
                    Err(err) if err.is_panic() => {
                        error!(target: "sentinel::rules", "rule scheduler panicked: {err}")
                    }
                    Err(err) => error!(target: "sentinel::rules", "rule scheduler failed: {err}"),
                }
            }
        }
        if restarts >= 1 {
            error!(target: "sentinel::rules", "rule scheduler ended twice; not restarting again");
            return;
        }
        restarts += 1;
        tokio::select! {
            _ = stop.changed() => return,
            () = sleep(Duration::from_secs(30)) => {}
        }
    }
}

fn telemetry_state(
    config: &Config,
    status: &super::RuleStatus,
    next_run: Option<DateTime<Utc>>,
) -> RuleState {
    RuleState {
        enabled: config.rules.enabled,
        current_version: status.current_version.clone(),
        consecutive_failures: status.consecutive_failures,
        next_run,
        next_retry: status.next_retry,
        last_error: status.last_error.clone(),
        alerts: Vec::new(),
        sources: status
            .sources_for(&config.rules)
            .into_iter()
            .map(|source| RuleSourceState {
                name: source.name,
                enabled: source.enabled,
                status: source.status,
                rules: source.rules,
                last_success: source.last_success,
                message: source.message,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn schedule(daily_at: &str, timezone: &str, jitter_secs: u64) -> Schedule {
        let config = crate::config::RulesConfig {
            daily_at: daily_at.to_owned(),
            timezone: timezone.to_owned(),
            jitter_secs,
            ..crate::config::RulesConfig::default()
        };
        Schedule::from_config(&config).unwrap()
    }

    #[test]
    fn next_slot_is_today_or_tomorrow_in_utc() {
        let schedule = schedule("03:00", "UTC", 0);
        assert_eq!(
            schedule.next_with_jitter(utc("2026-01-01T02:00:00Z"), 0),
            utc("2026-01-01T03:00:00Z")
        );
        assert_eq!(
            schedule.next_with_jitter(utc("2026-01-01T04:00:00Z"), 0),
            utc("2026-01-02T03:00:00Z")
        );
    }

    #[test]
    fn the_timezone_moves_the_utc_slot() {
        let schedule = schedule("03:00", "Asia/Shanghai", 0);
        // 02:00 UTC is 10:00 in Shanghai, so the next 03:00 local is tomorrow.
        assert_eq!(
            schedule.next_with_jitter(utc("2026-01-01T02:00:00Z"), 0),
            utc("2026-01-01T19:00:00Z")
        );
        // 18:00 UTC is 02:00 local, so today's 03:00 local is one hour later.
        assert_eq!(
            schedule.next_with_jitter(utc("2026-01-01T18:00:00Z"), 0),
            utc("2026-01-01T19:00:00Z")
        );
    }

    #[test]
    fn jitter_is_random_inside_the_configured_range() {
        use std::collections::HashSet;
        let jittered = schedule("03:00", "UTC", 300);
        let after = utc("2026-01-01T02:00:00Z");
        let base = jittered.next_with_jitter(after, 0);
        let mut offsets = HashSet::new();
        for _ in 0..200 {
            let offset = (jittered.next(after) - base).num_seconds();
            assert!((0..=300).contains(&offset), "offset {offset}");
            offsets.insert(offset);
        }
        assert!(offsets.len() > 1, "jitter never varied: {offsets:?}");

        let fixed = schedule("03:00", "UTC", 0);
        assert_eq!(fixed.next(after), base);
    }

    #[test]
    fn retry_backoff_matches_the_plan() {
        assert_eq!(retry_delay(0), None);
        assert_eq!(retry_delay(1), Some(Duration::from_secs(900)));
        assert_eq!(retry_delay(2), Some(Duration::from_secs(3600)));
        assert_eq!(retry_delay(3), Some(Duration::from_secs(21_600)));
        assert_eq!(retry_delay(4), None);
    }

    #[test]
    fn retry_deadline_ignores_expired_exhausted_and_missing_retries() {
        let now = utc("2026-01-01T10:00:00Z");
        let retry = utc("2026-01-01T10:15:00Z");
        let mut status = super::super::RuleStatus {
            consecutive_failures: 1,
            next_retry: Some(retry),
            ..super::super::RuleStatus::default()
        };
        assert_eq!(retry_deadline(&status, now), Some(retry));
        assert_eq!(retry_deadline(&status, retry), None);
        status.consecutive_failures = ERROR_AFTER_FAILURES + 1;
        assert_eq!(retry_deadline(&status, now), None);
        status.consecutive_failures = 1;
        status.next_retry = None;
        assert_eq!(retry_deadline(&status, now), None);
        assert_eq!(
            retry_deadline(&super::super::RuleStatus::default(), now),
            None
        );
    }

    #[test]
    fn effective_next_never_delays_the_daily_slot() {
        let scheduled = utc("2026-01-01T03:00:00Z");
        let earlier = utc("2026-01-01T02:15:00Z");
        let later = utc("2026-01-01T05:00:00Z");
        assert_eq!(effective_next(scheduled, Some(earlier)), earlier);
        assert_eq!(effective_next(scheduled, Some(later)), scheduled);
        assert_eq!(effective_next(scheduled, Some(scheduled)), scheduled);
        assert_eq!(effective_next(scheduled, None), scheduled);
    }

    #[test]
    fn a_failed_status_read_keeps_the_previous_retry_deadline() {
        let now = utc("2026-01-01T10:00:00Z");
        let previous = Some(utc("2026-01-01T10:15:00Z"));
        assert_eq!(refreshed_retry(previous, None, now), previous);

        let updated = super::super::RuleStatus {
            consecutive_failures: 1,
            next_retry: Some(utc("2026-01-01T10:30:00Z")),
            ..super::super::RuleStatus::default()
        };
        assert_eq!(
            refreshed_retry(previous, Some(&updated), now),
            Some(utc("2026-01-01T10:30:00Z"))
        );

        let cleared = super::super::RuleStatus::default();
        assert_eq!(refreshed_retry(previous, Some(&cleared), now), None);
    }

    #[test]
    fn source_failure_alerts_fire_once_per_streak() {
        let mut alerted = HashSet::new();
        let mut status = super::super::RuleStatus::default();
        status.sources.push(super::super::SourceStatus {
            name: "et/open".to_owned(),
            status: "cached".to_owned(),
            consecutive_failures: 3,
            message: Some("HTTP 410".to_owned()),
            ..super::super::SourceStatus::default()
        });
        assert_eq!(collect_source_alerts(&status, &mut alerted).len(), 1);
        assert_eq!(collect_source_alerts(&status, &mut alerted).len(), 0);

        status.sources[0].consecutive_failures = 0;
        collect_source_alerts(&status, &mut alerted);
        status.sources[0].consecutive_failures = 3;
        assert_eq!(collect_source_alerts(&status, &mut alerted).len(), 1);
    }

    #[test]
    fn a_third_failure_alert_names_the_failed_source() {
        let mut status = super::super::RuleStatus {
            consecutive_failures: 3,
            next_retry: Some(utc("2026-01-01T04:00:00Z")),
            ..super::super::RuleStatus::default()
        };
        status.sources.push(super::super::SourceStatus {
            name: "et/open".to_owned(),
            status: "failed".to_owned(),
            ..super::super::SourceStatus::default()
        });
        let alert = build_alert(&status, &anyhow::anyhow!("boom"));
        assert_eq!(alert.source, "et/open");
        assert_eq!(alert.consecutive_failures, 3);
        assert_eq!(alert.last_error, "boom");
        assert_eq!(alert.next_retry, status.next_retry);
    }

    #[test]
    fn invalid_settings_are_reported() {
        assert!(
            Schedule::from_config(&crate::config::RulesConfig {
                daily_at: "25:00".to_owned(),
                ..crate::config::RulesConfig::default()
            })
            .is_err()
        );
        assert!(
            Schedule::from_config(&crate::config::RulesConfig {
                timezone: "Nowhere/Special".to_owned(),
                ..crate::config::RulesConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn a_leap_day_is_a_normal_next_slot() {
        let schedule = schedule("03:00", "UTC", 0);
        assert_eq!(
            schedule.next_with_jitter(utc("2028-02-28T04:00:00Z"), 0),
            utc("2028-02-29T03:00:00Z")
        );
    }
}
