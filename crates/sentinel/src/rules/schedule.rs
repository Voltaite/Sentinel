//! Daily schedule and failure backoff (PLAN.md §6.3).
//!
//! The daily run is `rules.daily_at` in `rules.timezone`, plus up to
//! `rules.jitter_secs` of random delay so a fleet does not hit the feeds at the
//! same second. A failed update is retried after 15 minutes, 1 hour and 6
//! hours; after that the status stays `error` and the next attempt is the
//! normal daily run. The live ruleset keeps serving the last good version
//! throughout.

use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, LocalResult, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use tokio::sync::watch;
use tokio::time::{Duration, sleep};
use tracing::{error, info, warn};

use crate::config::Config;
use crate::store::ClickHouseStore;
use crate::store::SqliteStore;
use crate::telemetry::{RuleSourceState, RuleState, Telemetry};

use super::reload::CommandSocket;
use super::source::HttpFetcher;
use super::{UpdateOptions, read_status, run_update, write_status};

/// Delays for the 2nd, 3rd and 4th attempt (initial failure = attempt 1).
pub const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(6 * 60 * 60),
];

/// Consecutive failures at which the source set is marked `error`.
pub const ERROR_AFTER_FAILURES: u32 = 3;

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
        self.next_with_jitter(after, jitter_secs())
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

/// Random jitter in seconds, derived from the clock.
fn jitter_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos() as u64)
        .unwrap_or(0)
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
    let fetcher = match HttpFetcher::new() {
        Ok(fetcher) => fetcher,
        Err(err) => {
            error!(target: "sentinel::rules", "cannot build the HTTP client: {err}");
            return;
        }
    };
    let sender = CommandSocket::new(&config.suricata.command_socket);
    telemetry
        .set_rules_state(telemetry_state(
            &config,
            &read_status(&config.rules).unwrap_or_default(),
            None,
        ))
        .await;

    loop {
        if *stop.borrow() {
            return;
        }
        let status = read_status(&config.rules).unwrap_or_default();
        let now = Utc::now();
        let next = match status.next_retry.filter(|retry| *retry > now) {
            Some(retry) if status.consecutive_failures < ERROR_AFTER_FAILURES + 1 => retry,
            _ => schedule.next(now),
        };
        telemetry.set_rules_next_run(Some(next)).await;
        info!(
            target: "sentinel::rules",
            "next rule update at {}",
            next.to_rfc3339()
        );
        let wait = (next - Utc::now()).to_std().unwrap_or_default();
        tokio::select! {
            _ = stop.changed() => return,
            () = sleep(wait) => {}
        }
        if *stop.borrow() {
            return;
        }

        let outcome = run_update(
            &config,
            sqlite.pool(),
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

        match outcome {
            Ok(outcome) => {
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
            }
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
    fn jitter_is_bounded_by_the_configuration() {
        let schedule = schedule("03:00", "UTC", 300);
        let base = schedule.next_with_jitter(utc("2026-01-01T02:00:00Z"), 0);
        let jittered = schedule.next_with_jitter(utc("2026-01-01T02:00:00Z"), 120);
        assert_eq!(jittered - base, ChronoDuration::seconds(120));
        let clamped = schedule.next_with_jitter(utc("2026-01-01T02:00:00Z"), 9999);
        assert_eq!(clamped - base, ChronoDuration::seconds(300));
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
