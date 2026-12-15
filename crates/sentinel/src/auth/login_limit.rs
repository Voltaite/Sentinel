//! In-memory login throttling per `(username, client_ip)` (PLAN.md §6.10).
//!
//! The state is intentionally process-local: a restart clears all lockouts,
//! which is acceptable for a single-node local authentication model and keeps
//! the hot path lock-free of SQLite writes. Concurrency is handled by a single
//! mutex around the attempt map: an attempt is reserved before the password is
//! verified so parallel guesses cannot slip past the threshold, and a
//! successful login clears the pair's counter.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct Entry {
    first_at: Instant,
    attempts: u32,
    locked_until: Option<Instant>,
}

/// Failure counters and lockout deadlines keyed by `(username, client_ip)`.
#[derive(Debug, Default)]
pub struct LoginLimiter {
    entries: Mutex<HashMap<(String, String), Entry>>,
}

impl LoginLimiter {
    /// Empty throttling state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve one attempt for `key`.
    ///
    /// Returns `Err(remaining)` when the pair is locked out. Otherwise the
    /// attempt is counted immediately; call [`Self::refresh_failure`] after a
    /// failed verification or [`Self::clear`] after a success. Call
    /// [`Self::release`] if the request failed for a non-credential reason
    /// (database or hash error) so it does not count against the user.
    pub fn begin(
        &self,
        key: &(String, String),
        now: Instant,
        window: Duration,
        lockout: Duration,
        max_attempts: u32,
    ) -> Result<(), Duration> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() > 4096 {
            entries.retain(|_, entry| {
                entry.locked_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(entry.first_at) < window
            });
        }
        let entry = entries.entry(key.clone()).or_insert(Entry {
            first_at: now,
            attempts: 0,
            locked_until: None,
        });
        if let Some(until) = entry.locked_until {
            if until > now {
                return Err(until.saturating_duration_since(now));
            }
            *entry = Entry {
                first_at: now,
                attempts: 0,
                locked_until: None,
            };
        }
        if now.saturating_duration_since(entry.first_at) >= window {
            *entry = Entry {
                first_at: now,
                attempts: 0,
                locked_until: None,
            };
        }
        if entry.attempts >= max_attempts {
            // Defensive: a locked entry whose deadline was cleared still must
            // not accept more attempts within the window.
            entry.locked_until = Some(now + lockout);
            return Err(lockout);
        }
        entry.attempts = entry.attempts.saturating_add(1);
        Ok(())
    }

    /// Record a failed verification for a reserved attempt.
    ///
    /// Returns `Some(lockout)` when this failure reached the threshold; the
    /// caller should answer 429 with that duration. `None` means a normal 401.
    pub fn failure(
        &self,
        key: &(String, String),
        now: Instant,
        max_attempts: u32,
        lockout: Duration,
    ) -> Option<Duration> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries.get_mut(key)?;
        if entry.attempts >= max_attempts {
            let duration = entry
                .locked_until
                .and_then(|until| (until > now).then(|| until.saturating_duration_since(now)))
                .unwrap_or(lockout);
            entry.locked_until = Some(now + duration);
            Some(duration)
        } else {
            None
        }
    }

    /// Undo a reservation that ended in an internal error.
    pub fn release(&self, key: &(String, String)) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(key) {
            entry.attempts = entry.attempts.saturating_sub(1);
            if entry.attempts == 0 && entry.locked_until.is_none() {
                entries.remove(key);
            }
        }
    }

    /// Clear a pair's history after a successful login.
    pub fn clear(&self, key: &(String, String)) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(key);
    }

    /// Remaining lockout for `key` at `now`, if any.
    #[must_use]
    pub fn locked_for(&self, key: &(String, String), now: Instant) -> Option<Duration> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries
            .get(key)
            .and_then(|entry| entry.locked_until)
            .and_then(|until| (until > now).then(|| until.saturating_duration_since(now)))
    }
}

/// `Retry-After` seconds for a remaining duration, rounded up and at least 1.
#[must_use]
pub fn retry_after_secs(remaining: Duration) -> u64 {
    remaining.as_secs_f64().ceil().max(1.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (String, String) {
        ("alice".to_owned(), "192.0.2.1".to_owned())
    }

    #[test]
    fn five_failures_lock_the_pair_and_success_clears_it() {
        let limiter = LoginLimiter::new();
        let now = Instant::now();
        let key = key();
        let window = Duration::from_secs(600);
        let lockout = Duration::from_secs(300);

        for attempt in 1..=4 {
            limiter.begin(&key, now, window, lockout, 5).unwrap();
            assert_eq!(limiter.failure(&key, now, 5, lockout), None, "{attempt}");
        }
        limiter.begin(&key, now, window, lockout, 5).unwrap();
        assert!(limiter.failure(&key, now, 5, lockout).is_some());

        let error = limiter.begin(&key, now, window, lockout, 5).unwrap_err();
        assert!(error <= lockout && error > Duration::from_secs(299));
        assert_eq!(retry_after_secs(error), 300);

        // After the lock expires the pair can try again.
        let later = now + lockout + Duration::from_secs(1);
        limiter.begin(&key, later, window, lockout, 5).unwrap();
        limiter.clear(&key);
        limiter.begin(&key, later, window, lockout, 5).unwrap();
    }

    #[test]
    fn a_success_before_the_threshold_resets_the_counter() {
        let limiter = LoginLimiter::new();
        let now = Instant::now();
        let key = key();
        let window = Duration::from_secs(600);
        let lockout = Duration::from_secs(300);
        for _ in 0..4 {
            limiter.begin(&key, now, window, lockout, 5).unwrap();
            assert_eq!(limiter.failure(&key, now, 5, lockout), None);
        }
        limiter.begin(&key, now, window, lockout, 5).unwrap();
        limiter.clear(&key);
        for _ in 0..4 {
            limiter.begin(&key, now, window, lockout, 5).unwrap();
            assert_eq!(limiter.failure(&key, now, 5, lockout), None);
        }
    }

    #[test]
    fn the_window_expires_old_failures() {
        let limiter = LoginLimiter::new();
        let now = Instant::now();
        let key = key();
        let window = Duration::from_secs(10);
        let lockout = Duration::from_secs(30);
        for _ in 0..4 {
            limiter.begin(&key, now, window, lockout, 5).unwrap();
            limiter.failure(&key, now, 5, lockout);
        }
        let later = now + Duration::from_secs(11);
        limiter.begin(&key, later, window, lockout, 5).unwrap();
        assert_eq!(limiter.failure(&key, later, 5, lockout), None);
    }
}
