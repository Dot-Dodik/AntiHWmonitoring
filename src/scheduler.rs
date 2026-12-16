//! Standalone Rust monitoring scheduler configuration, exponential retry backoff,
//! atomic telemetry counters, and Nagios-free host/service state machine helpers.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedulerProfile {
    Eco,
    Balanced,
    Performance,
}

impl SchedulerProfile {
    pub fn from_env() -> Self {
        match std::env::var("ENGINE_PROFILE")
            .unwrap_or_else(|_| "balanced".into())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "eco" => Self::Eco,
            "performance" => Self::Performance,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Eco => "eco",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SchedulerConfig {
    pub profile: SchedulerProfile,
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub retry_base_secs: u64,
    pub retry_max_secs: u64,
    pub batch_size: usize,
    pub interval_secs: u64,
}

fn env_u64(key: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

impl SchedulerConfig {
    pub fn from_env() -> Self {
        let profile = SchedulerProfile::from_env();
        let (def_conc, def_batch, def_interval) = match profile {
            SchedulerProfile::Eco => (32, 32, 120),
            SchedulerProfile::Balanced => (64, 48, 60),
            SchedulerProfile::Performance => (128, 64, 60),
        };
        Self {
            profile,
            concurrency: env_u64("POLL_CONCURRENCY", def_conc, 1, 256) as usize,
            timeout_secs: env_u64("POLL_TIMEOUT_SECS", 8, 2, 30),
            retry_base_secs: env_u64("POLL_RETRY_BASE_SECS", 15, 5, 60),
            retry_max_secs: env_u64("POLL_RETRY_MAX_SECS", 300, 30, 600),
            batch_size: env_u64("POLL_BATCH_SIZE", def_batch, 8, 256) as usize,
            interval_secs: env_u64("POLL_INTERVAL_SECS", def_interval, 30, 300),
        }
    }
}

#[derive(Default)]
pub struct SchedulerStats {
    polls_attempted: AtomicU64,
    polls_succeeded: AtomicU64,
    polls_timed_out: AtomicU64,
    polls_failed: AtomicU64,
    retries_scheduled: AtomicU64,
    recoveries: AtomicU64,
    in_flight: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulerSnapshot {
    pub polls_attempted: u64,
    pub polls_succeeded: u64,
    pub polls_timed_out: u64,
    pub polls_failed: u64,
    pub retries_scheduled: u64,
    pub recoveries: u64,
    pub in_flight: u64,
}

impl SchedulerStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_attempted(&self) {
        self.polls_attempted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_succeeded(&self) {
        self.polls_succeeded.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_timed_out(&self) {
        self.polls_timed_out.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_failed(&self) {
        self.polls_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_retries(&self) {
        self.retries_scheduled.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_recoveries(&self) {
        self.recoveries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_in_flight(&self) {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_in_flight(&self) {
        let mut cur = self.in_flight.load(Ordering::Relaxed);
        while cur > 0 {
            match self.in_flight.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn snapshot(&self) -> SchedulerSnapshot {
        SchedulerSnapshot {
            polls_attempted: self.polls_attempted.load(Ordering::Relaxed),
            polls_succeeded: self.polls_succeeded.load(Ordering::Relaxed),
            polls_timed_out: self.polls_timed_out.load(Ordering::Relaxed),
            polls_failed: self.polls_failed.load(Ordering::Relaxed),
            retries_scheduled: self.retries_scheduled.load(Ordering::Relaxed),
            recoveries: self.recoveries.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
        }
    }
}

/// Computes bounded exponential backoff with deterministic per-host jitter (0..4s)
/// to avoid synchronized retry storms across 5,000+ hosts.
pub fn next_retry_secs(failures: u32, base_secs: u64, max_secs: u64, host_id: i64) -> u64 {
    let safe_base = base_secs.max(1);
    let safe_max = max_secs.max(safe_base);
    let shift = failures.saturating_sub(1).min(6);
    let exp = safe_base.saturating_mul(1u64 << shift);
    let jitter = (host_id.unsigned_abs()) % 5;
    exp.min(safe_max).saturating_add(jitter).min(safe_max)
}

/// Nagios-free service SOFT/HARD transition helper returning `(state_type, next_attempt, changed)`.
#[allow(dead_code)]
pub fn evaluate_service_transition(
    prev_state: &str,
    next_state: &str,
    prev_attempt: i32,
    max_attempts: i32,
) -> (&'static str, i32, bool) {
    let max_att = max_attempts.clamp(1, 10);
    let changed = prev_state != next_state;
    if next_state == "OK" {
        return ("HARD", 1, changed);
    }
    let next_attempt = if changed {
        1
    } else {
        prev_attempt.max(1).saturating_add(1).min(max_att)
    };
    let state_type = if next_attempt >= max_att {
        "HARD"
    } else {
        "SOFT"
    };
    (state_type, next_attempt, changed)
}

/// Nagios-free host state evaluator differentiating UP (0), DOWN (1), and parent-induced UNREACHABLE (2).
#[allow(dead_code)]
pub fn evaluate_host_state(
    age_secs: i64,
    stale_after_secs: i64,
    parent_down: bool,
) -> (i16, &'static str) {
    if age_secs <= stale_after_secs {
        (0, "UP")
    } else if parent_down {
        (2, "UNREACHABLE")
    } else {
        (1, "DOWN")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_exponential_and_capped() {
        assert_eq!(next_retry_secs(1, 15, 300, 0), 15);
        assert_eq!(next_retry_secs(1, 15, 300, 3), 18);
        assert_eq!(next_retry_secs(2, 15, 300, 0), 30);
        assert_eq!(next_retry_secs(3, 15, 300, 0), 60);
        assert_eq!(next_retry_secs(10, 15, 300, 4), 300);
    }

    #[test]
    fn service_soft_hard_and_recovery_transitions() {
        assert_eq!(
            evaluate_service_transition("OK", "CRIT", 1, 3),
            ("SOFT", 1, true)
        );
        assert_eq!(
            evaluate_service_transition("CRIT", "CRIT", 1, 3),
            ("SOFT", 2, false)
        );
        assert_eq!(
            evaluate_service_transition("CRIT", "CRIT", 2, 3),
            ("HARD", 3, false)
        );
        assert_eq!(
            evaluate_service_transition("CRIT", "OK", 3, 3),
            ("HARD", 1, true)
        );
    }

    #[test]
    fn host_up_down_unreachable_states() {
        assert_eq!(evaluate_host_state(20, 180, false), (0, "UP"));
        assert_eq!(evaluate_host_state(20, 180, true), (0, "UP"));
        assert_eq!(evaluate_host_state(190, 180, false), (1, "DOWN"));
        assert_eq!(evaluate_host_state(190, 180, true), (2, "UNREACHABLE"));
    }

    #[test]
    fn atomic_stats_counters() {
        let s = SchedulerStats::new();
        s.inc_attempted();
        s.inc_in_flight();
        s.inc_succeeded();
        s.dec_in_flight();
        s.dec_in_flight();
        s.inc_timed_out();
        s.inc_failed();
        s.inc_retries();
        s.inc_recoveries();
        let snap = s.snapshot();
        assert_eq!(
            snap,
            SchedulerSnapshot {
                polls_attempted: 1,
                polls_succeeded: 1,
                polls_timed_out: 1,
                polls_failed: 1,
                retries_scheduled: 1,
                recoveries: 1,
                in_flight: 0,
            }
        );
    }
}
