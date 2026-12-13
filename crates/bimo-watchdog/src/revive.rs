//! Supervisor revive decision (council 152, condition 1; cycle 323).
//!
//! The `BIMO Supervisor Revive` scheduled task (arrival-package-spec
//! §17) no longer launches the watchdog blindly. Its action is the
//! `bimo-revive` helper, which first reads `watchdog.heartbeat`:
//!
//! - fresh heartbeat -> the supervisor is alive and beating: do
//!   nothing (`Healthy`). This is the normal 5-minute tick.
//! - missing/corrupt heartbeat -> start the watchdog; the singleton
//!   guard arbitrates if a copy is in fact alive (`Start`). A corrupt
//!   file carries no trustworthy pid, so nothing is ever killed on
//!   its say-so.
//! - stale heartbeat + pid path-verified as the watchdog exe -> the
//!   supervisor is hung: it still holds the singleton, so a plain
//!   relaunch would exit as `second_instance` and the exposure would
//!   be unbounded and silent (the hole council 152 closed). Kill it,
//!   then start a fresh copy (`KillHungThenStart`).
//! - stale heartbeat + pid verified dead / not the watchdog -> start
//!   (`Start`).
//! - stale heartbeat + pid liveness unknown -> never kill an
//!   unverified pid; attempt a start and let the singleton arbitrate
//!   (`StartUnknownPid`). Declared limit: if the hung copy is the one
//!   holding the singleton and its liveness cannot be verified, this
//!   tick cannot clear it; the event is logged, not silent.
//!
//! Age is heartbeat-file mtime age, never the `ts` field alone (same
//! rule as the agent heartbeat, council 59 condition 2). The default
//! stale threshold is 90s: the watchdog beats every 30s, so stale
//! means at least three missed beats.
//!
//! Condition 3 (revival-gap ledger) lives here too: at startup the
//! watchdog reads the previous `watchdog.heartbeat` mtime and, when
//! the gap exceeds the threshold, logs `watchdog.revival_gap` with
//! the gap and the previous pid. Consumers: the idea-د cloud
//! exercise, the Hand health surface, and the arrival-day
//! revive-drill receipt.

/// Default stale threshold: 3 missed 30s beats.
pub const DEFAULT_STALE_SECS: u64 = 90;

/// What the revive helper observed about `watchdog.heartbeat`.
#[derive(Debug, Clone, PartialEq)]
pub enum SupervisorHb {
  Missing,
  Corrupt,
  Present { pid: u32, age_secs: u64 },
}

/// What the revive helper must do this tick.
#[derive(Debug, Clone, PartialEq)]
pub enum ReviveDecision {
  /// Heartbeat fresh: supervisor alive and beating. Do nothing.
  Healthy { pid: u32, age_secs: u64 },
  /// Start the watchdog (singleton arbitrates). `reason` is logged.
  Start { reason: &'static str },
  /// Stale heartbeat, pid path-verified as the watchdog: hung.
  /// Kill it, then start a fresh copy.
  KillHungThenStart { pid: u32, age_secs: u64 },
  /// Stale heartbeat but pid liveness unverifiable: never kill an
  /// unverified pid; attempt a start, singleton arbitrates.
  StartUnknownPid { pid: u32, age_secs: u64 },
}

/// Decide one revive tick. `pid_verified_alive` is the path-verified
/// liveness of the heartbeat pid (`process::pid_is_agent` against the
/// watchdog exe path): `Some(true)` alive and is the watchdog,
/// `Some(false)` dead or a different process, `None` unknown.
pub fn decide_revive(
  hb: &SupervisorHb,
  pid_verified_alive: Option<bool>,
  stale_secs: u64,
) -> ReviveDecision {
  match hb {
    SupervisorHb::Missing => ReviveDecision::Start { reason: "heartbeat_missing" },
    SupervisorHb::Corrupt => ReviveDecision::Start { reason: "heartbeat_corrupt" },
    SupervisorHb::Present { pid, age_secs } => {
      if *age_secs <= stale_secs {
        ReviveDecision::Healthy { pid: *pid, age_secs: *age_secs }
      } else {
        match pid_verified_alive {
          Some(true) => ReviveDecision::KillHungThenStart { pid: *pid, age_secs: *age_secs },
          Some(false) => ReviveDecision::Start { reason: "heartbeat_stale_pid_dead" },
          None => ReviveDecision::StartUnknownPid { pid: *pid, age_secs: *age_secs },
        }
      }
    }
  }
}

/// Revival-gap ledger (council 152, condition 3): given the previous
/// heartbeat mtime and the new start time, the gap worth recording.
/// `None` on first ever start (no previous heartbeat) and on a
/// normal quick restart within the threshold.
pub fn revival_gap(prev_mtime_secs: Option<u64>, now_secs: u64, stale_secs: u64) -> Option<u64> {
  let prev = prev_mtime_secs?;
  let gap = now_secs.saturating_sub(prev);
  if gap > stale_secs {
    Some(gap)
  } else {
    None
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn fresh_heartbeat_is_healthy_even_at_threshold() {
    let hb = SupervisorHb::Present { pid: 42, age_secs: 90 };
    assert_eq!(
      decide_revive(&hb, Some(true), DEFAULT_STALE_SECS),
      ReviveDecision::Healthy { pid: 42, age_secs: 90 }
    );
    let hb = SupervisorHb::Present { pid: 42, age_secs: 0 };
    assert!(matches!(decide_revive(&hb, None, DEFAULT_STALE_SECS), ReviveDecision::Healthy { .. }));
  }

  #[test]
  fn stale_and_verified_alive_is_hung_kill_then_start() {
    let hb = SupervisorHb::Present { pid: 42, age_secs: 91 };
    assert_eq!(
      decide_revive(&hb, Some(true), DEFAULT_STALE_SECS),
      ReviveDecision::KillHungThenStart { pid: 42, age_secs: 91 }
    );
  }

  #[test]
  fn stale_and_dead_pid_starts_without_kill() {
    let hb = SupervisorHb::Present { pid: 42, age_secs: 600 };
    assert_eq!(
      decide_revive(&hb, Some(false), DEFAULT_STALE_SECS),
      ReviveDecision::Start { reason: "heartbeat_stale_pid_dead" }
    );
  }

  #[test]
  fn stale_and_unknown_pid_never_kills() {
    let hb = SupervisorHb::Present { pid: 42, age_secs: 600 };
    assert_eq!(
      decide_revive(&hb, None, DEFAULT_STALE_SECS),
      ReviveDecision::StartUnknownPid { pid: 42, age_secs: 600 }
    );
  }

  #[test]
  fn missing_and_corrupt_start_singleton_arbitrates() {
    assert_eq!(
      decide_revive(&SupervisorHb::Missing, None, DEFAULT_STALE_SECS),
      ReviveDecision::Start { reason: "heartbeat_missing" }
    );
    assert_eq!(
      decide_revive(&SupervisorHb::Corrupt, None, DEFAULT_STALE_SECS),
      ReviveDecision::Start { reason: "heartbeat_corrupt" }
    );
  }

  #[test]
  fn gap_ledger_only_above_threshold() {
    assert_eq!(revival_gap(None, 10_000, DEFAULT_STALE_SECS), None);
    assert_eq!(revival_gap(Some(9_950), 10_000, DEFAULT_STALE_SECS), None);
    assert_eq!(revival_gap(Some(9_910), 10_000, DEFAULT_STALE_SECS), None);
    assert_eq!(revival_gap(Some(9_909), 10_000, DEFAULT_STALE_SECS), Some(91));
    // Clock stepped backwards: saturates, no phantom gap.
    assert_eq!(revival_gap(Some(10_500), 10_000, DEFAULT_STALE_SECS), None);
  }
}
