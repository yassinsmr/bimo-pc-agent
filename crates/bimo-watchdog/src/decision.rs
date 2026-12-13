//! The restart decision engine — pure logic, no OS calls, fully
//! unit-tested. This is the table the daemon consults every poll.
//!
//! Inputs (all supplied by the daemon, which owns the clocks and the
//! process checks):
//! - heartbeat file state: Missing / Corrupt / Present
//! - heartbeat age (from file `mtime`, never from `ts` alone) and `seq`
//! - clock-jump evidence: `ts` in the future, or an age jump between
//!   two consecutive polls
//! - `agent.exit` file (exit code + stamp), when the agent wrote one
//! - `agent.stopped` flag (written BEFORE an intended exit; stale > 24h
//!   is "unknown", not a blocker)
//! - whether the agent PID is alive (Windows check, path-verified
//!   against the pinned binary by the daemon — a bare PID can be
//!   recycled by another process; `None` = unknown)
//! - the persisted cap state (attempts in window, day cap)
//! - a pending graceful-stop request (PID + deadline), if one is open
//!
//! Decisions, in priority order:
//! 1. Clock jump => Unknown, never restart.
//! 2. Corrupt heartbeat => Unknown, never restart.
//! 3. Missing heartbeat inside the first-beat grace => wait.
//! 4. Intended stop (exit 0 + fresh stopped flag) => never restart.
//! 5. Stale stopped flag (> 24h) => Unknown, never restart.
//! 6. Day cap reached => no restart today.
//! 7. Pending graceful stop past its deadline + still alive => force kill.
//! 8. Silent death (two missing beats / silence threshold) => relaunch,
//!    unless the cap blocks it (then CapHit). When the PID check itself
//!    fails (unknown), the exe-path snapshot is the second opinion:
//!    no agent process anywhere => relaunch; an agent process running
//!    => wait; snapshot failed too => wait (run 3, cycle 119).
//! 9. Non-zero exit WITH an `agent.exit` file => relaunch (cap-checked).
//!    Without the file, exit code is NEVER a trigger: silence is.
//! 10. Everything else => nothing.

use crate::state::{WatchdogState, CAP_ATTEMPTS};

/// Thresholds. Defaults are the design values (§3/§4); the CI
/// scenarios override them through CLI flags so a test run takes
/// seconds, not minutes.
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
  /// Beat interval the agent promises (30s in production).
  pub beat_secs: u64,
  /// Missing-beat margin (15s): a beat is "missing" after beat+margin.
  pub missing_margin_secs: u64,
  /// Silence that declares a silent death (90s in production).
  pub silence_secs: u64,
  /// Grace period for the very first beat after watchdog start (90s).
  pub first_beat_grace_secs: u64,
  /// Graceful-stop wait before a force kill (10s).
  pub graceful_wait_secs: u64,
  /// First-beat deadline after a relaunch (120s in production).
  pub first_beat_timeout_secs: u64,
  /// Continuous heartbeat that counts as a success (300s).
  pub success_secs: u64,
  /// A stopped flag older than this is "unknown" (24h).
  pub stopped_stale_secs: u64,
  /// Backoff between attempts: 5s, 15s, 45s.
  pub backoff_secs: [u64; 3],
  /// Consecutive unknown-snapshot polls before the daemon escalates
  /// with an alert instead of waiting silently forever (council 60,
  /// condition 2). Default 12 polls: 60s at the 5s production poll.
  pub unknown_wait_max_polls: u32,
}

impl Default for Thresholds {
  fn default() -> Self {
    Thresholds {
      beat_secs: 30,
      missing_margin_secs: 15,
      silence_secs: 90,
      first_beat_grace_secs: 90,
      graceful_wait_secs: 10,
      first_beat_timeout_secs: 120,
      success_secs: 300,
      stopped_stale_secs: 86_400,
      backoff_secs: [5, 15, 45],
      unknown_wait_max_polls: 12,
    }
  }
}

impl Thresholds {
  /// Backoff before attempt `n` (0-based). Past the table, reuse 45s.
  pub fn backoff_for(&self, attempt_index: usize) -> u64 {
    self.backoff_secs[attempt_index.min(self.backoff_secs.len() - 1)]
  }
}

#[derive(Debug, Clone, PartialEq)]
pub enum HbFile {
  Missing,
  Corrupt,
  Present { pid: u32, seq: u64, ts: u64, link: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExitInfo {
  pub code: i32,
  pub ts: u64,
}

/// Everything the daemon knows at one poll. `now` is epoch seconds
/// from the watchdog's own clock.
#[derive(Debug, Clone)]
pub struct Ctx {
  pub now: u64,
  pub hb: HbFile,
  /// Age of the heartbeat file (`now - mtime`), when the file exists.
  pub hb_age_secs: Option<u64>,
  /// `seq` of the previous poll's heartbeat, for progress checks.
  pub prev_seq: Option<u64>,
  /// Age jump between the last two polls (> 120s => clock jump).
  pub age_jump_secs: Option<u64>,
  pub agent_exit: Option<ExitInfo>,
  /// Age of the `agent.stopped` flag, when present.
  pub stopped_flag_age_secs: Option<u64>,
  /// Whether the agent PID from the heartbeat is alive, path-verified
  /// against the pinned binary by the daemon (run 2): `Some(true)` is
  /// only the agent itself, `Some(false)` is dead or a recycled PID,
  /// `None` means the check itself failed (unknown, not dead).
  pub agent_pid_alive: Option<bool>,
  /// Whether ANY process is running the pinned agent binary (matched
  /// by exe path, not by PID). Used only when the heartbeat file is
  /// missing: it is what separates "the agent never started" (safe to
  /// launch — the bootstrap case) from "the agent is alive but its
  /// heartbeat file is gone" (never launch a second one). `None` means
  /// the check itself failed (unknown, not dead).
  pub agent_process_alive: Option<bool>,
  /// A graceful-stop request already sent, with its deadline.
  pub pending_stop: Option<PendingStop>,
  /// Consecutive polls so far whose reason was an unknown snapshot
  /// (`pid_check_failed_unknown` / `process_check_failed_unknown`),
  /// counted by the daemon. At `unknown_wait_max_polls` the engine
  /// answers `SnapshotUnknownAlert` instead of waiting one more poll
  /// (council 60, condition 2).
  pub unknown_polls: u32,
  /// Seconds since the watchdog started (for the first-beat grace).
  pub uptime_secs: u64,
  pub shadow: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PendingStop {
  pub pid: u32,
  pub deadline_secs: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
  /// Do nothing this poll.
  Nothing { reason: &'static str },
  /// The agent is alive but silent: ask it to stop nicely first.
  RequestGracefulStop { pid: u32 },
  /// Graceful wait expired and it is still alive: kill the tree.
  ForceKill { pid: u32 },
  /// Relaunch the agent (cap and backoff already checked by the caller
  /// through `cap_allows`; this decision carries the backoff to wait).
  Relaunch { backoff_secs: u64 },
  /// Cap reached: no relaunch; the caller writes the alert + bundle.
  CapHit { attempts_in_window: usize },
  /// The snapshot has failed for `unknown_wait_max_polls` consecutive
  /// polls: the caller writes an alert file + log event and resets its
  /// counter. The watchdog still does NOT relaunch blind — the alert
  /// is the escalation, not a launch permit (council 60, condition 2).
  SnapshotUnknownAlert { polls: u32 },
  /// Day cap reached: no relaunch for the rest of the day.
  DayCapStop { hits_today: usize },
}

impl Decision {
  /// In shadow mode every acting decision degrades to a logged
  /// "would-do": the daemon records it and does nothing.
  pub fn is_action(&self) -> bool {
    matches!(self, Decision::RequestGracefulStop { .. } | Decision::ForceKill { .. } | Decision::Relaunch { .. })
  }
}

/// The one function the daemon calls. Pure: same inputs, same decision.
pub fn decide(ctx: &Ctx, th: &Thresholds, state: &WatchdogState, today: &str) -> Decision {
  // 1. Clock jump: ts in the future, or an impossible age jump.
  if let HbFile::Present { ts, .. } = &ctx.hb {
    if *ts > ctx.now + 60 {
      return Decision::Nothing { reason: "clock_jump_future_ts" };
    }
  }
  if let Some(jump) = ctx.age_jump_secs {
    if jump > 120 {
      return Decision::Nothing { reason: "clock_jump_age" };
    }
  }
  // 2. Corrupt heartbeat => unknown, never restart.
  if ctx.hb == HbFile::Corrupt {
    return Decision::Nothing { reason: "heartbeat_corrupt_unknown" };
  }
  // 5 (early). Stale stopped flag => unknown, never restart.
  if let Some(age) = ctx.stopped_flag_age_secs {
    if age > th.stopped_stale_secs {
      return Decision::Nothing { reason: "stopped_flag_stale_unknown" };
    }
  }
  // 4. Intended stop: exit 0 + fresh stopped flag => respect it.
  if let (Some(exit), Some(_)) = (&ctx.agent_exit, ctx.stopped_flag_age_secs) {
    if exit.code == 0 {
      return Decision::Nothing { reason: "intended_stop" };
    }
  }
  // 6. Day cap.
  if state.day_cap_reached(today) {
    return Decision::DayCapStop { hits_today: state.day_cap_hits };
  }
  // 7. Pending graceful stop: deadline passed + still alive => kill.
  if let Some(pending) = &ctx.pending_stop {
    if ctx.now >= pending.deadline_secs {
      match ctx.agent_pid_alive {
        Some(true) => return Decision::ForceKill { pid: pending.pid },
        Some(false) => return relaunch_or_cap(ctx, th, state),
        None => return Decision::Nothing { reason: "pending_stop_pid_unknown" },
      }
    }
    return Decision::Nothing { reason: "graceful_wait_pending" };
  }
  // 3. Missing heartbeat inside the first-beat grace => wait.
  if ctx.hb == HbFile::Missing && ctx.uptime_secs < th.first_beat_grace_secs {
    return Decision::Nothing { reason: "first_beat_grace" };
  }
  // 8/9. The trigger analysis.
  let silent = match (&ctx.hb, ctx.hb_age_secs) {
    (HbFile::Present { .. }, Some(age)) => age >= th.silence_secs,
    (HbFile::Missing, _) => ctx.uptime_secs >= th.first_beat_grace_secs,
    _ => false,
  };
  let exited_nonzero = matches!(&ctx.agent_exit, Some(e) if e.code != 0);
  if !silent && exited_nonzero {
    // Heartbeat fresh but an exit file claims a non-zero exit: the file
    // is stale (a new instance is already beating). Never touch a live
    // agent on a stale file — the council-59 twin-agent finding.
    return Decision::Nothing { reason: "exit_file_stale_beat_fresh" };
  }
  if silent || exited_nonzero {
    // A missing heartbeat file is the bootstrap case: there is no PID
    // to check, so the PID guard cannot speak. The exe-path check
    // decides instead — it is what keeps this branch from ever
    // launching a second live agent (the council-59 twin finding).
    // Run 1 (cycle 119) proved the old shape wrong: with the PID
    // guard applied here too, a missing file could never relaunch at
    // all (S2/S3: 0 attempts), so the system could never bootstrap.
    if ctx.hb == HbFile::Missing {
      return match ctx.agent_process_alive {
        Some(false) => relaunch_or_cap(ctx, th, state),
        Some(true) => Decision::Nothing { reason: "agent_alive_no_heartbeat" },
        None => unknown_or_alert(ctx, th, "process_check_failed_unknown"),
      };
    }
    // A heartbeat file exists: the PID guard decides. Alive-but-silent
    // gets a graceful stop first, never a raw kill. A failed PID check
    // is "unknown": wait, never relaunch blind — UNLESS the exe-path
    // snapshot (already computed every poll) says no process runs the
    // agent binary at all. Run 3 (cycle 119) proved the bare wait
    // stalls forever: on a busy runner the dead agent's PID is quickly
    // recycled by a process the watchdog cannot open (OpenProcess
    // error 5), so the PID check can never answer — S1 never relaunched
    // in 40s and S2 never reached its cap. The snapshot answers the
    // same question at machine level ("does ANY process run the agent
    // binary"), and it is the guard the bootstrap branch already
    // trusts. Its blind spot — a live agent process the snapshot cannot
    // open (cross-user, production service account) — is the §18.7
    // arrival question, named in the design; it is not a new hazard
    // class, and a snapshot that itself fails still waits.
    match ctx.agent_pid_alive {
      Some(true) => {
        if let HbFile::Present { pid, .. } = &ctx.hb {
          return Decision::RequestGracefulStop { pid: *pid };
        }
        return Decision::Nothing { reason: "pid_alive_no_hb_pid" };
      }
      Some(false) => return relaunch_or_cap(ctx, th, state),
      None => return match ctx.agent_process_alive {
        Some(false) => relaunch_or_cap(ctx, th, state),
        Some(true) => Decision::Nothing { reason: "agent_alive_no_heartbeat" },
        None => unknown_or_alert(ctx, th, "pid_check_failed_unknown"),
      },
    }
  }
  Decision::Nothing { reason: "healthy" }
}

/// The snapshot-failure wait, bounded (council 60, condition 2):
/// below the limit it is a wait; at the limit it is an alert. The
/// alert is the escalation, never a launch permit — the watchdog
/// still never relaunches blind.
fn unknown_or_alert(ctx: &Ctx, th: &Thresholds, reason: &'static str) -> Decision {
  if ctx.unknown_polls >= th.unknown_wait_max_polls {
    Decision::SnapshotUnknownAlert { polls: ctx.unknown_polls }
  } else {
    Decision::Nothing { reason }
  }
}

/// Did this poll's relaunch/cap decision come from the snapshot's
/// second opinion? True exactly when the PID check failed (unknown)
/// and the snapshot says no agent process runs, with a heartbeat
/// file present — the only path to `Relaunch`/`CapHit` with those
/// inputs is the run-3 second-opinion branch. The daemon logs the
/// `watchdog.second_opinion_used` audit event on it (council 60,
/// condition 1). Meaningless unless the decision is `Relaunch` or
/// `CapHit`: every earlier gate (clock jump, corrupt, day cap,
/// pending stop) returns before this branch.
pub fn snapshot_second_opinion(ctx: &Ctx) -> bool {
  ctx.agent_pid_alive.is_none()
    && ctx.agent_process_alive == Some(false)
    && matches!(ctx.hb, HbFile::Present { .. })
}

fn relaunch_or_cap(_ctx: &Ctx, th: &Thresholds, state: &WatchdogState) -> Decision {
  let now = _ctx.now;
  let in_window = state.attempts_in_window(now);
  if in_window >= CAP_ATTEMPTS {
    return Decision::CapHit { attempts_in_window: in_window };
  }
  Decision::Relaunch { backoff_secs: th.backoff_for(in_window) }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::state::{WatchdogState, DAY_CAP_HITS};

  fn base_ctx() -> Ctx {
    Ctx {
      now: 1_796_000_000,
      hb: HbFile::Present { pid: 4242, seq: 10, ts: 1_795_999_990, link: "up".into() },
      hb_age_secs: Some(10),
      prev_seq: Some(9),
      age_jump_secs: Some(5),
      agent_exit: None,
      stopped_flag_age_secs: None,
      agent_pid_alive: Some(true),
      agent_process_alive: Some(false),
      pending_stop: None,
      unknown_polls: 0,
      uptime_secs: 1000,
      shadow: false,
    }
  }

  fn decide_default(ctx: &Ctx) -> Decision {
    decide(ctx, &Thresholds::default(), &WatchdogState::default(), "2026-11-30")
  }

  #[test]
  fn healthy_beat_is_nothing() {
    assert_eq!(decide_default(&base_ctx()), Decision::Nothing { reason: "healthy" });
  }

  #[test]
  fn table_silent_dead_alive_gets_graceful_stop_first() {
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    assert_eq!(decide_default(&c), Decision::RequestGracefulStop { pid: 4242 });
  }

  #[test]
  fn table_pending_stop_deadline_passed_alive_kills() {
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.pending_stop = Some(PendingStop { pid: 4242, deadline_secs: 1_795_999_990 });
    assert_eq!(decide_default(&c), Decision::ForceKill { pid: 4242 });
  }

  #[test]
  fn table_pending_stop_deadline_passed_dead_relaunches() {
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.pending_stop = Some(PendingStop { pid: 4242, deadline_secs: 1_795_999_990 });
    c.agent_pid_alive = Some(false);
    assert_eq!(decide_default(&c), Decision::Relaunch { backoff_secs: 5 });
  }

  #[test]
  fn table_pending_stop_waiting_is_nothing() {
    let mut c = base_ctx();
    c.pending_stop = Some(PendingStop { pid: 4242, deadline_secs: 1_796_000_100 });
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "graceful_wait_pending" });
  }

  #[test]
  fn table_silent_dead_pid_dead_relaunches() {
    // The process is gone: silence alone is enough to relaunch — the
    // PID check is only a guard for the alive case, never a blocker
    // for the dead one.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = Some(false);
    assert_eq!(decide_default(&c), Decision::Relaunch { backoff_secs: 5 });
  }

  #[test]
  fn table_silent_pid_check_failed_and_snapshot_failed_waits() {
    // A failed PID check is "unknown" — and when the snapshot itself
    // fails too, there is no second opinion: relaunching blind could
    // run a second live agent, so the watchdog waits instead.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = None;
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "pid_check_failed_unknown" });
  }

  #[test]
  fn table_snapshot_unknown_below_limit_waits() {
    // Council 60, condition 2: below the poll limit the bounded
    // wait is still just a wait.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = None;
    c.unknown_polls = 11;
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "pid_check_failed_unknown" });
  }

  #[test]
  fn table_snapshot_unknown_at_limit_alerts() {
    // Council 60, condition 2: at the limit (12 consecutive unknown
    // polls) the engine answers with an alert, not one more wait —
    // and the alert is not a launch permit.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = None;
    c.unknown_polls = 12;
    assert_eq!(decide_default(&c), Decision::SnapshotUnknownAlert { polls: 12 });
  }

  #[test]
  fn table_missing_snapshot_unknown_at_limit_alerts() {
    // The same bound on the bootstrap branch: a missing heartbeat
    // file with a failing snapshot alerts instead of waiting forever.
    let mut c = base_ctx();
    c.hb = HbFile::Missing;
    c.hb_age_secs = None;
    c.uptime_secs = 200;
    c.agent_pid_alive = None;
    c.agent_process_alive = None;
    c.unknown_polls = 12;
    assert_eq!(decide_default(&c), Decision::SnapshotUnknownAlert { polls: 12 });
  }

  #[test]
  fn second_opinion_detected_only_on_pid_unknown_plus_snapshot_dead() {
    // Council 60, condition 1: the audit flag fires exactly on the
    // run-3 branch — PID check failed, snapshot says no agent runs.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = Some(false);
    assert!(snapshot_second_opinion(&c));
    // A verified-dead PID is not a second opinion: the PID guard
    // itself decided.
    c.agent_pid_alive = Some(false);
    assert!(!snapshot_second_opinion(&c));
    // A live agent seen by the snapshot is not one either.
    c.agent_pid_alive = None;
    c.agent_process_alive = Some(true);
    assert!(!snapshot_second_opinion(&c));
    // No heartbeat file at all: the bootstrap branch, not the
    // second opinion.
    c.hb = HbFile::Missing;
    c.agent_process_alive = Some(false);
    assert!(!snapshot_second_opinion(&c));
  }

  #[test]
  fn table_silent_pid_unknown_snapshot_dead_relaunches() {
    // Run 3 (cycle 119): the PID check failed (dead PID recycled by
    // an unopenable process) but the snapshot says no process runs the
    // agent binary — the agent is dead, relaunch.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = Some(false);
    assert_eq!(decide_default(&c), Decision::Relaunch { backoff_secs: 5 });
  }

  #[test]
  fn table_silent_pid_unknown_snapshot_alive_waits() {
    // Same unknown PID check, but the snapshot sees an agent process
    // running: never launch a second one — wait for its heartbeat.
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = None;
    c.agent_process_alive = Some(true);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "agent_alive_no_heartbeat" });
  }

  #[test]
  fn table_exit_file_stale_when_beat_fresh() {
    // Fresh heartbeat + a non-zero exit file: the file is from a past
    // incarnation; the live agent is never touched.
    let mut c = base_ctx();
    c.agent_exit = Some(ExitInfo { code: 1, ts: 1_795_999_990 });
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "exit_file_stale_beat_fresh" });
  }

  #[test]
  fn table_missing_inside_grace_waits() {
    let mut c = base_ctx();
    c.hb = HbFile::Missing;
    c.hb_age_secs = None;
    c.uptime_secs = 30;
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "first_beat_grace" });
  }

  #[test]
  fn table_missing_after_grace_relaunches() {
    let mut c = base_ctx();
    c.hb = HbFile::Missing;
    c.hb_age_secs = None;
    c.uptime_secs = 200;
    c.agent_pid_alive = None; // no PID is known when the file is missing
    c.agent_process_alive = Some(false); // and no agent process runs
    assert_eq!(decide_default(&c), Decision::Relaunch { backoff_secs: 5 });
  }

  #[test]
  fn table_missing_agent_alive_but_no_heartbeat_waits() {
    // The agent runs but its heartbeat file is gone (deleted, disk
    // hiccup): launching a second one would run commands twice, so
    // the watchdog waits for the file to reappear on the next beat.
    let mut c = base_ctx();
    c.hb = HbFile::Missing;
    c.hb_age_secs = None;
    c.uptime_secs = 200;
    c.agent_pid_alive = None;
    c.agent_process_alive = Some(true);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "agent_alive_no_heartbeat" });
  }

  #[test]
  fn table_missing_process_check_failed_waits() {
    // The exe-path check itself failed: fail closed, never launch blind.
    let mut c = base_ctx();
    c.hb = HbFile::Missing;
    c.hb_age_secs = None;
    c.uptime_secs = 200;
    c.agent_pid_alive = None;
    c.agent_process_alive = None;
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "process_check_failed_unknown" });
  }

  #[test]
  fn table_corrupt_never_restarts() {
    let mut c = base_ctx();
    c.hb = HbFile::Corrupt;
    c.hb_age_secs = Some(500);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "heartbeat_corrupt_unknown" });
  }

  #[test]
  fn table_intended_stop_is_respected() {
    let mut c = base_ctx();
    c.agent_exit = Some(ExitInfo { code: 0, ts: 1_795_999_990 });
    c.stopped_flag_age_secs = Some(60);
    c.hb_age_secs = Some(500);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "intended_stop" });
  }

  #[test]
  fn table_stale_stopped_flag_is_unknown_not_blocker_forever() {
    let mut c = base_ctx();
    c.agent_exit = Some(ExitInfo { code: 0, ts: 1_795_900_000 });
    c.stopped_flag_age_secs = Some(90_000); // > 24h
    c.hb_age_secs = Some(500);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "stopped_flag_stale_unknown" });
  }

  #[test]
  fn table_exit_nonzero_without_file_is_not_a_trigger() {
    // No agent.exit file, fresh heartbeat: nothing happens. Exit code
    // alone is never a trigger — only silence is.
    let mut c = base_ctx();
    c.agent_exit = None;
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "healthy" });
  }

  #[test]
  fn table_exit_nonzero_with_file_relaunches() {
    let mut c = base_ctx();
    c.agent_exit = Some(ExitInfo { code: 1, ts: 1_795_999_990 });
    c.hb_age_secs = Some(95); // silent, so the exit file is not stale
    c.agent_pid_alive = Some(false);
    assert_eq!(decide_default(&c), Decision::Relaunch { backoff_secs: 5 });
  }

  #[test]
  fn table_cap_blocks_fourth_attempt() {
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    c.agent_pid_alive = Some(false);
    let mut s = WatchdogState::default();
    s.record_attempt(1_795_999_900);
    s.record_attempt(1_795_999_950);
    s.record_attempt(1_796_000_000 - 5);
    assert_eq!(decide(&c, &Thresholds::default(), &s, "2026-11-30"), Decision::CapHit { attempts_in_window: 3 });
  }

  #[test]
  fn table_day_cap_blocks_everything() {
    let mut c = base_ctx();
    c.hb_age_secs = Some(95);
    let mut s = WatchdogState::default();
    s.record_day_cap_hit("2026-11-30");
    s.record_day_cap_hit("2026-11-30");
    s.record_day_cap_hit("2026-11-30");
    assert_eq!(
      decide(&c, &Thresholds::default(), &s, "2026-11-30"),
      Decision::DayCapStop { hits_today: DAY_CAP_HITS }
    );
  }

  #[test]
  fn table_clock_jump_future_ts_is_unknown() {
    let mut c = base_ctx();
    c.hb = HbFile::Present { pid: 4242, seq: 10, ts: 1_796_000_500, link: "up".into() };
    c.hb_age_secs = Some(500);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "clock_jump_future_ts" });
  }

  #[test]
  fn table_clock_jump_age_is_unknown() {
    let mut c = base_ctx();
    c.age_jump_secs = Some(300);
    c.hb_age_secs = Some(500);
    assert_eq!(decide_default(&c), Decision::Nothing { reason: "clock_jump_age" });
  }

  #[test]
  fn backoff_grows_5_15_45() {
    let th = Thresholds::default();
    assert_eq!(th.backoff_for(0), 5);
    assert_eq!(th.backoff_for(1), 15);
    assert_eq!(th.backoff_for(2), 45);
    assert_eq!(th.backoff_for(9), 45);
  }
}
