//! `bimo-watchdog` — the watchdog daemon (Windows service in production).
//!
//! Usage:
//!   bimo-watchdog --config <watchdog.json> [--data-dir <dir>]
//!     [--shadow] [--beat-secs N] [--poll-secs N] [--silence-secs N]
//!     [--first-beat-grace-secs N] [--graceful-wait-secs N]
//!     [--first-beat-timeout-secs N] [--run-secs N] [--once]
//!
//! `--run-secs` / `--once` exist for the CI scenarios (cycle 119):
//! they bound a run so the workflow can assert on the log afterwards.
//! `--unknown-wait-max-polls N` bounds the snapshot-failure wait
//! (council 60, condition 2; default 12 polls). `--force-snapshot-unknown`
//! is CI fault injection ONLY (scenario S8): it forces the exe-path
//! snapshot to answer "unknown" so the escalation path can be proven
//! end to end — a real snapshot failure cannot be forced on the
//! runner, and the flag must never be used in production.
//!
//! Exit codes: 0 clean run, 1 config/binary/anchor failure (fail
//! closed: a watchdog that cannot verify its agent does not run),
//! 2 usage error. A second instance exits 0 after logging
//! `watchdog.second_instance` — it is not an error, it is the guard
//! working.

use bimo_watchdog::canary::{fresh_token, verify_canary, write_canary, CanaryError};
use bimo_watchdog::config::WatchdogConfig;
use bimo_watchdog::decision::{decide, snapshot_second_opinion, Ctx, Decision, ExitInfo, HbFile, PendingStop, Thresholds};
use bimo_watchdog::diagnostics::{
  build_bundle, prune_snapshot_unknown_alerts, SNAPSHOT_UNKNOWN_ALERT_CAP,
};
use bimo_watchdog::heartbeat::{self, Heartbeat};
use bimo_watchdog::jitter::{Beat, JitterProbe};
use bimo_watchdog::process::{self, PathCheck};
use bimo_watchdog::state::{date_of, WatchdogState, DAY_CAP_HITS};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_exit(path: &Path) -> Option<ExitInfo> {
  let raw = fs::read_to_string(path).ok()?;
  let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
  Some(ExitInfo { code: v.get("code")?.as_i64()? as i32, ts: v.get("ts")?.as_u64()? })
}

struct Logger {
  path: PathBuf,
}

impl Logger {
  fn event(&self, event: &str, extra: serde_json::Value) {
    let mut v = json!({ "event": event, "ts": now_secs() });
    if let serde_json::Value::Object(map) = extra {
      for (k, val) in map {
        v[k] = val;
      }
    }
    let line = serde_json::to_string(&v).unwrap_or_default();
    // Rotation: 10MB per file, keep the last 3 (design §6).
    if let Ok(md) = fs::metadata(&self.path) {
      if md.len() > 10 * 1024 * 1024 {
        for i in (1..3).rev() {
          let from = self.path.with_extension(format!("jsonl.{i}"));
          let to = self.path.with_extension(format!("jsonl.{}", i + 1));
          let _ = fs::rename(&from, &to);
        }
        let _ = fs::rename(&self.path, self.path.with_extension("jsonl.1"));
      }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.path) {
      use std::io::Write;
      let _ = writeln!(f, "{line}");
    }
  }
}

fn usage() -> ! {
  eprintln!("usage: bimo-watchdog --config <watchdog.json> [--data-dir <dir>] [--shadow] [--beat-secs N] [--poll-secs N] [--silence-secs N] [--first-beat-grace-secs N] [--graceful-wait-secs N] [--first-beat-timeout-secs N] [--unknown-wait-max-polls N] [--force-snapshot-unknown] [--run-secs N] [--once]");
  std::process::exit(2);
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut config_path: Option<String> = None;
  let mut data_dir_override: Option<String> = None;
  let mut shadow_cli = false;
  let mut th = Thresholds::default();
  let mut poll_secs: u64 = 5;
  let mut run_secs: Option<u64> = None;
  let mut once = false;
  let mut force_snapshot_unknown = false;
  let mut i = 0;
  while i < args.len() {
    let a = &args[i];
    let take = |i: &mut usize| -> String {
      *i += 1;
      if *i >= args.len() {
        usage();
      }
      args[*i].clone()
    };
    match a.as_str() {
      "--config" => config_path = Some(take(&mut i)),
      "--data-dir" => data_dir_override = Some(take(&mut i)),
      "--shadow" => shadow_cli = true,
      "--beat-secs" => th.beat_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--poll-secs" => poll_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--silence-secs" => th.silence_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--first-beat-grace-secs" => th.first_beat_grace_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--graceful-wait-secs" => th.graceful_wait_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--first-beat-timeout-secs" => th.first_beat_timeout_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--unknown-wait-max-polls" => th.unknown_wait_max_polls = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--force-snapshot-unknown" => force_snapshot_unknown = true,
      "--run-secs" => run_secs = Some(take(&mut i).parse().unwrap_or_else(|_| usage())),
      "--once" => once = true,
      _ => usage(),
    }
    i += 1;
  }
  let config_path = match config_path {
    Some(p) => PathBuf::from(p),
    None => usage(),
  };
  let cfg = match WatchdogConfig::load(&config_path) {
    Ok(c) => c,
    Err(e) => {
      eprintln!("watchdog: bad config: {e}");
      std::process::exit(1);
    }
  };
  let data_dir = match data_dir_override {
    Some(d) => PathBuf::from(d),
    None => cfg.data_dir.clone(),
  };
  if let Err(e) = fs::create_dir_all(&data_dir) {
    eprintln!("watchdog: cannot create data dir: {e}");
    std::process::exit(1);
  }
  let log = Logger { path: data_dir.join("watchdog.log.jsonl") };
  // Singleton guard (Windows): a second copy logs and exits cleanly.
  if !process::acquire_singleton() {
    log.event("watchdog.second_instance", json!({}));
    eprintln!("watchdog: another instance is already running");
    return;
  }
  // Trust anchor: refuse to run with an unverified agent binary.
  if let Err(e) = cfg.verify_binary() {
    log.event("watchdog.binary_rejected", json!({ "reason": e }));
    eprintln!("watchdog: binary rejected: {e}");
    std::process::exit(1);
  }
  let shadow = shadow_cli || cfg.shadow;
  let hb_path = data_dir.join("guardian.heartbeat");
  let canary_path = data_dir.join("guardian.canary");
  let exit_path = data_dir.join("agent.exit");
  let stopped_path = data_dir.join("agent.stopped");
  let stop_request_path = data_dir.join("watchdog.stop_request");
  let state_path = data_dir.join("watchdog.state.json");
  let agent_log_path = data_dir.join("agent.log");
  let mut state = WatchdogState::load(&state_path);
  let mut jitter = JitterProbe::new();
  let started = Instant::now();
  let start_epoch = now_secs();
  let own_pid = std::process::id();
  log.event("watchdog.started", json!({ "pid": own_pid, "version": VERSION, "shadow": shadow, "session_launch": cfg.session_launch }));
  // Revival-gap ledger (council 152, condition 3): if a previous
  // watchdog heartbeat exists and its mtime is older than the stale
  // threshold, record how long the supervisor was absent. Read
  // before the loop overwrites watchdog.heartbeat with our own.
  {
    let prev_hb_path = data_dir.join("watchdog.heartbeat");
    let prev_pid = heartbeat::load(&prev_hb_path).ok().map(|h| h.pid);
    if let Some(gap) = bimo_watchdog::revive::revival_gap(
      heartbeat::mtime_secs(&prev_hb_path),
      now_secs(),
      bimo_watchdog::revive::DEFAULT_STALE_SECS,
    ) {
      log.event("watchdog.revival_gap", json!({ "gap_secs": gap, "prev_pid": prev_pid, "pid": own_pid }));
    }
  }

  let mut seq: u64 = 0;
  let mut prev_seq: Option<u64> = None;
  let mut prev_age: Option<u64> = None;
  let mut pending_stop: Option<PendingStop> = None;
  let mut healthy_since: Option<Instant> = None;
  let mut last_beat_at = Instant::now();
  let mut day_cap_alerted_for: Option<String> = None;
  let mut cap_alerted_for: Option<u64> = None;
  // Run-2 diagnosis: log a "waiting" reason only when it changes, so
  // a stalled watchdog leaves its reason in the log instead of
  // silence; and escalate repeated kill failures to an alert file.
  let mut last_waiting_reason: Option<&'static str> = None;
  let mut kill_failures: u32 = 0;
  // Council 60, condition 2: consecutive polls stuck on an unknown
  // snapshot. At the threshold the engine answers with an alert
  // instead of one more silent wait.
  let mut unknown_polls: u32 = 0;

  loop {
    let now = now_secs();
    let uptime = started.elapsed().as_secs();
    // --- own heartbeat + canary (every beat interval) ---
    if last_beat_at.elapsed().as_secs() >= th.beat_secs || seq == 0 {
      seq += 1;
      let hb = Heartbeat::new(own_pid, VERSION, now, seq, "up");
      let _ = heartbeat::write_atomic(&data_dir.join("watchdog.heartbeat"), &hb);
      let token = fresh_token(now, seq, own_pid);
      let _ = write_canary(&canary_path, &token, now, seq);
      last_beat_at = Instant::now();
    }
    // --- observe the agent ---
    let hb_file = heartbeat::load(&hb_path);
    let (hb_state, hb_age, hb_pid) = match &hb_file {
      Ok(h) => {
        let age = now.saturating_sub(heartbeat::mtime_secs(&hb_path).unwrap_or(now));
        if prev_seq != Some(h.seq) {
          if prev_seq.is_some() {
            log.event("watchdog.beat_seen", json!({ "seq": h.seq, "pid": h.pid }));
          }
          jitter.record(Beat { seq: h.seq, ts: h.ts, seen_at: now });
          prev_seq = Some(h.seq);
        }
        (HbFile::Present { pid: h.pid, seq: h.seq, ts: h.ts, link: h.link.clone() }, Some(age), Some(h.pid))
      }
      Err(heartbeat::HeartbeatError::Missing) => (HbFile::Missing, None, None),
      Err(_) => (HbFile::Corrupt, None, None),
    };
    let age_jump = match (hb_age, prev_age) {
      (Some(a), Some(p)) if a > p => Some(a - p),
      _ => None,
    };
    prev_age = hb_age;
    let agent_exit = read_exit(&exit_path);
    let stopped_age = heartbeat::mtime_secs(&stopped_path).map(|m| now.saturating_sub(m));
    // Path-verified liveness (run 2): a bare PID check cannot tell a
    // dead agent from a PID recycled by another process. Only the
    // verified answer reaches the decision engine.
    let pid_alive = hb_pid.and_then(|pid| process::pid_is_agent(pid, &cfg.agent_path));
    // Exe-path snapshot (run 3, second opinion): `Unknown` covers a
    // failed snapshot AND an unreadable same-name process (council
    // 60, condition 3) — both are "unknown", never "absent".
    let agent_process_alive = if force_snapshot_unknown {
      None
    } else {
      match process::agent_running_by_path(&cfg.agent_path) {
        PathCheck::Present => Some(true),
        PathCheck::Absent => Some(false),
        PathCheck::Unknown => None,
      }
    };
    let today = date_of(now);
    let ctx = Ctx {
      now,
      hb: hb_state,
      hb_age_secs: hb_age,
      prev_seq,
      age_jump_secs: age_jump,
      agent_exit,
      stopped_flag_age_secs: stopped_age,
      agent_pid_alive: pid_alive,
      agent_process_alive,
      pending_stop: pending_stop.clone(),
      unknown_polls,
      uptime_secs: uptime,
      shadow,
    };
    let decision = decide(&ctx, &th, &state, &today);
    // Council 60, condition 1: the audit event for the second
    // opinion — logged whenever a relaunch/cap decision came from
    // the snapshot branch (PID check failed, snapshot says no agent
    // runs). This is the proof S7 asserts on. Council 61,
    // condition 1 (revised form): the event carries the literal
    // diagnostic field "reason": "pid_check_failed_unknown" plus
    // the failed PID (idea 1) — so a future reader can grep the log
    // literally instead of knowing the internal "pid_check"
    // convention. No fake waiting line.
    let second_opinion = matches!(&decision, Decision::Relaunch { .. } | Decision::CapHit { .. })
      && snapshot_second_opinion(&ctx);
    if second_opinion {
      log.event("watchdog.second_opinion_used", json!({ "pid_check": "failed_unknown", "snapshot": "no_agent_process", "reason": "pid_check_failed_unknown", "pid": hb_pid }));
    }
    // --- healthy tracking: 5 continuous minutes = success, cap reset ---
    let fresh = matches!(&ctx.hb, HbFile::Present { .. }) && hb_age.map(|a| a < th.silence_secs).unwrap_or(false);
    if fresh {
      if healthy_since.is_none() {
        healthy_since = Some(Instant::now());
      } else if healthy_since.unwrap().elapsed().as_secs() >= th.success_secs {
        state.record_success(now);
        let _ = state.save(&state_path);
        healthy_since = None; // reset the window; the next 5 minutes count again
      }
    } else {
      healthy_since = None;
    }
    // --- act ---
    match &decision {
      Decision::Nothing { reason } => {
        if *reason == "clock_jump_future_ts" || *reason == "clock_jump_age" {
          log.event("watchdog.clock_jump", json!({ "reason": reason }));
        } else if !matches!(*reason, "healthy" | "first_beat_grace" | "graceful_wait_pending") {
          // A triggered-but-waiting state (e.g. pid_check_failed_
          // unknown): one log line per reason change, so a stall is
          // visible in the log instead of indistinguishable from idle.
          if last_waiting_reason != Some(*reason) {
            log.event("watchdog.waiting", json!({ "reason": reason }));
            last_waiting_reason = Some(*reason);
          }
        } else {
          last_waiting_reason = None;
        }
      }
      Decision::RequestGracefulStop { pid } => {
        if shadow {
          log.event("watchdog.shadow_would_stop", json!({ "pid": pid }));
        } else {
          let _ = fs::write(&stop_request_path, format!("{{\"ts\":{now},\"pid\":{pid}}}"));
          pending_stop = Some(PendingStop { pid: *pid, deadline_secs: now + th.graceful_wait_secs });
          log.event("watchdog.stop_requested", json!({ "pid": pid, "deadline_secs": now + th.graceful_wait_secs }));
        }
      }
      Decision::ForceKill { pid } => {
        if shadow {
          log.event("watchdog.shadow_would_kill", json!({ "pid": pid }));
        } else {
          match process::kill_tree(*pid) {
            Ok(()) => {
              kill_failures = 0;
              log.event("watchdog.force_killed", json!({ "pid": pid }));
            }
            Err(e) => {
              // A kill that fails twice in a row escalates to an alert
              // file: the agent is verified alive (path check) but the
              // watchdog cannot end it, so it must never silently loop
              // graceful-stop forever. The counter resets after the
              // alert; the next pair re-alerts.
              kill_failures += 1;
              log.event("watchdog.kill_failed", json!({ "pid": pid, "error": e, "consecutive": kill_failures }));
              if kill_failures >= 2 {
                kill_failures = 0;
                let alert_path = data_dir.join(format!("watchdog.alert-{now}-kill-failed.json"));
                let alert = json!({ "event": "watchdog.kill_failed", "ts": now, "pid": pid, "error": e });
                let _ = fs::write(&alert_path, serde_json::to_string_pretty(&alert).unwrap_or_default());
                log.event("watchdog.kill_failed_alert", json!({ "pid": pid, "alert": alert_path.to_string_lossy() }));
              }
            }
          }
          pending_stop = None;
        }
      }
      Decision::Relaunch { backoff_secs } => {
        pending_stop = None;
        if shadow {
          log.event("watchdog.shadow_would_relaunch", json!({ "backoff_secs": backoff_secs }));
        } else {
          std::thread::sleep(Duration::from_secs(*backoff_secs));
          // Re-verify the anchor right before every launch.
          match cfg.verify_binary() {
            Ok(()) => match process::launch(&cfg) {
              Ok(new_pid) => {
                state.record_attempt(now_secs());
                let _ = state.save(&state_path);
                log.event("watchdog.restart_attempt", json!({ "pid": new_pid, "backoff_secs": backoff_secs }));
                // First-beat deadline: a launch that never beats is a
                // failure, recorded as such (not a silent success).
                let deadline = Instant::now() + Duration::from_secs(th.first_beat_timeout_secs);
                let mut beat_seen = false;
                while Instant::now() < deadline {
                  if let Ok(h) = heartbeat::load(&hb_path) {
                    if h.ts >= now {
                      beat_seen = true;
                      break;
                    }
                  }
                  std::thread::sleep(Duration::from_secs(1));
                }
                if beat_seen {
                  log.event("watchdog.restart_ok", json!({ "pid": new_pid }));
                } else {
                  log.event("watchdog.restart_no_beat", json!({ "pid": new_pid, "timeout_secs": th.first_beat_timeout_secs }));
                }
              }
              Err(e) => log.event("watchdog.launch_failed", json!({ "error": e })),
            },
            Err(e) => log.event("watchdog.binary_rejected", json!({ "reason": e })),
          }
        }
      }
      Decision::CapHit { attempts_in_window } => {
        // One alert per cap episode: re-alert only after the window
        // has slid past (a new episode), never on every poll.
        let fresh_episode = match cap_alerted_for {
          Some(t) => now.saturating_sub(t) >= bimo_watchdog::state::CAP_WINDOW_SECS,
          None => true,
        };
        if fresh_episode {
          cap_alerted_for = Some(now);
          let hits = state.record_day_cap_hit(&today);
          let _ = state.save(&state_path);
          let bundle = build_bundle(&data_dir, &agent_log_path);
          let alert_path = data_dir.join(format!("watchdog.alert-{now}-restart-cap.json"));
          let alert = json!({
            "event": "watchdog.restart_cap_hit",
            "ts": now,
            "attempts_in_window": attempts_in_window,
            "day_cap_hits": hits,
            "bundle": bundle,
          });
          let _ = fs::write(&alert_path, serde_json::to_string_pretty(&alert).unwrap_or_default());
          log.event("watchdog.restart_cap_hit", json!({ "attempts_in_window": attempts_in_window, "day_cap_hits": hits, "alert": alert_path.to_string_lossy() }));
          if hits >= DAY_CAP_HITS {
            log.event("watchdog.restart_cap_day", json!({ "hits_today": hits }));
          }
        }
      }
      Decision::DayCapStop { hits_today } => {
        if day_cap_alerted_for.as_deref() != Some(today.as_str()) {
          day_cap_alerted_for = Some(today.clone());
          log.event("watchdog.restart_cap_day", json!({ "hits_today": hits_today }));
        }
      }
      Decision::SnapshotUnknownAlert { polls } => {
        // Council 60, condition 2: the bounded wait expired — the
        // escalation is an alert file + log event, never a blind
        // relaunch. The counter resets here; a still-unknown
        // snapshot re-alerts after another full window.
        let alert_path = data_dir.join(format!("watchdog.alert-{now}-snapshot-unknown.json"));
        let alert = json!({
          "event": "watchdog.snapshot_unknown",
          "ts": now,
          "consecutive_polls": polls,
          "poll_secs": poll_secs,
          "note": "exe-path snapshot unknown for a full window; no relaunch was attempted",
        });
        let _ = fs::write(&alert_path, serde_json::to_string_pretty(&alert).unwrap_or_default());
        // Council 61 idea 2 (sunset cycle 123): cap the alert files —
        // a stuck snapshot re-alerts every window, so prune the old.
        let pruned = prune_snapshot_unknown_alerts(&data_dir, SNAPSHOT_UNKNOWN_ALERT_CAP);
        log.event("watchdog.snapshot_unknown_alert", json!({ "consecutive_polls": polls, "alert": alert_path.to_string_lossy(), "pruned_old_alerts": pruned }));
      }
    }
    // Council 60, condition 2 counter: it grows only on consecutive
    // unknown-snapshot waits and resets on any other decision. The
    // alert arm above resets it by this same rule (its decision is
    // not a "waiting" reason).
    match &decision {
      Decision::Nothing { reason } if *reason == "pid_check_failed_unknown" || *reason == "process_check_failed_unknown" => {
        unknown_polls = unknown_polls.saturating_add(1);
      }
      _ => unknown_polls = 0,
    }
    // Canary staleness is the cleaner's gate, but the watchdog also
    // watches it: a canary it cannot refresh is worth one log line.
    if let Err(e) = verify_canary(&canary_path, None, now) {
      if !matches!(e, CanaryError::Missing) {
        log.event("watchdog.canary_stale", json!({ "error": e.to_string() }));
      }
    }
    if once {
      break;
    }
    if let Some(limit) = run_secs {
      if started.elapsed().as_secs() >= limit {
        break;
      }
    }
    std::thread::sleep(Duration::from_secs(poll_secs));
    let _ = start_epoch;
  }
  // Daily jitter summary (idea (b)) at the end of a bounded run; in
  // production the same line is written once a day by the service loop.
  let (count, p50, p95, max) = jitter.summary();
  log.event("watchdog.jitter_daily", json!({ "count": count, "p50_s": p50, "p95_s": p95, "max_s": max }));
}
