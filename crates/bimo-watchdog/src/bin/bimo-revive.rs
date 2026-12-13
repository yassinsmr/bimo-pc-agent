//! `bimo-revive` — the action of the `BIMO Supervisor Revive`
//! scheduled task (arrival-package-spec §17; council 152 condition 1).
//!
//! Usage:
//!   bimo-revive --config <watchdog.json> --watchdog-exe <bimo-watchdog.exe>
//!     [--data-dir <dir>] [--stale-secs N] [--dry-run]
//!
//! Every tick (logon + every 5 minutes) it reads `watchdog.heartbeat`
//! and applies `revive::decide_revive`: fresh = do nothing; missing /
//! corrupt / stale-with-dead-pid = start the watchdog (singleton
//! arbitrates); stale with the pid path-verified as the watchdog =
//! hung supervisor, kill it then start a fresh copy; stale with
//! unverifiable pid = start attempt only, never kill unverified.
//!
//! Events go to the same `watchdog.log.jsonl` audit trail
//! (`revive.healthy` is NOT logged — a healthy tick every 5 minutes
//! would drown the trail; every action and every failure is).
//! `--dry-run` decides and prints, touches nothing (cloud exercise).
//!
//! Exit codes: 0 healthy or watchdog (re)started, 1 kill/start
//! failure, 2 usage error.

use bimo_watchdog::config::WatchdogConfig;
use bimo_watchdog::heartbeat::{self, HeartbeatError};
use bimo_watchdog::process;
use bimo_watchdog::revive::{decide_revive, ReviveDecision, SupervisorHb, DEFAULT_STALE_SECS};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn log_event(data_dir: &Path, event: &str, extra: serde_json::Value) {
  let mut v = json!({ "event": event, "ts": now_secs() });
  if let serde_json::Value::Object(map) = extra {
    for (k, val) in map {
      v[k] = val;
    }
  }
  let line = serde_json::to_string(&v).unwrap_or_default();
  if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(data_dir.join("watchdog.log.jsonl")) {
    use std::io::Write;
    let _ = writeln!(f, "{line}");
  }
}

fn usage() -> ! {
  eprintln!("usage: bimo-revive --config <watchdog.json> --watchdog-exe <bimo-watchdog.exe> [--data-dir <dir>] [--stale-secs N] [--dry-run]");
  std::process::exit(2);
}

fn start_watchdog(watchdog_exe: &Path, config_path: &Path, data_dir: &Path) -> Result<u32, String> {
  // Spawn is not supervision (cloud drill runs #89/#92): a fresh
  // copy started while the killed hung copy still holds the
  // singleton mutex exits at once as second_instance, and a plain
  // spawn reported success with nobody supervising. Confirm the
  // child actually took over — its own pid in watchdog.heartbeat
  // — and retry while the mutex frees. A child still alive after
  // the confirm window without beating is returned as started
  // (it holds the singleton; the next tick re-checks the age).
  let hb_path = data_dir.join("watchdog.heartbeat");
  let mut last_exit = String::new();
  for attempt in 0..6 {
    if attempt > 0 {
      std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let mut child = std::process::Command::new(watchdog_exe)
      .arg("--config")
      .arg(config_path)
      .spawn()
      .map_err(|e| format!("spawn {}: {e}", watchdog_exe.display()))?;
    let pid = child.id();
    for _ in 0..20 {
      if let Ok(h) = heartbeat::load(&hb_path) {
        if h.pid == pid {
          return Ok(pid);
        }
      }
      match child.try_wait() {
        Ok(Some(status)) => {
          last_exit = format!("attempt {attempt}: watchdog pid {pid} exited {status} before beating");
          break;
        }
        Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
        Err(e) => return Err(format!("wait watchdog pid {pid}: {e}")),
      }
    }
    if child.try_wait().ok().flatten().is_none() {
      return Ok(pid);
    }
  }
  Err(format!("watchdog never took over: {last_exit}"))
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut config_path: Option<PathBuf> = None;
  let mut watchdog_exe: Option<PathBuf> = None;
  let mut data_dir_override: Option<PathBuf> = None;
  let mut stale_secs: u64 = DEFAULT_STALE_SECS;
  let mut dry_run = false;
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
      "--config" => config_path = Some(PathBuf::from(take(&mut i))),
      "--watchdog-exe" => watchdog_exe = Some(PathBuf::from(take(&mut i))),
      "--data-dir" => data_dir_override = Some(PathBuf::from(take(&mut i))),
      "--stale-secs" => stale_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--dry-run" => dry_run = true,
      _ => usage(),
    }
    i += 1;
  }
  let (config_path, watchdog_exe) = match (config_path, watchdog_exe) {
    (Some(c), Some(w)) => (c, w),
    _ => usage(),
  };
  let cfg = match WatchdogConfig::load(&config_path) {
    Ok(c) => c,
    Err(e) => {
      eprintln!("revive: bad config: {e}");
      std::process::exit(1);
    }
  };
  let data_dir = data_dir_override.unwrap_or_else(|| cfg.data_dir.clone());
  if let Err(e) = fs::create_dir_all(&data_dir) {
    eprintln!("revive: cannot create data dir: {e}");
    std::process::exit(1);
  }

  let hb_path = data_dir.join("watchdog.heartbeat");
  let now = now_secs();
  let (hb, pid_verified_alive) = match heartbeat::load(&hb_path) {
    Ok(h) => {
      let age = now.saturating_sub(heartbeat::mtime_secs(&hb_path).unwrap_or(now));
      let alive = process::pid_is_agent(h.pid, &watchdog_exe);
      (SupervisorHb::Present { pid: h.pid, age_secs: age }, alive)
    }
    Err(HeartbeatError::Missing) => (SupervisorHb::Missing, None),
    Err(_) => (SupervisorHb::Corrupt, None),
  };
  let decision = decide_revive(&hb, pid_verified_alive, stale_secs);
  println!("revive decision: {decision:?}");
  if dry_run {
    return;
  }

  match decision {
    ReviveDecision::Healthy { .. } => {}
    ReviveDecision::Start { reason } => match start_watchdog(&watchdog_exe, &config_path, &data_dir) {
      Ok(pid) => log_event(&data_dir, "revive.started", json!({ "reason": reason, "pid": pid })),
      Err(e) => {
        log_event(&data_dir, "revive.start_failed", json!({ "reason": reason, "error": e }));
        std::process::exit(1);
      }
    },
    ReviveDecision::StartUnknownPid { pid, age_secs } => match start_watchdog(&watchdog_exe, &config_path, &data_dir) {
      Ok(new_pid) => log_event(
        &data_dir,
        "revive.start_unknown_pid",
        json!({ "stale_pid": pid, "age_secs": age_secs, "pid": new_pid }),
      ),
      Err(e) => {
        log_event(
          &data_dir,
          "revive.start_failed",
          json!({ "reason": "heartbeat_stale_pid_unknown", "stale_pid": pid, "age_secs": age_secs, "error": e }),
        );
        std::process::exit(1);
      }
    },
    ReviveDecision::KillHungThenStart { pid, age_secs } => {
      log_event(&data_dir, "revive.hung_detected", json!({ "pid": pid, "age_secs": age_secs }));
      if let Err(e) = process::kill_tree(pid) {
        log_event(&data_dir, "revive.kill_failed", json!({ "pid": pid, "age_secs": age_secs, "error": e }));
        std::process::exit(1);
      }
      // Wait for the killed copy to actually die before starting
      // the fresh one (cloud drill run #89): TerminateProcess
      // returns before the process exits and releases the
      // singleton mutex, so an immediate start exits at once as
      // second_instance and nobody is left supervising. Poll the
      // path-verified liveness: Some(false) = dead or pid already
      // recycled by something else; either way the mutex is free.
      let mut died = false;
      for _ in 0..100 {
        if process::pid_is_agent(pid, &watchdog_exe) == Some(false) {
          died = true;
          break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
      }
      if !died {
        log_event(&data_dir, "revive.kill_failed", json!({ "pid": pid, "age_secs": age_secs, "error": "still_alive_after_kill_10s" }));
        std::process::exit(1);
      }
      match start_watchdog(&watchdog_exe, &config_path, &data_dir) {
        Ok(new_pid) => log_event(
          &data_dir,
          "revive.hung_restarted",
          json!({ "killed_pid": pid, "age_secs": age_secs, "pid": new_pid }),
        ),
        Err(e) => {
          log_event(
            &data_dir,
            "revive.start_failed",
            json!({ "reason": "after_hung_kill", "killed_pid": pid, "age_secs": age_secs, "error": e }),
          );
          std::process::exit(1);
        }
      }
    }
  }
}
