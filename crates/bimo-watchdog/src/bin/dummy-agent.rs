//! `watchdog-dummy-agent` — a fake agent for the CI scenarios only.
//!
//! Writes `guardian.heartbeat` every `--beat-interval-secs`, writes
//! `agent.exit` (code + ts) on exit, and honours the watchdog's
//! graceful-stop request (`watchdog.stop_request` → exit 0 at once).
//! With `--stopped-on-exit` it writes the `agent.stopped` flag BEFORE
//! exiting (the intended-stop path). With `--exit-after-secs N` it
//! exits on its own after N seconds with `--exit-code`.
//!
//! Council 60, idea (a): the agent holds the single-instance mutex
//! (`Global\BIMO-Agent-Singleton`) for its whole lifetime. A second
//! copy exits at once with code 3, WITHOUT writing a heartbeat or an
//! `agent.exit` file — its exit must never masquerade as the live
//! agent dying.
//!
//! With `--hold-hb-lock` it also holds the heartbeat lock file
//! (`guardian.heartbeat.lock`) for the hb-lock spike (idea (b)).
//!
//! This binary is a test harness, never shipped to the Legion.

use bimo_watchdog::hb_lock::hold_lock;
use bimo_watchdog::heartbeat::{write_atomic, Heartbeat};
use bimo_watchdog::process::acquire_agent_singleton;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn usage() -> ! {
  eprintln!("usage: watchdog-dummy-agent --data-dir <dir> [--beat-interval-secs N] [--exit-after-secs N] [--exit-code N] [--stopped-on-exit] [--hold-hb-lock] [--version V]");
  std::process::exit(2);
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut data_dir: Option<String> = None;
  let mut beat_secs: u64 = 30;
  let mut exit_after: Option<u64> = None;
  let mut exit_code: i32 = 0;
  let mut stopped_on_exit = false;
  let mut hold_hb_lock = false;
  let mut version = "0.1.0-dummy".to_string();
  let mut i = 0;
  while i < args.len() {
    let take = |i: &mut usize| -> String {
      *i += 1;
      if *i >= args.len() {
        usage();
      }
      args[*i].clone()
    };
    match args[i].as_str() {
      "--data-dir" => data_dir = Some(take(&mut i)),
      "--beat-interval-secs" => beat_secs = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--exit-after-secs" => exit_after = Some(take(&mut i).parse().unwrap_or_else(|_| usage())),
      "--exit-code" => exit_code = take(&mut i).parse().unwrap_or_else(|_| usage()),
      "--stopped-on-exit" => stopped_on_exit = true,
      "--hold-hb-lock" => hold_hb_lock = true,
      "--version" => version = take(&mut i),
      _ => usage(),
    }
    i += 1;
  }
  let data_dir = match data_dir {
    Some(d) => PathBuf::from(d),
    None => usage(),
  };
  // Single-instance mutex (council 60, idea (a)): a second agent
  // copy exits at once, code 3, touching nothing — no heartbeat, no
  // exit file, no stopped flag.
  if !acquire_agent_singleton() {
    eprintln!("agent.second_instance: another agent is already running");
    std::process::exit(3);
  }
  let _ = fs::create_dir_all(&data_dir);
  // Heartbeat lock (council 60, idea (b) spike): held for life.
  let _hb_lock = if hold_hb_lock {
    match hold_lock(&data_dir.join("guardian.heartbeat.lock")) {
      Ok(f) => Some(f),
      Err(e) => {
        eprintln!("dummy agent: cannot hold heartbeat lock: {e}");
        std::process::exit(1);
      }
    }
  } else {
    None
  };
  let hb_path = data_dir.join("guardian.heartbeat");
  let exit_path = data_dir.join("agent.exit");
  let stopped_path = data_dir.join("agent.stopped");
  let stop_request_path = data_dir.join("watchdog.stop_request");
  let started = Instant::now();
  let pid = std::process::id();
  let mut seq: u64 = 0;
  // §39: no initial value — every break out of the loop
  // assigns `code` exactly once on its path, so the
  // initial 0 was never read (compiler warning); plain
  // `let` is deferred initialization, and the compiler
  // proves the assignment on all paths.
  let code;
  loop {
    seq += 1;
    let hb = Heartbeat::new(pid, &version, now_secs(), seq, "up");
    let _ = write_atomic(&hb_path, &hb);
    // Graceful stop: the watchdog asked, we leave at once, code 0.
    if stop_request_path.exists() {
      let _ = fs::remove_file(&stop_request_path);
      code = 0;
      break;
    }
    if let Some(after) = exit_after {
      if started.elapsed().as_secs() >= after {
        code = exit_code;
        break;
      }
    }
    std::thread::sleep(Duration::from_secs(beat_secs));
  }
  // Intended stop: the flag is written BEFORE the exit, never after.
  if stopped_on_exit && code == 0 {
    let _ = fs::write(&stopped_path, format!("{{\"ts\":{}}}", now_secs()));
  }
  let _ = fs::write(&exit_path, format!("{{\"code\":{code},\"ts\":{}}}", now_secs()));
  std::process::exit(code);
}
