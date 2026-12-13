//! `watchdog-hb-lock-spike` — the council-60 idea-(b) spike: is a
//! heartbeat-file lock a usable liveness signal?
//!
//! Experiment (runs on the CI runner, same user as the dummy agent):
//! 1. Spawn the dummy agent with `--hold-hb-lock`; wait for its
//!    first heartbeat.
//! 2. Probe the lock: it must read `Held` (a live agent holds it).
//! 3. Kill the dummy; probe again: it must read `Free` (the OS
//!    releases a dead process's locks, even on a kill).
//! 4. Probe a fresh dir where no agent ever ran: `Free`.
//!
//! Verdict: `viable` iff all three probes answer as expected.
//! The verdict decides replace-vs-complement (council 60): the
//! spike's own recommendation is `complement` — the lock is a cheap
//! second opinion inside one account, but it cannot replace the
//! exe-path snapshot because cross-account lock access is the same
//! §18.7 unknown, and anyone with write access to the data dir can
//! delete the lock file.
//!
//! Exit 0 whenever the experiment ran and a verdict was written —
//! even a `not_viable` verdict is a successful spike (a finding,
//! not a failure). Exit 1 only on a harness error (cannot spawn
//! the dummy, no heartbeat, cannot write the report).

use bimo_watchdog::hb_lock::{probe_lock, LockProbe};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn usage() -> ! {
  eprintln!("usage: watchdog-hb-lock-spike --data-dir <dir> --dummy <path> --out <json>");
  std::process::exit(2);
}

fn probe_str(p: LockProbe) -> &'static str {
  match p {
    LockProbe::Free => "free",
    LockProbe::Held => "held",
    LockProbe::Error => "error",
  }
}

fn wait_beat(dir: &std::path::Path, timeout_secs: u64) -> bool {
  let deadline = Instant::now() + Duration::from_secs(timeout_secs);
  while Instant::now() < deadline {
    if dir.join("guardian.heartbeat").exists() {
      return true;
    }
    std::thread::sleep(Duration::from_millis(500));
  }
  false
}

fn kill_child(child: &mut Child) {
  let _ = child.kill();
  let _ = child.wait();
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut data_dir: Option<String> = None;
  let mut dummy: Option<String> = None;
  let mut out: Option<String> = None;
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
      "--dummy" => dummy = Some(take(&mut i)),
      "--out" => out = Some(take(&mut i)),
      _ => usage(),
    }
    i += 1;
  }
  let data_dir = match data_dir {
    Some(d) => PathBuf::from(d),
    None => usage(),
  };
  let dummy = match dummy {
    Some(d) => d,
    None => usage(),
  };
  let out = match out {
    Some(o) => PathBuf::from(o),
    None => usage(),
  };
  let _ = fs::create_dir_all(&data_dir);
  let lock_path = data_dir.join("guardian.heartbeat.lock");

  let mut report = json!({
    "schema": 1,
    "spike": "hb-lock",
    "verdict": "not_viable",
    "recommendation": "complement",
    "alive_probe": null,
    "dead_probe": null,
    "stale_probe": null,
    "reasons": [],
  });

  // 1. Spawn the dummy agent holding the lock.
  let mut child = match Command::new(&dummy)
    .args(["--data-dir", &data_dir.to_string_lossy(), "--beat-interval-secs", "2", "--hold-hb-lock"])
    .spawn()
  {
    Ok(c) => c,
    Err(e) => {
      let msg = format!("spawn dummy agent: {e}");
      report["reasons"] = json!([msg.clone()]);
      let _ = fs::write(&out, serde_json::to_string_pretty(&report).unwrap_or_default());
      eprintln!("hb-lock spike: harness error: {msg}");
      std::process::exit(1);
    }
  };
  if !wait_beat(&data_dir, 15) {
    kill_child(&mut child);
    let msg = "dummy agent wrote no heartbeat in 15s".to_string();
    report["reasons"] = json!([msg.clone()]);
    let _ = fs::write(&out, serde_json::to_string_pretty(&report).unwrap_or_default());
    eprintln!("hb-lock spike: harness error: {msg}");
    std::process::exit(1);
  }

  // 2. Live agent: the probe must see the lock held.
  let alive = probe_lock(&lock_path);
  report["alive_probe"] = json!(probe_str(alive));

  // 3. Kill the agent; the OS must release the lock.
  kill_child(&mut child);
  std::thread::sleep(Duration::from_millis(500));
  let dead = probe_lock(&lock_path);
  report["dead_probe"] = json!(probe_str(dead));

  // 4. A dir where no agent ever ran: free.
  let fresh_dir = data_dir.join("fresh");
  let _ = fs::create_dir_all(&fresh_dir);
  let stale = probe_lock(&fresh_dir.join("guardian.heartbeat.lock"));
  report["stale_probe"] = json!(probe_str(stale));

  let mut reasons: Vec<String> = Vec::new();
  if alive != LockProbe::Held {
    reasons.push(format!("live agent probe was {}, expected held", probe_str(alive)));
  }
  if dead != LockProbe::Free {
    reasons.push(format!("dead agent probe was {}, expected free", probe_str(dead)));
  }
  if stale != LockProbe::Free {
    reasons.push(format!("fresh-dir probe was {}, expected free", probe_str(stale)));
  }
  if reasons.is_empty() {
    report["verdict"] = json!("viable");
    reasons.push("lock distinguishes a live agent (held) from a dead one (free, OS-released on kill) and from never-started (free)".to_string());
    reasons.push("recommendation stays complement, not replace: cross-account lock access is the same §18.7 unknown as the snapshot, and the lock file can be deleted by anyone with write access to the data dir".to_string());
  } else {
    report["verdict"] = json!("not_viable");
    reasons.push("a not-viable verdict is a finding, not a run failure: the lock does not answer liveness here".to_string());
  }
  report["reasons"] = json!(reasons);
  if let Err(e) = fs::write(&out, serde_json::to_string_pretty(&report).unwrap_or_default()) {
    eprintln!("hb-lock spike: cannot write report: {e}");
    std::process::exit(1);
  }
  println!("hb-lock spike: verdict={}", report["verdict"].as_str().unwrap_or("?"));
}
