//! `watchdog-session-spike` — the user-session launch spike
//! (council 59 condition 5).
//!
//! Runs the session-launch probe and prints its JSON report to stdout
//! (and to `--out <file>` when given). Exit code is always 0: the
//! spike reports a finding, it does not pass or fail a build — the
//! finding (session launch works / autostart fallback needed) is what
//! the workflow records.
//!
//! Usage: watchdog-session-spike [--out <report.json>]

use bimo_watchdog::session::run_spike;
use std::fs;
use std::path::PathBuf;

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut out: Option<String> = None;
  let mut i = 0;
  while i < args.len() {
    if args[i] == "--out" {
      i += 1;
      if i >= args.len() {
        eprintln!("usage: watchdog-session-spike [--out <report.json>]");
        std::process::exit(2);
      }
      out = Some(args[i].clone());
    } else {
      eprintln!("usage: watchdog-session-spike [--out <report.json>]");
      std::process::exit(2);
    }
    i += 1;
  }
  let report = run_spike();
  let text = serde_json::to_string_pretty(&report).unwrap();
  println!("{text}");
  if let Some(path) = out {
    let _ = fs::write(PathBuf::from(path), format!("{text}\n"));
  }
}
