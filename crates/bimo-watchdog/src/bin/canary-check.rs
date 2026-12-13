//! `watchdog-canary-check` — the cleaner's side of the canary gate.
//!
//! Usage:
//!   watchdog-canary-check --data-dir <dir> [--expected-token <hex>]
//!
//! Exit codes: 0 the canary is present, fresh and (when given) token
//! matches — the hold release may proceed; 1 missing / stale /
//! mismatch — the release is BLOCKED; 2 usage error.
//!
//! This binary stands in for the guardian cleaner in the CI scenarios
//! (cycle 119). The real cleaner calls the same `verify_canary`
//! function from the library.

use bimo_watchdog::canary::{verify_canary, CanaryError};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn usage() -> ! {
  eprintln!("usage: watchdog-canary-check --data-dir <dir> [--expected-token <hex>]");
  std::process::exit(2);
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut data_dir: Option<String> = None;
  let mut expected: Option<String> = None;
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
      "--expected-token" => expected = Some(take(&mut i)),
      _ => usage(),
    }
    i += 1;
  }
  let data_dir = match data_dir {
    Some(d) => PathBuf::from(d),
    None => usage(),
  };
  let path = data_dir.join("guardian.canary");
  match verify_canary(&path, expected.as_deref(), now_secs()) {
    Ok(c) => {
      println!("canary ok: seq={} ts={}", c.seq, c.ts);
    }
    Err(e) => {
      let reason = match &e {
        CanaryError::Missing => "canary_missing",
        CanaryError::Corrupt(_) => "canary_corrupt",
        CanaryError::Stale { .. } => "canary_stale",
        CanaryError::TokenMismatch => "canary_token_mismatch",
      };
      eprintln!("canary BLOCKED: {reason} ({e})");
      std::process::exit(1);
    }
  }
}
