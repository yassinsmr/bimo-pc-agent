//! The hold canary (`guardian.canary`) — council 59 condition 3.
//!
//! Content: `{"token": "<random hex>", "ts": <epoch>, "seq": <beat seq>}`.
//! The watchdog rewrites it with every beat (every 30s). The cleaner
//! (janitor) must verify it BEFORE any hold release:
//!   - the file exists and parses;
//!   - `ts` is within 120s of the cleaner's clock;
//!   - when the cleaner recorded the token at hold time, the token in
//!     the file must still match it (no silent replay of a stale copy).
//! A missing/stale/mismatched canary BLOCKS the release and is logged
//! as `watchdog.canary_missing` + an alert. There is never a silent
//! bypass, and no ACE check is used as a first verification (that
//! question stays with §18.7).
//!
//! After the cleaner wipes the canary, the watchdog rewrites it on its
//! next beat (<= 30s) — no restart is needed.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Freshness window for the canary, in seconds (council 59 cond. 3).
pub const CANARY_FRESH_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Canary {
  pub token: String,
  pub ts: u64,
  pub seq: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CanaryError {
  Missing,
  Corrupt(String),
  Stale { age_secs: u64 },
  TokenMismatch,
}

impl std::fmt::Display for CanaryError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      CanaryError::Missing => write!(f, "canary file missing"),
      CanaryError::Corrupt(m) => write!(f, "canary corrupt: {m}"),
      CanaryError::Stale { age_secs } => write!(f, "canary stale: {age_secs}s old"),
      CanaryError::TokenMismatch => write!(f, "canary token mismatch"),
    }
  }
}

fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A token is a hash of wall time + pid + seq + a counter, so two
/// canaries are never identical by accident. It is a liveness marker,
/// not a secret: its job is to prove THIS watchdog wrote THIS canary
/// recently, not to authenticate anyone.
pub fn make_token(ts: u64, seq: u64, pid: u32, salt: u64) -> String {
  let mut h = Sha256::new();
  h.update(format!("bimo-watchdog-canary|{ts}|{seq}|{pid}|{salt}").as_bytes());
  hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn write_canary(path: &Path, token: &str, ts: u64, seq: u64) -> Result<(), String> {
  let c = Canary { token: token.to_string(), ts, seq };
  let raw = serde_json::to_string(&c).map_err(|e| e.to_string())?;
  let tmp = path.with_extension("tmp");
  fs::write(&tmp, raw.as_bytes()).map_err(|e| e.to_string())?;
  fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  Ok(())
}

pub fn load_canary(path: &Path) -> Result<Canary, CanaryError> {
  let raw = fs::read_to_string(path).map_err(|e| {
    if e.kind() == std::io::ErrorKind::NotFound { CanaryError::Missing } else { CanaryError::Corrupt(e.to_string()) }
  })?;
  serde_json::from_str(&raw).map_err(|e| CanaryError::Corrupt(e.to_string()))
}

/// Verify a canary the way the cleaner does before a hold release.
/// `expected_token`: the token recorded at hold time, when the cleaner
/// has one; `None` checks freshness only. `now` is the cleaner's clock.
pub fn verify_canary(path: &Path, expected_token: Option<&str>, now: u64) -> Result<Canary, CanaryError> {
  let c = load_canary(path)?;
  if let Some(tok) = expected_token {
    if tok != c.token {
      return Err(CanaryError::TokenMismatch);
    }
  }
  if now < c.ts {
    // Clock ahead of the canary writer: treat a future stamp as stale
    // only when it is far ahead; a few seconds of skew is not a failure.
    if c.ts - now > 60 {
      return Err(CanaryError::Stale { age_secs: 0 });
    }
  } else if now - c.ts > CANARY_FRESH_SECS {
    return Err(CanaryError::Stale { age_secs: now - c.ts });
  }
  Ok(c)
}

/// Convenience for the daemon: fresh token for this beat.
pub fn fresh_token(ts: u64, seq: u64, pid: u32) -> String {
  make_token(ts, seq, pid, now_secs())
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::path::PathBuf;

  fn tmpdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("bimo-watchdog-test-{name}"));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
  }

  #[test]
  fn verify_happy_and_stale_and_mismatch() {
    let dir = tmpdir("canary");
    let path = dir.join("guardian.canary");
    let tok = make_token(1796000000, 5, 99, 1);
    write_canary(&path, &tok, 1796000000, 5).unwrap();
    // fresh, token matches
    assert!(verify_canary(&path, Some(&tok), 1796000060).is_ok());
    // fresh, no expected token
    assert!(verify_canary(&path, None, 1796000060).is_ok());
    // token mismatch
    assert_eq!(verify_canary(&path, Some("deadbeef"), 1796000060), Err(CanaryError::TokenMismatch));
    // stale: 121s old
    assert!(matches!(verify_canary(&path, None, 1796000121), Err(CanaryError::Stale { .. })));
    // boundary: exactly 120s is still fresh
    assert!(verify_canary(&path, None, 1796000120).is_ok());
    // missing
    assert_eq!(verify_canary(&dir.join("nope"), None, 1796000000), Err(CanaryError::Missing));
    // corrupt
    fs::write(&path, "garbage").unwrap();
    assert!(matches!(verify_canary(&path, None, 1796000000), Err(CanaryError::Corrupt(_))));
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn tokens_differ_per_beat() {
    let a = make_token(1796000000, 1, 99, 1);
    let b = make_token(1796000000, 2, 99, 1);
    assert_ne!(a, b);
    assert_eq!(a.len(), 64);
  }
}
