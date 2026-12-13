//! Agent heartbeat file: schema, atomic write, and classification.
//!
//! Format (`guardian.heartbeat`, next to the guardian data files):
//! `{"schema": 1, "pid": <u32>, "version": "<agent version>",
//!   "ts": <epoch secs>, "seq": <increasing u64, from 1 per boot>,
//!   "link": "up"|"down"|"unknown"}`.
//!
//! Council 59 condition 2: the heartbeat carries a monotonic `seq`;
//! age is measured by `seq` progress + the file `mtime`, never by `ts`
//! alone. `ts` is for logging only. Writes are atomic (tmp + rename).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// One heartbeat record, as written by the agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Heartbeat {
  pub schema: u32,
  pub pid: u32,
  pub version: String,
  pub ts: u64,
  pub seq: u64,
  pub link: String,
}

impl Heartbeat {
  pub fn new(pid: u32, version: &str, ts: u64, seq: u64, link: &str) -> Self {
    Heartbeat { schema: 1, pid, version: version.to_string(), ts, seq, link: link.to_string() }
  }
}

/// Why a heartbeat file cannot be used. Missing/corrupt are "unknown",
/// never "dead" — the decision engine treats them as no-restart.
#[derive(Debug, Clone, PartialEq)]
pub enum HeartbeatError {
  Missing,
  Corrupt(String),
  SchemaMismatch(u32),
}

impl std::fmt::Display for HeartbeatError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      HeartbeatError::Missing => write!(f, "heartbeat file missing"),
      HeartbeatError::Corrupt(m) => write!(f, "heartbeat corrupt: {m}"),
      HeartbeatError::SchemaMismatch(s) => write!(f, "heartbeat schema {s} != 1"),
    }
  }
}

/// Load and validate a heartbeat file. Any parse failure is `Corrupt`,
/// never a silent default.
pub fn load(path: &Path) -> Result<Heartbeat, HeartbeatError> {
  let raw = fs::read_to_string(path).map_err(|e| {
    if e.kind() == std::io::ErrorKind::NotFound { HeartbeatError::Missing } else { HeartbeatError::Corrupt(e.to_string()) }
  })?;
  let hb: Heartbeat = serde_json::from_str(&raw).map_err(|e| HeartbeatError::Corrupt(e.to_string()))?;
  if hb.schema != 1 {
    return Err(HeartbeatError::SchemaMismatch(hb.schema));
  }
  if hb.seq == 0 {
    return Err(HeartbeatError::Corrupt("seq must start at 1".to_string()));
  }
  if hb.link != "up" && hb.link != "down" && hb.link != "unknown" {
    return Err(HeartbeatError::Corrupt(format!("link must be up/down/unknown, got {}", hb.link)));
  }
  Ok(hb)
}

/// Atomic write: tmp file in the same directory + rename (same pattern
/// as `counters.json` in bimo-dashboard).
pub fn write_atomic(path: &Path, hb: &Heartbeat) -> Result<(), String> {
  let raw = serde_json::to_string(hb).map_err(|e| e.to_string())?;
  let tmp = path.with_extension("tmp");
  fs::write(&tmp, raw.as_bytes()).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  {
    if let Ok(f) = fs::File::open(&tmp) {
      let _ = f.sync_all();
    }
  }
  fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  Ok(())
}

/// File mtime as epoch seconds. `None` when the file is absent.
pub fn mtime_secs(path: &Path) -> Option<u64> {
  let md = fs::metadata(path).ok()?;
  md.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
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
  fn roundtrip_and_validation() {
    let dir = tmpdir("hb-roundtrip");
    let path = dir.join("guardian.heartbeat");
    let hb = Heartbeat::new(1234, "0.1.0", 1796000000, 7, "up");
    write_atomic(&path, &hb).unwrap();
    assert_eq!(load(&path).unwrap(), hb);
    // corrupt JSON
    fs::write(&path, "{not json").unwrap();
    assert!(matches!(load(&path), Err(HeartbeatError::Corrupt(_))));
    // wrong schema
    fs::write(&path, r#"{"schema":2,"pid":1,"version":"x","ts":1,"seq":1,"link":"up"}"#).unwrap();
    assert_eq!(load(&path), Err(HeartbeatError::SchemaMismatch(2)));
    // seq 0 rejected
    fs::write(&path, r#"{"schema":1,"pid":1,"version":"x","ts":1,"seq":0,"link":"up"}"#).unwrap();
    assert!(matches!(load(&path), Err(HeartbeatError::Corrupt(_))));
    // bad link rejected
    fs::write(&path, r#"{"schema":1,"pid":1,"version":"x","ts":1,"seq":1,"link":"sideways"}"#).unwrap();
    assert!(matches!(load(&path), Err(HeartbeatError::Corrupt(_))));
    // missing
    assert_eq!(load(&dir.join("nope.heartbeat")), Err(HeartbeatError::Missing));
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn mtime_tracks_writes() {
    let dir = tmpdir("hb-mtime");
    let path = dir.join("guardian.heartbeat");
    assert_eq!(mtime_secs(&path), None);
    write_atomic(&path, &Heartbeat::new(1, "x", 1796000000, 1, "up")).unwrap();
    let m = mtime_secs(&path).unwrap();
    assert!(m > 1_700_000_000);
    let _ = fs::remove_dir_all(&dir);
  }
}
