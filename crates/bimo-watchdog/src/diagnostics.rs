//! Post-mortem diagnostic bundle — council 59 idea (a), adopted
//! directly.
//!
//! Attached to every `restart_cap_hit` alert: the last full heartbeat,
//! the tail of the agent log (last 50 lines), free disk space, free
//! memory, and the last known exit code. Hard cap: 64KB total — the
//! bundle is truncated to fit, never oversized, because it travels
//! with an alert that must stay small and local.
//!
//! Platform note: free disk / free memory are measured on Windows
//! (GetDiskFreeSpaceExW / GlobalMemoryStatusEx). Anywhere else they
//! are `null` with a `"platform": "non-windows"` note — the bundle
//! never pretends to have measured them.

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Hard cap for the whole bundle, in bytes (idea (a) as adopted).
pub const BUNDLE_MAX_BYTES: usize = 64 * 1024;
/// Lines of agent log kept in the bundle.
pub const LOG_TAIL_LINES: usize = 50;

/// Build the bundle. `data_dir` holds `guardian.heartbeat` and
/// `agent.exit`; `agent_log` is the agent's own log file (may not
/// exist — then the tail is `null`, never an error).
pub fn build_bundle(data_dir: &Path, agent_log: &Path) -> Value {
  let hb_path = data_dir.join("guardian.heartbeat");
  let last_heartbeat: Value = match fs::read_to_string(&hb_path) {
    Ok(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
    Err(_) => Value::Null,
  };
  let exit_path = data_dir.join("agent.exit");
  let last_exit: Value = match fs::read_to_string(&exit_path) {
    Ok(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
    Err(_) => Value::Null,
  };
  let log_tail: Value = match fs::read_to_string(agent_log) {
    Ok(raw) => {
      let lines: Vec<&str> = raw.lines().collect();
      let start = lines.len().saturating_sub(LOG_TAIL_LINES);
      Value::Array(lines[start..].iter().map(|l| Value::String(l.to_string())).collect())
    }
    Err(_) => Value::Null,
  };
  let (free_disk_mb, free_mem_mb) = platform_free_space(data_dir);
  let mut bundle = json!({
    "schema": 1,
    "kind": "watchdog-post-mortem",
    "last_heartbeat": last_heartbeat,
    "agent_log_tail_lines": LOG_TAIL_LINES,
    "agent_log_tail": log_tail,
    "free_disk_mb": free_disk_mb,
    "free_memory_mb": free_mem_mb,
    "last_exit": last_exit,
  });
  // Enforce the 64KB cap by trimming the log tail first, then the
  // heartbeat payload if it is still too big.
  truncate_to_cap(&mut bundle);
  bundle
}

fn truncate_to_cap(bundle: &mut Value) {
  if serde_json::to_string(bundle).map(|s| s.len()).unwrap_or(usize::MAX) <= BUNDLE_MAX_BYTES {
    return;
  }
  // Drop log-tail lines from the front until it fits (or is empty).
  loop {
    let len = serde_json::to_string(bundle).map(|s| s.len()).unwrap_or(usize::MAX);
    if len <= BUNDLE_MAX_BYTES {
      return;
    }
    let has_lines = bundle
      .get("agent_log_tail")
      .and_then(|v| v.as_array())
      .map(|a| !a.is_empty())
      .unwrap_or(false);
    if !has_lines {
      break;
    }
    if let Some(tail) = bundle.get_mut("agent_log_tail").and_then(|v| v.as_array_mut()) {
      tail.remove(0);
    }
  }
  if bundle.get("agent_log_tail").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(false) {
    bundle["agent_log_tail"] = Value::Null;
  }
  // Still too big (a giant heartbeat): replace it with a note.
  if serde_json::to_string(bundle).map(|s| s.len()).unwrap_or(usize::MAX) > BUNDLE_MAX_BYTES {
    bundle["last_heartbeat"] = Value::String("<truncated: over 64KB>".to_string());
  }
}

#[cfg(windows)]
fn platform_free_space(data_dir: &Path) -> (Option<u64>, Option<u64>) {
  use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
  use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
  let disk = {
    let dir = data_dir.to_string_lossy().to_string();
    let wide: Vec<u16> = dir.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free: u64 = 0;
    let mut total: u64 = 0;
    let mut avail: u64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(windows::core::PCWSTR(wide.as_ptr()), Some(&mut avail), Some(&mut total), Some(&mut free)) };
    if ok.is_ok() { Some(free / 1_048_576) } else { None }
  };
  let mem = {
    let mut st = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
    if ok.is_ok() { Some(st.ullAvailPhys / 1_048_576) } else { None }
  };
  (disk, mem)
}

#[cfg(not(windows))]
fn platform_free_space(_data_dir: &Path) -> (Option<u64>, Option<u64>) {
  (None, None)
}

/// Cap for `watchdog.alert-*-snapshot-unknown.json` files in one data
/// directory (council 61 idea 2, adopted directly; sunset in cycle 123:
/// implemented here, not deleted). A stuck snapshot can re-alert after
/// every full wait window, so without a cap the alert files grow
/// without bound. Keep the 10 newest; prune older ones. Returns the
/// number of files removed.
pub const SNAPSHOT_UNKNOWN_ALERT_CAP: usize = 10;

/// Prune `watchdog.alert-*-snapshot-unknown.json` files in `data_dir`
/// down to the newest `keep` (default `SNAPSHOT_UNKNOWN_ALERT_CAP`).
/// Ordering is by the `ts` embedded in the file name (the writer puts
/// the epoch second there); a name that does not parse sorts oldest.
pub fn prune_snapshot_unknown_alerts(data_dir: &Path, keep: usize) -> usize {
    let mut files: Vec<PathBuf> = match fs::read_dir(data_dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| {
                        let n = n.to_string_lossy();
                        n.starts_with("watchdog.alert-") && n.ends_with("-snapshot-unknown.json")
                    })
                    .unwrap_or(false)
            })
            .collect(),
        Err(_) => return 0,
    };
    if files.len() <= keep {
        return 0;
    }
    // Newest first by the ts in the name; unparseable names sort last.
    files.sort_by(|a, b| alert_ts(b).cmp(&alert_ts(a)));
    let mut pruned = 0;
    for old in files.iter().skip(keep) {
        if fs::remove_file(old).is_ok() {
            pruned += 1;
        }
    }
    pruned
}

fn alert_ts(path: &Path) -> u64 {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.trim_start_matches("watchdog.alert-")
        .trim_end_matches("-snapshot-unknown.json")
        .parse::<u64>()
        .unwrap_or(0)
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
  fn bundle_keeps_last_50_lines_and_fits_cap() {
    let dir = tmpdir("diag");
    fs::write(dir.join("guardian.heartbeat"), r#"{"schema":1,"pid":7,"version":"x","ts":1,"seq":3,"link":"up"}"#).unwrap();
    fs::write(dir.join("agent.exit"), r#"{"code":1,"ts":1796000000}"#).unwrap();
    let log = dir.join("agent.log");
    let mut text = String::new();
    for i in 0..120 {
      text.push_str(&format!("line {i} with some padding text to grow the file\n"));
    }
    fs::write(&log, &text).unwrap();
    let b = build_bundle(&dir, &log);
    let tail = b["agent_log_tail"].as_array().unwrap();
    assert_eq!(tail.len(), 50);
    assert_eq!(tail[0].as_str().unwrap().lines().next().unwrap(), "line 70 with some padding text to grow the file");
    assert_eq!(b["last_exit"]["code"], 1);
    assert!(serde_json::to_string(&b).unwrap().len() <= BUNDLE_MAX_BYTES);
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn bundle_truncates_a_giant_log_to_cap() {
    let dir = tmpdir("diag-big");
    let log = dir.join("agent.log");
    let mut text = String::new();
    for _ in 0..3000 {
      text.push_str(&"x".repeat(200));
      text.push('\n');
    }
    fs::write(&log, &text).unwrap();
    let b = build_bundle(&dir, &log);
    assert!(serde_json::to_string(&b).unwrap().len() <= BUNDLE_MAX_BYTES);
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn bundle_missing_files_is_null_not_error() {
    let dir = tmpdir("diag-missing");
    let b = build_bundle(&dir, &dir.join("nope.log"));
    assert!(b["last_heartbeat"].is_null());
    assert!(b["agent_log_tail"].is_null());
    assert!(b["last_exit"].is_null());
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn snapshot_unknown_alerts_are_capped_at_ten_newest() {
    let dir = tmpdir("diag-cap");
    for ts in 1000..1013u64 {
      fs::write(
        dir.join(format!("watchdog.alert-{ts}-snapshot-unknown.json")),
        "{}",
      )
      .unwrap();
    }
    // A same-prefix file of another kind must survive the prune.
    fs::write(dir.join("watchdog.alert-1001-restart-cap.json"), "{}").unwrap();
    let pruned = prune_snapshot_unknown_alerts(&dir, SNAPSHOT_UNKNOWN_ALERT_CAP);
    assert_eq!(pruned, 3);
    let remaining: Vec<_> = fs::read_dir(&dir)
      .unwrap()
      .filter_map(|e| e.ok())
      .map(|e| e.file_name().to_string_lossy().into_owned())
      .filter(|n| n.ends_with("-snapshot-unknown.json"))
      .collect();
    assert_eq!(remaining.len(), 10);
    assert!(remaining.iter().any(|n| n.contains("1012")));
    assert!(!remaining.iter().any(|n| n.contains("1000")));
    assert!(dir.join("watchdog.alert-1001-restart-cap.json").exists());
    // At or under the cap, nothing is pruned.
    assert_eq!(prune_snapshot_unknown_alerts(&dir, SNAPSHOT_UNKNOWN_ALERT_CAP), 0);
    let _ = fs::remove_dir_all(&dir);
  }
}
