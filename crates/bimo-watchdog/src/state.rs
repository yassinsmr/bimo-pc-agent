//! Persisted watchdog state (`watchdog.state.json`) — council 59
//! condition 4.
//!
//! Holds ONLY the restart-cap counters, so a Windows Service recovery
//! (SCM restart) can never silently reset the cap:
//!   - `attempts`: epoch timestamps of restart attempts;
//!   - `day_cap_hits`: (date `YYYY-MM-DD`, count) of cap-hits today.
//! The file is written atomically, next to the watchdog log. This is
//! the counter function of council idea (c) — NOT the full state
//! snapshot of that idea, which stays parked behind its named trigger
//! (dashboard screen 2, the arrival-checklist watchdog step, or the
//! first real watchdog failure).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Restart cap: 3 attempts per 10-minute window (council 59 cond. 4).
pub const CAP_ATTEMPTS: usize = 3;
pub const CAP_WINDOW_SECS: u64 = 600;
/// 3 cap-hits in one day stop restarts for that day (cond. 4).
pub const DAY_CAP_HITS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct WatchdogState {
  #[serde(default)]
  pub attempts: Vec<u64>,
  #[serde(default)]
  pub day_cap_date: String,
  #[serde(default)]
  pub day_cap_hits: usize,
}

impl WatchdogState {
  pub fn load(path: &Path) -> Self {
    let raw = match fs::read_to_string(path) {
      Ok(r) => r,
      Err(_) => return WatchdogState::default(),
    };
    serde_json::from_str(&raw).unwrap_or_default()
  }

  pub fn save(&self, path: &Path) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, raw.as_bytes()).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
  }

  /// Attempts inside the rolling window ending at `now`.
  pub fn attempts_in_window(&self, now: u64) -> usize {
    let floor = now.saturating_sub(CAP_WINDOW_SECS);
    self.attempts.iter().filter(|&&t| t >= floor && t <= now).count()
  }

  /// True when another attempt is still allowed right now.
  pub fn can_attempt(&self, now: u64) -> bool {
    self.attempts_in_window(now) < CAP_ATTEMPTS
  }

  pub fn record_attempt(&mut self, now: u64) {
    self.attempts.push(now);
    self.prune(now);
  }

  /// A 5-minute continuous heartbeat is a success: the cap counter
  /// restarts from zero (cond. 4). Death after a SHORT success
  /// (< 5 min) keeps counting in the same cap — that is why this is
  /// only called on a proven 5-minute run, never on one beat.
  pub fn record_success(&mut self, _now: u64) {
    self.attempts.clear();
  }

  /// Record a cap-hit for `date` ("YYYY-MM-DD"). Returns the new count
  /// for that date; a new date resets the counter.
  pub fn record_day_cap_hit(&mut self, date: &str) -> usize {
    if self.day_cap_date != date {
      self.day_cap_date = date.to_string();
      self.day_cap_hits = 0;
    }
    self.day_cap_hits += 1;
    self.day_cap_hits
  }

  pub fn day_cap_reached(&self, date: &str) -> bool {
    self.day_cap_date == date && self.day_cap_hits >= DAY_CAP_HITS
  }

  fn prune(&mut self, now: u64) {
    let floor = now.saturating_sub(CAP_WINDOW_SECS);
    self.attempts.retain(|&t| t >= floor);
  }
}

/// Local date as `YYYY-MM-DD` from epoch seconds, computed without any
/// date library (civil-from-days algorithm).
pub fn date_of(epoch_secs: u64) -> String {
  let days = (epoch_secs / 86_400) as i64;
  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let y = if m <= 2 { y + 1 } else { y };
  format!("{y:04}-{m:02}-{d:02}")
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
  fn cap_window_counts_and_prunes() {
    let mut s = WatchdogState::default();
    let now = 1_796_000_000u64;
    assert!(s.can_attempt(now));
    s.record_attempt(now);
    s.record_attempt(now + 10);
    s.record_attempt(now + 20);
    assert!(!s.can_attempt(now + 30));
    assert_eq!(s.attempts_in_window(now + 30), 3);
    // 10 minutes + 21s later the window slid past all three
    assert!(s.can_attempt(now + 621));
    assert_eq!(s.attempts_in_window(now + 621), 0);
    // a proven 5-minute success clears the counter at once
    s.record_attempt(now + 700);
    s.record_success(now + 701);
    assert!(s.can_attempt(now + 701));
    assert_eq!(s.attempts.len(), 0);
  }

  #[test]
  fn day_cap_resets_on_new_date() {
    let mut s = WatchdogState::default();
    assert_eq!(s.record_day_cap_hit("2026-11-30"), 1);
    assert_eq!(s.record_day_cap_hit("2026-11-30"), 2);
    assert_eq!(s.record_day_cap_hit("2026-11-30"), 3);
    assert!(s.day_cap_reached("2026-11-30"));
    assert!(!s.day_cap_reached("2026-12-01"));
    assert_eq!(s.record_day_cap_hit("2026-12-01"), 1);
  }

  #[test]
  fn date_of_known_epochs() {
    assert_eq!(date_of(1_796_000_000), "2026-11-30");
    assert_eq!(date_of(0), "1970-01-01");
    assert_eq!(date_of(1_700_000_000), "2023-11-14");
  }

  #[test]
  fn save_load_roundtrip() {
    let dir = tmpdir("state");
    let path = dir.join("watchdog.state.json");
    let mut s = WatchdogState::default();
    s.record_attempt(1_796_000_000);
    s.record_day_cap_hit("2026-11-30");
    s.save(&path).unwrap();
    assert_eq!(WatchdogState::load(&path), s);
    // corrupt file loads as empty, never crashes the watchdog
    fs::write(&path, "not json").unwrap();
    assert_eq!(WatchdogState::load(&path), WatchdogState::default());
    let _ = fs::remove_dir_all(&dir);
  }
}
