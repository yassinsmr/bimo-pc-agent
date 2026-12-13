//! Clock watermark — "last seen hour" (council 54 adopted idea 1).
//!
//! Spec: dashboard spec §12.2 note (cycle 113) + council 54 idea 1.
//! A device clock that jumps backwards must never make the dashboard
//! believe the definitions are fresher than they are, or silently rewind
//! the "last seen" record. The watermark is a single monotonic value
//! stored on disk: the greatest `now` (Unix epoch seconds, UTC) ever
//! observed. It only ever moves forward.
//!
//! Rules:
//! - `observe(path, now)` returns `max(now, stored)` and persists the
//!   new value only when it advances. A clock that went backwards is
//!   therefore visible: the returned value stays at the watermark while
//!   `now` is behind it.
//! - A missing or corrupt watermark file is NOT an error and NOT a zero
//!   the caller could mistake for a real hour: `read()` returns `None`
//!   ("last seen hour: unknown") and `observe()` starts from `now`.
//! - The file is written atomically (temp + fsync + rename + directory
//!   fsync on Unix), same pattern as the counters file. A lost write
//!   only ever leaves an older watermark — conservative, never a lie.
//! - The watermark is a display aid, not a safety record: it never
//!   changes a freshness verdict. `Manifest::freshness` still decides
//!   from `now` alone.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Schema version of `clock-watermark.json`. Only `1` is accepted.
pub const WATERMARK_SCHEMA: u64 = 1;

/// The on-disk watermark record: one monotonic value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockWatermark {
    /// Must be `1`.
    pub schema: u64,
    /// Greatest `now` (Unix epoch seconds, UTC) ever observed.
    pub last_seen_unix: i64,
}

impl ClockWatermark {
    /// Read the stored watermark. `None` when the file is missing,
    /// unreadable, malformed, the wrong schema, or holds a negative time
    /// — the caller displays "last seen hour: unknown".
    pub fn read(path: &Path) -> Option<i64> {
        let raw = fs::read_to_string(path).ok()?;
        let w: ClockWatermark = serde_json::from_str(&raw).ok()?;
        if w.schema != WATERMARK_SCHEMA || w.last_seen_unix < 0 {
            return None;
        }
        Some(w.last_seen_unix)
    }

    /// Observe a clock reading and return the watermarked time:
    /// `max(now, stored)`. Persists the new value only when it advances
    /// past the stored one. Returns `(watermarked_now, advanced)` —
    /// `advanced == false` means the clock is behind the watermark (or
    /// equal to it) and nothing was written.
    pub fn observe(path: &Path, now: i64) -> (i64, bool) {
        let stored = Self::read(path).unwrap_or(0);
        let watermarked = now.max(stored);
        if watermarked <= stored {
            return (watermarked, false);
        }
        let w = ClockWatermark {
            schema: WATERMARK_SCHEMA,
            last_seen_unix: watermarked,
        };
        // A failed persist is not fatal to the caller: the in-memory
        // value is still returned, and the next observation retries.
        // The file only ever lags behind, never ahead — conservative.
        let _ = Self::save(path, &w);
        (watermarked, true)
    }

    /// Atomic save: temp file in the same directory + fsync + rename.
    fn save(path: &Path, w: &ClockWatermark) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(w)
            .map_err(std::io::Error::other)?;
        let tmp = tmp_path(path);
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            sync_dir(dir)?;
        }
        Ok(())
    }
}

/// Format a Unix epoch (seconds, UTC) as `YYYY-MM-DDTHH:MM:SSZ`.
/// Pure arithmetic (civil-from-days), no clock dependency — the crate
/// has none by design. A display row that shows a raw epoch number is
/// unreadable to a human; the watermark row uses this form.
pub fn format_unix_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm (public domain).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Flush a directory's entries to disk (durability of the rename).
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let f = fs::File::open(dir)?;
    f.sync_all()
}

/// On Windows, opening a directory needs `FILE_FLAG_BACKUP_SEMANTICS`
/// (see `counters.rs`); the watermark is a display aid, so a missing
/// directory fsync only risks losing the newest value on a power cut —
/// the stored value stays older, which is the conservative direction.
/// A lost write never fabricates a newer hour.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dir() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("bimo-watermark-test-{n}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn watermark_only_moves_forward() {
        let dir = test_dir();
        let p = dir.join("clock-watermark.json");
        // First observation: no file yet — starts from `now`.
        let (v, advanced) = ClockWatermark::observe(&p, 1_795_953_600);
        assert_eq!(v, 1_795_953_600);
        assert!(advanced);
        assert_eq!(ClockWatermark::read(&p), Some(1_795_953_600));
        // Clock jumps backwards: watermark holds, nothing written.
        let (v2, advanced2) = ClockWatermark::observe(&p, 1_795_900_000);
        assert_eq!(v2, 1_795_953_600);
        assert!(!advanced2);
        assert_eq!(ClockWatermark::read(&p), Some(1_795_953_600));
        // Clock moves past: advances and persists.
        let (v3, advanced3) = ClockWatermark::observe(&p, 1_795_960_000);
        assert_eq!(v3, 1_795_960_000);
        assert!(advanced3);
        assert_eq!(ClockWatermark::read(&p), Some(1_795_960_000));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_or_missing_watermark_is_unknown_not_zero() {
        let dir = test_dir();
        let p = dir.join("clock-watermark.json");
        assert_eq!(ClockWatermark::read(&p), None);
        fs::write(&p, "{ not json").unwrap();
        assert_eq!(ClockWatermark::read(&p), None);
        // Observe still works from `now` on a corrupt file.
        let (v, _) = ClockWatermark::observe(&p, 1_795_953_600);
        assert_eq!(v, 1_795_953_600);
        assert_eq!(ClockWatermark::read(&p), Some(1_795_953_600));
        fs::write(&p, r#"{"schema": 2, "last_seen_unix": 100}"#).unwrap();
        assert_eq!(ClockWatermark::read(&p), None);
        fs::write(&p, r#"{"schema": 1, "last_seen_unix": -5}"#).unwrap();
        assert_eq!(ClockWatermark::read(&p), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn epoch_formats_to_utc() {
        assert_eq!(format_unix_utc(1_795_953_600), "2026-11-29T12:00:00Z");
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_unix_utc(1_795_953_599), "2026-11-29T11:59:59Z");
    }
}
