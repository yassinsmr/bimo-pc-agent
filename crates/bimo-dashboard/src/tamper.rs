//! `counters.tamper` record + supervisor alert (council 53, condition 2).
//!
//! Spec: dashboard spec §12.3 — a tamper/zeroing attempt becomes a recorded
//! integrity failure (`counters.tamper` — time + field) **plus** a supervisor
//! alert, and every derived number becomes "unknown" (§12.4).
//!
//! Wiring: `CountersFile::load` returns `CountersError::ChainBroken` carrying
//! the stored and recomputed hashes. The caller (dashboard / guardian) builds
//! a [`TamperReport`] from that error and calls [`report_tamper`], which does
//! both halves of the condition in one call:
//!   1. appends a `counters.tamper` JSONL line to `dashboard.log.jsonl`
//!      (the record), and
//!   2. writes a `dashboard.alert-<ts>-counters-tamper.json` file in the
//!      same data directory (the supervisor alert — the supervisor watches
//!      the data dir for `*.alert-*.json` files, mirroring the `hand.alert-*`
//!      pattern in `bimo-hand`).
//!
//! The `field` is `None` ("unknown") unless the caller knows it: the hash
//! chain proves *that* something changed, never *what* changed. The field
//! becomes nameable once the monotonic watermark (council 53 adopted idea
//! (b)) compares last-seen values — a decrease names the field. Until then,
//! recording "unknown" honestly is the correct record, not a gap to hide.
//!
//! This crate has no clock dependency by design: `detected_at` (ISO 8601
//! UTC) and the alert timestamp (Unix epoch seconds) are supplied by the
//! caller.

use crate::counters::CountersError;
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// One detected tamper/zeroing attempt on `counters.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TamperReport {
    /// Path of the counters file that failed validation.
    pub counters_path: PathBuf,
    /// When the tamper was detected (ISO 8601 UTC, caller-supplied).
    pub detected_at: String,
    /// `chain_hash` as stored in the file.
    pub stored_chain_hash: String,
    /// `chain_hash` recomputed from the stored fields.
    pub computed_chain_hash: String,
    /// Tampered field, when the caller knows it. `None` = "unknown" — the
    /// chain cannot name the field (see module docs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl TamperReport {
    /// Build a report from a `ChainBroken` error. Returns `None` for any
    /// other error kind — only a broken chain is a tamper event.
    pub fn from_chain_broken(
        counters_path: &Path,
        detected_at: &str,
        err: &CountersError,
    ) -> Option<Self> {
        match err {
            CountersError::ChainBroken { stored, computed } => Some(TamperReport {
                counters_path: counters_path.to_path_buf(),
                detected_at: detected_at.to_string(),
                stored_chain_hash: stored.clone(),
                computed_chain_hash: computed.clone(),
                field: None,
            }),
            _ => None,
        }
    }

    /// The `counters.tamper` event line, exactly as appended to the log.
    pub fn event_json(&self) -> String {
        let mut v = serde_json::json!({
            "event": "counters.tamper",
            "path": self.counters_path,
            "detected_at": self.detected_at,
            "stored_chain_hash": self.stored_chain_hash,
            "computed_chain_hash": self.computed_chain_hash,
        });
        if let Some(f) = &self.field {
            v["field"] = serde_json::Value::String(f.clone());
        } else {
            v["field"] = serde_json::Value::String("unknown".to_string());
        }
        serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Record the tamper event AND alert the supervisor.
///
/// - Appends the `counters.tamper` line to `<data_dir>/dashboard.log.jsonl`.
/// - Writes `<data_dir>/dashboard.alert-<alert_ts_secs>-counters-tamper.json`
///   (atomic: temp + fsync + rename) with `{"ts", "kind":
///   "counters-tamper", "detail": <report>}`.
///
/// Returns the alert file path. Failing to write either half is an I/O
/// error — the caller must not treat a silent record failure as "no
/// tamper": the load already failed, and the display stays "unknown".
pub fn report_tamper(
    data_dir: &Path,
    report: &TamperReport,
    alert_ts_secs: u64,
) -> std::io::Result<PathBuf> {
    fs::create_dir_all(data_dir)?;
    // 1. The record: one JSONL line in the dashboard log.
    let log_path = data_dir.join("dashboard.log.jsonl");
    {
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        writeln!(log, "{}", report.event_json())?;
        log.sync_all()?;
    }
    // 2. The supervisor alert file (atomic write, same pattern as save()).
    let alert_name = format!("dashboard.alert-{alert_ts_secs}-counters-tamper.json");
    let alert_path = data_dir.join(alert_name);
    let value = serde_json::json!({
        "ts": alert_ts_secs,
        "kind": "counters-tamper",
        "detail": report,
    });
    let text = serde_json::to_string_pretty(&value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = data_dir.join(format!(".{alert_ts_secs}.tmp-{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &alert_path)?;
    Ok(alert_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counters::{Counters, CountersFile};
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir()
            .join(format!("bimo-dashboard-tamper-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&d).unwrap();
        d
    }

    const T0: &str = "2026-11-29T18:00:00Z";
    const T_DETECT: &str = "2026-11-29T20:17:00Z";

    #[test]
    fn chain_broken_records_tamper_event_and_alerts_supervisor() {
        // Council 53 condition 2: a broken chain must leave a
        // `counters.tamper` record AND a supervisor alert — provable from
        // the artifacts, not from the error alone.
        let dir = test_dir();
        let counters_path = dir.join("counters.json");
        let c = Counters::new(T0).bump_run_unchecked().bump_run_unchecked();
        CountersFile::save(&counters_path, &c).unwrap();

        // Tamper: zero the counter in place.
        let raw = fs::read_to_string(&counters_path).unwrap();
        let tampered = raw.replacen("\"run_unchecked\": 2", "\"run_unchecked\": 0", 1);
        assert_ne!(raw, tampered);
        fs::write(&counters_path, tampered).unwrap();

        let err = CountersFile::load(&counters_path).unwrap_err();
        let report =
            TamperReport::from_chain_broken(&counters_path, T_DETECT, &err).expect(
                "ChainBroken must build a tamper report (any other error must not)",
            );
        assert_eq!(report.stored_chain_hash, c.chain_hash);
        assert_ne!(report.computed_chain_hash, c.chain_hash);
        assert_eq!(report.field, None); // chain proves *that*, never *what*

        // Non-tamper errors build no report.
        assert!(TamperReport::from_chain_broken(
            &counters_path,
            T_DETECT,
            &CountersError::Missing
        )
        .is_none());

        let alert_path = report_tamper(&dir, &report, 1795957020).unwrap();
        assert!(alert_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("dashboard.alert-1795957020-counters-tamper"));

        // 1. The record: the log line carries the event + both hashes.
        let log = fs::read_to_string(dir.join("dashboard.log.jsonl")).unwrap();
        assert!(log.contains("\"event\":\"counters.tamper\""), "log line: {log}");
        assert!(log.contains(&c.chain_hash), "log carries stored hash: {log}");
        assert!(log.contains(T_DETECT), "log carries detection time: {log}");
        assert!(log.contains("\"field\":\"unknown\""), "log names field unknown: {log}");

        // 2. The alert: the supervisor file carries kind + detail.
        let alert = fs::read_to_string(&alert_path).unwrap();
        assert!(alert.contains("\"kind\": \"counters-tamper\""), "alert kind: {alert}");
        assert!(alert.contains(&c.chain_hash), "alert carries stored hash: {alert}");
        assert!(alert.contains(T_DETECT), "alert carries detection time: {alert}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
