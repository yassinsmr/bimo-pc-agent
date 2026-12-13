//! `dashboard show` — the arrival-day text snapshot of the guardian
//! dashboard (cycle 115).
//!
//! Spec: dashboard spec §15 (new) + arrival-package spec §3 (the
//! checklist runs this command to take one text snapshot of the dashboard
//! state) + council 55 adopted idea (b) ("a text snapshot on arrival
//! day — builds with the arrival package").
//!
//! This is a read-only command: it loads `manifest.json`,
//! `counters.json` and `clock-watermark.json` from the guardian data
//! directory, builds the same `DashboardView` the island/window render,
//! and prints `render_text()` to stdout. It never writes a file — the
//! watermark is READ, never observed, so a supervisor's snapshot run
//! cannot advance the "last seen hour" (only the agent's own cycle
//! observes the clock).
//!
//! Exit codes (the supervisor's checklist scripts gate on them —
//! council 57 condition 3: exit 3 means "snapshot complete + alert,
//! keep going and investigate", never "the command failed"):
//! - `0` — snapshot rendered, no alert (`has_alert() == false`).
//! - `3` — snapshot rendered AND an alert is raised (files stuck in
//!   hold, or a broken hash chain — or, with `--strict`, a critical
//!   row unknown). The snapshot still prints in full: fail-to-unknown
//!   (§12.4) means a bad state renders "unknown" rows, never a crash
//!   and never a missing snapshot.
//! - `2` — usage error (unknown flag, bad value, bad `--now`).
//!
//! Inputs the command cannot read yet are supplied by the caller as
//! flags, with honest defaults — never invented:
//! - `--rolled-back` — from the event log (`definitions.rollback`);
//!   default UNKNOWN (council 57 condition 2: no log reader exists
//!   yet, so the stamp says "rollback status unknown" instead of
//!   claiming "not rolled back" with no source). The supervisor passes
//!   the flag only when the log says a rollback happened.
//! - `--canary broken|not-tested` and `--log-chain broken|not-verified`
//!   — only the ALARMING direction may be claimed by hand (council 57
//!   condition 1): no manual flag may ever print a positive verification
//!   row (`healthy` / `intact` / `signature verified`). The positive
//!   states appear only when their readers/probes exist.
//! - `--strict` (council 57 adopted idea (c)): a critical row unknown
//!   also raises the alert (exit 3). Critical = the definitions,
//!   counters, hold-stuck and chain sections (see
//!   `DashboardView::has_critical_unknown`).
//! - `--signature-verified` does NOT exist: the signature state comes
//!   from the signing unit only, never from a command-line claim.
//!
//! The binary prints one identity line FIRST (a `#` comment line: the
//! snapshot time in UTC + epoch, the binary version, the data dir),
//! then the snapshot body — the body stays byte-identical to
//! `render_text()` (council 57 condition 3). Scripts that parse rows
//! skip `#` lines.
//! The default data directory is the documented guardian directory:
//! `%ProgramData%\BIMO Agent\guardian` on Windows, `./guardian-data`
//! elsewhere (a dev convenience — the Legion path is the Windows one).
//! Individual files can be overridden with `--manifest`, `--counters`,
//! `--watermark` (useful on arrival day when a file lives elsewhere).

use crate::counters::CountersFile;
use crate::display::{CanaryStatus, DashboardInputs, DashboardView, LogChainStatus};
use crate::manifest::Manifest;
use crate::watermark::ClockWatermark;
use std::path::PathBuf;

/// Exit code: snapshot rendered, no alert.
pub const EXIT_OK: i32 = 0;
/// Exit code: usage error.
pub const EXIT_USAGE: i32 = 2;
/// Exit code: snapshot rendered, but an alert is raised.
pub const EXIT_ALERT: i32 = 3;

/// Everything `dashboard show` needs, after argument parsing.
#[derive(Debug, Clone)]
pub struct ShowArgs {
    /// Guardian data directory (holds the three files).
    pub data_dir: PathBuf,
    /// Explicit manifest path (overrides `data_dir/manifest.json`).
    pub manifest_path: Option<PathBuf>,
    /// Explicit counters path (overrides `data_dir/counters.json`).
    pub counters_path: Option<PathBuf>,
    /// Explicit watermark path (overrides
    /// `data_dir/clock-watermark.json`).
    pub watermark_path: Option<PathBuf>,
    /// Clock reading, Unix epoch seconds (UTC). `None` = system clock.
    pub now: Option<i64>,
    /// From the event log (`definitions.rollback`). `None` = unknown
    /// (council 57 condition 2); `Some(true)` only when the supervisor
    /// read a rollback from the log.
    pub rolled_back: Option<bool>,
    /// Canary probe state supplied by the caller — alarming direction
    /// only (`Broken` / `NotTested`); `Healthy` can never be claimed by
    /// hand (council 57 condition 1).
    pub canary: CanaryStatus,
    /// Event-log hash-chain state supplied by the caller — alarming
    /// direction only (`Broken` / `NotVerified`); `Intact` can never be
    /// claimed by hand (council 57 condition 1).
    pub log_chain: LogChainStatus,
    /// Strict mode (council 57 idea (c)): a critical row unknown also
    /// raises the alert (exit 3).
    pub strict: bool,
}

impl ShowArgs {
    /// Default data directory for this platform.
    pub fn default_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            // The documented guardian directory on the Legion.
            let base = std::env::var("ProgramData")
                .unwrap_or_else(|_| r"C:\ProgramData".to_string());
            PathBuf::from(base).join("BIMO Agent").join("guardian")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("guardian-data")
        }
    }
}

/// Usage error: the command line could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for UsageError {}

/// The one-line usage string, printed with every usage error.
pub const USAGE: &str = "usage: dashboard-show [--data-dir <dir>] [--manifest <path>] [--counters <path>] [--watermark <path>] [--now <epoch>] [--rolled-back] [--strict] [--canary broken|not-tested] [--log-chain broken|not-verified]\nread-only: prints a text snapshot of the guardian dashboard; writes no file and never advances the clock watermark. exit 0 = clean snapshot, 3 = snapshot with an alert (keep going and investigate), 2 = usage error.";

/// Parse the command line (everything after the program name).
pub fn parse_args(args: &[String]) -> Result<ShowArgs, UsageError> {
    let mut out = ShowArgs {
        data_dir: ShowArgs::default_data_dir(),
        manifest_path: None,
        counters_path: None,
        watermark_path: None,
        now: None,
        rolled_back: None,
        canary: CanaryStatus::NotTested,
        log_chain: LogChainStatus::NotVerified,
        strict: false,
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--data-dir" | "--manifest" | "--counters" | "--watermark" | "--now"
            | "--canary" | "--log-chain" => {
                let v = args.get(i + 1).ok_or_else(|| {
                    UsageError(format!("{a} needs a value"))
                })?;
                match a.as_str() {
                    "--data-dir" => out.data_dir = PathBuf::from(v),
                    "--manifest" => out.manifest_path = Some(PathBuf::from(v)),
                    "--counters" => out.counters_path = Some(PathBuf::from(v)),
                    "--watermark" => out.watermark_path = Some(PathBuf::from(v)),
                    "--now" => {
                        out.now = Some(v.parse::<i64>().map_err(|_| {
                            UsageError(format!("--now needs an integer epoch, got {v:?}"))
                        })?);
                    }
                    "--canary" => {
                        // Council 57 condition 1: only the alarming
                        // direction may be claimed by hand. `healthy`
                        // would print a verified row with no probe
                        // behind it — refused, with the reason named.
                        out.canary = match v.as_str() {
                            "broken" => CanaryStatus::Broken,
                            "not-tested" => CanaryStatus::NotTested,
                            "healthy" => {
                                return Err(UsageError(
                                    "--canary healthy cannot be claimed by hand: no canary probe exists yet"
                                        .to_string(),
                                ))
                            }
                            _ => {
                                return Err(UsageError(format!(
                                    "--canary needs broken|not-tested, got {v:?}"
                                )))
                            }
                        };
                    }
                    "--log-chain" => {
                        // Council 57 condition 1, same rule as canary.
                        out.log_chain = match v.as_str() {
                            "broken" => LogChainStatus::Broken,
                            "not-verified" => LogChainStatus::NotVerified,
                            "intact" => {
                                return Err(UsageError(
                                    "--log-chain intact cannot be claimed by hand: no log-chain verification exists yet"
                                        .to_string(),
                                ))
                            }
                            _ => {
                                return Err(UsageError(format!(
                                    "--log-chain needs broken|not-verified, got {v:?}"
                                )))
                            }
                        };
                    }
                    _ => unreachable!(),
                }
                i += 2;
            }
            "--rolled-back" => {
                out.rolled_back = Some(true);
                i += 1;
            }
            "--strict" => {
                out.strict = true;
                i += 1;
            }
            "--help" | "-h" => {
                return Err(UsageError(USAGE.to_string()));
            }
            other => {
                return Err(UsageError(format!("unknown argument: {other}")));
            }
        }
    }
    Ok(out)
}

/// The rendered snapshot + the exit code the binary should use.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Exactly `DashboardView::render_text()` — the snapshot IS the view.
    pub text: String,
    /// Exit code: 0 clean, 3 alert raised.
    pub exit_code: i32,
}

/// Build the snapshot. Never fails on unreadable data: every failed
/// load becomes an "unknown" row (§12.4) — the snapshot always renders.
pub fn run_show(args: &ShowArgs, now: i64) -> Snapshot {
    let manifest_path = args
        .manifest_path
        .clone()
        .unwrap_or_else(|| args.data_dir.join("manifest.json"));
    let counters_path = args
        .counters_path
        .clone()
        .unwrap_or_else(|| args.data_dir.join("counters.json"));
    let watermark_path = args
        .watermark_path
        .clone()
        .unwrap_or_else(|| args.data_dir.join("clock-watermark.json"));

    let (manifest, manifest_error) = match Manifest::load(&manifest_path) {
        Ok(m) => (Some(m), None),
        Err(e) => (None, Some(e)),
    };
    let (counters, counters_error) = match CountersFile::load(&counters_path) {
        Ok(c) => (Some(c), None),
        Err(e) => (None, Some(e)),
    };
    // Read-only: the watermark is read, never observed — `show` writes
    // nothing, so a snapshot run cannot advance "last seen hour".
    let watermark_last_seen = ClockWatermark::read(&watermark_path);

    let view = DashboardView::build(DashboardInputs {
        manifest: manifest.as_ref(),
        manifest_error: manifest_error.as_ref(),
        counters: counters.as_ref(),
        counters_error: counters_error.as_ref(),
        now,
        rolled_back: args.rolled_back,
        // No signing unit exists yet: the signature state is always
        // unverified here, and no CLI flag may claim otherwise
        // (council 57 condition 1 — `--signature-verified` was removed).
        signature_verified: false,
        watermark_last_seen,
        canary: Some(args.canary),
        log_chain: Some(args.log_chain),
        rollback: None,
    });
    // Council 57 idea (c): in strict mode a critical unknown also
    // raises the alert — a snapshot from the wrong data dir (or a
    // stopped guardian) can never pass as clean.
    let alert = view.has_alert() || (args.strict && view.has_critical_unknown());
    Snapshot {
        text: view.render_text(),
        exit_code: if alert { EXIT_ALERT } else { EXIT_OK },
    }
}

/// The identity line the binary prints FIRST (a `#` comment line),
/// outside `render_text()` (council 57 condition 3): the snapshot time
/// in UTC + epoch, the binary version, and the data directory — so a
/// saved snapshot stays identifiable months later, while the snapshot
/// body stays byte-identical to what the island renders.
pub fn snapshot_header(args: &ShowArgs, now: i64) -> String {
    format!(
        "# dashboard show — {} (unix {}) — bimo-dashboard {} — data dir: {}",
        crate::watermark::format_unix_utc(now),
        now,
        env!("CARGO_PKG_VERSION"),
        args.data_dir.display()
    )
}

/// System clock as Unix epoch seconds (UTC). The library has no clock
/// dependency by design — only this binary entry point reads the clock.
pub fn system_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counters::Counters;
    use crate::manifest::Manifest as M;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z

    fn test_dir() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("bimo-show-test-{n}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_manifest(dir: &std::path::Path, fetched: &str, signed: &str) {
        // `signed_at` must be >= `fetched_at` — signing happens after
        // fetching, and `Manifest::load` rejects the reverse (council 54).
        let m = M {
            schema: 1,
            version: "2026-11-29.1".into(),
            fetched_at: fetched.into(),
            signed_at: signed.into(),
            package_hash: "aa".repeat(32),
            seed_date: "2026-11-29".into(),
            signature: "sig".into(),
        };
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
    }

    fn write_counters(dir: &std::path::Path, c: &Counters) {
        CountersFile::save(&dir.join("counters.json"), c).unwrap();
    }

    fn base_args(dir: &std::path::Path) -> ShowArgs {
        ShowArgs {
            data_dir: dir.to_path_buf(),
            manifest_path: None,
            counters_path: None,
            watermark_path: None,
            now: Some(NOW),
            rolled_back: None,
            canary: CanaryStatus::NotTested,
            log_chain: LogChainStatus::NotVerified,
            strict: false,
        }
    }

    #[test]
    fn golden_snapshot_clean_state_exits_zero() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z")
            .bump_run_unchecked()
            .bump_run_unchecked();
        write_counters(&dir, &c);
        let snap = run_show(&base_args(&dir), NOW);
        assert_eq!(snap.exit_code, EXIT_OK);
        assert!(snap.text.contains("[definitions] stamp: fresh"));
        // Council 57 condition 2: no log reader yet — the stamp says
        // the rollback status is unknown, never "not rolled back".
        assert!(snap.text.contains("rollback status unknown"));
        assert!(snap.text.contains("[counters] run_unchecked: 2"));
        assert!(snap.text.contains("[counters] counters age: 30m"));
        assert!(snap.text.contains("[hold-stuck] alert: no files stuck"));
        assert!(snap.text.contains("[health] canary probe: not tested"));
        assert!(snap.text.contains("[health] last seen hour: unknown (no watermark recorded)"));
        // Read-only: `show` creates no watermark file.
        assert!(!dir.join("clock-watermark.json").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_files_render_unknown_and_exit_zero() {
        let dir = test_dir();
        let snap = run_show(&base_args(&dir), NOW);
        assert_eq!(snap.exit_code, EXIT_OK);
        assert!(snap.text.contains("[definitions] stamp: no definitions"));
        // Council 57 idea (a): the reason rides in the row.
        assert!(snap.text.contains("[counters] run_unchecked: unknown (counters file missing)"));
        assert!(snap.text.contains("[health] health: health unknown (manifest file missing)"));
        assert!(!dir.join("clock-watermark.json").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn broken_chain_renders_unknown_and_exits_alert() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z");
        write_counters(&dir, &c);
        // Tamper with the file after the valid save: flip a digit.
        let p = dir.join("counters.json");
        let raw = fs::read_to_string(&p).unwrap().replace(
            "\"run_unchecked\": 0",
            "\"run_unchecked\": 9",
        );
        fs::write(&p, raw).unwrap();
        let snap = run_show(&base_args(&dir), NOW);
        assert_eq!(snap.exit_code, EXIT_ALERT);
        assert!(snap.text.contains("[counters] run_unchecked: unknown (counters hash chain broken)"));
        assert!(snap.text.contains("[chain] counters hash chain: broken"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hold_stuck_renders_alert_row_and_exits_alert() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z").record_hold_stuck();
        write_counters(&dir, &c);
        let snap = run_show(&base_args(&dir), NOW);
        assert_eq!(snap.exit_code, EXIT_ALERT);
        assert!(snap.text.contains("ALERT: 1 file(s) held"));
        assert!(snap.text.contains("[counters] hold_stuck_current: 1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn flags_flow_into_rows() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z");
        write_counters(&dir, &c);
        let mut args = base_args(&dir);
        // Only the alarming direction may be claimed by hand
        // (council 57 condition 1).
        args.canary = CanaryStatus::Broken;
        args.log_chain = LogChainStatus::Broken;
        args.rolled_back = Some(true);
        let snap = run_show(&args, NOW);
        assert_eq!(snap.exit_code, EXIT_ALERT);
        assert!(snap.text.contains("[health] canary probe: broken"));
        assert!(snap.text.contains("[chain] event log hash chain: broken"));
        assert!(snap.text.contains("rolled back to previous package"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_manifest_renders_stamp_unknown_not_crash() {
        let dir = test_dir();
        fs::write(dir.join("manifest.json"), "{ not json").unwrap();
        let snap = run_show(&base_args(&dir), NOW);
        assert_eq!(snap.exit_code, EXIT_OK);
        assert!(snap.text.contains("[definitions] stamp: stamp unknown (manifest corrupt)"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_args_rejects_bad_values() {
        let bad_now = vec!["--now".to_string(), "yesterday".to_string()];
        assert!(matches!(parse_args(&bad_now), Err(UsageError(_))));
        let bad_canary = vec!["--canary".to_string(), "maybe".to_string()];
        assert!(matches!(parse_args(&bad_canary), Err(UsageError(_))));
        // Council 57 condition 1: positive verification can never be
        // claimed by hand — not even with a plausible value.
        let healthy = vec!["--canary".to_string(), "healthy".to_string()];
        assert!(matches!(parse_args(&healthy), Err(UsageError(_))));
        let intact = vec!["--log-chain".to_string(), "intact".to_string()];
        assert!(matches!(parse_args(&intact), Err(UsageError(_))));
        let claimed_sig = vec!["--signature-verified".to_string()];
        assert!(matches!(parse_args(&claimed_sig), Err(UsageError(_))));
        let unknown = vec!["--explode".to_string()];
        assert!(matches!(parse_args(&unknown), Err(UsageError(_))));
        let missing = vec!["--data-dir".to_string()];
        assert!(matches!(parse_args(&missing), Err(UsageError(_))));
        let ok = vec![
            "--data-dir".to_string(),
            "/tmp/x".to_string(),
            "--now".to_string(),
            "1795953600".to_string(),
            "--rolled-back".to_string(),
            "--canary".to_string(),
            "broken".to_string(),
        ];
        let parsed = parse_args(&ok).unwrap();
        assert_eq!(parsed.now, Some(1_795_953_600));
        assert_eq!(parsed.rolled_back, Some(true));
        assert_eq!(parsed.canary, CanaryStatus::Broken);
        // No `--rolled-back` flag: the default is unknown, never false.
        let plain = parse_args(&[]).unwrap();
        assert_eq!(plain.rolled_back, None);
        assert!(!plain.strict);
    }

    #[test]
    fn strict_mode_turns_critical_unknown_into_alert() {
        // Council 57 idea (c): a snapshot from the wrong data dir (or a
        // stopped guardian) must never pass as clean.
        let dir = test_dir();
        let mut args = base_args(&dir);
        args.strict = true;
        let snap = run_show(&args, NOW);
        assert_eq!(snap.exit_code, EXIT_ALERT);
        // Without --strict the same snapshot is a clean 0 (§12.4).
        assert_eq!(run_show(&base_args(&dir), NOW).exit_code, EXIT_OK);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strict_mode_leaves_clean_snapshot_at_zero() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z");
        write_counters(&dir, &c);
        let mut args = base_args(&dir);
        args.strict = true;
        let snap = run_show(&args, NOW);
        assert_eq!(snap.exit_code, EXIT_OK);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strict_mode_ignores_noncritical_unknowns() {
        // "not tested" canary and "not previewed" rollback rows are
        // expected absences, never critical — strict must not fire on
        // them alone. (All other rows are known here, so exit stays 0.)
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z");
        write_counters(&dir, &c);
        let mut args = base_args(&dir);
        args.strict = true;
        let snap = run_show(&args, NOW);
        assert!(snap.text.contains("[health] canary probe: not tested"));
        assert!(snap.text.contains("[rollback] target: not previewed"));
        assert_eq!(snap.exit_code, EXIT_OK);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_header_names_time_version_and_data_dir() {
        let dir = test_dir();
        let args = base_args(&dir);
        let h = snapshot_header(&args, NOW);
        assert!(h.starts_with("# dashboard show — "), "{h}");
        assert!(h.contains("2026-11-29T12:00:00Z (unix 1795953600)"), "{h}");
        assert!(h.contains("bimo-dashboard 0.1.0"), "{h}");
        assert!(h.contains(&format!("data dir: {}", dir.display())), "{h}");
        // The header is outside the snapshot body: the body itself
        // starts with the stamp row, byte-identical to render_text().
        let snap = run_show(&args, NOW);
        assert!(snap.text.starts_with("[definitions] stamp:"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watermark_is_read_not_advanced() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z");
        let c = Counters::new("2026-11-29T11:30:00Z");
        write_counters(&dir, &c);
        // A stored watermark older than `now` stays untouched by `show`.
        fs::write(
            dir.join("clock-watermark.json"),
            r#"{"schema": 1, "last_seen_unix": 1795950000}"#,
        )
        .unwrap();
        let snap = run_show(&base_args(&dir), NOW);
        assert!(snap.text.contains("[health] last seen hour: 2026-11-29T11:00:00Z (unix 1795950000)"));
        let stored = fs::read_to_string(dir.join("clock-watermark.json")).unwrap();
        assert!(stored.contains("1795950000"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
