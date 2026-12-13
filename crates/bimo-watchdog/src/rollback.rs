//! Supervisor-side writes for the rollback audit trail (cycle 126).
//!
//! The dashboard builds the event lines (pure builders in
//! `bimo_dashboard::confirm` / `bimo_dashboard::rollback`); the
//! supervisor writes them to `dashboard.log.jsonl` when the event
//! actually happens — a preview is written when a preview is shown,
//! never on every redraw; a confirmation when screen 2 is confirmed;
//! a cancellation when screen 2 cancels. Each write appends one line
//! and fsyncs, through `bimo_dashboard::events::append_event_line`.
//!
//! The call sites live in the supervisor rollback command (arrival-day
//! integration — the executor, "المنفذ", is not built yet); these
//! functions are the write path it calls. Nothing here executes a
//! rollback: recording a confirmation is not performing one, and the
//! actual manifest swap stays behind the supervisor command's own
//! acceptance gate (§12.1).

use bimo_dashboard::confirm::{
    cancelled_event, confirmed_event, failed_event, refused_event, refused_event_unavailable,
    rollback_event, ConfirmationOutcome,
};
use bimo_dashboard::events::append_event_line;
use bimo_dashboard::rollback::RollbackPreview;
use std::path::Path;

/// Write the `definitions.rollback_previewed` line for a preview that
/// was actually shown. Fails when the preview is unavailable — there
/// is nothing to record — and on any I/O error, loudly.
pub fn record_preview(
    data_dir: &Path,
    preview: &RollbackPreview,
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let Some(line) = preview.preview_event(requested_by, ts) else {
        return Err("no preview to record: target manifest missing".into());
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

/// Write the `definitions.rollback_confirmed` line for a screen-2
/// confirmation. Takes the `Confirmed` outcome `verify` returned —
/// never a bare preview — so a confirmation line cannot be written
/// for a rollback that was never verified (council 64 condition 1).
/// The receipt short in the line is the one from the outcome, binding
/// the execution to the values screen 2 verified.
pub fn record_confirmation(
    data_dir: &Path,
    preview: &RollbackPreview,
    outcome: &ConfirmationOutcome,
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let Some(line) = confirmed_event(preview, outcome, requested_by, ts) else {
        return Err("no confirmation to record: outcome is not Confirmed".into());
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

/// Write the `definitions.rollback` line for an executed rollback
/// (§12.5: who asked, when, from which version to which, and the
/// target package hash — council 64 condition 2). Call only after the
/// atomic swap succeeds; a failed swap records
/// `definitions.rollback_failed`, never this line.
pub fn record_rollback(
    data_dir: &Path,
    preview: &RollbackPreview,
    from_version: &str,
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let Some(line) = rollback_event(preview, from_version, requested_by, ts) else {
        return Err("no rollback to record: target manifest missing".into());
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

/// Write the `definitions.rollback_cancelled` line for a screen-2
/// cancellation, naming the mismatching fields. The caller passes the
/// outcome of `bimo_dashboard::confirm::verify` — this function never
/// re-derives the verdict.
pub fn record_cancellation(
    data_dir: &Path,
    preview: &RollbackPreview,
    mismatches: &[&str],
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let Some(line) = cancelled_event(preview, mismatches, requested_by, ts) else {
        return Err("no cancellation to record: target manifest missing".into());
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

/// Write the `definitions.rollback_refused` line for a rollback the
/// executor refused before any write (§20). The named reason is the
/// diagnosis — a policy gate, an identity drift, or a pending
/// re-check. A refusal is never silent: the caller records it even
/// when the refusal came from a gate, not from an error. When no
/// preview exists at all the line carries no target fields (there is
/// no target to name) — the replay checker treats a refused line as
/// standalone, so that is never a violation.
pub fn record_refusal(
    data_dir: &Path,
    preview: &RollbackPreview,
    reason: &str,
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let line = if preview.available {
        let Some(line) = refused_event(preview, reason, requested_by, ts) else {
            return Err("no refusal to record: target manifest missing".into());
        };
        line
    } else {
        refused_event_unavailable(reason, requested_by, ts)
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

/// Write the `definitions.rollback_failed` line for a rollback whose
/// atomic swap failed (§20). The step names where the swap stopped;
/// the current package stays active. Like the success line, a failure
/// closes the confirmed session in the replay checker — a confirmed
/// rollback that failed is a closed session, not an open one. Call
/// only after a swap step failed, never for a policy refusal (that is
/// `record_refusal`).
pub fn record_failure(
    data_dir: &Path,
    preview: &RollbackPreview,
    reason: &str,
    step: &str,
    from_version: &str,
    requested_by: &str,
    ts: i64,
) -> Result<(), String> {
    let Some(line) = failed_event(preview, reason, step, from_version, requested_by, ts) else {
        return Err("no failure to record: target manifest missing".into());
    };
    append_event_line(data_dir, &line).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bimo_dashboard::confirm::{verify, ConfirmationOutcome, RollbackConfirmation};
    use bimo_dashboard::manifest::Manifest as M;
    use bimo_dashboard::rollback::{HeldFile, RollbackPreviewInputs, TargetSignature};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> std::path::PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "bimo-watchdog-rollback-test-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z
    const CUR_HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn target_manifest(fetched: &str, signed: &str) -> M {
        M {
            schema: 1,
            version: "2026-11-28.1".into(),
            fetched_at: fetched.into(),
            signed_at: signed.into(),
            package_hash: "bb".repeat(32),
            seed_date: "2026-11-28".into(),
            signature: "sig".into(),
        }
    }

    fn preview() -> RollbackPreview {
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![HeldFile {
            path: "a.exe".into(),
            sha256: "aa".into(),
            known_bad_now: true,
        }];
        RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&t),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["aa"],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        })
    }

    fn read_log(dir: &std::path::Path) -> Vec<serde_json::Value> {
        let text = fs::read_to_string(dir.join("dashboard.log.jsonl")).unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn preview_confirmation_rollback_and_cancellation_land_in_order() {
        // Council 64 conditions 1+2: the confirmation line is written
        // from the Confirmed outcome verify returned (never from the
        // bare preview), and the rollback line closes the sequence.
        let dir = test_dir();
        let p = preview();
        record_preview(&dir, &p, "supervisor", NOW).unwrap();
        let shown = RollbackConfirmation::from_preview(&p).unwrap();
        let outcome = verify(&p, &shown);
        assert!(matches!(outcome, ConfirmationOutcome::Confirmed { .. }));
        record_confirmation(&dir, &p, &outcome, "supervisor", NOW + 60).unwrap();
        record_rollback(&dir, &p, "2026-11-29.1", "supervisor", NOW + 120).unwrap();
        // A tampered screen 2 cancels; the recorded line names it.
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        let outcome = verify(&p, &shown);
        let ConfirmationOutcome::Cancelled { mismatches } = outcome else {
            panic!("expected a cancellation, got {outcome:?}");
        };
        record_cancellation(&dir, &p, &mismatches, "supervisor", NOW + 180).unwrap();
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["event"], "definitions.rollback_previewed");
        assert_eq!(lines[0]["requested_by"], "supervisor");
        assert_eq!(lines[0]["files_to_rescan"], 1);
        assert_eq!(lines[1]["event"], "definitions.rollback_confirmed");
        assert_eq!(lines[1]["receipt_short"], p.receipt_short().unwrap());
        assert_eq!(lines[2]["event"], "definitions.rollback");
        assert_eq!(lines[2]["from_version"], "2026-11-29.1");
        assert_eq!(lines[2]["to_version"], "2026-11-28.1");
        assert_eq!(lines[2]["target_package_hash"], "bb".repeat(32));
        assert_eq!(lines[3]["event"], "definitions.rollback_cancelled");
        assert_eq!(lines[3]["mismatches"][0], "target package hash");
        assert_eq!(lines[3]["ts"], NOW + 180);
    }

    #[test]
    fn cancelled_outcome_refuses_to_record_a_confirmation() {
        // Council 64 condition 1: passing a Cancelled outcome must
        // refuse the write and leave no line behind.
        let dir = test_dir();
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        let outcome = verify(&p, &shown);
        assert!(matches!(outcome, ConfirmationOutcome::Cancelled { .. }));
        assert!(record_confirmation(&dir, &p, &outcome, "supervisor", NOW).is_err());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn unavailable_preview_records_nothing() {
        let dir = test_dir();
        let p = RollbackPreview::build(RollbackPreviewInputs {
            target: None,
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &[],
            isolated_files: &[],
            target_known_bad: &[],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        });
        let outcome = ConfirmationOutcome::Unavailable {
            reason: "no preview",
        };
        assert!(record_preview(&dir, &p, "supervisor", NOW).is_err());
        assert!(record_confirmation(&dir, &p, &outcome, "supervisor", NOW).is_err());
        assert!(record_cancellation(&dir, &p, &["target version"], "supervisor", NOW).is_err());
        assert!(record_rollback(&dir, &p, "2026-11-29.1", "supervisor", NOW).is_err());
        assert!(record_failure(
            &dir,
            &p,
            "x",
            "swap_current",
            "2026-11-29.1",
            "supervisor",
            NOW
        )
        .is_err());
        // The refusal is the exception (§20): with no preview there is
        // no target to name, but the refusal is still recorded — never
        // silent — as a line with the reason and no identity fields.
        record_refusal(&dir, &p, "no_preview", "supervisor", NOW).unwrap();
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_refused");
        assert_eq!(lines[0]["reason"], "no_preview");
        assert!(lines[0].get("target_version").is_none());
        assert!(lines[0].get("target_package_hash").is_none());
    }

    #[test]
    fn refusal_and_failure_lines_land_with_reason_and_step() {
        // Cycle 128 (§20): a refusal names its gate; a failure names
        // its step — both close nothing silently.
        let dir = test_dir();
        let p = preview();
        record_refusal(&dir, &p, "signature_not_verified", "supervisor", NOW).unwrap();
        record_failure(
            &dir,
            &p,
            "rename failed",
            "swap_current",
            "2026-11-29.1",
            "supervisor",
            NOW + 60,
        )
        .unwrap();
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "definitions.rollback_refused");
        assert_eq!(lines[0]["reason"], "signature_not_verified");
        assert_eq!(lines[1]["event"], "definitions.rollback_failed");
        assert_eq!(lines[1]["reason"], "rename failed");
        assert_eq!(lines[1]["step"], "swap_current");
        assert_eq!(lines[1]["from_version"], "2026-11-29.1");
        assert_eq!(lines[1]["to_version"], "2026-11-28.1");
    }
}
