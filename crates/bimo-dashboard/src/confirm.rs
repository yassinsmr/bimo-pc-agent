//! Rollback final confirmation — screen 2 of the two-confirmation
//! rollback path (cycle 126).
//!
//! Spec: dashboard spec §12.1 (screen 2 re-displays the same three
//! values — version + hash + age — plus one confirm button; any value
//! differing between the two screens cancels the rollback and the
//! cancellation is recorded) + §12.5 (the rollback command itself is
//! supervisor-only; the dashboard shows state, never executes).
//!
//! Rules enforced here, by construction:
//! - Screen 2 recomputes the confirmation receipt from the values it
//!   shows, through the same `receipt_for` as screen 1 (council 56
//!   idea (c)): the receipt is the fingerprint that binds the
//!   execution to the verified values (carried in the confirmed event),
//!   not a ninth comparison — it is a deterministic function of
//!   exactly the eight compared fields, so a receipt drift with no
//!   field named is impossible by construction (council 64
//!   condition 3).
//! - An unavailable preview cannot be confirmed: `verify` returns
//!   `Unavailable`, never a silent confirm and never a "cancel" of a
//!   rollback that was never previewed.
//! - A cancellation names every mismatching field: the audit line
//!   carries the field names, so the supervisor can tell a tampered
//!   hash from a clock drift at a glance.
//! - A confirmation is only recordable from a `Confirmed` outcome:
//!   `confirmed_event` takes the outcome `verify` returned, never a
//!   bare preview, so no caller can write a confirmation line for a
//!   rollback that was never verified (council 64 condition 1).
//! - Verification is about identity of the displayed values only.
//!   Policy gates — unverified signature, not-the-previous package,
//!   stale target, no-op target — are displayed as warnings (the same
//!   rows as screen 1) and enforced by the supervisor at execution
//!   (§12.1 acceptance); screen 2 never invents a policy refusal.
//! - Screen 2 uses screen 1's preview object, never a rebuilt one
//!   (council 64 idea (ج) — the preview-freeze contract): the age is
//!   compared to the second, so a preview rebuilt one second later
//!   would cancel a lawful rollback.
//! - The word "safe" never appears in any value this module produces.
//!
//! The supervisor writes the audit lines (`definitions.rollback_
//! previewed` / `confirmed` / `cancelled`) to `dashboard.log.jsonl`
//! through `crate::events` — the builders here are pure strings, the
//! write is the supervisor's act, and it happens once per event, never
//! on every redraw.

use crate::display::{format_age_secs, Row};
use crate::rollback::{receipt_for, RollbackPreview, TargetSignature};

/// The values screen 2 shows, captured exactly as displayed. Built
/// from a preview by `from_preview` — the honest path — or from values
/// read back off the screen, so a test can tamper with one field and
/// prove the cancellation names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackConfirmation {
    /// Target package version, as shown on screen 2.
    pub target_version: String,
    /// Target package hash, as shown on screen 2.
    pub target_package_hash: String,
    /// Target age in seconds since `fetched_at`, as shown (`None` =
    /// "unknown" — a negative age, §12.4).
    pub target_age_secs: Option<i64>,
    /// Files to re-scan, as shown.
    pub files_to_rescan: usize,
    /// Verdicts that would change, as shown.
    pub verdicts_would_change: usize,
    /// Stale-target flag, as shown.
    pub target_stale: bool,
    /// No-op-target flag, as shown.
    pub target_is_current: bool,
    /// Target signature state, as shown.
    pub target_signature: TargetSignature,
}

impl RollbackConfirmation {
    /// Build from a preview — screen 2 shows what screen 1 computed.
    /// Returns `None` when the preview is unavailable: there is
    /// nothing to confirm.
    pub fn from_preview(p: &RollbackPreview) -> Option<Self> {
        if !p.available {
            return None;
        }
        Some(RollbackConfirmation {
            target_version: p.target_version.clone().unwrap_or_default(),
            target_package_hash: p.target_package_hash.clone().unwrap_or_default(),
            target_age_secs: p.target_age_secs,
            files_to_rescan: p.files_to_rescan,
            verdicts_would_change: p.verdicts_would_change,
            target_stale: p.target_stale,
            target_is_current: p.target_is_current,
            target_signature: p.target_signature,
        })
    }

    /// Recompute the receipt over the values this screen shows — the
    /// same function, same order, as screen 1's `receipt()`.
    pub fn receipt(&self) -> String {
        receipt_for(
            &self.target_version,
            &self.target_package_hash,
            self.target_age_secs,
            self.files_to_rescan,
            self.verdicts_would_change,
            self.target_stale,
            self.target_is_current,
            self.target_signature,
        )
    }

    /// First 12 hex chars of `receipt()` — the human-facing
    /// fingerprint, same face as screen 1's.
    pub fn receipt_short(&self) -> String {
        self.receipt().chars().take(12).collect()
    }
}

/// Outcome of comparing screen 2 against screen 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationOutcome {
    /// Every displayed value matches; carries the shared receipt
    /// fingerprint the supervisor binds the execution to.
    Confirmed { receipt_short: String },
    /// One or more displayed values differ; the rollback is cancelled
    /// and the field names are the diagnosis.
    Cancelled { mismatches: Vec<&'static str> },
    /// No preview exists to confirm — not a cancellation, a refusal to
    /// consider the rollback at all.
    Unavailable { reason: &'static str },
}

/// Compare screen 2's shown values against screen 1's preview.
/// Field-by-field; the receipt is NOT a ninth mismatch entry — it is
/// a deterministic function of exactly these eight fields, so a
/// receipt drift with no field named is impossible by construction
/// (council 64 condition 3: the phantom `"receipt"` entry is gone).
pub fn verify(preview: &RollbackPreview, shown: &RollbackConfirmation) -> ConfirmationOutcome {
    if !preview.available {
        return ConfirmationOutcome::Unavailable {
            reason: "no preview",
        };
    }
    let mut mismatches: Vec<&'static str> = Vec::new();
    if shown.target_version != preview.target_version.clone().unwrap_or_default() {
        mismatches.push("target version");
    }
    if shown.target_package_hash != preview.target_package_hash.clone().unwrap_or_default() {
        mismatches.push("target package hash");
    }
    if shown.target_age_secs != preview.target_age_secs {
        mismatches.push("target age");
    }
    if shown.files_to_rescan != preview.files_to_rescan {
        mismatches.push("files to re-scan");
    }
    if shown.verdicts_would_change != preview.verdicts_would_change {
        mismatches.push("verdicts that would change");
    }
    if shown.target_stale != preview.target_stale {
        mismatches.push("target stale");
    }
    if shown.target_is_current != preview.target_is_current {
        mismatches.push("target is current");
    }
    if shown.target_signature != preview.target_signature {
        mismatches.push("target signature");
    }
    if mismatches.is_empty() {
        ConfirmationOutcome::Confirmed {
            receipt_short: preview.receipt_short().unwrap_or_default(),
        }
    } else {
        ConfirmationOutcome::Cancelled { mismatches }
    }
}

/// Audit line for the `definitions.rollback_confirmed` event: screen 2
/// confirmed the preview, with the receipt binding the execution to
/// the verified values. Takes the `Confirmed` outcome `verify`
/// returned — never a bare preview — so no caller can write a
/// confirmation line for a rollback that was never verified (council
/// 64 condition 1). Pure string builder — the supervisor writes it
/// when screen 2 is confirmed. Returns `None` when the preview is
/// unavailable or the outcome is not `Confirmed`.
/// Built with `serde_json`, never raw `format!` (council 64
/// condition 4): a `requested_by` or version carrying `"` or `\` must
/// still parse as valid JSON.
pub fn confirmed_event(
    preview: &RollbackPreview,
    outcome: &ConfirmationOutcome,
    requested_by: &str,
    ts: i64,
) -> Option<String> {
    if !preview.available {
        return None;
    }
    let ConfirmationOutcome::Confirmed { receipt_short } = outcome else {
        return None;
    };
    Some(
        serde_json::json!({
            "event": "definitions.rollback_confirmed",
            "requested_by": requested_by,
            "ts": ts,
            "target_version": preview.target_version.clone().unwrap_or_default(),
            "target_package_hash": preview.target_package_hash.clone().unwrap_or_default(),
            "receipt_short": receipt_short,
        })
        .to_string(),
    )
}

/// Audit line for the `definitions.rollback_cancelled` event (§12.1):
/// screen 2 found a value drift and cancelled the rollback. The
/// mismatching field names ride in the line. Pure string builder —
/// the supervisor writes it when screen 2 cancels. Returns `None`
/// when unavailable. Built with `serde_json` (council 64 condition 4).
pub fn cancelled_event(
    preview: &RollbackPreview,
    mismatches: &[&str],
    requested_by: &str,
    ts: i64,
) -> Option<String> {
    if !preview.available {
        return None;
    }
    Some(
        serde_json::json!({
            "event": "definitions.rollback_cancelled",
            "requested_by": requested_by,
            "ts": ts,
            "target_version": preview.target_version.clone().unwrap_or_default(),
            "target_package_hash": preview.target_package_hash.clone().unwrap_or_default(),
            "mismatches": mismatches,
        })
        .to_string(),
    )
}

/// Audit line for the `definitions.rollback` event (§12.5): the
/// supervisor executed the rollback — who asked, when, from which
/// version to which, and the target package hash (council 64
/// condition 2 — this writer was missing entirely). Pure string
/// builder — the supervisor writes it when the atomic swap succeeds.
/// Returns `None` when unavailable. Built with `serde_json` (council
/// 64 condition 4).
pub fn rollback_event(
    preview: &RollbackPreview,
    from_version: &str,
    requested_by: &str,
    ts: i64,
) -> Option<String> {
    if !preview.available {
        return None;
    }
    Some(
        serde_json::json!({
            "event": "definitions.rollback",
            "requested_by": requested_by,
            "ts": ts,
            "from_version": from_version,
            "to_version": preview.target_version.clone().unwrap_or_default(),
            "target_package_hash": preview.target_package_hash.clone().unwrap_or_default(),
        })
        .to_string(),
    )
}

/// Audit line for the `definitions.rollback_refused` event (§20): the
/// supervisor refused a rollback before any write — the named reason
/// is the diagnosis (policy gate, identity drift, or a pending
/// re-check). A refusal is a standalone record in the replay checker:
/// it opens no session and closes none. Pure string builder — the
/// supervisor writes it when a gate refuses. Returns `None` when
/// unavailable. Built with `serde_json` (council 64 condition 4).
pub fn refused_event(
    preview: &RollbackPreview,
    reason: &str,
    requested_by: &str,
    ts: i64,
) -> Option<String> {
    if !preview.available {
        return None;
    }
    Some(
        serde_json::json!({
            "event": "definitions.rollback_refused",
            "requested_by": requested_by,
            "ts": ts,
            "reason": reason,
            "target_version": preview.target_version.clone().unwrap_or_default(),
            "target_package_hash": preview.target_package_hash.clone().unwrap_or_default(),
        })
        .to_string(),
    )
}

/// Audit line for a refusal when no preview exists at all (§20):
/// the reason is the whole diagnosis — there is no target to name.
/// The replay checker treats a refused line as standalone (§19), so
/// the missing identity fields are never a violation. Built with
/// `serde_json` (council 64 condition 4).
pub fn refused_event_unavailable(reason: &str, requested_by: &str, ts: i64) -> String {
    serde_json::json!({
        "event": "definitions.rollback_refused",
        "requested_by": requested_by,
        "ts": ts,
        "reason": reason,
    })
    .to_string()
}

/// Audit line for the `definitions.rollback_failed` event (§20): the
/// supervisor tried the atomic swap and it failed — the current
/// package stays active, the step names where it stopped. Like
/// `rollback`, a failure closes the confirmed session in the replay
/// checker: a confirmed rollback that failed is a closed session, not
/// an open one. Pure string builder — the supervisor writes it when a
/// swap step fails. Returns `None` when unavailable. Built with
/// `serde_json` (council 64 condition 4).
pub fn failed_event(
    preview: &RollbackPreview,
    reason: &str,
    step: &str,
    from_version: &str,
    requested_by: &str,
    ts: i64,
) -> Option<String> {
    if !preview.available {
        return None;
    }
    Some(
        serde_json::json!({
            "event": "definitions.rollback_failed",
            "requested_by": requested_by,
            "ts": ts,
            "reason": reason,
            "step": step,
            "from_version": from_version,
            "to_version": preview.target_version.clone().unwrap_or_default(),
            "target_package_hash": preview.target_package_hash.clone().unwrap_or_default(),
        })
        .to_string(),
    )
}

/// Render screen 2 as rows (section `rollback-confirm`): the same
/// three identity values screen 1 showed, the counts, the receipt
/// fingerprint as recomputed from what screen 2 shows, the outcome,
/// and the same warnings as screen 1. When the preview is
/// unavailable, every value renders "unknown" and the outcome says
/// so — never a silent absence (§12.4).
pub fn render_confirmation_rows(
    preview: &RollbackPreview,
    shown: &RollbackConfirmation,
    outcome: &ConfirmationOutcome,
) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    if !preview.available {
        for label in [
            "target",
            "target package hash",
            "target age",
            "files to re-scan",
            "verdicts that would change",
            "confirmation receipt",
            "outcome",
            "warning",
        ] {
            rows.push(Row {
                section: "rollback-confirm",
                label,
                value: "unknown (no target manifest)".to_string(),
            });
        }
        return rows;
    }
    rows.push(Row {
        section: "rollback-confirm",
        label: "target",
        value: shown.target_version.clone(),
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "target package hash",
        value: shown.target_package_hash.clone(),
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "target age",
        value: match shown.target_age_secs {
            Some(a) => format_age_secs(a),
            None => "unknown".to_string(),
        },
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "files to re-scan",
        value: shown.files_to_rescan.to_string(),
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "verdicts that would change",
        value: shown.verdicts_would_change.to_string(),
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "confirmation receipt",
        value: shown.receipt_short(),
    });
    rows.push(Row {
        section: "rollback-confirm",
        label: "outcome",
        value: match outcome {
            ConfirmationOutcome::Confirmed { receipt_short } => {
                format!("confirmed (receipt {receipt_short})")
            }
            ConfirmationOutcome::Cancelled { mismatches } => {
                format!("cancelled — values differ: {}", mismatches.join("; "))
            }
            ConfirmationOutcome::Unavailable { reason } => {
                format!("unavailable ({reason})")
            }
        },
    });
    // Same warnings as screen 1 (§12.1): policy gates are displayed
    // here and enforced by the supervisor at execution, never silently
    // resolved by the confirmation screen.
    let mut warnings: Vec<&str> = Vec::new();
    if shown.target_is_current {
        warnings.push("target is the current package — nothing would change");
    }
    if shown.target_stale {
        warnings.push("target definitions are stale — rollback does not un-hold held files");
    }
    if shown.target_signature != TargetSignature::Verified {
        warnings.push("target signature not verified — rollback would be refused (§12.1)");
    }
    if preview.target_not_previous {
        warnings.push("target is not the stored previous package");
    }
    rows.push(Row {
        section: "rollback-confirm",
        label: "warning",
        value: if warnings.is_empty() {
            "none".to_string()
        } else {
            warnings.join("; ")
        },
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest as M;
    use crate::rollback::{HeldFile, RollbackPreviewInputs};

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

    fn held(path: &str, sha: &str, known_bad_now: bool) -> HeldFile {
        HeldFile {
            path: path.into(),
            sha256: sha.into(),
            known_bad_now,
        }
    }

    fn preview() -> RollbackPreview {
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", true), held("b.exe", "bb", false)];
        RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&t),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["bb"],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        })
    }

    #[test]
    fn identical_screens_confirm_with_the_same_receipt() {
        let p = preview();
        let shown = RollbackConfirmation::from_preview(&p).unwrap();
        // Screen 2 recomputes the receipt from what it shows: same
        // values, same receipt as screen 1 (shared receipt_for).
        assert_eq!(shown.receipt(), p.receipt().unwrap());
        assert_eq!(shown.receipt_short(), p.receipt_short().unwrap());
        assert_eq!(
            verify(&p, &shown),
            ConfirmationOutcome::Confirmed {
                receipt_short: p.receipt_short().unwrap()
            }
        );
    }

    #[test]
    fn tampered_hash_cancels_and_names_the_field() {
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        assert_eq!(
            verify(&p, &shown),
            ConfirmationOutcome::Cancelled {
                mismatches: vec!["target package hash"]
            }
        );
        // The audit line names the drift for the supervisor.
        let line = cancelled_event(&p, &["target package hash"], "supervisor", NOW).unwrap();
        assert!(
            line.contains("\"event\":\"definitions.rollback_cancelled\""),
            "{line}"
        );
        assert!(
            line.contains("\"mismatches\":[\"target package hash\"]"),
            "{line}"
        );
        assert!(line.contains("\"requested_by\":\"supervisor\""), "{line}");
    }

    #[test]
    fn tampered_age_cancels_and_names_the_field() {
        // A clock drift between the two screens: the age moved, the
        // identity triple did not — still a cancel (§12.1: ANY value).
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_age_secs = Some(7 * 3600);
        assert_eq!(
            verify(&p, &shown),
            ConfirmationOutcome::Cancelled {
                mismatches: vec!["target age"]
            }
        );
    }

    #[test]
    fn multiple_drifts_are_all_named() {
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_version = "2026-11-27.9".into();
        shown.files_to_rescan = 99;
        assert_eq!(
            verify(&p, &shown),
            ConfirmationOutcome::Cancelled {
                mismatches: vec!["target version", "files to re-scan"]
            }
        );
    }

    #[test]
    fn unavailable_preview_cannot_be_confirmed() {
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
        assert_eq!(RollbackConfirmation::from_preview(&p), None);
        // A confirmation struct built by hand still cannot confirm a
        // preview that never existed — this is a refusal, not a cancel.
        let shown = RollbackConfirmation {
            target_version: "2026-11-28.1".into(),
            target_package_hash: "bb".repeat(32),
            target_age_secs: Some(6 * 3600),
            files_to_rescan: 0,
            verdicts_would_change: 0,
            target_stale: false,
            target_is_current: false,
            target_signature: TargetSignature::Unknown,
        };
        assert_eq!(
            verify(&p, &shown),
            ConfirmationOutcome::Unavailable {
                reason: "no preview"
            }
        );
        // A confirmation line needs a Confirmed outcome, not just a
        // preview — and there is no outcome to pass here at all.
        assert_eq!(
            confirmed_event(
                &p,
                &ConfirmationOutcome::Unavailable {
                    reason: "no preview"
                },
                "supervisor",
                NOW
            ),
            None
        );
        assert_eq!(
            cancelled_event(&p, &["target version"], "supervisor", NOW),
            None
        );
        assert_eq!(rollback_event(&p, "2026-11-29.1", "supervisor", NOW), None);
    }

    #[test]
    fn confirmed_event_carries_receipt_and_identity() {
        let p = preview();
        let shown = RollbackConfirmation::from_preview(&p).unwrap();
        let outcome = verify(&p, &shown);
        let line = confirmed_event(&p, &outcome, "supervisor", NOW).unwrap();
        assert!(
            line.contains("\"event\":\"definitions.rollback_confirmed\""),
            "{line}"
        );
        assert!(
            line.contains("\"target_version\":\"2026-11-28.1\""),
            "{line}"
        );
        assert!(
            line.contains(&format!(
                "\"receipt_short\":\"{}\"",
                p.receipt_short().unwrap()
            )),
            "{line}"
        );
    }

    #[test]
    fn confirmed_event_refuses_a_cancelled_outcome() {
        // Council 64 condition 1: a confirmation line is only
        // recordable from a Confirmed outcome — a Cancelled outcome
        // must refuse, even with a perfectly good preview behind it.
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        let outcome = verify(&p, &shown);
        assert!(matches!(outcome, ConfirmationOutcome::Cancelled { .. }));
        assert_eq!(confirmed_event(&p, &outcome, "supervisor", NOW), None);
    }

    #[test]
    fn event_builders_escape_quotes_and_backslashes() {
        // Council 64 condition 4: a requested_by or version carrying
        // `"` or `\` must still produce a line that parses as JSON
        // with the value intact — never a corrupt JSONL line.
        let p = preview();
        let shown = RollbackConfirmation::from_preview(&p).unwrap();
        let outcome = verify(&p, &shown);
        let weird = "supervisor \"x\" \\ y";
        let line = confirmed_event(&p, &outcome, weird, NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["requested_by"], weird);
        assert_eq!(v["event"], "definitions.rollback_confirmed");
        let line = cancelled_event(&p, &["target version"], weird, NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["requested_by"], weird);
        assert_eq!(v["mismatches"][0], "target version");
    }

    #[test]
    fn rollback_event_carries_from_to_and_hash() {
        // Council 64 condition 2: the execution event (§12.5).
        let p = preview();
        let line = rollback_event(&p, "2026-11-29.1", "supervisor", NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "definitions.rollback");
        assert_eq!(v["from_version"], "2026-11-29.1");
        assert_eq!(v["to_version"], "2026-11-28.1");
        assert_eq!(v["target_package_hash"], "bb".repeat(32));
        assert_eq!(v["requested_by"], "supervisor");
        assert_eq!(v["ts"], NOW);
    }

    #[test]
    fn refused_event_names_the_gate_reason() {
        // Cycle 128 (§20): every refusal is recorded with its reason.
        let p = preview();
        let line = refused_event(&p, "signature_not_verified", "supervisor", NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "definitions.rollback_refused");
        assert_eq!(v["reason"], "signature_not_verified");
        assert_eq!(v["target_version"], "2026-11-28.1");
        assert_eq!(v["target_package_hash"], "bb".repeat(32));
        assert_eq!(v["requested_by"], "supervisor");
        assert_eq!(v["ts"], NOW);
    }

    #[test]
    fn refused_event_without_preview_carries_no_target_fields() {
        // Cycle 128 (§20): with no preview there is no target to
        // name — the reason alone is the diagnosis, and the replay
        // checker treats a refused line as standalone.
        let line = refused_event_unavailable("no_preview", "supervisor", NOW);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "definitions.rollback_refused");
        assert_eq!(v["reason"], "no_preview");
        assert!(v.get("target_version").is_none());
        assert!(v.get("target_package_hash").is_none());
    }

    #[test]
    fn failed_event_names_reason_step_and_from_version() {
        // Cycle 128 (§20): a failed swap records where it stopped and
        // keeps the current package active.
        let p = preview();
        let line = failed_event(
            &p,
            "rename failed",
            "swap_current",
            "2026-11-29.1",
            "supervisor",
            NOW,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "definitions.rollback_failed");
        assert_eq!(v["reason"], "rename failed");
        assert_eq!(v["step"], "swap_current");
        assert_eq!(v["from_version"], "2026-11-29.1");
        assert_eq!(v["to_version"], "2026-11-28.1");
        assert_eq!(v["target_package_hash"], "bb".repeat(32));
    }

    #[test]
    fn refused_and_failed_events_escape_weird_requesters() {
        // Same class as council 64 condition 4: a requested_by
        // carrying quotes must still parse as valid JSON.
        let p = preview();
        let weird = "sup\"er\\visor";
        let line = refused_event(&p, "not_previous", weird, NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["requested_by"], weird);
        let line = failed_event(&p, "x", "swap_current", "2026-11-29.1", weird, NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["requested_by"], weird);
    }

    #[test]
    fn two_previews_a_second_apart_do_not_verify() {
        // Council 64 idea (ج) — the preview-freeze contract: the age
        // is compared to the second, so a preview rebuilt one second
        // later cancels a lawful rollback. Screen 2 must use screen
        // 1's preview object, never a rebuilt one.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", true)];
        let p1 = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&t),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["aa"],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        });
        let p2 = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&t),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["aa"],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW + 1,
        });
        let shown = RollbackConfirmation::from_preview(&p2).unwrap();
        assert_eq!(
            verify(&p1, &shown),
            ConfirmationOutcome::Cancelled {
                mismatches: vec!["target age"]
            }
        );
    }

    #[test]
    fn render_shows_the_same_three_values_and_the_outcome() {
        let p = preview();
        let shown = RollbackConfirmation::from_preview(&p).unwrap();
        let outcome = verify(&p, &shown);
        let rows = render_confirmation_rows(&p, &shown, &outcome);
        let get = |label: &str| {
            rows.iter()
                .find(|r| r.label == label)
                .map(|r| r.value.clone())
                .unwrap_or_default()
        };
        assert_eq!(get("target"), "2026-11-28.1");
        assert_eq!(get("target package hash"), "bb".repeat(32));
        assert_eq!(get("target age"), "6h 0m");
        assert_eq!(get("confirmation receipt"), p.receipt_short().unwrap());
        assert!(
            get("outcome").starts_with("confirmed"),
            "{}",
            get("outcome")
        );
        // Unverified signature rides as a warning, never hidden.
        assert!(
            get("warning").contains("not verified"),
            "{}",
            get("warning")
        );
        // Every row is in the confirm section.
        assert!(rows.iter().all(|r| r.section == "rollback-confirm"));
    }

    #[test]
    fn render_of_a_cancelled_screen_shows_the_drift() {
        let p = preview();
        let mut shown = RollbackConfirmation::from_preview(&p).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        let outcome = verify(&p, &shown);
        let rows = render_confirmation_rows(&p, &shown, &outcome);
        let outcome_row = rows.iter().find(|r| r.label == "outcome").unwrap();
        assert!(
            outcome_row.value.contains("cancelled"),
            "{}",
            outcome_row.value
        );
        assert!(
            outcome_row.value.contains("target package hash"),
            "{}",
            outcome_row.value
        );
        // The tampered hash is what screen 2 showed — the render does
        // not silently substitute screen 1's value.
        let hash_row = rows
            .iter()
            .find(|r| r.label == "target package hash")
            .unwrap();
        assert_eq!(hash_row.value, "dd".repeat(32));
    }

    #[test]
    fn render_of_unavailable_preview_is_unknown_not_empty() {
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
        let shown = RollbackConfirmation {
            target_version: String::new(),
            target_package_hash: String::new(),
            target_age_secs: None,
            files_to_rescan: 0,
            verdicts_would_change: 0,
            target_stale: false,
            target_is_current: false,
            target_signature: TargetSignature::Unknown,
        };
        let outcome = verify(&p, &shown);
        let rows = render_confirmation_rows(&p, &shown, &outcome);
        assert!(
            rows.iter().all(|r| r.value.starts_with("unknown")),
            "{rows:?}"
        );
    }
}
