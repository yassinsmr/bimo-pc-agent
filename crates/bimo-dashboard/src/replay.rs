//! Rollback-log replay validator — offline audit of
//! `dashboard.log.jsonl` (cycle 127, council 64 idea (a)).
//!
//! Spec: dashboard design §12.1 (event vocabulary) + §19 (this
//! validator's rules). Pure computation over log text: no I/O except
//! the `validate_rollback_log_file` convenience wrapper, no writes,
//! no execution. The consumer is BIMO on arrival day and in the
//! periodic regression check.
//!
//! Rules enforced here, by construction:
//! - The vocabulary is exactly the six spec-named events
//!   (`definitions.rollback_previewed` / `confirmed` / `cancelled` /
//!   `rollback` / `rollback_refused` / `rollback_failed`). Any other
//!   event name is a violation, never silently ignored.
//! - One rollback session at a time: previewed -> confirmed ->
//!   rollback (or rollback_failed); previewed -> cancelled. A
//!   `rollback_refused` line is a standalone record of a rejected
//!   attempt: it neither opens nor closes a session and is never a
//!   violation.
//! - An execution (`rollback` or `rollback_failed`) needs a confirmed
//!   session behind it; a confirmation needs a preview behind it; a
//!   cancellation needs a preview behind it. A confirmed session left
//!   open at end of log — or superseded by a new preview before any
//!   execution — is a confirmation without execution.
//! - Identity is checked, not assumed — and fail-closed (council 65
//!   condition 2): the confirmed and executed lines must carry the
//!   same `target_version` and `target_package_hash` as the preview
//!   that opened the session, and a missing identity field on either
//!   side is a violation, never a silently skipped comparison.
//! - Every report states its limits (`receipt unchecked; ts
//!   unchecked`): a `pass` never means the receipt or the clock was
//!   verified (council 65, general improvement).
//! - A line that is not JSON, or has no string `event` field, is a
//!   named violation — a corrupt line can never pass as "no event".
//! - Notes are not violations: a preview with no decision by end of
//!   log (screen 1 viewed, operator walked away) and a new preview
//!   superseding an open unconfirmed preview are legitimate, and are
//!   reported as notes.
//! - Honest gap (spec §19): the preview line carries no
//!   `receipt_short`, so the receipt cannot be cross-checked from
//!   the log — identity (version + hash) is what the log can prove.
//!   Widening the preview writer is a writer change, not a reader
//!   change, and is left as an open question for the council.
//! - `ts` is never checked: the clock may run backwards (the
//!   watermark covers that); order in the file is the only order.

use std::fs;
use std::io;
use std::path::Path;

/// The six spec-named rollback-path event names (§12.1). Nothing else
/// is recognised in this log.
pub const ROLLBACK_EVENT_VOCABULARY: [&str; 6] = [
    "definitions.rollback_previewed",
    "definitions.rollback_confirmed",
    "definitions.rollback_cancelled",
    "definitions.rollback",
    "definitions.rollback_refused",
    "definitions.rollback_failed",
];

/// Verdict of a replay: clean, clean with notes, or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// No violations and no notes.
    Pass,
    /// No violations, but at least one note (unresolved preview,
    /// superseded preview).
    PassWithNotes,
    /// At least one violation.
    Fail,
}

/// A finding is either a violation (fails the replay) or a note
/// (reported, does not fail it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSeverity {
    Violation,
    Note,
}

/// The kind of a finding — each kind names the broken rule, so the
/// report is a diagnosis, not a bare "bad log".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    /// A line that is not JSON.
    UnparseableLine,
    /// A JSON line with no string `event` field.
    MissingEventField,
    /// An event name outside the six-name vocabulary.
    UnknownEvent { name: String },
    /// `definitions.rollback` with no confirmed session behind it.
    ExecutionWithoutConfirmation,
    /// `definitions.rollback_failed` with no confirmed session.
    FailedExecutionWithoutConfirmation,
    /// `definitions.rollback_confirmed` with no preview behind it.
    ConfirmationWithoutPreview,
    /// `definitions.rollback_cancelled` with no preview behind it.
    CancellationWithoutPreview,
    /// A confirmed session with no execution by end of log, or
    /// superseded by a new preview before any execution.
    ConfirmationWithoutExecution,
    /// A second confirmation while the session is already confirmed.
    DuplicateConfirmation,
    /// A cancellation after the session was already confirmed.
    CancellationAfterConfirmation,
    /// The confirmed/executed line disagrees with the preview on the
    /// named identity field.
    IdentityMismatch { field: &'static str },
    /// An identity field is missing where the check needs it — the
    /// confirmed/executed line, or the preview it confirms, does not
    /// carry it. Fail-closed (council 65 condition 2): a missing
    /// field is a violation, never a silently skipped comparison.
    IdentityMissing { field: &'static str },
    /// A preview left with no decision by end of log (note only).
    UnresolvedPreview,
    /// A new preview superseding an open unconfirmed preview (note).
    PreviewSuperseded,
}

/// One finding: where it is, how bad it is, what broke, and the detail
/// a human needs to investigate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayFinding {
    /// 1-based line number in the log.
    pub line_no: usize,
    pub severity: FindingSeverity,
    pub kind: FindingKind,
    /// Human-readable detail (names, values, line numbers).
    pub detail: String,
}

/// The full replay report: verdict, findings, and counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub verdict: ReplayVerdict,
    pub findings: Vec<ReplayFinding>,
    /// Event lines examined (blank lines skipped, not counted).
    pub events_checked: usize,
    /// Sessions closed by a terminal event (cancelled / rollback /
    /// rollback_failed).
    pub sessions_closed: usize,
}

impl ReplayReport {
    /// Render the report as text lines: verdict first, then one line
    /// per finding. The binary prints exactly this.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "verdict: {}\n",
            match self.verdict {
                ReplayVerdict::Pass => "pass",
                ReplayVerdict::PassWithNotes => "pass-with-notes",
                ReplayVerdict::Fail => "fail",
            }
        ));
        out.push_str(&format!(
            "events checked: {}\nsessions closed: {}\n",
            self.events_checked, self.sessions_closed
        ));
        // Limits, stated on every report (council 65, general
        // improvement): a `pass` here never means the receipt or the
        // clock was verified — the log cannot prove either (§19).
        out.push_str("limits: receipt unchecked; ts unchecked\n");
        for f in &self.findings {
            let severity = match f.severity {
                FindingSeverity::Violation => "violation",
                FindingSeverity::Note => "note",
            };
            out.push_str(&format!(
                "line {}: [{}] {:?} — {}\n",
                f.line_no, severity, f.kind, f.detail
            ));
        }
        out
    }
}

/// Identity a previewed session carries: the two fields the confirmed
/// and executed lines must repeat.
#[derive(Debug, Clone, Default)]
struct Session {
    target_version: Option<String>,
    target_package_hash: Option<String>,
    /// Line the preview was seen on (for supersede notes).
    preview_line: usize,
    /// True once the session was confirmed.
    confirmed: bool,
}

fn str_field(v: &serde_json::Value, field: &str) -> Option<String> {
    v.get(field).and_then(|x| x.as_str()).map(|s| s.to_string())
}

/// Replay a whole log's text. Blank lines are skipped (they are not
/// events); every other line must be a JSON object with a string
/// `event` field.
pub fn validate_rollback_log(text: &str) -> ReplayReport {
    let mut findings: Vec<ReplayFinding> = Vec::new();
    let mut events_checked = 0usize;
    let mut sessions_closed = 0usize;
    let mut session: Option<Session> = None;

    let violation =
        |findings: &mut Vec<ReplayFinding>, line_no: usize, kind: FindingKind, detail: String| {
            findings.push(ReplayFinding {
                line_no,
                severity: FindingSeverity::Violation,
                kind,
                detail,
            });
        };
    let note =
        |findings: &mut Vec<ReplayFinding>, line_no: usize, kind: FindingKind, detail: String| {
            findings.push(ReplayFinding {
                line_no,
                severity: FindingSeverity::Note,
                kind,
                detail,
            });
        };

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        if raw.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(_) => {
                violation(
                    &mut findings,
                    line_no,
                    FindingKind::UnparseableLine,
                    "line is not valid JSON".to_string(),
                );
                continue;
            }
        };
        let event = match value.get("event").and_then(|e| e.as_str()) {
            Some(e) => e.to_string(),
            None => {
                violation(
                    &mut findings,
                    line_no,
                    FindingKind::MissingEventField,
                    "JSON line has no string \"event\" field".to_string(),
                );
                continue;
            }
        };
        events_checked += 1;
        if !ROLLBACK_EVENT_VOCABULARY.contains(&event.as_str()) {
            violation(
                &mut findings,
                line_no,
                FindingKind::UnknownEvent { name: event },
                "event name is outside the six-name vocabulary (§12.1)".to_string(),
            );
            continue;
        }

        match event.as_str() {
            "definitions.rollback_previewed" => {
                if let Some(open) = session.take() {
                    if open.confirmed {
                        violation(
                            &mut findings,
                            line_no,
                            FindingKind::ConfirmationWithoutExecution,
                            format!(
                                "new preview superseded a confirmed session (previewed at line {}) with no execution",
                                open.preview_line
                            ),
                        );
                    } else {
                        note(
                            &mut findings,
                            line_no,
                            FindingKind::PreviewSuperseded,
                            format!(
                                "new preview superseded an open unconfirmed preview (line {})",
                                open.preview_line
                            ),
                        );
                    }
                }
                session = Some(Session {
                    target_version: str_field(&value, "target_version"),
                    target_package_hash: str_field(&value, "target_package_hash"),
                    preview_line: line_no,
                    confirmed: false,
                });
            }
            "definitions.rollback_confirmed" => match session.as_mut() {
                None => {
                    violation(
                        &mut findings,
                        line_no,
                        FindingKind::ConfirmationWithoutPreview,
                        "confirmation with no previewed session behind it".to_string(),
                    );
                }
                Some(s) => {
                    if s.confirmed {
                        violation(
                            &mut findings,
                            line_no,
                            FindingKind::DuplicateConfirmation,
                            "second confirmation while the session is already confirmed"
                                .to_string(),
                        );
                    } else {
                        check_identity(&mut findings, line_no, s, &value, "confirmed");
                        s.confirmed = true;
                    }
                }
            },
            "definitions.rollback_cancelled" => match session.take() {
                None => {
                    violation(
                        &mut findings,
                        line_no,
                        FindingKind::CancellationWithoutPreview,
                        "cancellation with no previewed session behind it".to_string(),
                    );
                }
                Some(s) => {
                    if s.confirmed {
                        violation(
                            &mut findings,
                            line_no,
                            FindingKind::CancellationAfterConfirmation,
                            "cancellation after the session was already confirmed — a confirmed rollback cannot be cancelled".to_string(),
                        );
                    } else {
                        sessions_closed += 1;
                    }
                }
            },
            "definitions.rollback" | "definitions.rollback_failed" => {
                let failed = event == "definitions.rollback_failed";
                match session.take() {
                    None => {
                        violation(
                            &mut findings,
                            line_no,
                            if failed {
                                FindingKind::FailedExecutionWithoutConfirmation
                            } else {
                                FindingKind::ExecutionWithoutConfirmation
                            },
                            "execution with no confirmed session behind it".to_string(),
                        );
                    }
                    Some(s) => {
                        if !s.confirmed {
                            violation(
                                &mut findings,
                                line_no,
                                if failed {
                                    FindingKind::FailedExecutionWithoutConfirmation
                                } else {
                                    FindingKind::ExecutionWithoutConfirmation
                                },
                                "execution with a preview but no confirmation".to_string(),
                            );
                        } else {
                            check_identity(
                                &mut findings,
                                line_no,
                                &s,
                                &value,
                                if failed {
                                    "failed execution"
                                } else {
                                    "execution"
                                },
                            );
                            sessions_closed += 1;
                        }
                    }
                }
            }
            // `definitions.rollback_refused`: a standalone record of a
            // rejected attempt — it neither opens nor closes a session
            // and is never a violation.
            "definitions.rollback_refused" => {}
            _ => unreachable!("vocabulary check above rejects anything else"),
        }
    }

    if let Some(open) = session {
        if open.confirmed {
            violation(
                &mut findings,
                open.preview_line,
                FindingKind::ConfirmationWithoutExecution,
                format!(
                    "session confirmed (previewed at line {}) with no execution by end of log",
                    open.preview_line
                ),
            );
        } else {
            note(
                &mut findings,
                open.preview_line,
                FindingKind::UnresolvedPreview,
                "preview with no confirmation, cancellation or execution by end of log".to_string(),
            );
        }
    }

    let verdict = if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Violation)
    {
        ReplayVerdict::Fail
    } else if findings.is_empty() {
        ReplayVerdict::Pass
    } else {
        ReplayVerdict::PassWithNotes
    };

    ReplayReport {
        verdict,
        findings,
        events_checked,
        sessions_closed,
    }
}

/// Compare the identity fields of a confirmed/executed line against
/// the preview that opened the session. Fail-closed (council 65
/// condition 2): a field missing on either side is a violation, never
/// a silently skipped comparison — a line that does not carry its
/// identity cannot be proven to be the rollback that was previewed.
fn check_identity(
    findings: &mut Vec<ReplayFinding>,
    line_no: usize,
    session: &Session,
    value: &serde_json::Value,
    role: &str,
) {
    let got_version = str_field(value, "target_version")
        // The execution line names its version `to_version` (§12.5
        // builder), the preview and confirmation lines `target_version`.
        .or_else(|| str_field(value, "to_version"));
    check_field(
        findings,
        line_no,
        &session.target_version,
        &got_version,
        "target_version",
        role,
        session.preview_line,
    );
    // The execution line names the target hash `target_package_hash`,
    // same as the preview and confirmation lines.
    let got_hash = str_field(value, "target_package_hash");
    check_field(
        findings,
        line_no,
        &session.target_package_hash,
        &got_hash,
        "target_package_hash",
        role,
        session.preview_line,
    );
}

/// One identity field, fail-closed: missing on the preview side or
/// on the confirmed/executed side is a violation; present on both
/// sides but different is a mismatch violation.
fn check_field(
    findings: &mut Vec<ReplayFinding>,
    line_no: usize,
    want: &Option<String>,
    got: &Option<String>,
    field: &'static str,
    role: &str,
    preview_line: usize,
) {
    match (want, got) {
        (Some(w), Some(g)) => {
            if w != g {
                findings.push(ReplayFinding {
                    line_no,
                    severity: FindingSeverity::Violation,
                    kind: FindingKind::IdentityMismatch { field },
                    detail: format!("{role} {field} {g} differs from previewed {w}"),
                });
            }
        }
        (None, _) => {
            findings.push(ReplayFinding {
                line_no,
                severity: FindingSeverity::Violation,
                kind: FindingKind::IdentityMissing { field },
                detail: format!(
                    "{role} cannot be identity-checked: previewed line {preview_line} carries no {field}"
                ),
            });
        }
        (Some(_), None) => {
            findings.push(ReplayFinding {
                line_no,
                severity: FindingSeverity::Violation,
                kind: FindingKind::IdentityMissing { field },
                detail: format!("{role} line carries no {field}"),
            });
        }
    }
}

/// Read a log file and replay it. A missing or unreadable file is an
/// I/O error — never a silent pass.
pub fn validate_rollback_log_file(path: &Path) -> io::Result<ReplayReport> {
    let text = fs::read_to_string(path)?;
    Ok(validate_rollback_log(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview_line() -> &'static str {
        "{\"event\":\"definitions.rollback_previewed\",\"requested_by\":\"supervisor\",\"ts\":1,\"target_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\",\"files_to_rescan\":2,\"verdicts_would_change\":1}"
    }

    fn confirmed_line() -> &'static str {
        "{\"event\":\"definitions.rollback_confirmed\",\"requested_by\":\"supervisor\",\"ts\":2,\"target_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\",\"receipt_short\":\"aabbccddeeff\"}"
    }

    fn cancelled_line() -> &'static str {
        "{\"event\":\"definitions.rollback_cancelled\",\"requested_by\":\"supervisor\",\"ts\":2,\"target_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\",\"mismatches\":[\"target age\"]}"
    }

    fn rollback_line() -> &'static str {
        "{\"event\":\"definitions.rollback\",\"requested_by\":\"supervisor\",\"ts\":3,\"from_version\":\"2026-11-29.1\",\"to_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\"}"
    }

    fn log(lines: &[&str]) -> String {
        lines.join("\n")
    }

    #[test]
    fn clean_full_session_passes() {
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line(), rollback_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert!(r.findings.is_empty());
        assert_eq!(r.events_checked, 3);
        assert_eq!(r.sessions_closed, 1);
    }

    #[test]
    fn clean_cancelled_session_passes() {
        let r = validate_rollback_log(&log(&[preview_line(), cancelled_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert_eq!(r.sessions_closed, 1);
    }

    #[test]
    fn empty_log_passes() {
        let r = validate_rollback_log("");
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert_eq!(r.events_checked, 0);
    }

    #[test]
    fn execution_without_any_session_fails() {
        let r = validate_rollback_log(&log(&[rollback_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ExecutionWithoutConfirmation
                && f.severity == FindingSeverity::Violation));
    }

    #[test]
    fn execution_after_preview_but_no_confirmation_fails() {
        let r = validate_rollback_log(&log(&[preview_line(), rollback_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ExecutionWithoutConfirmation && f.line_no == 2));
    }

    #[test]
    fn confirmation_without_preview_fails() {
        let r = validate_rollback_log(&log(&[confirmed_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ConfirmationWithoutPreview));
    }

    #[test]
    fn confirmation_without_execution_at_end_of_log_fails() {
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ConfirmationWithoutExecution));
    }

    #[test]
    fn new_preview_superseding_a_confirmed_session_fails_it() {
        let r = validate_rollback_log(&log(&[
            preview_line(),
            confirmed_line(),
            preview_line(),
            cancelled_line(),
        ]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| { f.kind == FindingKind::ConfirmationWithoutExecution && f.line_no == 3 }));
        // The second session itself closed cleanly by cancellation.
        assert_eq!(r.sessions_closed, 1);
    }

    #[test]
    fn cancellation_without_preview_fails() {
        let r = validate_rollback_log(&log(&[cancelled_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::CancellationWithoutPreview));
    }

    #[test]
    fn cancellation_after_confirmation_fails() {
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line(), cancelled_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::CancellationAfterConfirmation));
    }

    #[test]
    fn duplicate_confirmation_fails() {
        let r = validate_rollback_log(&log(&[
            preview_line(),
            confirmed_line(),
            confirmed_line(),
            rollback_line(),
        ]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::DuplicateConfirmation && f.line_no == 3));
    }

    #[test]
    fn identity_mismatch_on_confirmation_fails() {
        let tampered = "{\"event\":\"definitions.rollback_confirmed\",\"requested_by\":\"supervisor\",\"ts\":2,\"target_version\":\"2026-11-28.1\",\"target_package_hash\":\"dd\",\"receipt_short\":\"aabbccddeeff\"}";
        let r = validate_rollback_log(&log(&[preview_line(), tampered]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r.findings.iter().any(|f| f.kind
            == FindingKind::IdentityMismatch {
                field: "target_package_hash"
            }));
    }

    #[test]
    fn identity_mismatch_on_execution_fails() {
        let wrong_version = "{\"event\":\"definitions.rollback\",\"requested_by\":\"supervisor\",\"ts\":3,\"from_version\":\"2026-11-29.1\",\"to_version\":\"2026-11-27.9\",\"target_package_hash\":\"bb\"}";
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line(), wrong_version]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r.findings.iter().any(|f| f.kind
            == FindingKind::IdentityMismatch {
                field: "target_version"
            }));
    }

    #[test]
    fn unknown_event_name_fails() {
        let r = validate_rollback_log(&log(&[
            preview_line(),
            "{\"event\":\"definitions.rollback_approved\",\"ts\":2}",
        ]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| matches!(f.kind, FindingKind::UnknownEvent { .. }) && f.line_no == 2));
    }

    #[test]
    fn unparseable_line_and_missing_event_field_fail() {
        let r = validate_rollback_log(&log(&["not json at all", "{\"ts\":5}"]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::UnparseableLine && f.line_no == 1));
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::MissingEventField && f.line_no == 2));
    }

    #[test]
    fn failed_execution_without_confirmation_fails() {
        let failed = "{\"event\":\"definitions.rollback_failed\",\"requested_by\":\"supervisor\",\"ts\":3,\"from_version\":\"2026-11-29.1\",\"to_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\"}";
        let r = validate_rollback_log(&log(&[preview_line(), failed]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::FailedExecutionWithoutConfirmation));
    }

    #[test]
    fn failed_execution_after_confirmation_passes() {
        let failed = "{\"event\":\"definitions.rollback_failed\",\"requested_by\":\"supervisor\",\"ts\":3,\"from_version\":\"2026-11-29.1\",\"to_version\":\"2026-11-28.1\",\"target_package_hash\":\"bb\"}";
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line(), failed]));
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert_eq!(r.sessions_closed, 1);
    }

    #[test]
    fn refusal_standalone_is_never_a_violation() {
        let refused = "{\"event\":\"definitions.rollback_refused\",\"requested_by\":\"supervisor\",\"ts\":1,\"reason\":\"unsigned target\"}";
        let r = validate_rollback_log(&log(&[refused]));
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert_eq!(r.events_checked, 1);
        assert_eq!(r.sessions_closed, 0);
    }

    #[test]
    fn unresolved_preview_is_a_note_not_a_failure() {
        let r = validate_rollback_log(&log(&[preview_line()]));
        assert_eq!(r.verdict, ReplayVerdict::PassWithNotes);
        assert!(r.findings.iter().any(
            |f| f.kind == FindingKind::UnresolvedPreview && f.severity == FindingSeverity::Note
        ));
    }

    #[test]
    fn superseded_unconfirmed_preview_is_a_note() {
        let r = validate_rollback_log(&log(&[preview_line(), preview_line(), cancelled_line()]));
        assert_eq!(r.verdict, ReplayVerdict::PassWithNotes);
        assert!(r.findings.iter().any(
            |f| f.kind == FindingKind::PreviewSuperseded && f.severity == FindingSeverity::Note
        ));
        assert_eq!(r.sessions_closed, 1);
    }

    #[test]
    fn two_clean_sessions_pass() {
        let r = validate_rollback_log(&log(&[
            preview_line(),
            cancelled_line(),
            preview_line(),
            confirmed_line(),
            rollback_line(),
        ]));
        assert_eq!(r.verdict, ReplayVerdict::Pass);
        assert_eq!(r.sessions_closed, 2);
        assert_eq!(r.events_checked, 5);
    }

    #[test]
    fn missing_identity_field_on_confirmation_fails_closed() {
        // Council 65 condition 2: a confirmed line that does not
        // carry the hash cannot be proven to be the previewed
        // rollback — missing field is a violation, never a skip.
        let no_hash = "{\"event\":\"definitions.rollback_confirmed\",\"requested_by\":\"supervisor\",\"ts\":2,\"target_version\":\"2026-11-28.1\",\"receipt_short\":\"aabbccddeeff\"}";
        let r = validate_rollback_log(&log(&[preview_line(), no_hash]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r.findings.iter().any(|f| f.kind
            == FindingKind::IdentityMissing {
                field: "target_package_hash"
            }));
    }

    #[test]
    fn missing_identity_field_on_execution_fails_closed() {
        let no_version = "{\"event\":\"definitions.rollback\",\"requested_by\":\"supervisor\",\"ts\":3,\"from_version\":\"2026-11-29.1\",\"target_package_hash\":\"bb\"}";
        let r = validate_rollback_log(&log(&[preview_line(), confirmed_line(), no_version]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r.findings.iter().any(|f| f.kind
            == FindingKind::IdentityMissing {
                field: "target_version"
            }));
    }

    #[test]
    fn missing_identity_field_on_preview_fails_closed() {
        // The preview itself is the reference: a preview without a
        // hash leaves nothing to bind the confirmation to.
        let bare_preview = "{\"event\":\"definitions.rollback_previewed\",\"requested_by\":\"supervisor\",\"ts\":1,\"target_version\":\"2026-11-28.1\",\"files_to_rescan\":2,\"verdicts_would_change\":1}";
        let r = validate_rollback_log(&log(&[bare_preview, confirmed_line()]));
        assert_eq!(r.verdict, ReplayVerdict::Fail);
        assert!(r.findings.iter().any(|f| f.kind
            == FindingKind::IdentityMissing {
                field: "target_package_hash"
            }));
    }

    #[test]
    fn report_renders_verdict_and_findings() {
        let r = validate_rollback_log(&log(&[rollback_line()]));
        let text = r.render();
        assert!(text.starts_with("verdict: fail\n"), "{text}");
        assert!(text.contains("ExecutionWithoutConfirmation"), "{text}");
        assert!(text.contains("events checked: 1"), "{text}");
        // Every report states its limits (council 65).
        assert!(
            text.contains("limits: receipt unchecked; ts unchecked"),
            "{text}"
        );
    }
}
