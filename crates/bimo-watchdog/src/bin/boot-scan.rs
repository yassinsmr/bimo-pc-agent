//! `boot-scan` — the boot-repair scanner command (cycle 136).
//!
//! Spec: dashboard spec §26. The supervisor runs this at boot,
//! before any new rollback: it scans the data dir for the orphan
//! states a crash can leave behind (the executor writes swap →
//! request → snapshot → audit line, so a crash between two writes
//! strands one of them), reports them, and — with `--repair` only
//! — quarantines an orphan file (atomic move to `orphans/`,
//! cycle 138) when a terminal re-check line proves its request's
//! lifecycle ended. Everything else it reports loudly and leaves
//! untouched; it never invents a request, never fabricates an
//! audit line, and never touches the pending request, the current
//! manifest, or `manifest.previous.json`.
//!
//! Modes (one data dir, `--data-dir <dir>` is required):
//!   scan (default) — read-only: print the findings as JSON, no
//!     writes of any kind. The scan itself is the dry run.
//!   `--repair` — perform the safe repairs, then print the
//!     outcome: repaired files + unresolved findings. A repair
//!     quarantines an orphan when a terminal re-check line binds
//!     its bytes to a finished lifecycle — or (cycle 137) when its
//!     bytes are byte-identical to the live current manifest,
//!     in which case the audit line names `basis:
//!     "byte_match_current"`. Quarantine means an atomic move
//!     into `orphans/` (cycle 138), never a delete.
//!   `--purge-orphans` — delete quarantined files older than the
//!     30-day retention (cycle 138), one `guardian.orphan_purged`
//!     audit line per file. The supervisor owns the purge; the
//!     caller is its boot routine (named consumer).
//!   `--record-decision <file> --decision keep|delete --reason
//!     "<text>" [--fingerprint <fp>] [--requested-by <name>]` —
//!     record one supervisor decision on one orphan file (cycle
//!     139, council 76 idea 2): re-read and hash the file fresh,
//!     write one `guardian.supervisor_decision` audit line, and
//!     — on `delete` only — quarantine the file (the soft-delete
//!     deed, never a real delete) plus a decision sidecar beside
//!     it (§30, cycle 140) that survives when the audit line
//!     fails. A `delete` requires `--fingerprint`: the
//!     fingerprint the supervisor compared. Never automatic:
//!     only an explicit supervisor invocation.
//!   `--reconcile-orphans` — read-only (§30, cycle 140): compare
//!     the live position, `orphans/`, the audit lines and the
//!     decision sidecars, and report the three contradictions
//!     (a record without a file, a file without a record, a live
//!     file missing while a record says it should be there),
//!     plus a listing of every quarantined file with its
//!     measured fingerprint, age and explaining record. Writes
//!     nothing. Exit 0 = clean, 3 = contradictions. Council 79
//!     (cycle 140 closing): a terminal line explains an absence
//!     only when it passes the recency rule (no rollback line
//!     postdates it); every explained absence names its
//!     explaining record, every contradiction names its next
//!     step, every report states what "clean" means, and an
//!     unreadable audit log falls back to sidecar-only evidence
//!     (outcome `sidecar_only`, exit 3).
//!   `--orphan-status` — read-only (§32, cycle 142): the morning
//!     status screen — one row per quarantined file with the
//!     latest recorded decision on it (keep/delete, its stamp,
//!     its reason) or no decision at all. Writes nothing. Exit
//!     0 whenever the report is produced on full evidence, even
//!     with undecided orphans (that is the normal morning state,
//!     not a failure); exit 3 when the evidence is sidecar-only
//!     (the audit log could not be read, so the screen is
//!     incomplete). With `--strict` (§34, cycle 144; council 83
//!     condition 1): exit 3 when any row is undecided, or when
//!     any decision was taken on other bytes
//!     (`decision_matches_bytes == false`) — the arrival-morning
//!     gate for a consumer that reads only the exit code.
//!     A locked file (`decision_matches_bytes == null`) still
//!     passes: its bytes could not be read, and refusing it
//!     would fail the gate on the very state the screen was
//!     built to carry. With `--human`
//!     (§34): print the text screen instead of JSON, same exit
//!     codes.
//!   `--replay-decision-line <orphans/<name>.orphan>` — re-write
//!     a decision line from its sidecar (§30, council 79
//!     condition 2): after a decision-line write failure the
//!     move stands and the sidecar survives, so the supervisor
//!     replays the LINE (never the decision). Refuses when the
//!     line already names the path, when the sidecar is missing
//!     or unparseable, or when the quarantined bytes do not
//!     match the sidecar's fingerprint.
//!
//! Exit codes (same contract as `recheck-consume`):
//! 0 = clean, or every finding repaired / purge done with no
//!     error,
//! 3 = unresolved findings remain (an orphan with no terminal
//!     line, a drifted snapshot, a missing audit line, an
//!     unreadable request, a file that changed mid-repair) or a
//!     loud failure after an audit line, or a purge error,
//!     or a refused/failed recorded decision, or a sidecar-only
//!     status report (the audit log could not be read),
//! 2 = usage error (bad args, missing data dir, a flag swallowed
//!     as a value — the council-67 parser trap, applied to
//!     `--data-dir` here; `--repair` with `--purge-orphans`;
//!     `--record-decision` with `--repair` or `--purge-orphans`;
//!     a decision flag without `--record-decision`;
//!     `--strict` / `--human` without `--orphan-status`).
//!
//! The repair JSON carries `errors` alongside `repaired` and
//! `unresolved`: a partial repair never loses its own report to
//! an error return (council 75, condition 1 — the repaired list
//! survives a move failure after the audit line).
//!
//! Usage:
//!   boot-scan --data-dir <dir> [--repair | --purge-orphans | --reconcile-orphans | --orphan-status [--strict] [--human]]
//!   boot-scan --data-dir <dir> --record-decision <file> --decision keep|delete --reason "<text>" [--fingerprint <fp>] [--requested-by <name>]
//!   boot-scan --data-dir <dir> --replay-decision-line <orphans/<name>.orphan>

use bimo_watchdog::bootscan::{
    orphan_status, orphan_status_exit, purge_quarantined, reconcile_orphans,
    record_supervisor_decision, repair_boot_state, replay_decision_line, scan_boot_state,
    GateReason, SupervisorDecision,
};
use serde_json::json;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!(
        "usage: boot-scan --data-dir <dir> [--repair | --purge-orphans | --reconcile-orphans | --orphan-status]"
    );
    eprintln!("       boot-scan --data-dir <dir> --record-decision <file> --decision keep|delete --reason \"<text>\" [--fingerprint <fp>] [--requested-by <name>]");
    eprintln!("       boot-scan --data-dir <dir> --replay-decision-line <orphans/<name>.orphan>");
    std::process::exit(2);
}

fn fail_usage(msg: &str) -> ! {
    eprintln!("boot-scan: usage error: {msg}");
    std::process::exit(2);
}

/// Current epoch seconds for the audit lines. The scanner is the
/// actor now, so the stamp is now — unlike `rollback-execute`,
/// which takes `ts` from its request file.
fn now_secs() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => fail_usage("system clock is before the Unix epoch"),
    }
}

fn run() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut data_dir: Option<PathBuf> = None;
    let mut repair = false;
    let mut purge = false;
    let mut reconcile = false;
    let mut status = false;
    let mut strict = false;
    let mut human = false;
    let mut record_file: Option<String> = None;
    let mut replay_path: Option<String> = None;
    let mut decision: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut requested_by: Option<String> = None;
    let mut i = 1;
    // A value-taking flag: take the next arg as its value, and
    // refuse a flag in that slot (council 67, condition 2 — a
    // flag must never be swallowed as a value).
    let take_value = |args: &[String], i: &mut usize, flag: &str| -> String {
        if *i + 1 >= args.len() {
            fail_usage(&format!("{flag} requires a value"));
        }
        let v = &args[*i + 1];
        if v.starts_with("--") {
            fail_usage(&format!("{flag} requires a value, not a flag"));
        }
        *i += 2;
        v.clone()
    };
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            // Council 67, condition 2: a flag must never be swallowed
            // as the directory value — `--data-dir --repair` used to
            // set the data dir to the literal string "--repair" and
            // silently scan the live path. A value starting with `--`
            // is a usage error.
            let v = &args[i + 1];
            if v.starts_with("--") {
                fail_usage("--data-dir requires a directory path, not a flag");
            }
            data_dir = Some(PathBuf::from(v));
            i += 2;
        } else if args[i] == "--repair" {
            repair = true;
            i += 1;
        } else if args[i] == "--purge-orphans" {
            purge = true;
            i += 1;
        } else if args[i] == "--reconcile-orphans" {
            reconcile = true;
            i += 1;
        } else if args[i] == "--orphan-status" {
            status = true;
            i += 1;
        } else if args[i] == "--strict" {
            strict = true;
            i += 1;
        } else if args[i] == "--human" {
            human = true;
            i += 1;
        } else if args[i] == "--replay-decision-line" {
            replay_path = Some(take_value(&args, &mut i, "--replay-decision-line"));
        } else if args[i] == "--record-decision" {
            record_file = Some(take_value(&args, &mut i, "--record-decision"));
        } else if args[i] == "--decision" {
            decision = Some(take_value(&args, &mut i, "--decision"));
        } else if args[i] == "--reason" {
            reason = Some(take_value(&args, &mut i, "--reason"));
        } else if args[i] == "--fingerprint" {
            fingerprint = Some(take_value(&args, &mut i, "--fingerprint"));
        } else if args[i] == "--requested-by" {
            requested_by = Some(take_value(&args, &mut i, "--requested-by"));
        } else {
            usage();
        }
    }
    if repair && purge {
        fail_usage("--repair and --purge-orphans are separate modes");
    }
    if reconcile && (repair || purge) {
        fail_usage("--reconcile-orphans is a separate mode from --repair and --purge-orphans");
    }
    if status && (repair || purge || reconcile) {
        fail_usage("--orphan-status is a separate mode from --repair, --purge-orphans and --reconcile-orphans");
    }
    if status && record_file.is_some() {
        fail_usage("--orphan-status is a separate mode from --record-decision");
    }
    if (strict || human) && !status {
        fail_usage("--strict and --human need --orphan-status");
    }
    if status && replay_path.is_some() {
        fail_usage("--orphan-status is a separate mode from --replay-decision-line");
    }
    if record_file.is_some() && (repair || purge || reconcile) {
        fail_usage("--record-decision is a separate mode from --repair, --purge-orphans and --reconcile-orphans");
    }
    if replay_path.is_some() && (repair || purge || reconcile || record_file.is_some()) {
        fail_usage("--replay-decision-line is a separate mode from --repair, --purge-orphans, --reconcile-orphans and --record-decision");
    }
    if record_file.is_none() && (decision.is_some() || reason.is_some() || fingerprint.is_some()) {
        fail_usage("--decision, --reason and --fingerprint need --record-decision");
    }
    if record_file.is_none() && requested_by.is_some() {
        fail_usage("--requested-by needs --record-decision");
    }
    let Some(data_dir) = data_dir else {
        fail_usage("--data-dir is required");
    };
    if !data_dir.is_dir() {
        fail_usage(&format!(
            "data dir '{}' is not a directory",
            data_dir.display()
        ));
    }
    // The request file may be absent (no-op) but the dir must exist —
    // a typo'd data dir must never silently report "clean".
    let ts = now_secs();
    if let Some(file) = record_file {
        // The decision names a bare file in the data-dir root —
        // a path separator would let it reach outside the dir.
        if file.contains('/') || file.contains('\\') {
            fail_usage("--record-decision takes a file name in the data dir, not a path");
        }
        let Some(decision) = decision else {
            fail_usage("--record-decision requires --decision keep|delete");
        };
        let Some(decision) = SupervisorDecision::parse(&decision) else {
            fail_usage("--decision must be keep or delete");
        };
        let Some(reason) = reason else {
            fail_usage("--record-decision requires --reason");
        };
        if reason.is_empty() {
            fail_usage("--reason must not be empty: a decision without a reason is not recorded");
        }
        let requested_by = requested_by.as_deref().unwrap_or("supervisor");
        match record_supervisor_decision(
            &data_dir,
            &file,
            decision,
            &reason,
            fingerprint.as_deref(),
            requested_by,
            ts,
        ) {
            Ok(report) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "recorded",
                        "file": report.file,
                        "fingerprint": report.fingerprint,
                        "decision": report.decision.as_str(),
                        "reason": report.reason,
                        "requested_by": report.requested_by,
                        "quarantine_path": report.quarantine_path,
                        "measured_fingerprint": report.measured_fingerprint,
                        "decision_sidecar": report.decision_sidecar,
                    })
                );
                ExitCode::from(0)
            }
            Err(e) => {
                eprintln!("boot-scan: decision refused or failed: {e}");
                ExitCode::from(3)
            }
        }
    } else if let Some(qpath) = replay_path {
        match replay_decision_line(&data_dir, &qpath) {
            Ok(report) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "replayed",
                        "file": report.file,
                        "fingerprint": report.fingerprint,
                        "decision": report.decision.as_str(),
                        "reason": report.reason,
                        "requested_by": report.requested_by,
                        "quarantine_path": report.quarantine_path,
                        "measured_fingerprint": report.measured_fingerprint,
                        "decision_sidecar": report.decision_sidecar,
                    })
                );
                ExitCode::from(0)
            }
            Err(e) => {
                eprintln!("boot-scan: replay failed: {e}");
                ExitCode::from(3)
            }
        }
    } else if reconcile {
        match reconcile_orphans(&data_dir) {
            Ok(report) => {
                // Sidecar-only evidence is never "clean": the
                // audit log could not be read, so the report
                // cannot claim the trail is clean — the exit
                // stays 3 (council 79, idea C).
                let outcome = if report.evidence.as_str() == "sidecar_only" {
                    "sidecar_only"
                } else if report.is_clean() {
                    "clean"
                } else {
                    "contradictions"
                };
                println!(
                    "{}",
                    json!({
                        "outcome": outcome,
                        "evidence": report.evidence.as_str(),
                        "note": report.note,
                        "contradictions": report.contradictions.iter().map(|c| json!({
                            "kind": c.kind.as_str(),
                            "file": c.file,
                            "quarantine_path": c.quarantine_path,
                            "fingerprint": c.fingerprint,
                            "detail": c.detail,
                            "next_step": c.next_step,
                        })).collect::<Vec<_>>(),
                        "explained": report.explained.iter().map(|e| json!({
                            "file": e.file,
                            "explained_by": e.explained_by,
                            "event": e.event,
                            "ts": e.ts,
                            "target_version": e.target_version,
                            "target_fingerprint": e.target_fingerprint,
                        })).collect::<Vec<_>>(),
                        "orphans": report.orphans.iter().map(|o| json!({
                            "name": o.name,
                            "quarantine_path": o.quarantine_path,
                            "fingerprint": o.fingerprint,
                            "age_secs": o.age_secs,
                            "explained_by": o.explained_by,
                        })).collect::<Vec<_>>(),
                        "warnings": report.warnings,
                    })
                );
                ExitCode::from(if report.is_clean() && report.evidence.as_str() == "full" {
                    0
                } else {
                    3
                })
            }
            Err(e) => {
                eprintln!("boot-scan: reconcile failed: {e}");
                ExitCode::from(3)
            }
        }
    } else if status {
        match orphan_status(&data_dir) {
            Ok(report) => {
                // Undecided orphans are the normal morning state,
                // not a failure: the exit is 0 on full evidence
                // whatever the rows say, and 3 only when the
                // evidence is sidecar-only (§32) — unless
                // `--strict` (§34, council 83 condition 1):
                // then any undecided row, or any decision taken
                // on other bytes (`decision_matches_bytes ==
                // false`), refuses the screen (exit 3), for the
                // arrival-morning gate that reads only the exit
                // code. `--human` prints the text screen
                // instead of JSON, with the same exit codes.
                // §37 (council 86, condition 1): the gate is
                // computed once here and every reading below —
                // the outcome label, the JSON field, the exit
                // code — derives from it, never from a second
                // check of the evidence string.
                let gate = report.gate();
                // §39 (council 87 improvement 4): the outcome
                // label reads the typed reason, never a
                // literal string.
                let outcome = if gate.reasons.contains(&GateReason::SidecarOnly) {
                    "sidecar_only"
                } else {
                    "status"
                };
                if human {
                    println!("{}", report.render_text());
                } else {
                    // §36, council 83 idea B: the structured
                    // gate verdict — the same derivation the
                    // text screen prints, so JSON and screen
                    // can never disagree about the gate.
                    println!(
                        "{}",
                        json!({
                            "outcome": outcome,
                            "evidence": report.evidence.as_str(),
                            "audit_log": report.audit_log,
                            "strict": strict,
                            "next_step": report.next_step,
                            "gate": {
                                // §38: the typed verdict
                                // converts to the same lowercase
                                // string at the JSON boundary, so
                                // the outside contract is unchanged.
                                // §39: the reasons convert the
                                // same way — the JSON strings are
                                // identical to before.
                                "verdict": gate.verdict.as_str(),
                                "reasons": gate
                                    .reasons
                                    .iter()
                                    .map(|r| r.as_str())
                                    .collect::<Vec<_>>(),
                                "undecided": gate.undecided,
                                "mismatched": gate.mismatched,
                            },
                            "orphans": report.orphans.iter().map(|r| json!({
                                "name": r.name,
                                "quarantine_path": r.quarantine_path,
                                "fingerprint": r.fingerprint,
                                "age_secs": r.age_secs,
                                "decision": r.decision.as_ref().map(|d| d.as_str()),
                                "decision_ts": r.decision_ts,
                                "decision_reason": r.decision_reason,
                                "decision_requested_by": r.decision_requested_by,
                                "decision_source": r.decision_source,
                                "decision_fingerprint": r.decision_fingerprint,
                                "decision_matches_bytes": r.decision_matches_bytes,
                                "record_command": r.record_command,
                                "previous_decision": r.previous_decision.as_ref().map(|d| d.as_str()),
                                "decision_changes": r.decision_changes,
                            })).collect::<Vec<_>>(),
                            "warnings": report.warnings,
                        })
                    );
                }
                ExitCode::from(orphan_status_exit(&report, strict))
            }
            Err(e) => {
                eprintln!("boot-scan: orphan status failed: {e}");
                ExitCode::from(3)
            }
        }
    } else if purge {
        match purge_quarantined(&data_dir, "supervisor", ts) {
            Ok(report) => {
                let outcome = if report.errors.is_empty() {
                    "purged"
                } else {
                    "partial"
                };
                println!(
                    "{}",
                    json!({
                        "outcome": outcome,
                        "purged": report.purged,
                        "kept": report.kept,
                        "errors": report.errors,
                    })
                );
                ExitCode::from(if report.errors.is_empty() { 0 } else { 3 })
            }
            Err(e) => {
                eprintln!("boot-scan: purge failed: {e}");
                ExitCode::from(3)
            }
        }
    } else if !repair {
        match scan_boot_state(&data_dir) {
            Ok(report) => {
                let outcome = if report.is_clean() {
                    "clean"
                } else {
                    "findings"
                };
                println!(
                    "{}",
                    json!({
                        "outcome": outcome,
                        "request_pending": report.request_pending,
                        "findings": report.findings.iter().map(|f| f.as_str()).collect::<Vec<_>>(),
                    })
                );
                ExitCode::from(if report.is_clean() { 0 } else { 3 })
            }
            Err(e) => {
                eprintln!("boot-scan: scan failed: {e}");
                ExitCode::from(3)
            }
        }
    } else {
        match repair_boot_state(&data_dir, "supervisor", ts) {
            Ok(report) => {
                let outcome = if report.unresolved.is_empty() {
                    "repaired"
                } else {
                    "unresolved"
                };
                println!(
                    "{}",
                    json!({
                        "outcome": outcome,
                        "repaired": report.repaired,
                        "unresolved": report.unresolved.iter().map(|f| f.as_str()).collect::<Vec<_>>(),
                        "errors": report.errors,
                    })
                );
                ExitCode::from(if report.unresolved.is_empty() { 0 } else { 3 })
            }
            Err(e) => {
                eprintln!("boot-scan: repair failed: {e}");
                ExitCode::from(3)
            }
        }
    }
}

fn main() -> ExitCode {
    run()
}
