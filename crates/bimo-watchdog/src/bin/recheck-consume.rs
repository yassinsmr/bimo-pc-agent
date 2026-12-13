//! `recheck-consume` — the thin re-check consumer command (cycle 132).
//!
//! Spec: dashboard spec §22. Consumes the pending `recheck-request.json`
//! the executor wrote after a successful rollback: verifies the current
//! package is the rolled-back target (fail-closed), issues one integrity
//! verdict per listed file (`unchanged` / `changed` / `missing` /
//! `unreadable`), records the verdicts + a summary in the dedicated
//! `recheck.log.jsonl`, and deletes the request — unblocking gate 9 for
//! the next rollback.
//!
//! Modes (one data dir, `--data-dir <dir>` is required):
//!   consume (default) — as above; exit 0, or 3 on a named refusal.
//!   `--inspect` — read-only: print the pending request (target
//!     version + age with its source + files), no writes at all.
//!   `--clear <reason>` — the supervisor escape hatch: delete a
//!     request the consumer refuses, after an audited
//!     `guardian.recheck_cleared` line names the reason. The re-scan
//!     is skipped on purpose; the guardian's live scan stays the last
//!     net. Clearing a request the consumer *could* consume costs an
//!     extra `--force` on top of the reason (council 70, condition 4)
//!     — without it the clear is refused and nothing is deleted.
//!   `--recover` — restore the original target bytes from
//!     `manifest.target.json` (§25) after a `fingerprint_mismatch`
//!     refusal, then re-run the consume separately: the recovery
//!     restores bytes only and leaves the request pending. Exit 0
//!     when restored, when nothing was pending, or when the current
//!     manifest already matches the target (no-op — council 73,
//!     condition 1); 3 when refused (no snapshot, no fingerprint,
//!     snapshot mismatch, or a newer manifest version).
//!
//! Exit codes (same contract as `rollback-execute`):
//! 0 = consumed / no request / inspected / cleared / recovered /
//!     already matching,
//! 3 = refused (version mismatch, unreadable manifest, corrupt
//! request, root unavailable, a consumable request cleared without
//! `--force`, a newer manifest version at recovery, or a loud
//! failure after verdicts were recorded),
//! 2 = usage error (bad args, missing data dir, a flag swallowed as
//! a value — the council-67 parser trap, applied to `--data-dir` and
//! `--clear` alike).
//!
//! Usage:
//!   recheck-consume --data-dir <dir> [--inspect | --clear <reason> [--force] | --recover]

use bimo_watchdog::recheck::{
    clear_recheck_request, consume_recheck_request, inspect_recheck_request,
    recover_target_from_snapshot, ClearOutcome, ConsumeOutcome, RecoverOutcome,
};
use serde_json::json;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: recheck-consume --data-dir <dir> [--inspect | --clear <reason> [--force] | --recover]");
    std::process::exit(2);
}

fn fail_usage(msg: &str) -> ! {
    eprintln!("recheck-consume: usage error: {msg}");
    std::process::exit(2);
}

/// Current epoch seconds for the audit lines. The consumer is the
/// actor now, so the stamp is now — unlike `rollback-execute`, which
/// takes `ts` from its request file.
fn now_secs() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => fail_usage("system clock is before the Unix epoch"),
    }
}

enum Mode {
    Consume,
    Inspect,
    Clear { reason: String, force: bool },
    Recover,
}

fn run() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut data_dir: Option<PathBuf> = None;
    let mut mode = Mode::Consume;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            // Council 67, condition 2: a flag must never be swallowed
            // as the directory value — `--data-dir --inspect` used to
            // set the data dir to the literal string "--inspect" and
            // silently enter the live path (proven live in cycle 129
            // on rollback-execute). A value starting with `--` is a
            // usage error, here and for --clear alike.
            let v = &args[i + 1];
            if v.starts_with("--") {
                fail_usage("--data-dir requires a directory path, not a flag");
            }
            data_dir = Some(PathBuf::from(v));
            i += 2;
        } else if args[i] == "--inspect" {
            if !matches!(mode, Mode::Consume) {
                fail_usage("--inspect cannot be combined with --clear or --recover");
            }
            mode = Mode::Inspect;
            i += 1;
        } else if args[i] == "--recover" {
            if !matches!(mode, Mode::Consume) {
                fail_usage("--recover cannot be combined with --inspect or --clear");
            }
            mode = Mode::Recover;
            i += 1;
        } else if args[i] == "--clear" && i + 1 < args.len() {
            if !matches!(mode, Mode::Consume) {
                fail_usage("--clear cannot be combined with --inspect or --recover");
            }
            let reason = args[i + 1].clone();
            if reason.starts_with("--") {
                fail_usage("--clear requires a reason, not a flag");
            }
            if reason.trim().is_empty() {
                fail_usage("--clear requires a non-empty reason");
            }
            // Council 70, condition 4: --force is the extra explicit
            // flag for clearing a request the consumer could consume.
            let mut force = false;
            let mut j = i + 2;
            if j < args.len() && args[j] == "--force" {
                force = true;
                j += 1;
            }
            mode = Mode::Clear { reason, force };
            i = j;
        } else {
            usage();
        }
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
    // a typo'd data dir must never silently report "no request".
    let ts = now_secs();
    match mode {
        Mode::Inspect => match inspect_recheck_request(&data_dir) {
            Ok(None) => {
                println!("{}", json!({"pending": false}));
                ExitCode::from(0)
            }
            Ok(Some(found)) => {
                println!(
                    "{}",
                    json!({
                        "pending": true,
                        "target_version": found.request.target_version,
                        "target_package_hash": found.request.target_package_hash,
                        // §24: the gate fingerprint the consume will
                        // check the current bytes against — null for
                        // a legacy request written before cycle 134.
                        "target_fingerprint": found.request.target_fingerprint,
                        // Council 72, conditions 2–3 + idea (أ): the
                        // current manifest's fingerprint beside the
                        // request's, whether the fingerprint was
                        // checked, and the identity gate previewed
                        // read-only.
                        "current_fingerprint": found.current_fingerprint,
                        "fingerprint_checked": found.request.target_fingerprint.is_some(),
                        "identity_gate": found.identity_gate,
                        "age": found.age_display(),
                        "files": found.request.files.iter().map(|f| json!({
                            "path": f.path,
                            "was_known_bad": f.known_bad_now,
                        })).collect::<Vec<_>>(),
                    })
                );
                ExitCode::from(0)
            }
            Err(e) => {
                eprintln!("recheck-consume: inspect failed: {e}");
                ExitCode::from(3)
            }
        },
        Mode::Clear { reason, force } => {
            match clear_recheck_request(&data_dir, &reason, "supervisor", ts, force) {
                Ok(ClearOutcome::NoRequest) => {
                    println!("{}", json!({"outcome": "no_recheck_pending"}));
                    ExitCode::from(0)
                }
                Ok(ClearOutcome::Cleared {
                    target_version,
                    files,
                }) => {
                    println!(
                        "{}",
                        json!({
                            "outcome": "cleared",
                            "target_version": target_version,
                            "files": files,
                            "forced": force,
                        })
                    );
                    ExitCode::from(0)
                }
                Ok(ClearOutcome::RefusedConsumable) => {
                    println!(
                        "{}",
                        json!({
                            "outcome": "refused",
                            "reason": "request_is_consumable",
                            "detail": "request is consumable — consume it, or pass --force to skip the re-check deliberately",
                        })
                    );
                    ExitCode::from(3)
                }
                Err(e) => {
                    eprintln!("recheck-consume: clear failed: {e}");
                    ExitCode::from(3)
                }
            }
        }
        Mode::Recover => match recover_target_from_snapshot(&data_dir, "supervisor", ts) {
            Ok(RecoverOutcome::NoRequest) => {
                println!("{}", json!({"outcome": "no_recheck_pending"}));
                ExitCode::from(0)
            }
            Ok(RecoverOutcome::Recovered { target_fingerprint }) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "recovered",
                        "target_fingerprint": target_fingerprint,
                    })
                );
                ExitCode::from(0)
            }
            Ok(RecoverOutcome::AlreadyMatching) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "already_matching",
                        "detail": "the current manifest already hashes to the request's target fingerprint — nothing to restore",
                    })
                );
                ExitCode::from(0)
            }
            Ok(RecoverOutcome::VersionMismatch {
                current_version,
                target_version,
            }) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "refused",
                        "reason": "version_mismatch",
                        "detail": format!("the current manifest is version {current_version}, the request targets {target_version} — the disk moved on since the rollback, recovery refused without touching it"),
                    })
                );
                ExitCode::from(3)
            }
            Ok(RecoverOutcome::NoSnapshot) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "refused",
                        "reason": "no_target_snapshot",
                        "detail": "no manifest.target.json beside the pending request — nothing to restore from",
                    })
                );
                ExitCode::from(3)
            }
            Ok(RecoverOutcome::NoFingerprint) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "refused",
                        "reason": "no_target_fingerprint",
                        "detail": "the pending request carries no target fingerprint — a snapshot cannot be verified against it",
                    })
                );
                ExitCode::from(3)
            }
            Ok(RecoverOutcome::SnapshotMismatch {
                snapshot_fingerprint,
                target_fingerprint,
            }) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "refused",
                        "reason": "snapshot_mismatch",
                        "detail": format!("target snapshot hashes to {snapshot_fingerprint}, request targets {target_fingerprint} — the snapshot itself drifted, recovery refused"),
                    })
                );
                ExitCode::from(3)
            }
            Err(e) => {
                eprintln!("recheck-consume: recover failed: {e}");
                ExitCode::from(3)
            }
        },
        Mode::Consume => match consume_recheck_request(&data_dir, "supervisor", ts) {
            Ok(ConsumeOutcome::NoRequest) => {
                println!("{}", json!({"outcome": "no_recheck_pending"}));
                ExitCode::from(0)
            }
            Ok(ConsumeOutcome::Consumed {
                target_version,
                files,
                fingerprint_checked,
            }) => {
                let (mut unchanged, mut changed, mut missing, mut unreadable) = (0, 0, 0, 0);
                for f in &files {
                    use bimo_watchdog::recheck::FileVerdict;
                    match f.verdict {
                        FileVerdict::Unchanged => unchanged += 1,
                        FileVerdict::Changed => changed += 1,
                        FileVerdict::Missing => missing += 1,
                        FileVerdict::Unreadable => unreadable += 1,
                    }
                }
                println!(
                    "{}",
                    json!({
                        "outcome": "consumed",
                        "scope": "bytes-integrity-only",
                        "fingerprint_checked": fingerprint_checked,
                        "target_version": target_version,
                        "files": files.len(),
                        "unchanged": unchanged,
                        "changed": changed,
                        "missing": missing,
                        "unreadable": unreadable,
                    })
                );
                ExitCode::from(0)
            }
            Ok(ConsumeOutcome::Refused { reason }) => {
                println!(
                    "{}",
                    json!({
                        "outcome": "refused",
                        "reason": reason.as_str(),
                        "detail": reason.display(),
                    })
                );
                ExitCode::from(3)
            }
            Err(e) => {
                eprintln!("recheck-consume: failed: {e}");
                ExitCode::from(3)
            }
        },
    }
}

fn main() -> ExitCode {
    run()
}
