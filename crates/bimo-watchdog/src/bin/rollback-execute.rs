//! `rollback-execute` — the thin supervisor rollback command (cycle 128).
//!
//! Spec: dashboard spec §20. Reads one rollback-request JSON file —
//! the frozen screen-1 preview, the screen-2 shown values, the
//! guardian's held + isolated lists, and what screen 2 saw as
//! current — rebuilds the preview, runs `verify`, then runs the
//! executor (`bimo_watchdog::execute::execute_rollback`).
//!
//! The request file is produced by the supervisor's UI flow (screen 1
//! + screen 2) in the arrival-day integration; in CI it is crafted
//! from fixtures. The target manifest bytes always come from the data
//! dir on disk (`manifest.previous.json`), never from the request —
//! the executor checks the on-disk identity against the frozen
//! preview, so a doctored request cannot swap in another package.
//!
//! Exit codes (same contract as `dashboard-show` / `rollback-replay`):
//! 0 = executed, 3 = refused or failed (reason on stdout/stderr and
//! in the audit log), 2 = usage error (bad args, unreadable or
//! malformed request, missing data dir).
//!
//! With `--dry-run` (§21) the nine gates run and only the verdict is
//! printed — no swap, no re-check request, no audit line: 0 = would
//! execute, 3 = would refuse or fail, 2 = usage error.
//!
//! Usage:
//!   rollback-execute <request.json> [--data-dir <dir>] [--dry-run]
//!
//! `--data-dir` overrides the request's `data_dir` (CI fixtures point
//! at a temp dir this way); without it the request's own `data_dir`
//! is used.

use bimo_dashboard::confirm::{verify, RollbackConfirmation};
use bimo_dashboard::rollback::{HeldFile, RollbackPreview, TargetSignature};
use bimo_watchdog::execute::{
    dry_run_rollback, execute_rollback, DryRunOutcome, ExecuteInputs, ExecuteOutcome,
};
use serde_json::Value;
use std::path::PathBuf;
use std::process::ExitCode;
use std::{env, fs};

fn usage() -> ! {
    eprintln!("usage: rollback-execute <request.json> [--data-dir <dir>] [--dry-run]");
    std::process::exit(2);
}

fn fail_usage(msg: &str) -> ! {
    eprintln!("rollback-execute: usage error: {msg}");
    std::process::exit(2);
}

fn get<'a>(v: &'a Value, field: &str) -> &'a Value {
    v.get(field)
        .unwrap_or_else(|| fail_usage(&format!("request is missing field '{field}'")))
}

fn as_str<'a>(v: &'a Value, field: &str) -> &'a str {
    get(v, field)
        .as_str()
        .unwrap_or_else(|| fail_usage(&format!("request field '{field}' is not a string")))
}

fn as_bool(v: &Value, field: &str) -> bool {
    get(v, field)
        .as_bool()
        .unwrap_or_else(|| fail_usage(&format!("request field '{field}' is not a bool")))
}

fn as_u64(v: &Value, field: &str) -> u64 {
    get(v, field)
        .as_u64()
        .unwrap_or_else(|| fail_usage(&format!("request field '{field}' is not a number")))
}

fn as_i64(v: &Value, field: &str) -> i64 {
    get(v, field)
        .as_i64()
        .unwrap_or_else(|| fail_usage(&format!("request field '{field}' is not an integer")))
}

fn parse_signature(s: &str) -> TargetSignature {
    match s {
        "verified" => TargetSignature::Verified,
        "unverified" => TargetSignature::Unverified,
        "unknown" => TargetSignature::Unknown,
        _ => fail_usage(&format!("unknown target_signature '{s}'")),
    }
}

fn parse_opt_string(v: &Value, field: &str) -> Option<String> {
    match get(v, field) {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        _ => fail_usage(&format!("request field '{field}' is not a string or null")),
    }
}

fn parse_opt_i64(v: &Value, field: &str) -> Option<i64> {
    match get(v, field) {
        Value::Null => None,
        Value::Number(n) => {
            Some(n.as_i64().unwrap_or_else(|| {
                fail_usage(&format!("request field '{field}' is not an integer"))
            }))
        }
        _ => fail_usage(&format!(
            "request field '{field}' is not an integer or null"
        )),
    }
}

fn parse_files(v: &Value, field: &str) -> Vec<HeldFile> {
    let arr = get(v, field)
        .as_array()
        .unwrap_or_else(|| fail_usage(&format!("request field '{field}' is not an array")));
    arr.iter()
        .map(|f| HeldFile {
            path: as_str(f, "path").to_string(),
            sha256: as_str(f, "sha256").to_string(),
            known_bad_now: as_bool(f, "known_bad_now"),
        })
        .collect()
}

fn parse_preview(v: &Value) -> RollbackPreview {
    let changed: Vec<String> = get(v, "changed_paths")
        .as_array()
        .unwrap_or_else(|| fail_usage("preview field 'changed_paths' is not an array"))
        .iter()
        .map(|s| {
            s.as_str()
                .unwrap_or_else(|| fail_usage("preview changed_paths entry is not a string"))
                .to_string()
        })
        .collect();
    RollbackPreview {
        available: as_bool(v, "available"),
        target_version: parse_opt_string(v, "target_version"),
        target_package_hash: parse_opt_string(v, "target_package_hash"),
        target_age_secs: parse_opt_i64(v, "target_age_secs"),
        target_stale: as_bool(v, "target_stale"),
        target_is_current: as_bool(v, "target_is_current"),
        target_not_previous: as_bool(v, "target_not_previous"),
        target_signature: parse_signature(as_str(v, "target_signature")),
        files_to_rescan: as_u64(v, "files_to_rescan") as usize,
        held_count: as_u64(v, "held_count") as usize,
        isolated_count: as_u64(v, "isolated_count") as usize,
        verdicts_would_change: as_u64(v, "verdicts_would_change") as usize,
        changed_paths: changed,
    }
}

fn parse_shown(v: &Value) -> RollbackConfirmation {
    RollbackConfirmation {
        target_version: as_str(v, "target_version").to_string(),
        target_package_hash: as_str(v, "target_package_hash").to_string(),
        target_age_secs: parse_opt_i64(v, "target_age_secs"),
        files_to_rescan: as_u64(v, "files_to_rescan") as usize,
        verdicts_would_change: as_u64(v, "verdicts_would_change") as usize,
        target_stale: as_bool(v, "target_stale"),
        target_is_current: as_bool(v, "target_is_current"),
        target_signature: parse_signature(as_str(v, "target_signature")),
    }
}

fn run() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args.len() > 5 {
        usage();
    }
    let request_path = PathBuf::from(&args[1]);
    let mut data_dir_override: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            // Council 67, condition 2: a flag must never be swallowed
            // as the directory value — `--data-dir --dry-run` used to
            // set the data dir to the literal string "--dry-run" and
            // silently enter the live path (proven live in cycle 129:
            // a full swap from a command meant to be a read-only
            // check). A value starting with `--` is a usage error.
            let v = &args[i + 1];
            if v.starts_with("--") {
                fail_usage("--data-dir requires a directory path, not a flag");
            }
            data_dir_override = Some(PathBuf::from(v));
            i += 2;
        } else if args[i] == "--dry-run" {
            dry_run = true;
            i += 1;
        } else {
            usage();
        }
    }
    let raw = fs::read_to_string(&request_path).unwrap_or_else(|e| {
        fail_usage(&format!(
            "cannot read request '{}': {e}",
            request_path.display()
        ))
    });
    let req: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| fail_usage(&format!("request is not valid JSON: {e}")));
    if get(&req, "schema").as_u64() != Some(1) {
        fail_usage("request schema must be 1");
    }
    let data_dir = match &data_dir_override {
        Some(d) => d.clone(),
        None => PathBuf::from(as_str(&req, "data_dir")),
    };
    if !data_dir.is_dir() {
        fail_usage(&format!(
            "data dir '{}' is not a directory",
            data_dir.display()
        ));
    }
    let requested_by = as_str(&req, "requested_by").to_string();
    let ts = as_i64(&req, "ts");
    let preview = parse_preview(get(&req, "preview"));
    let shown = parse_shown(get(&req, "shown"));
    let held_files = parse_files(&req, "held_files");
    let isolated_files = parse_files(&req, "isolated_files");
    let outcome = verify(&preview, &shown);
    let inputs = ExecuteInputs {
        data_dir: &data_dir,
        preview: &preview,
        outcome: &outcome,
        current_version_seen: as_str(&req, "current_version"),
        current_package_hash_seen: as_str(&req, "current_package_hash"),
        held_files: &held_files,
        isolated_files: &isolated_files,
        requested_by: &requested_by,
        ts,
    };
    if dry_run {
        // §21: gates only — the verdict is printed, nothing is
        // written: no swap, no re-check request, no audit line.
        // Council 67, condition 3: all three outputs are serialised
        // via serde_json (the hand-built `println!` interpolation
        // could emit broken JSON from unescaped version strings),
        // and WouldFail prints machine-readable JSON on stdout
        // alongside the stderr line — exit 3 alone cannot tell a
        // routine refusal from a disk fault.
        return match dry_run_rollback(inputs) {
            DryRunOutcome::WouldExecute {
                from_version,
                to_version,
                files_to_rescan,
                current_fingerprint,
                target_fingerprint,
            } => {
                println!(
                    "{}",
                    serde_json::json!({
                        "outcome": "would_execute",
                        "from_version": from_version,
                        "to_version": to_version,
                        "files_to_rescan": files_to_rescan,
                        "current_fingerprint": current_fingerprint,
                        "target_fingerprint": target_fingerprint,
                    })
                );
                ExitCode::from(0)
            }
            DryRunOutcome::WouldRefuse { reason } => {
                println!(
                    "{}",
                    serde_json::json!({
                        "outcome": "would_refuse",
                        "reason": reason.display(),
                    })
                );
                ExitCode::from(3)
            }
            DryRunOutcome::WouldFail { reason, step } => {
                eprintln!("rollback-execute: dry run failed at step {step}: {reason}");
                println!(
                    "{}",
                    serde_json::json!({
                        "outcome": "would_fail",
                        "reason": reason,
                        "step": step,
                    })
                );
                ExitCode::from(3)
            }
        };
    }
    match execute_rollback(inputs) {
        Ok(ExecuteOutcome::Executed {
            from_version,
            to_version,
            files_to_rescan,
        }) => {
            println!(
                "{{\"outcome\":\"executed\",\"from_version\":\"{from_version}\",\"to_version\":\"{to_version}\",\"files_to_rescan\":{files_to_rescan}}}"
            );
            ExitCode::from(0)
        }
        Ok(ExecuteOutcome::Refused { reason }) => {
            println!(
                "{{\"outcome\":\"refused\",\"reason\":\"{}\"}}",
                reason.display()
            );
            ExitCode::from(3)
        }
        Ok(ExecuteOutcome::Failed { reason, step }) => {
            eprintln!("rollback-execute: failed at step {step}: {reason}");
            ExitCode::from(3)
        }
        Err(e) => {
            eprintln!("rollback-execute: audit write failed: {e}");
            ExitCode::from(3)
        }
    }
}

fn main() -> ExitCode {
    run()
}
