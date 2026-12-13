//! `rollback-replay` — thin binary entry point (cycle 127).
//!
//! All logic lives in `bimo_dashboard::replay` (testable without a
//! process); this file only reads the log path argument, prints the
//! report, and exits with the report's code (0 clean or notes-only,
//! 3 fail, 2 usage error) — the same exit contract as `dashboard show`.

use bimo_dashboard::replay::{validate_rollback_log_file, ReplayVerdict};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: rollback-replay <dashboard.log.jsonl>";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.len() != 1 {
        eprintln!("{USAGE}\nerror: exactly one log path is required");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&argv[0]);
    let report = match validate_rollback_log_file(&path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", path.display());
            return ExitCode::from(2);
        }
    };
    print!("{}", report.render());
    match report.verdict {
        ReplayVerdict::Pass | ReplayVerdict::PassWithNotes => ExitCode::from(0),
        ReplayVerdict::Fail => ExitCode::from(3),
    }
}
