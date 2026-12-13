//! `dashboard show` — thin binary entry point (cycle 115).
//!
//! All logic lives in `bimo_dashboard::show` (testable without a process);
//! this file only reads the real clock, prints the snapshot, and exits
//! with the snapshot's code (0 clean, 3 alert, 2 usage error).

use bimo_dashboard::show::{parse_args, run_show, system_now, UsageError, USAGE};
use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(UsageError(msg)) => {
            eprintln!("{USAGE}\nerror: {msg}");
            return ExitCode::from(2);
        }
    };
    let now = args.now.unwrap_or_else(system_now);
    let snap = run_show(&args, now);
    // Identity line first (a `#` comment), then the snapshot body —
    // the body stays byte-identical to `render_text()`.
    println!("{}", bimo_dashboard::show::snapshot_header(&args, now));
    println!("{}", snap.text);
    ExitCode::from(snap.exit_code as u8)
}
