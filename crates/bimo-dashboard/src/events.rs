//! Event-log appends — the supervisor's write side of the dashboard
//! audit trail (cycle 126).
//!
//! One function: append a single JSONL line to
//! `<data_dir>/dashboard.log.jsonl` (create the dir and the file when
//! missing, fsync after the write). The line itself is built by the
//! caller — rollback preview/confirmed/cancelled builders, tamper
//! reports — this module never invents event content, so a wrong line
//! can never be blamed on the writer.
//!
//! The read side lives elsewhere: `show` reads the event log for the
//! rolled-back flag; the supervisor reads it for the re-scan trigger
//! after a successful rollback.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Append one JSONL line to the dashboard event log. Creates the data
/// dir and the log file when missing. Fails loudly on I/O error — the
/// caller must never treat a silent record failure as "no event".
pub fn append_event_line(data_dir: &Path, line: &str) -> io::Result<()> {
    append_named_log_line(data_dir, "dashboard.log.jsonl", line)
}

/// Append one JSONL line to a named log file under the data dir
/// (cycle 132: the guardian's `recheck.log.jsonl`). Same contract as
/// `append_event_line` — create dir + file when missing, fsync after
/// the write — so no log writer ever invents its own append logic.
/// The file name is a plain file name, never a path: a `/` or `\` in
/// it is rejected rather than trusted.
pub fn append_named_log_line(data_dir: &Path, file_name: &str, line: &str) -> io::Result<()> {
    if file_name.contains('/') || file_name.contains('\\') || file_name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("log file name must be a plain file name, got '{file_name}'"),
        ));
    }
    fs::create_dir_all(data_dir)?;
    let log_path = data_dir.join(file_name);
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    writeln!(log, "{line}")?;
    log.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "bimo-dashboard-events-test-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn appends_lines_in_order_and_creates_the_log() {
        let dir = test_dir();
        // Fresh dir, no log file yet — the first append creates it.
        append_event_line(&dir, "{\"event\":\"a\"}").unwrap();
        append_event_line(&dir, "{\"event\":\"b\"}").unwrap();
        let text = fs::read_to_string(dir.join("dashboard.log.jsonl")).unwrap();
        assert_eq!(text, "{\"event\":\"a\"}\n{\"event\":\"b\"}\n");
    }

    #[test]
    fn creates_a_missing_nested_data_dir() {
        let dir = test_dir().join("nested").join("data");
        append_event_line(&dir, "{\"event\":\"x\"}").unwrap();
        let text = fs::read_to_string(dir.join("dashboard.log.jsonl")).unwrap();
        assert_eq!(text, "{\"event\":\"x\"}\n");
    }
}
