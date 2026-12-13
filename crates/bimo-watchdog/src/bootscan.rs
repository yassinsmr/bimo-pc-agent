//! The boot-repair scanner ("ماسح الإصلاح عند الإقلاع", cycle 136).
//!
//! Spec: dashboard spec §26 (the idea approved directly by council
//! 66 — build it after the re-check consumer unit, cycle 132). The
//! supervisor runs this at boot, before any new rollback, so a crash
//! between two writes of the executor's order (swap → request →
//! snapshot → audit line) never leaves the data dir in a state no
//! path understands.
//!
//! Honest correction to the original idea (§26): a lost request
//! CANNOT be regenerated from the snapshot alone — the request's
//! file list lives only in the supervisor's memory during the
//! rollback, and no durable source carries it (the
//! `definitions.rollback` audit line does not list files). The
//! scanner therefore never invents a request; it detects the orphan
//! states a crash can leave and repairs only the safe ones. The
//! rest it reports loudly and leaves untouched.
//!
//! Findings (read-only scan):
//! - `orphan_snapshot` — `manifest.target.json` with no pending
//!   request. A snapshot implies the request WAS written (it comes
//!   after it), so the request's lifecycle ended (consumed /
//!   cleared) or the request was deleted by hand — or the consume
//!   crashed between deleting the request and deleting the snapshot.
//! - `orphan_pre_recover` — `manifest.pre-recover.json` with no
//!   pending request. With a pending request it belongs to that
//!   request's recovery and is left alone.
//! - `snapshot_mismatch` — the snapshot's bytes do not hash to the
//!   pending request's `target_fingerprint`. Recovery already
//!   refuses it; the scanner reports it and never deletes it — it
//!   stays for forensics.
//! - `snapshot_unverifiable` — a pending legacy request (no
//!   `target_fingerprint`) sits beside a snapshot: the mismatch
//!   check could not run at all. Reported, never repaired — the
//!   scanner names that its check did not run instead of calling
//!   the state clean (council 75, condition 3).
//! - `snapshot_unreadable` — the snapshot cannot be read next to a
//!   pending fingerprinted request, so the mismatch check has no
//!   answer. A finding, not a scan error: the rest of the scan
//!   still runs and reports.
//! - `orphan_changed` — an orphan's bytes changed between the scan
//!   and the move attempt (re-verified at move time): the
//!   move is refused and the file stays.
//! - `rollback_audit_line_missing` — a pending request with no
//!   matching `definitions.rollback` line (same `to_version` +
//!   same `ts` as the request's stamp) in `dashboard.log.jsonl`:
//!   a crash in the narrow window between the snapshot write and
//!   the audit line. A fingerprinted request with no stamp at all
//!   reports the same finding — the check did not run, so it must
//!   not read as clean (council 75, condition 3). Reported only —
//!   the scanner never fabricates audit lines; the replay
//!   validator's vocabulary (§19) belongs to the executor alone.
//! - `request_unreadable` — a request file exists but cannot be
//!   parsed, so the snapshot and audit checks could not run. The
//!   consumer owns corrupt requests; the scanner only names that
//!   its own checks did not run.
//!
//! The one safe repair (`--repair`, council 75, condition 1):
//! quarantine (move, never delete) an orphan file ONLY when a
//! terminal re-check line binds THOSE bytes to a finished
//! lifecycle of the same version — same `target_version`, same
//! fingerprint, and a terminal-line `ts` AFTER the last
//! `definitions.rollback` for that version (a version alone
//! proves nothing: two rollbacks to one version share it). The
//! binding differs per file, because the bytes differ:
//! the snapshot binds to the terminal line's `target_fingerprint`
//! (the target bytes' hash, written by the consumer since cycle
//! 136); the quarantine binds to a `guardian.target_snapshot_restored`
//! line's `previous_fingerprint` (the pre-recovery manifest bytes)
//! PLUS a `guardian.recheck_completed` line for the same version
//! with the same target fingerprint — a cleared line never repairs
//! the quarantine, because clearing skips the re-scan and the
//! quarantine may be the only undo copy of an unverified recovery
//! (council 75, condition 2). Each quarantine is followed by a
//! `guardian.boot_scan` audit line (file + reason + target version
//! + the quarantined bytes' fingerprint + the measured destination
//! hash + the quarantine path) — the move first, the line second
//! (council 77, condition 1: a line records observed facts, never
//! a prediction) — and the file is re-read and re-hashed at move
//! time, then re-read AGAIN after the move: a destination whose
//! hash differs from the authorized fingerprint is a loud failure,
//! never a silent corruption. A move failure appends a
//! `guardian.boot_scan_failed` line (so the trail never ends on
//! a false claim — the failure line names the intended path as
//! intended, never as landed) and keeps the partial report — the
//! repaired list is never lost to an error. An orphan with no
//! binding stays in place, exit 3: it may be the only copy of the
//! recovery bytes, and the supervisor decides.
//!
//! The quarantine itself (cycle 138, council 75 ideas (a)/(b)):
//! the authorized orphan is moved atomically — `fs::rename`,
//! same disk — into `orphans/` under a dated name
//! (`<file>.<ts>.orphan`), never deleted. The bytes stay
//! recoverable by hand for 30 days; the supervisor owns the
//! purge (`boot-scan --purge-orphans`), which deletes only files
//! older than 30 days, one `guardian.orphan_purged` audit line
//! per file, and never purges silently. The authorization rules
//! did not change: the quarantine changes what happens to an
//! authorized orphan, not which orphans are authorized.
//!
//! The second safe repair (cycle 137, council 75 idea (c),
//! approved directly, RESTRICTED by council 76): byte-match with
//! the current manifest — for the SNAPSHOT ONLY. An orphan
//! snapshot whose bytes are byte-identical to `manifest.json` —
//! the live current — may be quarantined with NO terminal line,
//! because the bytes live elsewhere and recovering from them
//! would be an `already_matching` no-op (§25). This unblocks the
//! orphans that exit 3 on every boot forever with no way out (an
//! orphan with no terminal line and no new rollback bringing
//! one). The rule is independent of, and does not replace, the
//! terminal-line rule — and it is NOT a scan finding: the scan
//! still reports the orphan, the repair decides. Fail-closed: an
//! unreadable current manifest means no byte-match repair (no
//! assumption). At move time BOTH files are re-read and
//! compared together — a current that changed between the scan
//! and the move refuses the move on the same `orphan_changed`
//! path — and re-read AGAIN directly after the audit line and
//! immediately before the move (council 76, condition 2: the
//! line write is disk I/O, and the window it opens is narrowed,
//! not removed). The audit line carries `basis`:
//! `"terminal_line"` or `"byte_match_current"`, so a reader can
//! tell which rule authorized the move — and, on the byte-match
//! path only, `current_fingerprint`: the current's hash as read
//! at move time (council 76, idea 1), so the byte-match claim
//! stays checkable from the log alone. The QUARANTINE is
//! excluded from byte-match (council 76, condition 1): every
//! byte-matching quarantine necessarily comes from an
//! unknown-outcome recovery — a completed one never leaves a
//! matching quarantine, and AlreadyMatching writes none — so
//! byte-match would fire exactly on the class council 75
//! condition 2 was written to protect. Whether byte-match also
//! lifts council 75 condition 2 for the quarantine was council
//! 76's open question — the council answered NO.
//!
//! The recorded decision (cycle 139, council 76 idea 2 — §29):
//! the mechanized manual path of council 75, condition 4
//! ("inspect, compare hashes, decide, and record the decision").
//! `boot-scan --record-decision <file> --decision keep|delete
//! --reason "..."` records ONE supervisor decision on ONE
//! orphan file in a `guardian.supervisor_decision` audit line
//! (file + version + freshly measured fingerprint + decision +
//! reason + `requested_by` + stamp; no `basis` — a human
//! decision is not a rule). A `keep` writes only the line; a
//! `delete` quarantines the file after the line's facts are
//! known — the soft-delete deed (cycle 138), never a real
//! delete, and the line is written after the move lands, with
//! the quarantine path and the measured destination hash
//! (council 77, condition 1). A `delete` requires the
//! fingerprint the supervisor compared (`--fingerprint`); a
//! decision without a reason is not recorded. Never automatic:
//! no path in this codebase calls it. A move failure writes a
//! `guardian.supervisor_decision_failed` line naming the
//! decision and the error. A decision line that cannot be
//! written after a successful move used to undo the deed
//! (council 78, condition 1) — since §30 the move stands and
//! the sidecar beside the quarantined file is the surviving
//! record (see the §30 section below). The retention clock starts at the quarantine
//! (council 78, condition 2): the move stamps the file's
//! `mtime` with the quarantine time, so the 30-day
//! recoverability promise is measured from the quarantine, in
//! the repair path too. A `keep` is a record for the human
//! and for the reconciler (cycle 140) only: it does not
//! silence the next boot scan — the same orphan, the same
//! exit 3 (council 78, condition 4). Trust limit: the line
//! records that the tool was invoked with these arguments,
//! not that the supervisor inspected or understood anything —
//! `requested_by` is self-asserted, the reason is text as
//! stated, and the fingerprint proves possession of the hash,
//! not that an inspection happened.
//!
//! The decision sidecar and the reconciler (cycle 140, council
//! 78 idea 2 + council 77 idea 1 — §30): a `delete` decision
//! writes, beside the quarantined file, a small JSON record
//! `<quarantine-name>.decision.json` (file + fingerprint +
//! decision + reason + `requested_by` + stamp +
//! `quarantine_path`) — a second record on an independent write
//! path, so the decision survives exactly when the audit line
//! fails. That survival is the point, so it changes council 78,
//! condition 1 IN THE DECISION PATH ONLY: when the audit line
//! cannot be written after a successful delete move, the move
//! STANDS and the sidecar is the surviving record — the error
//! names the line failure and the sidecar path, and the
//! reconciler below explains the quarantine from the sidecar.
//! (The rollback the condition ordered would delete the sidecar
//! with the deed and leave the idea worth nothing; keeping the
//! sidecar while rolling the file back would leave a false
//! record of a delete that was undone. The repair path keeps
//! the rollback — it has no sidecar.) A sidecar that itself
//! cannot be written still refuses the decision with a rollback:
//! a delete with no record anywhere is the silent quarantine
//! condition 1 was written against. `keep` writes no sidecar:
//! it has no quarantined file to sit beside. The purge deletes
//! a quarantined file's companion sidecar with it (the purge
//! line is the record then); a sidecar whose removal fails is a
//! named purge error, never a silent leftover — and the
//! reconciler treats a leftover sidecar as explained by the
//! purge line, so it can never false-fire on one.
//!
//! `boot-scan --reconcile-orphans` (§30) is a read-only
//! comparison of the live position, `orphans/`, the audit lines
//! and the sidecars. It writes nothing — no line, no file — and
//! reports exactly three contradictions:
//! 1. a record without a file — a `guardian.boot_scan` line or
//!    a `guardian.supervisor_decision` (`delete`) line, or a
//!    sidecar, naming a `quarantine_path` whose file is absent
//!    from `orphans/`, with no `guardian.orphan_purged` line
//!    naming the same path. (A `guardian.boot_scan_failed` line
//!    never claims a path: its `quarantine_path` is the
//!    INTENDED path of a move that did not land.)
//! 2. a file without a record — a file in `orphans/` named by no
//!    audit line and no parseable sidecar beside it. (A purge
//!    line does not explain a PRESENT file: it claims a deletion.)
//! 3. a live file missing — a live name absent while its
//!    presence is EXPECTED, and nothing explains the absence.
//!    Presence is expected only when a record says the file
//!    should be there: a pending request owns the snapshot (the
//!    executor writes request → snapshot, so a pending request
//!    without its snapshot is a crash stranding — this one fires
//!    unconditionally, no line explains it); or the latest
//!    recorded decision on the file is `keep`; or a failure line
//!    names the file (`guardian.boot_scan_failed` /
//!    `guardian.supervisor_decision_failed` — the deed did not
//!    land, so the file should still be live.
//!    `guardian.snapshot_delete_failed` names no file and cannot
//!    bind.) An absence is explained by the latest decision
//!    being `delete` (latest-wins, §29's promised rule — a later
//!    `keep` revokes an older `delete`'s explanation), or — when
//!    no decision line names the file — by a `guardian.boot_scan`
//!    line naming it, or by a terminal line
//!    (`guardian.recheck_completed` / `guardian.recheck_cleared`:
//!    consume and clear both delete the recovery files) that
//!    passes the recency rule (council 79, condition 1): no
//!    `definitions.rollback` line in `dashboard.log.jsonl` may
//!    postdate the terminal line, so a terminal line from an
//!    older lifecycle cannot explain a file that vanished after
//!    a newer rollback. Every explained absence names its
//!    explaining record in the report, and every contradiction
//!    names its next step (council 79, condition 4). A
//!    failure line NEVER explains an absence (prep question 2):
//!    it asserts the deed did not happen. `manifest.previous.
//!    json` is never checked (prep question 3). Honest limit:
//!    with no record at all the reconciler cannot know a file
//!    should exist — a fresh data dir with no snapshot and no
//!    lines is clean, not a contradiction; the reconciler
//!    detects contradictions between records and reality, not
//!    between reality and nothing. Every clean report states
//!    this limit in its note (council 79, condition 5). When
//!    the audit log itself is unreadable, the report falls back
//!    to sidecar-only evidence (council 79, idea C): it lists
//!    the sidecars and orphan files, asserts no contradiction
//!    that needs the log, and the exit stays 3. The output also lists every
//!    quarantined file (name + measured fingerprint + age from
//!    `mtime` + `explained_by`: `audit_line` / `sidecar` /
//!    `none`) — that listing IS the `--list-orphans` idea
//!    (council 77 idea 2), merged here instead of a separate
//!    flag: one read-only command answers both questions. No
//!    consumer is auto-invoked: the supervisor's boot routine
//!    calls it by hand (named consumer), same as the purge.
//!
//! Exit 3 at boot (council 75, condition 4): the boot CONTINUES
//! and the finding is logged — a single request removed by hand
//! with an unbound orphan must never brick every boot — but no new
//! rollback starts until the supervisor decides, and the manual
//! path for an unrepairable orphan is: inspect, compare hashes
//! against the terminal lines, decide, and record the decision.
//! The automatic daemon call is a named arrival-day integration
//! item: no consumer is auto-invoked by the supervisor yet
//! (`recheck-consume` itself is manual today).
//!
//! The scanner never touches: the pending request, the current
//! manifest, `manifest.previous.json`, or any existing audit line.
//! Scan-only is the dry run — no separate flag.

use crate::execute::{CURRENT_MANIFEST, PRE_RECOVER_SNAPSHOT, RECHECK_REQUEST, TARGET_SNAPSHOT};
use crate::recheck::{load_recheck_request, sha256_bytes, RecheckRequest, RECHECK_LOG};
use bimo_dashboard::events::append_named_log_line;
use bimo_dashboard::manifest::Manifest;
use bimo_dashboard::rollback::normalize_hash;
use serde_json::json;
use std::fs;
use std::path::Path;

/// One inconsistency the boot scan found. Every variant is loud:
/// the scanner never silently fixes anything, and the only repair
/// path is the terminal-line rule in `repair_boot_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootFinding {
    /// `manifest.target.json` with no pending request. The version
    /// is parsed from the snapshot's own bytes; `None` when the
    /// bytes are not a readable manifest (an unparseable orphan can
    /// never match a terminal line, so it is never repaired). The
    /// fingerprint is the scan-time SHA-256 of the bytes — the
    /// move re-verifies against it, and the audit line records
    /// it; `None` when the bytes could not be read at all.
    OrphanSnapshot {
        version: Option<String>,
        fingerprint: Option<String>,
    },
    /// `manifest.pre-recover.json` with no pending request. Same
    /// shape as the snapshot orphan: version from the bytes,
    /// scan-time fingerprint for the move-time re-verification.
    OrphanPreRecover {
        version: Option<String>,
        fingerprint: Option<String>,
    },
    /// The snapshot's bytes do not hash to the pending request's
    /// gate fingerprint — a drifted snapshot, reported and left
    /// for forensics, never deleted.
    SnapshotMismatch {
        snapshot_fingerprint: String,
        target_fingerprint: String,
    },
    /// A pending legacy request (no `target_fingerprint`) sits
    /// beside a snapshot: the mismatch check could not run, so the
    /// state must not read as clean.
    SnapshotUnverifiable { reason: String },
    /// The snapshot cannot be read next to a pending fingerprinted
    /// request: the mismatch check has no answer. A finding, not a
    /// scan error — the rest of the scan still reports.
    SnapshotUnreadable { detail: String },
    /// An orphan's bytes changed between the scan and the move
    /// attempt: the move is refused and the file stays.
    OrphanChanged { file: String },
    /// A pending request with no matching `definitions.rollback`
    /// audit line (same target version + same stamp), or a
    /// fingerprinted request with no stamp at all — in both cases
    /// the audit check did not run.
    RollbackAuditLineMissing { target_version: String },
    /// A request file exists but cannot be parsed — the snapshot
    /// and audit checks did not run for it.
    RequestUnreadable { detail: String },
}

impl BootFinding {
    /// The bare reason name (for the machine-readable outcome).
    pub fn as_str(&self) -> &'static str {
        match self {
            BootFinding::OrphanSnapshot { .. } => "orphan_snapshot",
            BootFinding::OrphanPreRecover { .. } => "orphan_pre_recover",
            BootFinding::SnapshotMismatch { .. } => "snapshot_mismatch",
            BootFinding::SnapshotUnverifiable { .. } => "snapshot_unverifiable",
            BootFinding::SnapshotUnreadable { .. } => "snapshot_unreadable",
            BootFinding::OrphanChanged { .. } => "orphan_changed",
            BootFinding::RollbackAuditLineMissing { .. } => "rollback_audit_line_missing",
            BootFinding::RequestUnreadable { .. } => "request_unreadable",
        }
    }
}

/// Which rule authorized a repair. An enum, not a string, so the
/// authorization path and the move-time re-verification path
/// cannot drift apart on a typo (council 76, condition 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairBasis {
    TerminalLine,
    ByteMatchCurrent,
}

impl RepairBasis {
    fn as_str(&self) -> &'static str {
        match self {
            RepairBasis::TerminalLine => "terminal_line",
            RepairBasis::ByteMatchCurrent => "byte_match_current",
        }
    }
}

/// What the read-only scan found. `request_pending` is reported so
/// a caller can tell "no request" (clean) from "the scan never
/// looked" — the two must not read alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootScanReport {
    pub findings: Vec<BootFinding>,
    pub request_pending: bool,
}

impl BootScanReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// What `--repair` did. `repaired` names the files quarantined
/// (moved to `orphans/`); `unresolved` is every finding left
/// standing — an empty list with a non-empty `repaired` is a full
/// repair, exit 0. `errors` keeps the loud failures (a move that
/// failed after its audit line, a file that changed mid-repair) so
/// a partial repair never loses its own report to an error return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRepairReport {
    pub repaired: Vec<String>,
    pub unresolved: Vec<BootFinding>,
    pub errors: Vec<String>,
}

/// What `--purge-orphans` did. `purged` names the quarantined
/// files deleted for age; `kept` names the ones still inside
/// retention; `errors` keeps the loud failures (a file that
/// could not be deleted, an entry that is not a file) so a
/// partial purge never loses its own report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootPurgeReport {
    pub purged: Vec<String>,
    pub kept: Vec<String>,
    pub errors: Vec<String>,
}

/// The quarantine subdir inside the data dir. Authorized orphans
/// are moved here, never deleted (cycle 138, council 75 ideas
/// (a)/(b)). The scan never looks inside it: it only reads the
/// two live names in the data-dir root, so a quarantined file
/// can never be reported as an orphan again.
pub const ORPHANS_DIR: &str = "orphans";

/// How long a quarantined orphan stays recoverable by hand:
/// 30 days. Only the supervisor's purge removes older files,
/// one audit line per file, never silently.
pub const QUARANTINE_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;

/// The dated quarantine name for an orphan: the original file
/// name plus the repair stamp, so the bytes stay identifiable
/// and two quarantines of one file never collide.
fn quarantine_name(file_name: &str, ts: i64) -> String {
    format!("{file_name}.{ts}.orphan")
}

/// Move an authorized orphan atomically (same-disk rename)
/// into `orphans/` and return its relative quarantine path
/// (`orphans/<name>`), for the audit line. The directory is
/// created on demand — an unauthorized repair writes nothing,
/// so no `orphans/` dir ever appears for a refused orphan.
fn quarantine_orphan(data_dir: &Path, file_name: &str, ts: i64) -> Result<String, String> {
    let dir = data_dir.join(ORPHANS_DIR);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create quarantine dir {}: {e}", dir.display()))?;
    let name = quarantine_name(file_name, ts);
    let dest = dir.join(&name);
    fs::rename(data_dir.join(file_name), &dest).map_err(|e| {
        format!(
            "could not quarantine {} to {}: {e}",
            data_dir.join(file_name).display(),
            dest.display()
        )
    })?;
    // Council 78, condition 2: the retention clock starts at
    // the quarantine, not at the orphan's birth — a rename
    // preserves mtime, so a 29-day-old orphan quarantined today
    // would be purgeable tomorrow, and the 30-day recoverability
    // promise would be false for old orphans exactly. Stamp the
    // destination with the quarantine time (the same `ts` the
    // name carries), so the purge's mtime clock measures from
    // the quarantine. A clock that cannot be set fails the
    // quarantine: the file goes back, and the error names both
    // failures — a deed with a broken clock is refused, never
    // left to be purged early.
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(ts.max(0) as u64);
    if let Err(e) = std::fs::File::options()
        .write(true)
        .open(&dest)
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(at)))
    {
        let msg = format!("could not stamp quarantine time on {}: {e}", dest.display());
        match fs::rename(&dest, data_dir.join(file_name)) {
            Ok(()) => {
                return Err(format!("{msg}; moved back to {file_name}"));
            }
            Err(re) => {
                return Err(format!(
                    "{msg}; could not move it back ({re}) — it sits at {}",
                    dest.display()
                ));
            }
        }
    }
    Ok(format!("{ORPHANS_DIR}/{name}"))
}

/// The suffix of the decision sidecar: a quarantined file
/// `orphans/<name>` carries its decision record beside it at
/// `orphans/<name>.decision.json` (cycle 140, council 78 idea
/// 2, §30). The suffix keeps the pairing visible in a plain
/// directory listing and lets the reconciler find the sidecar
/// from the file name alone.
pub const DECISION_SIDECAR_SUFFIX: &str = ".decision.json";

/// The sidecar path for a quarantined file, relative to the
/// data dir (`orphans/<name>.decision.json`).
fn decision_sidecar_path(quarantine_path: &str) -> String {
    format!("{quarantine_path}{DECISION_SIDECAR_SUFFIX}")
}

/// Write the decision sidecar beside a quarantined file
/// (§30): the file, the fingerprint decided on, the decision,
/// the reason, `requested_by`, the stamp, and the quarantine
/// path it accompanies. A second record on an independent write
/// path — its value is exactly that it survives when the audit
/// line fails, so it is written BEFORE the line is attempted,
/// and a write failure refuses the decision with a rollback
/// (a delete with no record anywhere is the silent quarantine
/// council 78, condition 1 was written against).
fn write_decision_sidecar(
    data_dir: &Path,
    quarantine_path: &str,
    file_name: &str,
    fingerprint: &str,
    decision: SupervisorDecision,
    reason: &str,
    requested_by: &str,
    ts: i64,
) -> Result<String, String> {
    let sidecar = decision_sidecar_path(quarantine_path);
    let content = json!({
        "file": file_name,
        "fingerprint": fingerprint,
        "decision": decision.as_str(),
        "reason": reason,
        "requested_by": requested_by,
        "ts": ts,
        "quarantine_path": quarantine_path,
    });
    fs::write(data_dir.join(&sidecar), format!("{content}\n")).map_err(|e| {
        format!(
            "decision sidecar could not be written at {}: {e}",
            data_dir.join(&sidecar).display()
        )
    })?;
    Ok(sidecar)
}

/// Purge quarantined orphans older than the 30-day retention
/// (cycle 138, council 75 ideas (a)/(b) — the supervisor owns
/// the purge). **The age comes from the file's `mtime`, never
/// from the timestamp in its name** (council 77, condition 3:
/// the name is an identifier, the clock on the file is the age —
/// a renamed or clock-skewed file must not change the verdict).
/// **The clock starts at the quarantine** (council 78,
/// condition 2): `quarantine_orphan` stamps the destination's
/// `mtime` with the quarantine time, so a 29-day-old orphan
/// quarantined today is purgeable in 30 days, not tomorrow —
/// the 30-day recoverability promise is measured from the
/// quarantine, in the repair path and the decision path alike.
/// One `guardian.orphan_purged` audit line per deleted file
/// (name + quarantine path + age + the policy reference
/// `orphan-retention-30d` — council 77, condition 2: the policy
/// is the gate, and the line cites it); a file inside retention
/// is kept and named in the report; an entry that is not a file,
/// or a file whose age cannot be read, is an error and is left
/// in place. A missing `orphans/` dir is a no-op, never an
/// error. The caller is the supervisor's boot routine (named
/// consumer); the daemon wiring is an arrival-day integration
/// item, same as the automatic `boot-scan` call.
pub fn purge_quarantined(
    data_dir: &Path,
    requested_by: &str,
    ts: i64,
) -> Result<BootPurgeReport, String> {
    let mut purged = Vec::new();
    let mut kept = Vec::new();
    let mut errors = Vec::new();
    let dir = data_dir.join(ORPHANS_DIR);
    if !dir.is_dir() {
        return Ok(BootPurgeReport {
            purged,
            kept,
            errors,
        });
    }
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) => {
            return Err(format!(
                "could not list quarantine dir {}: {e}",
                dir.display()
            ));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("could not read a quarantine entry: {e}"));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        // §30: a decision sidecar is a record, not a quarantined
        // orphan — it is never a purge candidate on its own. It
        // goes with its file when the file is purged (below), and
        // a leftover sidecar (removal failed, a named error) is
        // the reconciler's business, explained by the purge line.
        if name.ends_with(DECISION_SIDECAR_SUFFIX) {
            continue;
        }
        if !path.is_file() {
            errors.push(format!(
                "quarantine entry {name} is not a file; left in place"
            ));
            continue;
        }
        let mtime = match entry.metadata().and_then(|m| m.modified()) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!(
                    "could not read the age of quarantined {name}: {e}; left in place"
                ));
                continue;
            }
        };
        let age_secs = match mtime.elapsed() {
            Ok(d) => d.as_secs() as i64,
            // A future mtime (clock moved back): age is negative,
            // so the file is inside retention by construction.
            Err(_) => i64::MIN,
        };
        if age_secs <= QUARANTINE_RETENTION_SECS {
            kept.push(name);
            continue;
        }
        let qpath = format!("{ORPHANS_DIR}/{name}");
        match fs::remove_file(&path) {
            Ok(()) => {
                // §30: the purge owns the end of the quarantined
                // file's lifecycle, so its companion decision
                // sidecar goes with it (the purge line is the
                // record then). A sidecar that cannot be removed
                // is a named error, never a silent leftover — and
                // the file still counts as purged: the deed
                // landed, and the reconciler treats a leftover
                // sidecar as explained by the purge line.
                let sidecar = path.with_file_name(format!("{name}{DECISION_SIDECAR_SUFFIX}"));
                if sidecar.is_file() {
                    if let Err(e) = fs::remove_file(&sidecar) {
                        errors.push(format!(
                            "quarantined {name} was purged but its decision sidecar could not be removed ({}): {e}",
                            sidecar.display()
                        ));
                    }
                }
                let line = json!({
                    "event": "guardian.orphan_purged",
                    "action": "orphan_purged",
                    "file": name,
                    "quarantine_path": qpath,
                    "policy": "orphan-retention-30d",
                    "age_secs": age_secs,
                    "requested_by": requested_by,
                    "ts": ts,
                });
                if let Err(e) = append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()) {
                    errors.push(format!(
                        "quarantined {name} was deleted but its purge line could not be written: {e}"
                    ));
                    continue;
                }
                purged.push(name);
            }
            Err(e) => {
                let msg = format!(
                    "quarantined {name} is older than retention but could not be deleted ({}): {e}",
                    path.display()
                );
                let fl = json!({
                    "event": "guardian.orphan_purge_failed",
                    "action": "orphan_purged",
                    "file": name,
                    "quarantine_path": qpath,
                    "policy": "orphan-retention-30d",
                    "age_secs": age_secs,
                    "error": msg,
                    "requested_by": requested_by,
                    "ts": ts,
                });
                let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
                errors.push(msg);
            }
        }
    }
    Ok(BootPurgeReport {
        purged,
        kept,
        errors,
    })
}
/// A supervisor's recorded decision on one orphan file (cycle
/// 139, council 76 idea 2 — the mechanized manual path of
/// council 75, condition 4: "inspect, compare hashes, decide,
/// and record the decision"). An enum, not a string, so the
/// decision and the deed cannot drift apart on a typo.
/// `keep` records the decision and leaves the file in place;
/// `delete` records the decision and quarantines the file (the
/// soft-delete deed of cycle 138 — the supervisor's purge after
/// 30 days stays the only real delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorDecision {
    Keep,
    Delete,
}

impl SupervisorDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            SupervisorDecision::Keep => "keep",
            SupervisorDecision::Delete => "delete",
        }
    }

    /// Parse the `--decision` value. Anything else is a usage
    /// error in the caller, never a silent default.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "keep" => Some(SupervisorDecision::Keep),
            "delete" => Some(SupervisorDecision::Delete),
            _ => None,
        }
    }
}

/// What `record_supervisor_decision` did. `quarantine_path` and
/// `measured_fingerprint` are set only on a `delete` decision:
/// the path the file was moved to and the destination hash as
/// measured after the move — the same two facts the repair's
/// audit line records (council 77, condition 1).
/// `decision_sidecar` is the §30 sidecar beside the quarantined
/// file (also `delete` only): the second record that survives
/// when the audit line fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorDecisionReport {
    pub file: String,
    pub fingerprint: String,
    pub decision: SupervisorDecision,
    pub reason: String,
    pub requested_by: String,
    pub quarantine_path: Option<String>,
    pub measured_fingerprint: Option<String>,
    pub decision_sidecar: Option<String>,
}

/// Record one supervisor's decision on one orphan file (§29):
/// mechanize the manual path council 75, condition 4 names
/// ("inspect, compare hashes, decide, and record the decision").
/// The supervisor names a single orphan file (`manifest.target.
/// json` or `manifest.pre-recover.json` — bare names only, never
/// a path); the tool re-reads and hashes it fresh at decision
/// time, writes one `guardian.supervisor_decision` audit line
/// (file + version + fingerprint + decision + reason +
/// `requested_by` + stamp — no `basis`: a human decision is
/// not a rule), and — on `delete` only — quarantines the file
/// after the line's facts are known (the line is written after
/// the move, council 77, condition 1: it records the
/// quarantine path and the measured destination hash, never a
/// prediction). **Never automatic**: no path in this codebase
/// calls it — only an explicit supervisor invocation does — and
/// it changes nothing in `scan_boot_state` or
/// `repair_boot_state`.
///
/// Fail-closed refusals (no write of any kind):
/// - the named file is not one of the two orphan names, or is
///   not an orphan (a pending request owns it, or it does not
///   exist), or its bytes are unparseable/unreadable (no
///   version or fingerprint to bind the decision to);
/// - the bytes changed between the scan and the decision
///   (re-verified fresh, same as the repair);
/// - an expected fingerprint was given and does not match the
///   freshly read bytes;
/// - a `delete` decision with no expected fingerprint: the
///   fingerprint the supervisor compared is the confirmation —
///   a destructive decision without it is refused (a `keep`
///   needs none, it changes nothing);
/// - an empty reason: a decision without a reason is not
///   recorded.
///
/// A move failure after the decision is a loud failure, never
/// a silent one: a `guardian.supervisor_decision_failed` line
/// names the decision and the error (so the decision stays on
/// record even when its deed did not land), and the error is
/// returned — the same pattern as `boot_scan_failed`. A
/// decision line that cannot be written after a successful
/// move NO LONGER undoes the deed (§30, cycle 140 — council
/// 78, condition 1 is superseded in this path by the sidecar):
/// the move stands, the sidecar beside the quarantined file is
/// the surviving record, and the error names the line failure
/// and the sidecar path. The same rollback still applies to
/// the repair's line (the defect lives there in the same shape,
/// and the repair has no sidecar).
pub fn record_supervisor_decision(
    data_dir: &Path,
    file_name: &str,
    decision: SupervisorDecision,
    reason: &str,
    expected_fingerprint: Option<&str>,
    requested_by: &str,
    ts: i64,
) -> Result<SupervisorDecisionReport, String> {
    if file_name != TARGET_SNAPSHOT && file_name != PRE_RECOVER_SNAPSHOT {
        return Err(format!(
            "{file_name} is not an orphan file: only {TARGET_SNAPSHOT} and {PRE_RECOVER_SNAPSHOT} take a recorded decision"
        ));
    }
    if reason.is_empty() {
        return Err("a supervisor decision without a reason is not recorded".to_string());
    }
    if matches!(decision, SupervisorDecision::Delete) && expected_fingerprint.is_none() {
        return Err(
            "a delete decision requires --fingerprint: the fingerprint the supervisor compared is the confirmation"
                .to_string(),
        );
    }
    // The file must be an orphan RIGHT NOW: a pending request
    // owns it, or it does not exist, and the scan says so — the
    // decision never reaches a live file.
    let scan = scan_boot_state(data_dir)?;
    let (version, fingerprint) = scan.findings.iter().find_map(|f| match f {
        BootFinding::OrphanSnapshot {
            version,
            fingerprint,
        } if file_name == TARGET_SNAPSHOT => Some((version.clone(), fingerprint.clone())),
        BootFinding::OrphanPreRecover {
            version,
            fingerprint,
        } if file_name == PRE_RECOVER_SNAPSHOT => Some((version.clone(), fingerprint.clone())),
        _ => None,
    }).ok_or_else(|| {
        format!("{file_name} is not an orphan in this data dir: a pending request may own it, or it does not exist")
    })?;
    let Some(version) = version else {
        // Unparseable orphan: no version to name in the decision
        // line, so no decision binds to it — same fail-closed
        // rule as the repair.
        return Err(format!(
            "{file_name} is an orphan but its bytes do not parse as a manifest: no version to record"
        ));
    };
    let Some(fingerprint) = fingerprint else {
        // Unreadable orphan bytes: no fingerprint to re-verify
        // or record — never a decision candidate.
        return Err(format!(
            "{file_name} is an orphan but its bytes could not be read: no fingerprint to record"
        ));
    };
    // Re-verify at decision time: the bytes must still be the
    // bytes the scan found — a changed file refuses the
    // decision, never records on stale bytes.
    if !verify_unchanged(&data_dir.join(file_name), &fingerprint) {
        return Err(format!(
            "{file_name} changed between scan and decision; no decision recorded"
        ));
    }
    // An expected fingerprint that does not match the freshly
    // read bytes refuses the decision: the supervisor compared
    // something else.
    if let Some(expected) = expected_fingerprint {
        if normalize_hash(expected) != normalize_hash(&fingerprint) {
            return Err(format!(
                "{file_name} hashes to {fingerprint}, not to the fingerprint given: no decision recorded"
            ));
        }
    }
    // A failure-line builder, shared by the failures below. The
    // decision is named in it, so a failed deed never loses
    // the decision itself from the trail.
    let fail_line = |error: String| {
        json!({
            "event": "guardian.supervisor_decision_failed",
            "action": "supervisor_decision",
            "file": file_name,
            "target_version": version,
            "fingerprint": fingerprint,
            "decision": decision.as_str(),
            "reason": reason,
            "error": error,
            "requested_by": requested_by,
            "ts": ts,
        })
    };
    // The deed (delete only): quarantine, never a real delete
    // (cycle 138). The line is written only after the move
    // lands and the destination is measured — council 77,
    // condition 1: a line records observed facts, never a
    // prediction. A keep decision has no deed: its line is the
    // whole record.
    //
    // §30: the decision sidecar is written after the move lands
    // and is measured, BEFORE the audit line is attempted — its
    // value is exactly that it survives when the line fails, so
    // a sidecar failure refuses the decision with a rollback
    // (a delete with no record anywhere is the silent
    // quarantine), while a LINE failure now keeps the move and
    // the sidecar (council 78, condition 1 is superseded in
    // this path only — the repair path keeps the rollback, it
    // has no sidecar).
    let (quarantine_path, measured, decision_sidecar) = match decision {
        SupervisorDecision::Keep => (None, None, None),
        SupervisorDecision::Delete => {
            let qpath = format!("{ORPHANS_DIR}/{}", quarantine_name(file_name, ts));
            let landed = match quarantine_orphan(data_dir, file_name, ts) {
                Ok(landed) => {
                    debug_assert_eq!(landed, qpath);
                    landed
                }
                Err(e) => {
                    let msg = format!(
                        "{file_name} could not be quarantined ({}): {e}",
                        data_dir.join(file_name).display()
                    );
                    let fl = fail_line(msg.clone());
                    let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
                    return Err(msg);
                }
            };
            let measured = measure_quarantined(data_dir, &landed);
            let matches = measured
                .as_ref()
                .map(|fp| normalize_hash(fp) == normalize_hash(&fingerprint))
                .unwrap_or(false);
            if !matches {
                // The bytes that landed are not the bytes that
                // were decided on: try to put the file back
                // where it was, so the next boot sees the same
                // orphan instead of a wrong quarantine.
                let back = fs::rename(data_dir.join(&landed), data_dir.join(file_name));
                let msg = match (&measured, back) {
                    (Some(fp), Ok(())) => format!(
                        "quarantined {file_name} measured {fp}, expected {fingerprint}; moved back to place"
                    ),
                    (Some(fp), Err(e)) => format!(
                        "quarantined {file_name} measured {fp}, expected {fingerprint}; could not move it back ({e}) — it sits at {landed}"
                    ),
                    (None, Ok(())) => format!(
                        "quarantined {file_name} could not be re-read after the move; moved back to place"
                    ),
                    (None, Err(e)) => format!(
                        "quarantined {file_name} could not be re-read after the move, and could not be moved back ({e}) — it sits at {landed}"
                    ),
                };
                let fl = fail_line(msg.clone());
                let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
                return Err(msg);
            }
            // The sidecar goes down before the line is attempted:
            // if it cannot be written, the decision is refused
            // and the file goes back — a delete whose only record
            // would be a line that may yet fail is not recorded.
            let sidecar = match write_decision_sidecar(
                data_dir,
                &landed,
                file_name,
                &fingerprint,
                decision,
                reason,
                requested_by,
                ts,
            ) {
                Ok(s) => s,
                Err(e) => {
                    let back = fs::rename(data_dir.join(&landed), data_dir.join(file_name));
                    let msg = match back {
                        Ok(()) => format!(
                            "{e}; the file was moved back to {file_name} — retry the decision"
                        ),
                        Err(re) => format!(
                            "{e}; the file could not be moved back ({re}) — it sits at {landed}"
                        ),
                    };
                    let fl = fail_line(msg.clone());
                    let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
                    return Err(msg);
                }
            };
            (Some(qpath), measured, Some(sidecar))
        }
    };
    // Only now is the decision line written — with the
    // quarantine path and the measured destination hash on a
    // delete, so the log alone proves where the bytes went.
    let mut line = json!({
        "event": "guardian.supervisor_decision",
        "action": "supervisor_decision",
        "file": file_name,
        "target_version": version,
        "fingerprint": fingerprint,
        "decision": decision.as_str(),
        "reason": reason,
        "requested_by": requested_by,
        "ts": ts,
    });
    if let Some(qp) = &quarantine_path {
        line["quarantine_path"] = json!(qp);
    }
    if let Some(m) = &measured {
        line["measured_fingerprint"] = json!(m);
    }
    // §30: the line failure no longer undoes the deed in this
    // path — council 78, condition 1 is superseded here by the
    // sidecar (see the module docs): the move stands, the
    // sidecar beside the quarantined file is the surviving
    // record, and the error names both the line failure and
    // where that record lives, so the supervisor can retry the
    // LINE (or read the sidecar) instead of re-deciding a deed
    // that already landed. A keep has no deed and no sidecar:
    // its line failure is a plain refusal, and the file never
    // moved.
    if let Err(e) = append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()) {
        if let Some(sidecar) = &decision_sidecar {
            let landed = quarantine_path.as_deref().unwrap_or("orphans/");
            return Err(format!(
                "decision line could not be written ({e}); the file now sits at {landed} and the decision survives in its sidecar at {sidecar} — retry the line with boot-scan --replay-decision-line {landed}, not the decision"
            ));
        }
        return Err(e.to_string());
    }
    Ok(SupervisorDecisionReport {
        file: file_name.to_string(),
        fingerprint,
        decision,
        reason: reason.to_string(),
        requested_by: requested_by.to_string(),
        quarantine_path,
        measured_fingerprint: measured,
        decision_sidecar,
    })
}

/// Re-write a decision line from its sidecar (§30, council 79
/// condition 2): after a decision-line write failure the move
/// stands and the sidecar survives — the supervisor replays the
/// LINE (never the decision) from the sidecar beside the
/// quarantined file. The line is rebuilt from the sidecar's
/// fields plus the version parsed from the quarantined bytes
/// (the sidecar carries no version); the fingerprint is
/// re-verified against the quarantined bytes, and a line that
/// already names this quarantine path refuses the replay — the
/// same decision is never recorded twice. Only a `delete`
/// decision can be replayed: only a delete has a quarantine and
/// a sidecar. The line carries the sidecar's ts, so the decision
/// keeps its place in the latest-wins ordering, and a
/// `"replayed": true` field marks the late write in the trail.
/// The replay is itself retryable: a failed append leaves the
/// sidecar in place and no line behind.
pub fn replay_decision_line(
    data_dir: &Path,
    quarantine_path: &str,
) -> Result<SupervisorDecisionReport, String> {
    let name = quarantine_path
        .strip_prefix(&format!("{ORPHANS_DIR}/"))
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .ok_or_else(|| {
            format!("{quarantine_path} is not a quarantine path under {ORPHANS_DIR}/")
        })?;
    if name.ends_with(DECISION_SIDECAR_SUFFIX) {
        return Err(format!(
            "{quarantine_path} is a sidecar, not a quarantined file: name the file, not its sidecar"
        ));
    }
    let qfile = data_dir.join(quarantine_path);
    if !qfile.is_file() {
        return Err(format!("no quarantined file at {quarantine_path}"));
    }
    let sidecar_path = decision_sidecar_path(quarantine_path);
    let sidecar_text = fs::read_to_string(data_dir.join(&sidecar_path))
        .map_err(|e| format!("decision sidecar {sidecar_path} could not be read: {e}"))?;
    let sidecar: serde_json::Value = serde_json::from_str(&sidecar_text)
        .map_err(|e| format!("decision sidecar {sidecar_path} does not parse: {e}"))?;
    let get_str = |k: &str| {
        sidecar
            .get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    let file = get_str("file").ok_or_else(|| format!("sidecar {sidecar_path} names no file"))?;
    let fingerprint = get_str("fingerprint")
        .ok_or_else(|| format!("sidecar {sidecar_path} names no fingerprint"))?;
    let decision_str =
        get_str("decision").ok_or_else(|| format!("sidecar {sidecar_path} names no decision"))?;
    let decision = SupervisorDecision::parse(&decision_str).ok_or_else(|| {
        format!("sidecar {sidecar_path} names an unknown decision {decision_str:?}")
    })?;
    if !matches!(decision, SupervisorDecision::Delete) {
        return Err(format!(
            "sidecar {sidecar_path} records a {decision_str} decision: only a delete decision has a quarantine to replay"
        ));
    }
    let reason = get_str("reason").unwrap_or_default();
    let requested_by = get_str("requested_by").unwrap_or_else(|| "supervisor".to_string());
    let ts = sidecar
        .get("ts")
        .and_then(|t| t.as_i64())
        .ok_or_else(|| format!("sidecar {sidecar_path} names no ts"))?;
    let named = get_str("quarantine_path");
    if named.as_deref() != Some(quarantine_path) {
        return Err(format!(
            "sidecar {sidecar_path} names quarantine_path {named:?}, not {quarantine_path}"
        ));
    }
    // The quarantined bytes are the authority: they must hash to
    // the sidecar's fingerprint and parse to a version — the line
    // needs a target_version the sidecar does not carry.
    let bytes = fs::read(&qfile)
        .map_err(|e| format!("quarantined {quarantine_path} could not be read: {e}"))?;
    let measured = sha256_bytes(&bytes);
    if normalize_hash(&measured) != normalize_hash(&fingerprint) {
        return Err(format!(
            "quarantined {quarantine_path} hashes to {measured}, not to the sidecar's {fingerprint}: no line replayed"
        ));
    }
    let version = String::from_utf8(bytes)
        .ok()
        .and_then(|t| Manifest::parse(&t).ok())
        .map(|m| m.version)
        .ok_or_else(|| {
            format!(
                "quarantined {quarantine_path} does not parse as a manifest: no version to record"
            )
        })?;
    // Idempotency: a decision line already naming this path
    // means the line was already replayed — record it once. A
    // missing log is an empty trail (no line can name the path);
    // an unreadable one refuses the replay, since the check
    // cannot run.
    let log_text = match fs::read_to_string(data_dir.join(RECHECK_LOG)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "audit log {} could not be read to check for an existing line: {e}",
                data_dir.join(RECHECK_LOG).display()
            ));
        }
    };
    for line in log_text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("event").and_then(|e| e.as_str()) == Some("guardian.supervisor_decision")
            && v.get("quarantine_path").and_then(|q| q.as_str()) == Some(quarantine_path)
        {
            return Err(format!(
                "a decision line already names {quarantine_path}: the line was already replayed"
            ));
        }
    }
    let line = json!({
        "event": "guardian.supervisor_decision",
        "action": "supervisor_decision",
        "file": file,
        "target_version": version,
        "fingerprint": fingerprint,
        "decision": decision.as_str(),
        "reason": reason,
        "requested_by": requested_by,
        "ts": ts,
        "quarantine_path": quarantine_path,
        "measured_fingerprint": measured,
        "replayed": true,
    });
    append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()).map_err(|e| {
        format!("replayed decision line could not be written ({e}); the sidecar survives at {sidecar_path} — retry the replay, not the decision")
    })?;
    Ok(SupervisorDecisionReport {
        file,
        fingerprint,
        decision,
        reason,
        requested_by,
        quarantine_path: Some(quarantine_path.to_string()),
        measured_fingerprint: Some(measured),
        decision_sidecar: Some(sidecar_path),
    })
}

/// One contradiction the reconciler found (§30). `file` is the
/// live name where the contradiction is about a live file, or
/// the quarantined name's live prefix where it is about a
/// quarantine; `quarantine_path` is set for the two quarantine
/// kinds; `fingerprint` is the claiming line's or the measured
/// file's hash where one is known. `next_step` is the
/// supervisor's next step for this kind (§30, council 79
/// condition 4): a named order of work, not a diagnosis alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileContradiction {
    pub kind: ReconcileKind,
    pub file: String,
    pub quarantine_path: Option<String>,
    pub fingerprint: Option<String>,
    pub detail: String,
    pub next_step: String,
}

/// Kind of a reconciliation contradiction (§30): a record
/// without a file, a file without a record, or a live file
/// missing while a record says it should be there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileKind {
    LineWithoutFile,
    FileWithoutLine,
    LiveFileMissing,
}

impl ReconcileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReconcileKind::LineWithoutFile => "line_without_file",
            ReconcileKind::FileWithoutLine => "file_without_line",
            ReconcileKind::LiveFileMissing => "live_file_missing",
        }
    }

    /// The supervisor's next step for this kind (§30, council 79
    /// condition 4). The live-file-missing kind overrides this
    /// per expectation (pending / keep / failure) at the call
    /// site, where the expectation is known.
    pub fn next_step(&self) -> &'static str {
        match self {
            ReconcileKind::LineWithoutFile => "verify the purge: if the file was purged deliberately, append a guardian.orphan_purged line naming this quarantine path; otherwise treat the record as pointing at a lost file and investigate the disk",
            ReconcileKind::FileWithoutLine => "record a decision on the file with boot-scan --record-decision, or purge it deliberately with --purge-orphans; do not delete it by hand until a line names it",
            ReconcileKind::LiveFileMissing => "if a request is pending, re-run the rollback that owns the snapshot; if the latest decision is keep, restore the file from its quarantine copy; otherwise check whether the file was deleted by hand",
        }
    }
}

/// What explained a live file's absence (§30, council 79
/// condition 1): the explaining record, named so the supervisor
/// can judge it — the `delete` decision, a `boot_scan` line, or
/// a terminal line that passed the recency rule. `event` is the
/// line's event; `ts`, `target_version` and `target_fingerprint`
/// are the line's own fields where the line carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainedAbsence {
    pub file: String,
    pub explained_by: &'static str,
    pub event: String,
    pub ts: Option<i64>,
    pub target_version: Option<String>,
    pub target_fingerprint: Option<String>,
}

/// The evidence a reconcile report rests on (§30, council 79
/// idea C): `Full` when the audit log was readable (a missing
/// log is an empty trail, still full evidence), `SidecarOnly`
/// when it was not — the report then lists sidecars and orphan
/// files only, asserts no contradiction that needs the log, and
/// the exit stays 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileEvidence {
    Full,
    SidecarOnly,
}

impl ReconcileEvidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReconcileEvidence::Full => "full",
            ReconcileEvidence::SidecarOnly => "sidecar_only",
        }
    }
}

/// What "clean" means (§30, council 79 condition 5): no record
/// contradicts the observed state. A file with no record at all
/// cannot be proven present — the note rides on every report so
/// a clean verdict is never read as proof of presence.
pub const RECONCILE_CLEAN_NOTE: &str = "clean means no record contradicts the observed state; a file with no record at all cannot be proven present";

/// One quarantined file as the reconciler lists it (§30 — the
/// merged `--list-orphans`, council 77 idea 2): the name, the
/// measured fingerprint, the age from `mtime`, and which record
/// explains it (`audit_line` / `sidecar` / `none`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanListing {
    pub name: String,
    pub quarantine_path: String,
    pub fingerprint: Option<String>,
    pub age_secs: Option<i64>,
    pub explained_by: &'static str,
}

/// What `--reconcile-orphans` found. `warnings` names what the
/// reconciler could not read (an unparseable log line, an
/// unparseable sidecar, a non-file entry in `orphans/`) — a
/// warning is not a contradiction, but the check that produced
/// it did not run. `explained` names the live absences the
/// reconciler explained, with the explaining record (council 79,
/// condition 1); `evidence` says whether the report rests on the
/// full trail or on sidecars alone (council 79, idea C); `note`
/// states what "clean" means (council 79, condition 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub contradictions: Vec<ReconcileContradiction>,
    pub orphans: Vec<OrphanListing>,
    pub warnings: Vec<String>,
    pub explained: Vec<ExplainedAbsence>,
    pub evidence: ReconcileEvidence,
    pub note: &'static str,
}

impl ReconcileReport {
    pub fn is_clean(&self) -> bool {
        self.contradictions.is_empty()
    }
}

/// The live name a dated quarantine name came from:
/// `manifest.target.json.1795953600.orphan` →
/// `manifest.target.json`. The dated stamp is the last
/// dot-segment before `.orphan`; a name that does not parse
/// that way keeps its full name (the reconciler never guesses
/// a live name it cannot derive).
fn live_name_of_quarantine(name: &str) -> String {
    let Some(base) = name.strip_suffix(".orphan") else {
        return name.to_string();
    };
    match base.rfind('.') {
        Some(i)
            if base[i + 1..].chars().all(|c| c.is_ascii_digit()) && !base[i + 1..].is_empty() =>
        {
            base[..i].to_string()
        }
        _ => name.to_string(),
    }
}

/// Reconcile the orphan trail (§30): compare the live position,
/// `orphans/`, the audit lines in `recheck.log.jsonl` and the
/// decision sidecars, and report the three contradictions. Read
/// only — it writes nothing, not even a log file. Returns `Err`
/// only when the reconciliation itself cannot run (an unreadable
/// quarantine dir); an unparseable line or sidecar is a warning,
/// and the check it belonged to treats the record as absent.
/// An unreadable audit log no longer stops the reconciliation
/// (§30, council 79 idea C): the report falls back to
/// sidecar-only evidence — it lists the sidecars and orphan
/// files, asserts no contradiction that needs the log, and the
/// exit stays 3.
///
/// The three contradictions, and what explains each absence:
/// 1. record without a file — a success line (`guardian.
///    boot_scan`, `guardian.supervisor_decision` with decision
///    `delete`) or a sidecar naming a `quarantine_path` whose
///    file is absent, with no `guardian.orphan_purged` line
///    naming the same path. A failure line never claims a path.
/// 2. file without a record — a file in `orphans/` named by no
///    success line and no parseable sidecar beside it.
/// 3. live file missing — a live name absent while its presence
///    is expected (a pending request owns the snapshot; the
///    latest decision is `keep`; a failure line names the
///    file), and nothing explains it (the latest decision is
///    `delete`; or, with no decision line for the file, a
///    `guardian.boot_scan` line naming it or a terminal line
///    `guardian.recheck_completed` / `guardian.recheck_cleared`
///    that passes the recency rule — §30, council 79 condition
///    1: no `definitions.rollback` line in `dashboard.log.jsonl`
///    may postdate the terminal line, so a terminal line from an
///    older lifecycle cannot explain a file that vanished after
///    a newer rollback). Every explained absence names its
///    explaining record in the report. Every contradiction names
///    its next step (§30, council 79 condition 4). A pending
///    request's missing snapshot fires unconditionally: no line
///    explains a snapshot the current request is owed. A failure
///    line never explains an absence. `manifest.previous.json`
///    is never checked.
pub fn reconcile_orphans(data_dir: &Path) -> Result<ReconcileReport, String> {
    let mut contradictions = Vec::new();
    let mut warnings = Vec::new();
    let mut explained: Vec<ExplainedAbsence> = Vec::new();

    // The audit lines. A missing log is an empty trail (a fresh
    // dir); an unreadable one falls back to sidecar-only
    // evidence (council 79, idea C) instead of stopping the
    // reconciliation — the checks below that need the log are
    // skipped, not assumed empty.
    let (log_text, evidence) = match fs::read_to_string(data_dir.join(RECHECK_LOG)) {
        Ok(t) => (t, ReconcileEvidence::Full),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (String::new(), ReconcileEvidence::Full)
        }
        Err(e) => {
            warnings.push(format!(
                "audit log {} could not be read ({e}); this report is sidecar-only evidence — expectations from the log (keep decisions, failure lines) could not be checked",
                data_dir.join(RECHECK_LOG).display()
            ));
            (String::new(), ReconcileEvidence::SidecarOnly)
        }
    };
    // Claims and expectations, gathered in one pass over the
    // lines. A line that does not parse is a warning, not a
    // contradiction — the record it carried is treated as
    // absent, and the warning says which check lost it.
    let mut claims: std::collections::HashMap<String, (String, Option<String>)> =
        std::collections::HashMap::new();
    let mut purge_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut boot_scan_records: std::collections::HashMap<
        String,
        (i64, Option<String>, Option<String>),
    > = std::collections::HashMap::new();
    let mut decisions: std::collections::HashMap<
        String,
        (i64, SupervisorDecision, Option<String>, Option<String>),
    > = std::collections::HashMap::new();
    let mut failure_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut terminal_lines: Vec<TerminalLine> = Vec::new();
    for (n, line) in log_text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                warnings.push(format!(
                    "audit log line {} does not parse as JSON; treated as absent",
                    n + 1
                ));
                continue;
            }
        };
        let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
        let file = v
            .get("file")
            .and_then(|f| f.as_str())
            .unwrap_or("")
            .to_string();
        let ts = v.get("ts").and_then(|t| t.as_i64()).unwrap_or(0);
        match event {
            "guardian.boot_scan" => {
                let fp = v
                    .get("deleted_fingerprint")
                    .or_else(|| v.get("measured_fingerprint"))
                    .and_then(|f| f.as_str())
                    .map(|s| s.to_string());
                if !file.is_empty() {
                    let cur = boot_scan_records
                        .get(&file)
                        .map(|(t, _, _)| *t)
                        .unwrap_or(i64::MIN);
                    if ts >= cur {
                        boot_scan_records.insert(
                            file.clone(),
                            (
                                ts,
                                v.get("target_version")
                                    .and_then(|t| t.as_str())
                                    .map(|s| s.to_string()),
                                fp.clone(),
                            ),
                        );
                    }
                }
                if let Some(qp) = v.get("quarantine_path").and_then(|q| q.as_str()) {
                    claims
                        .entry(qp.to_string())
                        .or_insert_with(|| (file.clone(), fp));
                }
            }
            "guardian.supervisor_decision" => {
                if let Some(d) = v.get("decision").and_then(|d| d.as_str()) {
                    if let Some(dec) = SupervisorDecision::parse(d) {
                        if !file.is_empty() {
                            let cur = decisions
                                .get(&file)
                                .map(|(t, _, _, _)| *t)
                                .unwrap_or(i64::MIN);
                            if ts >= cur {
                                decisions.insert(
                                    file.clone(),
                                    (
                                        ts,
                                        dec,
                                        v.get("target_version")
                                            .and_then(|t| t.as_str())
                                            .map(|s| s.to_string()),
                                        v.get("fingerprint")
                                            .or_else(|| v.get("measured_fingerprint"))
                                            .and_then(|f| f.as_str())
                                            .map(|s| s.to_string()),
                                    ),
                                );
                            }
                        }
                    } else {
                        warnings.push(format!(
                            "audit log line {} names an unknown decision {d:?}; treated as absent",
                            n + 1
                        ));
                    }
                }
                if v.get("decision").and_then(|d| d.as_str()) == Some("delete") {
                    if let Some(qp) = v.get("quarantine_path").and_then(|q| q.as_str()) {
                        let fp = v
                            .get("measured_fingerprint")
                            .or_else(|| v.get("fingerprint"))
                            .and_then(|f| f.as_str())
                            .map(|s| s.to_string());
                        claims
                            .entry(qp.to_string())
                            .or_insert_with(|| (file.clone(), fp));
                    }
                }
            }
            "guardian.orphan_purged" => {
                if let Some(qp) = v.get("quarantine_path").and_then(|q| q.as_str()) {
                    purge_paths.insert(qp.to_string());
                }
            }
            "guardian.boot_scan_failed" | "guardian.supervisor_decision_failed" => {
                // The deed did not land, so the file should still
                // be live — a presence expectation, never an
                // explanation (and its quarantine_path, where the
                // line has one, is the INTENDED path, never a
                // claim: the repair's fail line says so).
                if !file.is_empty() {
                    failure_files.insert(file);
                }
            }
            "guardian.recheck_completed" | "guardian.recheck_cleared" => {
                // Consume and clear both delete the recovery
                // files after this line — the only audited
                // operation that removes a live file without a
                // boot_scan or decision line. The line is kept
                // whole (event + ts + version + fingerprint)
                // for the recency rule (§30, council 79
                // condition 1): only a terminal line no
                // rollback postdates explains an absence.
                terminal_lines.push(TerminalLine {
                    event: event.to_string(),
                    ts,
                    target_version: v
                        .get("target_version")
                        .and_then(|t| t.as_str())
                        .map(|s| s.to_string()),
                    target_fingerprint: v
                        .get("target_fingerprint")
                        .and_then(|t| t.as_str())
                        .map(|s| s.to_string()),
                });
            }
            _ => {}
        }
    }

    let request_pending = data_dir.join(RECHECK_REQUEST).exists();

    // The quarantined files and their sidecars. A sidecar is a
    // record, not an orphan: it is collected for pairing and
    // never listed as a file without a record.
    let mut orphan_files: Vec<(String, Option<String>, Option<i64>)> = Vec::new();
    let mut sidecars: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    let qdir = data_dir.join(ORPHANS_DIR);
    if qdir.is_dir() {
        let entries = fs::read_dir(&qdir)
            .map_err(|e| format!("could not list quarantine dir {}: {e}", qdir.display()))?;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    warnings.push(format!("could not read a quarantine entry: {e}"));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if name.ends_with(DECISION_SIDECAR_SUFFIX) {
                let orphan_name = name
                    .strip_suffix(DECISION_SIDECAR_SUFFIX)
                    .unwrap()
                    .to_string();
                match fs::read_to_string(&path)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                {
                    Some(v) => {
                        sidecars.insert(orphan_name, v);
                    }
                    None => {
                        warnings.push(format!(
                            "decision sidecar {name} does not parse; treated as absent"
                        ));
                    }
                }
                continue;
            }
            if !path.is_file() {
                warnings.push(format!(
                    "quarantine entry {name} is not a file; left out of the reconciliation"
                ));
                continue;
            }
            let fingerprint = fs::read(&path).ok().map(|b| sha256_bytes(&b));
            let age_secs = path
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs() as i64);
            orphan_files.push((name, fingerprint, age_secs));
        }
    }

    // A sidecar explains the file it sits beside only when the
    // quarantine path it names agrees with the file — a sidecar
    // naming another path is a stale or mismatched record, not
    // an explanation.
    let mut sidecar_explains: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (orphan_name, v) in &sidecars {
        let qpath = format!("{ORPHANS_DIR}/{orphan_name}");
        let named = v.get("quarantine_path").and_then(|q| q.as_str());
        match named {
            None => {
                sidecar_explains.insert(qpath);
            }
            Some(p) if p == qpath => {
                sidecar_explains.insert(qpath);
            }
            Some(p) => {
                warnings.push(format!(
                    "decision sidecar for {orphan_name} names quarantine_path {p}, not {qpath}; treated as absent"
                ));
            }
        }
    }

    // Contradiction 1: a record without a file. Every claimed
    // path — from a success line, or from a sidecar whose file
    // is gone — must either exist or have a purge line.
    let mut claimed_paths: std::collections::HashMap<String, (String, Option<String>)> =
        claims.clone();
    for (orphan_name, v) in &sidecars {
        let qpath = format!("{ORPHANS_DIR}/{orphan_name}");
        if !data_dir.join(&qpath).is_file() {
            let fp = v
                .get("fingerprint")
                .and_then(|f| f.as_str())
                .map(|s| s.to_string());
            let file = v
                .get("file")
                .and_then(|f| f.as_str())
                .unwrap_or("")
                .to_string();
            claimed_paths.entry(qpath).or_insert_with(|| (file, fp));
        }
    }
    let mut claimed_sorted: Vec<_> = claimed_paths.iter().collect();
    claimed_sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (qpath, (file, fp)) in claimed_sorted {
        if data_dir.join(qpath).is_file() {
            continue;
        }
        if purge_paths.contains(qpath) {
            continue;
        }
        if evidence == ReconcileEvidence::SidecarOnly {
            // No purge line can be checked without the log, so
            // a sidecar without its file is a warning here, not
            // a contradiction — the purge may have taken it.
            warnings.push(format!(
                "decision sidecar names quarantined {qpath} but the file is absent and the audit log is unreadable, so a purge line cannot be checked"
            ));
            continue;
        }
        contradictions.push(ReconcileContradiction {
            kind: ReconcileKind::LineWithoutFile,
            file: if file.is_empty() {
                live_name_of_quarantine(
                    qpath
                        .strip_prefix(&format!("{ORPHANS_DIR}/"))
                        .unwrap_or(qpath),
                )
            } else {
                file.clone()
            },
            quarantine_path: Some(qpath.clone()),
            fingerprint: fp.clone(),
            detail: format!(
                "a record names quarantined {qpath} but the file is absent and no purge line names it"
            ),
            next_step: ReconcileKind::LineWithoutFile.next_step().to_string(),
        });
    }

    // Contradiction 2: a file without a record — and the listing
    // the merged --list-orphans answers with.
    let mut orphans = Vec::new();
    let mut orphan_sorted = orphan_files.clone();
    orphan_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, fingerprint, age_secs) in orphan_sorted {
        let qpath = format!("{ORPHANS_DIR}/{name}");
        let explained_by = if claims.contains_key(&qpath) {
            "audit_line"
        } else if sidecar_explains.contains(&qpath) {
            "sidecar"
        } else {
            "none"
        };
        if explained_by == "none" && evidence == ReconcileEvidence::Full {
            contradictions.push(ReconcileContradiction {
                kind: ReconcileKind::FileWithoutLine,
                file: live_name_of_quarantine(&name),
                quarantine_path: Some(qpath.clone()),
                fingerprint: fingerprint.clone(),
                detail: format!("quarantined {qpath} is named by no audit line and no sidecar"),
                next_step: ReconcileKind::FileWithoutLine.next_step().to_string(),
            });
        }
        orphans.push(OrphanListing {
            name,
            quarantine_path: qpath,
            fingerprint,
            age_secs,
            explained_by,
        });
    }

    // Contradiction 3: a live file missing while a record says
    // it should be there. A pending request's snapshot fires
    // unconditionally — no line explains a snapshot the current
    // request is owed. Otherwise the latest decision governs
    // (latest-wins): a `delete` explains the absence, a `keep`
    // expects the file; with no decision line for the file, a
    // boot_scan line or a terminal line explains it — and a
    // terminal line explains only when it passes the recency
    // rule (§30, council 79 condition 1): no rollback line may
    // postdate it, so a terminal line from an older lifecycle
    // cannot explain a file that vanished after a newer
    // rollback. Every explained absence names its explaining
    // record in the report, so the supervisor can judge it.
    let newest_rollback = last_rollback_ts_any(data_dir, &mut warnings);
    let fresh_terminal = terminal_lines
        .iter()
        .filter(|t| newest_rollback.map(|r| t.ts > r).unwrap_or(true))
        .max_by_key(|t| t.ts);
    for live_name in [TARGET_SNAPSHOT, PRE_RECOVER_SNAPSHOT] {
        if data_dir.join(live_name).exists() {
            continue;
        }
        let pending_snapshot_owed = live_name == TARGET_SNAPSHOT && request_pending;
        let latest = decisions.get(live_name).map(|(_, d, _, _)| *d);
        let expected = pending_snapshot_owed
            || latest == Some(SupervisorDecision::Keep)
            || failure_files.contains(live_name);
        if !expected {
            continue;
        }
        // The explanation, if any — recorded in the report, not
        // just used as a boolean.
        let explanation: Option<ExplainedAbsence> = if pending_snapshot_owed {
            None
        } else if latest == Some(SupervisorDecision::Delete) {
            let (ts, _, version, fp) = decisions.get(live_name).unwrap();
            Some(ExplainedAbsence {
                file: live_name.to_string(),
                explained_by: "decision_delete",
                event: "guardian.supervisor_decision".to_string(),
                ts: Some(*ts),
                target_version: version.clone(),
                target_fingerprint: fp.clone(),
            })
        } else if latest.is_none() {
            if let Some((ts, version, fp)) = boot_scan_records.get(live_name) {
                Some(ExplainedAbsence {
                    file: live_name.to_string(),
                    explained_by: "boot_scan",
                    event: "guardian.boot_scan".to_string(),
                    ts: Some(*ts),
                    target_version: version.clone(),
                    target_fingerprint: fp.clone(),
                })
            } else {
                fresh_terminal.map(|t| ExplainedAbsence {
                    file: live_name.to_string(),
                    explained_by: "terminal_line",
                    event: t.event.clone(),
                    ts: Some(t.ts),
                    target_version: t.target_version.clone(),
                    target_fingerprint: t.target_fingerprint.clone(),
                })
            }
        } else {
            None
        };
        match explanation {
            Some(e) => explained.push(e),
            None => {
                let (why, next_step) = if pending_snapshot_owed {
                    (
                        "a request is pending and its snapshot is owed",
                        "re-run the rollback that owns the snapshot, or clear the request if it is no longer wanted",
                    )
                } else if latest == Some(SupervisorDecision::Keep) {
                    (
                        "the latest recorded decision is keep",
                        "restore the file from its quarantine copy — the latest decision is keep, so the file was expected live",
                    )
                } else {
                    (
                        "a failure line says the deed did not land",
                        "the deed did not land: re-run the decision or the repair; do not assume the file moved",
                    )
                };
                contradictions.push(ReconcileContradiction {
                    kind: ReconcileKind::LiveFileMissing,
                    file: live_name.to_string(),
                    quarantine_path: None,
                    fingerprint: None,
                    detail: format!(
                        "live {live_name} is absent ({why}) and no line explains its absence"
                    ),
                    next_step: next_step.to_string(),
                });
            }
        }
    }

    Ok(ReconcileReport {
        contradictions,
        orphans,
        warnings,
        explained,
        evidence,
        note: RECONCILE_CLEAN_NOTE,
    })
}

/// One decision record as the status screen reads it: the stamp,
/// the decision, the reason, who asked for it, the fingerprint
/// decided on, and which of the two records it came from. The
/// screen merges the two records per live name (council 81: the
/// two-record merge is the unit's job — a tie between different
/// decisions is a conflict, never a silent win).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DecisionRecord {
    ts: i64,
    decision: SupervisorDecision,
    reason: Option<String>,
    requested_by: Option<String>,
    fingerprint: Option<String>,
    /// §39 (council 88, conditions 1+2): the record carried a
    /// fingerprint field that was present but invalid (not a
    /// string, or not 64 hex chars). A malformed fingerprint is
    /// a mismatch, not blind — the record claims a fingerprint
    /// it cannot carry, so the decision was not taken on these
    /// bytes. Absent stays false: the blind decision (§38).
    fingerprint_malformed: bool,
    source: &'static str,
}

/// One quarantined file as the morning status screen shows it
/// (§32, cycle 142, council 78 idea 1): the file, the measured
/// fingerprint and age, and the latest recorded decision on it
/// (keep/delete, its stamp, its reason, who asked for it) — or
/// no decision at all. `decision_source` names which record won:
/// `sidecar` (the `.decision.json` beside the file),
/// `audit_line` (the latest `guardian.supervisor_decision` line
/// for the file's live name), `conflict` (sidecar and line tie
/// on one stamp with different decisions — council 81,
/// condition 2), `unknown` (no sidecar decision under
/// sidecar-only evidence — council 81, condition 1), or `none`
/// (no decision recorded, on full evidence only). A decision on
/// a live name is shown on every orphan carrying that name —
/// the sidecar is paired by exact orphan name, the log line by
/// live name — so `decision_fingerprint` (the bytes the
/// decision was taken on) rides beside the measured
/// `fingerprint`, and `decision_matches_bytes` says
/// machine-readably whether they are the same bytes
/// (`Some(true/false)`, or `None` when either side is unknown —
/// council 81, condition 3). `previous_decision` is the
/// decision before the winner for the same live name, and
/// `decision_changes` counts the keep↔delete flips in the
/// visible history (council 81, idea 2). `record_command` is
/// the copy-pasteable record command for a genuinely undecided
/// row only (council 81, idea 1 — the live file name is the
/// flag's value, not the orphan path: the bin refuses paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanStatusRow {
    pub name: String,
    pub quarantine_path: String,
    pub fingerprint: Option<String>,
    pub age_secs: Option<i64>,
    pub decision: Option<SupervisorDecision>,
    pub decision_ts: Option<i64>,
    pub decision_reason: Option<String>,
    pub decision_requested_by: Option<String>,
    pub decision_source: &'static str,
    pub decision_fingerprint: Option<String>,
    pub decision_matches_bytes: Option<bool>,
    pub record_command: Option<String>,
    pub previous_decision: Option<SupervisorDecision>,
    pub decision_changes: usize,
}

/// What `--orphan-status` found: one row per quarantined file,
/// the warnings for what it could not read, and the evidence the
/// report rests on (the same `ReconcileEvidence` as §30: a
/// missing audit log is an empty trail — full evidence — while
/// an unreadable one falls back to sidecar-only). `audit_log`
/// names the log's state (`present`/`absent`/`unreadable` —
/// council 81, condition 1: a missing log must be disclosed,
/// because every `keep` decision lives only in it).
/// `next_step` is set only under sidecar-only evidence
/// (council 81, condition 5): what to do now, and what not to
/// delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanStatusReport {
    pub orphans: Vec<OrphanStatusRow>,
    pub warnings: Vec<String>,
    pub evidence: ReconcileEvidence,
    pub audit_log: &'static str,
    pub next_step: Option<&'static str>,
}

/// The recovery step for a sidecar-only report (§32, council 81,
/// condition 5): restore the log, do not delete it — a deleted
/// log erases every `keep` decision, which lives only there.
pub const ORPHAN_STATUS_SIDECAR_ONLY_NEXT_STEP: &str = "restore the audit log (recheck.log.jsonl) — from backup, or by replaying the decision line from the decision sidecar with boot-scan --replay-decision-line — then re-run boot-scan --orphan-status; do not delete or hand-edit the log: every keep decision lives only in the log, and a deleted log erases them";

impl OrphanStatusReport {
    /// The human screen (§34, council 81, general improvement):
    /// the same report as plain text, one line per row, for the
    /// supervisor reading the screen at arrival morning without
    /// parsing JSON. The header names the evidence and the audit
    /// log state first — a screen that hid them would repeat
    /// the §32 lie; each row names its decision and source, its
    /// reason and its copy-pasteable record command; warnings
    /// and the sidecar-only next step close the screen.
    /// Deterministic: rows are already sorted by name. The
    /// fingerprint shows shortened (first 12 hex chars) — the
    /// full value lives in the JSON; the match flag says
    /// machine-readably whether the decision was taken on these
    /// bytes.
    pub fn render_text(&self) -> String {
        let mut lines = vec![format!(
            "# orphan status — {} orphan(s), evidence {}, audit log {}",
            self.orphans.len(),
            self.evidence.as_str(),
            self.audit_log
        )];
        // §36, council 83 idea B: the gate verdict on one
        // line, mirroring the JSON `gate` field exactly — a
        // supervisor reading only this screen must see the
        // same verdict the checklist gate reads, with the
        // same reasons and the same names.
        let gate = self.gate();
        let mut gate_line = format!("gate: {}", gate.verdict);
        if !gate.reasons.is_empty() {
            // §39 (council 87 improvement 4): the parts are
            // built from the typed reasons — no literal
            // "sidecar_only" string remains in this screen;
            // the order is the reasons' own order.
            let mut parts: Vec<String> = Vec::new();
            for reason in &gate.reasons {
                match reason {
                    GateReason::SidecarOnly => parts.push(reason.to_string()),
                    GateReason::Undecided => {
                        parts.push(format!("undecided: {}", gate.undecided.join(", ")))
                    }
                    GateReason::Mismatch => {
                        parts.push(format!("mismatch: {}", gate.mismatched.join(", ")))
                    }
                }
            }
            gate_line.push_str(&format!(" ({})", parts.join("; ")));
        }
        lines.push(gate_line);
        for r in &self.orphans {
            match &r.decision {
                Some(d) => {
                    let mut row = format!(
                        "{}: {} ({}, ts {}",
                        r.name,
                        d.as_str(),
                        r.decision_source,
                        r.decision_ts.unwrap_or(0)
                    );
                    if let Some(fp) = &r.fingerprint {
                        row.push_str(&format!(", fp {}…", &fp[..12]));
                    }
                    let m = match r.decision_matches_bytes {
                        Some(true) => "yes",
                        Some(false) => "no",
                        None => "unknown",
                    };
                    row.push_str(&format!(", match {m})"));
                    lines.push(row);
                }
                None => {
                    lines.push(format!("{}: no decision ({})", r.name, r.decision_source));
                }
            }
            if let Some(reason) = &r.decision_reason {
                lines.push(format!("  reason: {reason}"));
            }
            // §34, council 83 condition 3: the flip history —
            // a supervisor reading only this screen must see
            // that the decision changed, not just its current
            // value; a flipped decision is the one most likely
            // to be re-checked.
            if let Some(prev) = &r.previous_decision {
                let s = if r.decision_changes == 1 { "" } else { "s" };
                lines.push(format!(
                    "  previously {} ({} change{s})",
                    prev.as_str(),
                    r.decision_changes
                ));
            }
            if let Some(cmd) = &r.record_command {
                lines.push(format!("  record: {cmd}"));
            }
        }
        if !self.warnings.is_empty() {
            lines.push("warnings:".to_string());
            for w in &self.warnings {
                lines.push(format!("  - {w}"));
            }
        }
        if let Some(step) = self.next_step {
            lines.push(format!("next step: {step}"));
        }
        lines.join("\n")
    }
}

/// The gate verdict (§38, council 86 idea B): a typed verdict —
/// `Pass` / `Fail` — instead of a string, so a typo in
/// `orphan_status_exit()` cannot silently flip a refusal into a
/// pass: the compiler rejects a misspelled variant, and the
/// strict exit compares variants, not text. The JSON boundary
/// converts through `as_str()`, so the outside contract stays
/// the same lowercase `"pass"` / `"fail"` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    Pass,
    Fail,
}

impl GateVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateVerdict::Pass => "pass",
            GateVerdict::Fail => "fail",
        }
    }
}

impl std::fmt::Display for GateVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The structured gate verdict for an `--orphan-status`
/// report (§36, council 83 idea B): the machine-readable
/// answer to "would the strict arrival gate block on this
/// screen?" — derived from the rows already in the report,
/// read only, no new I/O. `verdict` mirrors `--strict`
/// exactly: `fail` when the evidence is not full, or any row
/// is undecided, or any decision was taken on other bytes;
/// `pass` only when the strict exit would be 0 — and the
/// strict exit derives from this verdict (§37, council 85
/// idea 1), so the field cannot drift from the exit code
/// the gate reads; the equivalence is asserted in the unit
/// tests in all 8 combinations (idea 3).
/// `reasons` lists every reason that applies (never just the
/// first): `sidecar_only`, `undecided`, `mismatch`, in that
/// order. `undecided` / `mismatched` name the rows by orphan
/// name only — the quarantine path already rides in every
/// row, and the gate consumer (the arrival checklist, §35)
/// needs the name to act on, not the path.
/// A typed gate reason (§39, council 87 improvement 4): the
/// same three reasons `gate()` can list, as variants instead
/// of strings — so a typo in the plain branch, the text
/// screen, or the bin cannot silently miss a reason, and the
/// compiler rejects a misspelled one. The JSON boundary
/// converts through `as_str()`, so the outside contract stays
/// the same lowercase strings, in the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateReason {
    SidecarOnly,
    Undecided,
    Mismatch,
}

impl GateReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateReason::SidecarOnly => "sidecar_only",
            GateReason::Undecided => "undecided",
            GateReason::Mismatch => "mismatch",
        }
    }
}

impl std::fmt::Display for GateReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanStatusGate {
    pub verdict: GateVerdict,
    pub reasons: Vec<GateReason>,
    pub undecided: Vec<String>,
    pub mismatched: Vec<String>,
}

impl OrphanStatusReport {
    pub fn gate(&self) -> OrphanStatusGate {
        let mut reasons: Vec<GateReason> = Vec::new();
        // §39 (council 88, general improvement 8): the
        // SidecarOnly decision compares the evidence enum,
        // not its string — no literal "full" remains in the
        // predicate that decides the reason.
        if self.evidence != ReconcileEvidence::Full {
            reasons.push(GateReason::SidecarOnly);
        }
        let undecided: Vec<String> = self
            .orphans
            .iter()
            .filter(|r| r.decision.is_none())
            .map(|r| r.name.clone())
            .collect();
        if !undecided.is_empty() {
            reasons.push(GateReason::Undecided);
        }
        let mismatched: Vec<String> = self
            .orphans
            .iter()
            .filter(|r| r.decision_matches_bytes == Some(false))
            .map(|r| r.name.clone())
            .collect();
        if !mismatched.is_empty() {
            reasons.push(GateReason::Mismatch);
        }
        let verdict = if reasons.is_empty() {
            GateVerdict::Pass
        } else {
            GateVerdict::Fail
        };
        OrphanStatusGate {
            verdict,
            reasons,
            undecided,
            mismatched,
        }
    }
}

/// The exit code for an `--orphan-status` report (§34,
/// §37): 0 on full evidence with nothing to refuse; 3 when
/// the evidence is sidecar-only, or — with `--strict` —
/// when any row is undecided or any decision was taken on
/// other bytes (`decision_matches_bytes == Some(false)`;
/// council 83, condition 1). `None` stays acceptable on
/// purpose: it is the locked file at arrival morning, whose
/// bytes could not be read — refusing it would fail the
/// gate on the very state the screen was built to carry.
/// Both branches derive from `gate()` (council 85 idea 1,
/// §37; council 86 condition 1) — one rule, one source — so
/// the exit can never drift from the verdict the gate field
/// and the checklist read. The bin calls this helper so the
/// contract is unit-testable here, not only in CI.
pub fn orphan_status_exit(report: &OrphanStatusReport, strict: bool) -> u8 {
    let gate = report.gate();
    if strict {
        // §37: the strict rule is the gate verdict, read
        // from the one source — fail means 3, pass means 0.
        // §38: the comparison is on the typed variant, so a
        // misspelled verdict cannot silently pass the gate.
        // §39 (council 87 improvement 3): an exhaustive
        // match — a future third variant fails to compile
        // here instead of falling into a permissive `else`.
        return match gate.verdict {
            GateVerdict::Fail => 3,
            GateVerdict::Pass => 0,
        };
    }
    // §37 (council 86, condition 1): the plain branch reads
    // the same source — it refuses exactly when the gate
    // lists sidecar_only among its reasons, never by its own
    // check of the evidence string. §39: the reason is a
    // typed variant now, so no literal string remains here.
    if gate.reasons.contains(&GateReason::SidecarOnly) {
        return 3;
    }
    0
}

/// Read one recorded fingerprint value with shape validation
/// (§39, council 87 improvement 8; council 88 conditions 1+2):
/// a recorded fingerprint is a 64-char hex SHA-256 (case is
/// irrelevant — comparisons normalise). Returns
/// (fingerprint, malformed): absent stays `(None, false)` with
/// no warning — the blind decision (§38, cell b). Present but
/// not a string, or not 64 hex chars, degrades to `(None,
/// true)` with a named warning — and the caller treats a
/// malformed fingerprint as a MISMATCH, not as blind: the
/// record claims a fingerprint it cannot carry, so the
/// decision was not taken on these bytes (council 88: a
/// corrupt anchor must fail the strict gate, and the same
/// verdict must come from either record path).
fn read_record_fingerprint(
    value: Option<&serde_json::Value>,
    label: &str,
    warnings: &mut Vec<String>,
) -> (Option<String>, bool) {
    let f = match value {
        None => return (None, false),
        Some(f) => f,
    };
    let s = match f.as_str() {
        Some(s) => s,
        None => {
            warnings.push(format!(
                "{label} has a non-string fingerprint; treated as a mismatch, not as blind"
            ));
            return (None, true);
        }
    };
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        warnings.push(format!(
            "{label} has a malformed fingerprint {s:?}; treated as a mismatch, not as blind"
        ));
        return (None, true);
    }
    (Some(s.to_string()), false)
}

/// One sidecar's decision, read as a record on one file: the
/// stamp, the decision, the reason, who asked for it, and the
/// fingerprint decided on. `None` when the sidecar is not this
/// file's record — it names another quarantine path, or its
/// decision does not parse — and the warning says why, so the
/// absence is named, never silent.
fn sidecar_decision(
    v: &serde_json::Value,
    qpath: &str,
    name: &str,
    warnings: &mut Vec<String>,
) -> Option<DecisionRecord> {
    let named = v.get("quarantine_path").and_then(|q| q.as_str());
    if let Some(p) = named {
        if p != qpath {
            warnings.push(format!(
                "decision sidecar for {name} names quarantine_path {p}, not {qpath}; treated as absent"
            ));
            return None;
        }
    }
    let d = match v.get("decision").and_then(|d| d.as_str()) {
        Some(d) => d,
        None => {
            warnings.push(format!(
                "decision sidecar for {name} has no decision field; treated as absent"
            ));
            return None;
        }
    };
    let dec = match SupervisorDecision::parse(d) {
        Some(dec) => dec,
        None => {
            warnings.push(format!(
                "decision sidecar for {name} names an unknown decision {d:?}; treated as absent"
            ));
            return None;
        }
    };
    let ts = match v.get("ts").and_then(|t| t.as_i64()) {
        Some(t) => t,
        None => {
            // §34 (council 81, general improvement — warn
            // instead of dropping silently): a sidecar with no
            // valid stamp reads as 0 and loses to any dated
            // record, so the loss must be named, not silent.
            warnings.push(format!(
                "decision sidecar for {name} has no valid ts; treated as 0 — it loses to any dated record"
            ));
            0
        }
    };
    let (fingerprint, fingerprint_malformed) = read_record_fingerprint(
        v.get("fingerprint"),
        &format!("decision sidecar for {name}"),
        warnings,
    );
    Some(DecisionRecord {
        ts,
        decision: dec,
        reason: v
            .get("reason")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        requested_by: v
            .get("requested_by")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        fingerprint,
        fingerprint_malformed,
        source: "sidecar",
    })
}

/// The morning status screen (§32): one row per quarantined
/// file with the latest recorded decision on it, or no decision.
/// Read only — it writes nothing, not even a log file. Returns
/// `Err` only when the report itself cannot run (an unreadable
/// quarantine dir); an unparseable line or sidecar is a warning,
/// and the check it belonged to treats the record as absent. An
/// unreadable audit log falls back to sidecar-only evidence
/// (council 79, idea C, same as §30): the report lists the
/// sidecars and orphan files only, and the caller must not read
/// it as complete.
///
/// Precedence, latest-wins: the sidecar and the newest audit
/// line for the file's live name are compared by `ts`; the newer
/// wins. A tie between a sidecar and a line naming different
/// decisions is a conflict (council 81, condition 2) — the row
/// reads `conflict` and no decision is shown; agreement is one
/// event, not a flip. Two lines at one stamp are two operations
/// and resolve last-line-wins (§34, council 83 condition 4) —
/// the same rule `reconcile_orphans` uses — so the screen and
/// the reconciler agree on the latest line decision even on a
/// tie. A decision whose fingerprint is known and differs from
/// the measured bytes is still shown — hiding it would be a
/// silent decision — but a warning names the file, because the
/// decision was taken on other bytes. (The twin of the reconcile
/// loop, kept separate on purpose: reconcile_orphans is sealed
/// by council 79, and a shared helper would touch it. See §32.)
pub fn orphan_status(data_dir: &Path) -> Result<OrphanStatusReport, String> {
    let mut warnings = Vec::new();

    // The audit lines: every decision per live name, oldest
    // first — the screen merges the two records per live name,
    // so the history (previous decision, flip count) needs the
    // whole trail, not just the latest line. A missing log is
    // an empty trail (a fresh dir); an unreadable one falls
    // back to sidecar-only evidence instead of stopping the
    // report — the checks below that need the log are skipped,
    // not assumed empty. The log's state is named in the
    // report (council 81, condition 1): a missing log must be
    // disclosed, because every `keep` decision lives only in it.
    let (log_text, evidence, audit_log) = match fs::read_to_string(data_dir.join(RECHECK_LOG)) {
        Ok(t) => (t, ReconcileEvidence::Full, "present"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (String::new(), ReconcileEvidence::Full, "absent")
        }
        Err(e) => {
            warnings.push(format!(
                "audit log {} could not be read ({e}); this report is sidecar-only evidence — decisions from the log could not be checked",
                data_dir.join(RECHECK_LOG).display()
            ));
            (String::new(), ReconcileEvidence::SidecarOnly, "unreadable")
        }
    };
    let mut decisions: std::collections::HashMap<String, Vec<DecisionRecord>> =
        std::collections::HashMap::new();
    for (n, line) in log_text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                warnings.push(format!(
                    "audit log line {} does not parse as JSON; treated as absent",
                    n + 1
                ));
                continue;
            }
        };
        if v.get("event").and_then(|e| e.as_str()) != Some("guardian.supervisor_decision") {
            continue;
        }
        let file = v
            .get("file")
            .and_then(|f| f.as_str())
            .unwrap_or("")
            .to_string();
        let d_field = v.get("decision").and_then(|d| d.as_str());
        if file.is_empty() {
            // §34 (council 81, general improvement): a decision
            // line with no file is warned about, not dropped
            // silently — the supervisor must know a record was
            // lost, not assume none existed. The warning names
            // the decision when the line carries one (council
            // 83, condition 2), so the loss is identifiable
            // without opening the log by hand.
            let what = match d_field {
                Some(d) => format!(" (decision {d})"),
                None => String::new(),
            };
            warnings.push(format!(
                "audit log line {} names a supervisor decision with no file{what}; treated as absent",
                n + 1
            ));
            continue;
        }
        let Some(d) = d_field else {
            // §34: same for a decision line with no decision
            // field — the line carried something, and silence
            // would read as "no decision recorded". The warning
            // names the file (council 83, condition 2).
            warnings.push(format!(
                "audit log line {} names a supervisor decision for {file} with no decision field; treated as absent",
                n + 1
            ));
            continue;
        };
        let Some(dec) = SupervisorDecision::parse(d) else {
            warnings.push(format!(
                "audit log line {} names an unknown decision {d:?}; treated as absent",
                n + 1
            ));
            continue;
        };
        // §34, council 83 condition 2: a decision line with no
        // valid ts warns like the sidecar does — an undated line
        // loses to any dated record, and the loss must be named.
        let line_ts = match v.get("ts").and_then(|t| t.as_i64()) {
            Some(t) => t,
            None => {
                warnings.push(format!(
                    "audit log line {} names a supervisor decision for {file} with no valid ts; treated as 0 — it loses to any dated record",
                    n + 1
                ));
                0
            }
        };
        // §39 (council 88, condition 2): the audit line's
        // fingerprint gets the same shape validation as the
        // sidecar's — the same helper, the same verdict — so
        // a corrupt fingerprint reads as a mismatch from
        // either record path, never as a pass from one and a
        // failure from the other.
        let (fingerprint, fingerprint_malformed) = read_record_fingerprint(
            v.get("measured_fingerprint")
                .or_else(|| v.get("fingerprint")),
            &format!("audit log line {} for {file}", n + 1),
            &mut warnings,
        );
        decisions.entry(file).or_default().push(DecisionRecord {
            ts: line_ts,
            decision: dec,
            reason: v
                .get("reason")
                .and_then(|r| r.as_str())
                .map(|s| s.to_string()),
            requested_by: v
                .get("requested_by")
                .and_then(|r| r.as_str())
                .map(|s| s.to_string()),
            fingerprint,
            fingerprint_malformed,
            source: "audit_line",
        });
    }

    // The quarantined files and their sidecars. A sidecar is a
    // record, not an orphan: it is collected for pairing and
    // never listed as a row.
    let mut orphan_files: Vec<(String, Option<String>, Option<i64>)> = Vec::new();
    let mut sidecars: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    let qdir = data_dir.join(ORPHANS_DIR);
    if qdir.is_dir() {
        let entries = fs::read_dir(&qdir)
            .map_err(|e| format!("could not list quarantine dir {}: {e}", qdir.display()))?;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    warnings.push(format!("could not read a quarantine entry: {e}"));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if name.ends_with(DECISION_SIDECAR_SUFFIX) {
                let orphan_name = name
                    .strip_suffix(DECISION_SIDECAR_SUFFIX)
                    .unwrap()
                    .to_string();
                match fs::read_to_string(&path)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                {
                    Some(v) => {
                        sidecars.insert(orphan_name, v);
                    }
                    None => {
                        warnings.push(format!(
                            "decision sidecar {name} does not parse; treated as absent"
                        ));
                    }
                }
                continue;
            }
            if !path.is_file() {
                warnings.push(format!(
                    "quarantine entry {name} is not a file; left out of the status"
                ));
                continue;
            }
            let fingerprint = match fs::read(&path) {
                Ok(b) => Some(sha256_bytes(&b)),
                Err(e) => {
                    // §34 (council 81, general improvement):
                    // unreadable bytes warn once, here — the
                    // winner branch below used to warn again
                    // for the same file. One warning per
                    // unreadable file, even with no decision on
                    // it (on Windows this is a locked file at
                    // arrival; the decision, if any, still
                    // shows with a null match flag).
                    warnings.push(format!(
                        "quarantined bytes of {name} could not be read ({e}); fingerprint unknown"
                    ));
                    None
                }
            };
            let age_secs = path
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs() as i64);
            orphan_files.push((name, fingerprint, age_secs));
        }
    }

    // A missing log is disclosed, not just carried in the
    // evidence field: when orphans exist, decisions may have
    // existed with them, so the absence is suspicious — in a
    // fresh dir with no orphans there is nothing to warn about.
    if audit_log == "absent" && !orphan_files.is_empty() {
        warnings.push(format!(
            "audit log {} is absent; keep decisions live only in the log, so a deleted log erases them — this screen cannot prove no decision was recorded",
            data_dir.join(RECHECK_LOG).display()
        ));
    }

    // One row per file, sorted by name. The sidecar is paired by
    // exact orphan name; the log lines by live name. The records
    // for the live name are grouped by stamp, oldest first; each
    // group resolves to one event. A group with a sidecar and a
    // line naming different decisions is a conflict (council 81,
    // condition 2, as written — sidecar-vs-line only): no
    // winner, the row reads `conflict`, and the warning names
    // both decisions and the stamp. A group of lines only
    // resolves last-line-wins (§34, council 83 condition 4):
    // two lines at one stamp are two operations, and the later
    // one in file order governs — the same rule
    // `reconcile_orphans` uses (`ts >= cur`) — so the screen
    // and the reconciler agree on the latest line decision
    // even on a tie. A row with no winner under sidecar-only
    // evidence reads `unknown`, never `none` (council 81,
    // condition 1): `none` means "no decision recorded" and is
    // only true on full evidence. The history (previous
    // decision, flip count) is the sequence of group events,
    // excluding a conflicted last group — one operation writes
    // sidecar and line with the same stamp and the same
    // decision, so it is one event, not a flip.
    let mut orphans = Vec::new();
    let mut orphan_sorted = orphan_files.clone();
    orphan_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, fingerprint, age_secs) in orphan_sorted {
        let qpath = format!("{ORPHANS_DIR}/{name}");
        let live = live_name_of_quarantine(&name);
        let sidecar_dec = sidecars
            .get(&name)
            .and_then(|v| sidecar_decision(v, &qpath, &name, &mut warnings));
        let mut records: Vec<DecisionRecord> = decisions.get(&live).cloned().unwrap_or_default();
        if let Some(s) = sidecar_dec {
            records.push(s);
        }
        records.sort_by_key(|r| r.ts);
        let mut groups: Vec<(i64, Vec<DecisionRecord>)> = Vec::new();
        for r in records {
            match groups.last_mut() {
                Some((ts, rs)) if *ts == r.ts => rs.push(r),
                _ => groups.push((r.ts, vec![r])),
            }
        }
        // One event per group: the sidecar's decision where one
        // is present and no line disagrees with it (agreement
        // is one event); lines only resolve to the last line in
        // file order. A sidecar-vs-line disagreement is a
        // conflict — the group resolves to nothing. Within a
        // group the records arrive in file order (lines) with
        // the sidecar last — `sort_by_key` is stable — so "last
        // line" is the last line record.
        let resolve_group = |rs: &[DecisionRecord]| -> (Option<SupervisorDecision>, bool) {
            let sidecar = rs.iter().find(|r| r.source == "sidecar");
            let lines: Vec<&DecisionRecord> = rs.iter().filter(|r| r.source != "sidecar").collect();
            match sidecar {
                Some(s) => {
                    if lines.iter().any(|l| l.decision != s.decision) {
                        (None, true)
                    } else {
                        (Some(s.decision), false)
                    }
                }
                None => (lines.last().map(|l| l.decision), false),
            }
        };
        let conflict = groups
            .last()
            .map(|(_, rs)| resolve_group(rs).1)
            .unwrap_or(false);
        let history: &[(i64, Vec<DecisionRecord>)] = if conflict {
            &groups[..groups.len() - 1]
        } else {
            &groups[..]
        };
        let events: Vec<SupervisorDecision> = history
            .iter()
            .map(|(_, rs)| {
                resolve_group(rs)
                    .0
                    .expect("a non-conflicted group resolves")
            })
            .collect();
        let previous_decision = if conflict {
            events.last().copied()
        } else {
            events.iter().rev().nth(1).copied()
        };
        let decision_changes = events.windows(2).filter(|w| w[0] != w[1]).count();
        let winner: Option<&DecisionRecord> = if conflict {
            None
        } else {
            groups.last().and_then(|(_, rs)| {
                // The record the decision came from: the sidecar
                // where one is present, else the last line — the
                // one whose decision won the group.
                rs.iter()
                    .find(|r| r.source == "sidecar")
                    .or_else(|| rs.iter().filter(|r| r.source != "sidecar").last())
            })
        };
        if conflict {
            let (_, rs) = groups.last().unwrap();
            let ts = groups.last().unwrap().0;
            // The warning names the true parties (council 83,
            // condition 4): a conflict is sidecar-vs-line by
            // construction now, so the sidecar decision and the
            // differing line decision are both named — never a
            // sidecar that does not exist.
            let sidecar_dec = rs.iter().find(|r| r.source == "sidecar").unwrap().decision;
            let differing: Vec<&str> = rs
                .iter()
                .filter(|r| r.source != "sidecar" && r.decision != sidecar_dec)
                .map(|r| r.decision.as_str())
                .collect();
            warnings.push(format!(
                "decision conflict on {name} at ts {ts}: sidecar says {} but audit line says {}; re-record the decision",
                sidecar_dec.as_str(),
                differing.join(" vs ")
            ));
        }
        // The fingerprint check, on the row itself (council 81,
        // condition 3): Some(true/false) when both fingerprints
        // are known, None when either side is unknown — and the
        // unknown side is warned about, because a decision shown
        // with no comparability is a decision shown blind.
        // §39 (council 88, conditions 1+2): a present-but-
        // invalid fingerprint is a MISMATCH, not blind — the
        // record claims a fingerprint it cannot carry, so the
        // decision was not taken on these bytes, and the strict
        // gate refuses. The reader already warned by name, so
        // no second warning here.
        let (
            decision_matches_bytes,
            decision,
            decision_ts,
            decision_reason,
            decision_requested_by,
            decision_source,
            decision_fingerprint,
        ) = match winner {
            Some(w) => {
                let flag = if w.fingerprint_malformed {
                    Some(false)
                } else {
                    match (&w.fingerprint, &fingerprint) {
                        (Some(want), Some(got)) => {
                            if normalize_hash(want) != normalize_hash(got) {
                                warnings.push(format!(
                                    "latest decision on {name} was taken on fingerprint {want}, but the quarantined bytes hash {got}; the decision may belong to other bytes"
                                ));
                                Some(false)
                            } else {
                                Some(true)
                            }
                        }
                        (None, _) => {
                            warnings.push(format!(
                                "latest decision on {name} carries no fingerprint, so it cannot be checked against the quarantined bytes; shown as recorded"
                            ));
                            None
                        }
                        // The unreadable-bytes warning was already
                        // pushed when the file was collected (§34 —
                        // one warning per file, even with no
                        // decision); here the flag is just null.
                        (Some(_), None) => None,
                    }
                };
                (
                    flag,
                    Some(w.decision),
                    Some(w.ts),
                    w.reason.clone(),
                    w.requested_by.clone(),
                    w.source,
                    w.fingerprint.clone(),
                )
            }
            None => {
                if conflict {
                    (None, None, None, None, None, "conflict", None)
                } else if evidence == ReconcileEvidence::SidecarOnly {
                    (None, None, None, None, None, "unknown", None)
                } else {
                    (None, None, None, None, None, "none", None)
                }
            }
        };
        // The copy-pasteable record command (council 81,
        // idea 1): only for a genuinely undecided row on full
        // evidence — never for an unknown row (recording blind
        // over a hidden decision is the hazard) and never for
        // a conflict row (its warning already orders a
        // re-decision). The flag takes the live file name, not
        // the orphan path: the bin refuses paths.
        let record_command = if decision_source == "none" {
            let mut cmd = format!(
                "boot-scan --data-dir {} --record-decision {live} --decision keep|delete --reason \"...\"",
                data_dir.display()
            );
            if let Some(fp) = &fingerprint {
                cmd.push_str(&format!(" --fingerprint {fp}"));
            }
            Some(cmd)
        } else {
            None
        };
        orphans.push(OrphanStatusRow {
            name,
            quarantine_path: qpath,
            fingerprint,
            age_secs,
            decision,
            decision_ts,
            decision_reason,
            decision_requested_by,
            decision_source,
            decision_fingerprint,
            decision_matches_bytes,
            record_command,
            previous_decision,
            decision_changes,
        });
    }

    Ok(OrphanStatusReport {
        orphans,
        warnings,
        evidence,
        audit_log,
        next_step: if evidence == ReconcileEvidence::SidecarOnly {
            Some(ORPHAN_STATUS_SIDECAR_ONLY_NEXT_STEP)
        } else {
            None
        },
    })
}

/// One terminal line as the reconciler reads it: the event, its
/// ts, and the version + fingerprint it names. The fingerprint is
/// already in both terminal lines (the gate fingerprint of the
/// bytes consumed) — what the recency rule adds is the binding
/// to the lifecycle that wrote it, not a new field.
struct TerminalLine {
    event: String,
    ts: i64,
    target_version: Option<String>,
    target_fingerprint: Option<String>,
}

/// The newest `definitions.rollback` ts in `dashboard.log.jsonl`,
/// across all versions, or `None` when no rollback line exists
/// at all (a missing log included). The recency rule (§30,
/// council 79 condition 1) needs this anchor: a terminal line
/// is only evidence for the lifecycle that rolled back BEFORE
/// it — the missing file's version is unknown, so ANY newer
/// rollback invalidates an older terminal line. An unreadable
/// log is a warning and the check is skipped (fail-open, named).
fn last_rollback_ts_any(data_dir: &Path, warnings: &mut Vec<String>) -> Option<i64> {
    let text = match fs::read_to_string(data_dir.join("dashboard.log.jsonl")) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warnings.push(format!(
                "dashboard log {} could not be read ({e}); terminal-line recency check skipped",
                data_dir.join("dashboard.log.jsonl").display()
            ));
            return None;
        }
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
            let ts = v.get("ts").and_then(|t| t.as_i64());
            if event == "definitions.rollback" {
                ts
            } else {
                None
            }
        })
        .max()
}

/// The identity of an orphan file, read once at scan time: the
/// version its bytes parse to (`None` when they are not a readable
/// manifest) and the SHA-256 of those bytes (`None` when the bytes
/// could not be read at all). The fingerprint is what the move
/// re-verifies against and what the audit line records.
fn orphan_identity(path: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = fs::read(path) else {
        return (None, None);
    };
    let fingerprint = sha256_bytes(&bytes);
    let version = String::from_utf8(bytes)
        .ok()
        .and_then(|t| Manifest::parse(&t).ok())
        .map(|m| m.version);
    (version, Some(fingerprint))
}

/// The newest `definitions.rollback` ts for this version in
/// `dashboard.log.jsonl`, or `None` when no rollback line for the
/// version exists at all (a missing or unreadable log included).
/// The recency rule needs this anchor: a terminal line is only
/// evidence for the lifecycle that rolled back BEFORE it.
fn last_rollback_ts(data_dir: &Path, target_version: &str) -> Option<i64> {
    let text = fs::read_to_string(data_dir.join("dashboard.log.jsonl")).ok()?;
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
            let to_version = v.get("to_version").and_then(|t| t.as_str()).unwrap_or("");
            let ts = v.get("ts").and_then(|t| t.as_i64());
            if event == "definitions.rollback" && to_version == target_version {
                ts
            } else {
                None
            }
        })
        .max()
}

/// Does `recheck.log.jsonl` carry a terminal line that binds THESE
/// bytes to a finished lifecycle — same version, same target
/// fingerprint, and a `ts` AFTER the last rollback to that version?
/// A missing or unreadable log is "no"; a terminal line with no
/// fingerprint (a pre-cycle-136 trail) never binds; a line older
/// than the newest rollback belongs to an earlier lifecycle and
/// authorizes nothing. `completed_only` restricts the match to
/// `guardian.recheck_completed` — the quarantine needs a verified
/// lifecycle (council 75, condition 2); the snapshot accepts a
/// cleared line too, because after a clear no consume will ever
/// run and the snapshot has no consumer left.
fn terminal_line_binds(
    data_dir: &Path,
    target_version: &str,
    target_fingerprint: &str,
    completed_only: bool,
) -> bool {
    let Some(last_rollback) = last_rollback_ts(data_dir, target_version) else {
        return false;
    };
    let Ok(text) = fs::read_to_string(data_dir.join(RECHECK_LOG)) else {
        return false;
    };
    text.lines().any(|l| {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(l) else {
            return false;
        };
        let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
        if completed_only {
            if event != "guardian.recheck_completed" {
                return false;
            }
        } else if event != "guardian.recheck_completed" && event != "guardian.recheck_cleared" {
            return false;
        }
        let version = v
            .get("target_version")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let fp = v
            .get("target_fingerprint")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let ts = v.get("ts").and_then(|t| t.as_i64());
        version == target_version
            && !fp.is_empty()
            && normalize_hash(fp) == normalize_hash(target_fingerprint)
            && matches!(ts, Some(t) if t > last_rollback)
    })
}

/// Does `recheck.log.jsonl` carry a restore line that binds the
/// quarantine bytes to a recovery — same version, a
/// `previous_fingerprint` equal to the quarantine bytes' hash, and
/// a `ts` after the last rollback to that version? Returns the
/// restore line's `target_fingerprint` (the target bytes' hash),
/// so the caller can cross-check it against the completed line:
/// the quarantine is repaired only when BOTH lines agree on the
/// same target. `None` when no such line exists (or it carries no
/// target fingerprint — a trail that cannot name the target binds
/// nothing).
fn restored_line_binds(
    data_dir: &Path,
    target_version: &str,
    previous_fingerprint: &str,
) -> Option<String> {
    let Some(last_rollback) = last_rollback_ts(data_dir, target_version) else {
        return None;
    };
    let Ok(text) = fs::read_to_string(data_dir.join(RECHECK_LOG)) else {
        return None;
    };
    text.lines().find_map(|l| {
        let v = serde_json::from_str::<serde_json::Value>(l).ok()?;
        let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
        if event != "guardian.target_snapshot_restored" {
            return None;
        }
        let version = v
            .get("target_version")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let prev = v
            .get("previous_fingerprint")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let target_fp = v
            .get("target_fingerprint")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let ts = v.get("ts").and_then(|t| t.as_i64());
        if version == target_version
            && !prev.is_empty()
            && normalize_hash(prev) == normalize_hash(previous_fingerprint)
            && !target_fp.is_empty()
            && matches!(ts, Some(t) if t > last_rollback)
        {
            Some(target_fp.to_string())
        } else {
            None
        }
    })
}

/// Re-read a file and compare its bytes to the scan-time
/// fingerprint: the move-time re-verification (council 75,
/// condition 1(e)). `false` on any read failure or any hash
/// difference — a changed file is refused, never moved.
fn verify_unchanged(path: &Path, expected_fingerprint: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    normalize_hash(&sha256_bytes(&bytes)) == normalize_hash(expected_fingerprint)
}

/// Read a quarantined file back and hash it: the post-move
/// verification (council 77, condition 1). Returns the measured
/// SHA-256 on any readable file — the caller compares it with
/// the authorized fingerprint; `None` when the file cannot be
/// read at all.
fn measure_quarantined(data_dir: &Path, quarantine_path: &str) -> Option<String> {
    let bytes = fs::read(data_dir.join(quarantine_path)).ok()?;
    Some(sha256_bytes(&bytes))
}

/// Does the live current manifest hold these exact bytes (cycle
/// 137, council 75 idea (c))? The hash comparison is the
/// byte comparison — SHA-256 of the orphan's bytes against
/// SHA-256 of the current's bytes, read fresh at the moment of
/// the call. Fail-closed: an unreadable current manifest is
/// "no", never an assumption that the bytes match.
fn byte_matches_current(data_dir: &Path, orphan_fingerprint: &str) -> bool {
    let Ok(bytes) = fs::read(data_dir.join(CURRENT_MANIFEST)) else {
        return false;
    };
    normalize_hash(&sha256_bytes(&bytes)) == normalize_hash(orphan_fingerprint)
}

/// The move-time re-verification for the byte-match path: re-read
/// the orphan AND the current together, right before the move.
/// Both must still be the bytes the repair authorized — the
/// orphan unchanged since the scan AND still identical to the
/// current. A current that changed between the scan and the move
/// refuses the move on the same `orphan_changed` path (the
/// prep's rule: re-read both together, refuse on any difference).
/// Returns the current's hash on success — the audit line records
/// it as `current_fingerprint` (council 76, idea 1), so the
/// byte-match claim stays checkable from the log alone; `None`
/// on any read failure or any difference.
fn reverify_byte_match(data_dir: &Path, file_name: &str, fingerprint: &str) -> Option<String> {
    if !verify_unchanged(&data_dir.join(file_name), fingerprint) {
        return None;
    }
    let Ok(bytes) = fs::read(data_dir.join(CURRENT_MANIFEST)) else {
        return None;
    };
    let current_fp = sha256_bytes(&bytes);
    if normalize_hash(&current_fp) == normalize_hash(fingerprint) {
        Some(current_fp)
    } else {
        None
    }
}

/// Does `dashboard.log.jsonl` carry the `definitions.rollback` line
/// this request belongs to — same target version and same stamp
/// (the rollback's `ts` is the request's `created_at`, §20)?
/// Returns `false` when the line is absent — and also when the
/// request carries no stamp at all: a fingerprinted request
/// without `created_at`/`ts` cannot be matched to any rollback
/// line, so the check did not run and the state must not read as
/// clean (council 75, condition 3). A legacy request without a
/// stamp never parses, so it never reaches here.
fn rollback_audit_line_present(data_dir: &Path, request: &RecheckRequest) -> bool {
    let Some(stamp) = request.created_at.or(request.ts) else {
        return false;
    };
    // A missing or unreadable dashboard log means the line is not
    // present — the executor always writes it, so its absence is a
    // finding, not a reason to skip the check.
    let Ok(text) = fs::read_to_string(data_dir.join("dashboard.log.jsonl")) else {
        return false;
    };
    text.lines().any(|l| {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(l) else {
            return false;
        };
        let event = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
        let to_version = v.get("to_version").and_then(|t| t.as_str()).unwrap_or("");
        let ts = v.get("ts").and_then(|t| t.as_i64());
        event == "definitions.rollback" && to_version == request.target_version && ts == Some(stamp)
    })
}

/// Read-only scan of the data dir (§26). Writes nothing — not even
/// a log file. Returns `Err` only when the scan itself cannot run
/// (an unreadable request file is a finding, not an error — the
/// scan still reports everything else it can see).
pub fn scan_boot_state(data_dir: &Path) -> Result<BootScanReport, String> {
    let mut findings = Vec::new();
    let request_path = data_dir.join(RECHECK_REQUEST);
    let request_pending = request_path.exists();
    let mut request: Option<RecheckRequest> = None;
    if request_pending {
        match load_recheck_request(data_dir) {
            Ok(r) => request = Some(r),
            Err(e) => findings.push(BootFinding::RequestUnreadable {
                detail: e.display(),
            }),
        }
    }
    // The snapshot: with a pending request it must hash to the
    // request's gate fingerprint; without one it is an orphan.
    let snap_path = data_dir.join(TARGET_SNAPSHOT);
    if snap_path.exists() {
        if request_pending {
            if let Some(req) = &request {
                match &req.target_fingerprint {
                    Some(fp) => match fs::read(&snap_path) {
                        Ok(bytes) => {
                            let snapshot_fingerprint = sha256_bytes(&bytes);
                            if normalize_hash(&snapshot_fingerprint) != normalize_hash(fp) {
                                findings.push(BootFinding::SnapshotMismatch {
                                    snapshot_fingerprint,
                                    target_fingerprint: fp.clone(),
                                });
                            }
                        }
                        Err(e) => findings.push(BootFinding::SnapshotUnreadable {
                            detail: format!("cannot read {}: {e}", snap_path.display()),
                        }),
                    },
                    // A legacy request carries no gate fingerprint:
                    // the mismatch check cannot run at all, so the
                    // state is a finding, never "clean".
                    None => findings.push(BootFinding::SnapshotUnverifiable {
                        reason: "legacy request without target_fingerprint: \
                                 the mismatch check could not run"
                            .to_string(),
                    }),
                }
            }
            // A corrupt request already reports itself above; the
            // snapshot checks did not run for it.
        } else {
            let (version, fingerprint) = orphan_identity(&snap_path);
            findings.push(BootFinding::OrphanSnapshot {
                version,
                fingerprint,
            });
        }
    }
    // The pre-recover quarantine: with a pending request it belongs
    // to that request's recovery and is left alone; without one it
    // is an orphan from a finished lifecycle.
    let pre_path = data_dir.join(PRE_RECOVER_SNAPSHOT);
    if pre_path.exists() && !request_pending {
        let (version, fingerprint) = orphan_identity(&pre_path);
        findings.push(BootFinding::OrphanPreRecover {
            version,
            fingerprint,
        });
    }
    // The audit line: only when the request parsed (a corrupt
    // request already reports itself above).
    if let Some(req) = &request {
        if !rollback_audit_line_present(data_dir, req) {
            findings.push(BootFinding::RollbackAuditLineMissing {
                target_version: req.target_version.clone(),
            });
        }
    }
    // The current manifest is never judged here: a missing or
    // unreadable current is the recovery's job (§25), not the
    // scanner's, and the scanner must not refuse a boot on it.
    Ok(BootScanReport {
        findings,
        request_pending,
    })
}

/// Repair the safe orphans (§26): quarantine an orphan file only
/// when a terminal re-check line binds THOSE bytes to a finished
/// lifecycle (same version + same fingerprint + a terminal-line
/// `ts` after the last rollback to that version). The quarantine
/// additionally needs a restore line binding its bytes via
/// `previous_fingerprint` and a completed line (never a cleared
/// one) agreeing on the same target. Second rule (cycle 137):
/// bytes identical to the live current manifest need no terminal
/// line — they live elsewhere (an unreadable current is "no") —
/// for the SNAPSHOT ONLY (council 76, condition 1: the
/// quarantine is excluded, see the module docs). Every move is
/// followed by a `guardian.boot_scan` audit line (file + action +
/// target version + the quarantined bytes' fingerprint + the
/// measured destination hash + the quarantine path + `basis`
/// naming which rule authorized it + `current_fingerprint` on
/// the byte-match path) — the move first, the line second
/// (council 77, condition 1), the same order as the supervisor
/// clear (§22) reversed for proof: the line records only what
/// was observed — and the file is re-read and re-hashed at move
/// time (on the byte-match path the current is re-read with it),
/// then its destination is re-read and hashed again after the
/// move (council 77, condition 1 — this replaces council 76,
/// condition 2's second check before the move).
/// A move failure appends a `guardian.boot_scan_failed` line
/// (the trail never ends on a false claim) and the report keeps
/// going: the repaired list and the errors are returned together,
/// never lost to an `Err`.
/// A broken audit log itself is still a loud error: without a
/// writable log no audited move is possible at all.
pub fn repair_boot_state(
    data_dir: &Path,
    requested_by: &str,
    ts: i64,
) -> Result<BootRepairReport, String> {
    let scan = scan_boot_state(data_dir)?;
    let mut repaired = Vec::new();
    let mut unresolved = Vec::new();
    let mut errors = Vec::new();
    for finding in scan.findings {
        let (file_name, action, version, fingerprint) = match &finding {
            BootFinding::OrphanSnapshot {
                version,
                fingerprint,
            } => (
                TARGET_SNAPSHOT,
                "orphan_snapshot_quarantined",
                version,
                fingerprint,
            ),
            BootFinding::OrphanPreRecover {
                version,
                fingerprint,
            } => (
                PRE_RECOVER_SNAPSHOT,
                "orphan_pre_recover_quarantined",
                version,
                fingerprint,
            ),
            _ => {
                unresolved.push(finding);
                continue;
            }
        };
        let Some(version) = version else {
            // Unparseable orphan: no version, so no terminal line
            // can ever match it — never a repair candidate.
            unresolved.push(finding);
            continue;
        };
        let Some(fingerprint) = fingerprint else {
            // Unreadable orphan bytes: no fingerprint to bind or
            // re-verify — never a repair candidate.
            unresolved.push(finding);
            continue;
        };
        // The binding differs per file (council 75, condition 1):
        // the snapshot binds to the terminal line's target
        // fingerprint; the quarantine binds to a restore line's
        // previous fingerprint AND a completed line agreeing on
        // the same target (a cleared line never repairs it).
        // The second rule (cycle 137, council 75 idea (c)) is
        // independent and applies to the SNAPSHOT ONLY (council
        // 76, condition 1): bytes identical to the live current
        // need no terminal line — they live elsewhere. The
        // quarantine is excluded: every byte-matching quarantine
        // necessarily comes from an unknown-outcome recovery (a
        // completed one never leaves a matching quarantine, and
        // AlreadyMatching writes none), so byte-match would fire
        // exactly on the class council 75 condition 2 was written
        // to protect. The byte-match rule is checked only when
        // the terminal-line rule does not authorize, and it is
        // re-verified at move time below.
        let (authorized, basis) = match &finding {
            BootFinding::OrphanSnapshot { .. } => {
                if terminal_line_binds(data_dir, version, fingerprint, false) {
                    (true, RepairBasis::TerminalLine)
                } else if byte_matches_current(data_dir, fingerprint) {
                    (true, RepairBasis::ByteMatchCurrent)
                } else {
                    (false, RepairBasis::TerminalLine)
                }
            }
            BootFinding::OrphanPreRecover { .. } => {
                let terminal = match restored_line_binds(data_dir, version, fingerprint) {
                    Some(restore_fp) => terminal_line_binds(data_dir, version, &restore_fp, true),
                    None => false,
                };
                (terminal, RepairBasis::TerminalLine)
            }
            _ => unreachable!(),
        };
        if !authorized {
            // No proof these bytes belong to a finished lifecycle
            // (and, for the snapshot, they do not live in the
            // current manifest either): the file may be the only
            // copy of the recovery bytes. Leave it.
            unresolved.push(finding);
            continue;
        }
        // Re-verify at move time (first check): the bytes must
        // still be the bytes the repair authorized. On the
        // byte-match path BOTH files are re-read together — a
        // current that changed since the authorization refuses
        // the move on the same path — and the current's hash
        // is kept for the audit line (council 76, idea 1), so
        // the byte-match claim stays checkable from the log
        // alone. A changed file is refused, and the refusal is
        // a finding of its own.
        let current_fp: Option<String> = if matches!(basis, RepairBasis::ByteMatchCurrent) {
            match reverify_byte_match(data_dir, file_name, fingerprint) {
                Some(fp) => Some(fp),
                None => {
                    errors.push(format!(
                        "{file_name} changed between scan and move; left in place"
                    ));
                    unresolved.push(BootFinding::OrphanChanged {
                        file: file_name.to_string(),
                    });
                    continue;
                }
            }
        } else if verify_unchanged(&data_dir.join(file_name), fingerprint) {
            None
        } else {
            errors.push(format!(
                "{file_name} changed between scan and move; left in place"
            ));
            unresolved.push(BootFinding::OrphanChanged {
                file: file_name.to_string(),
            });
            continue;
        };
        // The quarantine path is deterministic (file name + the
        // repair stamp). The audit line names it only AFTER the
        // move lands (council 77, condition 1): a line is a
        // record of observed facts, never a prediction — a crash
        // between a line written first and the move used to leave
        // a false claim of a quarantine that never happened, with
        // no correction line. The failure line below records a
        // move that did not land; it names the intended path
        // explicitly as intended, never as landed.
        let qpath = format!("{ORPHANS_DIR}/{}", quarantine_name(file_name, ts));
        // A failure-line builder, shared by the failures below.
        let fail_line = |error: String| {
            let mut l = json!({
                "event": "guardian.boot_scan_failed",
                "action": action,
                "file": file_name,
                "target_version": version,
                "deleted_fingerprint": fingerprint,
                "quarantine_path": qpath,
                "basis": basis.as_str(),
                "error": error,
                "requested_by": requested_by,
                "ts": ts,
            });
            if let Some(fp) = &current_fp {
                l["current_fingerprint"] = json!(fp);
            }
            l
        };
        // The deed itself (cycle 138): an atomic same-disk
        // rename into `orphans/`, never a delete. The bytes stay
        // recoverable by hand for 30 days; the supervisor's
        // purge is the only delete, and it writes its own line.
        // The landed path must equal the deterministic path —
        // a mismatch here would mean the trail lies.
        let landed = match quarantine_orphan(data_dir, file_name, ts) {
            Ok(landed) => {
                debug_assert_eq!(landed, qpath);
                landed
            }
            Err(e) => {
                let msg = format!(
                    "{file_name} could not be quarantined ({}): {e}",
                    data_dir.join(file_name).display()
                );
                let fl = fail_line(msg.clone());
                let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
                errors.push(msg);
                unresolved.push(finding);
                continue;
            }
        };
        // Verify the landed bytes (council 77, condition 1):
        // the destination's hash, read AFTER the move, must equal
        // the authorized fingerprint. This is the second
        // re-verification (council 76, condition 2, as superseded
        // by council 77: the check moved from before the move to
        // after it, because the line now follows the move too) —
        // and it turns the TOCTOU window between the first
        // re-verification and the rename from a silent corruption
        // into a loud failure.
        let measured = measure_quarantined(data_dir, &landed);
        let matches = measured
            .as_ref()
            .map(|fp| normalize_hash(fp) == normalize_hash(fingerprint))
            .unwrap_or(false);
        if !matches {
            // The bytes that landed are not the bytes that were
            // authorized: try to put the file back where it was,
            // so the next boot sees the same orphan instead of a
            // wrong quarantine. If the move back fails, the file
            // stays in orphans/ — the failure line names its path,
            // so it stays findable, never silently lost.
            let back = fs::rename(data_dir.join(&landed), data_dir.join(file_name));
            let msg = match (&measured, back) {
                (Some(fp), Ok(())) => format!(
                    "quarantined {file_name} measured {fp}, expected {fingerprint}; moved back to place"
                ),
                (Some(fp), Err(e)) => format!(
                    "quarantined {file_name} measured {fp}, expected {fingerprint}; could not move it back ({e}) — it sits at {landed}"
                ),
                (None, Ok(())) => format!(
                    "quarantined {file_name} could not be re-read after the move; moved back to place"
                ),
                (None, Err(e)) => format!(
                    "quarantined {file_name} could not be re-read after the move, and could not be moved back ({e}) — it sits at {landed}"
                ),
            };
            let fl = fail_line(msg.clone());
            let _ = append_named_log_line(data_dir, RECHECK_LOG, &fl.to_string());
            errors.push(msg);
            unresolved.push(finding);
            continue;
        }
        // Only now, with the move landed and the bytes measured,
        // is the audit line written — recording what was
        // observed, with the measured destination hash beside
        // the authorized fingerprint.
        let mut line = json!({
            "event": "guardian.boot_scan",
            "action": action,
            "file": file_name,
            "target_version": version,
            "deleted_fingerprint": fingerprint,
            "measured_fingerprint": measured,
            "quarantine_path": qpath,
            "basis": basis.as_str(),
            "requested_by": requested_by,
            "ts": ts,
        });
        if let Some(fp) = &current_fp {
            line["current_fingerprint"] = json!(fp);
        }
        // Council 78, condition 1, applied to the repair too:
        // the decision path's deed-without-line defect lives
        // here in the same shape (a line that cannot be written
        // after a successful move used to leave a silent
        // quarantine), so a line failure undoes the deed — the
        // file goes back to its live name and the error names
        // both failures — before the error aborts the repair,
        // as before.
        if let Err(e) = append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()) {
            let msg = format!("repair line could not be written ({e})");
            match fs::rename(data_dir.join(&qpath), data_dir.join(file_name)) {
                Ok(()) => {
                    return Err(format!("{msg}; the file was moved back to {file_name}"));
                }
                Err(re) => {
                    return Err(format!(
                        "{msg} and the file could not be moved back ({re}) — it sits at {qpath}"
                    ));
                }
            }
        }
        repaired.push(file_name.to_string());
    }
    Ok(BootRepairReport {
        repaired,
        unresolved,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as stdfs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "bimo-watchdog-bootsan-test-{}-{n}",
            std::process::id()
        ));
        stdfs::create_dir_all(&d).unwrap();
        d
    }

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z
    const TGT_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn manifest_json(version: &str, hash: &str) -> String {
        format!(
            "{{\n  \"schema\": 1,\n  \"version\": \"{version}\",\n  \"fetched_at\": \"2026-11-29T06:00:00Z\",\n  \"signed_at\": \"2026-11-29T06:05:00Z\",\n  \"package_hash\": \"{hash}\",\n  \"seed_date\": \"2026-11-28\",\n  \"signature\": \"sig\"\n}}"
        )
    }

    fn sha256_of(bytes: &[u8]) -> String {
        sha256_bytes(bytes)
    }

    fn request_json(target_version: &str, target_fingerprint: &str) -> String {
        serde_json::json!({
            "schema": 1,
            "target_version": target_version,
            "target_package_hash": TGT_HASH,
            "target_fingerprint": target_fingerprint,
            "ts": NOW,
            "created_at": NOW,
            "requested_by": "supervisor",
            "files": [
                {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
            ],
        })
        .to_string()
    }

    /// A fingerprinted request with NO stamp at all (neither
    /// `created_at` nor `ts`): it parses, but no rollback line can
    /// ever be matched to it.
    fn request_json_no_stamp(target_version: &str, target_fingerprint: &str) -> String {
        serde_json::json!({
            "schema": 1,
            "target_version": target_version,
            "target_package_hash": TGT_HASH,
            "target_fingerprint": target_fingerprint,
            "requested_by": "supervisor",
            "files": [
                {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
            ],
        })
        .to_string()
    }

    /// A legacy request (cycle 134): no `target_fingerprint`, but
    /// stamped before the cutoff, so it parses on the legacy gate.
    fn legacy_request_json(target_version: &str) -> String {
        serde_json::json!({
            "schema": 1,
            "target_version": target_version,
            "target_package_hash": TGT_HASH,
            "ts": crate::recheck::LEGACY_CUTOFF_TS - 1,
            "created_at": crate::recheck::LEGACY_CUTOFF_TS - 1,
            "requested_by": "supervisor",
            "files": [
                {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
            ],
        })
        .to_string()
    }

    /// A dashboard log carrying the rollback audit line for the
    /// fixture request (to_version 2026-11-28.1, ts = NOW).
    fn write_dashboard_log(dir: &Path) {
        write_dashboard_log_at(dir, "2026-11-28.1", NOW);
    }

    /// A dashboard log with a rollback line for the given version
    /// at the given ts — for the two-rollbacks-one-version case.
    fn write_dashboard_log_at(dir: &Path, to_version: &str, ts: i64) {
        let line = serde_json::json!({
            "event": "definitions.rollback",
            "from_version": "2026-11-29.1",
            "to_version": to_version,
            "ts": ts,
        });
        stdfs::write(dir.join("dashboard.log.jsonl"), format!("{line}\n")).unwrap();
    }

    /// A recheck log carrying the terminal line for version
    /// 2026-11-28.1 — proof the request's lifecycle ended, bound
    /// to THESE bytes by their fingerprint (council 75, condition
    /// 1(a)). The line's ts (NOW+60) is after the rollback line's
    /// ts (NOW), so the recency rule passes.
    fn write_terminal_recheck_log(dir: &Path, target_fingerprint: &str) {
        write_terminal_recheck_log_at(dir, target_fingerprint, NOW + 60);
    }

    /// The same terminal line at a chosen ts — for the recency
    /// rule (council 79, condition 1): a line older than a later
    /// rollback is stale and explains nothing.
    fn write_terminal_recheck_log_at(dir: &Path, target_fingerprint: &str, ts: i64) {
        let line = serde_json::json!({
            "event": "guardian.recheck_completed",
            "target_version": "2026-11-28.1",
            "target_fingerprint": target_fingerprint,
            "files": 1,
            "ts": ts,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
    }

    fn read_recheck_log(dir: &Path) -> Vec<serde_json::Value> {
        let text = stdfs::read_to_string(dir.join(RECHECK_LOG)).unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn clean_dir_scans_clean_and_writes_nothing() {
        // No request, no snapshot, no quarantine: exit-0 state, and
        // the scan itself creates no file at all.
        let dir = test_dir();
        let report = scan_boot_state(&dir).unwrap();
        assert!(report.is_clean());
        assert!(!report.request_pending);
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn request_with_matching_snapshot_and_audit_line_is_clean() {
        // The normal post-rollback state: pending request, a
        // snapshot hashing to its fingerprint, and the audit line —
        // nothing to report, nothing to repair.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let report = scan_boot_state(&dir).unwrap();
        assert!(report.is_clean());
        assert!(report.request_pending);
    }

    #[test]
    fn orphan_snapshot_with_terminal_line_repairs_and_audits() {
        // The crash-leftover case: the consume deleted the request
        // but crashed before the snapshot — the terminal line
        // proves the lifecycle ended AND binds these exact bytes
        // (fingerprint + a ts after the rollback), so --repair
        // quarantines the orphan (moves it to orphans/, never
        // deletes it) and records the move first, with the
        // quarantined bytes' fingerprint and the quarantine path
        // in the audit line. Cycle 138: the deed changed from
        // delete to quarantine; the authorization did not.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        write_dashboard_log(&dir);
        write_terminal_recheck_log(&dir, &sha256_of(manifest.as_bytes()));
        let scan = scan_boot_state(&dir).unwrap();
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].as_str(), "orphan_snapshot");
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert_eq!(report.repaired, vec![TARGET_SNAPSHOT.to_string()]);
        assert!(report.unresolved.is_empty());
        assert!(report.errors.is_empty());
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        // The bytes survive, byte-identical, under the dated
        // quarantine name — the whole point of the soft delete.
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["event"], "guardian.boot_scan");
        assert_eq!(lines[1]["action"], "orphan_snapshot_quarantined");
        assert_eq!(lines[1]["target_version"], "2026-11-28.1");
        assert_eq!(
            lines[1]["deleted_fingerprint"],
            sha256_of(manifest.as_bytes())
        );
        // Council 77, condition 1: the line is written only
        // after the move, and it records the destination hash
        // as measured after the move — equal to the authorized
        // fingerprint on a true quarantine.
        assert_eq!(
            lines[1]["measured_fingerprint"],
            sha256_of(manifest.as_bytes())
        );
        assert_eq!(
            lines[1]["quarantine_path"],
            format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120)
        );
        // Council 76, idea 1 is byte-match-only: a terminal-line
        // repair never reads the current, so it records no
        // current fingerprint at all.
        assert!(lines[1]["current_fingerprint"].is_null());
    }

    #[test]
    fn orphan_snapshot_without_terminal_line_stays_and_is_loud() {
        // No terminal line: the request may have been deleted by
        // hand and the snapshot may be the only recovery bytes.
        // The repair leaves it in place and reports it unresolved.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let scan = scan_boot_state(&dir).unwrap();
        assert_eq!(scan.findings.len(), 1);
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        // The scan and the failed repair wrote nothing — and a
        // refused repair creates no quarantine dir at all.
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join(ORPHANS_DIR).exists());
    }

    #[test]
    fn orphan_snapshot_byte_matching_current_repairs_with_basis() {
        // Cycle 137, council 75 idea (c): the orphan's bytes are
        // byte-identical to the live current manifest, and there
        // is NO recheck log at all — no terminal line exists. The
        // bytes live elsewhere, so the repair quarantines the
        // orphan (cycle 138: the deed is a move, not a delete)
        // and the audit line names the basis. The scan still
        // reports the orphan first: byte-match is a repair
        // decision, not a scan finding.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let scan = scan_boot_state(&dir).unwrap();
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].as_str(), "orphan_snapshot");
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert_eq!(report.repaired, vec![TARGET_SNAPSHOT.to_string()]);
        assert!(report.unresolved.is_empty());
        assert!(report.errors.is_empty());
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        assert!(dir.join("manifest.json").exists());
        // The byte-matching bytes survive in quarantine too: the
        // soft delete applies to the byte-match path as well.
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.boot_scan");
        assert_eq!(lines[0]["action"], "orphan_snapshot_quarantined");
        assert_eq!(lines[0]["basis"], "byte_match_current");
        assert_eq!(
            lines[0]["quarantine_path"],
            format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120)
        );
        assert_eq!(
            lines[0]["deleted_fingerprint"],
            sha256_of(manifest.as_bytes())
        );
        // Council 77, condition 1: the measured destination
        // hash, read after the move.
        assert_eq!(
            lines[0]["measured_fingerprint"],
            sha256_of(manifest.as_bytes())
        );
        // Council 76, idea 1: the line also records the current's
        // hash as read at move time, so the byte-match claim is
        // checkable from the log alone — and it equals the
        // quarantined fingerprint, as a true byte-match must.
        assert_eq!(
            lines[0]["current_fingerprint"],
            sha256_of(manifest.as_bytes())
        );
    }

    #[test]
    fn orphan_snapshot_differing_from_current_stays() {
        // The orphan's bytes differ from the current manifest and
        // no terminal line binds them: no rule authorizes the
        // move — the orphan stays, exit 3, nothing written.
        let dir = test_dir();
        stdfs::write(
            dir.join("manifest.json"),
            manifest_json("2026-11-29.1", "cc".repeat(32).as_str()),
        )
        .unwrap();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn orphan_pre_recover_byte_matching_current_stays() {
        // Cycle 137, council 76 condition 1: the quarantine is
        // EXCLUDED from byte-match — a byte-matching quarantine
        // necessarily comes from an unknown-outcome recovery (a
        // completed one never leaves a matching quarantine, and
        // AlreadyMatching writes none), so byte-match would fire
        // exactly on the class council 75 condition 2 was written
        // to protect. The matching quarantine stays, exit 3, and
        // no boot_scan line is written. (This test replaced
        // `orphan_pre_recover_byte_matching_current_repairs`.)
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), &manifest).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_pre_recover");
        assert!(dir.join(PRE_RECOVER_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn byte_match_fails_closed_when_current_unreadable() {
        // Fail-closed: the current manifest exists but cannot be
        // read (a directory wearing its name) — the byte-match
        // rule has no answer, so the orphan stays and nothing is
        // written. No assumption is ever made about unreadable
        // bytes.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::create_dir(dir.join("manifest.json")).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn current_changed_after_scan_is_not_repaired() {
        // The repair re-reads the current fresh — it cannot use
        // scan-time bytes, because the scan records no byte-match
        // at all. Scan first (orphan == current), then the
        // current changes, then repair: the authorization sees
        // the new current, refuses, and the orphan stays
        // unresolved with no log written.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let scan = scan_boot_state(&dir).unwrap();
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].as_str(), "orphan_snapshot");
        // The live current moves on before the repair runs.
        stdfs::write(
            dir.join("manifest.json"),
            manifest_json("2026-11-29.1", "cc".repeat(32).as_str()),
        )
        .unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn reverify_byte_match_reads_both_files_fresh() {
        // The delete-time re-verification for the byte-match path,
        // tested directly (the race it guards — a concurrent
        // writer between the authorization and the delete — cannot
        // be staged end-to-end in one thread, same as
        // `verify_unchanged` above): both files equal passes; a
        // changed current fails; a changed orphan fails; a
        // missing current fails.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest.as_bytes());
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        assert_eq!(
            reverify_byte_match(&dir, TARGET_SNAPSHOT, &fp),
            Some(fp.clone())
        );
        stdfs::write(
            dir.join("manifest.json"),
            manifest_json("2026-11-29.1", "cc".repeat(32).as_str()),
        )
        .unwrap();
        assert_eq!(reverify_byte_match(&dir, TARGET_SNAPSHOT, &fp), None);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        assert_eq!(
            reverify_byte_match(&dir, TARGET_SNAPSHOT, &fp),
            Some(fp.clone())
        );
        stdfs::write(
            dir.join(TARGET_SNAPSHOT),
            manifest_json("2026-11-28.1", "dd".repeat(32).as_str()),
        )
        .unwrap();
        assert_eq!(reverify_byte_match(&dir, TARGET_SNAPSHOT, &fp), None);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::remove_file(dir.join("manifest.json")).unwrap();
        assert_eq!(reverify_byte_match(&dir, TARGET_SNAPSHOT, &fp), None);
    }

    #[test]
    fn orphan_pre_recover_with_cleared_line_stays() {
        // Council 75, condition 2: a cleared line NEVER repairs
        // the quarantine — clearing skips the re-scan, so the
        // quarantine may be the only undo copy of an unverified
        // recovery. Only a completed line (with a restore line
        // binding the bytes) repairs it.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), &manifest).unwrap();
        let line = serde_json::json!({
            "event": "guardian.recheck_cleared",
            "target_version": "2026-11-28.1",
            "target_fingerprint": sha256_of(manifest.as_bytes()),
            "reason": "stale after manual restore",
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_pre_recover");
        assert!(dir.join(PRE_RECOVER_SNAPSHOT).exists());
        // No boot_scan line was written for an unrepaired orphan.
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recheck_cleared");
    }

    #[test]
    fn orphan_pre_recover_with_completed_and_restored_lines_repairs() {
        // The quarantine repairs only on the conjunction: a restore
        // line binding ITS bytes via previous_fingerprint, plus a
        // completed line for the same version agreeing on the same
        // target fingerprint — both stamped after the rollback.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let quarantine_fp = sha256_of(manifest.as_bytes());
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), &manifest).unwrap();
        write_dashboard_log(&dir);
        let restored = serde_json::json!({
            "event": "guardian.target_snapshot_restored",
            "target_fingerprint": TGT_HASH,
            "target_version": "2026-11-28.1",
            "previous_fingerprint": quarantine_fp,
            "previous_version": "2026-11-28.1",
            "ts": NOW + 60,
        });
        let completed = serde_json::json!({
            "event": "guardian.recheck_completed",
            "target_fingerprint": TGT_HASH,
            "target_version": "2026-11-28.1",
            "files": 1,
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{restored}\n{completed}\n")).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert_eq!(report.repaired, vec![PRE_RECOVER_SNAPSHOT.to_string()]);
        assert!(report.unresolved.is_empty());
        assert!(report.errors.is_empty());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
        // Cycle 138: the quarantine is moved, not deleted — its
        // bytes survive under the dated name, byte-identical.
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            PRE_RECOVER_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines[2]["action"], "orphan_pre_recover_quarantined");
        assert_eq!(lines[2]["deleted_fingerprint"], quarantine_fp);
        // Council 77, condition 1: the measured destination hash.
        assert_eq!(lines[2]["measured_fingerprint"], quarantine_fp);
        assert_eq!(
            lines[2]["quarantine_path"],
            format!(
                "{ORPHANS_DIR}/{}.{}.orphan",
                PRE_RECOVER_SNAPSHOT,
                NOW + 120
            )
        );
    }

    #[test]
    fn pre_recover_with_pending_request_is_left_alone() {
        // The quarantine belongs to the pending request's recovery
        // — the scanner never touches it while the request lives.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let report = scan_boot_state(&dir).unwrap();
        assert!(report.is_clean());
        let repaired = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(repaired.repaired.is_empty());
        assert!(dir.join(PRE_RECOVER_SNAPSHOT).exists());
    }

    #[test]
    fn drifted_snapshot_with_pending_request_is_loud_and_untouched() {
        // The snapshot does not hash to the request's fingerprint:
        // a finding, never a repair — the bytes stay for
        // forensics, and recovery refuses them on its own.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(
            dir.join(TARGET_SNAPSHOT),
            manifest_json("2026-11-28.1", "dd".repeat(32).as_str()),
        )
        .unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "snapshot_mismatch");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
    }

    #[test]
    fn request_without_audit_line_is_reported_and_never_repaired() {
        // The crash window between the snapshot write and the
        // audit line: the scanner reports it and writes nothing —
        // it never fabricates audit lines.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "rollback_audit_line_missing");
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn corrupt_request_is_reported_and_blocks_nothing_else() {
        // The consumer owns corrupt requests; the scanner only
        // names that its own checks did not run — and repairs
        // nothing around it.
        let dir = test_dir();
        stdfs::write(dir.join(RECHECK_REQUEST), "{\"schema\": 1}").unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "request_unreadable");
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn unparseable_orphan_snapshot_is_never_a_repair_candidate() {
        // Bytes that are not a manifest carry no version, so no
        // terminal line can ever match them — the file stays.
        let dir = test_dir();
        stdfs::write(dir.join(TARGET_SNAPSHOT), b"\x00\x01not a manifest").unwrap();
        write_terminal_recheck_log(&dir, TGT_HASH);
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).exists());
    }

    #[test]
    fn scan_only_never_writes_even_with_findings() {
        // The default mode is read-only by construction: an orphan
        // with a terminal line is reported, not repaired, and no
        // log file appears.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        write_terminal_recheck_log(&dir, &sha256_of(manifest.as_bytes()));
        let report = scan_boot_state(&dir).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(read_recheck_log(&dir).len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).exists());
    }

    #[test]
    fn terminal_line_with_different_version_leaves_orphan() {
        // Negative-direction test (council 75, condition 1): a
        // terminal line for ANOTHER version authorizes nothing —
        // the orphan's version must match the line's version.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let line = serde_json::json!({
            "event": "guardian.recheck_completed",
            "target_version": "2026-11-27.1",
            "target_fingerprint": sha256_of(manifest.as_bytes()),
            "files": 1,
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert_eq!(read_recheck_log(&dir).len(), 1);
    }

    #[test]
    fn old_terminal_line_does_not_authorize_newer_rollback() {
        // Two rollbacks to the same version: the terminal line
        // (ts NOW+60) predates the newest rollback (ts NOW+120),
        // so it belongs to the earlier lifecycle and authorizes
        // nothing — the orphan may belong to the newer one.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        write_dashboard_log_at(&dir, "2026-11-28.1", NOW + 120);
        write_terminal_recheck_log(&dir, &sha256_of(manifest.as_bytes()));
        let report = repair_boot_state(&dir, "supervisor", NOW + 180).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        // No boot_scan line for an unauthorized orphan.
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recheck_completed");
    }

    #[test]
    fn terminal_line_without_fingerprint_never_binds() {
        // A pre-cycle-136 terminal line carries no target
        // fingerprint: it proves a lifecycle ended but cannot name
        // the bytes — fail closed, the orphan stays.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        write_dashboard_log(&dir);
        let line = serde_json::json!({
            "event": "guardian.recheck_completed",
            "target_version": "2026-11-28.1",
            "files": 1,
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).exists());
    }

    #[test]
    fn stamp_less_request_reports_missing_audit_line() {
        // Council 75, condition 3: a fingerprinted request with no
        // stamp cannot be matched to any rollback line — the audit
        // check did not run, so it reports, never reads as clean.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_no_stamp("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "rollback_audit_line_missing");
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn legacy_request_with_snapshot_is_unverifiable() {
        // Council 75, condition 3: a legacy request carries no gate
        // fingerprint, so the snapshot's bytes cannot be checked —
        // the state is a finding, never "clean", and nothing is
        // repaired around it.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            legacy_request_json("2026-11-28.1"),
        )
        .unwrap();
        write_dashboard_log_at(&dir, "2026-11-28.1", crate::recheck::LEGACY_CUTOFF_TS - 1);
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "snapshot_unverifiable");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn unreadable_snapshot_with_pending_request_is_a_finding() {
        // A snapshot that cannot be read (here a directory wearing
        // the snapshot's name) is a finding, not a scan error: the
        // rest of the scan still reports, and the repair moves
        // nothing.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::create_dir(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let scan = scan_boot_state(&dir).unwrap();
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].as_str(), "snapshot_unreadable");
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).is_dir());
    }

    #[test]
    fn verify_unchanged_refuses_changed_or_missing_files() {
        // The move-time re-verification, tested directly: the
        // same bytes pass, one changed byte fails, a missing file
        // fails.
        let dir = test_dir();
        let path = dir.join("probe.bin");
        let bytes = b"some bytes that will change";
        stdfs::write(&path, bytes).unwrap();
        let fp = sha256_of(bytes);
        assert!(verify_unchanged(&path, &fp));
        assert!(verify_unchanged(&path, &fp.to_uppercase()));
        stdfs::write(&path, b"some bytes that will changf").unwrap();
        assert!(!verify_unchanged(&path, &fp));
        stdfs::remove_file(&path).unwrap();
        assert!(!verify_unchanged(&path, &fp));
    }

    #[test]
    fn quarantine_move_failure_is_closed_and_keeps_report() {
        // Cycle 138, the closed-failure path: the rename fails —
        // here the quarantine destination already exists as a
        // directory, so the rename cannot land (a representable
        // failure: the tests run as root, so permissions never
        // block a move). Council 77, condition 1: no `boot_scan`
        // line is written for a move that never landed — only the
        // failure line, naming the intended path as intended.
        // The orphan stays in place, and the partial report
        // keeps the finding and the error.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        write_dashboard_log(&dir);
        write_terminal_recheck_log(&dir, &sha256_of(manifest.as_bytes()));
        let qdir = dir.join(ORPHANS_DIR);
        stdfs::create_dir_all(&qdir).unwrap();
        stdfs::create_dir(qdir.join(format!("{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120))).unwrap();
        let report = repair_boot_state(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].as_str(), "orphan_snapshot");
        assert_eq!(report.errors.len(), 1);
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["event"], "guardian.boot_scan_failed");
        assert_eq!(
            lines[1]["quarantine_path"],
            format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120)
        );
    }

    #[test]
    fn measure_quarantined_matches_or_refuses() {
        // Council 77, condition 1, tested directly: the helper
        // returns the hash of the bytes that actually landed —
        // the same bytes pass, one changed byte returns a
        // different hash, a missing file returns nothing.
        let dir = test_dir();
        let qdir = dir.join(ORPHANS_DIR);
        stdfs::create_dir_all(&qdir).unwrap();
        let name = "manifest.target.json.1795000000.orphan";
        let path = qdir.join(name);
        let bytes = b"quarantined bytes";
        stdfs::write(&path, bytes).unwrap();
        let rel = format!("{ORPHANS_DIR}/{name}");
        assert_eq!(measure_quarantined(&dir, &rel), Some(sha256_of(bytes)));
        stdfs::write(&path, b"quarantined bytez").unwrap();
        assert_eq!(
            measure_quarantined(&dir, &rel),
            Some(sha256_of(b"quarantined bytez"))
        );
        assert_ne!(measure_quarantined(&dir, &rel), Some(sha256_of(bytes)));
        stdfs::remove_file(&path).unwrap();
        assert_eq!(measure_quarantined(&dir, &rel), None);
    }

    #[test]
    fn purge_age_comes_from_mtime_not_filename() {
        // Council 77, condition 3, tested in both directions:
        // the purge reads the file's mtime, never the timestamp
        // in its name. An old-named file with a fresh mtime is
        // kept; a fresh-named file with a 31-day-old mtime is
        // purged. A rename or a skewed clock must not change
        // the verdict.
        let dir = test_dir();
        let qdir = dir.join(ORPHANS_DIR);
        stdfs::create_dir_all(&qdir).unwrap();
        let old_named = qdir.join("manifest.target.json.1795000000.orphan");
        let fresh_named = qdir.join("manifest.target.json.1796100000.orphan");
        stdfs::write(&old_named, b"fresh bytes, old name").unwrap();
        stdfs::write(&fresh_named, b"old bytes, fresh name").unwrap();
        let old_time =
            std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&fresh_named)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let report = purge_quarantined(&dir, "supervisor", ts).unwrap();
        assert_eq!(
            report.purged,
            vec!["manifest.target.json.1796100000.orphan".to_string()]
        );
        assert_eq!(
            report.kept,
            vec!["manifest.target.json.1795000000.orphan".to_string()]
        );
        assert!(report.errors.is_empty());
        assert!(!fresh_named.exists());
        assert!(old_named.is_file());
    }

    #[test]
    fn purge_removes_old_quarantine_and_keeps_fresh() {
        // The supervisor-owned purge (cycle 138): a quarantined
        // file older than 30 days is deleted with one
        // guardian.orphan_purged line naming its age; a fresh
        // one stays, named in the report.
        let dir = test_dir();
        let qdir = dir.join(ORPHANS_DIR);
        stdfs::create_dir_all(&qdir).unwrap();
        let old = qdir.join("manifest.target.json.1795000000.orphan");
        let fresh = qdir.join("manifest.target.json.1795953000.orphan");
        stdfs::write(&old, b"old bytes").unwrap();
        stdfs::write(&fresh, b"fresh bytes").unwrap();
        let old_time =
            std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let report = purge_quarantined(&dir, "supervisor", ts).unwrap();
        assert_eq!(
            report.purged,
            vec![old.file_name().unwrap().to_string_lossy().into_owned()]
        );
        assert_eq!(
            report.kept,
            vec![fresh.file_name().unwrap().to_string_lossy().into_owned()]
        );
        assert!(report.errors.is_empty());
        assert!(!old.exists());
        assert!(fresh.is_file());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.orphan_purged");
        assert_eq!(lines[0]["action"], "orphan_purged");
        // Council 77, condition 2: every purge line cites the
        // retention policy that authorized the delete.
        assert_eq!(lines[0]["policy"], "orphan-retention-30d");
        assert!(lines[0]["age_secs"].as_i64().unwrap() > QUARANTINE_RETENTION_SECS);
    }

    #[test]
    fn purge_with_no_orphans_dir_is_a_noop() {
        // No quarantine dir yet: the purge is an empty success
        // and writes nothing — a fresh data dir must not gain a
        // log from a purge that had nothing to do.
        let dir = test_dir();
        let report = purge_quarantined(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.purged.is_empty());
        assert!(report.kept.is_empty());
        assert!(report.errors.is_empty());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn purge_refuses_a_directory_named_as_quarantine() {
        // An entry inside orphans/ that is not a file (here a
        // directory wearing a quarantine name) is an error and
        // is left in place — the purge never deletes what it
        // cannot identify as a quarantined file.
        let dir = test_dir();
        let qdir = dir.join(ORPHANS_DIR);
        stdfs::create_dir_all(qdir.join("manifest.target.json.1.orphan")).unwrap();
        let report = purge_quarantined(&dir, "supervisor", NOW + 120).unwrap();
        assert!(report.purged.is_empty());
        assert!(report.kept.is_empty());
        assert_eq!(report.errors.len(), 1);
        assert!(dir
            .join(ORPHANS_DIR)
            .join("manifest.target.json.1.orphan")
            .is_dir());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_keep_on_orphan_writes_one_line_and_keeps_file() {
        // Cycle 139, council 76 idea 2: the supervisor records a
        // keep decision on an orphan the automatic repair
        // refuses (no terminal line, bytes unlike the current).
        // One decision line, the file untouched, no quarantine
        // dir created — a keep has no deed at all.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "bytes unaccounted for; keep for forensics",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        assert_eq!(report.file, TARGET_SNAPSHOT);
        assert_eq!(report.fingerprint, sha256_of(manifest.as_bytes()));
        assert_eq!(report.decision, SupervisorDecision::Keep);
        assert!(report.quarantine_path.is_none());
        assert!(report.measured_fingerprint.is_none());
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(ORPHANS_DIR).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision");
        assert_eq!(lines[0]["action"], "supervisor_decision");
        assert_eq!(lines[0]["file"], TARGET_SNAPSHOT);
        assert_eq!(lines[0]["target_version"], "2026-11-28.1");
        assert_eq!(lines[0]["fingerprint"], sha256_of(manifest.as_bytes()));
        assert_eq!(lines[0]["decision"], "keep");
        assert_eq!(
            lines[0]["reason"],
            "bytes unaccounted for; keep for forensics"
        );
        assert_eq!(lines[0]["requested_by"], "supervisor");
        assert_eq!(lines[0]["ts"], NOW + 120);
        // No basis: a human decision is not a rule.
        assert!(lines[0]["basis"].is_null());
        assert!(lines[0]["quarantine_path"].is_null());
    }

    #[test]
    fn record_decision_delete_on_orphan_quarantines_after_line() {
        // The delete decision on the same unrepairable orphan:
        // the deed is a quarantine (cycle 138 — the purge stays
        // the only real delete), the line is written only after
        // the move lands, and it names the quarantine path and
        // the measured destination hash beside the authorized
        // fingerprint (council 77, condition 1).
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        assert_eq!(report.decision, SupervisorDecision::Delete);
        assert_eq!(
            report.quarantine_path,
            Some(format!(
                "{ORPHANS_DIR}/{}.{}.orphan",
                TARGET_SNAPSHOT,
                NOW + 120
            ))
        );
        assert_eq!(report.measured_fingerprint, Some(fp.clone()));
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision");
        assert_eq!(lines[0]["decision"], "delete");
        assert_eq!(lines[0]["fingerprint"], fp);
        assert_eq!(lines[0]["measured_fingerprint"], fp);
        assert_eq!(
            lines[0]["quarantine_path"],
            format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120)
        );
    }

    #[test]
    fn record_decision_delete_on_byte_matching_quarantine() {
        // The boot10 case, decided by hand: a pre-recover
        // quarantine byte-identical to the live current, with no
        // log at all — the automatic repair refuses it (council
        // 76, condition 1), and the supervisor's delete decision
        // is the only way out. The decision quarantines it with
        // its own line.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            PRE_RECOVER_SNAPSHOT,
            SupervisorDecision::Delete,
            "byte-identical to current; recovery was unknown-outcome but the bytes live in manifest.json",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        assert_eq!(report.decision, SupervisorDecision::Delete);
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
        assert!(dir.join("manifest.json").exists());
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            PRE_RECOVER_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision");
        assert_eq!(lines[0]["file"], PRE_RECOVER_SNAPSHOT);
        assert_eq!(lines[0]["decision"], "delete");
    }

    #[test]
    fn record_decision_on_non_orphan_refuses_without_writing() {
        // A pending request owns the snapshot: it is not an
        // orphan, so no decision binds to it — refused, nothing
        // written, the snapshot untouched.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", &sha256_of(manifest.as_bytes())),
        )
        .unwrap();
        write_dashboard_log(&dir);
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "should not record",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("not an orphan"), "{err}");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_on_missing_file_refuses() {
        // No such file in the data dir: refused before any
        // write — a decision on a ghost records nothing.
        let dir = test_dir();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "should not record",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("not an orphan"), "{err}");
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_with_wrong_fingerprint_refuses() {
        // The fingerprint given does not match the bytes as
        // freshly read: the supervisor compared something else,
        // so the decision is refused and nothing is written.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "should not record",
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("not to the fingerprint given"), "{err}");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_delete_requires_fingerprint() {
        // A delete without the fingerprint the supervisor
        // compared is refused: the fingerprint is the
        // confirmation for a destructive decision. A keep
        // without one is fine (it changes nothing).
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "should not record",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("requires --fingerprint"), "{err}");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_rejects_unknown_file_name() {
        // Only the two orphan names take a decision. The current
        // manifest, the previous manifest, the request and the
        // logs can never be decided away — refused before any
        // scan or write.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        for name in [
            "manifest.json",
            "manifest.previous.json",
            RECHECK_REQUEST,
            RECHECK_LOG,
        ] {
            let err = record_supervisor_decision(
                &dir,
                name,
                SupervisorDecision::Keep,
                "should not record",
                None,
                "supervisor",
                NOW + 120,
            )
            .unwrap_err();
            assert!(err.contains("not an orphan file"), "{err} for {name}");
        }
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_requires_a_reason() {
        // A decision without a reason is not recorded: the
        // reason is the whole point of the line.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("without a reason"), "{err}");
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn record_decision_line_write_failure_keeps_move_and_sidecar() {
        // §30 (cycle 140 — supersedes council 78, condition 1 in
        // this path only): the decision line cannot be written
        // (`recheck.log.jsonl` is a directory, so the append fails
        // even as root) after a successful delete move — the deed
        // STANDS: the file stays quarantined, the sidecar beside
        // it is the surviving record, and the error names the line
        // failure and the sidecar path. No silent quarantine: the
        // reconciler explains the file from the sidecar.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("could not be written"), "{err}");
        assert!(err.contains("sidecar"), "{err}");
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(qpath.is_file());
        assert_eq!(stdfs::read(&qpath).unwrap(), manifest.as_bytes());
        let sidecar = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan.decision.json",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(sidecar.is_file());
        let sidecar_v: serde_json::Value =
            serde_json::from_str(&stdfs::read_to_string(&sidecar).unwrap()).unwrap();
        assert_eq!(sidecar_v["file"], TARGET_SNAPSHOT);
        assert_eq!(sidecar_v["fingerprint"], fp);
        assert_eq!(sidecar_v["decision"], "delete");
        assert_eq!(
            sidecar_v["reason"],
            "orphan of a finished lifecycle, confirmed by hand"
        );
        assert_eq!(sidecar_v["requested_by"], "supervisor");
        assert_eq!(sidecar_v["ts"], NOW + 120);
        assert_eq!(
            sidecar_v["quarantine_path"],
            format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120)
        );
        assert!(dir.join(RECHECK_LOG).is_dir());
    }

    #[test]
    fn record_decision_sidecar_write_failure_moves_file_back() {
        // §30: the sidecar itself cannot be written (its path is
        // a directory, so the write fails even as root) after a
        // successful delete move — the decision is refused and
        // the file goes back: a delete with no record anywhere
        // is the silent quarantine, and the sidecar is the only
        // record that could have survived a line failure.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        stdfs::create_dir_all(dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan.decision.json",
            TARGET_SNAPSHOT,
            NOW + 120
        )))
        .unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("sidecar"), "{err}");
        assert!(err.contains("moved back"), "{err}");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert_eq!(
            stdfs::read(dir.join(TARGET_SNAPSHOT)).unwrap(),
            manifest.as_bytes()
        );
        let qpath = dir.join(format!(
            "{ORPHANS_DIR}/{}.{}.orphan",
            TARGET_SNAPSHOT,
            NOW + 120
        ));
        assert!(!qpath.exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision_failed");
    }

    #[test]
    fn record_decision_move_failure_writes_failed_line() {
        // Council 78, condition 3: the move itself fails
        // (`orphans` is a regular file, so the quarantine dir
        // cannot be created) — a
        // `guardian.supervisor_decision_failed` line names the
        // decision and the error, and the orphan stays in place.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(dir.join(ORPHANS_DIR), b"not a directory").unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("could not be quarantined"), "{err}");
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision_failed");
        assert_eq!(lines[0]["decision"], "delete");
        assert_eq!(lines[0]["file"], TARGET_SNAPSHOT);
        assert!(
            lines[0]["error"]
                .as_str()
                .unwrap()
                .contains("could not be quarantined"),
            "{}",
            lines[0]["error"]
        );
    }

    #[test]
    fn quarantine_stamps_retention_clock_from_quarantine() {
        // Council 78, condition 2: a 31-day-old orphan decided
        // today is quarantined with a fresh clock — the purge 29
        // days after the decision keeps it, and only 31 days
        // after the decision is it purgeable. Without the stamp
        // the purge tomorrow would delete bytes the supervisor
        // was promised for 30 days.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let path = dir.join(TARGET_SNAPSHOT);
        stdfs::write(&path, &manifest).unwrap();
        let old_time =
            std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "old orphan, decided by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = dir.join(report.quarantine_path.clone().unwrap());
        let mtime = stdfs::metadata(&qpath).unwrap().modified().unwrap();
        let stamped = std::time::UNIX_EPOCH + std::time::Duration::from_secs((NOW + 120) as u64);
        let drift = if mtime > stamped {
            mtime.duration_since(stamped).unwrap()
        } else {
            stamped.duration_since(mtime).unwrap()
        };
        assert!(
            drift < std::time::Duration::from_secs(2),
            "{mtime:?} vs {stamped:?}"
        );
        // The purge measures age from the real wall clock, not
        // from the ts it is handed — so the proof runs on real
        // time: purging right after the decision must KEEP the
        // file (its clock is fresh), even though the orphan was
        // born 31 days ago. Without the stamp the same purge
        // would delete it today.
        let kept = purge_quarantined(&dir, "supervisor", NOW + 120).unwrap();
        assert!(kept.purged.is_empty());
        assert_eq!(kept.kept.len(), 1);
        assert!(qpath.is_file());
        // Simulate 31 days passing after the quarantine: move
        // the quarantined file's clock back 31 days, and the
        // purge deletes it — the boundary still works, measured
        // from the quarantine.
        let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&qpath)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(aged))
            .unwrap();
        let purged = purge_quarantined(&dir, "supervisor", NOW + 120).unwrap();
        assert_eq!(purged.purged.len(), 1);
        assert!(!qpath.exists());
    }

    /// A `guardian.boot_scan` line naming a quarantine path, as
    /// the repair would have written it — for reconciler
    /// fixtures built by hand.
    fn write_boot_scan_line(dir: &Path, file: &str, qpath: &str, fingerprint: &str) {
        let line = serde_json::json!({
            "event": "guardian.boot_scan",
            "action": "orphan_snapshot_quarantined",
            "file": file,
            "target_version": "2026-11-28.1",
            "deleted_fingerprint": fingerprint,
            "measured_fingerprint": fingerprint,
            "quarantine_path": qpath,
            "basis": "terminal_line",
            "requested_by": "supervisor",
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
    }

    /// A `guardian.orphan_purged` line naming a quarantine path.
    fn write_purge_line(dir: &Path, qpath: &str) {
        let line = serde_json::json!({
            "event": "guardian.orphan_purged",
            "action": "orphan_purged",
            "file": qpath.rsplit('/').next().unwrap(),
            "quarantine_path": qpath,
            "policy": "orphan-retention-30d",
            "age_secs": 2678400,
            "requested_by": "supervisor",
            "ts": NOW + 60,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
    }

    /// Hand-place a quarantined orphan (no line, no sidecar):
    /// the raw material for the file-without-a-record case.
    fn place_quarantined(dir: &Path, bytes: &[u8], ts: i64) -> String {
        stdfs::create_dir_all(dir.join(ORPHANS_DIR)).unwrap();
        let name = format!("{}.{}.orphan", TARGET_SNAPSHOT, ts);
        stdfs::write(dir.join(ORPHANS_DIR).join(&name), bytes).unwrap();
        format!("{ORPHANS_DIR}/{name}")
    }

    /// The names of every entry in a dir, sorted — to prove the
    /// reconciler writes nothing.
    fn dir_snapshot(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = stdfs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn record_decision_delete_writes_sidecar() {
        // §30: a delete decision writes the sidecar beside the
        // quarantined file (same fields as the line, plus the
        // quarantine path), and the report names it.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = report.quarantine_path.clone().unwrap();
        let sidecar = report.decision_sidecar.clone().unwrap();
        assert_eq!(sidecar, format!("{qpath}{DECISION_SIDECAR_SUFFIX}"));
        let v: serde_json::Value =
            serde_json::from_str(&stdfs::read_to_string(dir.join(&sidecar)).unwrap()).unwrap();
        assert_eq!(v["file"], TARGET_SNAPSHOT);
        assert_eq!(v["fingerprint"], fp);
        assert_eq!(v["decision"], "delete");
        assert_eq!(v["quarantine_path"], qpath);
        // And the reconciler reads the state clean: the line
        // explains the file, the sidecar agrees with it.
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean());
        assert_eq!(rec.orphans.len(), 1);
        assert_eq!(rec.orphans[0].explained_by, "audit_line");
        assert_eq!(rec.orphans[0].fingerprint.as_deref(), Some(fp.as_str()));
    }

    #[test]
    fn reconcile_clean_state_lists_orphan_and_writes_nothing() {
        // A quarantine with its line and the live file present
        // is clean — and the reconciler creates no file at all.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let before = dir_snapshot(&dir);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean());
        assert!(rec.warnings.is_empty());
        assert_eq!(rec.orphans.len(), 1);
        assert_eq!(rec.orphans[0].explained_by, "audit_line");
        assert!(rec.orphans[0].age_secs.is_some());
        assert_eq!(dir_snapshot(&dir), before);
    }

    #[test]
    fn reconcile_line_without_file_and_purge_explains_it() {
        // A boot_scan line naming a quarantine path with no file
        // behind it is a contradiction — unless a purge line
        // names the same path: the purge is the audited end of
        // that file.
        let dir = test_dir();
        let qpath = format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 60);
        write_boot_scan_line(&dir, TARGET_SNAPSHOT, &qpath, TGT_HASH);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(!rec.is_clean());
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LineWithoutFile);
        assert_eq!(
            rec.contradictions[0].quarantine_path.as_deref(),
            Some(qpath.as_str())
        );
        assert_eq!(rec.contradictions[0].fingerprint.as_deref(), Some(TGT_HASH));
        write_purge_line(&dir, &qpath);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
    }

    #[test]
    fn reconcile_file_without_line_and_sidecar_explains_it() {
        // A quarantined file named by no line is a contradiction
        // — unless a parseable sidecar sits beside it: the
        // sidecar is the second record, and it explains the file
        // exactly when the audit line failed.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest.as_bytes());
        let qpath = place_quarantined(&dir, manifest.as_bytes(), NOW + 60);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(!rec.is_clean());
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::FileWithoutLine);
        assert_eq!(
            rec.contradictions[0].fingerprint.as_deref(),
            Some(fp.as_str())
        );
        assert_eq!(rec.orphans[0].explained_by, "none");
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": fp,
            "decision": "delete",
            "reason": "orphan of a finished lifecycle, confirmed by hand",
            "requested_by": "supervisor",
            "ts": NOW + 60,
            "quarantine_path": qpath,
        });
        stdfs::write(
            dir.join(format!("{qpath}{DECISION_SIDECAR_SUFFIX}")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
        assert_eq!(rec.orphans[0].explained_by, "sidecar");
    }

    #[test]
    fn reconcile_sidecar_without_file_is_a_contradiction() {
        // A sidecar whose file is gone is a record without a
        // file — unless a purge line names the path (the purge
        // deleted the file and the sidecar removal failed, a
        // named purge error, not a vanished file).
        let dir = test_dir();
        let qpath = format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW + 60);
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": TGT_HASH,
            "decision": "delete",
            "reason": "orphan of a finished lifecycle, confirmed by hand",
            "requested_by": "supervisor",
            "ts": NOW + 60,
            "quarantine_path": qpath,
        });
        stdfs::create_dir_all(dir.join(ORPHANS_DIR)).unwrap();
        stdfs::write(
            dir.join(format!("{qpath}{DECISION_SIDECAR_SUFFIX}")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LineWithoutFile);
        write_purge_line(&dir, &qpath);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
    }

    #[test]
    fn reconcile_live_file_missing_pending_request() {
        // A pending request owns its snapshot: the executor
        // writes request → snapshot, so a request without a
        // snapshot is a crash stranding — it fires
        // unconditionally, no line explains it.
        let dir = test_dir();
        let fp = sha256_of(manifest_json("2026-11-28.1", TGT_HASH).as_bytes());
        stdfs::write(dir.join(RECHECK_REQUEST), request_json("2026-11-28.1", &fp)).unwrap();
        write_dashboard_log(&dir);
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
        assert_eq!(rec.contradictions[0].file, TARGET_SNAPSHOT);
    }

    #[test]
    fn reconcile_live_file_missing_after_keep() {
        // A keep decision leaves the file live: if it is gone
        // afterwards with no explaining line, the absence is a
        // contradiction — a keep never explains an absence.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Keep,
            "bytes unaccounted for; keep for forensics",
            None,
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
        assert_eq!(rec.contradictions[0].file, TARGET_SNAPSHOT);
    }

    #[test]
    fn reconcile_live_file_missing_after_failed_decision() {
        // A failure line says the deed did not land, so the file
        // should still be live — and the failure line never
        // explains its absence.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(dir.join(ORPHANS_DIR), b"not a directory").unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let _ = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        );
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::remove_file(dir.join(ORPHANS_DIR)).unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
    }

    #[test]
    fn reconcile_terminal_line_explains_missing_live_file() {
        // Consume and clear delete the recovery files after
        // their terminal line — a missing live file with a
        // terminal line in the log is a known consumption, not
        // a contradiction. The expectation here comes from a
        // failure line (the deed did not land, so the file
        // should still be live); the terminal line explains
        // the absence, and the report names it (council 79,
        // condition 1), so the supervisor can judge it.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(dir.join(ORPHANS_DIR), b"not a directory").unwrap();
        let fp = sha256_of(manifest.as_bytes());
        write_terminal_recheck_log(&dir, &fp);
        let _ = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        );
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::remove_file(dir.join(ORPHANS_DIR)).unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
        assert_eq!(rec.explained.len(), 1);
        assert_eq!(rec.explained[0].file, TARGET_SNAPSHOT);
        assert_eq!(rec.explained[0].explained_by, "terminal_line");
        assert_eq!(rec.explained[0].event, "guardian.recheck_completed");
        assert_eq!(rec.explained[0].ts, Some(NOW + 60));
        assert_eq!(
            rec.explained[0].target_version.as_deref(),
            Some("2026-11-28.1")
        );
        assert_eq!(
            rec.explained[0].target_fingerprint.as_deref(),
            Some(fp.as_str())
        );
    }

    #[test]
    fn reconcile_stale_terminal_line_does_not_explain_missing_live_file() {
        // §30, council 79 condition 1 (the recency rule): a
        // terminal line older than a later rollback is stale —
        // it belongs to an older lifecycle and cannot explain a
        // file that vanished after the newer rollback. The
        // absence fires as a contradiction.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(dir.join(ORPHANS_DIR), b"not a directory").unwrap();
        let fp = sha256_of(manifest.as_bytes());
        write_terminal_recheck_log_at(&dir, &fp, NOW + 60);
        let _ = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        );
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::remove_file(dir.join(ORPHANS_DIR)).unwrap();
        // A rollback AFTER the terminal line: the line is stale.
        write_dashboard_log_at(&dir, "2026-11-28.1", NOW + 180);
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 1);
        assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
        assert_eq!(rec.contradictions[0].file, TARGET_SNAPSHOT);
        assert!(rec.explained.is_empty());
    }

    #[test]
    fn reconcile_fresh_terminal_line_after_rollback_explains_missing_live_file() {
        // The recency rule's positive side: a terminal line
        // NEWER than the latest rollback explains the absence,
        // and the report names it.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        stdfs::write(dir.join(ORPHANS_DIR), b"not a directory").unwrap();
        let fp = sha256_of(manifest.as_bytes());
        write_terminal_recheck_log_at(&dir, &fp, NOW + 60);
        let _ = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        );
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::remove_file(dir.join(ORPHANS_DIR)).unwrap();
        // A rollback BEFORE the terminal line: the line is fresh.
        write_dashboard_log_at(&dir, "2026-11-28.1", NOW);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
        assert_eq!(rec.explained.len(), 1);
        assert_eq!(rec.explained[0].explained_by, "terminal_line");
        assert_eq!(rec.explained[0].ts, Some(NOW + 60));
    }

    #[test]
    fn reconcile_unreadable_log_falls_back_to_sidecar_only() {
        // §30, council 79 idea C: an unreadable audit log no
        // longer stops the reconciliation — the report falls back
        // to sidecar-only evidence: it lists the sidecars and
        // orphan files, asserts no contradiction that needs the
        // log, and the exit stays 3 (the report's evidence is
        // sidecar_only, never clean). A missing log is still an
        // empty trail; a present but unreadable one is this
        // fallback, not an error and not an empty trail.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest.as_bytes());
        let qpath = place_quarantined(&dir, manifest.as_bytes(), NOW + 60);
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": fp,
            "decision": "delete",
            "reason": "orphan of a finished lifecycle, confirmed by hand",
            "requested_by": "supervisor",
            "ts": NOW + 60,
            "quarantine_path": qpath,
        });
        stdfs::write(
            dir.join(format!("{qpath}{DECISION_SIDECAR_SUFFIX}")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.evidence, ReconcileEvidence::SidecarOnly);
        assert!(rec.contradictions.is_empty());
        assert_eq!(rec.orphans.len(), 1);
        assert_eq!(rec.orphans[0].explained_by, "sidecar");
        assert!(!rec.warnings.is_empty());
    }

    #[test]
    fn reconcile_fresh_dir_is_clean() {
        // No record at all means nothing claims the file should
        // exist: a fresh data dir with no snapshot and no lines
        // is clean, not a contradiction. The report states what
        // clean means (council 79, condition 5) and rests on
        // full evidence.
        let dir = test_dir();
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean());
        assert!(rec.orphans.is_empty());
        assert!(rec.warnings.is_empty());
        assert_eq!(rec.evidence, ReconcileEvidence::Full);
        assert_eq!(rec.note, RECONCILE_CLEAN_NOTE);
    }

    #[test]
    fn reconcile_purge_removes_companion_sidecar() {
        // The purge owns the end of the quarantined file's
        // lifecycle: an aged file and its sidecar go together,
        // and the state afterwards reconciles clean.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = dir.join(report.quarantine_path.clone().unwrap());
        let sidecar = dir.join(report.decision_sidecar.clone().unwrap());
        let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 24 * 3600);
        for p in [&qpath, &sidecar] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(aged))
                .unwrap();
        }
        let purged = purge_quarantined(&dir, "supervisor", NOW + 120).unwrap();
        assert_eq!(purged.purged.len(), 1);
        assert!(purged.errors.is_empty());
        assert!(!qpath.exists());
        assert!(!sidecar.exists());
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
    }

    #[test]
    fn reconcile_contradictions_name_next_steps() {
        // §30, council 79 condition 4: every contradiction
        // names its next step — the supervisor facing exit 3
        // gets an order of work, not a diagnosis alone. All
        // three kinds in one dir, mirroring CI boot13.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest).unwrap();
        // Kind 1: a boot_scan line naming a quarantine path
        // with no file behind it.
        let qpath = format!("{ORPHANS_DIR}/{}.{}.orphan", TARGET_SNAPSHOT, NOW - 1);
        write_boot_scan_line(&dir, TARGET_SNAPSHOT, &qpath, TGT_HASH);
        // Kind 2: a quarantined file named by no line.
        place_quarantined(&dir, manifest.as_bytes(), NOW + 60);
        // Kind 3: a pending request whose snapshot is missing.
        let fp = sha256_of(manifest.as_bytes());
        stdfs::write(dir.join(RECHECK_REQUEST), request_json("2026-11-28.1", &fp)).unwrap();
        write_dashboard_log(&dir);
        let rec = reconcile_orphans(&dir).unwrap();
        assert_eq!(rec.contradictions.len(), 3);
        for c in &rec.contradictions {
            assert!(!c.next_step.is_empty(), "{c:?}");
        }
        let by_kind = |k: ReconcileKind| {
            rec.contradictions
                .iter()
                .find(|c| c.kind == k)
                .unwrap()
                .next_step
                .clone()
        };
        assert!(by_kind(ReconcileKind::LineWithoutFile).contains("purge"));
        assert!(by_kind(ReconcileKind::FileWithoutLine).contains("record a decision"));
        assert!(by_kind(ReconcileKind::LiveFileMissing).contains("rollback"));
    }

    #[test]
    fn replay_decision_line_rewrites_the_line_from_the_sidecar() {
        // §30, council 79 condition 2: after a decision-line
        // write failure, the move stands and the sidecar
        // survives — the supervisor replays the LINE from the
        // sidecar, never the decision. A second replay refuses:
        // the same decision is never recorded twice.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = report.quarantine_path.clone().unwrap();
        // Lose the line the way a line-write failure loses it:
        // the move and the sidecar stand, the log has no
        // decision line.
        let log = stdfs::read_to_string(dir.join(RECHECK_LOG)).unwrap();
        let kept: Vec<&str> = log
            .lines()
            .filter(|l| !l.contains("\"event\":\"guardian.supervisor_decision\""))
            .collect();
        stdfs::write(dir.join(RECHECK_LOG), kept.join("\n")).unwrap();
        let replayed = replay_decision_line(&dir, &qpath).unwrap();
        assert_eq!(replayed.decision, SupervisorDecision::Delete);
        assert_eq!(replayed.quarantine_path.as_deref(), Some(qpath.as_str()));
        assert_eq!(replayed.fingerprint, fp);
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.supervisor_decision");
        assert_eq!(lines[0]["decision"], "delete");
        assert_eq!(lines[0]["quarantine_path"], qpath);
        assert_eq!(lines[0]["replayed"], true);
        assert_eq!(lines[0]["ts"], NOW + 120);
        let rec = reconcile_orphans(&dir).unwrap();
        assert!(rec.is_clean(), "{rec:?}");
        // A second replay refuses: the line is already there.
        let err = replay_decision_line(&dir, &qpath).unwrap_err();
        assert!(err.contains("already names"), "{err}");
    }

    #[test]
    fn replay_decision_line_refuses_fingerprint_mismatch() {
        // The quarantined bytes are the authority: a sidecar
        // whose fingerprint does not match them replays nothing.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, manifest.as_bytes(), NOW + 60);
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": TGT_HASH,
            "decision": "delete",
            "reason": "orphan of a finished lifecycle, confirmed by hand",
            "requested_by": "supervisor",
            "ts": NOW + 60,
            "quarantine_path": qpath,
        });
        stdfs::write(
            dir.join(format!("{qpath}{DECISION_SIDECAR_SUFFIX}")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let err = replay_decision_line(&dir, &qpath).unwrap_err();
        assert!(err.contains("not to the sidecar's"), "{err}");
    }

    #[test]
    fn replay_decision_line_refuses_missing_sidecar() {
        // No sidecar, no replay: a quarantined file with no
        // second record has nothing to rebuild the line from.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, manifest.as_bytes(), NOW + 60);
        let err = replay_decision_line(&dir, &qpath).unwrap_err();
        assert!(err.contains("could not be read"), "{err}");
    }

    #[test]
    fn record_decision_line_failure_names_orphans_path_and_replay() {
        // §30, council 79 condition 2 (sealed-verdict note):
        // when the decision line cannot be written after a
        // successful move, the error names the file's new live
        // location in orphans/ and the exact replay command —
        // the supervisor retries the LINE, not the decision.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let err = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap_err();
        assert!(err.contains("orphans/manifest.target.json"), "{err}");
        assert!(err.contains("--replay-decision-line"), "{err}");
        // The move stands and the sidecar survives.
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        assert!(dir
            .join(format!(
                "{ORPHANS_DIR}/manifest.target.json.{}.orphan",
                NOW + 120
            ))
            .is_file());
    }

    #[test]
    fn live_name_of_quarantine_derives_the_live_name() {
        assert_eq!(
            live_name_of_quarantine("manifest.target.json.1795953600.orphan"),
            "manifest.target.json"
        );
        assert_eq!(
            live_name_of_quarantine("manifest.pre-recover.json.1795953600.orphan"),
            "manifest.pre-recover.json"
        );
        assert_eq!(live_name_of_quarantine("plain.orphan"), "plain.orphan");
    }

    /// A `guardian.supervisor_decision` line for the given live
    /// file, appended to the audit log — for status fixtures
    /// built by hand.
    fn append_decision_line(
        dir: &Path,
        file: &str,
        decision: &str,
        reason: &str,
        ts: i64,
        fingerprint: &str,
    ) {
        let line = serde_json::json!({
            "event": "guardian.supervisor_decision",
            "file": file,
            "target_version": "2026-11-28.1",
            "measured_fingerprint": fingerprint,
            "decision": decision,
            "reason": reason,
            "requested_by": "supervisor",
            "ts": ts,
        });
        let mut text = stdfs::read_to_string(dir.join(RECHECK_LOG)).unwrap_or_default();
        text.push_str(&format!("{line}\n"));
        stdfs::write(dir.join(RECHECK_LOG), text).unwrap();
    }

    /// A `guardian.boot_scan` line naming the quarantined path —
    /// the boot scan that put the file in quarantine, so
    /// reconcile's contradiction 2 sees the file as explained by
    /// an audit line (not by a sidecar) — for guard fixtures
    /// where no sidecar may ride along.
    fn append_boot_scan_line(dir: &Path, file: &str, qpath: &str, ts: i64, fingerprint: &str) {
        let line = serde_json::json!({
            "event": "guardian.boot_scan",
            "file": file,
            "target_version": "2026-11-28.1",
            "measured_fingerprint": fingerprint,
            "quarantine_path": qpath,
            "ts": ts,
        });
        let mut text = stdfs::read_to_string(dir.join(RECHECK_LOG)).unwrap_or_default();
        text.push_str(&format!("{line}\n"));
        stdfs::write(dir.join(RECHECK_LOG), text).unwrap();
    }

    /// A decision sidecar beside a quarantined orphan, as
    /// `--record-decision` would have written it.
    fn write_status_sidecar(
        dir: &Path,
        orphan_name: &str,
        decision: &str,
        reason: &str,
        ts: i64,
        fingerprint: &str,
    ) {
        let sidecar = serde_json::json!({
            "file": live_name_of_quarantine(orphan_name),
            "fingerprint": fingerprint,
            "decision": decision,
            "reason": reason,
            "requested_by": "supervisor",
            "ts": ts,
            "quarantine_path": format!("{ORPHANS_DIR}/{orphan_name}"),
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{orphan_name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
    }

    /// The twin of `write_status_sidecar` (§38): the same
    /// decision record with no `fingerprint` field at all —
    /// a decision taken blind. The row reads decided, with
    /// `decision_fingerprint == None` and
    /// `decision_matches_bytes == None`: it is neither
    /// undecided nor a mismatch, and the gate must say so.
    fn write_status_sidecar_no_fingerprint(
        dir: &Path,
        orphan_name: &str,
        decision: &str,
        reason: &str,
        ts: i64,
    ) {
        let sidecar = serde_json::json!({
            "file": live_name_of_quarantine(orphan_name),
            "decision": decision,
            "reason": reason,
            "requested_by": "supervisor",
            "ts": ts,
            "quarantine_path": format!("{ORPHANS_DIR}/{orphan_name}"),
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{orphan_name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
    }

    #[test]
    fn orphan_status_sidecar_decision_wins_over_older_line() {
        // §32: the sidecar is the newer record, so it wins over
        // the older audit line — same decision on the same bytes,
        // the newer stamp governs.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(
            &dir,
            name,
            "keep",
            "still needed for the morning check",
            NOW + 120,
            &fp,
        );
        append_decision_line(&dir, TARGET_SNAPSHOT, "delete", "old call", NOW + 60, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::Full);
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_ts, Some(NOW + 120));
        assert_eq!(
            row.decision_reason.as_deref(),
            Some("still needed for the morning check")
        );
        assert_eq!(row.decision_requested_by.as_deref(), Some("supervisor"));
        assert_eq!(row.decision_source, "sidecar");
        assert_eq!(row.decision_fingerprint.as_deref(), Some(fp.as_str()));
        assert_eq!(row.fingerprint.as_deref(), Some(fp.as_str()));
        assert_eq!(row.decision_matches_bytes, Some(true));
        assert!(row.age_secs.is_some());
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn orphan_status_audit_line_only() {
        // §32: no sidecar — the latest audit line for the live
        // name is the decision, and the source says so.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        append_decision_line(
            &dir,
            TARGET_SNAPSHOT,
            "delete",
            "decided from the log alone",
            NOW + 60,
            &fp,
        );
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_ts, Some(NOW + 60));
        assert_eq!(
            row.decision_reason.as_deref(),
            Some("decided from the log alone")
        );
        assert_eq!(row.decision_source, "audit_line");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn orphan_status_no_decision() {
        // §32: an orphan with no record at all reads a null
        // decision — that is the normal morning state, not a
        // failure, and the report still carries full evidence.
        // The log is present but empty here, so no absent-log
        // warning fires (see the absent-log test below).
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::Full);
        assert_eq!(report.audit_log, "present");
        assert_eq!(report.next_step, None);
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, None);
        assert_eq!(row.decision_ts, None);
        assert_eq!(row.decision_reason, None);
        assert_eq!(row.decision_source, "none");
        assert_eq!(row.decision_fingerprint, None);
        assert_eq!(row.decision_matches_bytes, None);
        assert_eq!(row.fingerprint.as_deref(), Some(fp.as_str()));
        // The copy-pasteable record command (council 81,
        // idea 1): the live file name, not the orphan path.
        let cmd = row.record_command.as_ref().unwrap();
        assert!(
            cmd.contains("--record-decision manifest.target.json"),
            "{cmd}"
        );
        assert!(cmd.contains(&format!("--fingerprint {fp}")), "{cmd}");
        assert_eq!(row.previous_decision, None);
        assert_eq!(row.decision_changes, 0);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn orphan_status_absent_log_warns_when_orphans_exist() {
        // §32, council 81 condition 1: a missing log with
        // orphans present is disclosed — keep decisions live
        // only in the log, so a deleted log erases them. The
        // row still reads `none` (no record exists anywhere),
        // but the report says the log is absent.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.audit_log, "absent");
        assert_eq!(report.orphans[0].decision_source, "none");
        assert!(
            report.warnings.iter().any(|w| w.contains("is absent")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_newer_line_wins() {
        // §32: latest-wins across sources — a newer audit line
        // beats an older sidecar. Two orphans share one live
        // name: the line applies to both, each sidecar only to
        // its own file.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let q1 = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let n1 = q1.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "line call", NOW + 180, &fp);
        write_status_sidecar(&dir, n1, "delete", "older sidecar", NOW + 150, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let r1 = &report.orphans[0];
        assert_eq!(r1.name, n1);
        assert_eq!(r1.decision, Some(SupervisorDecision::Keep));
        assert_eq!(r1.decision_source, "audit_line");
        assert_eq!(r1.decision_ts, Some(NOW + 180));
        assert_eq!(r1.decision_matches_bytes, Some(true));
        assert_eq!(r1.previous_decision, Some(SupervisorDecision::Delete));
        assert_eq!(r1.decision_changes, 1);
        assert_eq!(r1.record_command, None);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    /// Hand-place a quarantined orphan for a chosen live name
    /// (not just the target snapshot): the raw material for
    /// rows that must not share one live name's lines.
    fn place_quarantined_named(dir: &Path, live_name: &str, bytes: &[u8], ts: i64) -> String {
        stdfs::create_dir_all(dir.join(ORPHANS_DIR)).unwrap();
        let name = format!("{live_name}.{ts}.orphan");
        stdfs::write(dir.join(ORPHANS_DIR).join(&name), bytes).unwrap();
        format!("{ORPHANS_DIR}/{name}")
    }

    #[test]
    fn orphan_status_tie_between_different_decisions_is_a_conflict() {
        // §32, council 81 condition 2: a tie between different
        // decisions is a conflict, never a silent sidecar win.
        // The old test blessed the silent win (delete over
        // keep at the same stamp) — the council struck it.
        // Two orphans with DIFFERENT live names (lines are
        // keyed by live name, so sharing one would leak the
        // second orphan's later line into the first): the
        // target ties delete (sidecar) against keep (line);
        // the pre-recover ties delete against delete — one
        // operation, one decision.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let q1 = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let q2 = place_quarantined_named(&dir, PRE_RECOVER_SNAPSHOT, bytes.as_bytes(), NOW + 121);
        let n1 = q1.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let n2 = q2.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "line call", NOW + 180, &fp);
        write_status_sidecar(&dir, n1, "delete", "tied sidecar", NOW + 180, &fp);
        append_decision_line(
            &dir,
            PRE_RECOVER_SNAPSHOT,
            "delete",
            "line agrees",
            NOW + 190,
            &fp,
        );
        write_status_sidecar(&dir, n2, "delete", "tied sidecar agrees", NOW + 190, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 2);
        // Rows are sorted by name: the pre-recover orphan first.
        let r1 = &report.orphans[0];
        assert_eq!(r1.name, n2);
        assert_eq!(r1.decision, Some(SupervisorDecision::Delete));
        assert_eq!(r1.decision_source, "sidecar");
        assert_eq!(r1.decision_ts, Some(NOW + 190));
        assert_eq!(r1.decision_matches_bytes, Some(true));
        assert_eq!(r1.previous_decision, None);
        assert_eq!(r1.decision_changes, 0);
        let r2 = &report.orphans[1];
        assert_eq!(r2.name, n1);
        assert_eq!(r2.decision, None);
        assert_eq!(r2.decision_ts, None);
        assert_eq!(r2.decision_source, "conflict");
        assert_eq!(r2.decision_matches_bytes, None);
        assert_eq!(r2.record_command, None);
        assert_eq!(r2.previous_decision, None);
        assert_eq!(r2.decision_changes, 0);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("conflict") && w.contains("keep") && w.contains("delete")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_sidecar_only_when_log_unreadable() {
        // §32: the audit log is a directory (unreadable) — the
        // report falls back to sidecar-only evidence, still
        // shows the sidecar decision, and says so.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "sidecar survives", NOW + 120, &fp);
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::SidecarOnly);
        assert_eq!(report.audit_log, "unreadable");
        assert_eq!(report.next_step, Some(ORPHAN_STATUS_SIDECAR_ONLY_NEXT_STEP));
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].decision, Some(SupervisorDecision::Keep));
        assert_eq!(report.orphans[0].decision_source, "sidecar");
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(true));
        assert!(
            report.warnings.iter().any(|w| w.contains("sidecar-only")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_sidecar_only_unknown_without_sidecar() {
        // §32, council 81 condition 1: under sidecar-only
        // evidence, a row with no sidecar decision reads
        // `unknown` — never `none`. The log may hide a
        // recorded decision (a keep lives only there), so
        // "no decision" would be a lie at row level.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "hidden keep", NOW + 60, &fp);
        // The log exists (it carries the keep line) and is then
        // made unreadable: the file goes, a directory takes its
        // place — the keep decision is hidden, not gone.
        stdfs::remove_file(dir.join(RECHECK_LOG)).unwrap();
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::SidecarOnly);
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, None);
        assert_eq!(row.decision_source, "unknown");
        assert_eq!(row.record_command, None);
        assert_eq!(row.previous_decision, None);
        assert_eq!(row.decision_changes, 0);
    }

    #[test]
    fn orphan_status_previous_decision_and_flip_count() {
        // §32, council 81 idea 2: the history is the sequence
        // of group events — keep, then delete, then keep is
        // two flips, and the previous decision is the delete.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "first", NOW + 60, &fp);
        append_decision_line(&dir, TARGET_SNAPSHOT, "delete", "second", NOW + 120, &fp);
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "third", NOW + 180, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_source, "audit_line");
        assert_eq!(row.previous_decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_changes, 2);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn orphan_status_unknown_fingerprint_flag_is_null_with_warning() {
        // §32, council 81 condition 3: a decision record with
        // no fingerprint cannot be checked against the bytes —
        // the flag is null (not false, not true) and the
        // warning names the file.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "decision": "keep",
            "reason": "no fingerprint on record",
            "requested_by": "supervisor",
            "ts": NOW + 120,
            "quarantine_path": format!("{ORPHANS_DIR}/{name}"),
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_matches_bytes, None);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("carries no fingerprint")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_fingerprint_mismatch_warns_but_shows_the_decision() {
        // §32: a decision taken on other bytes is shown, never
        // hidden — but the warning names the file.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(
            &dir,
            name,
            "delete",
            "decided on other bytes",
            NOW + 120,
            &"00".repeat(32),
        );
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].decision, Some(SupervisorDecision::Delete));
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(false));
        assert_eq!(
            report.orphans[0].decision_fingerprint.as_deref(),
            Some("0000000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(report.orphans[0].fingerprint.as_deref(), Some(fp.as_str()));
        assert!(
            report.warnings.iter().any(|w| w.contains("other bytes")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_gate_passes_on_clean_screen() {
        // §36, council 83 idea B: a decided screen with
        // matching bytes passes the gate — empty reasons,
        // empty name lists, and the verdict agrees with the
        // strict exit (0) by construction, not by luck.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "decided", NOW + 120, &fp);
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        let report = orphan_status(&dir).unwrap();
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Pass);
        assert!(gate.reasons.is_empty(), "{:?}", gate.reasons);
        assert!(gate.undecided.is_empty());
        assert!(gate.mismatched.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 0);
        assert!(report.render_text().contains("gate: pass"));
    }

    #[test]
    fn orphan_status_gate_fails_on_undecided() {
        // §36: one undecided row fails the gate and names
        // the row — in JSON and on the text screen alike.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        let report = orphan_status(&dir).unwrap();
        let name = report.orphans[0].name.clone();
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Undecided]);
        assert_eq!(gate.undecided, vec![name.clone()]);
        assert!(gate.mismatched.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert!(
            report
                .render_text()
                .contains(&format!("gate: fail (undecided: {name})")),
            "{}",
            report.render_text()
        );
    }

    #[test]
    fn orphan_status_gate_fails_on_mismatch() {
        // §36: a decision taken on other bytes fails the
        // gate and names the row under `mismatch`.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(
            &dir,
            name,
            "delete",
            "decided on other bytes",
            NOW + 120,
            &"00".repeat(32),
        );
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        let report = orphan_status(&dir).unwrap();
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert!(gate.undecided.is_empty());
        assert_eq!(gate.mismatched, vec![name.to_string()]);
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert!(
            report
                .render_text()
                .contains(&format!("gate: fail (mismatch: {name})")),
            "{}",
            report.render_text()
        );
    }

    #[test]
    fn orphan_status_gate_fails_on_sidecar_only() {
        // §36: sidecar-only evidence fails the gate even
        // when the visible row is decided on matching bytes
        // — the log may hide a keep, so "pass" would be a
        // lie, and the reason says why.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "sidecar survives", NOW + 120, &fp);
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::SidecarOnly]);
        assert!(gate.undecided.is_empty());
        assert!(gate.mismatched.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert!(report.render_text().contains("gate: fail (sidecar_only)"));
    }

    #[test]
    fn orphan_status_gate_lists_all_reasons() {
        // §36: reasons are a list, never just the first —
        // sidecar-only evidence plus an undecided row plus a
        // mismatched row carries all three reasons, and the
        // text line carries all three parts in the same order.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let q1 = place_quarantined_named(&dir, TARGET_SNAPSHOT, bytes.as_bytes(), NOW + 120);
        let n1 = q1.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let q2 = place_quarantined_named(&dir, PRE_RECOVER_SNAPSHOT, bytes.as_bytes(), NOW + 121);
        let n2 = q2.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        // n1: no sidecar, no decision (unknown under
        // sidecar-only). n2: a sidecar decision on other
        // bytes (mismatch).
        write_status_sidecar(
            &dir,
            n2,
            "delete",
            "decided on other bytes",
            NOW + 121,
            &"00".repeat(32),
        );
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(
            gate.reasons,
            vec![
                GateReason::SidecarOnly,
                GateReason::Undecided,
                GateReason::Mismatch,
            ]
        );
        assert_eq!(gate.undecided, vec![n1.to_string()]);
        assert_eq!(gate.mismatched, vec![n2.to_string()]);
        assert_eq!(orphan_status_exit(&report, true), 3);
        // Rows sort by name: the pre-recover orphan first.
        assert!(
            report.render_text().contains(&format!(
                "gate: fail (sidecar_only; undecided: {n1}; mismatch: {n2})"
            )),
            "{}",
            report.render_text()
        );
    }

    /// One cell of the §37 truth table: build a report from
    /// `rows` — one kind per orphan, in order: the first
    /// orphan is the target snapshot, the second the
    /// pre-recover snapshot — where kind is "match" (a
    /// decision on the same bytes), "mismatch" (a decision
    /// on other bytes) or "undecided" (no decision at all).
    /// `sidecar_only` swaps the readable log for a directory
    /// in its place, the §32 trick for unreadable-log
    /// evidence. Returns the report plus the orphan names in
    /// placement order, so the caller can name the expected
    /// undecided / mismatched lists without recomputing them.
    fn truth_table_report(sidecar_only: bool, rows: &[&str]) -> (OrphanStatusReport, Vec<String>) {
        let named: Vec<(&str, &str)> = rows
            .iter()
            .enumerate()
            .map(|(i, kind)| {
                (
                    *kind,
                    if i == 0 {
                        TARGET_SNAPSHOT
                    } else {
                        PRE_RECOVER_SNAPSHOT
                    },
                )
            })
            .collect();
        truth_table_report_named(sidecar_only, &named)
    }

    /// The general form of `truth_table_report` (§38): each
    /// row names its own live snapshot, so the seeded test can
    /// place 3-5 rows with distinct names. Kinds are the same
    /// three ("match" / "mismatch" / "undecided"), plus
    /// "blind" — a decision with no fingerprint at all (the
    /// sidecar carries no `fingerprint` field), whose
    /// `decision_matches_bytes` is `None`: decided, but blind —
    /// and "corrupt" (§39, council 88 condition 1) — a
    /// decision whose fingerprint is present but malformed,
    /// which reads as a mismatch, never as blind.
    fn truth_table_report_named(
        sidecar_only: bool,
        rows: &[(&str, &str)],
    ) -> (OrphanStatusReport, Vec<String>) {
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let mut names = Vec::new();
        for (i, (kind, live)) in rows.iter().enumerate() {
            let ts = NOW + 120 + i as i64;
            let qpath = place_quarantined_named(&dir, live, bytes.as_bytes(), ts);
            let name = qpath
                .strip_prefix(&format!("{ORPHANS_DIR}/"))
                .unwrap()
                .to_string();
            match *kind {
                "match" => write_status_sidecar(&dir, &name, "keep", "decided", ts, &fp),
                "mismatch" => write_status_sidecar(
                    &dir,
                    &name,
                    "delete",
                    "decided on other bytes",
                    ts,
                    &"00".repeat(32),
                ),
                "blind" => {
                    write_status_sidecar_no_fingerprint(&dir, &name, "keep", "decided blind", ts)
                }
                // §39 (council 88, condition 1): a corrupt
                // row — a decision whose fingerprint is
                // present but malformed. It reads as a
                // mismatch, never as blind.
                "corrupt" => write_status_sidecar(
                    &dir,
                    &name,
                    "keep",
                    "decided on a corrupt fingerprint",
                    ts,
                    "deadbeef",
                ),
                "undecided" => {}
                _ => panic!("unknown truth-table row kind: {kind}"),
            }
            names.push(name);
        }
        if sidecar_only {
            stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        } else {
            stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        }
        (orphan_status(&dir).unwrap(), names)
    }

    #[test]
    fn orphan_status_gate_truth_table() {
        // §37, council 85 idea 3: the full 2x2x2 truth table
        // of the gate inputs — evidence (full / sidecar-only),
        // any undecided row, any mismatched row — closing the
        // 5/8 gap the council named in §36. In every cell the
        // strict exit must equal the gate verdict, and the
        // plain exit must refuse sidecar-only evidence alone.
        // Each case: (sidecar_only, row kinds, verdict,
        // reasons).
        let cases: [(bool, &[&str], GateVerdict, &[GateReason]); 8] = [
            (false, &["match"], GateVerdict::Pass, &[]),
            (
                false,
                &["undecided"],
                GateVerdict::Fail,
                &[GateReason::Undecided],
            ),
            (
                false,
                &["mismatch"],
                GateVerdict::Fail,
                &[GateReason::Mismatch],
            ),
            (
                false,
                &["undecided", "mismatch"],
                GateVerdict::Fail,
                &[GateReason::Undecided, GateReason::Mismatch],
            ),
            (
                true,
                &["match"],
                GateVerdict::Fail,
                &[GateReason::SidecarOnly],
            ),
            (
                true,
                &["undecided"],
                GateVerdict::Fail,
                &[GateReason::SidecarOnly, GateReason::Undecided],
            ),
            (
                true,
                &["mismatch"],
                GateVerdict::Fail,
                &[GateReason::SidecarOnly, GateReason::Mismatch],
            ),
            (
                true,
                &["undecided", "mismatch"],
                GateVerdict::Fail,
                &[
                    GateReason::SidecarOnly,
                    GateReason::Undecided,
                    GateReason::Mismatch,
                ],
            ),
        ];
        for (sidecar_only, kinds, verdict, reasons) in cases {
            let (report, names) = truth_table_report(sidecar_only, kinds);
            let gate = report.gate();
            assert_eq!(
                gate.verdict, verdict,
                "cell sidecar_only={sidecar_only} rows={kinds:?}"
            );
            assert_eq!(
                gate.reasons.as_slice(),
                reasons,
                "cell sidecar_only={sidecar_only} rows={kinds:?}"
            );
            // The name lists name exactly the rows of each
            // kind, in row order — compare sorted, so the
            // assertion does not depend on the sort order.
            let mut want_undecided: Vec<String> = kinds
                .iter()
                .zip(&names)
                .filter(|(k, _)| **k == "undecided")
                .map(|(_, n)| n.clone())
                .collect();
            want_undecided.sort();
            let mut got_undecided = gate.undecided.clone();
            got_undecided.sort();
            assert_eq!(want_undecided, got_undecided, "undecided names");
            let mut want_mismatched: Vec<String> = kinds
                .iter()
                .zip(&names)
                .filter(|(k, _)| **k == "mismatch")
                .map(|(_, n)| n.clone())
                .collect();
            want_mismatched.sort();
            let mut got_mismatched = gate.mismatched.clone();
            got_mismatched.sort();
            assert_eq!(want_mismatched, got_mismatched, "mismatched names");
            assert_eq!(
                orphan_status_exit(&report, true),
                if verdict == GateVerdict::Fail { 3 } else { 0 },
                "strict exit must equal the gate verdict"
            );
            assert_eq!(
                orphan_status_exit(&report, false),
                if sidecar_only { 3 } else { 0 },
                "plain exit refuses sidecar-only evidence alone"
            );
        }
    }

    #[test]
    fn orphan_status_gate_extra_cells() {
        // §38, council 86 general improvement 4: the cells
        // the 8/8 table does not cover — (a) an empty report
        // under sidecar-only evidence; (b) a decided row with
        // a `None` fingerprint under full and under
        // sidecar-only evidence; (c) two rows of one kind,
        // with the name lists compared WITHOUT sorting the
        // gate's own lists (the 8/8 table sorts both sides,
        // which would hide a gate returning names in the
        // wrong order — the expected list is built in the
        // report's name order, the got list is compared
        // as-is).
        // (a) Empty report + sidecar-only: no orphans dir,
        // the log a directory in its place. No rows, but the
        // evidence is incomplete — the gate still refuses.
        let dir = test_dir();
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::SidecarOnly);
        assert!(report.orphans.is_empty());
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::SidecarOnly]);
        assert!(gate.undecided.is_empty());
        assert!(gate.mismatched.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert_eq!(orphan_status_exit(&report, false), 3);
        assert!(report.render_text().contains("gate: fail (sidecar_only)"));
        // (b) A decided row with a `None` fingerprint: the
        // decision is blind, not undecided and not a
        // mismatch — under full evidence the gate passes.
        let (report, _names) = truth_table_report_named(false, &[("blind", TARGET_SNAPSHOT)]);
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_fingerprint, None);
        assert_eq!(row.decision_matches_bytes, None);
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Pass);
        assert!(gate.reasons.is_empty(), "{:?}", gate.reasons);
        assert_eq!(orphan_status_exit(&report, true), 0);
        assert_eq!(orphan_status_exit(&report, false), 0);
        // The same blind row under sidecar-only evidence:
        // the only reason is the evidence itself.
        let (report, _names) = truth_table_report_named(true, &[("blind", TARGET_SNAPSHOT)]);
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].decision_fingerprint, None);
        assert_eq!(report.orphans[0].decision_matches_bytes, None);
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::SidecarOnly]);
        assert!(gate.undecided.is_empty());
        assert!(gate.mismatched.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert_eq!(orphan_status_exit(&report, false), 3);
        // (c) Two rows of one kind: the name lists must come
        // back in report order (sorted by name — the
        // pre-recover row first), compared directly.
        let (report, names) = truth_table_report(false, &["undecided", "undecided"]);
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Undecided]);
        assert_eq!(
            gate.undecided,
            vec![names[1].clone(), names[0].clone()],
            "undecided names in report order, compared unsorted"
        );
        let (report, names) = truth_table_report(false, &["mismatch", "mismatch"]);
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(
            gate.mismatched,
            vec![names[1].clone(), names[0].clone()],
            "mismatched names in report order, compared unsorted"
        );
    }

    #[test]
    fn gate_verdict_as_str_round_trip() {
        // §39 (council 87 improvement 5): the JSON strings
        // "pass" / "fail" are pinned by a unit test, not only
        // by CI — the council caught that no test fixed them
        // from `as_str()`, and the `Display` surface the
        // text screen prints is pinned with them.
        assert_eq!(GateVerdict::Pass.as_str(), "pass");
        assert_eq!(GateVerdict::Fail.as_str(), "fail");
        assert_eq!(format!("{}", GateVerdict::Pass), "pass");
        assert_eq!(format!("{}", GateVerdict::Fail), "fail");
        assert_eq!(GateReason::SidecarOnly.as_str(), "sidecar_only");
        assert_eq!(GateReason::Undecided.as_str(), "undecided");
        assert_eq!(GateReason::Mismatch.as_str(), "mismatch");
        assert_eq!(format!("{}", GateReason::SidecarOnly), "sidecar_only");
    }

    #[test]
    fn orphan_status_gate_single_byte_mutation() {
        // §39 (council 87 idea 1): one flipped byte in the
        // quarantined data after a real recorded decision
        // must surface as a mismatch and refuse the strict
        // gate — the only test that proves the bytes ->
        // fingerprint -> decision chain carries weight end
        // to end. The decision is recorded through the real
        // path (measured fingerprint, sidecar + audit line),
        // then a single byte of the quarantined file is
        // flipped; nothing else changes.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = report.quarantine_path.clone().unwrap();
        // Before the flip the screen agrees: decided on
        // these bytes, gate passes.
        let before = orphan_status(&dir).unwrap();
        assert_eq!(before.orphans[0].decision_matches_bytes, Some(true));
        assert_eq!(before.gate().verdict, GateVerdict::Pass);
        // Flip exactly one byte of the quarantined data.
        let qfull = dir.join(&qpath);
        let mut bytes = stdfs::read(&qfull).unwrap();
        bytes[0] ^= 0x01;
        stdfs::write(&qfull, &bytes).unwrap();
        let status = orphan_status(&dir).unwrap();
        assert_eq!(status.orphans.len(), 1);
        let row = &status.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_matches_bytes, Some(false));
        let gate = status.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(gate.mismatched, vec![row.name.clone()]);
        assert!(gate.undecided.is_empty());
        assert_eq!(orphan_status_exit(&status, true), 3);
        assert_eq!(orphan_status_exit(&status, false), 0);
        assert!(status
            .render_text()
            .contains(&format!("gate: fail (mismatch: {})", row.name)));
    }

    #[test]
    fn orphan_status_gate_audit_line_single_byte_mutation() {
        // §40 (council 88, idea A): one flipped byte in the
        // fingerprint of the WINNING audit-log line must
        // surface as a mismatch and refuse the strict gate.
        // The log is the only record here — the sidecar is
        // removed after recording, so the line IS the winner;
        // flipping the sidecar's twin would prove nothing
        // about the log. The flipped field is
        // `measured_fingerprint`, the one the reader actually
        // reads (it prefers it over `fingerprint`) — flipping
        // the other field alone would change nothing and the
        // test would be vacuous.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = report.quarantine_path.clone().unwrap();
        // The sidecar is the surviving twin: remove it so the
        // audit line is the only record and the winner.
        stdfs::remove_file(dir.join(format!("{qpath}.decision.json"))).unwrap();
        // Before the flip the screen agrees: decided on these
        // bytes from the log line alone, gate passes.
        let before = orphan_status(&dir).unwrap();
        assert_eq!(before.orphans[0].decision_source, "audit_line");
        assert_eq!(before.orphans[0].decision_matches_bytes, Some(true));
        assert_eq!(before.gate().verdict, GateVerdict::Pass);
        // Flip exactly one byte of the winning line's measured
        // fingerprint (the field the reader prefers).
        let log_path = dir.join(RECHECK_LOG);
        let text = stdfs::read_to_string(&log_path).unwrap();
        let line_no = text
            .lines()
            .position(|l| l.contains("\"event\":\"guardian.supervisor_decision\""))
            .expect("a decision line was recorded");
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        let marker = "\"measured_fingerprint\":\"";
        let at = lines[line_no]
            .find(marker)
            .expect("the decision line carries a measured fingerprint")
            + marker.len();
        let mut bytes = lines[line_no].clone().into_bytes();
        bytes[at] ^= 0x01;
        lines[line_no] = String::from_utf8(bytes).unwrap();
        stdfs::write(&log_path, lines.join("\n") + "\n").unwrap();
        let status = orphan_status(&dir).unwrap();
        assert_eq!(status.orphans.len(), 1);
        let row = &status.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_source, "audit_line");
        assert_eq!(row.decision_matches_bytes, Some(false));
        let gate = status.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(gate.mismatched, vec![row.name.clone()]);
        assert!(gate.undecided.is_empty());
        assert_eq!(orphan_status_exit(&status, true), 3);
        assert_eq!(orphan_status_exit(&status, false), 0);
        // Council 89 (Contrarian, residual fragility): the
        // specific warning pins the MECHANISM — the flip
        // exercises the hash comparison ("was taken on
        // fingerprint"), not the malformed path. The test
        // manifest hashes to `81d68eff...`, so the flipped
        // first char stays valid hex; if the manifest ever
        // changes and the flip lands on the malformed path,
        // this assertion fails loudly instead of silently
        // changing meaning.
        assert!(status
            .warnings
            .iter()
            .any(|w| w.contains("was taken on fingerprint")));
    }

    #[test]
    fn orphan_status_audit_line_free_field_mutation_passes() {
        // §40 (council 88, idea A — the control): flipping
        // one byte in a FREE field of the winning line
        // (`reason`) must NOT fail the gate — the decision
        // and the fingerprint are untouched, so the screen
        // still passes. A test that failed on any byte flip
        // would prove the log is brittle, not that the
        // security field is checked.
        let dir = test_dir();
        let manifest = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest).unwrap();
        let fp = sha256_of(manifest.as_bytes());
        let report = record_supervisor_decision(
            &dir,
            TARGET_SNAPSHOT,
            SupervisorDecision::Delete,
            "orphan of a finished lifecycle, confirmed by hand",
            Some(&fp),
            "supervisor",
            NOW + 120,
        )
        .unwrap();
        let qpath = report.quarantine_path.clone().unwrap();
        stdfs::remove_file(dir.join(format!("{qpath}.decision.json"))).unwrap();
        let before = orphan_status(&dir).unwrap();
        assert_eq!(before.orphans[0].decision_source, "audit_line");
        assert_eq!(before.gate().verdict, GateVerdict::Pass);
        // Flip exactly one byte inside the winning line's
        // reason string ('o' -> 'n': still valid JSON text).
        let log_path = dir.join(RECHECK_LOG);
        let text = stdfs::read_to_string(&log_path).unwrap();
        let line_no = text
            .lines()
            .position(|l| l.contains("\"event\":\"guardian.supervisor_decision\""))
            .expect("a decision line was recorded");
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        let marker = "\"reason\":\"";
        let at = lines[line_no]
            .find(marker)
            .expect("the decision line carries a reason")
            + marker.len();
        let mut bytes = lines[line_no].clone().into_bytes();
        bytes[at] ^= 0x01;
        lines[line_no] = String::from_utf8(bytes).unwrap();
        stdfs::write(&log_path, lines.join("\n") + "\n").unwrap();
        let status = orphan_status(&dir).unwrap();
        assert_eq!(status.orphans.len(), 1);
        let row = &status.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_source, "audit_line");
        assert_eq!(row.decision_matches_bytes, Some(true));
        assert_eq!(status.gate().verdict, GateVerdict::Pass);
        assert_eq!(orphan_status_exit(&status, true), 0);
        assert_eq!(orphan_status_exit(&status, false), 0);
    }

    #[test]
    fn orphan_status_sidecar_non_string_fingerprint_warns() {
        // §39 (council 87 improvement 8; council 88 condition
        // 1): a sidecar whose fingerprint field is present but
        // not a string used to degrade to `None` silently. Now
        // the warning names the file — and the row reads as a
        // MISMATCH, not blind: the record claims a fingerprint
        // it cannot carry, so the strict gate refuses.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": 12345,
            "decision": "keep",
            "reason": "hand-made sidecar",
            "requested_by": "supervisor",
            "ts": NOW + 120,
            "quarantine_path": format!("{ORPHANS_DIR}/{name}"),
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans[0].decision_fingerprint, None);
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(false));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("non-string fingerprint") && w.contains(name)),
            "{:?}",
            report.warnings
        );
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert_eq!(orphan_status_exit(&report, false), 0);
    }

    #[test]
    fn orphan_status_sidecar_malformed_fingerprint_warns() {
        // §39 (council 87 improvement 8; council 88 condition
        // 1): a sidecar whose fingerprint is a string but not 64
        // hex chars is malformed — warned about by name, and the
        // row reads as a mismatch instead of passing blind.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "short hash", NOW + 120, "deadbeef");
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans[0].decision_fingerprint, None);
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(false));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("malformed fingerprint") && w.contains(name)),
            "{:?}",
            report.warnings
        );
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert_eq!(orphan_status_exit(&report, false), 0);
    }

    #[test]
    fn orphan_status_audit_line_malformed_fingerprint_mismatch() {
        // §39 (council 88, condition 2): the audit line's
        // fingerprint gets the same verdict as the sidecar's —
        // a malformed line fingerprint is a mismatch from
        // either path, never a pass from one and a failure
        // from the other. The line is the winner here (newer
        // than any sidecar — there is none).
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let line = serde_json::json!({
            "event": "guardian.supervisor_decision",
            "file": TARGET_SNAPSHOT,
            "decision": "keep",
            "reason": "decided on a corrupt line",
            "requested_by": "supervisor",
            "ts": NOW + 120,
            "measured_fingerprint": "deadbeef",
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans[0].decision_fingerprint, None);
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(false));
        assert_eq!(report.orphans[0].decision_source, "audit_line");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("malformed fingerprint")
                    && w.contains("audit log line 1")
                    && w.contains(TARGET_SNAPSHOT)),
            "{:?}",
            report.warnings
        );
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(orphan_status_exit(&report, true), 3);
    }

    #[test]
    fn orphan_status_audit_line_non_string_fingerprint_mismatch() {
        // §39 (council 88, condition 2): the non-string twin
        // of the test above — a JSON number where the
        // fingerprint belongs is a mismatch from the audit
        // line too.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let line = serde_json::json!({
            "event": "guardian.supervisor_decision",
            "file": TARGET_SNAPSHOT,
            "decision": "keep",
            "reason": "decided on a corrupt line",
            "requested_by": "supervisor",
            "ts": NOW + 120,
            "measured_fingerprint": 12345,
        });
        stdfs::write(dir.join(RECHECK_LOG), format!("{line}\n")).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans[0].decision_matches_bytes, Some(false));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("non-string fingerprint")),
            "{:?}",
            report.warnings
        );
        assert_eq!(report.gate().verdict, GateVerdict::Fail);
        assert_eq!(orphan_status_exit(&report, true), 3);
    }

    #[test]
    fn orphan_status_gate_corrupt_row_is_mismatch() {
        // §39 (council 88, condition 1): the truth-table row
        // for a corrupt fingerprint — present but malformed —
        // reads as a mismatch: the gate refuses, the strict
        // exit is 3, the plain exit stays 0 (full evidence),
        // and the row is named in `mismatched`.
        let (report, names) = truth_table_report_named(false, &[("corrupt", TARGET_SNAPSHOT)]);
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision_matches_bytes, Some(false));
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Fail);
        assert_eq!(gate.reasons, vec![GateReason::Mismatch]);
        assert_eq!(gate.mismatched, vec![names[0].clone()]);
        assert!(gate.undecided.is_empty());
        assert_eq!(orphan_status_exit(&report, true), 3);
        assert_eq!(orphan_status_exit(&report, false), 0);
        assert!(report
            .render_text()
            .contains(&format!("gate: fail (mismatch: {})", names[0])));
    }

    /// One step of the §38 seeded generator (council 86
    /// idea A): a tiny deterministic LCG, no new dependency
    /// — the same seed always builds the same table.
    fn lcg_next(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state >> 33
    }

    #[test]
    fn orphan_status_gate_random_rows_seeded() {
        // §38, council 86 idea A (merged into general
        // improvement 4): a seeded random multi-row table —
        // 3-5 rows of random kinds per seed, both evidence
        // modes — with the name lists compared WITHOUT
        // sorting the gate's own lists. The oracle rebuilds
        // the expected verdict, reasons and name lists from
        // the kinds; the expected lists are ordered the way
        // the report orders rows (by name), and the gate's
        // lists are compared as-is.
        // §39 (council 87 improvement 2): the stems run in
        // NON-alphabetical order, so the placement order
        // differs from the report's name order — an ordering
        // bug can no longer hide behind alphabetical input.
        // Seed 199 is the pure-match table (3 match rows,
        // computed, not hoped for) — the Pass arm the
        // original seeds never exercised. Kinds are four
        // now: "blind" joins the generator, a decided row
        // with no fingerprint, which adds no reason and
        // appears in neither name list.
        let stems = ["echo", "alpha", "delta", "bravo", "charlie"];
        for seed in [148u64, 149, 150, 199] {
            let mut state = seed;
            let n = 3 + (lcg_next(&mut state) % 3) as usize;
            let mut rows: Vec<(&str, String)> = Vec::new();
            for i in 0..n {
                let kind = match lcg_next(&mut state) % 4 {
                    0 => "match",
                    1 => "mismatch",
                    2 => "undecided",
                    _ => "blind",
                };
                rows.push((kind, format!("manifest.{}.json", stems[i])));
            }
            let named: Vec<(&str, &str)> =
                rows.iter().map(|(k, live)| (*k, live.as_str())).collect();
            for sidecar_only in [false, true] {
                let (report, names) = truth_table_report_named(sidecar_only, &named);
                // Oracle from the kinds alone. A "blind"
                // row adds no reason and appears in neither
                // name list — it is decided, but blind.
                let mut reasons: Vec<GateReason> = Vec::new();
                if sidecar_only {
                    reasons.push(GateReason::SidecarOnly);
                }
                let has_undecided = rows.iter().any(|(k, _)| *k == "undecided");
                let has_mismatch = rows.iter().any(|(k, _)| *k == "mismatch");
                if has_undecided {
                    reasons.push(GateReason::Undecided);
                }
                if has_mismatch {
                    reasons.push(GateReason::Mismatch);
                }
                let want_verdict = if reasons.is_empty() {
                    GateVerdict::Pass
                } else {
                    GateVerdict::Fail
                };
                // Expected name lists in report order: sort
                // the (name, kind) pairs by name, then filter.
                // Only the oracle is ordered — the gate's
                // lists below are compared exactly as returned.
                let mut by_name: Vec<(String, &str)> = names
                    .iter()
                    .zip(rows.iter().map(|(k, _)| *k))
                    .map(|(n, k)| (n.clone(), k))
                    .collect();
                by_name.sort();
                let want_undecided: Vec<String> = by_name
                    .iter()
                    .filter(|(_, k)| *k == "undecided")
                    .map(|(n, _)| n.clone())
                    .collect();
                let want_mismatched: Vec<String> = by_name
                    .iter()
                    .filter(|(_, k)| *k == "mismatch")
                    .map(|(n, _)| n.clone())
                    .collect();
                let gate = report.gate();
                assert_eq!(
                    gate.verdict, want_verdict,
                    "seed {seed} sidecar_only={sidecar_only} rows={rows:?}"
                );
                assert_eq!(
                    gate.reasons, reasons,
                    "seed {seed} sidecar_only={sidecar_only} rows={rows:?}"
                );
                assert_eq!(
                    gate.undecided, want_undecided,
                    "seed {seed} sidecar_only={sidecar_only}: undecided names unsorted"
                );
                assert_eq!(
                    gate.mismatched, want_mismatched,
                    "seed {seed} sidecar_only={sidecar_only}: mismatched names unsorted"
                );
                assert_eq!(
                    orphan_status_exit(&report, true),
                    if want_verdict == GateVerdict::Fail {
                        3
                    } else {
                        0
                    },
                    "seed {seed} sidecar_only={sidecar_only}: strict exit equals verdict"
                );
                assert_eq!(
                    orphan_status_exit(&report, false),
                    if sidecar_only { 3 } else { 0 },
                    "seed {seed} sidecar_only={sidecar_only}: plain exit refuses sidecar-only alone"
                );
            }
        }
    }

    #[test]
    fn orphan_status_empty_without_orphans_dir() {
        // §32: a fresh dir with no orphans dir is an empty
        // screen, not an error.
        // §38, council 86 condition 4 (d): the empty report
        // asserts the gate too — the council caught that the
        // old test never called `gate()` or the exit at all,
        // so "empty is covered" was a false claim.
        let dir = test_dir();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::Full);
        assert!(report.orphans.is_empty());
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let gate = report.gate();
        assert_eq!(gate.verdict, GateVerdict::Pass);
        assert!(gate.reasons.is_empty(), "{:?}", gate.reasons);
        assert_eq!(orphan_status_exit(&report, true), 0);
        assert_eq!(orphan_status_exit(&report, false), 0);
        assert!(report.render_text().contains("gate: pass"));
    }

    #[test]
    fn orphan_status_non_file_entry_warns_and_is_not_a_row() {
        // §32: a subdirectory inside orphans/ is a warning, not
        // a row — the screen lists files only.
        let dir = test_dir();
        stdfs::create_dir_all(dir.join(ORPHANS_DIR).join("junk")).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert!(report.orphans.is_empty());
        assert!(
            report.warnings.iter().any(|w| w.contains("not a file")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_sidecar_naming_another_path_is_absent() {
        // §32: a sidecar naming another quarantine path is a
        // stale record, not a decision on this file.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": fp,
            "decision": "keep",
            "reason": "stale sidecar",
            "requested_by": "supervisor",
            "ts": NOW + 120,
            "quarantine_path": format!("{ORPHANS_DIR}/someone-else.orphan"),
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].decision, None);
        assert_eq!(report.orphans[0].decision_source, "none");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("treated as absent")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn orphan_status_warns_instead_of_silently_dropping_malformed_records() {
        // §34 (council 81, general improvement): a decision
        // line with no file, a decision line with no decision
        // field, and a sidecar with no valid ts all warn — none
        // of them vanishes silently — while the one good line
        // still decides the row.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        let sidecar = serde_json::json!({
            "file": TARGET_SNAPSHOT,
            "fingerprint": fp,
            "decision": "delete",
            "reason": "undated sidecar",
            "requested_by": "supervisor",
            "quarantine_path": qpath,
        });
        stdfs::write(
            dir.join(format!("{ORPHANS_DIR}/{name}.decision.json")),
            format!("{sidecar}\n"),
        )
        .unwrap();
        let log = format!(
            "{{\"event\":\"guardian.supervisor_decision\",\"decision\":\"keep\",\"reason\":\"no file field\",\"ts\":{}}}\n\
             {{\"event\":\"guardian.supervisor_decision\",\"file\":\"{TARGET_SNAPSHOT}\",\"reason\":\"no decision field\",\"ts\":{}}}\n\
             {{\"event\":\"guardian.supervisor_decision\",\"file\":\"{TARGET_SNAPSHOT}\",\"target_version\":\"2026-11-28.1\",\"measured_fingerprint\":\"{fp}\",\"decision\":\"keep\",\"reason\":\"the good line\",\"requested_by\":\"supervisor\",\"ts\":{}}}\n",
            NOW + 60,
            NOW + 60,
            NOW + 120
        );
        stdfs::write(dir.join(RECHECK_LOG), log).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_source, "audit_line");
        assert_eq!(row.decision_ts, Some(NOW + 120));
        assert!(
            report.warnings.iter().any(|w| w.contains("no file")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("no decision field")),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("no valid ts")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn orphan_status_unreadable_bytes_warn_once() {
        // §34: bytes that cannot be read warn exactly once, at
        // collection — even with no decision on the row. On
        // Windows this is a locked file at arrival (covered
        // live by boot16c-lock); on Linux the test stands a
        // symlink on /proc/self/mem, whose read fails with EIO
        // even as root (chmod cannot block a root reader, so no
        // permission trick would work here).
        let dir = test_dir();
        stdfs::create_dir_all(dir.join(ORPHANS_DIR)).unwrap();
        let name = format!("{}.{}.orphan", TARGET_SNAPSHOT, NOW + 120);
        std::os::unix::fs::symlink("/proc/self/mem", dir.join(ORPHANS_DIR).join(&name)).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].fingerprint, None);
        assert_eq!(report.orphans[0].decision, None);
        let hits: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.contains("could not be read"))
            .collect();
        assert_eq!(hits.len(), 1, "{:?}", report.warnings);
    }

    #[test]
    fn orphan_status_and_reconcile_agree_on_latest_line_decision() {
        // §34 (council 81, general improvement — the drift
        // guard for the twin): the status screen and the
        // reconciler resolve the latest LINE decision the same
        // way, on the same folder. Two directions on the same
        // fixture shape: latest delete explains the missing
        // live file (clean); latest keep expects it
        // (LiveFileMissing). The sidecar rides along agreeing
        // with the line in both cases, so it explains the file
        // in contradiction 2 without masking a drift in the
        // line resolution. Known asymmetry, NOT drift: a
        // sidecar-only decision (no line) is visible to the
        // screen but does not govern reconcile's kind-3
        // expectation, which reads lines only (§32) — the guard
        // covers the shared line resolution.
        for (first, second) in [("keep", "delete"), ("delete", "keep")] {
            let dir = test_dir();
            let bytes = manifest_json("2026-11-28.1", TGT_HASH);
            let fp = sha256_of(bytes.as_bytes());
            let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
            let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
            append_decision_line(&dir, TARGET_SNAPSHOT, first, "first call", NOW + 60, &fp);
            append_decision_line(&dir, TARGET_SNAPSHOT, second, "second call", NOW + 120, &fp);
            write_status_sidecar(&dir, name, second, "agrees with the line", NOW + 120, &fp);
            // The live file stays absent: the latest decision
            // is what decides whether that is fine.
            let status = orphan_status(&dir).unwrap();
            assert_eq!(status.orphans.len(), 1);
            let row = &status.orphans[0];
            let rec = reconcile_orphans(&dir).unwrap();
            if second == "delete" {
                assert_eq!(row.decision, Some(SupervisorDecision::Delete));
                assert!(rec.is_clean(), "{rec:?}");
            } else {
                assert_eq!(row.decision, Some(SupervisorDecision::Keep));
                assert_eq!(rec.contradictions.len(), 1, "{rec:?}");
                assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
                assert_eq!(rec.contradictions[0].file, TARGET_SNAPSHOT);
            }
        }
        // §34, council 83 condition 4: the same-stamp tie.
        // Two lines at one stamp are two operations — the last
        // line in file order wins on both sides, in both
        // directions. No sidecar rides along here: a sidecar at
        // the same stamp naming a different decision would be a
        // conflict, not a tie. The boot_scan line explains the
        // file to reconcile (contradiction 2) without touching
        // the decision resolution — kind 3 reads the latest
        // decision only.
        for (first, second) in [("keep", "delete"), ("delete", "keep")] {
            let dir = test_dir();
            let bytes = manifest_json("2026-11-28.1", TGT_HASH);
            let fp = sha256_of(bytes.as_bytes());
            let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
            append_boot_scan_line(&dir, TARGET_SNAPSHOT, &qpath, NOW + 60, &fp);
            append_decision_line(&dir, TARGET_SNAPSHOT, first, "first call", NOW + 120, &fp);
            append_decision_line(&dir, TARGET_SNAPSHOT, second, "second call", NOW + 120, &fp);
            let status = orphan_status(&dir).unwrap();
            assert_eq!(status.orphans.len(), 1);
            let row = &status.orphans[0];
            let rec = reconcile_orphans(&dir).unwrap();
            assert!(status.warnings.is_empty(), "{:?}", status.warnings);
            if second == "delete" {
                assert_eq!(row.decision, Some(SupervisorDecision::Delete));
                assert_eq!(row.decision_source, "audit_line");
                assert!(rec.is_clean(), "{rec:?}");
            } else {
                assert_eq!(row.decision, Some(SupervisorDecision::Keep));
                assert_eq!(row.decision_source, "audit_line");
                assert_eq!(rec.contradictions.len(), 1, "{rec:?}");
                assert_eq!(rec.contradictions[0].kind, ReconcileKind::LiveFileMissing);
                assert_eq!(rec.contradictions[0].file, TARGET_SNAPSHOT);
            }
        }
    }

    #[test]
    fn orphan_status_line_without_ts_warns_and_reads_zero() {
        // §34, council 83 condition 2: a decision line with no
        // valid ts warns like the sidecar does, reads as 0, and
        // loses to any dated record — the loss is named, not
        // silent. The warning names the file; the malformed
        // warnings name what they lost where it exists.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        // An undated keep line, then a dated delete line: the
        // dated record must win, and the warning must name the
        // undated line's file.
        stdfs::write(
            dir.join(RECHECK_LOG),
            format!(
                "{{\"event\":\"guardian.supervisor_decision\",\"file\":\"{TARGET_SNAPSHOT}\",\"decision\":\"keep\",\"reason\":\"no stamp\",\"requested_by\":\"supervisor\"}}\n"
            ),
        )
        .unwrap();
        append_decision_line(&dir, TARGET_SNAPSHOT, "delete", "dated call", NOW + 60, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.orphans.len(), 1);
        let row = &report.orphans[0];
        assert_eq!(row.decision, Some(SupervisorDecision::Delete));
        assert_eq!(row.decision_ts, Some(NOW + 60));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("no valid ts") && w.contains(TARGET_SNAPSHOT)));
        // An undated line alone: it reads as 0 and still
        // decides — the warning is the disclosure.
        let dir2 = test_dir();
        place_quarantined(&dir2, bytes.as_bytes(), NOW + 120);
        stdfs::write(
            dir2.join(RECHECK_LOG),
            format!(
                "{{\"event\":\"guardian.supervisor_decision\",\"file\":\"{TARGET_SNAPSHOT}\",\"decision\":\"keep\",\"reason\":\"no stamp\",\"requested_by\":\"supervisor\"}}\n"
            ),
        )
        .unwrap();
        let report2 = orphan_status(&dir2).unwrap();
        let row2 = &report2.orphans[0];
        assert_eq!(row2.decision, Some(SupervisorDecision::Keep));
        assert_eq!(row2.decision_ts, Some(0));
        assert!(report2.warnings.iter().any(|w| w.contains("no valid ts")));
        // A line with no file names its decision; a line with
        // no decision field names its file.
        let dir3 = test_dir();
        place_quarantined(&dir3, bytes.as_bytes(), NOW + 120);
        stdfs::write(
            dir3.join(RECHECK_LOG),
            "{\"event\":\"guardian.supervisor_decision\",\"decision\":\"keep\",\"reason\":\"no file field\",\"ts\":1796000000}\n{\"event\":\"guardian.supervisor_decision\",\"file\":\"manifest.target.json\",\"reason\":\"no decision field\",\"ts\":1796000001}\n",
        )
        .unwrap();
        let report3 = orphan_status(&dir3).unwrap();
        assert!(report3
            .warnings
            .iter()
            .any(|w| w.contains("no file") && w.contains("decision keep")));
        assert!(report3
            .warnings
            .iter()
            .any(|w| w.contains("no decision field") && w.contains(TARGET_SNAPSHOT)));
    }

    #[test]
    fn orphan_status_human_display_shows_flip_history() {
        // §34, council 83 condition 3: the text screen carries
        // the flip — a supervisor reading only this screen must
        // see that the decision changed.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        append_decision_line(&dir, TARGET_SNAPSHOT, "keep", "first call", NOW + 60, &fp);
        append_decision_line(
            &dir,
            TARGET_SNAPSHOT,
            "delete",
            "changed mind",
            NOW + 120,
            &fp,
        );
        let report = orphan_status(&dir).unwrap();
        let row = &report.orphans[0];
        assert_eq!(row.previous_decision, Some(SupervisorDecision::Keep));
        assert_eq!(row.decision_changes, 1);
        let text = report.render_text();
        assert!(text.contains("delete (audit_line, ts"), "{text}");
        assert!(text.contains("previously keep (1 change)"), "{text}");
    }

    #[test]
    fn orphan_status_exit_code_contract() {
        // §34, council 83 condition 1: the strict exit contract
        // — 0 on full evidence with nothing to refuse; 3 on a
        // known mismatch under --strict, on any undecided row
        // under --strict, and on sidecar-only evidence either
        // way. A decision with an unknown match (no fingerprint
        // — the locked file at arrival) still passes under
        // --strict: refusing it would fail the gate on the very
        // state the screen was built to carry.
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let other_fp = sha256_of(b"other bytes");
        // A decided, matching keep: 0 either way.
        let dir = test_dir();
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "still needed", NOW + 120, &fp);
        let report = orphan_status(&dir).unwrap();
        assert_eq!(orphan_status_exit(&report, false), 0);
        assert_eq!(orphan_status_exit(&report, true), 0);
        // A delete decided on other bytes: 0 without --strict,
        // 3 with it.
        let dir2 = test_dir();
        let qpath2 = place_quarantined(&dir2, bytes.as_bytes(), NOW + 120);
        let name2 = qpath2.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(
            &dir2,
            name2,
            "delete",
            "decided elsewhere",
            NOW + 120,
            &other_fp,
        );
        let report2 = orphan_status(&dir2).unwrap();
        assert_eq!(report2.orphans[0].decision_matches_bytes, Some(false));
        assert_eq!(orphan_status_exit(&report2, false), 0);
        assert_eq!(orphan_status_exit(&report2, true), 3);
        // An undecided row: 0 without --strict, 3 with it.
        let dir3 = test_dir();
        place_quarantined(&dir3, bytes.as_bytes(), NOW + 120);
        let report3 = orphan_status(&dir3).unwrap();
        assert_eq!(report3.orphans[0].decision, None);
        assert_eq!(orphan_status_exit(&report3, false), 0);
        assert_eq!(orphan_status_exit(&report3, true), 3);
        // A decision with no fingerprint to check against:
        // passes under --strict.
        let dir4 = test_dir();
        let qpath4 = place_quarantined(&dir4, bytes.as_bytes(), NOW + 120);
        let name4 = qpath4.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        stdfs::write(
            dir4.join(format!("{ORPHANS_DIR}/{name4}.decision.json")),
            serde_json::json!({
                "file": TARGET_SNAPSHOT,
                "decision": "keep",
                "reason": "no fingerprint recorded",
                "requested_by": "supervisor",
                "ts": NOW + 120,
                "quarantine_path": qpath4,
            })
            .to_string(),
        )
        .unwrap();
        let report4 = orphan_status(&dir4).unwrap();
        assert_eq!(report4.orphans[0].decision_matches_bytes, None);
        assert_eq!(orphan_status_exit(&report4, true), 0);
        // Sidecar-only evidence: 3 either way.
        let dir5 = test_dir();
        place_quarantined(&dir5, bytes.as_bytes(), NOW + 120);
        stdfs::write(dir5.join(RECHECK_LOG), "").unwrap();
        stdfs::remove_file(dir5.join(RECHECK_LOG)).unwrap();
        stdfs::create_dir(dir5.join(RECHECK_LOG)).unwrap();
        let report5 = orphan_status(&dir5).unwrap();
        assert_eq!(report5.evidence, ReconcileEvidence::SidecarOnly);
        assert_eq!(orphan_status_exit(&report5, false), 3);
        assert_eq!(orphan_status_exit(&report5, true), 3);
    }

    #[test]
    fn orphan_status_human_display_lists_rows_warnings_and_record_command() {
        // §34: the text screen carries the same rows as the
        // JSON — decided + undecided + the warning — in one
        // readable page.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(bytes.as_bytes());
        let qpath = place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        let name = qpath.strip_prefix(&format!("{ORPHANS_DIR}/")).unwrap();
        write_status_sidecar(&dir, name, "keep", "still needed", NOW + 120, &fp);
        // A second, undecided orphan (its live name is the
        // pre-recover snapshot) + one malformed line for the
        // warnings section.
        place_quarantined_named(&dir, PRE_RECOVER_SNAPSHOT, bytes.as_bytes(), NOW + 121);
        stdfs::write(
            dir.join(RECHECK_LOG),
            "{\"event\":\"guardian.supervisor_decision\",\"decision\":\"keep\",\"reason\":\"no file field\",\"ts\":1796000000}\n",
        )
        .unwrap();
        let report = orphan_status(&dir).unwrap();
        let text = report.render_text();
        assert!(
            text.starts_with("# orphan status — 2 orphan(s), evidence full, audit log present"),
            "{text}"
        );
        assert!(text.contains("keep (sidecar, ts"), "{text}");
        assert!(text.contains("match yes"), "{text}");
        assert!(text.contains("no decision (none)"), "{text}");
        assert!(text.contains("record: boot-scan"), "{text}");
        assert!(text.contains("warnings:"), "{text}");
        assert!(text.contains("no file"), "{text}");
        assert!(!text.contains("next step:"), "{text}");
    }

    #[test]
    fn orphan_status_human_display_empty_report() {
        // §34: a fresh dir renders a two-line screen — the
        // header and the gate line (§36) — no warnings
        // section, no next step.
        let dir = test_dir();
        let report = orphan_status(&dir).unwrap();
        let text = report.render_text();
        assert_eq!(
            text,
            "# orphan status — 0 orphan(s), evidence full, audit log absent\ngate: pass"
        );
    }

    #[test]
    fn orphan_status_human_display_names_next_step_under_sidecar_only() {
        // §34: under sidecar-only evidence the text screen
        // closes with the same next_step the JSON carries — the
        // screen must not hide the recovery step from a reader
        // who never opens the JSON.
        let dir = test_dir();
        let bytes = manifest_json("2026-11-28.1", TGT_HASH);
        place_quarantined(&dir, bytes.as_bytes(), NOW + 120);
        stdfs::write(dir.join(RECHECK_LOG), "").unwrap();
        stdfs::remove_file(dir.join(RECHECK_LOG)).unwrap();
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let report = orphan_status(&dir).unwrap();
        assert_eq!(report.evidence, ReconcileEvidence::SidecarOnly);
        let text = report.render_text();
        assert!(text.contains("evidence sidecar_only"), "{text}");
        assert!(text.contains("next step: restore the audit log"), "{text}");
        assert!(text.contains("no decision (unknown)"), "{text}");
    }
}
