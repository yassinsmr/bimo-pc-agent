//! The re-check consumer ("مستهلك إعادة الفحص", cycle 132).
//!
//! Spec: dashboard spec §22. After a successful rollback the executor
//! writes `recheck-request.json` (the re-scan trigger); gate 9 then
//! blocks every further rollback until the request is consumed —
//! without this unit the first rollback would lock rollbacks forever.
//! The consumer reads the request, verifies the current package is
//! the rolled-back target (fail-closed), issues one integrity verdict
//! per listed file, records the verdicts in a dedicated
//! `recheck.log.jsonl` (never in `dashboard.log.jsonl` — the replay
//! validator's vocabulary is exactly the six rollback-session names,
//! §19), and deletes the request.
//!
//! §25 (cycle 135): the executor also writes `manifest.target.json`,
//! a byte-identical copy of the target bytes. The consume deletes the
//! snapshot with the request, the supervisor clear deletes both, and
//! `recover_target_from_snapshot` restores the original bytes from
//! the snapshot after a `fingerprint_mismatch` refusal — the
//! re-serialised manifest is replaced by the bytes gate 7 passed, and
//! the supervisor re-runs the consume. A snapshot that does not hash
//! to the request's fingerprint refuses the recovery.
//!
//! Honest scope boundary (§22): the consumer judges the *integrity of
//! the re-scan scope* only — whether each file is still the same bytes
//! the rollback was based on. The definitional re-verdict (is the file
//! still bad under the rolled-back definitions) belongs to the future
//! guardian scan unit, which reads `recheck.log.jsonl` as its source.
//! This unit never claims to have re-judged a file definitionally and
//! never releases any file.

use crate::execute::{
    format_age, load_manifest_fingerprinted, recheck_request_age, write_bytes_atomic, AgeSource,
    CURRENT_MANIFEST, PRE_RECOVER_SNAPSHOT, RECHECK_REQUEST, TARGET_SNAPSHOT,
};
use bimo_dashboard::events::append_named_log_line;
use bimo_dashboard::rollback::{normalize_hash, HeldFile};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// The guardian's re-check trail — one line per file verdict plus one
/// summary line per consumed request. A separate file from
/// `dashboard.log.jsonl` on purpose (§22): re-check events are not
/// rollback-session events, so they must not enter the replay
/// validator's six-name vocabulary.
pub const RECHECK_LOG: &str = "recheck.log.jsonl";

/// Cutoff for the legacy path (§24, council 72 condition 5): a
/// request without `target_fingerprint` is a legacy request only if
/// its stamp proves it was written before cycle 134 started
/// (2026-11-30 22:17 UTC). A fresh-stamped request without a
/// fingerprint is corrupt: the writer dropped the field. Stated
/// limit: this catches an accidental writer regression (fail loud),
/// not a deliberate forgery — the stamp lives in the same unsigned
/// file as the field.
pub const LEGACY_CUTOFF_TS: i64 = 1_796_077_020;

/// A validated re-check request (schema v1, as written by the
/// executor — §20). `created_at`/`ts` are optional: files written
/// before cycle 131 carry `ts` only, and a corrupt stamp never blocks
/// the load — the age chain treats `0` and future stamps as absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecheckRequest {
    pub target_version: String,
    pub target_package_hash: String,
    /// §24 (cycle 134): the gate fingerprint of the target manifest
    /// bytes — the exact bytes gate 7 passed, now installed as
    /// current. `None` for requests written before cycle 134: those
    /// consume on the two-field gate unchanged (legacy path).
    pub target_fingerprint: Option<String>,
    pub created_at: Option<i64>,
    pub ts: Option<i64>,
    pub requested_by: String,
    pub files: Vec<HeldFile>,
}

/// Integrity verdict for one listed file (§22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVerdict {
    /// On disk, and the hash matches the recorded one.
    Unchanged,
    /// On disk, but the hash differs from the recorded one.
    Changed,
    /// Not on disk.
    Missing,
    /// On disk, but the read failed (permissions / lock) — not
    /// `Missing`: a read error is not an absence.
    Unreadable,
}

impl FileVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileVerdict::Unchanged => "unchanged",
            FileVerdict::Changed => "changed",
            FileVerdict::Missing => "missing",
            FileVerdict::Unreadable => "unreadable",
        }
    }
}

/// One file's re-check outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecheck {
    pub path: String,
    pub sha256_recorded: String,
    pub was_known_bad: bool,
    pub verdict: FileVerdict,
}

/// Why the consumer refused to act. Every refusal leaves the request
/// file in place — a refusal never deletes a request; deletion has
/// exactly two named paths (consume, supervisor clear).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeRefusal {
    /// The current package is not the rolled-back target (version or
    /// hash differs) — the disk moved after the rollback, or the
    /// request was tampered with. The request stays for the
    /// supervisor to inspect / clear.
    VersionMismatch {
        current_version: String,
        target_version: String,
    },
    /// §24 (cycle 134): the parsed fields match, but the current
    /// manifest's raw bytes are not the bytes gate 7 passed — the
    /// manifest was re-serialised or rewritten after the rollback.
    /// A distinct refusal from `VersionMismatch` on purpose: the
    /// versions agree, so calling it a version mismatch would lie
    /// in the audit line. The request stays.
    FingerprintMismatch {
        current_fingerprint: String,
        target_fingerprint: String,
    },
    /// The current manifest cannot be read at all — fail-closed, the
    /// request stays.
    ManifestUnreadable { detail: String },
    /// The request file itself is unreadable or fails validation —
    /// the request stays for the supervisor to inspect / clear.
    CorruptRequest { detail: String },
    /// The root guard (council 70, condition 1): every listed file
    /// is missing at once — or every one unreadable — which reads as
    /// a disconnected / unreadable root, not as per-file verdicts.
    /// The request stays and no verdict line is written: recording
    /// all-`missing` verdicts would poison the trail and unblock
    /// gate 9 on a lie. The supervisor clears it with a named reason
    /// (or `--force`) once the root is checked.
    RootUnavailable { detail: String },
}

impl ConsumeRefusal {
    pub fn display(&self) -> String {
        match self {
            ConsumeRefusal::VersionMismatch {
                current_version,
                target_version,
            } => format!(
                "version_mismatch: current is {current_version}, request targets {target_version}"
            ),
            ConsumeRefusal::FingerprintMismatch {
                current_fingerprint,
                target_fingerprint,
            } => format!(
                "fingerprint_mismatch: current manifest bytes hash to {current_fingerprint}, request targets {target_fingerprint}"
            ),
            ConsumeRefusal::ManifestUnreadable { detail } => {
                format!("manifest_unreadable: {detail}")
            }
            ConsumeRefusal::CorruptRequest { detail } => {
                format!("corrupt_request: {detail}")
            }
            ConsumeRefusal::RootUnavailable { detail } => {
                format!("root_unavailable: {detail}")
            }
        }
    }

    /// The bare reason name (for the machine-readable outcome).
    pub fn as_str(&self) -> &'static str {
        match self {
            ConsumeRefusal::VersionMismatch { .. } => "version_mismatch",
            ConsumeRefusal::FingerprintMismatch { .. } => "fingerprint_mismatch",
            ConsumeRefusal::ManifestUnreadable { .. } => "manifest_unreadable",
            ConsumeRefusal::CorruptRequest { .. } => "corrupt_request",
            ConsumeRefusal::RootUnavailable { .. } => "root_unavailable",
        }
    }
}

/// What consuming the pending request did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// No `recheck-request.json` in the data dir — a successful
    /// no-op, nothing written.
    NoRequest,
    /// Every listed file got a verdict, the verdicts + summary are in
    /// `recheck.log.jsonl`, and the request file is deleted.
    /// `fingerprint_checked` says whether the gate fingerprint was
    /// actually verified in this consumption (council 72, condition
    /// 2) — a legacy consume must not read as a fingerprinted one.
    Consumed {
        target_version: String,
        files: Vec<FileRecheck>,
        fingerprint_checked: bool,
    },
    /// The consumer refused to act; the request file is untouched.
    Refused { reason: ConsumeRefusal },
}

/// What the supervisor clear did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearOutcome {
    /// No request to clear — a successful no-op, nothing written.
    NoRequest,
    /// The request was deleted after a `guardian.recheck_cleared`
    /// line named the reason. The re-scan was skipped on purpose;
    /// the files stay un-rechecked under the new definitions.
    Cleared {
        target_version: Option<String>,
        files: usize,
    },
    /// The supervisor asked to clear a request the consumer could
    /// have consumed, without `--force` (council 70, condition 4).
    /// Nothing was deleted and no line was written: clearing a
    /// consumable request skips a re-check that would have succeeded,
    /// so it costs an explicit `--force` on top of the reason.
    RefusedConsumable,
}

/// Read-only view of a pending request (for `--inspect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecheckInspection {
    pub request: RecheckRequest,
    pub age_secs: Option<u64>,
    pub age_source: AgeSource,
    /// §24, council 72 condition 3: the fingerprint of the current
    /// manifest's raw bytes, when the manifest loads — `None` when
    /// it does not, so the supervisor sees both sides of the
    /// comparison instead of the request's half only.
    pub current_fingerprint: Option<String>,
    /// §24, council 72 idea (أ): the identity gate previewed
    /// read-only — `"pass"`, or the refusal reason name
    /// (`version_mismatch` / `fingerprint_mismatch` /
    /// `manifest_unreadable`). An identity preview only: the root
    /// guard is not previewed, so `pass` means the identity passes,
    /// not that the consume will succeed.
    pub identity_gate: String,
}

impl RecheckInspection {
    /// The age as printed: `3d30m old (created_at)`, or `None` when
    /// no source yields an age — no age rather than a lie (§22, the
    /// cycle-131 chain).
    pub fn age_display(&self) -> Option<String> {
        self.age_secs
            .map(|age| format!("{} old ({})", format_age(age), self.age_source.as_str()))
    }
}

/// Load and validate the pending request. Returns the refusal for a
/// corrupt file instead of panicking — the caller reports it and
/// leaves the file for the supervisor.
pub fn load_recheck_request(data_dir: &Path) -> Result<RecheckRequest, ConsumeRefusal> {
    let path = data_dir.join(RECHECK_REQUEST);
    let text = fs::read_to_string(&path).map_err(|e| ConsumeRefusal::CorruptRequest {
        detail: format!("cannot read {}: {e}", path.display()),
    })?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| ConsumeRefusal::CorruptRequest {
            detail: format!("not valid JSON: {e}"),
        })?;
    parse_recheck_request(&v)
}

fn parse_recheck_request(v: &serde_json::Value) -> Result<RecheckRequest, ConsumeRefusal> {
    let corrupt = |detail: &str| ConsumeRefusal::CorruptRequest {
        detail: detail.to_string(),
    };
    if v.get("schema").and_then(|s| s.as_u64()) != Some(1) {
        return Err(corrupt("schema must be 1"));
    }
    let target_version = v
        .get("target_version")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| corrupt("target_version missing or empty"))?
        .to_string();
    let target_package_hash = v
        .get("target_package_hash")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| corrupt("target_package_hash missing or empty"))?
        .to_string();
    // §24 (cycle 134): optional — requests written before cycle 134
    // carry no fingerprint and consume on the two-field gate
    // (legacy path). When present it must be a 64-hex fingerprint;
    // a malformed one is a corrupt request, not a silent downgrade
    // to the legacy gate.
    let target_fingerprint = match v.get("target_fingerprint") {
        None | Some(serde_json::Value::Null) => None,
        Some(s) => {
            let fp = s
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| corrupt("target_fingerprint must be a string"))?;
            if fp.len() != 64 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(corrupt("target_fingerprint must be 64 hex characters"));
            }
            Some(fp.to_string())
        }
    };
    // Council 72, condition 5 (cutoff date, corrected form): a
    // request without a fingerprint is a legacy request only if its
    // stamp proves it was written before cycle 134
    // (`LEGACY_CUTOFF_TS`). A fresh-stamped — or unstamped —
    // request without a fingerprint is corrupt: the writer dropped
    // the field, and the gap §24 closes would reopen silently.
    // Stated limit: this catches an accidental writer regression
    // (fail loud), not a deliberate forgery — the stamp lives in the
    // same unsigned file as the field.
    if target_fingerprint.is_none() {
        let stamp = v
            .get("created_at")
            .and_then(|n| n.as_i64())
            .filter(|t| *t > 0)
            .or_else(|| v.get("ts").and_then(|n| n.as_i64()).filter(|t| *t > 0));
        match stamp {
            Some(t) if t < LEGACY_CUTOFF_TS => {}
            _ => {
                return Err(corrupt(
                    "request without target_fingerprint must be stamped before the cycle-134 cutoff",
                ));
            }
        }
    }
    let files = v
        .get("files")
        .and_then(|f| f.as_array())
        .ok_or_else(|| corrupt("files missing or not an array"))?;
    // Council 70, condition 2: an empty file list is a corrupt
    // request, not a vacuous success — consuming it would unlock gate
    // 9 with zero evidence. Duplicate paths (normalised: trimmed +
    // lowercased, Windows paths are case-insensitive) would inflate
    // the summary counts and could judge one file twice.
    if files.is_empty() {
        return Err(corrupt("files is empty"));
    }
    let mut held = Vec::with_capacity(files.len());
    let mut seen: Vec<String> = Vec::with_capacity(files.len());
    for (idx, f) in files.iter().enumerate() {
        let path = f
            .get("path")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| corrupt(&format!("files[{idx}].path missing or empty")))?;
        let normalised = path.trim().to_ascii_lowercase();
        if seen.contains(&normalised) {
            return Err(corrupt(&format!(
                "files[{idx}].path duplicates an earlier entry"
            )));
        }
        seen.push(normalised);
        let sha256 = f
            .get("sha256")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| corrupt(&format!("files[{idx}].sha256 missing or empty")))?;
        let was_known_bad = f
            .get("was_known_bad")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        held.push(HeldFile {
            path: path.to_string(),
            sha256: sha256.to_string(),
            known_bad_now: was_known_bad,
        });
    }
    Ok(RecheckRequest {
        target_version,
        target_package_hash,
        target_fingerprint,
        created_at: v.get("created_at").and_then(|n| n.as_i64()),
        ts: v.get("ts").and_then(|n| n.as_i64()),
        requested_by: v
            .get("requested_by")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        files: held,
    })
}

/// Lowercase hex of bytes — no new dependency (same two-line helper
/// as `bimo-hand`'s `hex_encode`).
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// SHA-256 of a file, streamed in 64 KiB chunks — held / isolated
/// files can be game-sized, so the file is never loaded whole into
/// memory. `Err` is a read failure, never a verdict.
fn file_sha256(path: &Path) -> Result<String, String> {
    let f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(65_536, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Resolve a listed path: absolute as-is, relative against the data
/// dir (§22).
fn resolve_file_path(data_dir: &Path, listed: &str) -> PathBuf {
    let p = PathBuf::from(listed);
    if p.is_absolute() {
        p
    } else {
        data_dir.join(p)
    }
}

fn verdict_for(data_dir: &Path, file: &HeldFile) -> FileRecheck {
    let path = resolve_file_path(data_dir, &file.path);
    let verdict = match fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileVerdict::Missing,
        Err(_) => FileVerdict::Unreadable,
        Ok(_) => match file_sha256(&path) {
            Ok(hash) => {
                if normalize_hash(&hash) == normalize_hash(&file.sha256) {
                    FileVerdict::Unchanged
                } else {
                    FileVerdict::Changed
                }
            }
            Err(_) => FileVerdict::Unreadable,
        },
    };
    FileRecheck {
        path: file.path.clone(),
        sha256_recorded: file.sha256.clone(),
        was_known_bad: file.known_bad_now,
        verdict,
    }
}

fn counts(files: &[FileRecheck]) -> (usize, usize, usize, usize) {
    let mut unchanged = 0;
    let mut changed = 0;
    let mut missing = 0;
    let mut unreadable = 0;
    for f in files {
        match f.verdict {
            FileVerdict::Unchanged => unchanged += 1,
            FileVerdict::Changed => changed += 1,
            FileVerdict::Missing => missing += 1,
            FileVerdict::Unreadable => unreadable += 1,
        }
    }
    (unchanged, changed, missing, unreadable)
}

/// SHA-256 of the request file's raw bytes, as read (council 70,
/// condition 3 — the request fingerprint, idea (أ) in log-embedded
/// form). A crash-retry reads the same bytes, so it re-emits lines
/// with the same fingerprint: a log reader treats lines with the same
/// (fingerprint, path, verdict) as one consumption, never as two
/// checks.
fn request_fingerprint(data_dir: &Path) -> Option<String> {
    let bytes = fs::read(data_dir.join(RECHECK_REQUEST)).ok()?;
    Some(sha256_bytes(&bytes))
}

/// Delete the recovery files (§25) when they exist: the target
/// snapshot and the pre-recover quarantine. A snapshot with no
/// request is inert — no path reads it except recovery, and recovery
/// needs a pending request — so consume and clear are the two named
/// deletion paths, and both tolerate missing files (legacy requests
/// predate them). Any other deletion failure is loud: stale target
/// bytes must never be mistaken for a live target.
fn delete_recovery_files(data_dir: &Path) -> Result<(), String> {
    for name in [TARGET_SNAPSHOT, PRE_RECOVER_SNAPSHOT] {
        let path = data_dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "recovery file could not be deleted ({}): {e}",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Best-effort audit trace when a recovery-file deletion fails after
/// the verdicts were already recorded (council 73, improvement (د)):
/// the loud stdout error alone would leave the log claiming a
/// complete consumption. The append itself is best-effort — a broken
/// log cannot be fixed by writing to it.
fn note_recovery_delete_failure(data_dir: &Path, detail: &str, requested_by: &str, ts: i64) {
    let line = json!({
        "event": "guardian.snapshot_delete_failed",
        "request_fingerprint": request_fingerprint(data_dir),
        "detail": detail,
        "requested_by": requested_by,
        "ts": ts,
    });
    let _ = append_named_log_line(data_dir, RECHECK_LOG, &line.to_string());
}

/// SHA-256 hex of raw bytes (council 70, condition 3; reused by the
/// gate fingerprint, §23 — one helper for both fingerprints).
pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// The outcome of the identity gate (§22 + §24): the validated
/// request, the fingerprint of the current manifest's raw bytes when
/// the manifest loaded, and the refusal when the gate failed. `Err`
/// from `check_identity` means the request itself could not be
/// loaded — a corrupt request, not a gate verdict.
struct IdentityGate {
    request: RecheckRequest,
    current_fingerprint: Option<String>,
    refusal: Option<ConsumeRefusal>,
}

/// The identity half of `prepare_consume`, reusable by `--inspect`
/// (§24, council 72 idea (أ)): version + package_hash, then the
/// gate fingerprint when the request carries one. No file verdicts,
/// no log lines — a pure check the supervisor can preview before
/// deciding to clear.
fn check_identity(data_dir: &Path) -> Result<IdentityGate, ConsumeRefusal> {
    let request = load_recheck_request(data_dir)?;
    // §24 (cycle 134): the manifest is loaded fingerprinted (one
    // read, hash + parse from the same bytes — the §23 single-read
    // rule), and when the request carries a target fingerprint the
    // current bytes must hash to it too — a re-serialised manifest
    // with identical parsed fields no longer passes.
    let (current, current_fingerprint) =
        match load_manifest_fingerprinted(&data_dir.join(crate::execute::CURRENT_MANIFEST)) {
            Ok(pair) => pair,
            Err(e) => {
                return Ok(IdentityGate {
                    request,
                    current_fingerprint: None,
                    refusal: Some(ConsumeRefusal::ManifestUnreadable {
                        detail: format!("{e:?}"),
                    }),
                });
            }
        };
    let refusal = if current.version != request.target_version
        || normalize_hash(&current.package_hash) != normalize_hash(&request.target_package_hash)
    {
        Some(ConsumeRefusal::VersionMismatch {
            current_version: current.version,
            // Cloned: the request itself still travels into the
            // IdentityGate below for `--inspect` to display.
            target_version: request.target_version.clone(),
        })
    } else if let Some(target_fingerprint) = &request.target_fingerprint {
        if normalize_hash(&current_fingerprint) != normalize_hash(target_fingerprint) {
            Some(ConsumeRefusal::FingerprintMismatch {
                current_fingerprint: current_fingerprint.clone(),
                target_fingerprint: target_fingerprint.clone(),
            })
        } else {
            None
        }
    } else {
        None
    };
    Ok(IdentityGate {
        request,
        current_fingerprint: Some(current_fingerprint),
        refusal,
    })
}

/// Load the request, pass the identity gate, judge every file, and
/// apply the root guard — the read-only half of a consume, shared by
/// `consume_recheck_request` and the clear command's consumability
/// check. Returns the refusal instead of writing anything.
fn prepare_consume(data_dir: &Path) -> Result<(RecheckRequest, Vec<FileRecheck>), ConsumeRefusal> {
    let gate = check_identity(data_dir)?;
    if let Some(reason) = gate.refusal {
        return Err(reason);
    }
    let request = gate.request;
    let files: Vec<FileRecheck> = request
        .files
        .iter()
        .map(|f| verdict_for(data_dir, f))
        .collect();
    // Root guard (council 70, condition 1): every listed file missing
    // at once — or every one unreadable — reads as a disconnected /
    // unreadable root, not as per-file verdicts. Refuse before a
    // single verdict line is written; the supervisor clears it with a
    // named reason once the root is checked. A single genuinely
    // deleted file in a one-file request takes the same path (the
    // supervisor's `--clear` decides it) — fail-closed, documented
    // in §22.
    if !files.is_empty()
        && (files.iter().all(|f| f.verdict == FileVerdict::Missing)
            || files.iter().all(|f| f.verdict == FileVerdict::Unreadable))
    {
        let all_missing = files.iter().all(|f| f.verdict == FileVerdict::Missing);
        return Err(ConsumeRefusal::RootUnavailable {
            detail: if all_missing {
                format!(
                    "all {} listed files are missing at once — the root looks disconnected, not the files deleted",
                    files.len()
                )
            } else {
                format!(
                    "all {} listed files are unreadable at once — the root looks unavailable",
                    files.len()
                )
            },
        });
    }
    Ok((request, files))
}

/// Consume the pending re-check request (§22). Order: verdicts first,
/// audit lines second, request deletion last. Returns `Err` only when
/// an audit write (or the final deletion) fails — a loud failure the
/// caller must shout about, never swallow: the verdicts may already
/// be recorded while the request still blocks gate 9, and a re-run
/// re-emits them (duplicates carry the same request fingerprint and
/// are one consumption, §22).
pub fn consume_recheck_request(
    data_dir: &Path,
    requested_by: &str,
    ts: i64,
) -> Result<ConsumeOutcome, String> {
    let path = data_dir.join(RECHECK_REQUEST);
    if !path.exists() {
        return Ok(ConsumeOutcome::NoRequest);
    }
    let fingerprint = request_fingerprint(data_dir);
    let (request, files) = match prepare_consume(data_dir) {
        Ok(pair) => pair,
        Err(reason) => return Ok(ConsumeOutcome::Refused { reason }),
    };
    // Council 72, condition 2: the trail must say whether the gate
    // fingerprint was actually checked in this consumption — a legacy
    // consume and a fingerprinted consume must not leave identical
    // trails.
    let fingerprint_checked = request.target_fingerprint.is_some();
    let (unchanged, changed, missing, unreadable) = counts(&files);
    for f in &files {
        let line = json!({
            "event": "guardian.recheck",
            "request_fingerprint": fingerprint,
            "fingerprint_checked": fingerprint_checked,
            "target_version": request.target_version,
            "path": f.path,
            "sha256_recorded": f.sha256_recorded,
            "verdict": f.verdict.as_str(),
            "was_known_bad": f.was_known_bad,
            "created_at": request.created_at,
            "requested_by": requested_by,
            "ts": ts,
        });
        append_named_log_line(data_dir, RECHECK_LOG, &line.to_string())
            .map_err(|e| e.to_string())?;
    }
    // Scope tag (council 70, condition 3 — the Executor's condition
    // 4, merged): this is a bytes-integrity verdict on the re-scan
    // scope only, never a definitional re-verdict. The summary line
    // is where a reader could mistake it for a re-verification, so
    // the tag lives here (and in the binary's JSON output).
    //
    // Council 75, condition 1(a): the summary line also carries the
    // gate fingerprint — `target_fingerprint` is the hash of the
    // target bytes the request pointed at (null for a legacy
    // consume). The boot scanner (§26) binds an orphan snapshot's
    // deletion to this field: a terminal line proves the lifecycle
    // ended AND names the exact bytes it ended for. It is NOT the
    // `request_fingerprint` above, which hashes the request file
    // itself — that field can never identify orphan bytes, because
    // the request is deleted in the danger scenario (review 3).
    let summary = json!({
        "event": "guardian.recheck_completed",
        "request_fingerprint": fingerprint,
        "fingerprint_checked": fingerprint_checked,
        "target_fingerprint": request.target_fingerprint.clone(),
        "scope": "bytes-integrity-only",
        "target_version": request.target_version,
        "files": files.len(),
        "unchanged": unchanged,
        "changed": changed,
        "missing": missing,
        "unreadable": unreadable,
        "created_at": request.created_at,
        "requested_by": requested_by,
        "ts": ts,
    });
    append_named_log_line(data_dir, RECHECK_LOG, &summary.to_string())
        .map_err(|e| e.to_string())?;
    fs::remove_file(&path).map_err(|e| {
        format!(
            "recheck verdicts recorded but request could not be deleted ({}): {e}",
            path.display()
        )
    })?;
    // §25: the consume deletes the request *and* the recovery files
    // (after the summary) — the snapshot's job ends with the
    // consumption it was written for; a leftover snapshot would be
    // stale target bytes a later recovery could mistake for a live
    // target.
    delete_recovery_files(data_dir).map_err(|e| {
        note_recovery_delete_failure(data_dir, &e, requested_by, ts);
        format!("recheck verdicts recorded but {e}")
    })?;
    Ok(ConsumeOutcome::Consumed {
        target_version: request.target_version,
        files,
        fingerprint_checked,
    })
}

/// Read-only inspection of the pending request (§22). No writes of
/// any kind — the request stays, no log line is appended. The
/// identity gate is previewed through `check_identity` (§24, council
/// 72 idea (أ)): the supervisor learns whether the request would
/// pass the gate — and why it would refuse — before deciding to
/// clear it, without a trial consume and without a log line.
pub fn inspect_recheck_request(data_dir: &Path) -> Result<Option<RecheckInspection>, String> {
    let path = data_dir.join(RECHECK_REQUEST);
    if !path.exists() {
        return Ok(None);
    }
    let gate = check_identity(data_dir)
        .map_err(|r| format!("cannot inspect pending request: {}", r.display()))?;
    let (age_secs, age_source) = recheck_request_age(data_dir);
    let identity_gate = match &gate.refusal {
        None => "pass".to_string(),
        Some(reason) => reason.as_str().to_string(),
    };
    Ok(Some(RecheckInspection {
        request: gate.request,
        age_secs,
        age_source,
        current_fingerprint: gate.current_fingerprint,
        identity_gate,
    }))
}

/// The supervisor escape hatch (§22): delete a pending request the
/// consumer refuses (e.g. a version mismatch after manual tampering)
/// — but never silently. A `guardian.recheck_cleared` line names the
/// reason, the target version, the age with its source and the file
/// count *before* the deletion. The re-scan is skipped on purpose;
/// the guardian's live scan stays the last net. A corrupt request
/// clears too — the line then carries what could be read (`null`
/// target version, `corrupt: true`).
///
/// Council 70, condition 4: clearing a request the consumer *could*
/// consume costs an explicit `--force` on top of the reason (`force:
/// true`); without it the clear is refused (`RefusedConsumable`) and
/// nothing is deleted. The bypass stays for the disk-offline escape —
/// consume would record false `missing` verdicts there — but it must
/// be deliberate, never a habit or an accident.
pub fn clear_recheck_request(
    data_dir: &Path,
    reason: &str,
    requested_by: &str,
    ts: i64,
    force: bool,
) -> Result<ClearOutcome, String> {
    let path = data_dir.join(RECHECK_REQUEST);
    if !path.exists() {
        return Ok(ClearOutcome::NoRequest);
    }
    if !force && prepare_consume(data_dir).is_ok() {
        return Ok(ClearOutcome::RefusedConsumable);
    }
    let fingerprint = request_fingerprint(data_dir);
    let (age_secs, age_source) = recheck_request_age(data_dir);
    let (target_version, files, corrupt, target_fingerprint) = match load_recheck_request(data_dir)
    {
        Ok(r) => (
            Some(r.target_version),
            r.files.len(),
            false,
            r.target_fingerprint,
        ),
        Err(_) => (None, 0, true, None),
    };
    let line = json!({
        "event": "guardian.recheck_cleared",
        "request_fingerprint": fingerprint,
        // Council 75, condition 1(a): same gate fingerprint as the
        // completed line (null for a corrupt or legacy request) —
        // the boot scanner binds orphan deletions to it.
        "target_fingerprint": target_fingerprint,
        "reason": reason,
        "forced": force,
        "target_version": target_version,
        "files": files,
        "corrupt": corrupt,
        "age_secs": age_secs,
        "age_source": age_source.as_str(),
        "requested_by": requested_by,
        "ts": ts,
    });
    append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()).map_err(|e| e.to_string())?;
    fs::remove_file(&path).map_err(|e| {
        format!(
            "clear line recorded but request could not be deleted ({}): {e}",
            path.display()
        )
    })?;
    // §25: the supervisor clear deletes the recovery files with
    // the request — same stale-bytes rule as the consume above.
    delete_recovery_files(data_dir).map_err(|e| {
        note_recovery_delete_failure(data_dir, &e, requested_by, ts);
        format!("clear line recorded but {e}")
    })?;
    Ok(ClearOutcome::Cleared {
        target_version,
        files,
    })
}

/// The outcome of a target-snapshot recovery (§25). A recovery is a
/// supervisor act, never a consume: it restores bytes only, writes
/// one audit line, and leaves the request pending — the supervisor
/// re-runs the consume afterwards, and the identity gate re-checks
/// the restored bytes against the request's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverOutcome {
    /// The snapshot hashed to the request's target fingerprint and
    /// its bytes now stand as the current manifest.
    Recovered { target_fingerprint: String },
    /// No pending request — nothing to recover for.
    NoRequest,
    /// No snapshot file beside the request.
    NoSnapshot,
    /// The request carries no target fingerprint (legacy) — there is
    /// nothing to verify a snapshot against.
    NoFingerprint,
    /// The snapshot's bytes hash to something else — the snapshot
    /// itself drifted, and the recovery is refused. The snapshot
    /// stays in place for forensics; the manifest is untouched.
    SnapshotMismatch {
        snapshot_fingerprint: String,
        target_fingerprint: String,
    },
    /// Council 73, condition 1: the current manifest already hashes
    /// to the request's target fingerprint — nothing to restore. A
    /// distinct no-op: no write, no audit line, exit 0.
    AlreadyMatching,
    /// Council 73, condition 1: the current manifest parses to a
    /// different version than the request targets — the disk moved on
    /// since the rollback (a newer package, not a re-serialisation).
    /// Refused without touching anything: restoring old bytes over a
    /// newer package would be a silent downgrade.
    VersionMismatch {
        current_version: String,
        target_version: String,
    },
}

/// Restore the original target bytes from the snapshot (§25) after a
/// `fingerprint_mismatch` refusal: the manifest was re-serialised
/// after the rollback, so the bytes gate 7 passed are lost from
/// `manifest.json` — the snapshot is the only copy left. The
/// snapshot must hash to the request's `target_fingerprint`
/// (normalised comparison, §24); a mismatch refuses the recovery
/// outright. Honest limit: the snapshot lives in the same data dir
/// under the same trust boundary — this is a recovery gain, not a
/// security gain (§25).
///
/// Council 73, condition 1: the current manifest's identity is
/// checked BEFORE any write — an already-matching manifest is a
/// distinct no-op (no write, no `restored` line), and a manifest
/// whose parsed version differs from the target is refused without
/// touching anything. The bytes about to be replaced are quarantined
/// in `manifest.pre-recover.json` first, so a wrong recovery is
/// reversible instead of a silent erasure.
pub fn recover_target_from_snapshot(
    data_dir: &Path,
    requested_by: &str,
    ts: i64,
) -> Result<RecoverOutcome, String> {
    let path = data_dir.join(RECHECK_REQUEST);
    if !path.exists() {
        return Ok(RecoverOutcome::NoRequest);
    }
    let request = load_recheck_request(data_dir)
        .map_err(|r| format!("cannot recover: request is corrupt ({})", r.as_str()))?;
    let Some(target_fingerprint) = &request.target_fingerprint else {
        record_recover_refusal(
            data_dir,
            "no_target_fingerprint",
            &request,
            requested_by,
            ts,
        );
        return Ok(RecoverOutcome::NoFingerprint);
    };
    // Council 73, condition 1: read the current manifest BEFORE
    // writing over it. An unreadable current manifest skips the gate
    // — restoring bytes is exactly the fix for a broken manifest —
    // but a readable one must be the request's target (same version,
    // different bytes) or the recovery is not a recovery at all.
    let (previous_fingerprint, previous_version) =
        match load_manifest_fingerprinted(&data_dir.join(CURRENT_MANIFEST)) {
            Ok((current, fp)) => {
                if normalize_hash(&fp) == normalize_hash(target_fingerprint) {
                    return Ok(RecoverOutcome::AlreadyMatching);
                }
                if current.version != request.target_version {
                    record_recover_refusal(
                        data_dir,
                        "version_mismatch",
                        &request,
                        requested_by,
                        ts,
                    );
                    return Ok(RecoverOutcome::VersionMismatch {
                        current_version: current.version,
                        target_version: request.target_version.clone(),
                    });
                }
                (Some(fp), Some(current.version))
            }
            Err(_) => (None, None),
        };
    let snap_path = data_dir.join(TARGET_SNAPSHOT);
    let snap_bytes = match fs::read(&snap_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            record_recover_refusal(data_dir, "no_target_snapshot", &request, requested_by, ts);
            return Ok(RecoverOutcome::NoSnapshot);
        }
        Err(e) => {
            return Err(format!(
                "cannot recover: target snapshot unreadable ({}): {e}",
                snap_path.display()
            ));
        }
    };
    let snapshot_fingerprint = sha256_bytes(&snap_bytes);
    if normalize_hash(&snapshot_fingerprint) != normalize_hash(target_fingerprint) {
        record_recover_refusal(data_dir, "snapshot_mismatch", &request, requested_by, ts);
        return Ok(RecoverOutcome::SnapshotMismatch {
            snapshot_fingerprint,
            target_fingerprint: target_fingerprint.clone(),
        });
    }
    // Council 73 idea (quarantine): save the bytes about to be
    // replaced before installing the snapshot, so a wrong recovery
    // can be undone from `manifest.pre-recover.json` instead of
    // erasing them. Only when the current manifest reads at all —
    // a missing or unreadable current has nothing to preserve.
    if let Ok(current_bytes) = fs::read(data_dir.join(CURRENT_MANIFEST)) {
        write_bytes_atomic(&data_dir.join(PRE_RECOVER_SNAPSHOT), &current_bytes)
            .map_err(|e| format!("cannot recover: current bytes could not be quarantined: {e}"))?;
    }
    // One atomic rename over the current manifest — the same
    // publish step the executor uses, so a crash mid-write never
    // leaves a half-written manifest behind.
    write_bytes_atomic(&data_dir.join(CURRENT_MANIFEST), &snap_bytes).map_err(|e| {
        format!("cannot recover: target snapshot could not be installed as current manifest: {e}")
    })?;
    let line = json!({
        "event": "guardian.target_snapshot_restored",
        "request_fingerprint": request_fingerprint(data_dir),
        "target_fingerprint": target_fingerprint,
        "target_version": request.target_version,
        // Council 73, condition 2: the trail names what was
        // overwritten — fingerprint and version of the manifest
        // that stood before the install (null when it was
        // unreadable and there was nothing to name).
        "previous_fingerprint": previous_fingerprint,
        "previous_version": previous_version,
        "requested_by": requested_by,
        "ts": ts,
    });
    // Council 73, condition 4: the audit line is retried — a
    // transient log failure must not report the recovery as failed
    // when the bytes are already installed. A persistent failure
    // names the state distinctly (`recovered_but_audit_line_failed`):
    // the bytes ARE restored, and re-running `--recover` is safe
    // (it now takes the AlreadyMatching path).
    let mut attempts = 0;
    loop {
        match append_named_log_line(data_dir, RECHECK_LOG, &line.to_string()) {
            Ok(()) => break,
            Err(_) if attempts < 2 => {
                attempts += 1;
            }
            Err(e) => {
                return Err(format!("recovered_but_audit_line_failed: {e}"));
            }
        }
    }
    Ok(RecoverOutcome::Recovered {
        target_fingerprint: target_fingerprint.clone(),
    })
}

/// Best-effort audit line for a refused recovery (council 73,
/// condition 3): a refusal that leaves no trace lets snapshot
/// tampering pass silently. Best-effort only — a broken log must not
/// turn a refusal into a loud failure; the stdout outcome still
/// reports it.
fn record_recover_refusal(
    data_dir: &Path,
    reason: &str,
    request: &RecheckRequest,
    requested_by: &str,
    ts: i64,
) {
    let line = json!({
        "event": "guardian.recover_refused",
        "reason": reason,
        "request_fingerprint": request_fingerprint(data_dir),
        "target_fingerprint": request.target_fingerprint,
        "target_version": request.target_version,
        "requested_by": requested_by,
        "ts": ts,
    });
    let _ = append_named_log_line(data_dir, RECHECK_LOG, &line.to_string());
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
            "bimo-watchdog-recheck-test-{}-{n}",
            std::process::id()
        ));
        stdfs::create_dir_all(&d).unwrap();
        d
    }

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z
    const CUR_HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const TGT_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn manifest_json(version: &str, hash: &str) -> String {
        format!(
            "{{\n  \"schema\": 1,\n  \"version\": \"{version}\",\n  \"fetched_at\": \"2026-11-29T06:00:00Z\",\n  \"signed_at\": \"2026-11-29T06:05:00Z\",\n  \"package_hash\": \"{hash}\",\n  \"seed_date\": \"2026-11-28\",\n  \"signature\": \"sig\"\n}}"
        )
    }

    fn write_manifest(dir: &Path, version: &str, hash: &str) {
        stdfs::write(dir.join("manifest.json"), manifest_json(version, hash)).unwrap();
    }

    fn sha256_of(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex_encode(&hasher.finalize())
    }

    fn request_json(target_version: &str, target_hash: &str, files: &serde_json::Value) -> String {
        request_json_fp(target_version, target_hash, None, files)
    }

    /// §24: same as `request_json`, plus an optional gate
    /// fingerprint of the target manifest bytes.
    fn request_json_fp(
        target_version: &str,
        target_hash: &str,
        target_fingerprint: Option<&str>,
        files: &serde_json::Value,
    ) -> String {
        request_json_fp_stamped(
            target_version,
            target_hash,
            target_fingerprint,
            Some(NOW),
            Some(NOW),
            files,
        )
    }

    /// §24 + council 72, condition 5: same as `request_json_fp`,
    /// with explicit stamps — `None` writes no stamp at all, so a
    /// cutoff test can build an unstamped request.
    fn request_json_fp_stamped(
        target_version: &str,
        target_hash: &str,
        target_fingerprint: Option<&str>,
        ts: Option<i64>,
        created_at: Option<i64>,
        files: &serde_json::Value,
    ) -> String {
        let mut obj = serde_json::json!({
            "schema": 1,
            "target_version": target_version,
            "target_package_hash": target_hash,
            "requested_by": "supervisor",
            "files": files,
        });
        if let Some(fp) = target_fingerprint {
            obj["target_fingerprint"] = serde_json::Value::String(fp.to_string());
        }
        if let Some(t) = ts {
            obj["ts"] = serde_json::Value::from(t);
        }
        if let Some(c) = created_at {
            obj["created_at"] = serde_json::Value::from(c);
        }
        obj.to_string()
    }

    fn read_recheck_log(dir: &Path) -> Vec<serde_json::Value> {
        let text = stdfs::read_to_string(dir.join(RECHECK_LOG)).unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn clean_consume_verdicts_all_four_and_deletes_request() {
        // §22: unchanged + changed + missing in one request; the
        // verdicts + summary land in recheck.log.jsonl, the request
        // is deleted, and dashboard.log.jsonl is never created.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        stdfs::write(files_dir.join("b.bin"), b"changed-bytes").unwrap();
        let a_hash = sha256_of(b"hello");
        // Known vector: sha256("hello") — guards the streaming hasher
        // against a silently-wrong implementation.
        assert_eq!(
            a_hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": a_hash, "was_known_bad": true},
            {"path": "files/b.bin", "sha256": "00".repeat(32), "was_known_bad": false},
            {"path": "files/gone.bin", "sha256": "ff".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap();
        let ConsumeOutcome::Consumed {
            target_version,
            files: verdicts,
            fingerprint_checked,
        } = outcome
        else {
            panic!("expected Consumed, got {outcome:?}")
        };
        assert_eq!(target_version, "2026-11-28.1");
        // Council 72, condition 2: a legacy consume (no fingerprint
        // in the request) records fingerprint_checked: false.
        assert!(!fingerprint_checked);
        assert_eq!(verdicts.len(), 3);
        assert_eq!(verdicts[0].verdict, FileVerdict::Unchanged);
        assert_eq!(verdicts[1].verdict, FileVerdict::Changed);
        assert_eq!(verdicts[2].verdict, FileVerdict::Missing);
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["event"], "guardian.recheck");
        assert_eq!(lines[0]["verdict"], "unchanged");
        assert_eq!(lines[0]["was_known_bad"], true);
        assert_eq!(lines[1]["verdict"], "changed");
        assert_eq!(lines[2]["verdict"], "missing");
        assert_eq!(lines[3]["event"], "guardian.recheck_completed");
        assert_eq!(lines[3]["files"], 3);
        assert_eq!(lines[3]["unchanged"], 1);
        assert_eq!(lines[3]["changed"], 1);
        assert_eq!(lines[3]["missing"], 1);
        assert_eq!(lines[3]["unreadable"], 0);
        assert_eq!(lines[3]["created_at"], NOW);
        // Council 72, condition 2: the legacy trail says so —
        // fingerprint_checked: false on every line.
        assert_eq!(lines[0]["fingerprint_checked"], false);
        assert_eq!(lines[3]["fingerprint_checked"], false);
    }

    #[test]
    fn streaming_hash_matches_one_shot_on_a_large_file() {
        // The 64 KiB chunked reader must agree with the one-shot
        // hash — a chunking bug would silently misjudge big files.
        let dir = test_dir();
        let big = vec![0xABu8; 200_000];
        let path = dir.join("big.bin");
        stdfs::write(&path, &big).unwrap();
        assert_eq!(file_sha256(&path).unwrap(), sha256_of(&big));
    }

    #[test]
    fn version_mismatch_refuses_and_keeps_request_and_log_absent() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29.1", CUR_HASH);
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "version_mismatch");
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn hash_mismatch_on_same_version_refuses_too() {
        // §22: the identity gate is version AND hash — a re-fetched
        // package with the same version but different bytes is not
        // the target the rollback was based on.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", CUR_HASH);
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::VersionMismatch { .. }
            }
        ));
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn matching_fingerprint_consumes() {
        // §24: a request carrying the gate fingerprint of the exact
        // manifest bytes on disk consumes — the fingerprint gate
        // passes together with the two parsed fields.
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest_bytes).unwrap();
        let fp = sha256_of(manifest_bytes.as_bytes());
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some(&fp), &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap();
        let ConsumeOutcome::Consumed {
            target_version: consumed_version,
            fingerprint_checked,
            ..
        } = outcome
        else {
            panic!("expected Consumed, got {outcome:?}")
        };
        assert_eq!(consumed_version, "2026-11-28.1");
        // Council 72, condition 2: a fingerprinted consume records
        // fingerprint_checked: true in the outcome and in every
        // trail line.
        assert!(fingerprint_checked);
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["fingerprint_checked"], true);
        assert_eq!(lines[1]["event"], "guardian.recheck_completed");
        assert_eq!(lines[1]["fingerprint_checked"], true);
    }

    #[test]
    fn fresh_stamped_request_without_fingerprint_is_corrupt() {
        // Council 72, condition 5: a request stamped at/after the
        // cycle-134 cutoff without a fingerprint is corrupt — the
        // writer dropped the field, and the gap §24 closes would
        // reopen silently. The refusal keeps the request for the
        // supervisor.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp_stamped(
                "2026-11-28.1",
                TGT_HASH,
                None,
                Some(LEGACY_CUTOFF_TS),
                Some(LEGACY_CUTOFF_TS),
                &files,
            ),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "corrupt_request");
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn unstamped_request_without_fingerprint_is_corrupt() {
        // Council 72, condition 5: no usable stamp means the legacy
        // claim cannot be proven — fail closed, not legacy by
        // default.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp_stamped("2026-11-28.1", TGT_HASH, None, None, None, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "corrupt_request");
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn inspect_previews_identity_gate_and_current_fingerprint() {
        // Council 72, conditions 2–3 + idea (أ): --inspect prints
        // both fingerprints and previews the identity gate
        // read-only — no consume, no log line.
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest_bytes).unwrap();
        let fp = sha256_of(manifest_bytes.as_bytes());
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some(&fp), &files),
        )
        .unwrap();
        let found = inspect_recheck_request(&dir).unwrap().unwrap();
        assert_eq!(found.identity_gate, "pass");
        assert_eq!(found.current_fingerprint.as_deref(), Some(fp.as_str()));
        assert_eq!(
            found.request.target_fingerprint.as_deref(),
            Some(fp.as_str())
        );
        // Re-serialised manifest: the preview names the refusal and
        // prints the deviant bytes' fingerprint — still read-only.
        let reserialized = manifest_bytes.replace("\"schema\": 1", "\"schema\":1") + "\n";
        let reserialized_fp = sha256_of(reserialized.as_bytes());
        stdfs::write(dir.join("manifest.json"), &reserialized).unwrap();
        let found = inspect_recheck_request(&dir).unwrap().unwrap();
        assert_eq!(found.identity_gate, "fingerprint_mismatch");
        assert_eq!(
            found.current_fingerprint.as_deref(),
            Some(reserialized_fp.as_str())
        );
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        // A version-mismatched request previews its own reason.
        stdfs::write(
            dir.join("manifest.json"),
            manifest_json("2026-11-29.1", CUR_HASH),
        )
        .unwrap();
        let found = inspect_recheck_request(&dir).unwrap().unwrap();
        assert_eq!(found.identity_gate, "version_mismatch");
    }

    #[test]
    fn reserialized_manifest_with_same_fields_refuses_fingerprint_mismatch() {
        // §24: the parsed fields match exactly (same version, same
        // package_hash), but the manifest bytes were re-serialised
        // — the fingerprint no longer matches. The consumer must
        // refuse with the named reason, keep the request, write no
        // log line: the bytes on disk are not the bytes gate 7
        // passed.
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest_bytes.as_bytes());
        // Same JSON object, different bytes: a missing space after
        // a colon plus a trailing newline — the parser sees
        // identical fields.
        let reserialized = manifest_bytes.replace("\"schema\": 1", "\"schema\":1") + "\n";
        assert_ne!(reserialized.as_bytes(), manifest_bytes.as_bytes());
        stdfs::write(dir.join("manifest.json"), &reserialized).unwrap();
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some(&fp), &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "fingerprint_mismatch");
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    /// §25 scene: a fingerprinted request for the 2026-11-28.1
    /// target, a manifest on disk (original bytes, or re-serialised
    /// with identical parsed fields), and — when asked — a snapshot
    /// holding the ORIGINAL manifest bytes. Returns the dir, the
    /// original manifest bytes, and their fingerprint.
    fn snapshot_scene(
        reserialize_manifest: bool,
        with_snapshot: bool,
    ) -> (PathBuf, String, String) {
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest_bytes.as_bytes());
        let on_disk = if reserialize_manifest {
            manifest_bytes.replace("\"schema\": 1", "\"schema\":1") + "\n"
        } else {
            manifest_bytes.clone()
        };
        stdfs::write(dir.join("manifest.json"), &on_disk).unwrap();
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some(&fp), &files),
        )
        .unwrap();
        if with_snapshot {
            stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest_bytes).unwrap();
        }
        (dir, manifest_bytes, fp)
    }

    #[test]
    fn recover_restores_snapshot_bytes_and_unblocks_consume() {
        // §25: the full recovery loop — re-serialised manifest
        // refuses fingerprint_mismatch, the snapshot restores the
        // original bytes (one audit line names it), the same consume
        // then succeeds, and the snapshot leaves with the request.
        let (dir, manifest_bytes, fp) = snapshot_scene(true, true);
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::FingerprintMismatch { .. }
            }
        ));
        let recovered = recover_target_from_snapshot(&dir, "supervisor", NOW + 30).unwrap();
        assert_eq!(
            recovered,
            RecoverOutcome::Recovered {
                target_fingerprint: fp.clone()
            }
        );
        assert_eq!(
            stdfs::read(dir.join("manifest.json")).unwrap(),
            manifest_bytes.as_bytes()
        );
        assert!(dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.target_snapshot_restored");
        assert_eq!(lines[0]["target_fingerprint"], fp);
        // Council 73, condition 2: the line names what was
        // overwritten — the re-serialised bytes' fingerprint and
        // the version that stood before the install.
        let reserialised = manifest_bytes.replace("\"schema\": 1", "\"schema\":1") + "\n";
        assert_eq!(
            lines[0]["previous_fingerprint"],
            sha256_of(reserialised.as_bytes())
        );
        assert_eq!(lines[0]["previous_version"], "2026-11-28.1");
        // Council 73 idea: the replaced bytes were quarantined
        // before the install, and the quarantine leaves with the
        // request on consume.
        assert_eq!(
            stdfs::read(dir.join(PRE_RECOVER_SNAPSHOT)).unwrap(),
            reserialised.as_bytes()
        );
        let outcome = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap();
        assert!(matches!(outcome, ConsumeOutcome::Consumed { .. }));
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
    }

    #[test]
    fn recover_refuses_tampered_snapshot_and_leaves_manifest() {
        // §25: the snapshot itself drifted (here it holds the
        // re-serialised bytes, not the originals) — recovery refuses
        // with the named outcome, the manifest is untouched, the
        // request stays, and no log line is written.
        let (dir, manifest_bytes, fp) = snapshot_scene(true, false);
        let tampered = manifest_bytes.replace("\"schema\": 1", "\"schema\":1") + "\n";
        stdfs::write(dir.join(TARGET_SNAPSHOT), &tampered).unwrap();
        let before = stdfs::read(dir.join("manifest.json")).unwrap();
        let recovered = recover_target_from_snapshot(&dir, "supervisor", NOW).unwrap();
        let RecoverOutcome::SnapshotMismatch {
            snapshot_fingerprint,
            target_fingerprint,
        } = recovered
        else {
            panic!("expected SnapshotMismatch, got {recovered:?}")
        };
        assert_eq!(snapshot_fingerprint, sha256_of(tampered.as_bytes()));
        assert_eq!(target_fingerprint, fp);
        assert_eq!(stdfs::read(dir.join("manifest.json")).unwrap(), before);
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        // Council 73, condition 3: the refusal leaves an audit
        // trace — a tampered snapshot must not pass silently.
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recover_refused");
        assert_eq!(lines[0]["reason"], "snapshot_mismatch");
    }

    #[test]
    fn recover_refuses_without_snapshot_and_without_fingerprint() {
        // §25: no snapshot beside the request — nothing to restore
        // from. And a legacy request (no fingerprint) cannot verify
        // any snapshot, even a present one.
        let (dir, _manifest_bytes, _fp) = snapshot_scene(true, false);
        let recovered = recover_target_from_snapshot(&dir, "supervisor", NOW).unwrap();
        assert_eq!(recovered, RecoverOutcome::NoSnapshot);
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recover_refused");
        assert_eq!(lines[0]["reason"], "no_target_snapshot");
        let (dir2, manifest_bytes2, _fp2) = snapshot_scene(false, true);
        stdfs::write(dir2.join(TARGET_SNAPSHOT), &manifest_bytes2).unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir2.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let recovered = recover_target_from_snapshot(&dir2, "supervisor", NOW).unwrap();
        assert_eq!(recovered, RecoverOutcome::NoFingerprint);
        assert_eq!(
            stdfs::read(dir2.join("manifest.json")).unwrap(),
            manifest_bytes2.as_bytes()
        );
        let lines = read_recheck_log(&dir2);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recover_refused");
        assert_eq!(lines[0]["reason"], "no_target_fingerprint");
    }

    #[test]
    fn recover_is_noop_when_manifest_already_matches() {
        // Council 73, condition 1: the current manifest already
        // hashes to the target fingerprint — the recovery is a
        // distinct no-op: no write, no audit line, the snapshot
        // stays for the (now pointless) next attempt.
        let (dir, manifest_bytes, _fp) = snapshot_scene(false, true);
        let recovered = recover_target_from_snapshot(&dir, "supervisor", NOW).unwrap();
        assert_eq!(recovered, RecoverOutcome::AlreadyMatching);
        assert_eq!(
            stdfs::read(dir.join("manifest.json")).unwrap(),
            manifest_bytes.as_bytes()
        );
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
    }

    #[test]
    fn recover_refuses_newer_manifest_version_without_touching() {
        // Council 73, condition 1: the disk moved on since the
        // rollback — the current manifest is a newer version than
        // the request targets. Restoring the old bytes over it
        // would be a silent downgrade, so the recovery refuses and
        // the newer manifest, the snapshot, and the request all
        // stay exactly as they were.
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        let fp = sha256_of(manifest_bytes.as_bytes());
        write_manifest(&dir, "2026-11-29.1", CUR_HASH);
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some(&fp), &files),
        )
        .unwrap();
        stdfs::write(dir.join(TARGET_SNAPSHOT), &manifest_bytes).unwrap();
        let before = stdfs::read(dir.join("manifest.json")).unwrap();
        let recovered = recover_target_from_snapshot(&dir, "supervisor", NOW).unwrap();
        assert_eq!(
            recovered,
            RecoverOutcome::VersionMismatch {
                current_version: "2026-11-29.1".to_string(),
                target_version: "2026-11-28.1".to_string(),
            }
        );
        assert_eq!(stdfs::read(dir.join("manifest.json")).unwrap(), before);
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recover_refused");
        assert_eq!(lines[0]["reason"], "version_mismatch");
    }

    #[test]
    fn recover_line_failure_names_recovered_state() {
        // Council 73, condition 4: the audit line cannot be
        // written (the log path is a directory) — the bytes ARE
        // installed, and the error must say so distinctly instead
        // of suggesting the recovery failed.
        let (dir, manifest_bytes, _fp) = snapshot_scene(true, true);
        stdfs::create_dir(dir.join(RECHECK_LOG)).unwrap();
        let err = recover_target_from_snapshot(&dir, "supervisor", NOW).unwrap_err();
        assert!(err.contains("recovered_but_audit_line_failed"), "{err}");
        assert_eq!(
            stdfs::read(dir.join("manifest.json")).unwrap(),
            manifest_bytes.as_bytes()
        );
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn snapshot_delete_failure_leaves_audit_trace() {
        // Council 73, improvement (د): the snapshot cannot be
        // deleted (it is a directory) after the verdicts were
        // recorded — the loud error is joined by an audit line in
        // the log itself, so the log never claims a complete
        // consumption that did not happen.
        let (dir, _manifest_bytes, _fp) = snapshot_scene(false, true);
        stdfs::remove_file(dir.join(TARGET_SNAPSHOT)).unwrap();
        stdfs::create_dir(dir.join(TARGET_SNAPSHOT)).unwrap();
        let err = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap_err();
        assert!(err.contains("could not be deleted"), "{err}");
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(
            lines.last().unwrap()["event"],
            "guardian.snapshot_delete_failed"
        );
    }

    #[test]
    fn consume_deletes_target_snapshot_with_request() {
        // §25: a clean consume deletes the snapshot with the request
        // — the snapshot's job ends with the consumption it was
        // written for.
        let (dir, _manifest_bytes, _fp) = snapshot_scene(false, true);
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), b"quarantine").unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap();
        assert!(matches!(outcome, ConsumeOutcome::Consumed { .. }));
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
    }

    #[test]
    fn clear_deletes_target_snapshot_with_request() {
        // §25: the supervisor clear deletes the snapshot with the
        // request — a cleared request must not leave stale target
        // bytes behind for a later recovery to mistake.
        let (dir, _manifest_bytes, _fp) = snapshot_scene(true, true);
        stdfs::write(dir.join(PRE_RECOVER_SNAPSHOT), b"quarantine").unwrap();
        let outcome = clear_recheck_request(
            &dir,
            "fingerprint mismatch, bytes unrecoverable",
            "supervisor",
            NOW,
            false,
        )
        .unwrap();
        assert!(matches!(outcome, ClearOutcome::Cleared { .. }));
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(TARGET_SNAPSHOT).exists());
        assert!(!dir.join(PRE_RECOVER_SNAPSHOT).exists());
    }

    #[test]
    fn legacy_request_without_fingerprint_consumes_on_two_field_gate() {
        // §24: a request written before cycle 134 carries no
        // fingerprint — it still consumes on version + package_hash
        // alone. Requiring the field would strand a pending legacy
        // request behind gate 9 forever (supervisor clear only).
        let dir = test_dir();
        let manifest_bytes = manifest_json("2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("manifest.json"), &manifest_bytes).unwrap();
        let files_dir = dir.join("files");
        stdfs::create_dir_all(&files_dir).unwrap();
        stdfs::write(files_dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW + 60).unwrap();
        assert!(matches!(outcome, ConsumeOutcome::Consumed { .. }));
        assert!(!dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn malformed_fingerprint_is_corrupt_request() {
        // §24: a present-but-malformed fingerprint is corrupt, not
        // a silent downgrade to the legacy two-field gate.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json_fp("2026-11-28.1", TGT_HASH, Some("not-a-fingerprint"), &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "corrupt_request");
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn unreadable_manifest_refuses_and_keeps_request() {
        let dir = test_dir();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::ManifestUnreadable { .. }
            }
        ));
        assert!(dir.join(RECHECK_REQUEST).exists());
    }

    #[test]
    fn corrupt_request_refuses_and_keeps_request() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        for bad in [
            "not json at all",
            "{\"schema\": 2, \"target_version\": \"x\"}",
            "{\"schema\": 1, \"target_package_hash\": \"bb\"}",
            "{\"schema\": 1, \"target_version\": \"2026-11-28.1\", \"target_package_hash\": \"bb\"}",
            "{\"schema\": 1, \"target_version\": \"2026-11-28.1\", \"target_package_hash\": \"bb\", \"files\": [{\"path\": \"a\"}]}",
        ] {
            stdfs::write(dir.join(RECHECK_REQUEST), bad).unwrap();
            let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
            assert!(
                matches!(
                    outcome,
                    ConsumeOutcome::Refused {
                        reason: ConsumeRefusal::CorruptRequest { .. }
                    }
                ),
                "bad request was not refused as corrupt: {bad}"
            );
            assert!(dir.join(RECHECK_REQUEST).exists());
            assert!(!dir.join(RECHECK_LOG).exists());
        }
    }

    #[test]
    fn no_request_is_a_silent_noop() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert_eq!(outcome, ConsumeOutcome::NoRequest);
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn inspect_is_read_only_and_names_age_with_source() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let found = inspect_recheck_request(&dir)
            .unwrap()
            .expect("request present");
        assert_eq!(found.request.target_version, "2026-11-28.1");
        assert_eq!(found.request.files.len(), 1);
        // created_at == NOW (2026-11-29T12:00Z) and the run is later,
        // so the age is positive and sourced from the stamp.
        assert_eq!(found.age_source, AgeSource::CreatedAt);
        assert!(found.age_secs.is_some());
        assert!(found.age_display().unwrap().ends_with(" old (created_at)"));
        // Nothing written, nothing moved.
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
        // And no request at all inspects as None.
        let empty = test_dir();
        assert_eq!(inspect_recheck_request(&empty).unwrap(), None);
    }

    #[test]
    fn supervisor_clear_audits_then_deletes() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-29.1", CUR_HASH);
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        // The request is version-mismatched, so consume would refuse
        // forever — the supervisor clear is the named exit, and it
        // needs no --force for a request the consumer refuses.
        let refused = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(refused, ConsumeOutcome::Refused { .. }));
        let cleared = clear_recheck_request(
            &dir,
            "stale after manual restore",
            "supervisor",
            NOW + 30,
            false,
        )
        .unwrap();
        assert_eq!(
            cleared,
            ClearOutcome::Cleared {
                target_version: Some("2026-11-28.1".to_string()),
                files: 1,
            }
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recheck_cleared");
        assert_eq!(lines[0]["reason"], "stale after manual restore");
        assert_eq!(lines[0]["target_version"], "2026-11-28.1");
        assert_eq!(lines[0]["files"], 1);
        assert_eq!(lines[0]["corrupt"], false);
        assert_eq!(lines[0]["forced"], false);
        assert_eq!(lines[0]["age_source"], "created_at");
    }

    #[test]
    fn clear_consumable_request_needs_force() {
        // Council 70, condition 4: clearing a request the consumer
        // could consume skips a re-check that would have succeeded —
        // it costs an explicit --force on top of the reason.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        // The file must exist (a `changed` verdict is fine): a
        // single-file request whose only file is missing trips the
        // root guard and is not consumable at all.
        stdfs::create_dir_all(dir.join("files")).unwrap();
        stdfs::write(dir.join("files/a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "files/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let refused = clear_recheck_request(&dir, "skip it", "supervisor", NOW, false).unwrap();
        assert_eq!(refused, ClearOutcome::RefusedConsumable);
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        let cleared = clear_recheck_request(
            &dir,
            "disk offline, verified by hand",
            "supervisor",
            NOW,
            true,
        )
        .unwrap();
        assert!(matches!(cleared, ClearOutcome::Cleared { .. }));
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recheck_cleared");
        assert_eq!(lines[0]["forced"], true);
        assert_eq!(lines[0]["reason"], "disk offline, verified by hand");
    }

    #[test]
    fn clear_with_no_request_is_a_silent_noop() {
        let dir = test_dir();
        let cleared =
            clear_recheck_request(&dir, "nothing pending", "supervisor", NOW, false).unwrap();
        assert_eq!(cleared, ClearOutcome::NoRequest);
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn clear_of_a_corrupt_request_still_audits() {
        let dir = test_dir();
        stdfs::write(dir.join(RECHECK_REQUEST), "{not json").unwrap();
        let cleared =
            clear_recheck_request(&dir, "unreadable request", "supervisor", NOW, false).unwrap();
        assert_eq!(
            cleared,
            ClearOutcome::Cleared {
                target_version: None,
                files: 0,
            }
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "guardian.recheck_cleared");
        assert_eq!(lines[0]["corrupt"], true);
        assert!(lines[0].get("target_version").unwrap().is_null());
    }

    #[test]
    fn relative_paths_resolve_against_data_dir_and_absolute_as_is() {
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let abs_dir = test_dir();
        let abs_file = abs_dir.join("abs.bin");
        stdfs::write(&abs_file, b"absolute").unwrap();
        let abs_hash = sha256_of(b"absolute");
        let rel_dir = dir.join("rel");
        stdfs::create_dir_all(&rel_dir).unwrap();
        stdfs::write(rel_dir.join("r.bin"), b"relative").unwrap();
        let rel_hash = sha256_of(b"relative");
        let files = serde_json::json!([
            {"path": "rel/r.bin", "sha256": rel_hash, "was_known_bad": false},
            {"path": abs_file.to_string_lossy(), "sha256": abs_hash, "was_known_bad": false},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Consumed { files, .. } = outcome else {
            panic!("expected Consumed, got {outcome:?}")
        };
        assert!(files.iter().all(|f| f.verdict == FileVerdict::Unchanged));
    }

    #[test]
    fn uppercase_recorded_hash_still_matches() {
        // §20/§22: hash comparison is normalised — case alone is not
        // a change.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("a.bin"), b"hello").unwrap();
        let upper = sha256_of(b"hello").to_ascii_uppercase();
        let files = serde_json::json!([
            {"path": "a.bin", "sha256": upper, "was_known_bad": false},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Consumed { files, .. } = outcome else {
            panic!("expected Consumed, got {outcome:?}")
        };
        assert_eq!(files[0].verdict, FileVerdict::Unchanged);
    }

    #[test]
    fn empty_file_list_and_duplicate_paths_are_corrupt() {
        // Council 70, condition 2: an empty list would unlock gate 9
        // with zero evidence; a duplicated path would inflate the
        // summary counts and could judge one file twice.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let empty = request_json("2026-11-28.1", TGT_HASH, &serde_json::json!([]));
        stdfs::write(dir.join(RECHECK_REQUEST), &empty).unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::CorruptRequest { .. }
            }
        ));
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
        let dup = serde_json::json!([
            {"path": "a.bin", "sha256": "aa".repeat(32), "was_known_bad": false},
            {"path": "A.BIN", "sha256": "bb".repeat(32), "was_known_bad": false},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &dup),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::CorruptRequest { .. }
            }
        ));
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn root_guard_refuses_when_every_file_is_missing_at_once() {
        // Council 70, condition 1: all-missing reads as a
        // disconnected root, not as per-file verdicts — refuse before
        // a single verdict line is written, so the trail is never
        // poisoned and gate 9 is never unblocked on a lie.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        let files = serde_json::json!([
            {"path": "gone/a.bin", "sha256": "aa".repeat(32), "was_known_bad": true},
            {"path": "gone/b.bin", "sha256": "bb".repeat(32), "was_known_bad": false},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        let ConsumeOutcome::Refused { reason } = outcome else {
            panic!("expected Refused, got {outcome:?}")
        };
        assert_eq!(reason.as_str(), "root_unavailable");
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn root_guard_refuses_when_every_file_is_unreadable_at_once() {
        // Same guard, the unreadable half: a directory listed as a
        // file fails the read (EISDIR on Linux, open failure on
        // Windows) — a root-wide permissions break, not per-file
        // verdicts.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        stdfs::create_dir_all(dir.join("locked")).unwrap();
        let files = serde_json::json!([
            {"path": "locked", "sha256": "aa".repeat(32), "was_known_bad": true},
        ]);
        stdfs::write(
            dir.join(RECHECK_REQUEST),
            request_json("2026-11-28.1", TGT_HASH, &files),
        )
        .unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(
            outcome,
            ConsumeOutcome::Refused {
                reason: ConsumeRefusal::RootUnavailable { .. }
            }
        ));
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join(RECHECK_LOG).exists());
    }

    #[test]
    fn every_line_carries_the_request_fingerprint_and_summary_names_scope() {
        // Council 70, condition 3 (idea (أ) in log-embedded form):
        // the fingerprint is the SHA-256 of the request file's raw
        // bytes, identical on every line of one consumption; the
        // summary names the scope so no reader mistakes it for a
        // definitional re-verification.
        let dir = test_dir();
        write_manifest(&dir, "2026-11-28.1", TGT_HASH);
        stdfs::write(dir.join("a.bin"), b"hello").unwrap();
        let files = serde_json::json!([
            {"path": "a.bin", "sha256": sha256_of(b"hello"), "was_known_bad": false},
        ]);
        let request_text = request_json("2026-11-28.1", TGT_HASH, &files);
        let expected_fingerprint = sha256_of(request_text.as_bytes());
        stdfs::write(dir.join(RECHECK_REQUEST), &request_text).unwrap();
        let outcome = consume_recheck_request(&dir, "supervisor", NOW).unwrap();
        assert!(matches!(outcome, ConsumeOutcome::Consumed { .. }));
        let lines = read_recheck_log(&dir);
        assert_eq!(lines.len(), 2);
        for line in &lines {
            assert_eq!(line["request_fingerprint"], expected_fingerprint);
        }
        assert_eq!(lines[1]["event"], "guardian.recheck_completed");
        assert_eq!(lines[1]["scope"], "bytes-integrity-only");
    }
}
