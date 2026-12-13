//! Supervisor rollback command — the executor ("المنفذ", cycle 128).
//!
//! Spec: dashboard spec §20 (contract §12.5 + guardian doc (ب) +
//! council 52 amendment). The supervisor — and only the supervisor —
//! executes a rollback after the two-confirmation path (§12.1). The
//! dashboard shows state, never executes.
//!
//! The nine gates (§20) run before any write, in order; the first
//! refusal stops the run and is recorded as
//! `definitions.rollback_refused`. The atomic swap preserves the
//! signed bytes exactly (no re-serialisation): the old current
//! becomes the new previous, then the target becomes current. After a
//! successful swap the executor writes `recheck-request.json` (the
//! re-scan trigger — named consumer: the guardian re-scan, a future
//! unit) and `manifest.target.json` (a byte-identical copy of the
//! target bytes — §25, the recovery source for a later
//! `fingerprint_mismatch`), then records `definitions.rollback`. A failed swap records
//! `definitions.rollback_failed` and leaves the current package
//! active. The rollback itself releases no file, ever.

use crate::recheck::sha256_bytes;
use crate::rollback::{record_failure, record_refusal, record_rollback};
use bimo_dashboard::confirm::ConfirmationOutcome;
use bimo_dashboard::manifest::{Manifest, ManifestError};
use bimo_dashboard::rollback::{normalize_hash, HeldFile, RollbackPreview, TargetSignature};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// The running definitions package.
pub const CURRENT_MANIFEST: &str = "manifest.json";
/// The single stored previous package.
pub const PREVIOUS_MANIFEST: &str = "manifest.previous.json";
/// The re-scan trigger, written after a successful rollback.
pub const RECHECK_REQUEST: &str = "recheck-request.json";
/// The byte-identical copy of the target manifest bytes, written
/// after a successful rollback (§25, cycle 135): the recovery source
/// when the consumer later refuses `fingerprint_mismatch`.
pub const TARGET_SNAPSHOT: &str = "manifest.target.json";
/// The quarantine copy of the bytes a recovery replaces (§25,
/// cycle 135, council 73 idea): before `--recover` installs the
/// snapshot, the current manifest bytes are saved here, so a wrong
/// recovery is reversible instead of a silent erasure.
pub const PRE_RECOVER_SNAPSHOT: &str = "manifest.pre-recover.json";

/// Named refusal reasons (§20) — the `reason` in the refused line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    NotConfirmed,
    NoPreview,
    NotPrevious,
    SignatureNotVerified,
    TargetIsCurrent,
    ReceiptMismatch,
    IdentityMismatch,
    RescanCountMismatch,
    /// A re-check from an earlier rollback is still outstanding. The
    /// age (seconds since the pending request was created, read-only)
    /// is carried so the refusal can say how stale it is — council 67
    /// idea (b), council 68 idea (a). The age comes from the
    /// request's own `created_at` stamp inside the file first, the
    /// legacy `ts` field second (cycle 131 files on), the file's
    /// mtime last (council 69, condition 2): a rewrite, restore,
    /// copy or touch resets the file's mtime to now, so an
    /// mtime-only age reads a days-old request as `0s old`. The
    /// source travels with the age (council 69, condition 1): an
    /// mtime-derived age proves staleness only, never freshness.
    /// `None` when neither the stamp nor the mtime yields an age:
    /// the refusal then carries no age rather than a lie.
    RecheckPending {
        age_secs: Option<u64>,
        age_source: AgeSource,
    },
    NoPreviousPackage,
}

impl RefusalReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            RefusalReason::NotConfirmed => "not_confirmed",
            RefusalReason::NoPreview => "no_preview",
            RefusalReason::NotPrevious => "not_previous",
            RefusalReason::SignatureNotVerified => "signature_not_verified",
            RefusalReason::TargetIsCurrent => "target_is_current",
            RefusalReason::ReceiptMismatch => "receipt_mismatch",
            RefusalReason::IdentityMismatch => "identity_mismatch",
            RefusalReason::RescanCountMismatch => "rescan_count_mismatch",
            RefusalReason::RecheckPending { .. } => "recheck_pending",
            RefusalReason::NoPreviousPackage => "no_previous_package",
        }
    }

    /// The reason as recorded in the audit line and printed by the
    /// binary. `RecheckPending` carries the pending request's age
    /// (council 67 idea (b)) with its source (council 69, condition
    /// 1): `recheck_pending: 3d4h old (created_at)` — a minutes-old
    /// request means wait, a days-old one means escalate. An age
    /// marked `(mtime)` proves staleness only, never freshness: a
    /// touched legacy file reads `0s old (mtime)` and that is not
    /// evidence the request is fresh. Any other reason is its bare
    /// name; a pending request with no usable age carries no age
    /// rather than a lie.
    pub fn display(&self) -> String {
        match self {
            RefusalReason::RecheckPending {
                age_secs: Some(age),
                age_source,
            } => format!(
                "recheck_pending: {} old ({})",
                format_age(*age),
                age_source.as_str()
            ),
            _ => self.as_str().to_string(),
        }
    }
}

/// Where the pending request's age came from (council 69,
/// condition 1 — adopted idea 2). The source travels with the age
/// so no consumer can mistake a guess for a stamp: an mtime-derived
/// age proves staleness only, never freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeSource {
    /// The request's own `created_at` stamp inside the file.
    CreatedAt,
    /// The legacy `ts` field (files written before cycle 131).
    Ts,
    /// The file's mtime.
    Mtime,
    /// No source yielded an age.
    None,
}

impl AgeSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgeSource::CreatedAt => "created_at",
            AgeSource::Ts => "ts",
            AgeSource::Mtime => "mtime",
            AgeSource::None => "none",
        }
    }
}

/// Human age for the refusal reason: the two largest non-zero units
/// (`3d4h`, `1h1m`, `1m30s`, `45s`; `0s` when fresh). Pure, so the
/// exact strings are unit-tested. Public: the re-check consumer
/// (`recheck.rs`) prints the same age strings for `--inspect` and
/// `--clear`, so the two binaries never drift apart.
pub fn format_age(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    let mut parts: Vec<String> = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 {
        parts.push(format!("{minutes}m"));
    }
    if seconds > 0 || parts.is_empty() {
        parts.push(format!("{seconds}s"));
    }
    parts.truncate(2);
    parts.concat()
}

/// Age in seconds of the pending re-check request, with its source
/// (council 67 idea (b), council 68 idea (a), cycle 131; council 69,
/// conditions 1–2). The fallback chain is `created_at` → `ts` →
/// mtime, each stamp validated (a positive integer, not in the
/// future) — `0` counts as absent, not as 1970 (a zero stamp would
/// read ~56 years old). The request's own `created_at` stamp inside
/// the file is read first: it is an epoch-seconds integer stamped by
/// the executor when the request is written, so it survives any
/// rewrite, restore, copy or touch that resets the file's mtime to
/// now (council 68's strongest finding — an mtime-only age reads a
/// days-old request as `0s old`). The legacy `ts` field is second:
/// files written since cycle 128 carry it, stamped in the same call
/// that wrote the file, so it is the same creation moment for the
/// whole existing stock. The mtime is last (the cycle-130
/// behaviour): an mtime-derived age proves staleness only, never
/// freshness — a touched legacy file reads `0s old (mtime)` and that
/// is not evidence the request is fresh. A corrupt file falls back
/// the same way. `(None, AgeSource::None)` only when no source
/// yields an age: the refusal then carries no age rather than a lie.
/// A race that deletes the file between the `exists` check and this
/// read also yields `(None, None)`. Public: the re-check consumer
/// (`recheck.rs`) reuses the exact chain for `--inspect` and
/// `--clear`, so the age a supervisor sees is the age gate 9 used.
pub fn recheck_request_age(data_dir: &Path) -> (Option<u64>, AgeSource) {
    let path = data_dir.join(RECHECK_REQUEST);
    let now_secs = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => return (None, AgeSource::None),
    };
    // A usable stamp: a positive integer, not in the future. Zero
    // is absent (never a 1970 request); a future stamp is a lie
    // (clock skew, forgery) and falls through to the next source.
    let stamp = |v: &serde_json::Value, field: &str| -> Option<u64> {
        let n = v.get(field)?.as_u64()?;
        if n > 0 && n <= now_secs {
            Some(now_secs - n)
        } else {
            None
        }
    };
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(age) = stamp(&v, "created_at") {
                return (Some(age), AgeSource::CreatedAt);
            }
            if let Some(age) = stamp(&v, "ts") {
                return (Some(age), AgeSource::Ts);
            }
        }
    }
    match fs::metadata(&path).ok().and_then(|m| m.modified().ok()) {
        Some(mtime) => match std::time::SystemTime::now().duration_since(mtime) {
            Ok(age) => (Some(age.as_secs()), AgeSource::Mtime),
            Err(_) => (None, AgeSource::None),
        },
        None => (None, AgeSource::None),
    }
}

/// What `execute_rollback` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteOutcome {
    /// The swap succeeded; the rollback line is recorded and the
    /// re-check was requested.
    Executed {
        from_version: String,
        to_version: String,
        files_to_rescan: usize,
    },
    /// A gate refused the rollback before any write; the refusal is
    /// recorded.
    Refused { reason: RefusalReason },
    /// The swap (or the manifest load) failed after the gates passed;
    /// the failure is recorded and the current package stays active.
    Failed { reason: String, step: String },
}

/// Inputs to the executor. The preview is screen 1's frozen object
/// (council 64 idea (ج)); the outcome is what `verify` returned for
/// screen 2; the file lists are the guardian's held + isolated files.
pub struct ExecuteInputs<'a> {
    pub data_dir: &'a Path,
    pub preview: &'a RollbackPreview,
    pub outcome: &'a ConfirmationOutcome,
    /// Version screen 2 saw as current.
    pub current_version_seen: &'a str,
    /// Package hash screen 2 saw as current.
    pub current_package_hash_seen: &'a str,
    pub held_files: &'a [HeldFile],
    pub isolated_files: &'a [HeldFile],
    pub requested_by: &'a str,
    pub ts: i64,
}

/// Publish bytes atomically: unique temp file in the same directory,
/// `sync_all` before the rename (the file content must be durable
/// before the rename publishes it — the NTFS journal covers the
/// rename itself, cycle 126; same rule as `append_event_line`).
/// `fs::rename` replaces the destination on Windows (Rust std uses
/// MoveFileEx with REPLACE_EXISTING) and is atomic on the same
/// filesystem; a leftover temp file after a crash is inert (unique
/// name, never read). This mirrors the cycle-37 helper in
/// `bimo-hand`, plus the fsync that helper lacks — the signed
/// manifest bytes must not be torn by a crash mid-write.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}-{n}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

fn refuse(
    data_dir: &Path,
    preview: &RollbackPreview,
    reason: RefusalReason,
    requested_by: &str,
    ts: i64,
) -> Result<ExecuteOutcome, String> {
    record_refusal(data_dir, preview, &reason.display(), requested_by, ts)?;
    Ok(ExecuteOutcome::Refused { reason })
}

fn fail(
    data_dir: &Path,
    preview: &RollbackPreview,
    reason: &str,
    step: &str,
    from_version: &str,
    requested_by: &str,
    ts: i64,
) -> Result<ExecuteOutcome, String> {
    record_failure(
        data_dir,
        preview,
        reason,
        step,
        from_version,
        requested_by,
        ts,
    )?;
    Ok(ExecuteOutcome::Failed {
        reason: reason.to_string(),
        step: step.to_string(),
    })
}

/// Execute a supervisor rollback (§20). Gates first, swap second,
/// re-check request third, audit line last. Returns `Err` only when
/// the audit write itself fails — a failure the caller must shout
/// about, never swallow: the swap may already have happened (see the
/// loud failure modes in §20).
pub fn execute_rollback(i: ExecuteInputs) -> Result<ExecuteOutcome, String> {
    execute_rollback_with_swap(i, write_bytes_atomic)
}

/// Result of the pure gate check (§21): no writes happen here — the
/// caller decides whether a refusal/failure is recorded (real run)
/// or only reported (dry run).
#[derive(Debug)]
pub enum GateCheck {
    /// All nine gates passed; the loaded manifests are carried so the
    /// caller never re-reads them for the verdict — together with the
    /// gate fingerprints (§23): the SHA-256 of the exact raw bytes
    /// gate 7 read, so the swap re-hashes the bytes it is about to
    /// write and refuses to swap bytes gate 7 never saw.
    Passed {
        current: Manifest,
        target: Manifest,
        current_fingerprint: String,
        target_fingerprint: String,
    },
    /// A gate refused the rollback before any write.
    Refused { reason: RefusalReason },
    /// Gate 7 could not load the current manifest — a failure, not a
    /// refusal. `from_version` is what screen 2 saw, for the failure
    /// record the real run writes.
    Failed {
        reason: String,
        step: String,
        from_version: String,
    },
}

/// The nine gates (§20), pure: no writes, no audit lines. Gate order
/// is the contract — the first refusal wins. Gate 7 reads the
/// manifests from disk (reads only); gate 9 reads the data dir.
pub fn check_gates(i: &ExecuteInputs) -> GateCheck {
    let p = i.preview;
    // Gates 1-6 + 8 (pure, before any I/O).
    let gate = (|| -> Option<RefusalReason> {
        // 1: the outcome must be Confirmed.
        let ConfirmationOutcome::Confirmed { receipt_short } = i.outcome else {
            return Some(RefusalReason::NotConfirmed);
        };
        // 2: a preview must exist.
        if !p.available {
            return Some(RefusalReason::NoPreview);
        }
        // 3: the target is the stored previous package.
        if p.target_not_previous {
            return Some(RefusalReason::NotPrevious);
        }
        // 4: the target signature is Verified — fail-closed. The
        // signing unit verifies; this executor only reads its verdict.
        if p.target_signature != TargetSignature::Verified {
            return Some(RefusalReason::SignatureNotVerified);
        }
        // 5: not a no-op rollback.
        if p.target_is_current {
            return Some(RefusalReason::TargetIsCurrent);
        }
        // 6: the confirmed receipt is the preview's receipt — the
        // values did not drift after confirmation.
        if p.receipt_short().as_deref() != Some(receipt_short.as_str()) {
            return Some(RefusalReason::ReceiptMismatch);
        }
        // 8: the re-scan list matches the preview counts.
        if i.held_files.len() + i.isolated_files.len() != p.files_to_rescan {
            return Some(RefusalReason::RescanCountMismatch);
        }
        None
    })();
    if let Some(reason) = gate {
        return GateCheck::Refused { reason };
    }
    // Gate 9: no re-check outstanding from an earlier rollback.
    // The refusal names the pending request's age with its source
    // (its own `created_at` stamp first, the legacy `ts` second,
    // the read-only mtime last — council 67 idea (b), council 68
    // idea (a), council 69 conditions 1–2): minutes-old means wait,
    // days-old means escalate. The age is a read, never a write.
    if i.data_dir.join(RECHECK_REQUEST).exists() {
        let (age_secs, age_source) = recheck_request_age(i.data_dir);
        return GateCheck::Refused {
            reason: RefusalReason::RecheckPending {
                age_secs,
                age_source,
            },
        };
    }
    // Gate 7: on-disk identity. The previous package must exist and
    // match the preview; the current package must match what screen 2
    // saw — the disk changed after confirmation otherwise.
    //
    // §23, single-read rule: each manifest is read once as raw bytes,
    // hashed, and parsed from those same bytes — the fingerprint
    // attests exactly what the parser saw. A second read between
    // hash and parse would let the fingerprint lie about the parsed
    // manifest.
    let current_path = i.data_dir.join(CURRENT_MANIFEST);
    let previous_path = i.data_dir.join(PREVIOUS_MANIFEST);
    let (current, current_fingerprint) = match load_manifest_fingerprinted(&current_path) {
        Ok(pair) => pair,
        Err(e) => {
            return GateCheck::Failed {
                reason: format!("current_manifest_unreadable: {e:?}"),
                step: "load_current".to_string(),
                from_version: i.current_version_seen.to_string(),
            };
        }
    };
    let (target, target_fingerprint) = match load_manifest_fingerprinted(&previous_path) {
        Ok(pair) => pair,
        Err(ManifestError::Missing) => {
            return GateCheck::Refused {
                reason: RefusalReason::NoPreviousPackage,
            };
        }
        Err(_) => {
            return GateCheck::Refused {
                reason: RefusalReason::IdentityMismatch,
            };
        }
    };
    let target_version = p.target_version.clone().unwrap_or_default();
    let target_hash = p.target_package_hash.clone().unwrap_or_default();
    if target.version != target_version
        || normalize_hash(&target.package_hash) != normalize_hash(&target_hash)
        || current.version != i.current_version_seen
        || normalize_hash(&current.package_hash) != normalize_hash(i.current_package_hash_seen)
    {
        return GateCheck::Refused {
            reason: RefusalReason::IdentityMismatch,
        };
    }
    GateCheck::Passed {
        current,
        target,
        current_fingerprint,
        target_fingerprint,
    }
}

/// Read a manifest's raw bytes once, hash them, and parse from those
/// same bytes (§23, single-read rule). The fingerprint is the SHA-256
/// of the exact bytes the parser validated — so a swap that re-hashes
/// the bytes it is about to write can prove they are the bytes gate 7
/// passed. Error mapping mirrors `Manifest::load`: a missing file is
/// `Missing`, any other read failure is `Unreadable`, bad UTF-8 is
/// `Corrupt` (a manifest is UTF-8 JSON text).
///
/// `pub(crate)` so the re-check consumer (§24) can fingerprint the
/// current manifest with the same single read instead of loading it
/// a second time through `Manifest::load`.
pub(crate) fn load_manifest_fingerprinted(
    path: &Path,
) -> Result<(Manifest, String), ManifestError> {
    let bytes = fs::read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ManifestError::Missing
        } else {
            ManifestError::Unreadable(e.to_string())
        }
    })?;
    let fingerprint = sha256_bytes(&bytes);
    let text = String::from_utf8(bytes)
        .map_err(|_| ManifestError::Corrupt("manifest is not valid UTF-8".into()))?;
    let m = Manifest::parse(&text)?;
    Ok((m, fingerprint))
}

/// Re-hash the bytes the swap is about to write and compare them
/// with the fingerprints gate 7 took (§23). Pure, so the tamper path
/// is unit-tested without racing the filesystem: `Err("current")` or
/// `Err("target")` names which side moved after the gates passed.
/// A writer that restores byte-identical content passes by design —
/// identical bytes are a no-op, not a drift.
pub fn verify_gate_fingerprint(
    current_bytes: &[u8],
    target_bytes: &[u8],
    current_fingerprint: &str,
    target_fingerprint: &str,
) -> Result<(), &'static str> {
    if sha256_bytes(current_bytes) != current_fingerprint {
        return Err("current");
    }
    if sha256_bytes(target_bytes) != target_fingerprint {
        return Err("target");
    }
    Ok(())
}

/// What a dry run (§21) reports: the verdict of the nine gates, with
/// no write of any kind — no swap, no re-check request, no audit line.
/// A dry run proves the gates only; it never proves the swap itself
/// on the real device (the arrival-day live test is still required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DryRunOutcome {
    /// The gates pass: this rollback would execute, from this version
    /// to that one, re-scanning this many files. The gate
    /// fingerprints (§23) travel with the verdict as checkable
    /// evidence: the dry-run output names the exact bytes the gates
    /// passed, so CI can match them against the fixture files.
    WouldExecute {
        from_version: String,
        to_version: String,
        files_to_rescan: usize,
        current_fingerprint: String,
        target_fingerprint: String,
    },
    /// A gate would refuse the rollback, for this named reason.
    WouldRefuse { reason: RefusalReason },
    /// A gate could not run to a verdict (the current manifest is
    /// unreadable) — the real run would record this as a failure.
    WouldFail { reason: String, step: String },
}

/// Run the nine gates and report the verdict without writing
/// anything (§21).
pub fn dry_run_rollback(i: ExecuteInputs) -> DryRunOutcome {
    match check_gates(&i) {
        GateCheck::Passed {
            current,
            target,
            current_fingerprint,
            target_fingerprint,
        } => DryRunOutcome::WouldExecute {
            from_version: current.version,
            to_version: target.version,
            files_to_rescan: i.preview.files_to_rescan,
            current_fingerprint,
            target_fingerprint,
        },
        GateCheck::Refused { reason } => DryRunOutcome::WouldRefuse { reason },
        GateCheck::Failed { reason, step, .. } => DryRunOutcome::WouldFail { reason, step },
    }
}

/// The executor with an injectable swap step (council 66,
/// condition 2): tests fail step 2 deterministically by passing a
/// swap that errors on its second call. Production always passes
/// `write_bytes_atomic` through `execute_rollback` — there is no
/// test hook, flag or environment variable in the production path.
pub fn execute_rollback_with_swap<S>(i: ExecuteInputs, swap: S) -> Result<ExecuteOutcome, String>
where
    S: Fn(&Path, &[u8]) -> Result<(), String>,
{
    execute_rollback_with_swap_and_read(i, swap, |p: &Path| fs::read(p))
}

/// The executor with injectable swap and byte-reader steps (§23):
/// tests prove the fingerprint re-hash deterministically by passing
/// a reader that returns tampered bytes for the swap read only — the
/// gates read the originals, the swap read does not. Same precedent
/// as the injected swap above: the reader exists only in tests;
/// production always reads through `fs::read` via
/// `execute_rollback`.
pub fn execute_rollback_with_swap_and_read<S, R>(
    i: ExecuteInputs,
    swap: S,
    read: R,
) -> Result<ExecuteOutcome, String>
where
    S: Fn(&Path, &[u8]) -> Result<(), String>,
    R: Fn(&Path) -> std::io::Result<Vec<u8>>,
{
    let p = i.preview;
    let (current, current_fingerprint, target_fingerprint) = match check_gates(&i) {
        GateCheck::Passed {
            current,
            current_fingerprint,
            target_fingerprint,
            ..
        } => (current, current_fingerprint, target_fingerprint),
        GateCheck::Refused { reason } => {
            return refuse(i.data_dir, p, reason, i.requested_by, i.ts);
        }
        GateCheck::Failed {
            reason,
            step,
            from_version,
        } => {
            return fail(
                i.data_dir,
                p,
                &reason,
                &step,
                &from_version,
                i.requested_by,
                i.ts,
            );
        }
    };
    let target_version = p.target_version.clone().unwrap_or_default();
    let target_hash = p.target_package_hash.clone().unwrap_or_default();
    let current_path = i.data_dir.join(CURRENT_MANIFEST);
    let previous_path = i.data_dir.join(PREVIOUS_MANIFEST);
    // The swap: read the signed bytes once, write them byte-identical.
    let current_bytes = match read(&current_path) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                i.data_dir,
                p,
                &format!("read current manifest: {e}"),
                "load_current",
                &current.version,
                i.requested_by,
                i.ts,
            );
        }
    };
    let target_bytes = match read(&previous_path) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                i.data_dir,
                p,
                &format!("read previous manifest: {e}"),
                "load_current",
                &current.version,
                i.requested_by,
                i.ts,
            );
        }
    };
    // §23: re-hash the exact bytes about to be swapped and compare
    // them with the fingerprints gate 7 took. A mismatch means the
    // disk moved after the gates passed — a failure, not a gate
    // verdict: no swap step runs, the current package stays active,
    // and the failure is recorded with its step so the supervisor
    // knows the world moved, not that the gates refused.
    if let Err(side) = verify_gate_fingerprint(
        &current_bytes,
        &target_bytes,
        &current_fingerprint,
        &target_fingerprint,
    ) {
        return fail(
            i.data_dir,
            p,
            &format!("gate_fingerprint_mismatch: {side}"),
            "fingerprint",
            &current.version,
            i.requested_by,
            i.ts,
        );
    };
    // Step 1: the old current becomes the new previous (the rollback
    // stays reversible once). A failure here changes nothing.
    if let Err(e) = swap(&previous_path, &current_bytes) {
        return fail(
            i.data_dir,
            p,
            &e,
            "store_previous",
            &current.version,
            i.requested_by,
            i.ts,
        );
    }
    // Step 2: the target becomes current. A failure here leaves the
    // current package active and the previous equal to the old
    // current — a consistent, documented state (§20).
    if let Err(e) = swap(&current_path, &target_bytes) {
        return fail(
            i.data_dir,
            p,
            &e,
            "swap_current",
            &current.version,
            i.requested_by,
            i.ts,
        );
    }
    // The re-check trigger: the full held + isolated lists, so the
    // guardian re-scan (future unit) never has to guess the scope.
    // Written before the audit line, so a missing line never leaves a
    // rollback with no trigger (see the loud failure modes in §20).
    let files: Vec<serde_json::Value> = i
        .held_files
        .iter()
        .chain(i.isolated_files.iter())
        .map(|f| {
            json!({
                "path": f.path,
                "sha256": f.sha256,
                "was_known_bad": f.known_bad_now,
            })
        })
        .collect();
    let files_len = files.len();
    let request = json!({
        "schema": 1,
        "target_version": target_version,
        "target_package_hash": target_hash,
        "ts": i.ts,
        // Council 71 idea 2, cycle 134 (§24): the gate fingerprint
        // of the target manifest bytes — the exact bytes gate 7
        // passed, now installed as current byte-identical by the
        // swap. The consumer checks the current manifest's bytes
        // against it, so a re-serialised manifest with identical
        // parsed fields can no longer pass the identity gate.
        "target_fingerprint": target_fingerprint,
        // Council 68 idea (a), cycle 131: the request's own birth
        // stamp (epoch seconds). Gate 9 ages the pending request
        // from this stamp first, so a rewrite/restore/copy/touch
        // that resets the file's mtime can no longer make a
        // days-old request read `0s old`. Same value as `ts` today
        // (the rollback's timestamp is the request's creation
        // moment); a separate field so the age never depends on
        // the audit timestamp's meaning.
        "created_at": i.ts,
        "requested_by": i.requested_by,
        "files": files,
    });
    let request_bytes = serde_json::to_string_pretty(&request).map_err(|e| e.to_string())?;
    if let Err(e) = write_bytes_atomic(&i.data_dir.join(RECHECK_REQUEST), request_bytes.as_bytes())
    {
        // The swap already happened: loud, documented in §20.
        return Err(format!("rollback swapped but recheck request failed: {e}"));
    }
    // §25 (cycle 135, council 72 idea (b)): a byte-identical copy
    // of the target manifest bytes — the same `target_bytes` just
    // installed as current, no fresh read — so a later
    // `fingerprint_mismatch` refusal is recoverable: the supervisor
    // restores the original bytes from this snapshot and re-runs the
    // consume, instead of clearing the request and skipping the
    // re-check. Order: swap → request → snapshot → audit line.
    if let Err(e) = write_bytes_atomic(&i.data_dir.join(TARGET_SNAPSHOT), &target_bytes) {
        // The swap already happened: loud, same pattern as the
        // request failure above — the rollback stands, the failure
        // is recorded, never hidden.
        return Err(format!("rollback swapped but target snapshot failed: {e}"));
    }
    // The audit line, last: who asked, when, from which version to
    // which, and the target package hash (§12.5).
    if let Err(e) = record_rollback(i.data_dir, p, &current.version, i.requested_by, i.ts) {
        return Err(format!("rollback swapped but audit line failed: {e}"));
    }
    Ok(ExecuteOutcome::Executed {
        from_version: current.version,
        to_version: target_version,
        files_to_rescan: files_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bimo_dashboard::confirm::{verify, RollbackConfirmation};
    use bimo_dashboard::rollback::{RollbackPreviewInputs, TargetSignature as TS};
    use std::fs as stdfs;
    use std::path::PathBuf;

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "bimo-watchdog-execute-test-{}-{n}",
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

    fn held(path: &str, sha: &str, known_bad_now: bool) -> HeldFile {
        HeldFile {
            path: path.into(),
            sha256: sha.into(),
            known_bad_now,
        }
    }

    /// A data dir with current 2026-11-29.1 (cc…) and previous
    /// 2026-11-28.1 (bb…), plus the matching frozen preview.
    fn seeded_dir() -> (PathBuf, RollbackPreview, Vec<HeldFile>, Vec<HeldFile>) {
        let dir = test_dir();
        stdfs::write(
            dir.join(CURRENT_MANIFEST),
            manifest_json("2026-11-29.1", CUR_HASH),
        )
        .unwrap();
        stdfs::write(
            dir.join(PREVIOUS_MANIFEST),
            manifest_json("2026-11-28.1", TGT_HASH),
        )
        .unwrap();
        let target = Manifest::load(&dir.join(PREVIOUS_MANIFEST)).unwrap();
        let held_files = vec![held("a.exe", "aa", true)];
        let isolated_files = vec![held("iso.dll", "cc", false)];
        let preview = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&target),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &held_files,
            isolated_files: &isolated_files,
            target_known_bad: &["aa"],
            is_previous: true,
            target_signature: TS::Verified,
            now: NOW,
        });
        (dir, preview, held_files, isolated_files)
    }

    fn confirmed(preview: &RollbackPreview) -> ConfirmationOutcome {
        let shown = RollbackConfirmation::from_preview(preview).unwrap();
        verify(preview, &shown)
    }

    fn inputs<'a>(
        dir: &'a Path,
        preview: &'a RollbackPreview,
        outcome: &'a ConfirmationOutcome,
        held_files: &'a [HeldFile],
        isolated_files: &'a [HeldFile],
    ) -> ExecuteInputs<'a> {
        ExecuteInputs {
            data_dir: dir,
            preview,
            outcome,
            current_version_seen: "2026-11-29.1",
            current_package_hash_seen: CUR_HASH,
            held_files,
            isolated_files,
            requested_by: "supervisor",
            ts: NOW,
        }
    }

    fn read_log(dir: &Path) -> Vec<serde_json::Value> {
        let text = stdfs::read_to_string(dir.join("dashboard.log.jsonl")).unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn clean_execute_swaps_preserves_bytes_and_requests_rescan() {
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let before_current = stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap();
        let before_target = stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap();
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Executed {
                from_version: "2026-11-29.1".into(),
                to_version: "2026-11-28.1".into(),
                files_to_rescan: 2,
            }
        );
        // The bytes are preserved exactly — no re-serialisation.
        assert_eq!(
            stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap(),
            before_target
        );
        assert_eq!(
            stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap(),
            before_current
        );
        // The manifests still validate after the swap.
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-28.1"
        );
        assert_eq!(
            Manifest::load(&dir.join(PREVIOUS_MANIFEST))
                .unwrap()
                .version,
            "2026-11-29.1"
        );
        // The audit line closes the confirmed session.
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback");
        assert_eq!(lines[0]["from_version"], "2026-11-29.1");
        assert_eq!(lines[0]["to_version"], "2026-11-28.1");
        // The re-check request lists every held + isolated file.
        let req: serde_json::Value =
            serde_json::from_str(&stdfs::read_to_string(dir.join(RECHECK_REQUEST)).unwrap())
                .unwrap();
        assert_eq!(req["schema"], 1);
        assert_eq!(req["target_version"], "2026-11-28.1");
        // Council 68 idea (a), cycle 131: the request carries its
        // own birth stamp — the rollback's timestamp is the
        // request's creation moment.
        assert_eq!(req["created_at"], NOW);
        // Council 71 idea 2, cycle 134 (§24): the request carries
        // the gate fingerprint of the target manifest bytes — the
        // bytes now installed as current, byte-identical.
        assert_eq!(
            req["target_fingerprint"],
            crate::recheck::sha256_bytes(&stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap())
        );
        assert_eq!(req["files"].as_array().unwrap().len(), 2);
        assert_eq!(req["files"][0]["path"], "a.exe");
        assert_eq!(req["files"][0]["was_known_bad"], true);
        assert_eq!(req["files"][1]["path"], "iso.dll");
        assert_eq!(req["files"][1]["was_known_bad"], false);
    }

    #[test]
    fn clean_execute_writes_target_snapshot_byte_identical() {
        // §25 (cycle 135): the snapshot is a byte-identical copy of
        // the target bytes — the same bytes now installed as current
        // — and its hash is the request's target_fingerprint, so the
        // recovery the snapshot enables is provable before it is
        // ever needed.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let before_target = stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap();
        execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        let snap = stdfs::read(dir.join(TARGET_SNAPSHOT)).unwrap();
        assert_eq!(snap, before_target);
        assert_eq!(snap, stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap());
        let req: serde_json::Value =
            serde_json::from_str(&stdfs::read_to_string(dir.join(RECHECK_REQUEST)).unwrap())
                .unwrap();
        assert_eq!(
            req["target_fingerprint"],
            crate::recheck::sha256_bytes(&snap)
        );
    }

    #[test]
    fn snapshot_write_failure_is_loud_after_swap() {
        // §25 (cycle 135): the snapshot write fails after the swap
        // (here the snapshot path is an existing directory, so the
        // atomic rename cannot publish) — the error names the
        // snapshot, the swap stands, the request stands, and no
        // audit line claims a completed rollback.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        stdfs::create_dir(dir.join(TARGET_SNAPSHOT)).unwrap();
        let err = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap_err();
        assert!(err.contains("target snapshot failed"), "error was: {err}");
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-28.1"
        );
        assert!(dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn cancelled_outcome_is_refused_and_writes_nothing_else() {
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let mut shown = RollbackConfirmation::from_preview(&preview).unwrap();
        shown.target_package_hash = "dd".repeat(32);
        let outcome = verify(&preview, &shown);
        assert!(matches!(outcome, ConfirmationOutcome::Cancelled { .. }));
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Refused {
                reason: RefusalReason::NotConfirmed
            }
        );
        // Nothing swapped, no re-check requested — only the refusal.
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-29.1"
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_refused");
        assert_eq!(lines[0]["reason"], "not_confirmed");
    }

    #[test]
    fn each_pure_gate_refuses_with_its_own_reason() {
        // One shared dir per gate would cross-contaminate the log, so
        // each gate gets a fresh dir and asserts its own refused line.
        let cases: Vec<(
            &str,
            Box<dyn Fn(&mut RollbackPreview, &mut ConfirmationOutcome)>,
        )> = vec![
            (
                "no_preview",
                Box::new(|p, o| {
                    *p = RollbackPreview::build(RollbackPreviewInputs {
                        target: None,
                        current_version: Some("2026-11-29.1"),
                        current_package_hash: Some(CUR_HASH),
                        held_files: &[],
                        isolated_files: &[],
                        target_known_bad: &[],
                        is_previous: true,
                        target_signature: TS::Verified,
                        now: NOW,
                    });
                    // A claimed confirmation against no preview: gate 1
                    // passes (it IS Confirmed), gate 2 must fire.
                    *o = ConfirmationOutcome::Confirmed {
                        receipt_short: "000000000000".into(),
                    };
                }),
            ),
            (
                "not_previous",
                Box::new(|p, _| {
                    p.target_not_previous = true;
                }),
            ),
            (
                "signature_not_verified",
                Box::new(|p, _| {
                    p.target_signature = TS::Unknown;
                }),
            ),
            (
                "target_is_current",
                Box::new(|p, _| {
                    p.target_is_current = true;
                }),
            ),
            (
                "receipt_mismatch",
                Box::new(|_, o| {
                    *o = ConfirmationOutcome::Confirmed {
                        receipt_short: "000000000000".into(),
                    };
                }),
            ),
            (
                "rescan_count_mismatch",
                Box::new(|p, o| {
                    p.files_to_rescan = 99;
                    // files_to_rescan feeds the receipt, so the outcome
                    // must be re-derived from the mutated preview —
                    // otherwise gate 6 (receipt) would fire first.
                    let shown = RollbackConfirmation::from_preview(p).unwrap();
                    *o = verify(p, &shown);
                }),
            ),
        ];
        for (want, mutate) in cases {
            let (dir, mut preview, held_files, isolated_files) = seeded_dir();
            let mut outcome = confirmed(&preview);
            mutate(&mut preview, &mut outcome);
            let r = execute_rollback(inputs(
                &dir,
                &preview,
                &outcome,
                &held_files,
                &isolated_files,
            ))
            .unwrap();
            let ExecuteOutcome::Refused { reason } = r else {
                panic!("{want}: expected a refusal, got {r:?}");
            };
            assert_eq!(reason.as_str(), want, "gate {want}");
            let lines = read_log(&dir);
            assert_eq!(lines.len(), 1, "gate {want}");
            assert_eq!(lines[0]["event"], "definitions.rollback_refused");
            assert_eq!(lines[0]["reason"], want);
            // The manifests never moved.
            assert_eq!(
                Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
                "2026-11-29.1"
            );
            assert!(!dir.join(RECHECK_REQUEST).exists());
        }
    }

    #[test]
    fn missing_previous_package_is_a_named_refusal() {
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::remove_file(dir.join(PREVIOUS_MANIFEST)).unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Refused {
                reason: RefusalReason::NoPreviousPackage
            }
        );
        let lines = read_log(&dir);
        assert_eq!(lines[0]["reason"], "no_previous_package");
    }

    #[test]
    fn corrupt_previous_package_is_identity_mismatch() {
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::write(dir.join(PREVIOUS_MANIFEST), "{ not json").unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Refused {
                reason: RefusalReason::IdentityMismatch
            }
        );
    }

    #[test]
    fn on_disk_target_drift_is_identity_mismatch() {
        // The disk target was replaced after the preview was frozen:
        // same version, different hash — the executor refuses.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::write(
            dir.join(PREVIOUS_MANIFEST),
            manifest_json("2026-11-28.1", "dd".repeat(32).as_str()),
        )
        .unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Refused {
                reason: RefusalReason::IdentityMismatch
            }
        );
        let lines = read_log(&dir);
        assert_eq!(lines[0]["reason"], "identity_mismatch");
    }

    #[test]
    fn current_drift_after_confirmation_is_identity_mismatch() {
        // The current package changed after screen 2 — re-preview.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::write(
            dir.join(CURRENT_MANIFEST),
            manifest_json("2026-11-29.2", CUR_HASH),
        )
        .unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        assert_eq!(
            r,
            ExecuteOutcome::Refused {
                reason: RefusalReason::IdentityMismatch
            }
        );
    }

    #[test]
    fn pending_recheck_blocks_a_second_rollback() {
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::write(dir.join(RECHECK_REQUEST), "{}").unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        // Council 67 idea (b): the refusal names the pending
        // request's age (read-only mtime). The file was just
        // written, so the age is 0 or 1 seconds — never a lie about
        // an old request.
        let ExecuteOutcome::Refused { reason } = r else {
            panic!("expected Refused, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        // No stamp in the `{}` file: the age is mtime-derived and
        // says so (council 69, condition 1).
        assert_eq!(age_source, AgeSource::Mtime);
        assert!(reason.display().ends_with(" old (mtime)"));
        let lines = read_log(&dir);
        let reason_str = lines[0]["reason"].as_str().unwrap();
        assert!(reason_str.starts_with("recheck_pending: "), "{reason_str}");
        assert!(reason_str.ends_with(" old (mtime)"), "{reason_str}");
        // The stale request file is untouched — the executor never
        // deletes a pending re-check.
        assert_eq!(
            stdfs::read_to_string(dir.join(RECHECK_REQUEST)).unwrap(),
            "{}"
        );
    }

    #[test]
    fn format_age_names_the_two_largest_units() {
        // Council 67 idea (b): the refusal reads `3d4h old`, never
        // a raw second count.
        assert_eq!(format_age(0), "0s");
        assert_eq!(format_age(45), "45s");
        assert_eq!(format_age(90), "1m30s");
        assert_eq!(format_age(3600), "1h");
        assert_eq!(format_age(3661), "1h1m");
        assert_eq!(format_age(3 * 86_400 + 4 * 3_600 + 5 * 60), "3d4h");
        assert_eq!(format_age(86_400 + 60), "1d1m");
    }

    #[test]
    fn write_bytes_atomic_publishes_and_cleans_up_after_failure() {
        let dir = test_dir();
        let dest = dir.join("x.json");
        write_bytes_atomic(&dest, b"{\"a\":1}").unwrap();
        assert_eq!(stdfs::read(&dest).unwrap(), b"{\"a\":1}");
        // A rename over an existing directory fails on every platform
        // — the temp file is removed, the directory untouched.
        let dir_dest = dir.join("d");
        stdfs::create_dir(&dir_dest).unwrap();
        assert!(write_bytes_atomic(&dir_dest, b"{}").is_err());
        assert!(dir_dest.is_dir());
        let leftovers: Vec<_> = stdfs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn unreadable_current_manifest_fails_loudly_and_records_it() {
        // Fault injection without a test hook and without relying on
        // file permissions (the runner may be root, where chmod 0555
        // does not block writes): the current manifest is a
        // directory, so `Manifest::load` fails even for root. The
        // executor records the failure with its step and the current
        // package stays active. The `swap_current` step itself is
        // exercised directly by
        // `step_two_swap_failure_is_failed_with_swap_current_step`
        // (council 66, condition 2); the rename failure is proven at
        // the helper level
        // (`write_bytes_atomic_publishes_and_cleans_up_after_failure`).
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::remove_file(dir.join(CURRENT_MANIFEST)).unwrap();
        stdfs::create_dir(dir.join(CURRENT_MANIFEST)).unwrap();
        let outcome = confirmed(&preview);
        let r = execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        let ExecuteOutcome::Failed { reason: _, step } = r else {
            panic!("expected Failed, got {r:?}");
        };
        assert_eq!(step, "load_current");
        assert_eq!(
            Manifest::load(&dir.join(PREVIOUS_MANIFEST))
                .unwrap()
                .version,
            "2026-11-28.1"
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_failed");
        assert_eq!(lines[0]["step"], "load_current");
        assert_eq!(lines[0]["from_version"], "2026-11-29.1");
    }

    #[test]
    fn step_two_swap_failure_is_failed_with_swap_current_step() {
        // Council 66, condition 2: fail step 2 deterministically by
        // injecting a swap that succeeds once (step 1) and errors on
        // its second call (step 2). No production test hook — the
        // injected swap exists only in this test.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let calls = AtomicU64::new(0);
        let swap = |path: &Path, bytes: &[u8]| -> Result<(), String> {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 1 {
                return Err("injected: swap_current failed".to_string());
            }
            write_bytes_atomic(path, bytes)
        };
        let r = execute_rollback_with_swap(
            inputs(&dir, &preview, &outcome, &held_files, &isolated_files),
            swap,
        )
        .unwrap();
        let ExecuteOutcome::Failed { reason: _, step } = r else {
            panic!("expected Failed, got {r:?}");
        };
        assert_eq!(step, "swap_current");
        // Step 1 succeeded, so the previous now holds the old
        // current — and the current package is still the old current:
        // a consistent, documented state (§20), no third version.
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-29.1"
        );
        assert_eq!(
            Manifest::load(&dir.join(PREVIOUS_MANIFEST))
                .unwrap()
                .version,
            "2026-11-29.1"
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_failed");
        assert_eq!(lines[0]["step"], "swap_current");
        assert_eq!(lines[0]["from_version"], "2026-11-29.1");
    }

    #[test]
    fn swap_invariant_never_produces_a_third_version() {
        // After any prefix of the two-step swap, both manifests are
        // either the old current or the target — never anything else.
        // Proved here on the success path (both prefixes observable
        // in the final state) and by the read-only test (prefix zero).
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        execute_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ))
        .unwrap();
        let versions = [
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            Manifest::load(&dir.join(PREVIOUS_MANIFEST))
                .unwrap()
                .version,
        ];
        for v in versions {
            assert!(v == "2026-11-29.1" || v == "2026-11-28.1", "{v}");
        }
    }

    #[test]
    fn dry_run_success_passes_gates_and_writes_nothing() {
        // §21: the gates pass, and the dry run writes nothing at all
        // — no swap, no re-check request, and no audit log file
        // exists in the first place.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let before_current = stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap();
        let before_target = stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap();
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        assert_eq!(
            r,
            DryRunOutcome::WouldExecute {
                from_version: "2026-11-29.1".into(),
                to_version: "2026-11-28.1".into(),
                files_to_rescan: 2,
                // §23: the verdict carries the gate fingerprints — the
                // SHA-256 of the exact bytes gate 7 read.
                current_fingerprint: sha256_bytes(&before_current),
                target_fingerprint: sha256_bytes(&before_target),
            }
        );
        assert_eq!(
            stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap(),
            before_current
        );
        assert_eq!(
            stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap(),
            before_target
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn dry_run_refused_signature_writes_nothing() {
        // §21: an unverified target signature is refused in dry-run
        // mode with exit 3's verdict — and still writes nothing.
        let (dir, mut preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        preview.target_signature = TS::Unknown;
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        assert_eq!(
            r,
            DryRunOutcome::WouldRefuse {
                reason: RefusalReason::SignatureNotVerified
            }
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-29.1"
        );
    }

    #[test]
    fn dry_run_pending_recheck_refuses_and_leaves_request_untouched() {
        // §21: a pending re-check blocks the dry run too — the stale
        // request file is untouched, and no audit line is written.
        // Council 67 idea (b): the dry-run refusal names the age.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::write(dir.join(RECHECK_REQUEST), "{}").unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        assert_eq!(age_source, AgeSource::Mtime);
        assert!(reason.display().starts_with("recheck_pending: "));
        assert!(reason.display().ends_with(" old (mtime)"));
        assert_eq!(
            stdfs::read_to_string(dir.join(RECHECK_REQUEST)).unwrap(),
            "{}"
        );
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn old_pending_request_surfaces_its_real_age_through_gate_nine() {
        // Council 68, condition 2 (answer 1): the headline behaviour
        // the unit exists for — an old request must surface as old
        // through gate 9. The existing pending tests only cover
        // freshly written files (`age < 120s`); a rewrite/restore/
        // copy that resets the mtime would read `0s old` instead.
        // Backdate the mtime by 3 days + 30 minutes: the 30 minutes
        // keeps the two-unit format (`3d30m`) stable across a second
        // ticking over, and `set_modified` is stable std (no new
        // dependency). Windows rule (found by run 16): `File::open`
        // is read-only and `SetFileTime` needs a write-attributes
        // handle, so the file must be opened with write access —
        // a read-only handle fails with Access Denied (code 5).
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        stdfs::write(&path, "{}").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400 + 1_800);
        stdfs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        let age = age_secs.expect("age present for a readable mtime");
        assert!(
            (3 * 86_400 + 1_800 - 60..=3 * 86_400 + 1_800 + 60).contains(&age),
            "{age}"
        );
        // The `{}` file carries no stamp: the age is mtime-derived
        // and says so.
        assert_eq!(age_source, AgeSource::Mtime);
        assert_eq!(reason.display(), "recheck_pending: 3d30m old (mtime)");
        assert_eq!(stdfs::read_to_string(&path).unwrap(), "{}");
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn stale_created_at_beats_fresh_mtime() {
        // Council 68 idea (a), cycle 131 — the headline behaviour
        // this unit exists for: a request created 3 days + 30
        // minutes ago whose file was just rewritten (fresh mtime,
        // as after a restore, copy or touch) must still read as
        // 3 days old. The mtime alone would lie (`0s old`); the
        // `created_at` stamp inside the file is the age's source.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let created = now_secs - (3 * 86_400 + 1_800);
        stdfs::write(&path, format!("{{\"created_at\": {created}}}")).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        let age = age_secs.expect("age present for a stamped request");
        assert!(
            (3 * 86_400 + 1_800 - 60..=3 * 86_400 + 1_800 + 60).contains(&age),
            "{age}"
        );
        assert_eq!(age_source, AgeSource::CreatedAt);
        assert_eq!(reason.display(), "recheck_pending: 3d30m old (created_at)");
        // The pending file is untouched — the gate only reads.
        assert_eq!(
            stdfs::read_to_string(&path).unwrap(),
            format!("{{\"created_at\": {created}}}")
        );
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn future_created_at_falls_back_to_mtime() {
        // A stamp in the future is a lie (clock skew, forgery):
        // the age falls back to the mtime instead of reporting a
        // negative age or refusing to name one.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        stdfs::write(&path, format!("{{\"created_at\": {}}}", now_secs + 3_600)).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        // The file was just written: the mtime fallback reads ~0s.
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        assert_eq!(age_source, AgeSource::Mtime);
        assert!(reason.display().ends_with(" old (mtime)"));
    }

    #[test]
    fn corrupt_pending_file_falls_back_to_mtime() {
        // Unparseable content carries no stamp at all: the age
        // falls back to the mtime rather than vanishing.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        stdfs::write(&path, "{not json").unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        assert_eq!(age_source, AgeSource::Mtime);
        assert!(reason.display().ends_with(" old (mtime)"));
        assert_eq!(stdfs::read_to_string(&path).unwrap(), "{not json");
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn legacy_ts_beats_fresh_mtime() {
        // Council 69, condition 2: a pre-cycle-131 file has no
        // `created_at` but carries `ts` since cycle 128, stamped in
        // the same call that wrote the file — the same creation
        // moment. A `ts` 3d30m old with a fresh mtime must read as
        // 3 days old from `ts`, never `0s old` from the mtime.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ts = now_secs - (3 * 86_400 + 1_800);
        stdfs::write(&path, format!("{{\"ts\": {ts}}}")).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        let age = age_secs.expect("age present for a ts-stamped request");
        assert!(
            (3 * 86_400 + 1_800 - 60..=3 * 86_400 + 1_800 + 60).contains(&age),
            "{age}"
        );
        assert_eq!(age_source, AgeSource::Ts);
        assert_eq!(reason.display(), "recheck_pending: 3d30m old (ts)");
        assert_eq!(
            stdfs::read_to_string(&path).unwrap(),
            format!("{{\"ts\": {ts}}}")
        );
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn zero_created_at_is_absent() {
        // Council 69, condition 2: a `created_at` of 0 is absent,
        // never a 1970 request reading ~56 years old. The reader
        // falls through to `ts` (old here), and with no `ts` either
        // to the mtime.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ts = now_secs - (3 * 86_400 + 1_800);
        stdfs::write(&path, format!("{{\"created_at\": 0, \"ts\": {ts}}}")).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        let age = age_secs.expect("age present via ts");
        assert!(
            (3 * 86_400 + 1_800 - 60..=3 * 86_400 + 1_800 + 60).contains(&age),
            "{age}"
        );
        assert_eq!(age_source, AgeSource::Ts);
        assert_eq!(reason.display(), "recheck_pending: 3d30m old (ts)");
        // And with no `ts` either, zero falls through to the mtime.
        stdfs::write(&path, "{\"created_at\": 0}").unwrap();
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        assert_eq!(age_source, AgeSource::Mtime);
    }

    #[test]
    fn future_ts_falls_back_to_mtime() {
        // A `ts` in the future is a lie like a future `created_at`:
        // the reader falls through to the mtime.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let path = dir.join(RECHECK_REQUEST);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        stdfs::write(&path, format!("{{\"ts\": {}}}", now_secs + 3_600)).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldRefuse { reason } = r else {
            panic!("expected WouldRefuse, got {r:?}");
        };
        let RefusalReason::RecheckPending {
            age_secs,
            age_source,
        } = reason
        else {
            panic!("expected RecheckPending, got {reason:?}");
        };
        assert!(age_secs.is_some_and(|a| a < 120), "{age_secs:?}");
        assert_eq!(age_source, AgeSource::Mtime);
        assert!(reason.display().ends_with(" old (mtime)"));
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn dry_run_unreadable_current_manifest_would_fail() {
        // §21, fourth arm (beyond the design's three tests): the
        // Failed arm — the current manifest cannot be read, so the
        // dry run reports the failure (step `load_current`) and still
        // writes nothing. Same fault injection as the executor test
        // (a directory where the manifest should be — works even
        // when the runner is root).
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        stdfs::remove_file(dir.join(CURRENT_MANIFEST)).unwrap();
        stdfs::create_dir(dir.join(CURRENT_MANIFEST)).unwrap();
        let outcome = confirmed(&preview);
        let r = dry_run_rollback(inputs(
            &dir,
            &preview,
            &outcome,
            &held_files,
            &isolated_files,
        ));
        let DryRunOutcome::WouldFail { step, .. } = r else {
            panic!("expected WouldFail, got {r:?}");
        };
        assert_eq!(step, "load_current");
        assert!(!dir.join(RECHECK_REQUEST).exists());
        assert!(!dir.join("dashboard.log.jsonl").exists());
    }

    #[test]
    fn gate_fingerprint_verifier_names_the_moved_side() {
        // §23: the pure verifier — identical bytes pass; a changed
        // byte on either side fails naming that side. A writer that
        // restores byte-identical content passes by design.
        let current = b"{\"version\":\"2026-11-29.1\"}";
        let target = b"{\"version\":\"2026-11-28.1\"}";
        let cur_fp = sha256_bytes(current);
        let tgt_fp = sha256_bytes(target);
        assert!(verify_gate_fingerprint(current, target, &cur_fp, &tgt_fp).is_ok());
        assert_eq!(
            verify_gate_fingerprint(b"{\"version\":\"2026-11-29.2\"}", target, &cur_fp, &tgt_fp),
            Err("current")
        );
        assert_eq!(
            verify_gate_fingerprint(current, b"{\"version\":\"2026-11-28.2\"}", &cur_fp, &tgt_fp),
            Err("target")
        );
        // Fingerprints are lowercase hex, 64 chars.
        assert_eq!(cur_fp.len(), 64);
        assert!(cur_fp.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn tampered_target_between_gate_and_swap_fails_at_fingerprint_step() {
        // §23, end-to-end: the injected reader returns the original
        // bytes for gate 7's two reads, then a tampered target for
        // the swap read — the executor must fail at step
        // `fingerprint` before any swap write. The injected reader
        // exists only in this test (same precedent as the injected
        // swap, council 66 condition 2); production reads via
        // `fs::read`.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let calls = AtomicU64::new(0);
        let tampered = {
            let mut b = stdfs::read(dir.join(PREVIOUS_MANIFEST)).unwrap();
            b[10] = b'X';
            b
        };
        let read = |path: &Path| -> std::io::Result<Vec<u8>> {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            // Gate 7 reads through `fs::read` directly; the injected
            // reader serves the swap reads only — call 0 is the
            // swap's current read, call 1 the swap's target read.
            // Tampering call 1 simulates the disk moving between the
            // gate verdict and the swap.
            if n == 1 {
                return Ok(tampered.clone());
            }
            stdfs::read(path)
        };
        let r = execute_rollback_with_swap_and_read(
            inputs(&dir, &preview, &outcome, &held_files, &isolated_files),
            write_bytes_atomic,
            read,
        )
        .unwrap();
        let ExecuteOutcome::Failed { reason, step } = r else {
            panic!("expected Failed, got {r:?}");
        };
        assert_eq!(step, "fingerprint");
        assert!(
            reason.contains("gate_fingerprint_mismatch: target"),
            "{reason}"
        );
        // Nothing swapped, no re-check requested — one failed line.
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-29.1"
        );
        assert_eq!(
            Manifest::load(&dir.join(PREVIOUS_MANIFEST))
                .unwrap()
                .version,
            "2026-11-28.1"
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_failed");
        assert_eq!(lines[0]["step"], "fingerprint");
        assert_eq!(lines[0]["from_version"], "2026-11-29.1");
    }

    #[test]
    fn tampered_current_between_gate_and_swap_fails_at_fingerprint_step() {
        // §23, mirror case: the current side moves after gate 7.
        let (dir, preview, held_files, isolated_files) = seeded_dir();
        let outcome = confirmed(&preview);
        let calls = AtomicU64::new(0);
        let tampered = {
            let mut b = stdfs::read(dir.join(CURRENT_MANIFEST)).unwrap();
            b[10] = b'X';
            b
        };
        let read = |path: &Path| -> std::io::Result<Vec<u8>> {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            // Call 0 is the swap's current read — tampered.
            if n == 0 {
                return Ok(tampered.clone());
            }
            stdfs::read(path)
        };
        let r = execute_rollback_with_swap_and_read(
            inputs(&dir, &preview, &outcome, &held_files, &isolated_files),
            write_bytes_atomic,
            read,
        )
        .unwrap();
        let ExecuteOutcome::Failed { reason, step } = r else {
            panic!("expected Failed, got {r:?}");
        };
        assert_eq!(step, "fingerprint");
        assert!(
            reason.contains("gate_fingerprint_mismatch: current"),
            "{reason}"
        );
        assert_eq!(
            Manifest::load(&dir.join(CURRENT_MANIFEST)).unwrap().version,
            "2026-11-29.1"
        );
        assert!(!dir.join(RECHECK_REQUEST).exists());
        let lines = read_log(&dir);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "definitions.rollback_failed");
        assert_eq!(lines[0]["step"], "fingerprint");
    }

    #[test]
    fn fingerprinted_load_parses_the_same_bytes_it_hashes() {
        // §23, single-read rule: the fingerprinted load hashes and
        // parses the same bytes — the fingerprint of the fixture
        // bytes equals the SHA-256 of the file on disk, and the
        // parsed manifest is the one `Manifest::load` returns.
        let (dir, _preview, _held, _iso) = seeded_dir();
        let path = dir.join(CURRENT_MANIFEST);
        let bytes = stdfs::read(&path).unwrap();
        let (m, fp) = load_manifest_fingerprinted(&path).unwrap();
        assert_eq!(fp, sha256_bytes(&bytes));
        assert_eq!(m, Manifest::load(&path).unwrap());
        assert_eq!(m.version, "2026-11-29.1");
        // A missing file stays Missing (gate 7 maps it to
        // NoPreviousPackage for the target side).
        assert!(matches!(
            load_manifest_fingerprinted(&dir.join("nope.json")),
            Err(ManifestError::Missing)
        ));
    }
}
