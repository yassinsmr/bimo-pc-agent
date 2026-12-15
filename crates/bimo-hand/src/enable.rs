//! Council 180 conditions 1-4 (cycle 378): the enabling slice
//! (178-4), DISABLED by default.
//!
//! First and only action class: create-new-file-only inside one
//! designated Hand folder. No overwrite, no delete (except undo of
//! our own just-created file when its hash still matches), no
//! shell, no network, no executable extension. Every act needs, in
//! order: (1) a shadow rehearsal that validates and journals the
//! intent without touching the target, (2) a one-shot lease bound
//! to the intent hash minted by an explicitly enabled gate, (3) an
//! intent journal record written fail-closed BEFORE the act, and
//! (4) a terminal audit record after it — audit loss rolls the
//! created file back (hash-checked) and fails closed.
//!
//! Ambient escape debt (the run-29 cascade) blocks the mutating
//! act with the incident named, while non-mutating shadow/read
//! paths stay open; debt is never auto-cleared here.
//!
//! The gate ships disabled: `EnableGate::disabled()` is the only
//! production constructor. `EnableGate::enabled_for_self_test()`
//! exists so the Windows self-test (proof 8.15) and unit tests can
//! prove the slice; enabling in production is a separate council
//! gate, not this module's decision.

use crate::brake::escape_debt_block;
use crate::{canonical_json, read_json_file, sha256_hex, utc_now_secs, write_json_file};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Pre-declared content bound: the first action class writes small
/// declared text only.
pub const MAX_CONTENT_BYTES: usize = 64 * 1024;
/// Lease lifetime bound (seconds).
pub const LEASE_TTL_SECS: u64 = 120;
const ALLOWED_EXTS: &[&str] = &["txt", "md", "json", "log"];
const RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
    "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// A declared create-new-file intent. Content is pre-declared and
/// bounded; the hash binds shadow, lease, journal and undo.
#[derive(Debug, Clone)]
pub struct CreateFileIntent {
    pub designated_dir: PathBuf,
    pub file_name: String,
    pub content: Vec<u8>,
}

impl CreateFileIntent {
    pub fn content_sha256(&self) -> String {
        sha256_hex(&self.content)
    }
    /// Hash over the canonical intent (dir as declared, name,
    /// content hash + length). Shadow receipt and lease bind to it.
    pub fn intent_hash(&self) -> String {
        let v = json!({
            "class": "create-new-file-only",
            "designated_dir": fs::canonicalize(&self.designated_dir)
                .unwrap_or_else(|_| self.designated_dir.clone())
                .to_string_lossy(),
            "file_name": self.file_name,
            "content_sha256": self.content_sha256(),
            "content_len": self.content.len(),
        });
        sha256_hex(canonical_json(&v).as_bytes())
    }
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return true;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return true;
                }
            }
            false
        }
        Err(_) => false,
    }
}

/// Validate an intent without mutating anything. Every refusal is
/// named. Checks: single-component name, no separators/traversal,
/// no trailing dot/space, no reserved device name, extension
/// allowlist (executable/script extensions refused by omission),
/// bounded non-empty content without NUL, designated dir exists,
/// is a real directory (not symlink/junction/reparse), canonical
/// target parent equals canonical designated dir, target absent.
pub fn validate_intent(intent: &CreateFileIntent) -> Result<PathBuf, String> {
    let name = &intent.file_name;
    if name.is_empty() || name.len() > 128 {
        return Err("enable_refused:file_name_length".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') || name.contains('\0') {
        return Err("enable_refused:file_name_separator".to_string());
    }
    if name == "." || name == ".." || name.ends_with('.') || name.ends_with(' ') {
        return Err("enable_refused:file_name_traversal_or_trailing".to_string());
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    if RESERVED_NAMES.contains(&stem.as_str()) {
        return Err("enable_refused:reserved_device_name".to_string());
    }
    let ext = name
        .rsplit('.')
        .next()
        .filter(|e| *e != name.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ALLOWED_EXTS.contains(&ext.as_str()) {
        return Err(format!("enable_refused:extension_not_allowed:{}", ext));
    }
    if intent.content.is_empty() {
        return Err("enable_refused:content_empty".to_string());
    }
    if intent.content.len() > MAX_CONTENT_BYTES {
        return Err("enable_refused:content_over_bound".to_string());
    }
    if intent.content.contains(&0) {
        return Err("enable_refused:content_nul".to_string());
    }
    let dir = &intent.designated_dir;
    let md = fs::symlink_metadata(dir)
        .map_err(|_| "enable_refused:designated_dir_missing".to_string())?;
    if is_reparse_or_symlink(dir) {
        return Err("enable_refused:designated_dir_reparse".to_string());
    }
    if !md.is_dir() {
        return Err("enable_refused:designated_dir_not_dir".to_string());
    }
    let canonical_dir = fs::canonicalize(dir)
        .map_err(|e| format!("enable_refused:designated_dir_canonicalize:{}", e))?;
    let target = canonical_dir.join(name);
    if target.parent() != Some(canonical_dir.as_path()) {
        return Err("enable_refused:target_escapes_designated_dir".to_string());
    }
    if target.exists() || is_reparse_or_symlink(&target) {
        return Err("enable_refused:target_exists".to_string());
    }
    Ok(target)
}

fn journal_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("hand.enable-journal")
}

/// Write one journal record exclusively (create_new): a second
/// record with the same name is a replay/conflict, never an
/// overwrite. Fail-closed: any error refuses the act.
fn write_journal_record(data_dir: &Path, record_name: &str, value: &Value) -> Result<PathBuf, String> {
    let dir = journal_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("enable_journal_unavailable:{}", e))?;
    let path = dir.join(record_name);
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("enable_journal_refused:{}:{}", record_name, e.kind()))?;
    f.write_all(format!("{}\n", text).as_bytes())
        .map_err(|e| format!("enable_journal_write_failed:{}", e))?;
    f.sync_all()
        .map_err(|e| format!("enable_journal_sync_failed:{}", e))?;
    Ok(path)
}

fn journal_record_exists(data_dir: &Path, record_name: &str) -> bool {
    journal_dir(data_dir).join(record_name).exists()
}

/// The enabling gate. Disabled by default; disabling is instant
/// and revokes every outstanding lease (shared flag checked at
/// execute time, not only at mint time).
#[derive(Debug, Clone)]
pub struct EnableGate {
    enabled: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
}

impl EnableGate {
    /// Production constructor: execution stays disabled until a
    /// separate council enabling gate says otherwise.
    pub fn disabled() -> Self {
        EnableGate {
            enabled: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }
    /// Self-test / unit-test constructor only (proof 8.15).
    /// Council 182: cfg/feature-gated so a production library
    /// build cannot mint an enabled gate at all.
    #[inline(never)] // council 252: positive control symbol must survive release
    #[cfg(any(test, feature = "self-test"))]
    pub fn enabled_for_self_test() -> Self {
        EnableGate {
            enabled: Arc::new(AtomicBool::new(true)),
            generation: Arc::new(AtomicU64::new(1)),
        }
    }
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }
    /// Instant disable + generation bump: outstanding leases die.
    pub fn disable(&self) {
        self.enabled.store(false, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

/// Proof a shadow rehearsal ran for exactly this intent hash.
/// Non-cloneable: one rehearsal, one lease.
#[derive(Debug)]
pub struct ShadowReceipt {
    intent_hash: String,
    target: PathBuf,
}

impl ShadowReceipt {
    /// Canonical target the rehearsal validated (untouched).
    pub fn target(&self) -> &Path {
        &self.target
    }
    pub fn intent_hash(&self) -> &str {
        &self.intent_hash
    }
}

/// Shadow rehearsal (council 180 condition 3): validate + journal
/// the declared intent, touch nothing at the target. Allowed
/// while the gate is disabled and while ambient debt blocks
/// mutation — it is the non-mutating path that stays open.
pub fn shadow_rehearse(
    data_dir: &Path,
    intent: &CreateFileIntent,
) -> Result<ShadowReceipt, String> {
    let hash = intent.intent_hash();
    if journal_record_exists(data_dir, &format!("{}.completed.json", hash)) {
        return Err("enable_refused:intent_already_completed_replay".to_string());
    }
    let target = validate_intent(intent)?;
    let record = json!({
        "ts": utc_now_secs(),
        "phase": "shadow",
        "class": "create-new-file-only",
        "intent_hash": hash,
        "designated_dir": intent.designated_dir.to_string_lossy(),
        "file_name": intent.file_name,
        "content_sha256": intent.content_sha256(),
        "content_len": intent.content.len(),
        "target_touched": false,
    });
    // A repeated shadow of the same intent is idempotent evidence,
    // not a conflict; only completion/lease records are exclusive.
    let path = journal_dir(data_dir).join(format!("{}.shadow.json", hash));
    if !path.exists() {
        write_journal_record(data_dir, &format!("{}.shadow.json", hash), &record)?;
    }
    Ok(ShadowReceipt {
        intent_hash: hash,
        target,
    })
}

/// One-shot lease bound to one intent hash. Consumed by value at
/// execute; a durable consumed-marker makes serialized replay
/// refuse even across processes.
#[derive(Debug)]
pub struct EnableLease {
    intent_hash: String,
    lease_id: String,
    expires_at: u64,
    gate_enabled: Arc<AtomicBool>,
    gate_generation: Arc<AtomicU64>,
    generation_at_mint: u64,
}

/// Mint a lease: gate must be enabled, shadow receipt must match
/// the intent, ambient escape debt must be clear, and the intent
/// must not already be completed (replay) or leased-and-consumed.
pub fn mint_lease(
    gate: &EnableGate,
    data_dir: &Path,
    intent: &CreateFileIntent,
    shadow: ShadowReceipt,
) -> Result<EnableLease, String> {
    if !gate.is_enabled() {
        return Err("enable_refused:gate_disabled".to_string());
    }
    let hash = intent.intent_hash();
    if shadow.intent_hash != hash {
        return Err("enable_refused:shadow_intent_mismatch".to_string());
    }
    if let Some(debt) = escape_debt_block(data_dir) {
        let id = debt
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        return Err(format!("enable_refused:escape_debt_unacknowledged:{}", id));
    }
    if journal_record_exists(data_dir, &format!("{}.completed.json", hash)) {
        return Err("enable_refused:intent_already_completed_replay".to_string());
    }
    // Council 182: a journaled-but-incomplete intent (kill
    // mid-action) blocks new leases until named disposition.
    if !incomplete_intents(data_dir).is_empty() {
        return Err("enable_refused:incomplete_intent_pending".to_string());
    }
    static LEASE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = LEASE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let lease_id = sha256_hex(
        format!("{}:{}:{}:{}", hash, utc_now_secs(), std::process::id(), n).as_bytes(),
    )[..16]
        .to_string();
    Ok(EnableLease {
        intent_hash: hash,
        lease_id,
        expires_at: utc_now_secs() + LEASE_TTL_SECS,
        gate_enabled: Arc::clone(&gate.enabled),
        gate_generation: Arc::clone(&gate.generation),
        generation_at_mint: gate.generation(),
    })
}

/// Receipt of a completed act; undo is possible only while the
/// created file's hash still matches the declared content.
#[derive(Debug, Clone)]
pub struct EnableReceipt {
    pub intent_hash: String,
    pub target: PathBuf,
    pub content_sha256: String,
}

/// Execute the one leased act. Order is the safety argument:
/// gate still enabled + generation unchanged + lease unexpired ->
/// ambient debt still clear -> re-validate -> intent journal
/// (fail-closed) -> lease consumed-marker (exclusive) ->
/// exclusive create_new + write + sync -> hash verify ->
/// terminal audit record; audit failure rolls back hash-checked
/// and fails closed.
pub fn execute_create_new_file(
    data_dir: &Path,
    intent: &CreateFileIntent,
    lease: EnableLease,
) -> Result<EnableReceipt, String> {
    if lease.intent_hash != intent.intent_hash() {
        return Err("enable_refused:lease_intent_mismatch".to_string());
    }
    if !lease.gate_enabled.load(Ordering::SeqCst)
        || lease.gate_generation.load(Ordering::SeqCst) != lease.generation_at_mint
    {
        return Err("enable_refused:gate_disabled_or_revoked".to_string());
    }
    if utc_now_secs() > lease.expires_at {
        return Err("enable_refused:lease_expired".to_string());
    }
    if let Some(debt) = escape_debt_block(data_dir) {
        let id = debt
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        return Err(format!("enable_refused:escape_debt_unacknowledged:{}", id));
    }
    let target = validate_intent(intent)?;
    let hash = intent.intent_hash();
    // Intent-before-act journal, fail-closed (condition 2).
    write_journal_record(
        data_dir,
        &format!("{}.intent.json", hash),
        &json!({
            "ts": utc_now_secs(),
            "phase": "intent",
            "class": "create-new-file-only",
            "intent_hash": hash,
            "lease_id": lease.lease_id,
            "target": target.to_string_lossy(),
            "content_sha256": intent.content_sha256(),
            "content_len": intent.content.len(),
        }),
    )?;
    // One-shot consumption marker: replay of this lease (or a
    // second execute of the same intent) refuses here.
    write_journal_record(
        data_dir,
        &format!("{}.consumed.json", hash),
        &json!({
            "ts": utc_now_secs(),
            "phase": "lease-consumed",
            "intent_hash": hash,
            "lease_id": lease.lease_id,
        }),
    )?;
    // The act itself: exclusive create, never overwrite.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(|e| format!("enable_act_refused:create_new:{}", e.kind()))?;
    if let Err(e) = f.write_all(&intent.content).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&target);
        return Err(format!("enable_act_failed:write:{}", e));
    }
    drop(f);
    let on_disk = crate::file_sha256(&target)
        .map_err(|e| format!("enable_act_failed:verify_read:{}", e))?;
    if on_disk != intent.content_sha256() {
        let _ = fs::remove_file(&target);
        return Err("enable_act_failed:hash_mismatch_rolled_back".to_string());
    }
    // Terminal audit record; loss fails closed with rollback
    // (condition 4: terminal audit loss).
    if let Err(e) = write_journal_record(
        data_dir,
        &format!("{}.completed.json", hash),
        &json!({
            "ts": utc_now_secs(),
            "phase": "completed",
            "intent_hash": hash,
            "lease_id": lease.lease_id,
            "target": target.to_string_lossy(),
            "content_sha256": on_disk,
        }),
    ) {
        let rolled_back = undo_created_file(&target, &intent.content_sha256()).is_ok();
        return Err(format!(
            "enable_audit_loss_fail_closed:rolled_back={}:{}",
            rolled_back, e
        ));
    }
    Ok(EnableReceipt {
        intent_hash: hash,
        target,
        content_sha256: on_disk,
    })
}

/// Undo only our own created file, only while its hash still
/// matches the declared content. A modified file is Yassin's now;
/// it is never deleted by undo.
pub fn undo_created_file(target: &Path, expected_sha256: &str) -> Result<(), String> {
    let current = crate::file_sha256(target)
        .map_err(|e| format!("enable_undo_refused:read:{}", e))?;
    if current != expected_sha256 {
        return Err("enable_undo_refused:hash_mismatch_user_modified".to_string());
    }
    fs::remove_file(target).map_err(|e| format!("enable_undo_failed:{}", e))
}

/// Recovery scan (kill-mid-action): intents journaled without a
/// completion record are named, never auto-completed and never
/// auto-deleted. Returns one entry per incomplete intent with
/// whether the target exists and whether its hash matches.
pub fn incomplete_intents(data_dir: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    let dir = journal_dir(data_dir);
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(hash) = name.strip_suffix(".intent.json") {
                if journal_record_exists(data_dir, &format!("{}.completed.json", hash)) {
                    continue;
                }
                let record = read_json_file(&entry.path()).unwrap_or(json!({}));
                let target = record
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let expected = record
                    .get("content_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let target_path = PathBuf::from(&target);
                let exists = target_path.exists();
                let hash_matches = exists
                    && crate::file_sha256(&target_path)
                        .map(|h| h == expected)
                        .unwrap_or(false);
                out.push(json!({
                    "intent_hash": hash,
                    "target": target,
                    "target_exists": exists,
                    "hash_matches_declared": hash_matches,
                    "action": "named_only_no_auto_complete_no_auto_delete",
                }));
            }
        }
    }
    out.sort_by(|a, b| {
        a.get("intent_hash")
            .and_then(|v| v.as_str())
            .cmp(&b.get("intent_hash").and_then(|v| v.as_str()))
    });
    out
}

/// Convenience for the report: journal summary counts.
pub fn journal_summary(data_dir: &Path) -> Value {
    let dir = journal_dir(data_dir);
    let (mut shadow, mut intent, mut consumed, mut completed) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".shadow.json") {
                shadow += 1;
            } else if name.ends_with(".intent.json") {
                intent += 1;
            } else if name.ends_with(".consumed.json") {
                consumed += 1;
            } else if name.ends_with(".completed.json") {
                completed += 1;
            }
        }
    }
    json!({
        "shadow": shadow, "intent": intent,
        "consumed": consumed, "completed": completed,
        "incomplete": incomplete_intents(data_dir),
    })
}

/// Persist a small enable-state file (gate state evidence).
pub fn write_gate_state(data_dir: &Path, gate: &EnableGate) -> Result<(), String> {
    write_json_file(
        &data_dir.join("hand.enable-gate.json"),
        &json!({
            "ts": utc_now_secs(),
            "enabled": gate.is_enabled(),
            "generation": gate.generation(),
            "class": "create-new-file-only",
            "note": "production gate ships disabled; enabling is a separate council gate (180)",
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brake::{
        acknowledge_escape_debt_bound, escape_ack_challenge, record_escape_debt_named,
    };

    fn dirs(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "bimo-enable-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = base.join("data");
        let designated = base.join("designated");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&designated).unwrap();
        (data, designated)
    }

    fn intent(designated: &Path, name: &str) -> CreateFileIntent {
        CreateFileIntent {
            designated_dir: designated.to_path_buf(),
            file_name: name.to_string(),
            content: b"declared content\n".to_vec(),
        }
    }

    #[test]
    fn disabled_gate_refuses_lease_shadow_stays_open() {
        let (data, designated) = dirs("disabled");
        let it = intent(&designated, "note.txt");
        let shadow = shadow_rehearse(&data, &it).unwrap();
        assert!(!designated.join("note.txt").exists(), "shadow touched target");
        let gate = EnableGate::disabled();
        let err = mint_lease(&gate, &data, &it, shadow).unwrap_err();
        assert_eq!(err, "enable_refused:gate_disabled");
    }

    #[test]
    fn happy_path_shadow_lease_execute_undo() {
        let (data, designated) = dirs("happy");
        let it = intent(&designated, "note.txt");
        let gate = EnableGate::enabled_for_self_test();
        let shadow = shadow_rehearse(&data, &it).unwrap();
        let lease = mint_lease(&gate, &data, &it, shadow).unwrap();
        let receipt = execute_create_new_file(&data, &it, lease).unwrap();
        assert_eq!(fs::read(&receipt.target).unwrap(), it.content);
        // Replay: same intent refuses at shadow and at mint.
        assert!(shadow_rehearse(&data, &it)
            .unwrap_err()
            .contains("already_completed_replay"));
        // Undo hash-checked, then modified-file undo refused.
        undo_created_file(&receipt.target, &receipt.content_sha256).unwrap();
        assert!(!receipt.target.exists());
    }

    #[test]
    fn undo_refuses_user_modified_file() {
        let (data, designated) = dirs("undo-mod");
        let it = intent(&designated, "note.txt");
        let gate = EnableGate::enabled_for_self_test();
        let lease = mint_lease(&gate, &data, &it, shadow_rehearse(&data, &it).unwrap()).unwrap();
        let receipt = execute_create_new_file(&data, &it, lease).unwrap();
        fs::write(&receipt.target, b"yassin edited this").unwrap();
        let err = undo_created_file(&receipt.target, &receipt.content_sha256).unwrap_err();
        assert!(err.contains("hash_mismatch_user_modified"));
        assert!(receipt.target.exists());
    }

    #[test]
    fn hostile_names_and_extensions_refused() {
        let (_data, designated) = dirs("hostile-names");
        for name in [
            "../escape.txt",
            "sub/note.txt",
            "sub\\note.txt",
            "note.exe",
            "note.bat",
            "note.ps1",
            "note.sh",
            "note",
            "con.txt",
            "note.txt.",
            "note.txt ",
            "..",
        ] {
            let it = intent(&designated, name);
            assert!(validate_intent(&it).is_err(), "accepted hostile name {}", name);
        }
        // Existing target refused (no overwrite, ever).
        fs::write(designated.join("taken.txt"), b"x").unwrap();
        assert!(validate_intent(&intent(&designated, "taken.txt"))
            .unwrap_err()
            .contains("target_exists"));
        // Over-bound and NUL content refused.
        let mut big = intent(&designated, "big.txt");
        big.content = vec![b'a'; MAX_CONTENT_BYTES + 1];
        assert!(validate_intent(&big).unwrap_err().contains("over_bound"));
        let mut nul = intent(&designated, "content-nul.txt");
        nul.content = vec![b'a', 0, b'b'];
        assert!(validate_intent(&nul).unwrap_err().contains("content_nul"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_designated_dir_refused() {
        let (data, designated) = dirs("symlink");
        let link = data.join("link-to-designated");
        std::os::unix::fs::symlink(&designated, &link).unwrap();
        let it = intent(&link, "note.txt");
        assert!(validate_intent(&it)
            .unwrap_err()
            .contains("designated_dir_reparse"));
    }

    #[test]
    fn ambient_debt_blocks_mutation_names_incident_shadow_open() {
        let (data, designated) = dirs("ambient");
        record_escape_debt_named(
            &data,
            "esc-ambient-injected-0",
            "persistence-unverified",
            "injected ambient debt (run29 shape)",
            "inspect and acknowledge",
            "injected",
        )
        .unwrap();
        let it = intent(&designated, "note.txt");
        // Shadow (non-mutating) stays open under debt.
        let shadow = shadow_rehearse(&data, &it).unwrap();
        let gate = EnableGate::enabled_for_self_test();
        let err = mint_lease(&gate, &data, &it, shadow).unwrap_err();
        assert_eq!(
            err,
            "enable_refused:escape_debt_unacknowledged:esc-ambient-injected-0"
        );
        assert!(!designated.join("note.txt").exists());
        // No auto-clear: debt still blocks until verified ack.
        assert!(escape_debt_block(&data).is_some());
        let _ = escape_ack_challenge(&data, "esc-ambient-injected-0");
        // persistence-unverified needs clean rescan, bound ack refuses.
        let sum = escape_ack_challenge(&data, "esc-ambient-injected-0").unwrap()["ack_checksum"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(acknowledge_escape_debt_bound(&data, "esc-ambient-injected-0", &sum, &|_| false)
            .unwrap_err()
            .contains("clean_rescan"));
    }

    #[test]
    fn disable_revokes_outstanding_lease() {
        let (data, designated) = dirs("revoke");
        let it = intent(&designated, "note.txt");
        let gate = EnableGate::enabled_for_self_test();
        let lease = mint_lease(&gate, &data, &it, shadow_rehearse(&data, &it).unwrap()).unwrap();
        gate.disable();
        let err = execute_create_new_file(&data, &it, lease).unwrap_err();
        assert!(err.contains("gate_disabled_or_revoked"));
        assert!(!designated.join("note.txt").exists());
    }

    #[test]
    fn journal_sink_blocked_fails_closed_before_act() {
        let (data, designated) = dirs("sink");
        // Block the journal sink: a regular file where the journal
        // directory must be (disk-full/blocked-sink shape).
        fs::write(data.join("hand.enable-journal"), b"blocked").unwrap();
        let it = intent(&designated, "note.txt");
        assert!(shadow_rehearse(&data, &it).is_err());
        assert!(!designated.join("note.txt").exists());
    }

    #[test]
    fn incomplete_intent_named_not_auto_resolved() {
        let (data, designated) = dirs("incomplete");
        let it = intent(&designated, "note.txt");
        let hash = it.intent_hash();
        // Simulate kill-mid-action: intent journaled, target partly
        // present with wrong hash, no completion record.
        write_journal_record(
            &data,
            &format!("{}.intent.json", hash),
            &json!({
                "phase": "intent", "intent_hash": hash,
                "target": designated.join("note.txt").to_string_lossy(),
                "content_sha256": it.content_sha256(),
            }),
        )
        .unwrap();
        fs::write(designated.join("note.txt"), b"partial").unwrap();
        let incomplete = incomplete_intents(&data);
        assert_eq!(incomplete.len(), 1);
        assert_eq!(incomplete[0]["target_exists"], json!(true));
        assert_eq!(incomplete[0]["hash_matches_declared"], json!(false));
        // Named only: file untouched by the scan.
        assert_eq!(fs::read(designated.join("note.txt")).unwrap(), b"partial");
    }

    #[test]
    fn lease_bound_to_intent_hash() {
        let (data, designated) = dirs("bound");
        let it = intent(&designated, "note.txt");
        let other = intent(&designated, "other.txt");
        let gate = EnableGate::enabled_for_self_test();
        let lease = mint_lease(&gate, &data, &it, shadow_rehearse(&data, &it).unwrap()).unwrap();
        let err = execute_create_new_file(&data, &other, lease).unwrap_err();
        assert!(err.contains("lease_intent_mismatch"));
        assert!(!designated.join("other.txt").exists());
    }
}
