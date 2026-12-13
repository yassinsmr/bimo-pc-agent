//! Council 182 condition 3 (cycle 379): the SHADOW production
//! caller. It wires everything a production caller would need —
//! supervisor-pinned designated dir, Yassin approval surface bound
//! to the intent hash, lease quota/budget, incomplete-intent
//! surface — WITHOUT minting any production lease. There is no
//! code path from this module to `enable::mint_lease` or
//! `enable::execute_create_new_file`; an approved card ends at
//! "approved_shadow_only_no_lease_minted" until a new council
//! enabling gate says otherwise (182 verdict B).
//!
//! Council 184 conditions 1-4 (cycle 380): provenance fence
//! (time-injected `_at` fns are cfg(test)-only; pin/decision are
//! declared privileged entrypoints), re-request epochs +
//! incomplete-intent disposition, non-blind card (bounded content
//! preview, quota remaining, policy_hash bound, decision-time
//! rechecks), corrupt journal fails closed by name, append-only
//! pin history, hard quota ceilings, load_policy revalidation,
//! policy hash binds every field.
//!
//! Council 186 conditions 1-4 (cycle 381): fail-closed
//! completeness (corrupt decision/disposition/read_dir refuse by
//! name, request fields verified against the journaled card),
//! pin+disposition under the journal lock with audited stale-lock
//! reclaim and corrupt-journal quarantine (never delete, never
//! reset quota), anti-rollback seal (monotonic pin sequence,
//! load matches latest pin-history, auth bound, unknown fields
//! rejected; unkeyed hash = tamper-evidence only, filesystem ACL
//! is the boundary), shadow quarantine (records stamped
//! shadow/auth, enabling gate starts a fresh production
//! namespace, preview escapes control/bidi, truncated/binary
//! preview needs full-view attestation).
//!
//! Council 190 conditions 1-4 (cycle 383): tombstone integrity
//! (quarantined approved request never resurrects, tombstone
//! scans fail closed, canonical epoch names only, checked
//! arithmetic, future quarantine-ts refused, audit-cross-checked
//! tombstones), card/decision semantic binding (flags vs
//! content/preview, exact Arabic strings, designated_dir vs
//! current pin, decision vs request on every read, status
//! escapes + surfaces tombstones/orphans/unknown), lock fencing
//! (generation verified before write, duplicate pin_seq named
//! recovery, audit-failure rollback, exact token parse,
//! future-mtime lock named), bounded single-pass journal
//! snapshot for status/quota + retention rule. After this,
//! shadow polishing stops (190 note): remaining risk is
//! authenticity, arrival-gated.
//!
//! Council 192 conditions 1-4 (cycle 384): exhaustive invariant
//! binding (any approved epoch terminal, converse card flags,
//! policy-bound quota-remaining, decision cross-check tamper
//! quarantine-eligible, status escapes filename-derived strings),
//! crash-recoverable effect+audit (audit-intent-before-rename +
//! named evidence-preserving repair_journal_crashes), fencing
//! cannot fail open (no-lock writes refuse, reclaim/repair audit
//! exempt by name, ownership survives thread movement,
//! generation compare-at-write), bounded journal (record/count/
//! total caps with named refusal, indexed audit match, timing
//! at cap vs stale-lock budget). Execution stays DISABLED;
//! shadow approvals are never consumable as Yassin approval.
//!
//! Council 194 conditions 1-4 (cycle 385): holder-bound fencing
//! (write capability is the caller's own JournalLock token, no
//! process-global registry; same-process reclaim refuses the
//! paused holder; drop is rename-verify-restore with the
//! residual window named at Drop), repair never completes an
//! intent against a semantically valid record (target
//! revalidated with the read validators; planted intent is
//! superseded by name, evidence preserved; orphan supersede
//! requires an actual orphan), cap coherence (audit/repair
//! records have their own count/byte budget counted in the
//! snapshot, so exempt writes cannot push the journal past
//! snapshot readability; status/repair stay live at the
//! evidence cap), card converse exact (not-truncated implies
//! byte-exact full preview or attestation is derived-required;
//! quota-remaining labelled an at-request estimate and
//! recomputed exactly against usage as of the request at
//! decision time). Freeze bites after this in shadow scope;
//! execution stays DISABLED.
//!
//! Council 188 conditions 1-4 (cycle 382): quarantine
//! tombstones (quarantined decision/pin/request stays terminal,
//! pin_seq never reused, semantic-corrupt records quarantine-
//! eligible via the same validators, unique aside/audit names,
//! quarantined quota ages out after the quota day), lock
//! ownership token (drop/reclaim act only on token/identity
//! match, audit failure surfaced), every read path verified
//! (quota vs journaled card incl ts=expires_at-TTL, filename<->
//! record agreement, pin history exact-keys + hash), attestation
//! derived from truncated||binary and stamped into the decision
//! record, card file_name/designated_dir escaped.
//!
//! Trust shape: the caller never chooses the designated dir. The
//! supervisor pins it in a hash-sealed policy file; an intent
//! naming any other dir is refused by name. Approval is bound to
//! (intent_hash, card_hash, policy_hash, expiry, epoch) and
//! recorded exclusively — one decision per request epoch, replay
//! refuses. Quota bounds both approvals per day and declared
//! content bytes per day, counted from the durable journal, not
//! from memory. An incomplete intent (kill mid-action) blocks new
//! approval requests until a hash-bound disposition ack is
//! recorded; it is never auto-completed or auto-deleted.

use crate::enable::{incomplete_intents, shadow_rehearse, CreateFileIntent};
use crate::{canonical_json, read_json_file, sha256_hex, utc_now_secs, write_json_file};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_APPROVALS_PER_DAY: u64 = 5;
pub const DEFAULT_MAX_CONTENT_BYTES_PER_DAY: u64 = 256 * 1024;
pub const APPROVAL_TTL_SECS: u64 = 600;
/// Council 184-4: hard ceilings no pin may exceed, whatever the
/// supervisor asks — a fat-fingered or forged pin cannot widen
/// the shadow budget beyond these.
pub const HARD_MAX_APPROVALS_PER_DAY: u64 = 50;
pub const HARD_MAX_CONTENT_BYTES_PER_DAY: u64 = 4 * 1024 * 1024;
/// Council 184-1: declared privileged entrypoints. Only the
/// supervisor may pin; only Yassin's decision surface may record
/// a decision or an incomplete disposition. Until the arrival
/// gate authenticates those surfaces, every record they write is
/// stamped auth=none_shadow_untrusted and is never consumable as
/// Yassin approval.
pub const PRIVILEGED_ENTRYPOINTS: [&str; 6] = [
    "pin_designated_dir:supervisor_only",
    "record_decision:yassin_surface_only",
    "record_incomplete_disposition:yassin_surface_only",
    "record_journal_quarantine:supervisor_only",
    "recover_duplicate_pin_seq:supervisor_only",
    "repair_journal_crashes:supervisor_only",
];
const DAY_SECS: u64 = 86_400;
const PREVIEW_MAX_CHARS: usize = 200;
/// 190-4 retention/archive rule (design, not yet a mover):
/// tombstones, pin history, and quota-relevant records (last
/// DAY_SECS) are NEVER archived away; decided/expired
/// request+decision pairs older than this may move to
/// `hand.caller-journal-archive` under their exact names, and
/// any archive scan must still consult tombstones + pin_seq +
/// quota before a name/epoch/seq is reused. Until an archive
/// mover is council-approved, nothing moves.
pub const JOURNAL_ARCHIVE_MIN_AGE_SECS: u64 = 90 * DAY_SECS;
/// 190-4 lock-hold budget: one snapshot pass over a journal of
/// this many records must stay well under the stale-lock age.
pub const JOURNAL_SNAPSHOT_BUDGET_RECORDS: usize = 300;
/// 192-4/194-3 bounded journal: hard caps with named refusal.
/// Tombstones/pin_seq are never deleted to make room. Evidence
/// records (request/decision/pin/tombstone/aside) are capped at
/// JOURNAL_MAX_RECORDS / JOURNAL_MAX_TOTAL_BYTES; audit/repair
/// records have their OWN budget (194-3), counted in every
/// snapshot, so exempt audit writes can never push the journal
/// past snapshot readability and brick status/repair at the
/// evidence cap. The transient lock file is not a record and
/// counts in neither budget. Files planted past either budget
/// (bypassing the write path) still fail closed by name in the
/// snapshot — evidence is never deleted to make room.
pub const JOURNAL_MAX_RECORDS: usize = 8192;
pub const JOURNAL_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const JOURNAL_MAX_RECORD_BYTES: u64 = 256 * 1024;
pub const JOURNAL_MAX_AUDIT_RECORDS: usize = 8192;
pub const JOURNAL_MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;
/// 196-4 reserved repair headroom INSIDE the audit budget:
/// ordinary audit writes (quarantine/pin-recovery intents) and
/// exempt stale-lock reclaim audits stop at budget-minus-
/// reserve, so legitimate audit growth can never consume the
/// space repair needs to un-brick the journal. Only repair
/// writes (repair_journal_crashes, incl. its audit restores)
/// may spend the reserve, up to the full audit budget the
/// snapshot enforces.
pub const JOURNAL_AUDIT_REPAIR_RESERVE_RECORDS: usize = 64;
pub const JOURNAL_AUDIT_REPAIR_RESERVE_BYTES: u64 = 1024 * 1024;

fn policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join("hand.caller-policy.json")
}
fn caller_journal_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("hand.caller-journal")
}

/// Council 184-4: the hash binds EVERY policy field (class, dir,
/// quotas, pinned_at, production state) — no unbound field can be
/// edited under a valid seal.
fn policy_hash(
    pinned_dir: &str,
    max_approvals: u64,
    max_bytes: u64,
    pinned_at: u64,
    pin_seq: u64,
) -> String {
    // 186-3: unkeyed hash = tamper-EVIDENCE only; the filesystem
    // ACL on data_dir is the actual boundary. pin_seq is bound so
    // A->B->A re-pin always changes the hash (consent never
    // survives a round-trip), and auth is bound in the seal.
    sha256_hex(
        canonical_json(&json!({
            "class": "shadow-caller-policy",
            "pinned_designated_dir": pinned_dir,
            "max_approvals_per_day": max_approvals,
            "max_content_bytes_per_day": max_bytes,
            "pinned_at": pinned_at,
            "pin_seq": pin_seq,
            "auth": "none_shadow_untrusted",
            "production_lease_minting": "disabled_shadow_only",
        }))
        .as_bytes(),
    )
}

/// 186-4: the enabling gate MUST start production in this fresh
/// namespace; shadow terminality/quota/approvals never carry over.
pub const PRODUCTION_JOURNAL_NAMESPACE: &str = "hand.caller-journal-production";
pub fn shadow_journal_namespace() -> &'static str {
    "hand.caller-journal"
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Safe journal-name component (incomplete hashes predate hex64).
fn is_safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn request_name(hash: &str, epoch: u64) -> String {
    if epoch == 0 {
        format!("{}.approval-request.json", hash)
    } else {
        format!("{}.e{}.approval-request.json", hash, epoch)
    }
}
fn decision_name(hash: &str, epoch: u64) -> String {
    if epoch == 0 {
        format!("{}.approval-decision.json", hash)
    } else {
        format!("{}.e{}.approval-decision.json", hash, epoch)
    }
}

/// 188-4: escape control/bidi/zero-width chars visibly in card
/// text (preview, file_name, designated_dir) — no spoofed card.
fn escape_card_text(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t'
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
                || c == '\u{200e}' || c == '\u{200f}' || c == '\u{200b}'
                || c == '\u{feff}'
            {
                format!("\\u{{{:04x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// 194-4/196-1 exact converse: a preview is PROVABLY the full
/// content only when it is not truncated, not binary, within
/// the char bound, carries no escape sequence (an escape hides
/// the byte accounting), its byte length equals content_len
/// exactly, AND sha256(preview bytes) equals content_sha256 —
/// a same-length substituted preview bound to other content
/// is a blind card, attestation derived-required. Anything
/// else is blind/partial; the old preview_chars*4 estimate let
/// a 200-char ASCII preview claim an 800-byte content in full.
fn preview_provably_full(card: &Value) -> bool {
    let preview = card["content_preview"].as_str().unwrap_or("");
    card["content_preview_truncated"] == json!(false)
        && card["content_binary"] == json!(false)
        && preview.chars().count() <= PREVIEW_MAX_CHARS
        && !preview.contains("\\u{")
        && card["content_len"].as_u64()
            .map(|n| n == preview.len() as u64).unwrap_or(false)
        && card["content_sha256"].as_str()
            == Some(sha256_hex(preview.as_bytes()).as_str())
}
/// 188-4/194-4 attestation need is DERIVED from the card, never
/// a trusted flag: truncated, binary, or not provably full.
fn card_attestation_required(card: &Value) -> bool {
    card["content_preview_truncated"] == json!(true)
        || card["content_binary"] == json!(true)
        || !preview_provably_full(card)
}

fn exact_keys(rec: &Value, keys: &[&str]) -> bool {
    match rec.as_object() {
        Some(obj) => obj.len() == keys.len()
            && obj.keys().all(|k| keys.contains(&k.as_str())),
        None => false,
    }
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parse "{hash}[.e{epoch}].approval-{request,decision}.json".
/// 190-1 canonical names only: lowercase hex64 hash, epoch>=1
/// with no leading zero (e0/e01/uppercase refuse).
fn parse_epoch_name(name: &str, kind: &str) -> Option<(String, u64)> {
    let stem = name.strip_suffix(&format!(".approval-{}.json", kind))?;
    match stem.rsplit_once(".e") {
        Some((h, e)) if is_lower_hex64(h) => {
            let e = canonical_u64(e)?;
            if e == 0 { None } else { Some((h.to_string(), e)) }
        }
        _ if is_lower_hex64(stem) => Some((stem.to_string(), 0)),
        _ => None,
    }
}

/// 188-1/190-1: quarantined aside name -> (original, ts).
/// Canonical ts and optional canonical unique suffix only.
fn quarantined_original(name: &str) -> Option<(String, u64)> {
    let (orig, rest) = name.split_once(".quarantined-")?;
    if orig.is_empty() || !orig.ends_with(".json") {
        return None;
    }
    let (ts_s, suffix) = match rest.split_once('-') {
        Some((t, suf)) => (t, Some(suf)),
        None => (rest, None),
    };
    let ts = canonical_u64(ts_s)?;
    if let Some(suf) = suffix {
        if canonical_u64(suf).map(|n| n == 0).unwrap_or(true) {
            return None;
        }
    }
    Some((orig.to_string(), ts))
}

/// 196-2 single-component journal name: no separators, no
/// traversal, no NUL — a repair rename source/destination
/// taken from a record can never escape the journal dir
/// (planted quarantined_name="../hand.caller-policy.json"
/// would otherwise rename a corrupt record over the policy).
fn is_single_component_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s != "." && s != ".."
        && !s.contains('/') && !s.contains('\\') && !s.contains('\0')
}

/// 196-2 canonical aside suffix: "-{canonical ts}" plus an
/// optional "-{canonical n>0}" unique suffix, nothing else.
fn canonical_aside_suffix(rest: &str) -> bool {
    match rest.split_once('-') {
        Some((ts, n)) => canonical_u64(ts).is_some()
            && canonical_u64(n).map(|v| v > 0).unwrap_or(false),
        None => canonical_u64(rest).is_some(),
    }
}

/// 196-2 quarantine aside is exactly the canonical tombstone
/// of its original: "{orig}.quarantined-{ts}[-{n}]".
fn canonical_quarantine_aside(orig: &str, aside: &str) -> bool {
    is_single_component_name(orig) && is_single_component_name(aside)
        && aside.strip_prefix(&format!("{}.quarantined-", orig))
            .map(canonical_aside_suffix).unwrap_or(false)
}

/// 196-2 pin aside is exactly the canonical duplicate-seq
/// aside of its original: "{orig}.duplicate-seq-aside-{ts}[-{n}]".
fn canonical_duplicate_seq_aside(orig: &str, aside: &str) -> bool {
    is_single_component_name(orig) && is_single_component_name(aside)
        && aside.strip_prefix(&format!("{}.duplicate-seq-aside-", orig))
            .map(canonical_aside_suffix).unwrap_or(false)
}

/// 196-2 stale-lock aside is exactly ".caller.lock.stale-{ts}[-{n}]".
fn canonical_stale_lock_aside(name: &str) -> bool {
    is_single_component_name(name)
        && name.strip_prefix(".caller.lock.stale-")
            .map(canonical_aside_suffix).unwrap_or(false)
}

/// 196-3 shared validated supersede trust, used identically
/// by snapshot and repair: exact keys, phase, auth, ts,
/// evidence preserved, single-component names. A record that
/// fails this supersedes NOTHING anywhere — an inconsistent
/// planted supersede cannot brick the journal unrepairably.
/// Returns (superseded_audit_name, aside_name).
fn validated_supersede(rec: &Value) -> Option<(String, Option<String>)> {
    if !exact_keys(rec, &["ts", "phase", "superseded_audit_name",
            "aside_name", "reason", "evidence_deleted", "auth"])
        || rec["phase"].as_str() != Some("journal-quarantine-repair")
        || rec["auth"].as_str() != Some("none_shadow_untrusted")
        || rec["evidence_deleted"] != json!(false)
        || rec["ts"].as_u64().is_none()
        || rec["reason"].as_str()
            .map(|r| r.is_empty() || r.len() > 128).unwrap_or(true)
    {
        return None;
    }
    let superseded = rec["superseded_audit_name"].as_str()?;
    if !is_single_component_name(superseded) {
        return None;
    }
    let aside = match &rec["aside_name"] {
        Value::Null => None,
        Value::String(s) if is_single_component_name(s) => Some(s.clone()),
        _ => return None,
    };
    Some((superseded.to_string(), aside))
}

/// 196-3 shared validated aside-audit trust (pin-recovery /
/// lock-reclaim), identical in snapshot and repair: exact
/// keys, phase, auth, ts, canonical aside for its original.
/// Returns the audited aside name.
fn validated_aside_audit(rec: &Value) -> Option<String> {
    if rec["auth"].as_str() != Some("none_shadow_untrusted")
        || rec["ts"].as_u64().is_none()
    {
        return None;
    }
    match rec["phase"].as_str() {
        Some("pin-duplicate-seq-recovery") => {
            let orig = rec["original_name"].as_str()?;
            let aside = rec["aside_name"].as_str()?;
            if exact_keys(rec, &["ts", "phase", "pin_seq",
                    "original_name", "aside_name", "kept_name",
                    "evidence_deleted", "auth"])
                && rec["pin_seq"].as_u64().is_some()
                && rec["evidence_deleted"] == json!(false)
                && rec["kept_name"].as_str()
                    .map(is_single_component_name).unwrap_or(false)
                && canonical_duplicate_seq_aside(orig, aside)
            {
                Some(aside.to_string())
            } else { None }
        }
        Some("stale-lock-reclaim") => {
            let ev = rec["evidence_file"].as_str()?;
            if exact_keys(rec, &["ts", "phase", "stale_age_secs",
                    "evidence_file", "auth"])
                && rec["stale_age_secs"].as_u64().is_some()
                && canonical_stale_lock_aside(ev)
            {
                Some(ev.to_string())
            } else { None }
        }
        _ => None,
    }
}

/// 196-2/3 shared validated quarantine-audit trust: exact
/// keys, phase, auth, ts, and the aside is the canonical
/// tombstone of the original (traversal refused by name).
fn validated_quarantine_audit(rec: &Value) -> Option<(String, String)> {
    if !exact_keys(rec, &["ts", "phase", "original_name",
            "quarantined_name", "quota_reset", "tombstone", "auth"])
        || rec["phase"].as_str() != Some("journal-quarantine")
        || rec["quota_reset"] != json!(false)
        || rec["tombstone"] != json!(true)
        || rec["auth"].as_str() != Some("none_shadow_untrusted")
        || rec["ts"].as_u64().is_none()
    {
        return None;
    }
    let orig = rec["original_name"].as_str()?;
    let aside = rec["quarantined_name"].as_str()?;
    if canonical_quarantine_aside(orig, aside) {
        Some((orig.to_string(), aside.to_string()))
    } else {
        None
    }
}

/// 190-2/4: known journal namespace classifier. Unknown .json
/// surfaces everywhere (fail closed), never silently ignored.
fn known_journal_name(name: &str) -> bool {
    if quarantined_original(name).is_some()
        || name.contains(".duplicate-seq-aside-")
        || name.contains(".fencing-lost-aside-")
        || name == ".caller.lock"
        || name.starts_with(".caller.lock.stale-")
        || name.starts_with(".caller.lock.drop-")
    {
        return true;
    }
    if parse_epoch_name(name, "request").is_some()
        || parse_epoch_name(name, "decision").is_some()
    {
        return true;
    }
    if let Some(h) = name.strip_suffix(".incomplete-disposition.json") {
        return is_safe_name(h);
    }
    if (name.starts_with("quarantine-") || name.starts_with("lock-reclaim-")
        || name.starts_with("pin-recovery-")
        || name.starts_with("journal-repair-")) && name.ends_with(".json")
    {
        return true;
    }
    if name.starts_with("pin-") && name.ends_with(".json") {
        // pin-{seq:06}-{ts}-{hash16}[-{n}].json
        let parts: Vec<&str> = name.trim_end_matches(".json").split('-').collect();
        return (parts.len() == 4 || parts.len() == 5)
            && parts[1].len() == 6 && parts[1].bytes().all(|b| b.is_ascii_digit())
            && canonical_u64(parts[2]).is_some()
            && parts[3].len() == 16
            && parts[3].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && (parts.len() == 4 || canonical_u64(parts[4]).map(|n| n > 0).unwrap_or(false));
    }
    if name.starts_with("quarantine-") || name.starts_with("lock-reclaim-")
        || name.starts_with("pin-recovery-")
    {
        return name.ends_with(".json");
    }
    false
}

/// 190-4: one validated single-pass journal snapshot.
/// Retention: see JOURNAL_ARCHIVE_MIN_AGE_SECS — tombstones,
/// pin history and last-day quota records never archive away.
struct JournalSnapshot {
    names: Vec<String>,
    tombstones: Vec<(String, u64, String)>, // (original, ts, aside)
    unknown_json: Vec<String>,
}
fn journal_snapshot(data_dir: &Path) -> Result<JournalSnapshot, String> {
    let dir = caller_journal_dir(data_dir);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(JournalSnapshot { names: vec![], tombstones: vec![], unknown_json: vec![] });
        }
        Err(e) => return Err(format!("caller_refused:journal_unreadable:{}", e.kind())),
    };
    let mut names = Vec::new();
    // 194-3 separate evidence/audit budgets, both counted here:
    // audit growth alone can never make the snapshot unreadable.
    let (mut evidence_count, mut evidence_bytes) = (0usize, 0u64);
    let (mut audit_count, mut audit_bytes) = (0usize, 0u64);
    for entry in rd {
        let entry = entry
            .map_err(|e| format!("caller_refused:journal_entry_unreadable:{}", e.kind()))?;
        // 192-4 caps enforced on every snapshot (count, total,
        // per-record size) with named refusal, before any read.
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if len > JOURNAL_MAX_RECORD_BYTES {
            return Err(format!(
                "caller_refused:journal_record_size_cap_exceeded:{}",
                entry.file_name().to_string_lossy()));
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name != ".caller.lock" {
            if is_audit_record_name(&name) {
                audit_count += 1;
                audit_bytes = audit_bytes.checked_add(len).ok_or_else(||
                    "caller_refused:journal_audit_total_size_cap_exceeded".to_string())?;
                if audit_count > JOURNAL_MAX_AUDIT_RECORDS {
                    return Err(
                        "caller_refused:journal_audit_record_count_cap_exceeded"
                            .to_string());
                }
            } else {
                evidence_count += 1;
                evidence_bytes = evidence_bytes.checked_add(len).ok_or_else(||
                    "caller_refused:journal_total_size_cap_exceeded".to_string())?;
                if evidence_count > JOURNAL_MAX_RECORDS {
                    return Err(
                        "caller_refused:journal_record_count_cap_exceeded"
                            .to_string());
                }
            }
        }
        names.push(name);
    }
    if evidence_bytes > JOURNAL_MAX_TOTAL_BYTES {
        return Err("caller_refused:journal_total_size_cap_exceeded".to_string());
    }
    if audit_bytes > JOURNAL_MAX_AUDIT_BYTES {
        return Err("caller_refused:journal_audit_total_size_cap_exceeded".to_string());
    }
    names.sort();
    let mut tombstones: Vec<(String, u64, String)> = Vec::new();
    let mut unknown_json = Vec::new();
    for name in &names {
        if name.contains(".quarantined-") {
            match quarantined_original(name) {
                Some((orig, ts)) => {
                    // 190-1 future quarantine-ts refused (wall
                    // clock + small skew), never clamped silently.
                    if ts > utc_now_secs().saturating_add(300) {
                        return Err(format!(
                            "caller_refused:quarantine_ts_future:{}", name));
                    }
                    tombstones.push((orig, ts, name.clone()));
                }
                None => return Err(format!(
                    "caller_refused:journal_corrupt:{}", name)),
            }
            continue;
        }
        if name.ends_with(".json") && !known_journal_name(name) {
            unknown_json.push(name.clone());
        }
    }
    // 192-4 indexed (non-quadratic) matching throughout.
    {
        let mut seen = std::collections::HashSet::new();
        for (orig, _, _) in &tombstones {
            if !seen.insert(orig.clone()) {
                return Err(format!(
                    "caller_refused:duplicate_tombstone:{}", orig));
            }
        }
    }
    // 192-2/194-2 repair records supersede a named orphan audit
    // (evidence gone, or planted intent refused against a valid
    // target); the audit file itself is preserved, never
    // deleted, and a superseded audit no longer validates or
    // cross-checks (a tombstone it alone audited then fails
    // closed as tombstone-without-audit, repair restores it).
    let mut superseded: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut aside_audits: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for name in &names {
        // 196-3 only VALIDATED supersede/aside records are
        // trusted, identically here and in repair — a planted
        // inconsistent supersede/aside claim counts for
        // nothing and cannot brick or legitimize anything.
        if name.starts_with("journal-repair-") && name.ends_with(".json") {
            if let Some(rec) = read_json_file(&dir.join(name)) {
                if let Some((x, aside)) = validated_supersede(&rec) {
                    superseded.insert(x);
                    if let Some(a) = aside {
                        aside_audits.insert(a);
                    }
                }
            }
        }
        if (name.starts_with("pin-recovery-")
            || name.starts_with("lock-reclaim-")) && name.ends_with(".json") {
            if let Some(rec) = read_json_file(&dir.join(name)) {
                if let Some(a) = validated_aside_audit(&rec) {
                    aside_audits.insert(a);
                }
            }
        }
    }
    // 190-1 audit-cross-checked tombstones: every tombstone has
    // a quarantine audit naming original+aside; orphan audit
    // (audit without tombstone) also fails closed by name.
    let mut audits: Vec<(String, String, String)> = Vec::new();
    for name in &names {
        if name.starts_with("quarantine-") && name.ends_with(".json")
            && !superseded.contains(name) {
            let rec = read_json_file(&dir.join(name))
                .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
            // 196-2 canonical tombstone names only; a traversal
            // or non-canonical audit is corrupt by name here and
            // superseded by repair, never completed.
            let (orig, aside) = validated_quarantine_audit(&rec)
                .ok_or_else(|| format!(
                    "caller_refused:journal_corrupt:{}", name))?;
            audits.push((name.clone(), orig, aside));
        }
    }
    let audit_set: std::collections::HashSet<(&str, &str)> = audits.iter()
        .map(|(_, o, a)| (o.as_str(), a.as_str())).collect();
    let tomb_set: std::collections::HashSet<(&str, &str)> = tombstones.iter()
        .map(|(o, _, a)| (o.as_str(), a.as_str())).collect();
    let name_set: std::collections::HashSet<&str> =
        names.iter().map(|n| n.as_str()).collect();
    for (orig, _ts, aside) in &tombstones {
        if !audit_set.contains(&(orig.as_str(), aside.as_str())) {
            return Err(format!(
                "caller_refused:tombstone_without_audit_repair_required:{}", orig));
        }
    }
    for (_audit_name, orig, aside) in &audits {
        if !tomb_set.contains(&(orig.as_str(), aside.as_str())) {
            // 192-2 audit-intent-before-rename crash: original
            // still present = named repair completes the
            // rename; neither present = orphan evidence.
            return Err(format!(
                "caller_refused:quarantine_audit_orphan_repair_required:{}", orig));
        }
    }
    for name in &names {
        // 192-2 unaudited asides fail closed by name; repair
        // writes the missing audit, evidence preserved.
        if (name.contains(".duplicate-seq-aside-")
            || name.starts_with(".caller.lock.stale-"))
            && !aside_audits.contains(name) {
            return Err(format!(
                "caller_refused:aside_without_audit_repair_required:{}", name));
        }
    }
    let _ = name_set;
    Ok(JournalSnapshot { names, tombstones, unknown_json })
}

fn tombstoned_max_epoch(
    data_dir: &Path, hash: &str, kind: &str,
) -> Result<Option<u64>, String> {
    let snap = journal_snapshot(data_dir)?;
    let mut seen: Vec<u64> = Vec::new();
    for (orig, _, _) in &snap.tombstones {
        if let Some((h, e)) = parse_epoch_name(orig, kind) {
            if h == hash {
                if seen.contains(&e) {
                    return Err(format!(
                        "caller_refused:duplicate_tombstone_epoch:{}", orig));
                }
                seen.push(e);
            }
        }
    }
    Ok(seen.into_iter().max())
}

/// 192-1 every tombstoned epoch for a hash/kind, ascending.
fn tombstoned_epochs(
    data_dir: &Path, hash: &str, kind: &str,
) -> Result<Vec<u64>, String> {
    let snap = journal_snapshot(data_dir)?;
    let mut out: Vec<u64> = Vec::new();
    for (orig, _, _) in &snap.tombstones {
        if let Some((h, e)) = parse_epoch_name(orig, kind) {
            if h == hash {
                if out.contains(&e) {
                    return Err(format!(
                        "caller_refused:duplicate_tombstone_epoch:{}", orig));
                }
                out.push(e);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// 192-1 any approved epoch (live or tombstoned request, any
/// epoch — not only max/last) is terminal. A tombstoned
/// decision is terminal by itself (its content is unreadable,
/// so approval can never be ruled out).
fn any_approved_epoch(data_dir: &Path, hash: &str) -> Result<bool, String> {
    // 194-3 one snapshot for the whole scan (the per-epoch
    // decision check must not re-snapshot: many epochs of one
    // hash at the journal cap is the adversarial distribution).
    let snap = journal_snapshot(data_dir)?;
    let tombstones: std::collections::HashSet<String> = snap.tombstones
        .iter().map(|(o, _, _)| o.clone()).collect();
    if snap.tombstones.iter().any(|(o, _, _)| {
        parse_epoch_name(o, "decision")
            .map(|(h, _)| h == hash).unwrap_or(false)
    }) {
        return Ok(true);
    }
    let mut epochs: Vec<u64> = request_epochs(data_dir, hash)?
        .into_iter().map(|(e, _)| e).collect();
    for (orig, _, _) in &snap.tombstones {
        if let Some((h, e)) = parse_epoch_name(orig, "request") {
            if h == hash && !epochs.contains(&e) { epochs.push(e); }
        }
    }
    // Decisions whose request is gone entirely (orphan) also bind.
    for name in &snap.names {
        if let Some((h, e)) = parse_epoch_name(name, "decision") {
            if h == hash && !epochs.contains(&e) { epochs.push(e); }
        }
    }
    for e in epochs {
        if let Some(d) = decision_for_tombstones(data_dir, hash, e, &tombstones)? {
            if d["approved"] == json!(true) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// 188-1/2: unique non-overwriting aside path (rename must never
/// clobber earlier evidence).
fn unique_aside_path(dir: &Path, base: &str) -> PathBuf {
    let mut candidate = dir.join(base);
    let mut n = 0u64;
    while candidate.exists() {
        n += 1;
        candidate = dir.join(format!("{}-{}", base, n));
    }
    candidate
}

/// All request epochs recorded for one intent hash, ascending.
/// Corrupt record = Err by name (184-4 fail-closed).
fn request_epochs(data_dir: &Path, hash: &str) -> Result<Vec<(u64, Value)>, String> {
    let mut out = Vec::new();
    let dir = caller_journal_dir(data_dir);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("caller_refused:journal_unreadable:{}", e.kind())),
    };
    for entry in rd {
        let entry = entry
            .map_err(|e| format!("caller_refused:journal_entry_unreadable:{}", e.kind()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        // 190-1/2: non-canonical epoch name or unknown .json
        // in this namespace fails closed by name.
        if name.ends_with(".json") && !known_journal_name(&name)
            && quarantined_original(&name).is_none()
        {
            return Err(format!("caller_refused:journal_corrupt:{}", name));
        }
        let epoch = match parse_epoch_name(&name, "request") {
            Some((h, e)) if h == hash => Some(e),
            _ => None,
        };
        if let Some(epoch) = epoch {
            let rec = read_json_file(&entry.path()).ok_or_else(|| {
                format!("caller_refused:journal_corrupt:{}", name)
            })?;
            // 188-3: filename <-> record agreement + full verify
            // on every read, not only the last epoch.
            verify_request_record(&rec).map_err(|_| {
                format!("caller_refused:journal_corrupt:{}", name)
            })?;
            if rec["intent_hash"].as_str() != Some(hash)
                || rec["epoch"].as_u64() != Some(epoch)
            {
                return Err(format!("caller_refused:journal_corrupt:{}", name));
            }
            out.push((epoch, rec));
        }
    }
    out.sort_by_key(|(e, _)| *e);
    // 190-1 duplicate epochs refuse.
    for w in out.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(format!(
                "caller_refused:duplicate_request_epoch:{}", w[0].0));
        }
    }
    Ok(out)
}

/// 186-1: a decision file that EXISTS but is corrupt fails
/// closed by name — it never reads as undecided (that would
/// resurrect an approved/rejected intent for re-request).
fn verify_decision_record(rec: &Value, hash: &str, epoch: u64) -> Result<(), String> {
    const KEYS: [&str; 12] = [
        "ts", "phase", "intent_hash", "card_hash", "policy_hash",
        "epoch", "approved", "lease_minted", "auth", "status",
        "full_view_attested", "attestation_required",
    ];
    let approved = rec["approved"].as_bool();
    let attested = rec["full_view_attested"].as_bool();
    let required = rec["attestation_required"].as_bool();
    if !exact_keys(rec, &KEYS)
        || rec["phase"].as_str() != Some("approval-decision")
        || rec["intent_hash"].as_str() != Some(hash)
        || rec["epoch"].as_u64() != Some(epoch)
        || rec["auth"].as_str() != Some("none_shadow_untrusted")
        || approved.is_none() || attested.is_none() || required.is_none()
        || !is_hex64(rec["card_hash"].as_str().unwrap_or(""))
        || !is_hex64(rec["policy_hash"].as_str().unwrap_or(""))
        || rec["ts"].as_u64().is_none()
        // 188-4: lease/status/attestation consistency on read.
        || rec["lease_minted"] != json!(false)
        || rec["status"].as_str() != Some(if approved == Some(true) {
            "approved_shadow_only_no_lease_minted"
        } else { "rejected_no_lease_minted" })
        || (required == Some(true) && attested != Some(true))
    {
        return Err("caller_refused:journal_corrupt:decision".to_string());
    }
    Ok(())
}

/// Tombstoned original names by directory scan (no snapshot):
/// decision validity must stay assessable while an orphan audit
/// is awaiting repair (194-2), and per-epoch checks must not
/// re-snapshot (194-3). Snapshot integrity is enforced by the
/// callers that need it (quota/status/tombstoned_epochs).
fn tombstone_name_set(data_dir: &Path) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    if let Ok(rd) = fs::read_dir(caller_journal_dir(data_dir)) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some((orig, _)) = quarantined_original(&name) {
                out.insert(orig);
            }
        }
    }
    out
}
fn decision_for(data_dir: &Path, hash: &str, epoch: u64) -> Result<Option<Value>, String> {
    decision_for_tombstones(data_dir, hash, epoch, &tombstone_name_set(data_dir))
}
fn decision_for_tombstones(
    data_dir: &Path, hash: &str, epoch: u64,
    tombstones: &std::collections::HashSet<String>,
) -> Result<Option<Value>, String> {
    let name = decision_name(hash, epoch);
    // 188-1: quarantined decision is a terminal tombstone — it
    // never reads as undecided, so the intent cannot resurrect.
    if tombstones.contains(&name) {
        return Err(format!(
            "caller_refused:decision_quarantined_tombstone_terminal:{}", name));
    }
    let path = caller_journal_dir(data_dir).join(&name);
    if !path.exists() {
        return Ok(None);
    }
    let rec = read_json_file(&path)
        .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
    verify_decision_record(&rec, hash, epoch)
        .map_err(|_| format!("caller_refused:journal_corrupt:{}", name))?;
    // 190-2 decision cross-checked vs its request on every
    // read: card/policy/attestation/ts must agree. A decision
    // whose request is quarantined stays readable only as
    // terminal evidence (190-1 approved-never-resurrects check);
    // a decision with no request and no tombstone is orphan.
    let req_name = request_name(hash, epoch);
    let req_path = caller_journal_dir(data_dir).join(&req_name);
    if req_path.exists() {
        let req = read_json_file(&req_path)
            .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", req_name))?;
        verify_request_record(&req)
            .map_err(|_| format!("caller_refused:journal_corrupt:{}", req_name))?;
        let derived_required = card_attestation_required(&req["card"]);
        let dts = rec["ts"].as_u64().unwrap_or(0);
        if rec["card_hash"] != req["card_hash"]
            || rec["policy_hash"] != req["policy_hash"]
            || rec["attestation_required"].as_bool() != Some(derived_required)
            || dts < req["ts"].as_u64().unwrap_or(0)
            || dts > req["expires_at"].as_u64().unwrap_or(0)
        {
            return Err(format!("caller_refused:journal_corrupt:{}", name));
        }
    } else if !tombstones.contains(&req_name) {
        return Err(format!("caller_refused:orphan_decision:{}", name));
    }
    Ok(Some(rec))
}

/// 186-1: request-record fields verified against the journaled
/// card (card_hash recomputed; every bound field must match).
fn verify_request_record(rec: &Value) -> Result<(), String> {
    let card = &rec["card"];
    let bad = || "caller_refused:journal_corrupt:request_card_mismatch".to_string();
    const REC_KEYS: [&str; 12] = [
        "ts", "phase", "intent_hash", "card_hash", "file_name",
        "content_len", "policy_hash", "epoch", "expires_at",
        "shadow", "auth", "card",
    ];
    const CARD_KEYS: [&str; 19] = [
        "class", "action_ar", "file_name", "designated_dir",
        "content_len", "content_sha256", "content_preview",
        "content_preview_truncated", "content_binary",
        "requires_full_view_attestation",
        "quota_approvals_remaining_after", "quota_bytes_remaining_after",
        "quota_remaining_trust",
        "policy_hash", "epoch", "intent_hash", "expires_at",
        "shadow_only", "note_ar",
    ];
    // 188-4/194-4: attestation need is DERIVED, never a flag.
    let derived_required = card_attestation_required(card);
    // 190-2 flags verified vs content_len/preview; preview is
    // exactly its escaped form; exact Arabic strings.
    let preview = card["content_preview"].as_str().unwrap_or("");
    let preview_chars = preview.chars().count();
    let content_len = card["content_len"].as_u64().unwrap_or(0);
    let truncated = card["content_preview_truncated"].as_bool();
    let binary = card["content_binary"].as_bool();
    let flags_ok = truncated.is_some() && binary.is_some()
        && card["content_preview"].is_string()
        && escape_card_text(preview) == preview
        && preview_chars <= 8 * PREVIEW_MAX_CHARS
        && (truncated != Some(true)
            || (content_len > PREVIEW_MAX_CHARS as u64
                && preview_chars >= PREVIEW_MAX_CHARS))
        && (binary != Some(true) || truncated == Some(true) || preview.contains('\u{fffd}'))
        // 194-4 exact converse: not-truncated + not-binary must
        // be byte-exact full preview, or attestation is
        // derived-required (checked against the flag below).
        // A blind card claiming no attestation is corrupt.
        && (preview_provably_full(card) || derived_required)
        // 194-4 quota-remaining is labelled an at-request
        // estimate on the card itself; decision recomputes it.
        && card["quota_remaining_trust"].as_str()
            == Some("estimate_at_request_recomputed_at_decision")
        && card["action_ar"].as_str() == Some("إنشاء ملف جديد فقط")
        && card["note_ar"].as_str() == Some(
            "موافقة ظلية فقط: لن يُسك أي تصريح ولن يُنشأ أي ملف حتى بوابة مجلس جديدة")
        // 192-1 quota-remaining is policy-bound: it can never
        // exceed the hard ceilings (tighter policy check at
        // decision time, where the policy is loaded).
        && card["quota_approvals_remaining_after"].as_u64()
            .map(|n| n < HARD_MAX_APPROVALS_PER_DAY).unwrap_or(false)
        && card["quota_bytes_remaining_after"].as_u64()
            .map(|n| n <= HARD_MAX_CONTENT_BYTES_PER_DAY).unwrap_or(false);
    if !flags_ok
        || !exact_keys(rec, &REC_KEYS)
        || !exact_keys(card, &CARD_KEYS)
        || rec["phase"].as_str() != Some("approval-request")
        || card["class"].as_str() != Some("approval-card")
        || rec["card_hash"].as_str()
            != Some(sha256_hex(canonical_json(card).as_bytes()).as_str())
        || rec["intent_hash"] != card["intent_hash"]
        || !is_hex64(rec["intent_hash"].as_str().unwrap_or(""))
        || rec["policy_hash"] != card["policy_hash"]
        || !is_hex64(rec["policy_hash"].as_str().unwrap_or(""))
        || rec["epoch"] != card["epoch"]
        || rec["expires_at"] != card["expires_at"]
        // 188-3: ts is bound to expiry (edited ts resets nothing).
        || rec["ts"].as_u64().and_then(|ts| ts.checked_add(APPROVAL_TTL_SECS))
            != rec["expires_at"].as_u64()
        || rec["content_len"] != card["content_len"]
        || rec["content_len"].as_u64().is_none()
        // 188-4: card file_name is the escaped form of the raw
        // record name; designated_dir carries no unescaped spoof.
        || card["file_name"].as_str()
            != rec["file_name"].as_str().map(escape_card_text).as_deref()
        || card["designated_dir"].as_str()
            .map(|d| escape_card_text(d) != d).unwrap_or(true)
        || !is_hex64(card["content_sha256"].as_str().unwrap_or(""))
        || card["requires_full_view_attestation"].as_bool() != Some(derived_required)
        || rec["shadow"] != json!(true)
        || rec["auth"].as_str() != Some("none_shadow_untrusted")
        || card["shadow_only"] != json!(true)
    {
        return Err(bad());
    }
    Ok(())
}

/// 186-3: scan append-only pin history; corrupt pin record or
/// duplicate/non-monotonic sequence refuses by name.
fn verify_pin_record(rec: &Value, name: Option<&str>) -> Result<(), String> {
    const KEYS: [&str; 9] = [
        "class", "pinned_designated_dir", "max_approvals_per_day",
        "max_content_bytes_per_day", "pinned_at", "pin_seq",
        "policy_hash", "production_lease_minting", "auth",
    ];
    let (pinned, max_a, max_b, pinned_at, seq) = (
        rec["pinned_designated_dir"].as_str(),
        rec["max_approvals_per_day"].as_u64(),
        rec["max_content_bytes_per_day"].as_u64(),
        rec["pinned_at"].as_u64(),
        rec["pin_seq"].as_u64(),
    );
    if !exact_keys(rec, &KEYS)
        || rec["class"].as_str() != Some("shadow-caller-policy")
        || rec["production_lease_minting"].as_str() != Some("disabled_shadow_only")
        || rec["auth"].as_str() != Some("none_shadow_untrusted")
        || pinned.is_none() || max_a.is_none() || max_b.is_none()
        || pinned_at.is_none() || seq.is_none() || seq == Some(0)
        || max_a == Some(0) || max_b == Some(0)
        || max_a.unwrap_or(0) > HARD_MAX_APPROVALS_PER_DAY
        || max_b.unwrap_or(0) > HARD_MAX_CONTENT_BYTES_PER_DAY
        || rec["policy_hash"].as_str() != Some(policy_hash(
            pinned.unwrap_or(""), max_a.unwrap_or(0), max_b.unwrap_or(0),
            pinned_at.unwrap_or(0), seq.unwrap_or(0)).as_str())
    {
        return Err("caller_refused:journal_corrupt:pin".to_string());
    }
    // 188-3: filename <-> record agreement (seq, ts, hash prefix).
    if let Some(name) = name {
        let hash = rec["policy_hash"].as_str().unwrap_or("");
        let base = format!("pin-{:06}-{}-{}", seq.unwrap_or(0),
            pinned_at.unwrap_or(0), &hash[..16.min(hash.len())]);
        let ok = name == format!("{}.json", base)
            || name.strip_prefix(&format!("{}-", base))
                .and_then(|r| r.strip_suffix(".json"))
                .map(|n| n.parse::<u64>().is_ok()).unwrap_or(false);
        if !ok {
            return Err("caller_refused:journal_corrupt:pin".to_string());
        }
    }
    Ok(())
}

fn pin_history(data_dir: &Path) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(caller_journal_dir(data_dir)) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("caller_refused:journal_unreadable:{}", e.kind())),
    };
    for entry in rd {
        let entry = entry
            .map_err(|e| format!("caller_refused:journal_entry_unreadable:{}", e.kind()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".json") && !known_journal_name(&name)
            && quarantined_original(&name).is_none()
        {
            return Err(format!("caller_refused:journal_corrupt:{}", name));
        }
        // 188-1: quarantined pin stays a tombstone in history —
        // its seq is never reused and load cannot roll back past it.
        if let Some((orig, _ts)) = quarantined_original(&name) {
            if orig.starts_with("pin-") && orig.ends_with(".json") {
                let seq = orig.strip_prefix("pin-")
                    .and_then(|r| r.split('-').next())
                    .and_then(|n| n.parse::<u64>().ok())
                    .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
                out.push(json!({"pin_seq": seq, "quarantined_tombstone": true}));
            }
            continue;
        }
        if name.starts_with("pin-") && !name.starts_with("pin-recovery-")
            && name.ends_with(".json") {
            let rec = read_json_file(&entry.path())
                .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
            verify_pin_record(&rec, Some(&name))
                .map_err(|_| format!("caller_refused:journal_corrupt:{}", name))?;
            out.push(rec);
        }
    }
    out.sort_by_key(|r| r["pin_seq"].as_u64().unwrap_or(0));
    for w in out.windows(2) {
        if w[0]["pin_seq"].as_u64() >= w[1]["pin_seq"].as_u64() {
            // 190-3 duplicate seq has a named recovery that
            // preserves evidence (recover_duplicate_pin_seq).
            return Err(format!(
                "caller_refused:duplicate_pin_seq_recovery_required:{}",
                w[0]["pin_seq"].as_u64().unwrap_or(0)));
        }
    }
    Ok(out)
}

/// Supervisor-side pin (PRIVILEGED, see PRIVILEGED_ENTRYPOINTS):
/// the ONLY way a designated dir becomes usable. Validates the
/// dir exists and is not a symlink/reparse point, canonicalizes
/// it, enforces hard quota ceilings, seals the policy with a
/// hash binding every field, and appends the pin to the
/// append-only pin history journal (184-4: re-pinning is never
/// silent — every pin, including replacements, leaves a record).
pub fn pin_designated_dir(
    data_dir: &Path,
    designated_dir: &Path,
    max_approvals_per_day: u64,
    max_content_bytes_per_day: u64,
) -> Result<Value, String> {
    if max_approvals_per_day == 0 || max_content_bytes_per_day == 0 {
        return Err("caller_refused:quota_must_be_positive".to_string());
    }
    if max_approvals_per_day > HARD_MAX_APPROVALS_PER_DAY
        || max_content_bytes_per_day > HARD_MAX_CONTENT_BYTES_PER_DAY
    {
        return Err("caller_refused:quota_above_hard_ceiling".to_string());
    }
    let md = fs::symlink_metadata(designated_dir)
        .map_err(|_| "caller_refused:pinned_dir_missing".to_string())?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err("caller_refused:pinned_dir_not_real_dir".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("caller_refused:pinned_dir_reparse".to_string());
        }
    }
    let canonical = fs::canonicalize(designated_dir)
        .map_err(|e| format!("caller_refused:pinned_dir_canonicalize:{}", e))?;
    let pinned = canonical.to_string_lossy().to_string();
    // 186-2: pin takes the journal lock (no re-pin race against a
    // decision recheck); 186-3: monotonic sequence from history.
    let lock = JournalLock::acquire(data_dir)?;
    let history = pin_history(data_dir)?;
    let pin_seq = history
        .last()
        .and_then(|r| r["pin_seq"].as_u64())
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| "caller_refused:pin_sequence_overflow".to_string())?;
    let pinned_at = utc_now_secs();
    let hash = policy_hash(
        &pinned,
        max_approvals_per_day,
        max_content_bytes_per_day,
        pinned_at,
        pin_seq,
    );
    let policy = json!({
        "class": "shadow-caller-policy",
        "pinned_designated_dir": pinned,
        "max_approvals_per_day": max_approvals_per_day,
        "max_content_bytes_per_day": max_content_bytes_per_day,
        "pinned_at": pinned_at,
        "pin_seq": pin_seq,
        "policy_hash": hash,
        "production_lease_minting": "disabled_shadow_only",
        "auth": "none_shadow_untrusted",
    });
    fs::create_dir_all(data_dir).map_err(|e| format!("caller_policy_unavailable:{}", e))?;
    // Append-only pin history FIRST: a pin that cannot be
    // journaled does not take effect.
    let mut journaled = false;
    for n in 0..100u64 {
        let name = if n == 0 {
            format!("pin-{:06}-{}-{}.json", pin_seq, pinned_at, &hash[..16])
        } else {
            format!("pin-{:06}-{}-{}-{}.json", pin_seq, pinned_at, &hash[..16], n)
        };
        match write_exclusive_record(data_dir, &lock, &name, &policy) {
            Ok(_) => {
                journaled = true;
                break;
            }
            Err(e) if e.contains("AlreadyExists") => continue,
            Err(e) => return Err(e),
        }
    }
    if !journaled {
        return Err("caller_refused:pin_history_unavailable".to_string());
    }
    verify_fencing(&lock)?;
    write_json_file(&policy_path(data_dir), &policy).map_err(|e| format!(
        "caller_refused:pin_journaled_policy_write_failed_repin_recovers:{}", e))?;
    Ok(policy)
}

/// Load + verify the sealed policy (184-4 revalidation): class,
/// production state, quota positivity + hard ceilings, hash over
/// every field, and the pinned dir still a real non-symlink dir.
/// Missing or tampered policy fails closed: no pin, no caller.
pub fn load_policy(data_dir: &Path) -> Result<Value, String> {
    let policy = read_json_file(&policy_path(data_dir))
        .ok_or_else(|| "caller_refused:no_pinned_policy".to_string())?;
    // 186-3: unknown fields rejected outright (exact key set).
    const POLICY_KEYS: [&str; 9] = [
        "class", "pinned_designated_dir", "max_approvals_per_day",
        "max_content_bytes_per_day", "pinned_at", "pin_seq",
        "policy_hash", "production_lease_minting", "auth",
    ];
    match policy.as_object() {
        Some(obj) if obj.len() == POLICY_KEYS.len()
            && obj.keys().all(|k| POLICY_KEYS.contains(&k.as_str())) => {}
        _ => return Err("caller_refused:policy_unknown_or_missing_fields".to_string()),
    }
    if policy["class"].as_str() != Some("shadow-caller-policy")
        || policy["production_lease_minting"].as_str() != Some("disabled_shadow_only")
        || policy["auth"].as_str() != Some("none_shadow_untrusted")
    {
        return Err("caller_refused:policy_malformed".to_string());
    }
    let pinned = policy["pinned_designated_dir"]
        .as_str()
        .ok_or_else(|| "caller_refused:policy_malformed".to_string())?;
    let max_approvals = policy["max_approvals_per_day"]
        .as_u64()
        .ok_or_else(|| "caller_refused:policy_malformed".to_string())?;
    let max_bytes = policy["max_content_bytes_per_day"]
        .as_u64()
        .ok_or_else(|| "caller_refused:policy_malformed".to_string())?;
    let pinned_at = policy["pinned_at"]
        .as_u64()
        .ok_or_else(|| "caller_refused:policy_malformed".to_string())?;
    if max_approvals == 0
        || max_bytes == 0
        || max_approvals > HARD_MAX_APPROVALS_PER_DAY
        || max_bytes > HARD_MAX_CONTENT_BYTES_PER_DAY
    {
        return Err("caller_refused:policy_quota_out_of_bounds".to_string());
    }
    let pin_seq = policy["pin_seq"]
        .as_u64()
        .ok_or_else(|| "caller_refused:policy_malformed".to_string())?;
    if policy["policy_hash"].as_str()
        != Some(policy_hash(pinned, max_approvals, max_bytes, pinned_at, pin_seq).as_str())
    {
        return Err("caller_refused:policy_hash_mismatch_tampered".to_string());
    }
    // 186-3 anti-rollback: live policy must BE the latest
    // pin-history record; an older sealed policy restored over a
    // newer pin refuses by name.
    let history = pin_history(data_dir)?;
    match history.last() {
        Some(latest)
            if latest["pin_seq"].as_u64() == Some(pin_seq)
                && latest["policy_hash"] == policy["policy_hash"] => {}
        _ => return Err("caller_refused:policy_not_latest_pin_rollback".to_string()),
    }
    let md = fs::symlink_metadata(pinned)
        .map_err(|_| "caller_refused:pinned_dir_no_longer_exists".to_string())?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err("caller_refused:pinned_dir_no_longer_real_dir".to_string());
    }
    Ok(policy)
}

/// 194-1 holder-bound: the write capability IS the caller's own
/// JournalLock token (moved with the lock across threads), never
/// a process-global registry lookup — a paused holder whose
/// lock was reclaimed by another holder in the SAME process
/// refuses by name instead of committing under the successor.
fn write_exclusive_record(
    data_dir: &Path, lock: &JournalLock, name: &str, value: &Value,
) -> Result<PathBuf, String> {
    write_exclusive_record_inner(data_dir, Some(lock), name, value, None, false)
}

/// 196-4 repair writes may spend the reserved audit headroom;
/// ordinary writes may not (see JOURNAL_AUDIT_REPAIR_RESERVE_*).
fn write_exclusive_record_repair(
    data_dir: &Path, lock: &JournalLock, name: &str, value: &Value,
) -> Result<PathBuf, String> {
    write_exclusive_record_inner(data_dir, Some(lock), name, value, None, true)
}

/// 192-3: the ONLY fencing exemption, by name — the stale-lock
/// reclaim audit and the future-mtime clear audit are written
/// before/without a held lock (that is their whole point).
/// Every other journal write refuses with no lock held.
fn write_exclusive_record_exempt(
    data_dir: &Path, name: &str, value: &Value, exempt_prefix: &str,
) -> Result<PathBuf, String> {
    if !name.starts_with(exempt_prefix)
        || !matches!(exempt_prefix, "lock-reclaim-" | "journal-repair-") {
        return Err("caller_refused:fencing_exemption_not_named".to_string());
    }
    // 196-4 exempt reclaim writes cannot consume the repair
    // reserve either; only repair itself spends it.
    write_exclusive_record_inner(data_dir, None, name, value, Some(exempt_prefix), false)
}

/// 196-4 exempt repair write (future-mtime lock clear inside
/// repair_journal_crashes): fencing-exempt by name AND may
/// spend the reserved audit headroom.
fn write_exclusive_record_exempt_repair(
    data_dir: &Path, name: &str, value: &Value, exempt_prefix: &str,
) -> Result<PathBuf, String> {
    if !name.starts_with(exempt_prefix)
        || !matches!(exempt_prefix, "lock-reclaim-" | "journal-repair-") {
        return Err("caller_refused:fencing_exemption_not_named".to_string());
    }
    write_exclusive_record_inner(data_dir, None, name, value, Some(exempt_prefix), true)
}

/// 194-3 budget class: audit/repair records vs evidence.
/// Tombstones and asides are evidence even when their original
/// name was an audit record.
fn is_audit_record_name(name: &str) -> bool {
    if quarantined_original(name).is_some()
        || name.contains(".duplicate-seq-aside-")
        || name.contains(".fencing-lost-aside-")
        || name.starts_with(".caller.lock")
    {
        return false;
    }
    (name.starts_with("quarantine-") || name.starts_with("lock-reclaim-")
        || name.starts_with("pin-recovery-")
        || name.starts_with("journal-repair-")) && name.ends_with(".json")
}

fn write_exclusive_record_inner(
    data_dir: &Path, lock: Option<&JournalLock>, name: &str,
    value: &Value, exempt: Option<&str>, spend_repair_reserve: bool,
) -> Result<PathBuf, String> {
    // 196-2 every journal write name is single-component.
    if !is_single_component_name(name) {
        return Err(format!(
            "caller_refused:journal_write_name_not_single_component:{}", name));
    }
    // 190-3/192-3/194-1 fencing verified against the caller's
    // OWN token before write; no token = refusal, never
    // fail-open (reclaim/repair audit exempt by name above).
    match (lock, exempt) {
        (Some(l), _) => {
            if l.path != caller_journal_dir(data_dir).join(".caller.lock") {
                return Err("caller_refused:journal_lock_wrong_journal".to_string());
            }
            verify_fencing(l)?;
        }
        (None, Some(_)) => {}
        (None, None) => {
            return Err("caller_refused:journal_lock_not_held".to_string());
        }
    }
    let dir = caller_journal_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("caller_journal_unavailable:{}", e))?;
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    let bytes = format!("{}\n", text);
    // 192-4 per-record size cap, named refusal.
    if bytes.len() as u64 > JOURNAL_MAX_RECORD_BYTES {
        return Err(format!(
            "caller_refused:journal_record_size_cap_exceeded:{}", name));
    }
    // 192-4/194-3 separate budgets: evidence writes stop at the
    // evidence cap, audit/repair writes at their own budget, so
    // repair at the evidence cap works and audit growth can
    // never push the journal past snapshot readability.
    // Tombstones/pin_seq are never deleted to make room.
    {
        let audit = is_audit_record_name(name);
        let (mut count, mut total) = (0usize, 0u64);
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let ename = entry.file_name().to_string_lossy().to_string();
                if ename != ".caller.lock" && is_audit_record_name(&ename) == audit {
                    count += 1;
                    total = total.saturating_add(
                        entry.metadata().map(|m| m.len()).unwrap_or(0));
                }
            }
        }
        let (max_count, max_bytes, count_err, bytes_err) = if audit {
            // 196-4 ordinary/exempt audit writes stop at the
            // reserve boundary; repair writes use the full
            // budget. Refusal names the reserve when that is
            // what stopped the write.
            if spend_repair_reserve {
                (JOURNAL_MAX_AUDIT_RECORDS, JOURNAL_MAX_AUDIT_BYTES,
                 "caller_refused:journal_audit_record_count_cap_exceeded",
                 "caller_refused:journal_audit_total_size_cap_exceeded")
            } else {
                (JOURNAL_MAX_AUDIT_RECORDS
                    - JOURNAL_AUDIT_REPAIR_RESERVE_RECORDS,
                 JOURNAL_MAX_AUDIT_BYTES
                    - JOURNAL_AUDIT_REPAIR_RESERVE_BYTES,
                 "caller_refused:journal_audit_repair_reserve_preserved",
                 "caller_refused:journal_audit_repair_reserve_preserved")
            }
        } else {
            (JOURNAL_MAX_RECORDS, JOURNAL_MAX_TOTAL_BYTES,
             "caller_refused:journal_record_count_cap_exceeded",
             "caller_refused:journal_total_size_cap_exceeded")
        };
        if count >= max_count {
            return Err(count_err.to_string());
        }
        if total.saturating_add(bytes.len() as u64) > max_bytes {
            return Err(bytes_err.to_string());
        }
    }
    let path = dir.join(name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("caller_journal_refused:{}:{:?}", name, e.kind()))?;
    f.write_all(bytes.as_bytes())
        .map_err(|e| format!("caller_journal_write_failed:{}", e))?;
    f.sync_all()
        .map_err(|e| format!("caller_journal_sync_failed:{}", e))?;
    drop(f);
    #[cfg(test)]
    fencing_test_hook();
    // 192-3/194-1 compare-at-write against the caller's own
    // token: a holder paused past a reclaim (same process or
    // not) cannot commit — if the lock file no longer carries
    // THIS token, the just-written record is moved aside as
    // evidence (never deleted, never live) and the write
    // refuses, so no duplicate pin_seq/quota commit lands.
    // Named residual TOCTOU: a reclaim landing after this
    // post-check linearizes after a commit made while held;
    // the rename-aside itself can race a successor's reader,
    // which then sees the aside name, never a live duplicate.
    if let Some(l) = lock {
        if let Err(e) = verify_fencing(l) {
            let aside = unique_aside_path(&dir,
                &format!("{}.fencing-lost-aside-{}", name, utc_now_secs()));
            let _ = fs::rename(&path, &aside);
            return Err(e);
        }
    }
    Ok(path)
}

#[cfg(test)]
thread_local! {
    static FENCING_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn fencing_test_hook() {
    FENCING_TEST_HOOK.with(|h| {
        if let Some(f) = h.borrow_mut().take() { f(); }
    });
}

/// Serializes quota check + journal write (184-4): an exclusive
/// lock file in the journal dir; a second concurrent request
/// refuses by name instead of racing the quota.
struct JournalLock {
    path: PathBuf,
    token: String,
}
/// 186-2: a lock older than this is stale (holder crashed);
/// reclaim is audited, never silent. Fresh lock = busy refusal.
const STALE_LOCK_SECS: u64 = 120;
fn unique_token() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!("{}-{}-{}", std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0),
        COUNTER.fetch_add(1, Ordering::SeqCst))
}
fn parse_lock_token(content: &str) -> Option<String> {
    // Exact format: pid={n} acquired_at={n} token={token}\n
    let line = content.strip_suffix('\n')?;
    if line.contains('\n') { return None; }
    let mut parts = line.split(' ');
    let pid = parts.next()?.strip_prefix("pid=")?;
    let acq = parts.next()?.strip_prefix("acquired_at=")?;
    let token = parts.next()?.strip_prefix("token=")?;
    if parts.next().is_some() || pid.parse::<u32>().is_err()
        || canonical_u64(acq).is_none() || token.is_empty()
    {
        return None;
    }
    Some(token.to_string())
}
/// 194-1 fencing is bound to the caller's own token: the lock
/// file must still carry exactly THIS holder's token. No
/// process-global registry — another holder in the same process
/// holding a successor lock does not validate this holder.
fn verify_fencing(lock: &JournalLock) -> Result<(), String> {
    let current = fs::read_to_string(&lock.path).unwrap_or_default();
    if !lock.token.is_empty()
        && parse_lock_token(&current).as_deref() == Some(lock.token.as_str())
    {
        Ok(())
    } else {
        Err("caller_refused:journal_lock_fencing_lost".to_string())
    }
}
impl JournalLock {
    fn acquire(data_dir: &Path) -> Result<Self, String> {
        let dir = caller_journal_dir(data_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("caller_journal_unavailable:{}", e))?;
        let path = dir.join(".caller.lock");
        for _ in 0..2 {
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    // 188-2: ownership token written into the lock;
                    // drop/reclaim act only on token/identity match.
                    let token = unique_token();
                    writeln!(f, "pid={} acquired_at={} token={}",
                        std::process::id(), utc_now_secs(), token)
                        .map_err(|e| format!("caller_journal_unavailable:{}", e.kind()))?;
                    f.sync_all()
                        .map_err(|e| format!("caller_journal_unavailable:{}", e.kind()))?;
                    return Ok(JournalLock { path, token });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // 190-3 future-mtime lock handled by name,
                    // never stolen and never silently busy-forever
                    // without a named reason in status.
                    let modified = fs::metadata(&path)
                        .and_then(|m| m.modified()).ok();
                    if let Some(t) = modified {
                        if t.duration_since(std::time::SystemTime::now())
                            .map(|d| d.as_secs() > 300).unwrap_or(false)
                        {
                            return Err(
                                "caller_refused:journal_lock_future_mtime".to_string());
                        }
                    }
                    let age = modified
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d.as_secs()).unwrap_or(0);
                    if age < STALE_LOCK_SECS {
                        return Err("caller_refused:journal_busy_serialized".to_string());
                    }
                    // Identity-checked reclaim: capture content,
                    // re-verify before rename, verify the aside
                    // IS the captured lock; a fresh successor
                    // lock is restored, never stolen.
                    let captured = fs::read_to_string(&path).unwrap_or_default();
                    if fs::read_to_string(&path).unwrap_or_default() != captured {
                        return Err("caller_refused:journal_busy_serialized".to_string());
                    }
                    let aside = unique_aside_path(&dir,
                        &format!(".caller.lock.stale-{}", utc_now_secs()));
                    // 192-2 audit-intent BEFORE rename (exempt by
                    // name, 192-3): a crash after this leaves a
                    // named intent repair can account for, never
                    // an unaudited aside.
                    let mut audited = false;
                    for n in 0..100u64 {
                        let name = format!("lock-reclaim-{}-{}.json",
                            utc_now_secs(), n);
                        match write_exclusive_record_exempt(data_dir, &name, &json!({
                            "ts": utc_now_secs(),
                            "phase": "stale-lock-reclaim",
                            "stale_age_secs": age,
                            "evidence_file": aside.file_name()
                                .map(|n| n.to_string_lossy().to_string()),
                            "auth": "none_shadow_untrusted",
                        }), "lock-reclaim-") {
                            Ok(_) => { audited = true; break; }
                            Err(e) if e.contains("AlreadyExists") => continue,
                            Err(e) => return Err(format!(
                                "caller_refused:lock_reclaim_audit_failed:{}", e)),
                        }
                    }
                    if !audited {
                        return Err(
                            "caller_refused:lock_reclaim_audit_failed".to_string());
                    }
                    fs::rename(&path, &aside).map_err(|_| {
                        "caller_refused:journal_busy_serialized".to_string()
                    })?;
                    let aside_content =
                        fs::read_to_string(&aside).unwrap_or_default();
                    let aside_age = fs::metadata(&aside)
                        .and_then(|m| m.modified()).ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d.as_secs()).unwrap_or(0);
                    // 190-3 empty/malformed identity cannot match:
                    // reclaim stands only if the aside is still
                    // the captured stale lock (content + age);
                    // a fresh successor is restored, never stolen.
                    if aside_content != captured || aside_age < STALE_LOCK_SECS {
                        if !path.exists() {
                            let _ = fs::rename(&aside, &path);
                        }
                        return Err("caller_refused:journal_busy_serialized".to_string());
                    }
                    let _ = parse_lock_token(&captured); // malformed stale: age is the identity
                }
                Err(e) => {
                    return Err(format!("caller_journal_unavailable:{}", e.kind()));
                }
            }
        }
        Err("caller_refused:journal_busy_serialized".to_string())
    }
}
impl Drop for JournalLock {
    fn drop(&mut self) {
        // 188-2/190-3/194-1 remove only OUR lock, without the
        // read-then-remove TOCTOU (a paused holder resuming
        // after reclaim must not delete the successor's lock):
        // rename the lock file aside first, verify the aside
        // carries our token, delete only then; a successor's
        // lock is restored. Named residual: if a third holder
        // creates a lock between the rename-aside and the
        // restore, the successor's lock stays aside as evidence
        // and holder-bound fencing refuses the successor's
        // writes (its token no longer matches the lock file) —
        // no duplicate commit, but that successor must re-acquire.
        let dir = match self.path.parent() {
            Some(d) => d.to_path_buf(),
            None => return,
        };
        let aside = unique_aside_path(&dir,
            &format!(".caller.lock.drop-{}", unique_token()));
        if fs::rename(&self.path, &aside).is_err() {
            return;
        }
        let content = fs::read_to_string(&aside).unwrap_or_default();
        if !self.token.is_empty()
            && parse_lock_token(&content).as_deref() == Some(self.token.as_str())
        {
            let _ = fs::remove_file(&aside);
        } else if !self.path.exists() {
            let _ = fs::rename(&aside, &self.path);
        }
    }
}

/// Quota usage from the durable journal (184-4): a corrupt or
/// unreadable request record fails CLOSED by name — it never
/// silently drops out of the count (that would reset quota).
/// checked_add throughout; overflow refuses.
pub fn quota_usage_checked(data_dir: &Path, now: u64) -> Result<Value, String> {
    quota_usage_checked_mode(data_dir, now, 0)
}
/// 194-4 usage as of a past instant for decision-time quota
/// recomputation. mode 1 = strictly before `now` (ts < now),
/// mode 2 = up to and including `now` (ts <= now); both use the
/// same last-day window and validators as the live count. The
/// interval between them absorbs same-second ordering ambiguity.
fn quota_usage_checked_mode(
    data_dir: &Path, now: u64, mode: u8,
) -> Result<Value, String> {
    // 190-2/4 one snapshot pass: tombstone/audit integrity and
    // unknown .json fail closed before counting.
    let snap = journal_snapshot(data_dir)?;
    if let Some(u) = snap.unknown_json.first() {
        return Err(format!("caller_refused:journal_corrupt:{}", u));
    }
    let (mut requests, mut bytes) = (0u64, 0u64);
    let rd = match fs::read_dir(caller_journal_dir(data_dir)) {
        Ok(rd) => Some(rd),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("caller_refused:journal_unreadable:{}", e.kind())),
    };
    if let Some(rd) = rd {
        for entry in rd {
            let entry = entry.map_err(|e| {
                format!("caller_refused:journal_entry_unreadable:{}", e.kind())
            })?;
            let name = entry.file_name().to_string_lossy().to_string();
            // 188-1: quarantined corrupt request counts
            // conservatively (1 + hard byte ceiling) but only
            // inside the quota day — it ages out, never bricks
            // forever and never resets quota early.
            if let Some((orig, qts)) = quarantined_original(&name) {
                // 190-1 future qts vs injected now counts
                // conservatively (age clamped to 0), never ages
                // out early; wall-clock future refused in snapshot.
                let in_window = match mode {
                    1 => qts < now && now - qts < DAY_SECS,
                    2 => qts <= now && now - qts < DAY_SECS,
                    _ => qts >= now || now - qts < DAY_SECS,
                };
                if orig.ends_with(".approval-request.json") && in_window {
                    requests = requests.checked_add(1)
                        .ok_or_else(|| "caller_refused:quota_overflow".to_string())?;
                    bytes = bytes.checked_add(HARD_MAX_CONTENT_BYTES_PER_DAY)
                        .ok_or_else(|| "caller_refused:quota_overflow".to_string())?;
                }
                continue;
            }
            if !name.ends_with(".approval-request.json") {
                continue;
            }
            let rec = read_json_file(&entry.path())
                .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
            // 188-3: quota verifies every request against its
            // journaled card (ts/content_len bound) + filename.
            verify_request_record(&rec)
                .map_err(|_| format!("caller_refused:journal_corrupt:{}", name))?;
            let (fhash, fepoch) = parse_epoch_name(&name, "request")
                .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
            if rec["intent_hash"].as_str() != Some(fhash.as_str())
                || rec["epoch"].as_u64() != Some(fepoch)
            {
                return Err(format!("caller_refused:journal_corrupt:{}", name));
            }
            let ts = rec["ts"].as_u64().unwrap_or(0);
            let len = rec["content_len"].as_u64().unwrap_or(0);
            let in_window = match mode {
                1 => ts < now && now - ts < DAY_SECS,
                2 => ts <= now && now - ts < DAY_SECS,
                _ => now.saturating_sub(ts) < DAY_SECS,
            };
            if in_window {
                requests = requests
                    .checked_add(1)
                    .ok_or_else(|| "caller_refused:quota_overflow".to_string())?;
                bytes = bytes
                    .checked_add(len)
                    .ok_or_else(|| "caller_refused:quota_overflow".to_string())?;
            }
        }
    }
    Ok(json!({"requests_last_day": requests, "content_bytes_last_day": bytes}))
}

pub fn quota_usage(data_dir: &Path, now: u64) -> Value {
    match quota_usage_checked(data_dir, now) {
        Ok(v) => v,
        Err(e) => json!({"error": e, "fail_closed": true}),
    }
}

/// Incomplete intents with disposition state: acked ones stay
/// surfaced (never deleted) but no longer brick new requests.
fn incomplete_with_disposition(data_dir: &Path) -> Vec<Value> {
    incomplete_intents(data_dir)
        .into_iter()
        .map(|mut v| {
            let hash = v["intent_hash"].as_str().unwrap_or("").to_string();
            // 186-1: ack content-verified (phase/hash/auth/
            // disposition), existence alone never unblocks.
            let ack_path = caller_journal_dir(data_dir)
                .join(format!("{}.incomplete-disposition.json", hash));
            let (acked, ack_error) = if !is_safe_name(&hash) || !ack_path.exists() {
                (false, None)
            } else {
                match read_json_file(&ack_path) {
                    Some(r)
                        if exact_keys(&r, &["ts", "phase", "intent_hash",
                                "disposition", "auth"])
                            && r["phase"].as_str() == Some("incomplete-disposition")
                            && r["intent_hash"].as_str() == Some(hash.as_str())
                            && r["auth"].as_str() == Some("none_shadow_untrusted")
                            && r["disposition"].as_str()
                                == Some("acknowledged_by_human_no_auto_complete_no_auto_delete") =>
                    {
                        (true, None)
                    }
                    _ => (false, Some("caller_refused:journal_corrupt:disposition")),
                }
            };
            v["disposition_acked"] = json!(acked);
            if let Some(e) = ack_error {
                v["disposition_error"] = json!(e);
            }
            v
        })
        .collect()
}

fn unacked_incomplete(data_dir: &Path) -> Vec<Value> {
    incomplete_with_disposition(data_dir)
        .into_iter()
        .filter(|v| v["disposition_acked"] != json!(true))
        .collect()
}

/// Council 184-2 (PRIVILEGED): record Yassin's disposition ack
/// for one incomplete intent — hash-bound, exclusive, never
/// auto-completes or deletes the intent. After the ack, new
/// requests unblock; the incomplete record stays surfaced.
pub fn record_incomplete_disposition(
    data_dir: &Path,
    intent_hash: &str,
) -> Result<Value, String> {
    if !is_safe_name(intent_hash) {
        return Err("caller_refused:hash_not_safe_name".to_string());
    }
    let lock = JournalLock::acquire(data_dir)?;
    let known = incomplete_intents(data_dir)
        .iter()
        .any(|v| v["intent_hash"].as_str() == Some(intent_hash));
    if !known {
        return Err("caller_refused:no_such_incomplete_intent".to_string());
    }
    let record = json!({
        "ts": utc_now_secs(),
        "phase": "incomplete-disposition",
        "intent_hash": intent_hash,
        "disposition": "acknowledged_by_human_no_auto_complete_no_auto_delete",
        "auth": "none_shadow_untrusted",
    });
    write_exclusive_record(
        data_dir, &lock,
        &format!("{}.incomplete-disposition.json", intent_hash),
        &record,
    )?;
    Ok(record)
}

/// 186-2 (PRIVILEGED): quarantine one corrupt journal record —
/// renamed aside, never deleted; quota counting stays
/// conservative (see quota_usage_checked) so un-bricking the
/// caller never resets quota. Only a record that is actually
/// corrupt may be quarantined; a valid record refuses.
/// 188-1: semantic validity via the SAME validators the read
/// paths use. Valid JSON that fails its validator is corrupt
/// and quarantine-eligible; a valid record never is.
fn journal_record_semantically_valid(data_dir: &Path, name: &str, rec: &Value) -> bool {
    if let Some((hash, epoch)) = parse_epoch_name(name, "request") {
        return verify_request_record(rec).is_ok()
            && rec["intent_hash"].as_str() == Some(hash.as_str())
            && rec["epoch"].as_u64() == Some(epoch);
    }
    if let Some((hash, epoch)) = parse_epoch_name(name, "decision") {
        // 192-1/194-2 full read validator incl. cross-check vs
        // its request, assessed directly (not via decision_for,
        // whose tombstone/orphan state is exactly what repair
        // is deciding): a cross-check-tampered decision is
        // corrupt and quarantine-eligible, a valid one never is.
        if verify_decision_record(rec, &hash, epoch).is_err() {
            return false;
        }
        let req_path = caller_journal_dir(data_dir)
            .join(request_name(&hash, epoch));
        return match read_json_file(&req_path) {
            Some(req) => verify_request_record(&req).is_ok()
                && rec["card_hash"] == req["card_hash"]
                && rec["policy_hash"] == req["policy_hash"]
                && rec["attestation_required"].as_bool()
                    == Some(card_attestation_required(&req["card"]))
                && rec["ts"].as_u64().unwrap_or(0)
                    >= req["ts"].as_u64().unwrap_or(0)
                && rec["ts"].as_u64().unwrap_or(0)
                    <= req["expires_at"].as_u64().unwrap_or(0),
            None => false,
        };
    }
    if name.starts_with("pin-") && !name.starts_with("pin-recovery-")
        && name.ends_with(".json") {
        return verify_pin_record(rec, Some(name)).is_ok();
    }
    if let Some(hash) = name.strip_suffix(".incomplete-disposition.json") {
        return exact_keys(rec, &["ts", "phase", "intent_hash", "disposition", "auth"])
            && rec["phase"].as_str() == Some("incomplete-disposition")
            && rec["intent_hash"].as_str() == Some(hash)
            && rec["auth"].as_str() == Some("none_shadow_untrusted")
            && rec["disposition"].as_str()
                == Some("acknowledged_by_human_no_auto_complete_no_auto_delete");
    }
    if name.starts_with("quarantine-") || name.starts_with("lock-reclaim-")
        || name.starts_with("pin-recovery-")
        || name.starts_with("journal-repair-") {
        return rec["auth"].as_str() == Some("none_shadow_untrusted")
            && matches!(rec["phase"].as_str(),
                Some("journal-quarantine") | Some("stale-lock-reclaim")
                | Some("pin-duplicate-seq-recovery")
                | Some("journal-quarantine-repair"));
    }
    // Unknown .json in this exact namespace is semantic corrupt.
    false
}

pub fn record_journal_quarantine(data_dir: &Path, name: &str) -> Result<Value, String> {
    if name.contains('/') || name.contains('\\') || name.starts_with('.')
        || !name.ends_with(".json") || quarantined_original(name).is_some()
    {
        return Err("caller_refused:quarantine_name_not_safe".to_string());
    }
    let lock = JournalLock::acquire(data_dir)?;
    let dir = caller_journal_dir(data_dir);
    let path = dir.join(name);
    if !path.exists() {
        return Err("caller_refused:no_such_journal_record".to_string());
    }
    if let Some(rec) = read_json_file(&path) {
        if journal_record_semantically_valid(data_dir, name, &rec) {
            return Err("caller_refused:record_not_corrupt_no_quarantine".to_string());
        }
    }
    // 188-1: unique aside (never overwrites evidence); the aside
    // itself is the tombstone every read path consults.
    let aside_path = unique_aside_path(&dir,
        &format!("{}.quarantined-{}", name, utc_now_secs()));
    let aside_name = aside_path.file_name()
        .map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let record = json!({
        "ts": utc_now_secs(),
        "phase": "journal-quarantine",
        "original_name": name,
        "quarantined_name": aside_name,
        "quota_reset": false,
        "tombstone": true,
        "auth": "none_shadow_untrusted",
    });
    // 192-2 audit-intent BEFORE rename: a crash between leaves
    // an orphan audit with the original present, which
    // repair_journal_crashes completes by name — never an
    // unaudited tombstone bricking the journal.
    let mut audited = false;
    for n in 0..100u64 {
        match write_exclusive_record(data_dir, &lock,
            &format!("quarantine-{}-{}-{}.json", utc_now_secs(), n, name),
            &record)
        {
            Ok(_) => { audited = true; break; }
            Err(e) if e.contains("AlreadyExists") => continue,
            Err(e) => return Err(format!(
                "caller_refused:quarantine_audit_failed:{}", e)),
        }
    }
    if !audited {
        return Err("caller_refused:quarantine_audit_failed".to_string());
    }
    verify_fencing(&lock)?;
    fs::rename(&path, &aside_path).map_err(|e| format!(
        "caller_refused:quarantine_rename_failed_repair_required:{}", e.kind()))?;
    Ok(record)
}

/// 190-3 (PRIVILEGED): named recovery for duplicate pin_seq
/// (paused holder committed after reclaim). Evidence is never
/// deleted: duplicate records move aside under
/// `.duplicate-seq-aside-{ts}` names with an audit record; the
/// record matching the live policy (else latest pinned_at)
/// stays. After recovery pin_history is monotonic again and a
/// fresh pin takes max_seq+1.
pub fn recover_duplicate_pin_seq(data_dir: &Path) -> Result<Value, String> {
    let lock = JournalLock::acquire(data_dir)?;
    let dir = caller_journal_dir(data_dir);
    let mut pins: Vec<(u64, String, Value)> = Vec::new();
    let rd = fs::read_dir(&dir)
        .map_err(|e| format!("caller_refused:journal_unreadable:{}", e.kind()))?;
    for entry in rd {
        let entry = entry.map_err(|e| {
            format!("caller_refused:journal_entry_unreadable:{}", e.kind())
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("pin-") && !name.starts_with("pin-recovery-")
            && name.ends_with(".json") {
            let rec = read_json_file(&entry.path())
                .ok_or_else(|| format!("caller_refused:journal_corrupt:{}", name))?;
            verify_pin_record(&rec, Some(&name))
                .map_err(|_| format!("caller_refused:journal_corrupt:{}", name))?;
            pins.push((rec["pin_seq"].as_u64().unwrap_or(0), name, rec));
        }
    }
    // 192-2 quarantined pin + live duplicate seq: the tombstone
    // seq is never reused, so the live duplicate is the one
    // moved aside (evidence preserved) for a fresh pin.
    let mut quarantined_pin_seqs: std::collections::HashMap<u64, String> =
        std::collections::HashMap::new();
    if let Ok(rd2) = fs::read_dir(&dir) {
        for entry in rd2.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some((orig, _)) = quarantined_original(&name) {
                if orig.starts_with("pin-") && orig.ends_with(".json") {
                    if let Some(seq) = orig.strip_prefix("pin-")
                        .and_then(|r| r.split('-').next())
                        .and_then(|n| n.parse::<u64>().ok()) {
                        quarantined_pin_seqs.insert(seq, orig);
                    }
                }
            }
        }
    }
    pins.sort_by_key(|(seq, _, _)| *seq);
    let live_hash = read_json_file(&policy_path(data_dir))
        .and_then(|p| p["policy_hash"].as_str().map(|h| h.to_string()));
    let mut moved: Vec<Value> = Vec::new();
    let mut i = 0;
    while i < pins.len() {
        let mut j = i + 1;
        while j < pins.len() && pins[j].0 == pins[i].0 { j += 1; }
        let tombstoned_seq = quarantined_pin_seqs.contains_key(&pins[i].0);
        if j - i > 1 || tombstoned_seq {
            let group = &pins[i..j];
            let keep = if tombstoned_seq && j - i == 1 {
                usize::MAX // live duplicate of a tombstone: move it
            } else {
                group.iter().position(|(_, _, r)| {
                    live_hash.as_deref() == r["policy_hash"].as_str()
                }).unwrap_or_else(|| {
                    group.iter().enumerate()
                        .max_by_key(|(_, (_, _, r))| r["pinned_at"].as_u64().unwrap_or(0))
                        .map(|(k, _)| k).unwrap_or(0)
                })
            };
            for (k, (seq, name, _)) in group.iter().enumerate() {
                if k == keep { continue; }
                let aside = unique_aside_path(&dir,
                    &format!("{}.duplicate-seq-aside-{}", name, utc_now_secs()));
                let aside_name = aside.file_name()
                    .map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let kept_name = if keep == usize::MAX {
                    quarantined_pin_seqs.get(seq).cloned()
                        .unwrap_or_else(|| "quarantined_pin_tombstone".to_string())
                } else { group[keep].1.clone() };
                let audit = json!({
                    "ts": utc_now_secs(),
                    "phase": "pin-duplicate-seq-recovery",
                    "pin_seq": seq,
                    "original_name": name,
                    "aside_name": aside_name,
                    "kept_name": kept_name,
                    "evidence_deleted": false,
                    "auth": "none_shadow_untrusted",
                });
                // 192-2 audit-intent BEFORE rename.
                let mut audited = false;
                for n in 0..100u64 {
                    match write_exclusive_record(data_dir, &lock,
                        &format!("pin-recovery-{}-{}.json", utc_now_secs(), n),
                        &audit)
                    {
                        Ok(_) => { audited = true; break; }
                        Err(e) if e.contains("AlreadyExists") => continue,
                        Err(e) => return Err(format!(
                            "caller_refused:pin_recovery_audit_failed:{}", e)),
                    }
                }
                if !audited {
                    return Err("caller_refused:pin_recovery_audit_failed".to_string());
                }
                verify_fencing(&lock)?;
                fs::rename(dir.join(name), &aside).map_err(|e| format!(
                    "caller_refused:pin_recovery_rename_repair_required:{}",
                    e.kind()))?;
                moved.push(audit);
            }
        }
        i = j;
    }
    if moved.is_empty() {
        return Err("caller_refused:no_duplicate_pin_seq".to_string());
    }
    Ok(json!({"recovered": moved, "evidence_deleted": false}))
}

/// 192-2/194-2 (PRIVILEGED): named evidence-preserving repair
/// for every crash-interrupted effect+audit pair. Nothing is
/// deleted. Completion revalidates the target with the read
/// validators: a semantically valid record is never quarantined
/// or moved by repair (planted intent superseded by name,
/// evidence preserved), a valid record found in an unaudited
/// tombstone is restored, pin-recovery completes only against
/// an actual duplicate/tombstoned seq and never moves the kept
/// record, and orphan supersede requires an actual orphan.
/// Idempotent: a healthy journal repairs nothing.
/// 194-2 supersede/refusal record: evidence preserved, the
/// superseded audit file itself is never deleted.
fn write_repair_aside(
    data_dir: &Path, lock: &JournalLock, audit_name: &str,
    reason: &str, aside_name: Option<&str>,
) -> Result<(), String> {
    for n in 0..100u64 {
        match write_exclusive_record_repair(data_dir, lock,
            &format!("journal-repair-{}-{}.json", utc_now_secs(), n),
            &json!({
                "ts": utc_now_secs(),
                "phase": "journal-quarantine-repair",
                "superseded_audit_name": audit_name,
                "aside_name": aside_name,
                "reason": reason,
                "evidence_deleted": false,
                "auth": "none_shadow_untrusted",
            })) {
            Ok(_) => return Ok(()),
            Err(e) if e.contains("AlreadyExists") => continue,
            Err(e) => return Err(e),
        }
    }
    Err("caller_refused:journal_repair_write_failed".to_string())
}

pub fn repair_journal_crashes(data_dir: &Path) -> Result<Value, String> {
    let dir = caller_journal_dir(data_dir);
    let mut steps: Vec<Value> = Vec::new();
    // Future-mtime lock clear path, before acquiring: identity
    // (content + future mtime) re-verified before the rename.
    let lock_path = dir.join(".caller.lock");
    let future = fs::metadata(&lock_path).and_then(|m| m.modified()).ok()
        .map(|t| t.duration_since(std::time::SystemTime::now())
            .map(|d| d.as_secs() > 300).unwrap_or(false))
        .unwrap_or(false);
    if future {
        let captured = fs::read_to_string(&lock_path).unwrap_or_default();
        if fs::read_to_string(&lock_path).unwrap_or_default() != captured {
            return Err("caller_refused:journal_busy_serialized".to_string());
        }
        let aside = unique_aside_path(&dir,
            &format!(".caller.lock.stale-{}", utc_now_secs()));
        let aside_name = aside.file_name()
            .map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        fs::rename(&lock_path, &aside).map_err(|_| {
            "caller_refused:journal_busy_serialized".to_string()
        })?;
        if fs::read_to_string(&aside).unwrap_or_default() != captured {
            if !lock_path.exists() {
                let _ = fs::rename(&aside, &lock_path);
            }
            return Err("caller_refused:journal_busy_serialized".to_string());
        }
        let mut audited = false;
        for n in 0..100u64 {
            match write_exclusive_record_exempt_repair(data_dir,
                &format!("lock-reclaim-{}-{}.json", utc_now_secs(), n),
                &json!({
                    "ts": utc_now_secs(),
                    "phase": "stale-lock-reclaim",
                    "stale_age_secs": 0,
                    "evidence_file": aside_name,
                    "auth": "none_shadow_untrusted",
                }), "lock-reclaim-") {
                Ok(_) => { audited = true; break; }
                Err(e) if e.contains("AlreadyExists") => continue,
                Err(e) => return Err(format!(
                    "caller_refused:lock_reclaim_audit_failed:{}", e)),
            }
        }
        if !audited {
            return Err("caller_refused:lock_reclaim_audit_failed".to_string());
        }
        steps.push(json!({"repair": "future_mtime_lock_cleared",
                          "aside_name": aside_name}));
    }
    let lock = JournalLock::acquire(data_dir)?;
    let names: Vec<String> = match fs::read_dir(&dir) {
        Ok(rd) => rd.flatten()
            .map(|e| e.file_name().to_string_lossy().to_string()).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!(
            "caller_refused:journal_unreadable:{}", e.kind())),
    };
    let name_set: std::collections::HashSet<&str> =
        names.iter().map(|n| n.as_str()).collect();
    let read = |n: &str| read_json_file(&dir.join(n));
    // 196-3 identical validated supersede trust as snapshot.
    let mut superseded: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for n in &names {
        if n.starts_with("journal-repair-") && n.ends_with(".json") {
            if let Some((x, _aside)) = read(n).as_ref()
                .and_then(validated_supersede) {
                superseded.insert(x);
            }
        }
    }
    let write_repair = |data_dir: &Path, audit_name: &str, reason: &str|
        -> Result<(), String> {
        write_repair_aside(data_dir, &lock, audit_name, reason, None)
    };
    // Pin-seq landscape for 194-2 duplicate revalidation.
    let pin_seq_of = |name: &str| -> Option<u64> {
        name.strip_prefix("pin-")
            .and_then(|r| r.split('-').next())
            .and_then(|x| x.parse::<u64>().ok())
    };
    let mut live_pin_seqs: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::new();
    let mut tombstoned_pin_seqs: std::collections::HashSet<u64> =
        std::collections::HashSet::new();
    for n in &names {
        if let Some((orig, _)) = quarantined_original(n) {
            if orig.starts_with("pin-") {
                if let Some(seq) = pin_seq_of(&orig) {
                    tombstoned_pin_seqs.insert(seq);
                }
            }
        } else if n.starts_with("pin-") && !n.starts_with("pin-recovery-")
            && n.ends_with(".json") {
            if let Some(seq) = pin_seq_of(n) {
                *live_pin_seqs.entry(seq).or_insert(0) += 1;
            }
        }
    }
    let duplicate_seq = |seq: u64| -> bool {
        live_pin_seqs.get(&seq).copied().unwrap_or(0) > 1
            || tombstoned_pin_seqs.contains(&seq)
    };
    // 194-2 the kept record of a duplicate group (live-policy
    // match, else latest pinned_at — same rule as
    // recover_duplicate_pin_seq) is never the one repair moves.
    let live_policy_hash = read_json_file(&policy_path(data_dir))
        .and_then(|pol| pol["policy_hash"].as_str().map(|h| h.to_string()));
    let mut kept_pin_names: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    {
        let mut by_seq: std::collections::HashMap<u64, Vec<(String, Value)>> =
            std::collections::HashMap::new();
        for n in &names {
            if n.starts_with("pin-") && !n.starts_with("pin-recovery-")
                && n.ends_with(".json") {
                if let (Some(seq), Some(rec)) = (pin_seq_of(n), read(n)) {
                    by_seq.entry(seq).or_default().push((n.clone(), rec));
                }
            }
        }
        for (_seq, group) in by_seq {
            if group.len() > 1 {
                let keep = group.iter().position(|(_, r)| {
                    live_policy_hash.as_deref() == r["policy_hash"].as_str()
                }).unwrap_or_else(|| group.iter().enumerate()
                    .max_by_key(|(_, (_, r))| r["pinned_at"].as_u64().unwrap_or(0))
                    .map(|(k, _)| k).unwrap_or(0));
                kept_pin_names.insert(group[keep].0.clone());
            }
        }
    }
    // Quarantine audits by (name, original, aside, well-formed
    // under the same validator the snapshot uses).
    let mut q_audits: Vec<(String, String, String, bool)> = Vec::new();
    for n in &names {
        if n.starts_with("quarantine-") && n.ends_with(".json") {
            if let Some(r) = read(n) {
                // 196-2/3 same validated rule as snapshot,
                // canonical tombstone names included.
                let well_formed = validated_quarantine_audit(&r).is_some();
                q_audits.push((n.clone(),
                    r["original_name"].as_str().unwrap_or("").to_string(),
                    r["quarantined_name"].as_str().unwrap_or("").to_string(),
                    well_formed));
            }
        }
    }
    // 194-2/196-3 tombstoned content is revalidated REGARDLESS
    // of audit presence: a legit quarantine only ever moves
    // corrupt records, so a semantically VALID record in a
    // tombstone is a planted rename — restore it and supersede
    // its audit by name, even a planted tombstone+audit pair
    // (it must not permanently quarantine a valid pin/decision).
    // Corrupt tombstone without (live) audit -> write the audit.
    for n in &names {
        if let Some((orig, qts)) = quarantined_original(n) {
            let live_audits: Vec<String> = q_audits.iter()
                .filter(|(an, o, a, _)| {
                    !superseded.contains(an) && *o == orig && a == n
                })
                .map(|(an, _, _, _)| an.clone()).collect();
            if is_single_component_name(&orig)
                && canonical_quarantine_aside(&orig, n)
                && !name_set.contains(orig.as_str())
                && read(n).map(|rec| journal_record_semantically_valid(
                    data_dir, &orig, &rec)).unwrap_or(false)
            {
                verify_fencing(&lock)?;
                fs::rename(dir.join(n), dir.join(&orig))
                    .map_err(|e| format!(
                        "caller_refused:journal_repair_rename:{}",
                        e.kind()))?;
                for an in &live_audits {
                    write_repair(data_dir, an,
                        "tombstone_of_valid_record_restored")?;
                    superseded.insert(an.clone());
                }
                steps.push(json!({
                    "repair": "tombstone_of_valid_record_restored",
                    "original_name": orig, "aside_name": n}));
                continue;
            }
            if live_audits.is_empty() {
                let record = json!({
                    "ts": qts, "phase": "journal-quarantine",
                    "original_name": orig, "quarantined_name": n,
                    "quota_reset": false, "tombstone": true,
                    "auth": "none_shadow_untrusted",
                });
                let mut done = false;
                for k in 0..100u64 {
                    match write_exclusive_record_repair(data_dir, &lock,
                        &format!("quarantine-{}-{}-{}.json", qts, k, orig),
                        &record) {
                        Ok(_) => { done = true; break; }
                        Err(e) if e.contains("AlreadyExists") => continue,
                        Err(e) => return Err(e),
                    }
                }
                if !done {
                    return Err("caller_refused:journal_repair_write_failed".to_string());
                }
                steps.push(json!({"repair": "tombstone_audit_restored",
                                  "original_name": orig, "aside_name": n}));
            }
        }
    }
    // Orphan quarantine audit: complete intent or supersede.
    // 194-2 completion revalidates the target with the read
    // validators: a semantically valid target is NEVER
    // quarantined by repair (planted unauthenticated intent);
    // the audit is superseded by name, evidence preserved.
    // Supersede requires an actual orphan (aside absent).
    for (audit_name, orig, aside, well_formed) in &q_audits {
        if name_set.contains(aside.as_str()) || superseded.contains(audit_name) {
            continue;
        }
        if name_set.contains(orig.as_str()) {
            // 196-2 traversal/non-canonical names are refused
            // by name (superseded) before any read or rename —
            // orig/aside from a record never escape the journal.
            let canonical = *well_formed
                && canonical_quarantine_aside(orig, aside);
            let target_valid = canonical && read(orig)
                .map(|rec| journal_record_semantically_valid(
                    data_dir, orig, &rec))
                .unwrap_or(false);
            if target_valid || !canonical {
                let reason = if target_valid {
                    "planted_intent_target_semantically_valid"
                } else { "noncanonical_or_malformed_quarantine_audit" };
                write_repair(data_dir, audit_name, reason)?;
                steps.push(json!({
                    "repair": "quarantine_intent_refused",
                    "reason": reason,
                    "original_name": orig, "audit_name": audit_name}));
                continue;
            }
            verify_fencing(&lock)?;
            fs::rename(dir.join(orig), dir.join(aside)).map_err(|e| format!(
                "caller_refused:journal_repair_rename:{}", e.kind()))?;
            steps.push(json!({"repair": "quarantine_intent_completed",
                              "original_name": orig, "aside_name": aside}));
        } else {
            write_repair(data_dir, audit_name, "orphan_audit_evidence_absent")?;
            steps.push(json!({"repair": "orphan_audit_superseded",
                              "audit_name": audit_name}));
        }
    }
    // Unaudited asides + dangling intents (duplicate-seq,
    // stale-lock).
    // 196-3 identical validated aside trust as snapshot, plus
    // aside -> auditing record names (for superseding a planted
    // pair when the aside content revalidates as valid).
    let mut aside_audited: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut aside_audit_names: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for n in &names {
        if superseded.contains(n) {
            continue;
        }
        if n.starts_with("journal-repair-") && n.ends_with(".json") {
            if let Some((_x, Some(a))) = read(n).as_ref()
                .and_then(validated_supersede) {
                aside_audited.insert(a.clone());
                aside_audit_names.entry(a).or_default().push(n.clone());
            }
        }
        if (n.starts_with("pin-recovery-")
            || n.starts_with("lock-reclaim-")) && n.ends_with(".json") {
            if let Some(a) = read(n).as_ref()
                .and_then(validated_aside_audit) {
                aside_audited.insert(a.clone());
                aside_audit_names.entry(a).or_default().push(n.clone());
            }
        }
    }
    // 196-3 duplicate-seq aside content revalidated regardless
    // of audit presence: a valid pin aside whose seq duplicates
    // nothing live/tombstoned and whose original is absent is a
    // planted move — restore it, supersede its audit by name.
    // A legit recovery aside always duplicates the kept seq.
    let mut restored_asides: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for n in &names {
        if n.contains(".duplicate-seq-aside-") {
            let orig = n.split(".duplicate-seq-aside-").next()
                .unwrap_or("").to_string();
            let seq = pin_seq_of(&orig).unwrap_or(0);
            if canonical_duplicate_seq_aside(&orig, n)
                && !name_set.contains(orig.as_str())
                && seq > 0 && !duplicate_seq(seq)
                && read(n).map(|rec| verify_pin_record(&rec, Some(&orig)).is_ok())
                    .unwrap_or(false)
            {
                verify_fencing(&lock)?;
                fs::rename(dir.join(n), dir.join(&orig))
                    .map_err(|e| format!(
                        "caller_refused:journal_repair_rename:{}",
                        e.kind()))?;
                if let Some(audits) = aside_audit_names.get(n) {
                    for an in audits {
                        if an.starts_with("pin-recovery-") {
                            write_repair(data_dir, an,
                                "duplicate_seq_aside_of_valid_pin_restored")?;
                            superseded.insert(an.clone());
                        }
                    }
                }
                restored_asides.insert(n.clone());
                steps.push(json!({
                    "repair": "duplicate_seq_aside_of_valid_pin_restored",
                    "original_name": orig, "aside_name": n}));
            }
        }
    }
    for n in &names {
        if n.contains(".duplicate-seq-aside-") && !aside_audited.contains(n)
            && !restored_asides.contains(n) {
            let orig = n.split(".duplicate-seq-aside-").next()
                .unwrap_or("").to_string();
            let seq = orig.strip_prefix("pin-")
                .and_then(|r| r.split('-').next())
                .and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            // 196-2 non-canonical aside name: refusal recorded
            // by name, never a pin-recovery audit that validated
            // trust would reject (that would brick the snapshot).
            if !canonical_duplicate_seq_aside(&orig, n) {
                write_repair_aside(data_dir, &lock, n,
                    "noncanonical_duplicate_seq_aside", Some(n))?;
                steps.push(json!({
                    "repair": "duplicate_seq_aside_refused_noncanonical",
                    "aside_name": n}));
                continue;
            }
            // 194-2 a planted aside next to a sole live pin is
            // not legitimized as a recovery: refusal recorded by
            // name (snapshot counts it as accounted), pin intact.
            if name_set.contains(orig.as_str()) && !duplicate_seq(seq) {
                write_repair_aside(data_dir, &lock, n,
                    "duplicate_seq_aside_no_duplicate", Some(n))?;
                steps.push(json!({
                    "repair": "duplicate_seq_aside_refused_no_duplicate",
                    "aside_name": n}));
                continue;
            }
            let audit = json!({
                "ts": utc_now_secs(),
                "phase": "pin-duplicate-seq-recovery",
                "pin_seq": seq, "original_name": orig,
                "aside_name": n, "kept_name": "unknown_crash_repair",
                "evidence_deleted": false,
                "auth": "none_shadow_untrusted",
            });
            let mut done = false;
            for k in 0..100u64 {
                match write_exclusive_record_repair(data_dir, &lock,
                    &format!("pin-recovery-{}-{}.json", utc_now_secs(), k),
                    &audit) {
                    Ok(_) => { done = true; break; }
                    Err(e) if e.contains("AlreadyExists") => continue,
                    Err(e) => return Err(e),
                }
            }
            if !done {
                return Err("caller_refused:journal_repair_write_failed".to_string());
            }
            steps.push(json!({"repair": "duplicate_seq_aside_audited",
                              "aside_name": n}));
        }
        if n.starts_with(".caller.lock.stale-") && !aside_audited.contains(n) {
            // 196-2 non-canonical stale aside: refusal by name.
            if !canonical_stale_lock_aside(n) {
                write_repair_aside(data_dir, &lock, n,
                    "noncanonical_stale_lock_aside", Some(n))?;
                steps.push(json!({
                    "repair": "stale_lock_aside_refused_noncanonical",
                    "aside_name": n}));
                continue;
            }
            let audit = json!({
                "ts": utc_now_secs(), "phase": "stale-lock-reclaim",
                "stale_age_secs": 0, "evidence_file": n,
                "auth": "none_shadow_untrusted",
            });
            let mut done = false;
            for k in 0..100u64 {
                match write_exclusive_record_repair(data_dir, &lock,
                    &format!("lock-reclaim-{}-{}.json", utc_now_secs(), k),
                    &audit) {
                    Ok(_) => { done = true; break; }
                    Err(e) if e.contains("AlreadyExists") => continue,
                    Err(e) => return Err(e),
                }
            }
            if !done {
                return Err("caller_refused:journal_repair_write_failed".to_string());
            }
            steps.push(json!({"repair": "stale_lock_aside_audited",
                              "aside_name": n}));
        }
    }
    for n in &names {
        if superseded.contains(n) {
            continue;
        }
        if n.starts_with("pin-recovery-") && n.ends_with(".json") {
            if let Some(r) = read(n) {
                let (orig, aside) = (
                    r["original_name"].as_str().unwrap_or(""),
                    r["aside_name"].as_str().unwrap_or(""));
                if !aside.is_empty() && !name_set.contains(aside) {
                    if name_set.contains(orig) {
                        // 194-2/196-2 complete only a VALIDATED
                        // record with canonical aside names, and
                        // only against an actual duplicate/
                        // tombstoned seq; a planted intent against
                        // the sole valid pin (or a traversal aside)
                        // is superseded by name, pin never moved.
                        let seq = pin_seq_of(orig).unwrap_or(0);
                        let validated = validated_aside_audit(&r)
                            .as_deref() == Some(aside)
                            && canonical_duplicate_seq_aside(orig, aside);
                        if !validated || !duplicate_seq(seq)
                            || kept_pin_names.contains(orig) {
                            write_repair(data_dir, n,
                                if validated {
                                    "planted_pin_recovery_no_duplicate_or_kept"
                                } else {
                                    "noncanonical_or_malformed_pin_recovery"
                                })?;
                            steps.push(json!({
                                "repair": "pin_recovery_intent_refused",
                                "original_name": orig,
                                "audit_name": n}));
                            continue;
                        }
                        verify_fencing(&lock)?;
                        fs::rename(dir.join(orig), dir.join(aside))
                            .map_err(|e| format!(
                                "caller_refused:journal_repair_rename:{}",
                                e.kind()))?;
                        steps.push(json!({
                            "repair": "pin_recovery_intent_completed",
                            "original_name": orig, "aside_name": aside}));
                    } else {
                        write_repair(data_dir, n,
                            "pin_recovery_evidence_absent")?;
                        steps.push(json!({
                            "repair": "pin_recovery_audit_superseded",
                            "audit_name": n}));
                    }
                }
            }
        }
        if n.starts_with("lock-reclaim-") && n.ends_with(".json") {
            if let Some(r) = read(n) {
                let ev = r["evidence_file"].as_str().unwrap_or("");
                // Actual orphan only: evidence absent. (The lock
                // file present is repair's own held lock.)
                if !ev.is_empty() && !name_set.contains(ev) {
                    write_repair(data_dir, n,
                        "lock_reclaim_evidence_absent")?;
                    steps.push(json!({
                        "repair": "lock_reclaim_audit_superseded",
                        "audit_name": n}));
                }
            }
        }
    }
    Ok(json!({"repaired": steps, "evidence_deleted": false}))
}

/// Request Yassin's approval for one intent, shadow-only.
/// Order: sealed policy -> intent dir == pinned dir -> no
/// unacked incomplete intent -> re-request epoch rules (184-2)
/// -> quota headroom (serialized, fail-closed) -> shadow
/// rehearsal (validates, touches nothing) -> exclusive approval
/// request record + non-blind card (184-3: bounded content
/// preview, quota remaining, policy_hash). Nothing is created
/// at the target, no lease exists.
pub fn request_approval(data_dir: &Path, intent: &CreateFileIntent) -> Result<Value, String> {
    request_approval_inner(data_dir, intent, utc_now_secs())
}

/// Council 184-1: time injection is test-only surface.
#[cfg(test)]
pub fn request_approval_at(
    data_dir: &Path,
    intent: &CreateFileIntent,
    now: u64,
) -> Result<Value, String> {
    request_approval_inner(data_dir, intent, now)
}

fn request_approval_inner(
    data_dir: &Path,
    intent: &CreateFileIntent,
    now: u64,
) -> Result<Value, String> {
    let lock = JournalLock::acquire(data_dir)?;
    let policy = load_policy(data_dir)?;
    let pinned = policy["pinned_designated_dir"].as_str().unwrap_or("");
    let intent_dir = fs::canonicalize(&intent.designated_dir)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| intent.designated_dir.to_string_lossy().to_string());
    if intent_dir != pinned {
        return Err("caller_refused:intent_dir_not_pinned".to_string());
    }
    let incomplete = unacked_incomplete(data_dir);
    if !incomplete.is_empty() {
        return Err(format!(
            "caller_refused:incomplete_intent_pending:{}",
            incomplete[0]["intent_hash"].as_str().unwrap_or("unknown")
        ));
    }
    // Shadow rehearsal first for the intent hash (epoch rules
    // key on it); validates, touches nothing.
    let shadow = shadow_rehearse(data_dir, intent)?;
    let hash = shadow.intent_hash().to_string();
    // 184-2 epoch rules + 192-1 exhaustive: ANY approved epoch
    // (live or tombstoned, not only max/last) is terminal; a
    // tombstoned decision is terminal by itself.
    if !tombstoned_epochs(data_dir, &hash, "decision")?.is_empty() {
        return Err(
            "caller_refused:decision_quarantined_tombstone_terminal".to_string());
    }
    if any_approved_epoch(data_dir, &hash)? {
        return Err("caller_refused:already_approved_shadow_terminal".to_string());
    }
    let epochs = request_epochs(data_dir, &hash)?;
    let tomb_epochs = tombstoned_epochs(data_dir, &hash, "request")?;
    let max_epoch = epochs.last().map(|(e, _)| *e)
        .into_iter().chain(tomb_epochs.iter().copied()).max();
    let mut epoch = 0u64;
    if let Some(max_e) = max_epoch {
        epoch = max_e.checked_add(1)
            .ok_or_else(|| "caller_refused:epoch_overflow".to_string())?;
        // Duplicate still-pending only when the newest epoch is
        // a live undecided unexpired request.
        if let Some((last_epoch, last_req)) = epochs.last() {
            if *last_epoch == max_e
                && decision_for(data_dir, &hash, *last_epoch)?.is_none() {
                let expires = last_req["expires_at"].as_u64().unwrap_or(0);
                if now <= expires {
                    return Err(format!(
                        "caller_refused:duplicate_pending_expires_at:{}",
                        expires
                    ));
                }
            }
        }
    }
    let usage = quota_usage_checked(data_dir, now)?;
    let used_reqs = usage["requests_last_day"].as_u64().unwrap_or(0);
    let used_bytes = usage["content_bytes_last_day"].as_u64().unwrap_or(0);
    let max_reqs = policy["max_approvals_per_day"].as_u64().unwrap_or(0);
    let max_bytes = policy["max_content_bytes_per_day"].as_u64().unwrap_or(0);
    if used_reqs >= max_reqs {
        return Err("caller_refused:quota_approvals_per_day_exceeded".to_string());
    }
    let new_bytes = used_bytes
        .checked_add(intent.content.len() as u64)
        .ok_or_else(|| "caller_refused:quota_overflow".to_string())?;
    if new_bytes > max_bytes {
        return Err("caller_refused:quota_content_bytes_per_day_exceeded".to_string());
    }
    // 184-3 non-blind card: bounded preview of the exact content,
    // quota remaining after this request, policy_hash bound so a
    // re-pin cannot inherit this consent.
    // 186-4 honest preview: control/bidi chars escaped visibly
    // (no spoofed card text); truncated or binary content needs
    // full-view attestation at decision time.
    let is_binary = std::str::from_utf8(&intent.content).is_err();
    let preview_full = String::from_utf8_lossy(&intent.content);
    let truncated = preview_full.chars().count() > PREVIEW_MAX_CHARS;
    let preview: String = escape_card_text(
        &preview_full.chars().take(PREVIEW_MAX_CHARS).collect::<String>());
    // 194-4 attestation exactly when the preview is not provably
    // the full content byte-for-byte (truncated, binary, escape
    // sequences, or length mismatch) — same derivation as read.
    let requires_attestation = truncated || is_binary
        || preview.contains("\\u{")
        || preview.len() != intent.content.len()
        || sha256_hex(preview.as_bytes()) != intent.content_sha256();
    let card = json!({
        "class": "approval-card",
        "action_ar": "إنشاء ملف جديد فقط",
        "file_name": escape_card_text(&intent.file_name),
        "designated_dir": escape_card_text(pinned),
        "content_len": intent.content.len(),
        "content_sha256": intent.content_sha256(),
        "content_preview": preview,
        "content_preview_truncated": truncated,
        "content_binary": is_binary,
        "requires_full_view_attestation": requires_attestation,
        "quota_approvals_remaining_after": max_reqs - used_reqs - 1,
        "quota_bytes_remaining_after": max_bytes - new_bytes,
        "quota_remaining_trust": "estimate_at_request_recomputed_at_decision",
        "policy_hash": policy["policy_hash"],
        "epoch": epoch,
        "intent_hash": hash,
        "expires_at": now.checked_add(APPROVAL_TTL_SECS)
            .ok_or_else(|| "caller_refused:ts_overflow".to_string())?,
        "shadow_only": true,
        "note_ar": "موافقة ظلية فقط: لن يُسك أي تصريح ولن يُنشأ أي ملف حتى بوابة مجلس جديدة",
    });
    let card_hash = sha256_hex(canonical_json(&card).as_bytes());
    let record = json!({
        "ts": now,
        "phase": "approval-request",
        "intent_hash": hash,
        "card_hash": card_hash,
        "file_name": intent.file_name,
        "content_len": intent.content.len(),
        "policy_hash": policy["policy_hash"],
        "epoch": epoch,
        "expires_at": now.checked_add(APPROVAL_TTL_SECS)
            .ok_or_else(|| "caller_refused:ts_overflow".to_string())?,
        "shadow": true,
        "auth": "none_shadow_untrusted",
        "card": card,
    });
    write_exclusive_record(data_dir, &lock, &request_name(&hash, epoch), &record)?;
    Ok(json!({"card": card, "card_hash": card_hash, "intent_hash": hash, "epoch": epoch}))
}

/// Record Yassin's decision on a pending card (PRIVILEGED).
/// Bound to (intent_hash, card_hash, policy_hash, epoch),
/// expiry-checked, one decision per epoch (exclusive record;
/// replay refuses). 184-3 decision-time rechecks: same pin still
/// sealed, no unacked incomplete intent, target still absent —
/// consent never survives a changed world. Even an approval
/// mints NOTHING in shadow mode.
pub fn record_decision(
    data_dir: &Path,
    intent_hash: &str,
    card_hash: &str,
    approved: bool,
) -> Result<Value, String> {
    record_decision_inner(data_dir, intent_hash, card_hash, approved, utc_now_secs(), false)
}

/// 186-4 (PRIVILEGED): decision with full-view attestation —
/// required when the card preview was truncated or binary.
pub fn record_decision_attested(
    data_dir: &Path,
    intent_hash: &str,
    card_hash: &str,
    approved: bool,
    full_view_attested: bool,
) -> Result<Value, String> {
    record_decision_inner(
        data_dir, intent_hash, card_hash, approved, utc_now_secs(), full_view_attested,
    )
}

/// Council 184-1: time injection is test-only surface.
#[cfg(test)]
pub fn record_decision_at(
    data_dir: &Path,
    intent_hash: &str,
    card_hash: &str,
    approved: bool,
    now: u64,
) -> Result<Value, String> {
    record_decision_inner(data_dir, intent_hash, card_hash, approved, now, true)
}

fn record_decision_inner(
    data_dir: &Path,
    intent_hash: &str,
    card_hash: &str,
    approved: bool,
    now: u64,
    full_view_attested: bool,
) -> Result<Value, String> {
    // Council 184 (Outsider): hashes join paths — validate hex64
    // before any join, traversal refuses by name.
    for h in [intent_hash, card_hash] {
        if !is_hex64(h) {
            return Err("caller_refused:hash_not_hex64".to_string());
        }
    }
    let lock = JournalLock::acquire(data_dir)?;
    // 188-1/192-1: tombstoned decision, or ANY approved epoch,
    // can never be decided again.
    if tombstoned_max_epoch(data_dir, intent_hash, "decision")?.is_some() {
        return Err(
            "caller_refused:decision_quarantined_tombstone_terminal".to_string());
    }
    if any_approved_epoch(data_dir, intent_hash)? {
        return Err("caller_refused:already_approved_shadow_terminal".to_string());
    }
    let epochs = request_epochs(data_dir, intent_hash)?;
    if let Some(tomb) = tombstoned_max_epoch(data_dir, intent_hash, "request")? {
        if epochs.last().map(|(e, _)| *e < tomb).unwrap_or(true) {
            return Err(
                "caller_refused:request_quarantined_tombstone_terminal".to_string());
        }
    }
    let (epoch, req) = epochs
        .last()
        .ok_or_else(|| "caller_refused:no_pending_approval_request".to_string())?;
    let epoch = *epoch;
    verify_request_record(req)?;
    if req["card_hash"].as_str() != Some(card_hash) {
        return Err("caller_refused:card_hash_mismatch".to_string());
    }
    // 188-4/194-4: derived from the card, never the flag.
    let attestation_required = card_attestation_required(&req["card"]);
    if attestation_required && !full_view_attested {
        return Err("caller_refused:full_view_attestation_required".to_string());
    }
    // 186-1: existing decision (even corrupt) refuses by name.
    if decision_for(data_dir, intent_hash, epoch)?.is_some() {
        return Err("caller_refused:already_decided".to_string());
    }
    if now > req["expires_at"].as_u64().unwrap_or(0) {
        return Err("caller_refused:approval_expired".to_string());
    }
    // 184-3 rechecks against the world as it is NOW.
    let policy = load_policy(data_dir)?;
    if req["policy_hash"].as_str() != policy["policy_hash"].as_str() {
        return Err("caller_refused:policy_changed_since_request_repin".to_string());
    }
    // 192-1 quota-remaining bound to THIS policy (card_hash
    // alone cannot launder an inflated remaining count).
    let card = &req["card"];
    if card["quota_approvals_remaining_after"].as_u64()
            .map(|n| n >= policy["max_approvals_per_day"].as_u64().unwrap_or(0))
            .unwrap_or(true)
        || card["quota_bytes_remaining_after"].as_u64()
            .and_then(|n| n.checked_add(req["content_len"].as_u64().unwrap_or(0)))
            .map(|n| n > policy["max_content_bytes_per_day"].as_u64().unwrap_or(0))
            .unwrap_or(true)
    {
        return Err(
            "caller_refused:journal_corrupt:card_quota_remaining_not_policy_bound"
                .to_string());
    }
    // 194-4 quota-remaining recomputed against actual usage as
    // of the request instant (labelled estimate on the card):
    // the claimed remaining must lie in the exact interval
    // [max-used_incl, max-used_before-1] (same-second ordering
    // is the only ambiguity); inflated claims refuse by name.
    {
        let req_ts = req["ts"].as_u64().unwrap_or(0);
        let before = quota_usage_checked_mode(data_dir, req_ts, 1)?;
        let incl = quota_usage_checked_mode(data_dir, req_ts, 2)?;
        let max_reqs = policy["max_approvals_per_day"].as_u64().unwrap_or(0);
        let max_bytes = policy["max_content_bytes_per_day"].as_u64().unwrap_or(0);
        let content_len = req["content_len"].as_u64().unwrap_or(0);
        let (b_reqs, b_bytes) = (before["requests_last_day"].as_u64().unwrap_or(0),
            before["content_bytes_last_day"].as_u64().unwrap_or(0));
        let (i_reqs, i_bytes) = (incl["requests_last_day"].as_u64().unwrap_or(0),
            incl["content_bytes_last_day"].as_u64().unwrap_or(0));
        let claim_reqs = card["quota_approvals_remaining_after"]
            .as_u64().unwrap_or(u64::MAX);
        let claim_bytes = card["quota_bytes_remaining_after"]
            .as_u64().unwrap_or(u64::MAX);
        let ok = b_reqs < max_reqs
            && b_bytes.checked_add(content_len)
                .map(|n| n <= max_bytes).unwrap_or(false)
            && claim_reqs >= max_reqs.saturating_sub(i_reqs)
            && claim_reqs <= max_reqs - b_reqs - 1
            && claim_bytes >= max_bytes.saturating_sub(i_bytes)
            && claim_bytes <= max_bytes - b_bytes - content_len;
        if !ok {
            return Err(
                "caller_refused:card_quota_remaining_mismatch_recomputed"
                    .to_string());
        }
    }
    let incomplete = unacked_incomplete(data_dir);
    if !incomplete.is_empty() {
        return Err(format!(
            "caller_refused:incomplete_intent_pending:{}",
            incomplete[0]["intent_hash"].as_str().unwrap_or("unknown")
        ));
    }
    let pinned = policy["pinned_designated_dir"].as_str().unwrap_or("");
    // 190-2 card designated_dir must equal escaped current pin.
    if req["card"]["designated_dir"].as_str()
        != Some(escape_card_text(pinned).as_str())
    {
        return Err("caller_refused:card_designated_dir_not_current_pin".to_string());
    }
    let file_name = req["file_name"].as_str().unwrap_or("");
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || fs::symlink_metadata(Path::new(pinned).join(file_name)).is_ok()
    {
        return Err("caller_refused:target_no_longer_absent".to_string());
    }
    let decision = json!({
        "ts": now,
        "phase": "approval-decision",
        "intent_hash": intent_hash,
        "card_hash": card_hash,
        "policy_hash": policy["policy_hash"],
        "epoch": epoch,
        "approved": approved,
        "full_view_attested": full_view_attested,
        "attestation_required": attestation_required,
        "lease_minted": false,
        "auth": "none_shadow_untrusted",
        "status": if approved {
            "approved_shadow_only_no_lease_minted"
        } else {
            "rejected_no_lease_minted"
        },
    });
    write_exclusive_record(data_dir, &lock, &decision_name(intent_hash, epoch), &decision)?;
    Ok(decision)
}

/// The production mint door, explicitly shut. Exists so any future
/// caller wiring hits a named refusal instead of finding its own
/// path to the gate; opening it is a council gate, not a flag.
pub fn attempt_production_lease() -> Result<(), String> {
    Err("caller_refused:production_mint_disabled_shadow_only_council182".to_string())
}

/// Caller status surface: pin state, quota usage (fail-closed by
/// name when the journal is corrupt), pending vs expired vs
/// decided approvals, pin-history count, and incomplete intents
/// with disposition state (named, never auto-resolved).
pub fn caller_status(data_dir: &Path) -> Value {
    let now = utc_now_secs();
    let policy = load_policy(data_dir);
    let (mut pending, mut expired, mut decided, mut pin_history_count) =
        (Vec::new(), Vec::new(), 0u64, 0u64);
    // 190-2/4: one snapshot pass; ALL journal errors surface
    // (journal_errors), tombstones/orphans/unknown named,
    // file_name escaped. Status is O(n) in journal size.
    let mut journal_errors: Vec<String> = Vec::new();
    let (mut tombstone_list, mut orphan_decisions, mut unknown_files) =
        (Vec::new(), Vec::new(), Vec::new());
    match journal_snapshot(data_dir) {
        Ok(snap) => {
            // 192-1 status escapes every filename-derived string.
            tombstone_list = snap.tombstones.iter().map(|(o, ts, a)| json!({
                "original_name": escape_card_text(o),
                "quarantined_at": ts,
                "aside_name": escape_card_text(a),
            })).collect();
            unknown_files = snap.unknown_json.iter()
                .map(|u| escape_card_text(u)).collect();
            for u in &snap.unknown_json {
                journal_errors.push(format!("caller_refused:journal_corrupt:{}", u));
            }
            let dir = caller_journal_dir(data_dir);
            let mut requests: std::collections::HashMap<(String, u64), Value> =
                std::collections::HashMap::new();
            for name in &snap.names {
                if let Some((hash, epoch)) = parse_epoch_name(name, "request") {
                    match read_json_file(&dir.join(name)) {
                        Some(rec) if verify_request_record(&rec).is_ok()
                            && rec["intent_hash"].as_str() == Some(hash.as_str())
                            && rec["epoch"].as_u64() == Some(epoch) =>
                        {
                            requests.insert((hash, epoch), rec);
                        }
                        _ => journal_errors.push(
                            format!("caller_refused:journal_corrupt:{}", name)),
                    }
                }
            }
            let mut decided_keys: std::collections::HashSet<(String, u64)> =
                std::collections::HashSet::new();
            for name in &snap.names {
                if let Some((hash, epoch)) = parse_epoch_name(name, "decision") {
                    let req_key = (hash.clone(), epoch);
                    let rec = read_json_file(&dir.join(name));
                    let valid = match &rec {
                        Some(r) => verify_decision_record(r, &hash, epoch).is_ok(),
                        None => false,
                    };
                    if !valid {
                        journal_errors.push(
                            format!("caller_refused:journal_corrupt:{}", name));
                        decided_keys.insert(req_key);
                        continue;
                    }
                    let rec = rec.unwrap();
                    match requests.get(&req_key) {
                        Some(req) => {
                            let derived = card_attestation_required(&req["card"]);
                            let dts = rec["ts"].as_u64().unwrap_or(0);
                            if rec["card_hash"] != req["card_hash"]
                                || rec["policy_hash"] != req["policy_hash"]
                                || rec["attestation_required"].as_bool()
                                    != Some(derived)
                                || dts < req["ts"].as_u64().unwrap_or(0)
                                || dts > req["expires_at"].as_u64().unwrap_or(0)
                            {
                                journal_errors.push(format!(
                                    "caller_refused:journal_corrupt:{}", name));
                            } else {
                                decided += 1;
                            }
                            decided_keys.insert(req_key);
                        }
                        None => {
                            if snap.tombstones.iter().any(|(o, _, _)| {
                                *o == request_name(&hash, epoch)
                            }) {
                                decided_keys.insert(req_key);
                            } else {
                                orphan_decisions.push(escape_card_text(name));
                                journal_errors.push(format!(
                                    "caller_refused:orphan_decision:{}", name));
                            }
                        }
                    }
                }
            }
            for ((hash, epoch), rec) in &requests {
                if decided_keys.contains(&(hash.clone(), *epoch)) {
                    continue;
                }
                let item = json!({
                    "intent_hash": hash,
                    "epoch": epoch,
                    "file_name": escape_card_text(
                        rec["file_name"].as_str().unwrap_or("")),
                    "expires_at": rec["expires_at"],
                });
                if now > rec["expires_at"].as_u64().unwrap_or(0) {
                    expired.push(item);
                } else {
                    pending.push(item);
                }
            }
        }
        Err(e) => journal_errors.push(e),
    }
    match pin_history(data_dir) {
        Ok(h) => pin_history_count = h.len() as u64,
        Err(e) => journal_errors.push(e),
    }
    // 190-3 lock state surfaced (never the token value).
    let lock_path = caller_journal_dir(data_dir).join(".caller.lock");
    let lock_state = if lock_path.exists() {
        let content = fs::read_to_string(&lock_path).unwrap_or_default();
        let future = fs::metadata(&lock_path).and_then(|m| m.modified()).ok()
            .map(|t| t.duration_since(std::time::SystemTime::now())
                .map(|d| d.as_secs() > 300).unwrap_or(false))
            .unwrap_or(false);
        json!({"present": true,
               "token_parseable": parse_lock_token(&content).is_some(),
               "future_mtime": future})
    } else {
        json!({"present": false})
    };
    let journal_errors: Vec<String> = journal_errors.iter()
        .map(|e| escape_card_text(e)).collect();
    let mut quota = quota_usage(data_dir, now);
    if let Some(e) = quota["error"].as_str() {
        quota["error"] = json!(escape_card_text(e));
    }
    let incomplete: Vec<Value> = incomplete_with_disposition(data_dir)
        .into_iter().map(|mut v| {
            for k in ["intent_hash", "target", "disposition_error"] {
                if let Some(x) = v[k].as_str() {
                    v[k] = json!(escape_card_text(x));
                }
            }
            v
        }).collect();
    pending.sort_by(|a, b| a["intent_hash"].as_str().cmp(&b["intent_hash"].as_str()));
    expired.sort_by(|a, b| a["intent_hash"].as_str().cmp(&b["intent_hash"].as_str()));
    json!({
        "shadow_only": true,
        "production_lease_minting": "disabled",
        "privileged_entrypoints": PRIVILEGED_ENTRYPOINTS,
        "policy": match &policy {
            Ok(p) => json!({
                "pinned_designated_dir": p["pinned_designated_dir"].as_str()
                    .map(escape_card_text),
                "max_approvals_per_day": p["max_approvals_per_day"],
                "max_content_bytes_per_day": p["max_content_bytes_per_day"],
                "policy_hash": p["policy_hash"],
            }),
            Err(e) => json!({"error": escape_card_text(e)}),
        },
        "pin_history_records": pin_history_count,
        "quota_usage": quota,
        "journal_error": journal_errors.first().cloned(),
        "journal_errors": journal_errors,
        "tombstones": tombstone_list,
        "orphan_decisions": orphan_decisions,
        "unknown_journal_files": unknown_files,
        "journal_lock": lock_state,
        "pending_approvals": pending,
        "expired_approvals": expired,
        "decided_approvals": decided,
        "incomplete_intents": incomplete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "bimo-caller-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data = base.join("data");
        let designated = base.join("designated");
        let other = base.join("other");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&designated).unwrap();
        fs::create_dir_all(&other).unwrap();
        (data, designated, other)
    }

    fn intent(dir: &Path, name: &str) -> CreateFileIntent {
        CreateFileIntent {
            designated_dir: dir.to_path_buf(),
            file_name: name.to_string(),
            content: b"declared content\n".to_vec(),
        }
    }

    #[test]
    fn no_policy_no_caller_and_unpinned_dir_refused() {
        let (data, designated, other) = dirs("pin");
        assert!(request_approval(&data, &intent(&designated, "a.txt"))
            .unwrap_err()
            .contains("no_pinned_policy"));
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let err = request_approval(&data, &intent(&other, "a.txt")).unwrap_err();
        assert_eq!(err, "caller_refused:intent_dir_not_pinned");
        assert!(!other.join("a.txt").exists());
    }

    #[test]
    fn tampered_policy_refused() {
        let (data, designated, other) = dirs("tamper");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let mut policy = read_json_file(&policy_path(&data)).unwrap();
        policy["pinned_designated_dir"] =
            json!(fs::canonicalize(&other).unwrap().to_string_lossy());
        write_json_file(&policy_path(&data), &policy).unwrap();
        assert!(load_policy(&data)
            .unwrap_err()
            .contains("policy_hash_mismatch_tampered"));
        assert!(request_approval(&data, &intent(&other, "a.txt")).is_err());
    }

    #[test]
    fn approval_bound_expired_and_replay_refused_no_lease() {
        let (data, designated, _other) = dirs("approval");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = 1_700_000_000;
        let req = request_approval_at(&data, &intent(&designated, "note.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        let card_hash = req["card_hash"].as_str().unwrap().to_string();
        // Wrong card hash refuses; expired refuses.
        assert!(record_decision_at(&data, &hash, &"0".repeat(64), true, now)
            .unwrap_err()
            .contains("card_hash_mismatch"));
        assert!(record_decision_at(&data, &hash, &card_hash, true, now + APPROVAL_TTL_SECS + 1)
            .unwrap_err()
            .contains("approval_expired"));
        // Approval records evidence, mints nothing, creates nothing.
        let decision = record_decision_at(&data, &hash, &card_hash, true, now).unwrap();
        assert_eq!(decision["lease_minted"], json!(false));
        assert_eq!(
            decision["status"],
            json!("approved_shadow_only_no_lease_minted")
        );
        assert!(!designated.join("note.txt").exists());
        // Replay of the decision refuses (exclusive record).
        assert!(record_decision_at(&data, &hash, &card_hash, true, now).is_err());
        // Traversal-shaped hash refuses before any path join.
        assert!(record_decision_at(&data, "../../x", &card_hash, true, now)
            .unwrap_err()
            .contains("hash_not_hex64"));
        assert_eq!(decision["auth"], json!("none_shadow_untrusted"));
        // The production door is named-shut.
        assert!(attempt_production_lease()
            .unwrap_err()
            .contains("production_mint_disabled_shadow_only"));
    }

    #[test]
    fn quota_bounds_requests_and_bytes() {
        let (data, designated, _other) = dirs("quota");
        pin_designated_dir(&data, &designated, 2, 40).unwrap();
        let now = 1_700_000_000;
        request_approval_at(&data, &intent(&designated, "a.txt"), now).unwrap();
        request_approval_at(&data, &intent(&designated, "b.txt"), now).unwrap();
        // Third request: count quota (2/day) exceeded.
        assert!(request_approval_at(&data, &intent(&designated, "c.txt"), now)
            .unwrap_err()
            .contains("quota_approvals_per_day_exceeded"));
        // Byte quota: fresh pin with generous count, tiny bytes.
        let (data2, designated2, _o2) = dirs("quota-bytes");
        pin_designated_dir(&data2, &designated2, 99, 10).unwrap_err();
        pin_designated_dir(&data2, &designated2, HARD_MAX_APPROVALS_PER_DAY, 10).unwrap();
        assert!(request_approval_at(&data2, &intent(&designated2, "a.txt"), now)
            .unwrap_err()
            .contains("quota_content_bytes_per_day_exceeded"));
    }

    #[test]
    fn incomplete_intent_blocks_and_surfaces() {
        let (data, designated, _other) = dirs("incomplete");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // Simulate kill-mid-action journal (enable journal shape).
        let journal = data.join("hand.enable-journal");
        fs::create_dir_all(&journal).unwrap();
        write_json_file(
            &journal.join("abc123.intent.json"),
            &json!({
                "phase": "intent", "intent_hash": "abc123",
                "target": designated.join("x.txt").to_string_lossy(),
                "content_sha256": "00",
            }),
        )
        .unwrap();
        let err = request_approval(&data, &intent(&designated, "a.txt")).unwrap_err();
        assert!(err.contains("incomplete_intent_pending:abc123"), "{}", err);
        let status = caller_status(&data);
        assert_eq!(status["incomplete_intents"].as_array().unwrap().len(), 1);
        assert_eq!(status["shadow_only"], json!(true));
        assert_eq!(status["production_lease_minting"], json!("disabled"));
        // 184-2 disposition ack unblocks, intent stays surfaced.
        record_incomplete_disposition(&data, "abc123").unwrap();
        assert!(record_incomplete_disposition(&data, "abc123").is_err());
        assert!(record_incomplete_disposition(&data, "nope").is_err());
        request_approval(&data, &intent(&designated, "a.txt")).unwrap();
        let status = caller_status(&data);
        assert_eq!(status["incomplete_intents"].as_array().unwrap().len(), 1);
        assert_eq!(
            status["incomplete_intents"][0]["disposition_acked"],
            json!(true)
        );
        assert!(journal.join("abc123.intent.json").exists());
    }

    #[test]
    fn status_surfaces_pending_then_decided() {
        let (data, designated, _other) = dirs("status");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let req = request_approval(&data, &intent(&designated, "note.txt")).unwrap();
        let status = caller_status(&data);
        assert_eq!(status["pending_approvals"].as_array().unwrap().len(), 1);
        assert_eq!(status["quota_usage"]["requests_last_day"], json!(1));
        record_decision(
            &data,
            req["intent_hash"].as_str().unwrap(),
            req["card_hash"].as_str().unwrap(),
            false,
        )
        .unwrap();
        let status = caller_status(&data);
        assert_eq!(status["pending_approvals"].as_array().unwrap().len(), 0);
        assert_eq!(status["decided_approvals"], json!(1));
    }

    // ---- Council 184 conditions ----

    #[test]
    fn rerequest_epoch_after_reject_and_expiry_duplicate_pending_named() {
        let (data, designated, _o) = dirs("epoch");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = 1_700_000_000;
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        assert_eq!(req["epoch"], json!(0));
        // Duplicate while pending: named with expiry.
        let err = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap_err();
        assert!(err.contains("duplicate_pending_expires_at"), "{}", err);
        // Reject, then re-request at epoch 1 and approve.
        record_decision_at(
            &data,
            req["intent_hash"].as_str().unwrap(),
            req["card_hash"].as_str().unwrap(),
            false,
            now,
        )
        .unwrap();
        let req2 = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        assert_eq!(req2["epoch"], json!(1));
        record_decision_at(
            &data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(),
            true,
            now,
        )
        .unwrap();
        // Approved is terminal.
        assert!(request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap_err()
            .contains("already_approved_shadow_terminal"));
        // Expired undecided leaves pending and is re-requestable.
        let req3 = request_approval_at(&data, &intent(&designated, "m.txt"), now).unwrap();
        assert_eq!(req3["epoch"], json!(0));
        let later = now + APPROVAL_TTL_SECS + 1;
        let req4 = request_approval_at(&data, &intent(&designated, "m.txt"), later).unwrap();
        assert_eq!(req4["epoch"], json!(1));
    }

    #[test]
    fn card_preview_quota_policy_bound_and_decision_rechecks() {
        let (data, designated, other) = dirs("card");
        let policy = pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = 1_700_000_000;
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let card = &req["card"];
        assert_eq!(card["content_preview"], json!("declared content\n"));
        assert_eq!(card["content_preview_truncated"], json!(false));
        assert_eq!(card["quota_approvals_remaining_after"], json!(4));
        assert_eq!(card["policy_hash"], policy["policy_hash"]);
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        let card_hash = req["card_hash"].as_str().unwrap().to_string();
        // Re-pin elsewhere: consent does not survive.
        pin_designated_dir(&data, &other, 5, 262144).unwrap();
        assert!(record_decision_at(&data, &hash, &card_hash, true, now)
            .unwrap_err()
            .contains("policy_changed_since_request_repin"));
        // Pin back (new pinned_at => new hash): still refused.
        // Target appearing also refuses under a fresh request.
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let req2 = request_approval_at(&data, &intent(&designated, "t.txt"), now).unwrap();
        fs::write(designated.join("t.txt"), b"squatter").unwrap();
        assert!(record_decision_at(
            &data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(),
            true,
            now
        )
        .unwrap_err()
        .contains("target_no_longer_absent"));
    }

    #[test]
    fn corrupt_journal_fails_closed_and_pin_history_ceilings() {
        let (data, designated, other) = dirs("corrupt");
        // Hard ceilings refuse at pin time.
        assert!(pin_designated_dir(&data, &designated, HARD_MAX_APPROVALS_PER_DAY + 1, 100)
            .unwrap_err()
            .contains("quota_above_hard_ceiling"));
        assert!(pin_designated_dir(
            &data,
            &designated,
            5,
            HARD_MAX_CONTENT_BYTES_PER_DAY + 1
        )
        .unwrap_err()
        .contains("quota_above_hard_ceiling"));
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        pin_designated_dir(&data, &other, 5, 262144).unwrap();
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // Every pin journaled append-only.
        assert_eq!(caller_status(&data)["pin_history_records"], json!(3));
        let now = 1_700_000_000;
        request_approval_at(&data, &intent(&designated, "a.txt"), now).unwrap();
        // Corrupt one journal record: quota + request fail closed
        // by name, status surfaces it — never a silent reset.
        let journal = caller_journal_dir(&data);
        let victim = fs::read_dir(&journal)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().ends_with(".approval-request.json"))
            .unwrap();
        fs::write(&victim, b"{not json").unwrap();
        assert!(quota_usage_checked(&data, now)
            .unwrap_err()
            .contains("journal_corrupt"));
        assert_eq!(quota_usage(&data, now)["fail_closed"], json!(true));
        assert!(request_approval_at(&data, &intent(&designated, "b.txt"), now)
            .unwrap_err()
            .contains("journal_corrupt"));
        assert!(caller_status(&data)["journal_error"]
            .as_str()
            .unwrap()
            .contains("journal_corrupt"));
        // load_policy revalidates: pinned dir deleted => refused.
        let (data2, designated2, _o2) = dirs("gone");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        fs::remove_dir_all(&designated2).unwrap();
        assert!(load_policy(&data2)
            .unwrap_err()
            .contains("pinned_dir_no_longer_exists"));
    }

    // ---- Council 186 conditions 1-4 ----

    #[test]
    fn corrupt_decision_and_disposition_fail_closed() {
        let (data, designated, _o) = dirs("c186fc");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = 1_700_000_000;
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        // Empty/corrupt decision file: never reads undecided.
        fs::write(
            caller_journal_dir(&data).join(decision_name(&hash, 0)),
            b"",
        ).unwrap();
        assert!(request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap_err().contains("journal_corrupt"));
        assert!(caller_status(&data)["journal_error"].as_str().unwrap()
            .contains("journal_corrupt"));
        // Quarantine un-bricks, keeps evidence, quota not reset.
        record_journal_quarantine(&data, &decision_name(&hash, 0)).unwrap();
        assert!(record_journal_quarantine(&data, &request_name(&hash, 0)).is_err());
        assert_eq!(quota_usage(&data, now)["requests_last_day"], json!(1));
        // Forged disposition ack (existence only) does not unblock.
        let journal = data.join("hand.enable-journal");
        fs::create_dir_all(&journal).unwrap();
        write_json_file(&journal.join("abc123.intent.json"), &json!({
            "phase": "intent", "intent_hash": "abc123",
            "target": designated.join("x.txt").to_string_lossy(),
            "content_sha256": "00"})).unwrap();
        write_json_file(
            &caller_journal_dir(&data).join("abc123.incomplete-disposition.json"),
            &json!({"phase": "incomplete-disposition", "intent_hash": "abc123"}),
        ).unwrap();
        assert!(request_approval(&data, &intent(&designated, "a.txt"))
            .unwrap_err().contains("incomplete_intent_pending"));
        assert!(caller_status(&data)["incomplete_intents"][0]["disposition_error"]
            .as_str().unwrap().contains("journal_corrupt"));
    }

    #[test]
    fn anti_rollback_seq_unknown_fields_and_stale_lock() {
        let (data, designated, other) = dirs("c186rb");
        let p1 = pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        pin_designated_dir(&data, &other, 5, 262144).unwrap();
        let p3 = pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // A->B->A: hash always changes via monotonic seq.
        assert_ne!(p1["policy_hash"], p3["policy_hash"]);
        assert_eq!(p3["pin_seq"], json!(3));
        // Restoring the old sealed policy = rollback refusal.
        write_json_file(&policy_path(&data), &p1).unwrap();
        assert!(load_policy(&data).unwrap_err()
            .contains("policy_not_latest_pin_rollback"));
        // Unknown field rejected even on the latest policy.
        let mut p3x = p3.clone();
        p3x["extra"] = json!(1);
        write_json_file(&policy_path(&data), &p3x).unwrap();
        assert!(load_policy(&data).unwrap_err()
            .contains("policy_unknown_or_missing_fields"));
        write_json_file(&policy_path(&data), &p3).unwrap();
        assert!(load_policy(&data).is_ok());
        // Fresh lock = busy; stale lock reclaimed with audit.
        let lock = caller_journal_dir(&data).join(".caller.lock");
        fs::write(&lock, b"pid=999999").unwrap();
        assert!(request_approval(&data, &intent(&designated, "a.txt"))
            .unwrap_err().contains("journal_busy_serialized"));
        let old = std::time::SystemTime::now()
            - std::time::Duration::from_secs(STALE_LOCK_SECS + 60);
        // Backdate via filetime-free trick: rewrite is fresh, so
        // use utimensat through touch -d equivalent in std: set
        // via metadata is read-only; spawn touch.
        let _ = old;
        std::process::Command::new("touch")
            .args(["-d", &format!("@{}", utc_now_secs() - STALE_LOCK_SECS - 60),
                   lock.to_str().unwrap()])
            .status().unwrap();
        request_approval(&data, &intent(&designated, "a.txt")).unwrap();
        assert!(fs::read_dir(caller_journal_dir(&data)).unwrap().flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("lock-reclaim-")));
    }

    #[test]
    fn shadow_stamp_preview_escape_and_attestation() {
        let (data, designated, _o) = dirs("c186sh");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let mut it = intent(&designated, "n.txt");
        it.content = "hi\u{202e}evil\u{0007}".as_bytes().to_vec();
        let req = request_approval_at(&data, &it, now).unwrap();
        let preview = req["card"]["content_preview"].as_str().unwrap();
        assert!(preview.contains("\\u{202e}"), "{}", preview);
        assert!(!preview.contains('\u{202e}'));
        let rec = read_json_file(&caller_journal_dir(&data)
            .join(request_name(req["intent_hash"].as_str().unwrap(), 0))).unwrap();
        assert_eq!(rec["shadow"], json!(true));
        assert_eq!(rec["auth"], json!("none_shadow_untrusted"));
        assert_eq!(rec["card"]["intent_hash"], req["intent_hash"]);
        assert_ne!(shadow_journal_namespace(), PRODUCTION_JOURNAL_NAMESPACE);
        // Truncated preview: unattested decision refuses, attested passes.
        let mut big = intent(&designated, "big.txt");
        big.content = vec![b'x'; PREVIEW_MAX_CHARS + 50];
        let req2 = request_approval_at(&data, &big, now).unwrap();
        assert_eq!(req2["card"]["requires_full_view_attestation"], json!(true));
        assert!(record_decision(&data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(), true)
            .unwrap_err().contains("full_view_attestation_required"));
        record_decision_attested(&data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(), true, true).unwrap();
    }

    // ---- Council 188 conditions 1-4 ----

    #[test]
    fn quarantine_tombstones_never_resurrect_or_rollback() {
        let (data, designated, other) = dirs("c188tomb");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now).unwrap();
        // Corrupt the approved decision, quarantine it: the intent
        // must NOT resurrect for re-request (tombstone terminal).
        fs::write(caller_journal_dir(&data).join(decision_name(&hash, 0)),
            b"{corrupt").unwrap();
        record_journal_quarantine(&data, &decision_name(&hash, 0)).unwrap();
        assert!(request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap_err().contains("decision_quarantined_tombstone_terminal"));
        assert!(record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now)
            .unwrap_err().contains("tombstone"));
        // Semantic-corrupt request (valid JSON, edited content_len)
        // is quarantine-eligible; its epoch is never reused and
        // quarantined quota ages out after the day.
        let req2 = request_approval_at(&data, &intent(&designated, "m.txt"), now).unwrap();
        let hash2 = req2["intent_hash"].as_str().unwrap().to_string();
        let rpath = caller_journal_dir(&data).join(request_name(&hash2, 0));
        let mut rec = read_json_file(&rpath).unwrap();
        rec["content_len"] = json!(1);
        write_json_file(&rpath, &rec).unwrap();
        assert!(quota_usage_checked(&data, now).is_err());
        record_journal_quarantine(&data, &request_name(&hash2, 0)).unwrap();
        let usage = quota_usage_checked(&data, now).unwrap();
        assert_eq!(usage["requests_last_day"], json!(2)); // n + quarantined m
        let aged = quota_usage_checked(&data, now + DAY_SECS + 1).unwrap();
        assert_eq!(aged["requests_last_day"], json!(0));
        let req3 = request_approval_at(&data, &intent(&designated, "m.txt"), now)
            .unwrap_err();
        assert!(req3.contains("quota"), "{}", req3); // ceiling bytes count
        // Pin tombstone: seq never reused, no rollback past it.
        let pins: Vec<String> = fs::read_dir(caller_journal_dir(&data)).unwrap()
            .flatten().map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("pin-")).collect();
        assert_eq!(pins.len(), 1);
        fs::write(caller_journal_dir(&data).join(&pins[0]), b"{corrupt").unwrap();
        record_journal_quarantine(&data, &pins[0]).unwrap();
        assert!(load_policy(&data).is_err());
        let p2 = pin_designated_dir(&data, &other, 5, 262144).unwrap();
        assert_eq!(p2["pin_seq"], json!(2));
        assert!(load_policy(&data).is_ok());
    }

    #[test]
    fn lock_token_drop_and_quota_ts_and_attestation_derived() {
        let (data, designated, _o) = dirs("c188lock");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // Drop removes only token-matching lock.
        let lock_path = caller_journal_dir(&data).join(".caller.lock");
        {
            let lock = JournalLock::acquire(&data).unwrap();
            fs::write(&lock_path, b"pid=1 token=successor").unwrap();
            drop(lock);
            assert!(lock_path.exists(), "successor lock must survive");
        }
        fs::remove_file(&lock_path).unwrap();
        // Edited ts (quota reset attempt) fails quota by name.
        let now = 1_700_000_000;
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        let rpath = caller_journal_dir(&data).join(request_name(&hash, 0));
        let mut rec = read_json_file(&rpath).unwrap();
        rec["ts"] = json!(now - DAY_SECS - 1);
        write_json_file(&rpath, &rec).unwrap();
        assert!(quota_usage_checked(&data, now).unwrap_err()
            .contains("journal_corrupt"));
        rec["ts"] = json!(now);
        write_json_file(&rpath, &rec).unwrap();
        // Attestation derived + stamped; filename spoof escaped.
        let mut big = intent(&designated, "big\u{202e}.txt");
        big.content = vec![b'x'; PREVIEW_MAX_CHARS + 10];
        let req2 = request_approval_at(&data, &big, utc_now_secs()).unwrap();
        assert!(req2["card"]["file_name"].as_str().unwrap()
            .contains("\\u{202e}"));
        let dec = record_decision_attested(&data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(), true, true).unwrap();
        assert_eq!(dec["attestation_required"], json!(true));
        assert_eq!(dec["full_view_attested"], json!(true));
        // Tampered attestation flag in card = semantic corrupt.
        let mut rec2 = read_json_file(&caller_journal_dir(&data)
            .join(request_name(req2["intent_hash"].as_str().unwrap(), 0))).unwrap();
        rec2["card"]["requires_full_view_attestation"] = json!(false);
        rec2["card_hash"] = json!(sha256_hex(
            canonical_json(&rec2["card"]).as_bytes()));
        write_json_file(&caller_journal_dir(&data)
            .join(request_name(req2["intent_hash"].as_str().unwrap(), 0)),
            &rec2).unwrap();
        assert!(quota_usage_checked(&data, utc_now_secs()).is_err());
    }

    // ---- Council 190 conditions 1-4 ----

    #[test]
    fn tombstone_integrity_approved_quarantined_request_never_resurrects() {
        let (data, designated, _o) = dirs("c190tomb");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now).unwrap();
        // Corrupt + quarantine the approved REQUEST: fresh epoch
        // must not resurrect the approved intent.
        fs::write(caller_journal_dir(&data).join(request_name(&hash, 0)),
            b"{corrupt").unwrap();
        record_journal_quarantine(&data, &request_name(&hash, 0)).unwrap();
        assert!(request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap_err().contains("already_approved_shadow_terminal"));
        let status = caller_status(&data);
        assert_eq!(status["tombstones"].as_array().unwrap().len(), 1);
        // Non-canonical epoch name fails closed by name.
        fs::write(caller_journal_dir(&data)
            .join(format!("{}.e01.approval-request.json", hash)), b"{}").unwrap();
        assert!(quota_usage_checked(&data, now).unwrap_err()
            .contains("journal_corrupt"));
        assert!(!caller_status(&data)["unknown_journal_files"]
            .as_array().unwrap().is_empty());
        fs::remove_file(caller_journal_dir(&data)
            .join(format!("{}.e01.approval-request.json", hash))).unwrap();
        // Tombstone without audit + future quarantine-ts refuse.
        let (data2, designated2, _o2) = dirs("c190audit");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        let req2 = request_approval_at(&data2, &intent(&designated2, "m.txt"), now).unwrap();
        let hash2 = req2["intent_hash"].as_str().unwrap().to_string();
        fs::rename(caller_journal_dir(&data2).join(request_name(&hash2, 0)),
            caller_journal_dir(&data2).join(
                format!("{}.quarantined-{}", request_name(&hash2, 0), now))).unwrap();
        assert!(quota_usage_checked(&data2, now).unwrap_err()
            .contains("tombstone_without_audit"));
        fs::rename(caller_journal_dir(&data2).join(
                format!("{}.quarantined-{}", request_name(&hash2, 0), now)),
            caller_journal_dir(&data2).join(
                format!("{}.quarantined-{}", request_name(&hash2, 0), now + 100_000))).unwrap();
        assert!(quota_usage_checked(&data2, now).unwrap_err()
            .contains("quarantine_ts_future"));
    }

    #[test]
    fn card_decision_semantic_binding_and_status_surfaces() {
        let (data, designated, _o) = dirs("c190card");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let mut it = intent(&designated, "x\u{202e}.txt");
        it.content = b"hi".to_vec();
        let req = request_approval_at(&data, &it, now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        // Status escapes file_name.
        let status = caller_status(&data);
        assert!(status["pending_approvals"][0]["file_name"].as_str().unwrap()
            .contains("\\u{202e}"));
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), false, now).unwrap();
        // Decision card_hash tampered to another valid hex64:
        // cross-check vs request fails on read + status.
        let dpath = caller_journal_dir(&data).join(decision_name(&hash, 0));
        let mut dec = read_json_file(&dpath).unwrap();
        dec["card_hash"] = json!("0".repeat(64));
        write_json_file(&dpath, &dec).unwrap();
        assert!(decision_for(&data, &hash, 0).unwrap_err()
            .contains("journal_corrupt"));
        assert!(!caller_status(&data)["journal_errors"]
            .as_array().unwrap().is_empty());
        // Card flag tamper (truncated=true on tiny content,
        // card_hash recomputed) is semantic corrupt.
        let (data2, designated2, _o2) = dirs("c190flag");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        let req2 = request_approval_at(&data2, &intent(&designated2, "a.txt"), now).unwrap();
        let hash2 = req2["intent_hash"].as_str().unwrap().to_string();
        let rpath = caller_journal_dir(&data2).join(request_name(&hash2, 0));
        let mut rec = read_json_file(&rpath).unwrap();
        rec["card"]["content_preview_truncated"] = json!(true);
        rec["card"]["requires_full_view_attestation"] = json!(true);
        rec["card_hash"] = json!(sha256_hex(canonical_json(&rec["card"]).as_bytes()));
        write_json_file(&rpath, &rec).unwrap();
        assert!(quota_usage_checked(&data2, now).is_err());
        // Orphan decision + unknown .json surface in status.
        let orphan_hash = "a".repeat(64);
        write_json_file(&caller_journal_dir(&data2)
            .join(decision_name(&orphan_hash, 0)), &json!({
                "ts": now, "phase": "approval-decision",
                "intent_hash": orphan_hash, "card_hash": "b".repeat(64),
                "policy_hash": "c".repeat(64), "epoch": 0,
                "approved": false, "lease_minted": false,
                "auth": "none_shadow_untrusted",
                "status": "rejected_no_lease_minted",
                "full_view_attested": false, "attestation_required": false,
            })).unwrap();
        fs::write(caller_journal_dir(&data2).join("mystery.json"), b"{}").unwrap();
        let status2 = caller_status(&data2);
        assert_eq!(status2["orphan_decisions"].as_array().unwrap().len(), 1);
        assert!(status2["unknown_journal_files"].as_array().unwrap()
            .iter().any(|v| v == "mystery.json"));
    }

    #[test]
    fn lock_fencing_duplicate_pin_seq_recovery_and_future_mtime() {
        let (data, designated, other) = dirs("c190lock");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // Fencing: holder replaced by successor cannot commit.
        {
            let lock = JournalLock::acquire(&data).unwrap();
            fs::write(caller_journal_dir(&data).join(".caller.lock"),
                b"pid=1 acquired_at=1 token=successor\n").unwrap();
            assert!(write_exclusive_record(&data, &lock, "pin-recovery-x.json",
                &json!({})).unwrap_err().contains("fencing_lost"));
        }
        fs::remove_file(caller_journal_dir(&data).join(".caller.lock")).unwrap();
        // Duplicate pin_seq: craft a second valid seq-1 record.
        let pinned_other = fs::canonicalize(&other).unwrap()
            .to_string_lossy().to_string();
        let ts = utc_now_secs();
        let h = policy_hash(&pinned_other, 5, 262144, ts, 1);
        let dup = json!({
            "class": "shadow-caller-policy",
            "pinned_designated_dir": pinned_other,
            "max_approvals_per_day": 5, "max_content_bytes_per_day": 262144,
            "pinned_at": ts, "pin_seq": 1, "policy_hash": h,
            "production_lease_minting": "disabled_shadow_only",
            "auth": "none_shadow_untrusted",
        });
        write_json_file(&caller_journal_dir(&data)
            .join(format!("pin-000001-{}-{}.json", ts, &h[..16])), &dup).unwrap();
        assert!(pin_history(&data).unwrap_err()
            .contains("duplicate_pin_seq_recovery_required"));
        let recovered = recover_duplicate_pin_seq(&data).unwrap();
        assert_eq!(recovered["evidence_deleted"], json!(false));
        assert!(load_policy(&data).is_ok(), "{:?}", load_policy(&data));
        assert!(fs::read_dir(caller_journal_dir(&data)).unwrap().flatten()
            .any(|e| e.file_name().to_string_lossy()
                .contains("duplicate-seq-aside")));
        let p2 = pin_designated_dir(&data, &other, 5, 262144).unwrap();
        assert_eq!(p2["pin_seq"], json!(2));
        // Future-mtime lock named, surfaced, never stolen.
        let lock = caller_journal_dir(&data).join(".caller.lock");
        fs::write(&lock, b"pid=1 acquired_at=1 token=x\n").unwrap();
        std::process::Command::new("touch")
            .args(["-d", &format!("@{}", utc_now_secs() + 100_000),
                   lock.to_str().unwrap()])
            .status().unwrap();
        assert!(request_approval(&data, &intent(&other, "a.txt"))
            .unwrap_err().contains("journal_lock_future_mtime"));
        assert_eq!(caller_status(&data)["journal_lock"]["future_mtime"],
            json!(true));
        fs::remove_file(&lock).unwrap();
    }

    #[test]
    fn journal_snapshot_benchmark_lock_budget() {
        // 190-4: one snapshot pass over BUDGET records stays
        // far under the stale-lock age (lock-hold budget).
        let (data, designated, _o) = dirs("c190bench");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let dir = caller_journal_dir(&data);
        let now = utc_now_secs();
        for i in 0..JOURNAL_SNAPSHOT_BUDGET_RECORDS {
            let orig = format!("{:064x}.approval-request.json", i + 1);
            let aside = format!("{}.quarantined-{}", orig, now);
            fs::write(dir.join(&aside), b"{corrupt").unwrap();
            write_json_file(&dir.join(format!("quarantine-{}-{}-{}.json", now, i, orig)),
                &json!({"ts": now, "phase": "journal-quarantine",
                    "original_name": orig, "quarantined_name": aside,
                    "quota_reset": false, "tombstone": true,
                    "auth": "none_shadow_untrusted"})).unwrap();
        }
        let t0 = std::time::Instant::now();
        let snap = journal_snapshot(&data).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(snap.tombstones.len(), JOURNAL_SNAPSHOT_BUDGET_RECORDS);
        assert!(elapsed.as_secs() < STALE_LOCK_SECS,
            "snapshot {:?} over lock budget", elapsed);
        println!("snapshot {} records in {:?}", snap.names.len(), elapsed);
    }

    // ---- Council 192 conditions 1-4 ----

    #[test]
    fn c192_any_approved_epoch_terminal_and_converse_flags() {
        let (data, designated, _o) = dirs("c192term");
        pin_designated_dir(&data, &designated, 50, 262144).unwrap();
        let now = utc_now_secs();
        // Epoch 0 approved, epoch 1 crafted rejected (copy epoch
        // files with epoch bumped + hashes recomputed): the
        // non-max approved epoch must still be terminal.
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now).unwrap();
        let dir = caller_journal_dir(&data);
        let mut rec1 = read_json_file(&dir.join(request_name(&hash, 0))).unwrap();
        rec1["epoch"] = json!(1);
        rec1["card"]["epoch"] = json!(1);
        rec1["card_hash"] = json!(sha256_hex(canonical_json(&rec1["card"]).as_bytes()));
        write_json_file(&dir.join(request_name(&hash, 1)), &rec1).unwrap();
        let mut dec1 = read_json_file(&dir.join(decision_name(&hash, 0))).unwrap();
        dec1["epoch"] = json!(1);
        dec1["approved"] = json!(false);
        dec1["status"] = json!("rejected_no_lease_minted");
        dec1["card_hash"] = rec1["card_hash"].clone();
        write_json_file(&dir.join(decision_name(&hash, 1)), &dec1).unwrap();
        assert!(request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap_err().contains("already_approved_shadow_terminal"));
        // Quarantined non-max approved request + later rejected
        // tombstone: still terminal (approved quarantined
        // non-max epoch resurrects was the counterexample).
        let (data2, designated2, _o2) = dirs("c192term2");
        pin_designated_dir(&data2, &designated2, 50, 262144).unwrap();
        let r = request_approval_at(&data2, &intent(&designated2, "n.txt"), now).unwrap();
        let h2 = r["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data2, &h2, r["card_hash"].as_str().unwrap(), true, now).unwrap();
        let dir2 = caller_journal_dir(&data2);
        let mut q1 = read_json_file(&dir2.join(request_name(&h2, 0))).unwrap();
        q1["epoch"] = json!(1);
        q1["card"]["epoch"] = json!(1);
        q1["card_hash"] = json!(sha256_hex(canonical_json(&q1["card"]).as_bytes()));
        write_json_file(&dir2.join(request_name(&h2, 1)), &q1).unwrap();
        let mut d1 = read_json_file(&dir2.join(decision_name(&h2, 0))).unwrap();
        d1["epoch"] = json!(1);
        d1["approved"] = json!(false);
        d1["status"] = json!("rejected_no_lease_minted");
        d1["card_hash"] = q1["card_hash"].clone();
        write_json_file(&dir2.join(decision_name(&h2, 1)), &d1).unwrap();
        for e in [0u64, 1] {
            fs::write(dir2.join(request_name(&h2, e)), b"{corrupt").unwrap();
            record_journal_quarantine(&data2, &request_name(&h2, e)).unwrap();
        }
        assert!(request_approval_at(&data2, &intent(&designated2, "n.txt"), now)
            .unwrap_err().contains("already_approved_shadow_terminal"));
        // Converse flags: not-truncated blind card (content_len
        // beyond preview, no attestation) is corrupt; inflated
        // quota-remaining is corrupt / not policy-bound.
        let (data3, designated3, _o3) = dirs("c192flags");
        pin_designated_dir(&data3, &designated3, 5, 262144).unwrap();
        let r3 = request_approval_at(&data3, &intent(&designated3, "a.txt"), now).unwrap();
        let h3 = r3["intent_hash"].as_str().unwrap().to_string();
        let rp = caller_journal_dir(&data3).join(request_name(&h3, 0));
        let orig = read_json_file(&rp).unwrap();
        let mut blind = orig.clone();
        blind["content_len"] = json!(5000);
        blind["card"]["content_len"] = json!(5000);
        blind["card_hash"] = json!(sha256_hex(canonical_json(&blind["card"]).as_bytes()));
        write_json_file(&rp, &blind).unwrap();
        assert!(quota_usage_checked(&data3, now).is_err(), "blind card");
        let mut inflated = orig.clone();
        inflated["card"]["quota_approvals_remaining_after"] = json!(49);
        inflated["card_hash"] =
            json!(sha256_hex(canonical_json(&inflated["card"]).as_bytes()));
        write_json_file(&rp, &inflated).unwrap();
        assert!(record_decision_at(&data3, &h3,
            inflated["card_hash"].as_str().unwrap(), true, now)
            .unwrap_err().contains("not_policy_bound"));
        write_json_file(&rp, &orig).unwrap();
        // Decision cross-check tamper is quarantine-eligible.
        record_decision_at(&data3, &h3, r3["card_hash"].as_str().unwrap(),
            false, now).unwrap();
        let dp = caller_journal_dir(&data3).join(decision_name(&h3, 0));
        let mut dec = read_json_file(&dp).unwrap();
        dec["card_hash"] = json!("0".repeat(64));
        write_json_file(&dp, &dec).unwrap();
        record_journal_quarantine(&data3, &decision_name(&h3, 0)).unwrap();
        // Status escapes filename-derived strings (bidi unknown).
        fs::write(caller_journal_dir(&data3).join("evil\u{202e}.json"), b"{}").unwrap();
        let st = caller_status(&data3);
        let unknown = st["unknown_journal_files"].as_array().unwrap();
        assert!(unknown.iter().any(|v| v.as_str().unwrap().contains("\\u{202e}")),
            "{:?}", unknown);
        assert!(st["tombstones"][0]["original_name"].as_str().unwrap()
            .contains("approval-decision"));
        assert!(!st["journal_errors"].as_array().unwrap().iter()
            .any(|v| v.as_str().unwrap().contains('\u{202e}')));
    }

    #[test]
    fn c192_crash_repair_all_named_pairs() {
        let now = utc_now_secs();
        // Tombstone without audit -> repair restores audit.
        let (data, designated, _o) = dirs("c192repair");
        pin_designated_dir(&data, &designated, 50,
            HARD_MAX_CONTENT_BYTES_PER_DAY).unwrap();
        let r = request_approval_at(&data, &intent(&designated, "n.txt"), now).unwrap();
        let hash = r["intent_hash"].as_str().unwrap().to_string();
        // Second request created now: a quarantined request
        // counts the hard byte ceiling for the day by design.
        let r2 = request_approval_at(&data, &intent(&designated, "m.txt"), now).unwrap();
        let h2 = r2["intent_hash"].as_str().unwrap().to_string();
        let dir = caller_journal_dir(&data);
        fs::rename(dir.join(request_name(&hash, 0)),
            dir.join(format!("{}.quarantined-{}", request_name(&hash, 0), now))).unwrap();
        assert!(quota_usage_checked(&data, now).unwrap_err()
            .contains("repair_required"));
        let fixed = repair_journal_crashes(&data).unwrap();
        assert_eq!(fixed["evidence_deleted"], json!(false));
        assert!(quota_usage_checked(&data, now).is_ok());
        assert!(repair_journal_crashes(&data).unwrap()["repaired"]
            .as_array().unwrap().is_empty(), "idempotent");
        // Orphan audit-intent (corrupt original present, the
        // legit crash shape) -> completed; orphan audit
        // (evidence gone) -> superseded. (194-2: a valid target
        // would be refused — see c194 test.)
        fs::write(dir.join(request_name(&h2, 0)), b"{corrupt").unwrap();
        write_json_file(&dir.join(format!("quarantine-{}-0-{}.json", now,
            request_name(&h2, 0))), &json!({
            "ts": now, "phase": "journal-quarantine",
            "original_name": request_name(&h2, 0),
            "quarantined_name": format!("{}.quarantined-{}", request_name(&h2, 0), now),
            "quota_reset": false, "tombstone": true,
            "auth": "none_shadow_untrusted"})).unwrap();
        assert!(quota_usage_checked(&data, now).unwrap_err()
            .contains("orphan_repair_required"));
        repair_journal_crashes(&data).unwrap();
        assert!(dir.join(format!("{}.quarantined-{}",
            request_name(&h2, 0), now)).exists());
        write_json_file(&dir.join(format!("quarantine-{}-9-gone.json", now)), &json!({
            "ts": now, "phase": "journal-quarantine",
            "original_name": "gone.json",
            "quarantined_name": format!("gone.json.quarantined-{}", now),
            "quota_reset": false, "tombstone": true,
            "auth": "none_shadow_untrusted"})).unwrap();
        repair_journal_crashes(&data).unwrap();
        assert!(quota_usage_checked(&data, now).is_ok());
        // Unaudited duplicate-seq + stale-lock asides -> audited.
        fs::write(dir.join(format!(
            "pin-000009-{}-0123456789abcdef.json.duplicate-seq-aside-{}", now, now)),
            b"{}").unwrap();
        fs::write(dir.join(format!(".caller.lock.stale-{}", now)), b"pid=1").unwrap();
        assert!(quota_usage_checked(&data, now).unwrap_err()
            .contains("aside_without_audit_repair_required"));
        repair_journal_crashes(&data).unwrap();
        assert!(quota_usage_checked(&data, now).is_ok(),
            "{:?}", quota_usage_checked(&data, now));
        // Future-mtime lock clear path via repair.
        let lock = dir.join(".caller.lock");
        fs::write(&lock, b"pid=1 acquired_at=1 token=x\n").unwrap();
        std::process::Command::new("touch")
            .args(["-d", &format!("@{}", now + 100_000), lock.to_str().unwrap()])
            .status().unwrap();
        assert!(request_approval(&data, &intent(&designated, "z.txt"))
            .unwrap_err().contains("journal_lock_future_mtime"));
        let fixed = repair_journal_crashes(&data).unwrap();
        assert!(fixed["repaired"].as_array().unwrap().iter()
            .any(|v| v["repair"] == json!("future_mtime_lock_cleared")));
        assert!(quota_usage_checked(&data, now).is_ok());
        // Quarantined pin + live duplicate seq -> recovery moves
        // the live duplicate, fresh pin takes seq+1.
        let (data2, designated2, other2) = dirs("c192qpin");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        let dir2 = caller_journal_dir(&data2);
        let pin_name = fs::read_dir(&dir2).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("pin-")).unwrap();
        fs::copy(dir2.join(&pin_name), dir2.join("pin-copy.json")).unwrap();
        fs::write(dir2.join(&pin_name), b"{corrupt").unwrap();
        record_journal_quarantine(&data2, &pin_name).unwrap();
        fs::rename(dir2.join("pin-copy.json"), dir2.join(&pin_name)).unwrap();
        assert!(pin_history(&data2).unwrap_err()
            .contains("duplicate_pin_seq_recovery_required"));
        recover_duplicate_pin_seq(&data2).unwrap();
        let p2 = pin_designated_dir(&data2, &other2, 5, 262144).unwrap();
        assert_eq!(p2["pin_seq"], json!(2));
        assert!(load_policy(&data2).is_ok());
    }

    #[test]
    fn c192_fencing_no_lock_thread_movement_compare_at_write() {
        let (data, designated, _o) = dirs("c192fence");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        // 194-1 no token, no write (capability is the lock
        // itself); a lock for another journal refuses by name;
        // exemption by name only for reclaim/repair audits.
        let (other_data, _od, _oo) = dirs("c192fence-other");
        let wrong = JournalLock::acquire(&other_data).unwrap();
        assert!(write_exclusive_record(&data, &wrong, "pin-recovery-x.json",
            &json!({})).unwrap_err().contains("journal_lock_wrong_journal"));
        drop(wrong);
        assert!(write_exclusive_record_exempt(&data,
            "pin-recovery-x.json", &json!({}), "lock-reclaim-")
            .unwrap_err().contains("fencing_exemption_not_named"));
        // Ownership survives thread movement: write + drop there.
        let lock = JournalLock::acquire(&data).unwrap();
        let data2 = data.clone();
        std::thread::spawn(move || {
            write_exclusive_record(&data2, &lock, "pin-recovery-moved.json",
                &json!({"auth": "none_shadow_untrusted"})).unwrap();
            drop(lock);
        }).join().unwrap();
        assert!(!caller_journal_dir(&data).join(".caller.lock").exists());
        // Paused holder: generation moves DURING write ->
        // compare-at-write moves record aside, refuses, no live
        // duplicate pin_seq/quota commit.
        let lock = JournalLock::acquire(&data).unwrap();
        let lock_path = caller_journal_dir(&data).join(".caller.lock");
        FENCING_TEST_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move || {
            fs::write(&lock_path, b"pid=1 acquired_at=1 token=successor\n").unwrap();
        })));
        let err = write_exclusive_record(&data, &lock,
            "pin-000777-1-0123456789abcdef.json", &json!({})).unwrap_err();
        assert!(err.contains("fencing_lost"), "{}", err);
        assert!(!caller_journal_dir(&data)
            .join("pin-000777-1-0123456789abcdef.json").exists());
        assert!(fs::read_dir(caller_journal_dir(&data)).unwrap().flatten()
            .any(|e| e.file_name().to_string_lossy()
                .contains("fencing-lost-aside")));
        drop(lock);
        fs::remove_file(caller_journal_dir(&data).join(".caller.lock")).unwrap();
    }

    #[test]
    fn c192_bounded_journal_cap_and_timing_at_cap() {
        let (data, designated, _o) = dirs("c192cap");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let dir = caller_journal_dir(&data);
        let now = utc_now_secs();
        // 194-3 fill EVIDENCE to its cap with tombstone+audit
        // pairs (pin + pairs tombstones = cap; audits sit in
        // their own budget, one slot spare).
        let pairs = JOURNAL_MAX_RECORDS - 1;
        for i in 0..pairs {
            let orig = format!("{:064x}.approval-request.json", i + 1);
            let aside = format!("{}.quarantined-{}", orig, now);
            fs::write(dir.join(&aside), b"{corrupt").unwrap();
            fs::write(dir.join(format!("quarantine-{}-{}-{}.json", now, i, orig)),
                format!("{{\"ts\":{},\"phase\":\"journal-quarantine\",\"original_name\":\"{}\",\"quarantined_name\":\"{}\",\"quota_reset\":false,\"tombstone\":true,\"auth\":\"none_shadow_untrusted\"}}",
                    now, orig, aside)).unwrap();
        }
        // Full operation under lock at cap vs stale-lock budget.
        let t0 = std::time::Instant::now();
        let lock = JournalLock::acquire(&data).unwrap();
        let snap = journal_snapshot(&data).unwrap();
        let usage = quota_usage_checked(&data, now).unwrap();
        let elapsed = t0.elapsed();
        println!("c192 at-cap full op: {} records snapshot+quota in {:?} (stale budget {}s)",
            snap.names.len(), elapsed, STALE_LOCK_SECS);
        assert!(elapsed.as_secs() < STALE_LOCK_SECS / 2,
            "at-cap op {:?} too close to stale budget", elapsed);
        let _ = usage;
        // New evidence record at cap refuses by name; ordinary
        // audit write at the reserve boundary refuses by name
        // (196-4 reserve preserved for repair); a REPAIR audit
        // record is still admitted in the reserved headroom and
        // the snapshot stays readable; the next repair audit
        // past the full audit budget refuses by name; oversized
        // record refuses by name.
        assert!(write_exclusive_record(&data, &lock,
            &format!("{}.approval-request.json", "f".repeat(64)), &json!({}))
            .unwrap_err().contains("journal_record_count_cap_exceeded"));
        assert!(write_exclusive_record(&data, &lock,
            "journal-repair-cap.json",
            &json!({"auth": "none_shadow_untrusted"}))
            .unwrap_err().contains("journal_audit_repair_reserve_preserved"));
        write_exclusive_record_repair(&data, &lock, "journal-repair-cap.json",
            &json!({"auth": "none_shadow_untrusted"})).unwrap();
        assert!(journal_snapshot(&data).is_ok(),
            "audit growth must not brick snapshot readability");
        assert!(write_exclusive_record_repair(&data, &lock,
            "journal-repair-cap2.json",
            &json!({"auth": "none_shadow_untrusted"}))
            .unwrap_err().contains("journal_audit_record_count_cap_exceeded"));
        assert!(write_exclusive_record(&data, &lock, "journal-repair-big.json",
            &json!({"blob": "x".repeat(JOURNAL_MAX_RECORD_BYTES as usize)}))
            .unwrap_err().contains("journal_record_size_cap_exceeded"));
        drop(lock);
        // Snapshot cap: one evidence record past the cap (planted,
        // bypassing the write path) refuses by name.
        fs::write(dir.join("extra1.json"), b"{}").unwrap();
        assert!(journal_snapshot(&data).err().unwrap()
            .contains("journal_record_count_cap_exceeded"));
    }

    // ---- Council 194 conditions 1-4 ----

    #[test]
    fn c194_holder_bound_fencing_same_process_reclaim() {
        let (data, designated, _o) = dirs("c194fence");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let dir = caller_journal_dir(&data);
        // Holder A paused; its lock is reclaimed and holder B
        // (same process) acquires. A's own token no longer
        // matches the lock file: A refuses by name, record not
        // committed, even though a valid lock is held in-process.
        let a = JournalLock::acquire(&data).unwrap();
        fs::rename(dir.join(".caller.lock"),
            dir.join(format!(".caller.lock.stale-{}", utc_now_secs()))).unwrap();
        let b = JournalLock::acquire(&data).unwrap();
        assert!(verify_fencing(&a).unwrap_err().contains("fencing_lost"));
        assert!(write_exclusive_record(&data, &a, "pin-recovery-a.json",
            &json!({"auth": "none_shadow_untrusted"}))
            .unwrap_err().contains("fencing_lost"));
        assert!(!dir.join("pin-recovery-a.json").exists());
        write_exclusive_record(&data, &b, "pin-recovery-b.json",
            &json!({"auth": "none_shadow_untrusted"})).unwrap();
        // Paused holder drop must not delete successor's lock.
        drop(a);
        assert!(dir.join(".caller.lock").exists());
        assert!(verify_fencing(&b).is_ok());
        drop(b);
        assert!(!dir.join(".caller.lock").exists());
    }

    #[test]
    fn c194_repair_never_completes_intent_against_valid_record() {
        let (data, designated, _o) = dirs("c194repair");
        pin_designated_dir(&data, &designated, 50, 262144).unwrap();
        let now = utc_now_secs();
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now).unwrap();
        let dir = caller_journal_dir(&data);
        let pin_name = fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("pin-") && n.ends_with(".json")).unwrap();
        // Planted unauthenticated intents against the VALID
        // decision and the VALID pin (quarantine + pin-recovery).
        for (i, orig) in [decision_name(&hash, 0), pin_name.clone()]
            .iter().enumerate() {
            write_json_file(&dir.join(
                format!("quarantine-{}-{}-{}.json", now, i, orig)),
                &json!({"ts": now, "phase": "journal-quarantine",
                    "original_name": orig,
                    "quarantined_name": format!("{}.quarantined-{}", orig, now),
                    "quota_reset": false, "tombstone": true,
                    "auth": "none_shadow_untrusted"})).unwrap();
        }
        write_json_file(&dir.join(format!("pin-recovery-{}-0.json", now)),
            &json!({"ts": now, "phase": "pin-duplicate-seq-recovery",
                "pin_seq": 1, "original_name": pin_name,
                "aside_name": format!("{}.duplicate-seq-aside-{}", pin_name, now),
                "kept_name": "planted", "evidence_deleted": false,
                "auth": "none_shadow_untrusted"})).unwrap();
        let fixed = repair_journal_crashes(&data).unwrap();
        let steps = fixed["repaired"].as_array().unwrap();
        assert_eq!(steps.iter().filter(|v|
            v["repair"] == json!("quarantine_intent_refused")).count(), 2,
            "{:?}", steps);
        assert!(steps.iter().any(|v|
            v["repair"] == json!("pin_recovery_intent_refused")), "{:?}", steps);
        // Valid pin + decision untouched, journal readable.
        assert!(dir.join(&pin_name).exists());
        assert!(dir.join(decision_name(&hash, 0)).exists());
        assert!(load_policy(&data).is_ok());
        assert!(quota_usage_checked(&data, now).is_ok());
        assert!(journal_snapshot(&data).is_ok());
        assert!(repair_journal_crashes(&data).unwrap()["repaired"]
            .as_array().unwrap().is_empty(), "idempotent");
        // Duplicate seq present, but planted intent names the
        // KEPT (live-policy) pin: repair refuses, kept pin stays,
        // named recovery still works afterwards.
        let (data2, designated2, other2) = dirs("c194kept");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        let dir2 = caller_journal_dir(&data2);
        let kept = fs::read_dir(&dir2).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("pin-") && n.ends_with(".json")).unwrap();
        let pinned_other = fs::canonicalize(&other2).unwrap()
            .to_string_lossy().to_string();
        let h = policy_hash(&pinned_other, 5, 262144, now, 1);
        write_json_file(&dir2.join(format!("pin-000001-{}-{}.json", now, &h[..16])),
            &json!({"class": "shadow-caller-policy",
                "pinned_designated_dir": pinned_other,
                "max_approvals_per_day": 5, "max_content_bytes_per_day": 262144,
                "pinned_at": now, "pin_seq": 1, "policy_hash": h,
                "production_lease_minting": "disabled_shadow_only",
                "auth": "none_shadow_untrusted"})).unwrap();
        write_json_file(&dir2.join(format!("pin-recovery-{}-0.json", now)),
            &json!({"ts": now, "phase": "pin-duplicate-seq-recovery",
                "pin_seq": 1, "original_name": kept,
                "aside_name": format!("{}.duplicate-seq-aside-{}", kept, now),
                "kept_name": "planted", "evidence_deleted": false,
                "auth": "none_shadow_untrusted"})).unwrap();
        let fixed2 = repair_journal_crashes(&data2).unwrap();
        assert!(fixed2["repaired"].as_array().unwrap().iter().any(|v|
            v["repair"] == json!("pin_recovery_intent_refused")),
            "{:?}", fixed2);
        assert!(dir2.join(&kept).exists());
        recover_duplicate_pin_seq(&data2).unwrap();
        assert!(load_policy(&data2).is_ok());
    }

    #[test]
    fn c194_cap_coherence_adversarial_timing_status_repair() {
        let (data, designated, _o) = dirs("c194cap");
        pin_designated_dir(&data, &designated, 50,
            HARD_MAX_CONTENT_BYTES_PER_DAY).unwrap();
        let dir = caller_journal_dir(&data);
        let now = utc_now_secs();
        let old = now - 2 * DAY_SECS;
        // Adversarial distribution: 1200 epochs of ONE hash
        // (request+rejected decision pairs, aged out of quota),
        // tombstone/audit pairs to the evidence cap, audit-heavy
        // repair filler in the audit budget.
        let base = request_approval_at(&data, &intent(&designated, "n.txt"), old)
            .unwrap();
        let hash = base["intent_hash"].as_str().unwrap().to_string();
        let base_rec = read_json_file(&dir.join(request_name(&hash, 0))).unwrap();
        let epochs = 1200u64;
        for e in 0..epochs {
            let mut rec = base_rec.clone();
            rec["epoch"] = json!(e);
            rec["card"]["epoch"] = json!(e);
            rec["card_hash"] =
                json!(sha256_hex(canonical_json(&rec["card"]).as_bytes()));
            if e > 0 {
                fs::write(dir.join(request_name(&hash, e)),
                    serde_json::to_string(&rec).unwrap()).unwrap();
            }
            fs::write(dir.join(decision_name(&hash, e)),
                serde_json::to_string(&json!({
                    "ts": old + 10, "phase": "approval-decision",
                    "intent_hash": hash, "card_hash": rec["card_hash"],
                    "policy_hash": rec["policy_hash"], "epoch": e,
                    "approved": false, "lease_minted": false,
                    "auth": "none_shadow_untrusted",
                    "status": "rejected_no_lease_minted",
                    "full_view_attested": false,
                    "attestation_required": false,
                })).unwrap()).unwrap();
        }
        // Evidence: pin + 2*epochs + pairs = cap - 2 (room for
        // the timed request+decision pair).
        let pairs = JOURNAL_MAX_RECORDS - 2 - 1 - 2 * epochs as usize;
        for i in 0..pairs {
            let orig = format!("{:064x}.approval-request.json", i + 1);
            let aside = format!("{}.quarantined-{}", orig, old);
            fs::write(dir.join(&aside), b"{corrupt").unwrap();
            fs::write(dir.join(format!("quarantine-{}-{}-{}.json", old, i, orig)),
                format!("{{\"ts\":{},\"phase\":\"journal-quarantine\",\"original_name\":\"{}\",\"quarantined_name\":\"{}\",\"quota_reset\":false,\"tombstone\":true,\"auth\":\"none_shadow_untrusted\"}}",
                    old, orig, aside)).unwrap();
        }
        for i in 0..2000usize {
            fs::write(dir.join(format!("journal-repair-{}-{}.json", old, i)),
                format!("{{\"ts\":{},\"phase\":\"journal-quarantine-repair\",\"superseded_audit_name\":\"none-{}\",\"aside_name\":null,\"reason\":\"filler\",\"evidence_deleted\":false,\"auth\":\"none_shadow_untrusted\"}}",
                    old, i)).unwrap();
        }
        // Status live at the evidence cap, no journal errors.
        let st = caller_status(&data);
        assert!(st["journal_errors"].as_array().unwrap().is_empty(),
            "{:?}", st["journal_errors"]);
        assert_eq!(st["decided_approvals"], json!(epochs));
        // Repair live at cap: orphan audit superseded from the
        // audit budget, snapshot stays readable.
        write_json_file(&dir.join(format!("quarantine-{}-0-gone.json", now)),
            &json!({"ts": now, "phase": "journal-quarantine",
                "original_name": "gone.json",
                "quarantined_name": format!("gone.json.quarantined-{}", now),
                "quota_reset": false, "tombstone": true,
                "auth": "none_shadow_untrusted"})).unwrap();
        let fixed = repair_journal_crashes(&data).unwrap();
        assert!(fixed["repaired"].as_array().unwrap().iter().any(|v|
            v["repair"] == json!("orphan_audit_superseded")));
        assert!(journal_snapshot(&data).is_ok());
        // Full request+decision operation at cap vs 120s budget.
        let t0 = std::time::Instant::now();
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap();
        assert_eq!(req["epoch"], json!(epochs));
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), false, now).unwrap();
        let elapsed = t0.elapsed();
        println!("c194 at-cap adversarial request+decision: {:?} (stale budget {}s)",
            elapsed, STALE_LOCK_SECS);
        assert!(elapsed.as_secs() < STALE_LOCK_SECS / 2,
            "at-cap op {:?} too close to stale budget", elapsed);
        // Audit-intent quarantine at the full evidence cap still
        // works (audit budget), status stays readable.
        fs::write(dir.join(request_name(&hash, epochs - 1)), b"{corrupt").unwrap();
        record_journal_quarantine(&data, &request_name(&hash, epochs - 1))
            .unwrap();
        assert!(journal_snapshot(&data).is_ok());
        assert!(caller_status(&data)["journal_errors"]
            .as_array().unwrap().is_empty());
    }

    #[test]
    fn c194_card_converse_exact_and_quota_recomputed() {
        let (data, designated, _o) = dirs("c194card");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let dir = caller_journal_dir(&data);
        // Blind card: 200-char preview claiming 800-byte content
        // in full, no attestation (old chars*4 check passed it).
        let req = request_approval_at(&data, &intent(&designated, "a.txt"), now)
            .unwrap();
        assert_eq!(req["card"]["quota_remaining_trust"],
            json!("estimate_at_request_recomputed_at_decision"));
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        let rp = dir.join(request_name(&hash, 0));
        let mut blind = read_json_file(&rp).unwrap();
        blind["content_len"] = json!(800);
        blind["card"]["content_len"] = json!(800);
        blind["card"]["content_preview"] = json!("a".repeat(200));
        blind["card"]["content_preview_truncated"] = json!(false);
        blind["card"]["requires_full_view_attestation"] = json!(false);
        blind["card_hash"] =
            json!(sha256_hex(canonical_json(&blind["card"]).as_bytes()));
        write_json_file(&rp, &blind).unwrap();
        assert!(verify_request_record(&blind).is_err(), "blind card");
        assert!(quota_usage_checked(&data, now).is_err());
        // Same card with attestation derived-required: readable,
        // unattested decision refuses by name.
        blind["card"]["requires_full_view_attestation"] = json!(true);
        blind["card_hash"] =
            json!(sha256_hex(canonical_json(&blind["card"]).as_bytes()));
        write_json_file(&rp, &blind).unwrap();
        assert!(verify_request_record(&blind).is_ok());
        assert!(record_decision(&data, &hash,
            blind["card_hash"].as_str().unwrap(), true)
            .unwrap_err().contains("full_view_attestation_required"));
        // Escape-sequence preview is not provably full: legit
        // generation derives attestation, attested decision ok.
        let mut it = intent(&designated, "e.txt");
        it.content = "a\u{202e}b".as_bytes().to_vec();
        let req2 = request_approval_at(&data, &it, now).unwrap();
        assert_eq!(req2["card"]["requires_full_view_attestation"], json!(true));
        assert!(record_decision(&data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(), true)
            .unwrap_err().contains("full_view_attestation_required"));
        record_decision_attested(&data,
            req2["intent_hash"].as_str().unwrap(),
            req2["card_hash"].as_str().unwrap(), true, true).unwrap();
        // Quota-remaining inflated within the policy bound is
        // caught by exact recomputation at decision time.
        let (data2, designated2, _o2) = dirs("c194quota");
        pin_designated_dir(&data2, &designated2, 5, 262144).unwrap();
        request_approval_at(&data2, &intent(&designated2, "a.txt"), now).unwrap();
        let r2 = request_approval_at(&data2, &intent(&designated2, "b.txt"),
            now + 10).unwrap();
        let h2 = r2["intent_hash"].as_str().unwrap().to_string();
        let rp2 = caller_journal_dir(&data2).join(request_name(&h2, 0));
        let orig2 = read_json_file(&rp2).unwrap();
        assert_eq!(orig2["card"]["quota_approvals_remaining_after"], json!(3));
        let mut inflated = orig2.clone();
        inflated["card"]["quota_approvals_remaining_after"] = json!(4);
        inflated["card_hash"] =
            json!(sha256_hex(canonical_json(&inflated["card"]).as_bytes()));
        write_json_file(&rp2, &inflated).unwrap();
        assert!(record_decision_at(&data2, &h2,
            inflated["card_hash"].as_str().unwrap(), false, now + 10)
            .unwrap_err().contains("card_quota_remaining_mismatch_recomputed"));
        write_json_file(&rp2, &orig2).unwrap();
        record_decision_at(&data2, &h2,
            orig2["card_hash"].as_str().unwrap(), false, now + 10).unwrap();
    }

    #[test]
    fn c196_preview_bound_to_content_hash() {
        let (data, designated, _o) = dirs("c196preview");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let mut it = intent(&designated, "a.txt");
        it.content = b"hello world".to_vec();
        let req = request_approval_at(&data, &it, now).unwrap();
        // Legit full preview: provably full, no attestation.
        assert_eq!(req["card"]["requires_full_view_attestation"], json!(false));
        assert!(preview_provably_full(&req["card"]));
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        let rp = caller_journal_dir(&data).join(request_name(&hash, 0));
        // Same-length substituted preview, hash binds other
        // content, claiming no attestation: corrupt on read.
        let mut sub = read_json_file(&rp).unwrap();
        sub["card"]["content_preview"] = json!("HELLO WORLD");
        sub["card_hash"] =
            json!(sha256_hex(canonical_json(&sub["card"]).as_bytes()));
        write_json_file(&rp, &sub).unwrap();
        assert!(!preview_provably_full(&sub["card"]));
        assert!(verify_request_record(&sub).is_err(), "substituted preview");
        assert!(quota_usage_checked(&data, now).is_err());
        // With attestation derived-required it is readable, and
        // an unattested decision refuses by name.
        sub["card"]["requires_full_view_attestation"] = json!(true);
        sub["card_hash"] =
            json!(sha256_hex(canonical_json(&sub["card"]).as_bytes()));
        write_json_file(&rp, &sub).unwrap();
        assert!(verify_request_record(&sub).is_ok());
        assert!(record_decision(&data, &hash,
            sub["card_hash"].as_str().unwrap(), true)
            .unwrap_err().contains("full_view_attestation_required"));
        record_decision_attested(&data, &hash,
            sub["card_hash"].as_str().unwrap(), true, true).unwrap();
    }

    #[test]
    fn c196_repair_rename_names_canonical_no_traversal() {
        let (data, designated, _o) = dirs("c196names");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let dir = caller_journal_dir(&data);
        let policy_before = fs::read(policy_path(&data)).unwrap();
        // Corrupt record + planted audit whose aside traverses
        // over the sealed policy: repair must refuse by name
        // (supersede), never rename onto the policy.
        let orig = format!("{}.approval-request.json", "a".repeat(64));
        fs::write(dir.join(&orig), b"{corrupt").unwrap();
        write_json_file(&dir.join(format!("quarantine-{}-0-{}.json", now, orig)),
            &json!({"ts": now, "phase": "journal-quarantine",
                "original_name": orig,
                "quarantined_name": "../hand.caller-policy.json",
                "quota_reset": false, "tombstone": true,
                "auth": "none_shadow_untrusted"})).unwrap();
        // Planted pin-recovery with traversal aside against the
        // sole valid pin.
        let pin_name = fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("pin-") && n.ends_with(".json")).unwrap();
        write_json_file(&dir.join(format!("pin-recovery-{}-0.json", now)),
            &json!({"ts": now, "phase": "pin-duplicate-seq-recovery",
                "pin_seq": 1, "original_name": pin_name,
                "aside_name": "../hand.caller-policy.json",
                "kept_name": "planted", "evidence_deleted": false,
                "auth": "none_shadow_untrusted"})).unwrap();
        let fixed = repair_journal_crashes(&data).unwrap();
        let steps = fixed["repaired"].as_array().unwrap();
        assert!(steps.iter().any(|v|
            v["repair"] == json!("quarantine_intent_refused")), "{:?}", steps);
        assert!(steps.iter().any(|v|
            v["repair"] == json!("pin_recovery_intent_refused")), "{:?}", steps);
        assert_eq!(fs::read(policy_path(&data)).unwrap(), policy_before,
            "policy untouched");
        assert!(dir.join(&orig).exists(), "corrupt record not renamed");
        assert!(dir.join(&pin_name).exists(), "valid pin not moved");
        assert!(load_policy(&data).is_ok());
        assert!(journal_snapshot(&data).is_ok(), "snapshot readable");
        assert!(repair_journal_crashes(&data).unwrap()["repaired"]
            .as_array().unwrap().is_empty(), "idempotent");
        // Legit quarantine still completes under canonical names.
        record_journal_quarantine(&data, &orig).unwrap();
        assert!(journal_snapshot(&data).is_ok());
    }

    #[test]
    fn c196_shared_validated_trust_and_revalidation_despite_audit() {
        let (data, designated, _o) = dirs("c196trust");
        pin_designated_dir(&data, &designated, 50, 262144).unwrap();
        let now = utc_now_secs();
        let dir = caller_journal_dir(&data);
        let req = request_approval_at(&data, &intent(&designated, "n.txt"), now)
            .unwrap();
        let hash = req["intent_hash"].as_str().unwrap().to_string();
        record_decision_at(&data, &hash,
            req["card_hash"].as_str().unwrap(), true, now).unwrap();
        let pin_name = fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.starts_with("pin-") && n.ends_with(".json")).unwrap();
        // Planted tombstone+audit pair over the VALID decision
        // and a planted duplicate-seq aside+audit over the VALID
        // sole pin: audit presence must not legitimize either.
        let dec = decision_name(&hash, 0);
        let dec_aside = format!("{}.quarantined-{}", dec, now);
        fs::rename(dir.join(&dec), dir.join(&dec_aside)).unwrap();
        write_json_file(&dir.join(format!("quarantine-{}-0-{}.json", now, dec)),
            &json!({"ts": now, "phase": "journal-quarantine",
                "original_name": dec, "quarantined_name": dec_aside,
                "quota_reset": false, "tombstone": true,
                "auth": "none_shadow_untrusted"})).unwrap();
        let pin_aside = format!("{}.duplicate-seq-aside-{}", pin_name, now);
        fs::rename(dir.join(&pin_name), dir.join(&pin_aside)).unwrap();
        write_json_file(&dir.join(format!("pin-recovery-{}-0.json", now)),
            &json!({"ts": now, "phase": "pin-duplicate-seq-recovery",
                "pin_seq": 1, "original_name": pin_name,
                "aside_name": pin_aside, "kept_name": "planted",
                "evidence_deleted": false,
                "auth": "none_shadow_untrusted"})).unwrap();
        // Inconsistent planted supersede (wrong phase/keys)
        // claiming to supersede a real audit: trusted nowhere.
        write_json_file(&dir.join(format!("journal-repair-{}-9.json", now)),
            &json!({"phase": "bogus",
                "superseded_audit_name":
                    format!("quarantine-{}-0-{}.json", now, dec)})).unwrap();
        let fixed = repair_journal_crashes(&data).unwrap();
        let steps = fixed["repaired"].as_array().unwrap();
        assert!(steps.iter().any(|v|
            v["repair"] == json!("tombstone_of_valid_record_restored")),
            "{:?}", steps);
        assert!(steps.iter().any(|v|
            v["repair"] == json!("duplicate_seq_aside_of_valid_pin_restored")),
            "{:?}", steps);
        assert!(dir.join(&dec).exists(), "valid decision restored");
        assert!(dir.join(&pin_name).exists(), "valid pin restored");
        assert!(load_policy(&data).is_ok());
        assert!(journal_snapshot(&data).is_ok());
        assert!(quota_usage_checked(&data, now).is_ok());
        assert!(repair_journal_crashes(&data).unwrap()["repaired"]
            .as_array().unwrap().is_empty(), "idempotent");
        // A legit quarantine of a corrupt record stays quarantined.
        let bad = format!("{}.approval-request.json", "b".repeat(64));
        fs::write(dir.join(&bad), b"{corrupt").unwrap();
        record_journal_quarantine(&data, &bad).unwrap();
        assert!(repair_journal_crashes(&data).unwrap()["repaired"]
            .as_array().unwrap().is_empty(), "corrupt stays tombstoned");
        assert!(journal_snapshot(&data).is_ok());
    }

    #[test]
    fn c196_repair_reserve_inside_audit_budget() {
        let (data, designated, _o) = dirs("c196reserve");
        pin_designated_dir(&data, &designated, 5, 262144).unwrap();
        let now = utc_now_secs();
        let dir = caller_journal_dir(&data);
        // Legitimate audit growth to the reserve boundary.
        let boundary = JOURNAL_MAX_AUDIT_RECORDS
            - JOURNAL_AUDIT_REPAIR_RESERVE_RECORDS;
        for i in 0..boundary {
            fs::write(dir.join(format!("journal-repair-{}-{}.json", now, i)),
                format!("{{\"ts\":{},\"phase\":\"journal-quarantine-repair\",\"superseded_audit_name\":\"none-{}\",\"aside_name\":null,\"reason\":\"filler\",\"evidence_deleted\":false,\"auth\":\"none_shadow_untrusted\"}}",
                    now, i)).unwrap();
        }
        // Ordinary quarantine intent cannot consume the reserve.
        let bad = format!("{}.approval-request.json", "c".repeat(64));
        fs::write(dir.join(&bad), b"{corrupt").unwrap();
        assert!(record_journal_quarantine(&data, &bad).unwrap_err()
            .contains("journal_audit_repair_reserve_preserved"));
        assert!(dir.join(&bad).exists(), "not renamed without audit");
        // Exempt reclaim audit cannot consume it either.
        assert!(write_exclusive_record_exempt(&data,
            &format!("lock-reclaim-{}-0.json", now),
            &json!({"ts": now, "phase": "stale-lock-reclaim",
                "stale_age_secs": 0,
                "evidence_file": format!(".caller.lock.stale-{}", now),
                "auth": "none_shadow_untrusted"}), "lock-reclaim-")
            .unwrap_err().contains("journal_audit_repair_reserve_preserved"));
        // Repair still un-bricks from the reserve: orphan audit
        // planted past the boundary is superseded by repair.
        write_json_file(&dir.join(format!("quarantine-{}-0-gone.json", now)),
            &json!({"ts": now, "phase": "journal-quarantine",
                "original_name": "gone.json",
                "quarantined_name": format!("gone.json.quarantined-{}", now),
                "quota_reset": false, "tombstone": true,
                "auth": "none_shadow_untrusted"})).unwrap();
        let fixed = repair_journal_crashes(&data).unwrap();
        assert!(fixed["repaired"].as_array().unwrap().iter().any(|v|
            v["repair"] == json!("orphan_audit_superseded")), "{:?}", fixed);
        assert!(journal_snapshot(&data).is_ok());
    }
}
