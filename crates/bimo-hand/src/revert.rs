//! Revert (council condition 5, partly).
//!
//! Every command records a revert plan at enqueue time, before execution,
//! in its queue line. Reversibility is verified at registration where it
//! is checkable: install records a winget id or an uninstaller path;
//! organize records the original paths + checksums; download / convert
//! record the output path.
//!
//! Revert is AUTOMATIC only for safe proven-reversible cases (download:
//! delete the output; convert: delete the output). An EXPLICIT `revert
//! <id>` is needed for install and for every dangerous case. NEVER
//! automatic on an unknown-cause failure.
//!
//! A failed revert => state `revert_failed` + an escalation file
//! (`hand.revert-failed-<id>.json`) + an alert.

use crate::queue::Command;
use crate::{alert_event, file_sha256, utc_now_secs, write_json_file};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// Outcome of [`revert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertOutcome {
    Reverted,
    Failed(String),
    NotReversible(String),
}

/// Check the revert plan at registration time, where checkable.
/// - download / convert: an `output` path is recorded.
/// - install: a winget id or an uninstaller path is recorded.
/// - organize: a `moves` list with original paths + checksums.
/// - transfer: `source` + `destination` (+ `source_checksum`).
/// - update (council 28 cond. 3): winget id + old version + a revert
///   target that is available (old version still published per the
///   stored plan — re-read, not re-verified live, at execution:
///   council 34 cond. 3, struck c80) or a saved official installer
///   (path + sha256).
///   A plan with neither is `revert-unverifiable` — valid as a plan
///   (it is recorded), but the command does NOT execute without
///   Yassin's explicit approval (executor gate).
pub fn verify_revert_plan(cmd: &Command) -> bool {
    let plan = &cmd.revert_plan;
    match cmd.kind.as_str() {
        "download" | "convert" => plan.get("output").and_then(|v| v.as_str()).is_some(),
        "install" => {
            plan.get("winget_id").and_then(|v| v.as_str()).is_some()
                || plan.get("uninstaller").and_then(|v| v.as_str()).is_some()
                // §42.1 (C4(a)): a measured product_code is a valid
                // revert plan for an install command.
                || plan.get("product_code").and_then(|v| v.as_str()).is_some()
        }
        "update" => {
            let has_id = plan
                .get("winget_id")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_old = plan
                .get("old_version")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            has_id
                && has_old
                && crate::update::revert_availability(plan)
                    != crate::update::RevertAvailability::Unverifiable
        }
        "organize" => match plan.get("moves").and_then(|v| v.as_array()) {
            Some(moves) => moves.iter().all(|m| {
                m.get("from").and_then(|v| v.as_str()).is_some()
                    && m.get("checksum").and_then(|v| v.as_str()).is_some()
            }),
            None => false,
        },
        "transfer" => {
            plan.get("source").and_then(|v| v.as_str()).is_some()
                && plan.get("destination").and_then(|v| v.as_str()).is_some()
        }
        _ => false,
    }
}

/// Council 156 condition 3 (cycle 358): while a `revert_failed` is
/// unacknowledged, this block file exists in the data dir and the
/// executor refuses every mutating command. Only Yassin's explicit
/// acknowledgement ([`acknowledge_revert_failed`]) removes it — a
/// half-reverted state is never built on silently.
pub const REVERT_BLOCK_FILE: &str = "hand.revert-block.json";

/// Command kinds that change the device. A mutating command is refused
/// while a revert failure is unacknowledged; read-only kinds (none in
/// the queue today) would not be. Unknown kinds are treated as mutating
/// (fail-closed).
pub fn is_mutating_kind(kind: &str) -> bool {
    !matches!(kind, "ping" | "heartbeat" | "status")
}

/// What a failed revert actually left behind, in Yassin's language.
/// `device_safe`: `Some(true)` only when the failure left nothing
/// running and nothing half-installed that we know of; `None` = not
/// proven, and the Arabic text says so instead of guessing.
#[derive(Debug, Clone, Default)]
pub struct RevertFailureReport {
    pub reverted: Vec<String>,
    pub not_reverted: Vec<String>,
    pub device_safe: Option<bool>,
}

/// Write the escalation file for a failed revert and return its path.
/// Council 156 condition 3: the file carries a visible Arabic state —
/// what reverted, what did not, whether the device is safe, and the
/// next step — and raises the mutating-command block until Yassin
/// acknowledges it. T5 tests this CONTENT, not mere file existence.
pub fn write_revert_failed_detailed(
    data_dir: &Path,
    cmd: &Command,
    reason: &str,
    report: &RevertFailureReport,
) -> PathBuf {
    let path = data_dir.join(format!("hand.revert-failed-{}.json", cmd.id));
    let device_safe_ar = match report.device_safe {
        Some(true) => "الجهاز آمن: حتى حاجة ما خدامة وحتى تثبيت ما بقى نصّو.",
        Some(false) => "الجهاز ماشي مؤكد آمن: خاصك تشوف الحالة قبل أي أمر جديد.",
        None => "سلامة الجهاز ما متأكدش منها: تعامل معاها بحذر حتى تشوفها.",
    };
    let ts = utc_now_secs();
    // Council 162 condition 3: the acknowledgement is bound to this
    // exact failure — id + checksum of the surfaced state + expiry.
    // A replayed, tampered, or expired ack must fail (T9).
    let ack_expires_ts = ts + ACK_TTL_SECS;
    let visible_ar = json!({
            "title": "الرجوع ما كملش",
            "what_reverted": if report.reverted.is_empty() {
                "حتى حاجة ما رجعات.".to_string()
            } else {
                format!("رجع: {}", report.reverted.join("، "))
            },
            "what_not_reverted": if report.not_reverted.is_empty() {
                "ما معروفش شنو بقى بالضبط.".to_string()
            } else {
                format!("ما رجعش: {}", report.not_reverted.join("، "))
            },
            "device_safe": device_safe_ar,
            "next_step": "الأوامر اللي كتبدّل الجهاز محبوسة حتى تأكد أنت بلي شفتي هاد الحالة. من بعد التأكيد، الرجوع يقدر يتعاود بأمان: ما غاديش يمسح تعديلات درتيها أنت من بعد.",
        });
    let ack_checksum = ack_checksum(&cmd.id, &cmd.kind, reason, ts, ack_expires_ts, &visible_ar);
    let value = json!({
        "ts": ts,
        "id": cmd.id,
        "kind": cmd.kind,
        "reason": reason,
        "state": "revert_failed",
        "acknowledged": false,
        "blocks_mutating": true,
        "reverted": report.reverted,
        "not_reverted": report.not_reverted,
        "device_safe": report.device_safe,
        "ack_checksum": ack_checksum,
        "ack_expires_ts": ack_expires_ts,
        "visible_ar": visible_ar,
    });
    let _ = write_json_file(&path, &value);
    let block = json!({
        "ts": ts,
        "id": cmd.id,
        "kind": cmd.kind,
        "reason": reason,
        "ack_checksum": ack_checksum,
        "ack_expires_ts": ack_expires_ts,
        "escalation_file": path.to_string_lossy(),
    });
    let _ = write_json_file(&data_dir.join(REVERT_BLOCK_FILE), &block);
    path
}

/// Write the escalation file for a failed revert and return its path.
pub fn write_revert_failed(data_dir: &Path, cmd: &Command, reason: &str) -> PathBuf {
    write_revert_failed_detailed(data_dir, cmd, reason, &failure_report(cmd))
}

/// Derive what reverted / what did not from the plan paths' live state.
fn failure_report(cmd: &Command) -> RevertFailureReport {
    let mut report = RevertFailureReport::default();
    let plan = &cmd.revert_plan;
    match cmd.kind.as_str() {
        "download" | "convert" => {
            if let Some(out) = plan.get("output").and_then(|v| v.as_str()) {
                if Path::new(out).exists() {
                    report.not_reverted.push(out.to_string());
                } else {
                    report.reverted.push(out.to_string());
                }
            }
            report.device_safe = Some(true);
        }
        "transfer" => {
            let source = plan.get("source").and_then(|v| v.as_str());
            let destination = plan.get("destination").and_then(|v| v.as_str());
            if let Some(s) = source {
                if Path::new(s).exists() {
                    report.reverted.push(s.to_string());
                } else {
                    report.not_reverted.push(s.to_string());
                }
            }
            if let Some(d) = destination {
                if Path::new(d).exists() {
                    report.not_reverted.push(d.to_string());
                }
            }
            report.device_safe = Some(true);
        }
        _ => {
            report
                .not_reverted
                .push(format!("{}:{}", cmd.kind, cmd.id));
            report.device_safe = None;
        }
    }
    report
}

/// How long a surfaced revert_failed acknowledgement stays valid.
/// After expiry the ack fails and the state must be re-surfaced
/// (a fresh write_revert_failed) — a stale ack never unblocks.
pub const ACK_TTL_SECS: u64 = 7 * 24 * 3600;

fn ack_checksum(
    id: &str,
    kind: &str,
    reason: &str,
    ts: u64,
    ack_expires_ts: u64,
    visible_ar: &serde_json::Value,
) -> String {
    crate::sha256_hex(
        crate::canonical_json(&json!({
            "id": id, "kind": kind, "reason": reason, "ts": ts,
            "ack_expires_ts": ack_expires_ts, "visible_ar": visible_ar,
        }))
        .as_bytes(),
    )
}

/// The active mutating-command block, if a revert failure is still
/// unacknowledged. A block file that exists but cannot be parsed
/// still blocks (fail-closed after a torn write / crash): it
/// surfaces as id `unknown-corrupt`, ack-bound to the file bytes.
pub fn mutating_block(data_dir: &Path) -> Option<serde_json::Value> {
    let path = data_dir.join(REVERT_BLOCK_FILE);
    if !path.exists() {
        return None;
    }
    match crate::read_json_file(&path) {
        Some(v) if v.get("id").and_then(|i| i.as_str()).is_some() => Some(v),
        _ => {
            let bytes = fs::read(&path).unwrap_or_default();
            Some(json!({
                "id": "unknown-corrupt",
                "corrupt": true,
                "ack_checksum": crate::sha256_hex(&bytes),
                "ack_expires_ts": u64::MAX,
            }))
        }
    }
}

/// What the surface shows Yassin for acknowledgement: the id, the
/// checksum binding the ack to this exact surfaced state, and the
/// expiry. `None` when no block is up.
pub fn revert_ack_challenge(data_dir: &Path) -> Option<serde_json::Value> {
    // Council 164 condition 4: an expired ack re-surfaces (same id,
    // fresh expiry) instead of locking Yassin out until manual file
    // deletion teaches a bypass. Block is held throughout.
    // Council 166 condition 4: a failed re-surface write keeps the
    // expired challenge; the block itself never lifts either way,
    // and the failure is named in the log instead of swallowed.
    if let Err(e) = resurface_expired_ack(data_dir, utc_now_secs()) {
        crate::append_log_line(data_dir, "hand.log.jsonl", &json!({"event": "resurface_ack_failed", "error": e}));
    }
    let block = mutating_block(data_dir)?;
    let (checksum, expires) = block_ack_binding(data_dir, &block);
    Some(json!({
        "id": block.get("id"),
        "ack_checksum": checksum,
        "ack_expires_ts": expires,
    }))
}

/// The (checksum, expiry) an ack must present for this block. Blocks
/// written before council 162 carry neither field; theirs is derived
/// from the escalation file so an old block stays ackable exactly
/// once, bound the same way.
fn block_ack_binding(data_dir: &Path, block: &serde_json::Value) -> (String, u64) {
    if let (Some(c), Some(e)) = (
        block.get("ack_checksum").and_then(|v| v.as_str()),
        block.get("ack_expires_ts").and_then(|v| v.as_u64()),
    ) {
        return (c.to_string(), e);
    }
    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
    let ts = block.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
    let expires = ts + ACK_TTL_SECS;
    let escalation = crate::read_json_file(
        &data_dir.join(format!("hand.revert-failed-{}.json", id)),
    )
    .unwrap_or(serde_json::Value::Null);
    let checksum = ack_checksum(
        id,
        block.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
        block.get("reason").and_then(|v| v.as_str()).unwrap_or(""),
        ts,
        expires,
        escalation.get("visible_ar").unwrap_or(&serde_json::Value::Null),
    );
    (checksum, expires)
}

/// Council 164 condition 4 (idea M3): if the surfaced ack expired,
/// re-surface the SAME failure id with a fresh expiry + checksum in
/// both the block and escalation files; the block never lifts during
/// re-surfacing and the old (expired) ack stays invalid. Returns the
/// fresh challenge, or None when nothing needed re-surfacing.
pub fn resurface_expired_ack(data_dir: &Path, now_secs: u64) -> Result<Option<serde_json::Value>, String> {
    let Some(block) = mutating_block(data_dir) else { return Ok(None) };
    if block.get("corrupt").and_then(|c| c.as_bool()) == Some(true) {
        return Ok(None);
    }
    let (old_checksum, old_expiry) = block_ack_binding(data_dir, &block);
    if now_secs <= old_expiry {
        return Ok(None);
    }
    let Some(id) = block.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
        return Ok(None);
    };
    let kind = block.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let reason = block.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let escalation_path = data_dir.join(format!("hand.revert-failed-{}.json", id));
    let mut escalation = crate::read_json_file(&escalation_path).unwrap_or(json!({}));
    let visible_ar = escalation.get("visible_ar").cloned().unwrap_or(serde_json::Value::Null);
    let expires = now_secs + ACK_TTL_SECS;
    let checksum = ack_checksum(&id, &kind, &reason, now_secs, expires, &visible_ar);
    let mut new_block = block.clone();
    new_block["ts"] = json!(now_secs);
    new_block["ack_checksum"] = json!(checksum);
    new_block["ack_expires_ts"] = json!(expires);
    new_block["resurfaced_from_expiry"] = json!(old_expiry);
    new_block["resurfaced_from_checksum"] = json!(old_checksum);
    write_json_file(&data_dir.join(REVERT_BLOCK_FILE), &new_block)
        .map_err(|e| format!("resurface_block_write_failed:{}", e))?;
    escalation["ack_checksum"] = json!(checksum);
    escalation["ack_expires_ts"] = json!(expires);
    escalation["resurfaced_ts"] = json!(now_secs);
    escalation["blocks_mutating"] = json!(true);
    write_json_file(&escalation_path, &escalation)
        .map_err(|e| format!("resurface_escalation_write_failed:{}", e))?;
    Ok(Some(json!({"id": id, "ack_checksum": checksum, "ack_expires_ts": expires})))
}

/// Bound acknowledgement (council 162 condition 3): lifts the block
/// only when id, checksum, and expiry all match the surfaced state
/// and the ack has not expired. Wrong id, tampered checksum, wrong
/// or passed expiry, and replay (block already gone) all fail.
pub fn acknowledge_revert_failed_bound(
    data_dir: &Path,
    id: &str,
    checksum: &str,
    ack_expires_ts: u64,
    now_secs: u64,
) -> Result<(), String> {
    let Some(block) = mutating_block(data_dir) else {
        return Err("ack_no_block".to_string());
    };
    if block.get("id").and_then(|v| v.as_str()) != Some(id) {
        return Err("ack_wrong_id".to_string());
    }
    let (expected_checksum, expected_expiry) = block_ack_binding(data_dir, &block);
    if checksum != expected_checksum {
        return Err("ack_checksum_mismatch".to_string());
    }
    if ack_expires_ts != expected_expiry {
        return Err("ack_expiry_mismatch".to_string());
    }
    if now_secs > expected_expiry {
        return Err("ack_expired".to_string());
    }
    let escalation = data_dir.join(format!("hand.revert-failed-{}.json", id));
    if let Some(mut value) = crate::read_json_file(&escalation) {
        value["acknowledged"] = json!(true);
        value["blocks_mutating"] = json!(false);
        value["acknowledged_ts"] = json!(now_secs);
        let _ = write_json_file(&escalation, &value);
    }
    if fs::remove_file(data_dir.join(REVERT_BLOCK_FILE)).is_ok() {
        Ok(())
    } else {
        Err("ack_block_remove_failed".to_string())
    }
}

/// Yassin's explicit acknowledgement of one revert failure, via the
/// bound path: reads the current challenge and presents it back.
/// External surfaces should present the challenge they showed him
/// through [`acknowledge_revert_failed_bound`] directly, so a state
/// that changed after surfacing cannot be acked blind.
pub fn acknowledge_revert_failed(data_dir: &Path, id: &str) -> bool {
    let Some(challenge) = revert_ack_challenge(data_dir) else {
        return false;
    };
    let checksum = challenge["ack_checksum"].as_str().unwrap_or("");
    let expires = challenge["ack_expires_ts"].as_u64().unwrap_or(0);
    acknowledge_revert_failed_bound(data_dir, id, checksum, expires, utc_now_secs()).is_ok()
}

/// Run the revert for one command. A failure also writes the escalation
/// file and an alert (the caller marks the state `revert_failed`).
pub fn revert(cmd: &Command, data_dir: &Path) -> RevertOutcome {
    let outcome = match cmd.kind.as_str() {
        "download" | "convert" => revert_delete_output(cmd),
        "transfer" => revert_transfer(cmd),
        "update" => {
            // Council 28 cond. 3: an `update` revert is a winget
            // reinstall of the OLD version, executed through the
            // supervisor like any command — winget has no in-process
            // API, so this library function cannot perform it. The
            // worker builds the request with
            // `executor::revert_update_request` and executes it via
            // the supervisor; `revert()` reports that explicitly
            // instead of faking an in-process revert.
            RevertOutcome::NotReversible(
                "update revert runs as a supervisor winget command; build it with executor::revert_update_request".to_string(),
            )
        }
        "organize" => {
            // v1 organize is propose-only: nothing ever moved, so there
            // is nothing to undo.
            RevertOutcome::Reverted
        }
        "install" => revert_install(cmd),
        other => RevertOutcome::NotReversible(format!("no revert for kind {}", other)),
    };
    if let RevertOutcome::Failed(reason) = &outcome {
        write_revert_failed(data_dir, cmd, reason);
        let _ = alert_event(
            data_dir,
            "revert-failed",
            json!({"id": cmd.id, "kind": cmd.kind, "reason": reason}),
        );
    }
    outcome
}

fn revert_delete_output(cmd: &Command) -> RevertOutcome {
    let output = cmd
        .revert_plan
        .get("output")
        .and_then(|v| v.as_str())
        .or_else(|| cmd.args.get("output").and_then(|v| v.as_str()));
    match output {
        None => RevertOutcome::Failed("no output path in revert plan".to_string()),
        Some(path) => {
            let p = Path::new(path);
            // Council 156 condition 3: never delete Yassin's own later
            // edit. When the plan recorded the output checksum and the
            // file no longer matches it, the file was changed after the
            // command — refuse and leave it exactly as it is.
            if p.exists() {
                if let Some(expected) = cmd
                    .revert_plan
                    .get("output_checksum")
                    .and_then(|v| v.as_str())
                {
                    match file_sha256(p) {
                        Ok(actual) if actual == expected => {}
                        Ok(_) => {
                            return RevertOutcome::Failed(
                                "output changed since the command (later edit); refusing to delete it"
                                    .to_string(),
                            );
                        }
                        Err(e) => {
                            return RevertOutcome::Failed(format!(
                                "checksum output before deleting: {}",
                                e
                            ));
                        }
                    }
                }
            }
            if p.exists() {
                match fs::remove_file(p) {
                    Ok(()) => RevertOutcome::Reverted,
                    Err(e) => RevertOutcome::Failed(format!("delete output: {}", e)),
                }
            } else {
                // Nothing to delete: the output is already gone.
                RevertOutcome::Reverted
            }
        }
    }
}

fn revert_transfer(cmd: &Command) -> RevertOutcome {
    let plan = &cmd.revert_plan;
    let source = plan.get("source").and_then(|v| v.as_str());
    let destination = plan.get("destination").and_then(|v| v.as_str());
    let expected = plan.get("source_checksum").and_then(|v| v.as_str());
    let (source, destination) = match (source, destination) {
        (Some(s), Some(d)) => (Path::new(s), Path::new(d)),
        _ => return RevertOutcome::Failed("transfer revert plan is incomplete".to_string()),
    };
    if destination.exists() && !source.exists() {
        // Council 156 condition 3: if the destination content no longer
        // matches the plan checksum, it carries a later edit — moving
        // it back would overwrite the original state with edited
        // content and destroy the edit's context. Refuse, keep it.
        if let Some(expected) = expected {
            match file_sha256(destination) {
                Ok(actual) if actual == expected => {}
                Ok(_) => {
                    return RevertOutcome::Failed(
                        "destination changed since the command (later edit); refusing to move it back"
                            .to_string(),
                    );
                }
                Err(e) => {
                    return RevertOutcome::Failed(format!(
                        "checksum destination before moving back: {}",
                        e
                    ));
                }
            }
        }
        // The transfer moved the file: move it back and verify.
        // Council 62 condition 4 (cycle 124 — the swap happens BEFORE
        // any `organize` execution): the old code was rename-only
        // (same disk). A cross-disk move can never be reverted by
        // rename, so the fallback is copy back -> verify the hash ->
        // delete the destination ONLY after verification.
        if let Err(e) = move_file_back(destination, source) {
            return RevertOutcome::Failed(e);
        }
    } else if destination.exists() && source.exists() {
        // The transfer copied the file: drop the copy.
        // Council 63 cond 1: verify the SOURCE hash BEFORE deleting
        // the destination copy. If the source is tampered, the copy
        // may be the only good version — deleting it first would be
        // final data loss. With no checksum in the plan there is
        // nothing to verify against, and the copy is dropped as before.
        if let Some(expected) = expected {
            match file_sha256(source) {
                Ok(actual) if actual == expected => {}
                Ok(actual) => {
                    return RevertOutcome::Failed(format!(
                        "source checksum mismatch before dropping copy: {} != {}",
                        actual, expected
                    ));
                }
                Err(e) => {
                    return RevertOutcome::Failed(format!(
                        "checksum source before dropping copy: {}",
                        e
                    ));
                }
            }
        }
        if fs::remove_file(destination).is_err() {
            return RevertOutcome::Failed("could not delete the transferred copy".into());
        }
    } else if !destination.exists() && source.exists() {
        // Already reverted (a retried revert): nothing to move back.
        // Idempotent by design — a second `revert` must not fail.
    } else {
        return RevertOutcome::Failed("neither the source nor the destination exists".into());
    }
    if let Some(expected) = expected {
        match file_sha256(source) {
            Ok(actual) if actual == expected => RevertOutcome::Reverted,
            Ok(actual) => RevertOutcome::Failed(format!(
                "checksum mismatch after revert: {} != {}",
                actual, expected
            )),
            Err(e) => RevertOutcome::Failed(format!("checksum after revert: {}", e)),
        }
    } else {
        RevertOutcome::Reverted
    }
}

/// Move `from` back to `to`, across disks if needed: rename first
/// (same-disk atomic path); on a cross-device rename failure, copy
/// the file, verify its hash against `expected` when given, and delete
/// the source ONLY after verification. `from` must exist, `to` must
/// not exist — the caller checks that.
pub fn move_file_back(from: &Path, to: &Path) -> Result<(), String> {
    move_file_back_with_hash(from, to, None)
}

/// Same as [`move_file_back`], with a hash the copied-back file must
/// match before its source is deleted.
pub fn move_file_back_with_hash(
    from: &Path,
    to: &Path,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    match fs::rename(from, to) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {}
        Err(e) => {
            // A non-cross-device rename failure is still retried via
            // the copy path only when the source is intact — but a
            // rename that failed for another reason (locked file,
            // permissions) must not be papered over by a copy that
            // then deletes the source. Fail loudly instead.
            return Err(format!("could not move file back to its original path: {}", e));
        }
    }
    // Cross-device fallback: copy -> verify -> delete source.
    let _ = fs::remove_file(to);
    fs::copy(from, to)
        .map_err(|e| format!("copy back across disks: {}", e))?;
    if let Some(expected) = expected_sha256 {
        match file_sha256(to) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => {
                let _ = fs::remove_file(to);
                return Err(format!(
                    "checksum mismatch on copy back: {} != {}",
                    actual, expected
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(to);
                return Err(format!("checksum after copy back: {}", e));
            }
        }
    }
    fs::remove_file(from)
        .map_err(|e| format!("delete source after verified copy back: {}", e))?;
    Ok(())
}

fn revert_install(cmd: &Command) -> RevertOutcome {
    // (1) Slice path (§31.2 as corrected by §45.2): a measured
    // product_code uninstalls through the SINGLE mechanism
    // ensure_product_absent — which re-calls uninstall_product every
    // iteration inside its own 60 s loop. No second wait loop here, no
    // direct uninstall_product call from 8.12 (option (b) stays rejected).
    // A single stuck MsiConfigureProductW call can exceed the 60 s
    // inner wait; the OUTER 600 s bound is enforced by the caller
    // (8.12 runs revert() in a thread + join timeout, §45.9.5), not here.
    let product_code = cmd
        .args
        .get("product_code")
        .and_then(|v| v.as_str())
        .or_else(|| cmd.revert_plan.get("product_code").and_then(|v| v.as_str()));
    if let Some(code) = product_code {
        let name_substring = cmd
            .args
            .get("name_substring")
            .and_then(|v| v.as_str())
            .or_else(|| cmd.revert_plan.get("name_substring").and_then(|v| v.as_str()))
            .unwrap_or("");
        let v = crate::msi::ensure_product_absent(Some(code), name_substring, 60_000);
        let absent = v
            .get("product_absent")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        if absent {
            return RevertOutcome::Reverted;
        }
        return match v.get("uninstall_return_code").and_then(|x| x.as_u64()) {
            Some(1618) => RevertOutcome::Failed("msi-busy".to_string()),
            // §45.9.5: uninstall claimed success (rc 0) yet the product
            // is still present — a contradiction with its own name.
            Some(0) => RevertOutcome::Failed("msi-still-present".to_string()),
            Some(rc) => RevertOutcome::Failed(format!("msi-uninstall-failed:{}", rc)),
            // Defensive branch: the current code always sets a code when
            // the product was found; null means the value is missing.
            None => RevertOutcome::Failed("msi-unknown".to_string()),
        };
    }
    // (2) A simulated broken uninstall record (the 8.3 proof) is an explicit
    // marker in the command arguments — preserved verbatim.
    if cmd
        .args
        .get("uninstaller_missing")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return RevertOutcome::Failed("uninstaller record is missing".to_string());
    }
    let uninstaller = cmd
        .revert_plan
        .get("uninstaller")
        .and_then(|v| v.as_str())
        .or_else(|| cmd.args.get("uninstaller").and_then(|v| v.as_str()));
    match uninstaller {
        None => RevertOutcome::Failed("no uninstaller recorded in the revert plan".into()),
        Some(path) => {
            if !Path::new(path).exists() {
                return RevertOutcome::Failed(format!(
                    "uninstaller record is missing: {}",
                    path
                ));
            }
            // v1 test apps record an installed marker file; removing it
            // is the revert for the simulated install.
            if let Some(marker) = cmd
                .args
                .get("installed_marker")
                .and_then(|v| v.as_str())
            {
                let _ = fs::remove_file(marker);
            }
            RevertOutcome::Reverted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::new_command;
    use crate::sha256_hex;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bimo-hand-rtest-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn download_revert_deletes_the_output() {
        let dir = test_dir("dl");
        let out = dir.join("out.bin");
        fs::write(&out, b"data").unwrap();
        let cmd = new_command(
            "dl1",
            "download",
            json!({"output": out.to_string_lossy()}),
            3600,
            json!({"output": out.to_string_lossy()}),
        );
        assert!(verify_revert_plan(&cmd));
        assert_eq!(revert(&cmd, &dir), RevertOutcome::Reverted);
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_revert_fails_when_the_uninstaller_record_is_missing() {
        let dir = test_dir("inst");
        let app = dir.join("test-app");
        fs::create_dir_all(&app).unwrap();
        let marker = app.join("installed.txt");
        fs::write(&marker, b"installed").unwrap();
        // The uninstall record is broken (simulated missing uninstaller).
        let cmd = new_command(
            "inst1",
            "install",
            json!({"uninstaller_missing": true, "installed_marker": marker.to_string_lossy()}),
            3600,
            json!({"uninstaller": app.join("uninstall.txt").to_string_lossy()}),
        );
        assert!(verify_revert_plan(&cmd));
        assert_eq!(
            revert(&cmd, &dir),
            RevertOutcome::Failed("uninstaller record is missing".to_string())
        );
        assert!(dir.join("hand.revert-failed-inst1.json").exists());
        assert!(marker.exists(), "a failed revert must not delete the app");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_revert_plan_needs_id_old_version_and_available_target() {
        let dir = test_dir("upd");
        // Available old version: valid plan.
        let cmd = new_command(
            "up1",
            "update",
            json!({"package": "Notepad++.Notepad++", "frozen_version": "8.9.9.1"}),
            3600,
            json!({
                "winget_id": "Notepad++.Notepad++",
                "old_version": "8.9.8",
                "old_version_available": true,
            }),
        );
        assert!(verify_revert_plan(&cmd));
        // Saved installer with hash: valid plan.
        let sha = sha256_hex(b"installer-bytes");
        let cmd2 = new_command(
            "up2",
            "update",
            json!({"package": "Notepad++.Notepad++", "frozen_version": "8.9.9.1"}),
            3600,
            json!({
                "winget_id": "Notepad++.Notepad++",
                "old_version": "8.9.8",
                "saved_installer_path": "C:\\dl\\npp-8.9.8.msi",
                "saved_installer_sha256": sha,
            }),
        );
        assert!(verify_revert_plan(&cmd2));
        // Neither: revert-unverifiable — not a valid plan.
        let cmd3 = new_command(
            "up3",
            "update",
            json!({"package": "Notepad++.Notepad++", "frozen_version": "8.9.9.1"}),
            3600,
            json!({"winget_id": "Notepad++.Notepad++", "old_version": "8.9.8"}),
        );
        assert!(!verify_revert_plan(&cmd3));
        // revert() itself never fakes an in-process winget revert.
        assert_eq!(
            revert(&cmd, &dir),
            RevertOutcome::NotReversible(
                "update revert runs as a supervisor winget command; build it with executor::revert_update_request".to_string()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfer_revert_returns_the_file_to_its_original_path() {
        let dir = test_dir("tr");
        let src = dir.join("orig.bin");
        let dst = dir.join("moved.bin");
        fs::write(&src, b"payload").unwrap();
        let checksum = sha256_hex(b"payload");
        fs::rename(&src, &dst).unwrap();
        let cmd = new_command(
            "tr1",
            "transfer",
            json!({}),
            3600,
            json!({
                "source": src.to_string_lossy(),
                "destination": dst.to_string_lossy(),
                "source_checksum": checksum,
            }),
        );
        assert!(verify_revert_plan(&cmd));
        assert_eq!(revert(&cmd, &dir), RevertOutcome::Reverted);
        assert!(src.exists());
        assert!(!dst.exists());
        assert_eq!(file_sha256(&src).unwrap(), checksum);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn transfer_revert_cross_disk_copies_back_and_verifies() {
        // Council 62 condition 4 (cycle 124): a cross-disk transfer
        // cannot be reverted by rename — the fallback must copy back,
        // verify the hash, and only then delete the destination.
        // /tmp and /dev/shm are separate mounts here, so a rename
        // between them fails with CrossesDevices — a real cross-disk
        // setup, not a stub.
        let a = std::env::temp_dir().join(format!(
            "bimo-hand-xdisk-a-{}",
            std::process::id()
        ));
        let b = PathBuf::from("/dev/shm").join(format!(
            "bimo-hand-xdisk-b-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let src = a.join("orig.bin");
        let dst = b.join("moved.bin");
        fs::write(&src, b"cross-disk-payload").unwrap();
        let checksum = sha256_hex(b"cross-disk-payload");
        // A rename across the two mounts must fail — proves the test
        // really exercises the cross-device path.
        assert_eq!(
            fs::rename(&src, &dst).unwrap_err().kind(),
            std::io::ErrorKind::CrossesDevices
        );
        // Simulate a completed cross-disk transfer: copy + delete.
        fs::copy(&src, &dst).unwrap();
        fs::remove_file(&src).unwrap();
        assert!(!src.exists() && dst.exists());
        let cmd = new_command(
            "tr2",
            "transfer",
            json!({}),
            3600,
            json!({
                "source": src.to_string_lossy(),
                "destination": dst.to_string_lossy(),
                "source_checksum": checksum,
            }),
        );
        assert_eq!(revert(&cmd, &a), RevertOutcome::Reverted);
        assert!(src.exists(), "source must be back");
        assert!(!dst.exists(), "destination must be gone after verify");
        assert_eq!(file_sha256(&src).unwrap(), checksum);
        // Idempotent: a second revert on the already-reverted state
        // reports Reverted, not Failed.
        assert_eq!(revert(&cmd, &a), RevertOutcome::Reverted);
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn transfer_revert_keeps_copy_when_source_checksum_fails() {
        // Council 63 cond 1: both exist, but the source hash no
        // longer matches the plan — the copy may be the only good
        // version, so it must survive the revert attempt.
        let dir = test_dir("tr-badsrc");
        let src = dir.join("orig.bin");
        let dst = dir.join("moved.bin");
        fs::write(&src, b"payload").unwrap();
        let checksum = sha256_hex(b"payload");
        fs::copy(&src, &dst).unwrap();
        // The source was tampered after the copy.
        fs::write(&src, b"tampered").unwrap();
        let cmd = new_command(
            "tr3",
            "transfer",
            json!({}),
            3600,
            json!({
                "source": src.to_string_lossy(),
                "destination": dst.to_string_lossy(),
                "source_checksum": checksum,
            }),
        );
        assert!(matches!(
            revert(&cmd, &dir),
            RevertOutcome::Failed(ref r) if r.contains("source checksum mismatch")
        ));
        assert!(dst.exists(), "destination copy must survive a bad source hash");
        assert!(src.exists(), "tampered source is left untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn move_file_back_with_hash_refuses_a_tampered_copy() {
        // The copy-back path must never delete the source when the
        // copied file fails its hash: the bad copy is removed, the
        // source stays intact, and the caller sees a failure.
        // Cross-device setup (/dev/shm -> /tmp) forces the copy path:
        // rename between the two mounts fails with CrossesDevices.
        let a = PathBuf::from("/dev/shm").join(format!(
            "bimo-hand-xhash-a-{}",
            std::process::id()
        ));
        let b = std::env::temp_dir().join(format!(
            "bimo-hand-xhash-b-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let from = a.join("from.bin");
        let to = b.join("to.bin");
        fs::write(&from, b"good").unwrap();
        let err = move_file_back_with_hash(&from, &to, Some("00".repeat(32).as_str()))
            .unwrap_err();
        assert!(err.contains("checksum mismatch"), "err: {}", err);
        assert!(from.exists(), "source must survive a failed verify");
        assert!(!to.exists(), "bad copy must be removed");
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    /// Council 156 condition 3: the escalation file carries the Arabic
    /// visible state (content, not existence), raises the mutating
    /// block, and only acknowledgement of the same id lifts it.
    #[test]
    fn revert_failed_arabic_state_blocks_until_acknowledged() {
        let dir = test_dir("ack");
        let out = dir.join("out.bin");
        fs::write(&out, b"edited-later").unwrap();
        let cmd = new_command(
            "dl-ack",
            "download",
            json!({"output": out.to_string_lossy()}),
            3600,
            json!({
                "output": out.to_string_lossy(),
                "output_checksum": sha256_hex(b"original"),
            }),
        );
        // Later edit: revert refuses to delete, file survives.
        assert!(matches!(
            revert(&cmd, &dir),
            RevertOutcome::Failed(ref r) if r.contains("later edit")
        ));
        assert_eq!(fs::read(&out).unwrap(), b"edited-later");
        let escalation =
            crate::read_json_file(&dir.join("hand.revert-failed-dl-ack.json")).unwrap();
        assert_eq!(escalation["state"], "revert_failed");
        assert_eq!(escalation["acknowledged"], false);
        assert_eq!(escalation["blocks_mutating"], true);
        let visible = &escalation["visible_ar"];
        assert!(visible["title"].as_str().unwrap().contains("الرجوع"));
        assert!(visible["what_not_reverted"]
            .as_str()
            .unwrap()
            .contains("out.bin"));
        assert!(visible["device_safe"].as_str().unwrap().contains("آمن"));
        assert!(visible["next_step"].as_str().unwrap().contains("محبوسة"));
        // Block is up; wrong id cannot lift it; right id can.
        assert!(mutating_block(&dir).is_some());
        assert!(!acknowledge_revert_failed(&dir, "someone-else"));
        assert!(mutating_block(&dir).is_some());
        assert!(acknowledge_revert_failed(&dir, "dl-ack"));
        assert!(mutating_block(&dir).is_none());
        let after =
            crate::read_json_file(&dir.join("hand.revert-failed-dl-ack.json")).unwrap();
        assert_eq!(after["acknowledged"], true);
        // Safe re-run after acknowledgement still refuses the later
        // edit (idempotent refusal, no silent overwrite) — and a
        // re-run on an already-reverted output stays Reverted.
        assert!(matches!(revert(&cmd, &dir), RevertOutcome::Failed(_)));
        assert_eq!(fs::read(&out).unwrap(), b"edited-later");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Council 162 condition 3 / T9 logic: ack is bound to
    /// id+checksum+expiry; wrong id, tamper, expiry mismatch,
    /// expired, and replay all fail; the block is file-durable.
    #[test]
    fn bound_ack_rejects_wrong_id_tamper_expiry_and_replay() {
        let dir = test_dir("bound-ack");
        let cmd = new_command("f9", "download", json!({}), 3600, json!({}));
        write_revert_failed(&dir, &cmd, "partial");
        let challenge = revert_ack_challenge(&dir).unwrap();
        let checksum = challenge["ack_checksum"].as_str().unwrap().to_string();
        let expires = challenge["ack_expires_ts"].as_u64().unwrap();
        let now = utc_now_secs();
        assert_eq!(
            acknowledge_revert_failed_bound(&dir, "other", &checksum, expires, now),
            Err("ack_wrong_id".to_string())
        );
        assert_eq!(
            acknowledge_revert_failed_bound(&dir, "f9", &"0".repeat(64), expires, now),
            Err("ack_checksum_mismatch".to_string())
        );
        assert_eq!(
            acknowledge_revert_failed_bound(&dir, "f9", &checksum, expires + 1, now),
            Err("ack_expiry_mismatch".to_string())
        );
        assert_eq!(
            acknowledge_revert_failed_bound(&dir, "f9", &checksum, expires, expires + 1),
            Err("ack_expired".to_string())
        );
        assert!(mutating_block(&dir).is_some(), "failed acks never lift the block");
        assert!(acknowledge_revert_failed_bound(&dir, "f9", &checksum, expires, now).is_ok());
        assert!(mutating_block(&dir).is_none());
        // Replay of the same ack fails: the block is gone.
        assert_eq!(
            acknowledge_revert_failed_bound(&dir, "f9", &checksum, expires, now),
            Err("ack_no_block".to_string())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_revert_block_still_blocks() {
        let dir = test_dir("corrupt-block");
        fs::write(dir.join(REVERT_BLOCK_FILE), b"{torn").unwrap();
        let block = mutating_block(&dir).unwrap();
        assert_eq!(block["id"], "unknown-corrupt");
        let challenge = revert_ack_challenge(&dir).unwrap();
        assert!(acknowledge_revert_failed_bound(
            &dir,
            "unknown-corrupt",
            challenge["ack_checksum"].as_str().unwrap(),
            challenge["ack_expires_ts"].as_u64().unwrap(),
            utc_now_secs(),
        )
        .is_ok());
        assert!(mutating_block(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mutating_kinds_fail_closed() {
        assert!(is_mutating_kind("install"));
        assert!(is_mutating_kind("download"));
        assert!(is_mutating_kind("some-future-kind"));
        assert!(!is_mutating_kind("ping"));
    }
}
