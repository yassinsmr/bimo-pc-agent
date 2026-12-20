//! First live integration chain (Supreme Council 236 law, Council 237
//! fix order, Yassin's direct order 2026-12-14: link the parts now).
//!
//! guardian verdict -> supervisor records -> Hand decision -> Eye
//! explanation, through production entrances only:
//! `Guardian::verdict` (guardian.rs), `HandControl` supervisor
//! heartbeat (control.rs), `append_log_line`/`alert_event` (lib.rs).
//!
//! Honest scope: execution stays DISABLED. A `Clear` verdict yields
//! `shadow_accepted_execution_disabled`, never an execution. The Eye
//! explanation is produced as data (simple title + cause + fix-button
//! label, error-message law 2026-12-14); island rendering of it is
//! NOT proven here. Knowledge is shared, authority is separate:
//! knowing the verdict never grants switching off guardian/supervisor.

use crate::control::HandControl;
use crate::guardian::{Guardian, Verdict};
use bimo_core::{IslandState, NeighbourSurface};
use crate::{alert_event, append_log_line, utc_now_secs};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

/// A guardian verdict older than this must not drive any action.
pub const VERDICT_FRESH_SECS: u64 = 60;
/// Plausibility cap for the persisted island surface-seq counter
/// (cycle 503, A25): one seq per chain run, so even 1,000 runs a
/// second for 31 years stays under this. A counter at or past it
/// is corrupt/forged — minting from it would overflow (MAX) or
/// poison the island gate with a huge seq that silences every
/// later surface after a counter reset — so it is refused and
/// reseeded from the journal count, like an absent counter.
pub const MAX_PLAUSIBLE_SURFACE_SEQ: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainOutcome {
    pub trace_id: String,
    /// "refused" | "shadow_accepted_execution_disabled"
    pub decision: String,
    /// Machine reason, e.g. "blocked_eicar", "guardian_unavailable",
    /// "supervisor_silent", "stale_verdict", "hand_stopped",
    /// "clear_shadow_only".
    pub reason: String,
    /// The neighbour that is silent/blocking, named — never anonymous.
    pub named_neighbour: Option<String>,
    /// Eye explanation data: simple title, one-line cause, fix button.
    pub eye_title: String,
    pub eye_cause: String,
    pub eye_fix_button: String,
    /// Island state name the surface carried ("alert" | "done").
    pub island_state: String,
    /// Monotonic surface sequence assigned from the journal.
    pub surface_seq: u64,
    /// The exact neighbour surface journaled for this trace, so the
    /// production caller can present it on the island through the
    /// stale-surface gate instead of reconstructing (and possibly
    /// diverging from) what the journal recorded (cycle 437).
    pub surface: NeighbourSurface,
}

fn explain(reason: &str) -> (String, String, String) {
    match reason {
        "blocked_eicar" => (
            "توقف التنفيذ".into(),
            "الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.".into(),
            "عرض التفاصيل".into(),
        ),
        "guardian_unavailable" => (
            "الحارس صامت".into(),
            "الحارس لا يرد، فلا تنفيذ بلا حكم منه.".into(),
            "إعادة المحاولة".into(),
        ),
        "supervisor_silent" => (
            "المشرف صامت".into(),
            "المشرف لا يرد، فتوقفت اليد حتى يعود.".into(),
            "إعادة المحاولة".into(),
        ),
        "stale_verdict" => (
            "حكم قديم".into(),
            "حكم الحارس قديم، فلا تصرف على معلومة قديمة.".into(),
            "فحص من جديد".into(),
        ),
        "future_verdict" => (
            "حكم من المستقبل".into(),
            "توقيت حكم الحارس في المستقبل، فلا تصرف على معلومة لا يمكن أن تقدم.".into(),
            "فحص من جديد".into(),
        ),
        "supervisor_journal_unwritable" => (
            "سجل المشرف لا يكتب".into(),
            "لا يمكن كتابة سجل المشرف، فلا قبول بلا سجل يمكن التحقق منه.".into(),
            "إعادة المحاولة".into(),
        ),
        "supervisor_journal_corrupt" => (
            "سجل المشرف تالف".into(),
            "سجل المشرف فيه سطر تالف، فلا قبول بلا سجل يمكن التحقق منه.".into(),
            "إعادة المحاولة".into(),
        ),
        "duplicate_trace_id" => (
            "معرف تتبع مكرر".into(),
            "معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.".into(),
            "إعادة المحاولة".into(),
        ),
        "invalid_trace_id" => (
            "معرف تتبع غير صالح".into(),
            "معرف التتبع لا يمكن ربطه بالسجل، فلا قبول بلا هوية قابلة للتحقق.".into(),
            "إعادة المحاولة".into(),
        ),
        // A33 (cycle 511): known guardian Unknown reasons get
        // distinct simple Arabic; the raw machine code stays in
        // the journal for replay, never on the eye/island.
        "file_not_found" => (
            "الملف غير موجود".into(),
            "الحارس لم يجد الملف المطلوب، فلا تنفيذ على شيء غير موجود.".into(),
            "اختيار ملف آخر".into(),
        ),
        "not_regular_file" => (
            "ليس ملفا عاديا".into(),
            "المطلوب ليس ملفا عاديا يمكن فحصه، فتوقف التنفيذ.".into(),
            "اختيار ملف آخر".into(),
        ),
        "file_too_large" => (
            "الملف كبير جدا".into(),
            "الملف أكبر من حد الفحص الآمن، فلم يفحصه الحارس وتوقف التنفيذ.".into(),
            "عرض التفاصيل".into(),
        ),
        "permission_denied" => (
            "لا إذن للقراءة".into(),
            "الحارس لا يملك إذن قراءة الملف، فلا حكم بلا فحص.".into(),
            "إعادة المحاولة".into(),
        ),
        "read_failed" => (
            "تعذرت قراءة الملف".into(),
            "الحارس لم يقدر على قراءة الملف كاملا، فلا حكم ناقص.".into(),
            "إعادة المحاولة".into(),
        ),
        "changed_during_scan" => (
            "الملف تغير أثناء الفحص".into(),
            "الملف تبدل أثناء فحص الحارس، فالحكم لا يغطيه وتوقف التنفيذ.".into(),
            "فحص من جديد".into(),
        ),
        "hand_stopped" => (
            "اليد متوقفة".into(),
            "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.".into(),
            "إعادة المحاولة".into(),
        ),
        "clear_shadow_only" => (
            "الفحص سليم".into(),
            "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.".into(),
            "فهمت".into(),
        ),
        other => {
            // Contract refusals are explained through the supervisor's
            // refusal surface (category title + named reason), never as
            // a generic stop. Foreign reasons keep the generic surface.
            if other.starts_with("caller_refused:")
                || other.starts_with("enable_refused:")
                || other.starts_with("enable_act_refused:")
                || other.starts_with("enable_undo_refused:")
            {
                let (_category, title) = crate::supervisor::refusal_surface(other);
                (
                    title.into(),
                    format!("سبب التوقف: {}", other),
                    "عرض التفاصيل".into(),
                )
            } else if other.starts_with("metadata_failed:") {
                (
                    "تعذر فحص الملف".into(),
                    "الحارس لم يقدر على معرفة حالة الملف، فلا حكم بلا فحص.".into(),
                    "إعادة المحاولة".into(),
                )
            } else {
                (
                    "توقف التنفيذ".into(),
                    format!("سبب التوقف: {}", other),
                    "عرض التفاصيل".into(),
                )
            }
        }
    }
}

/// Trace identity must be joinable across journal, trace capsule
/// and island surface (A28, cycle 506): the capsule field rule
/// (non-empty, <=128, ascii alnum/`-`/`_`). An empty/pipe/space
/// trace can never be joined by supervisor replay, so it must
/// never shadow-accept.
fn trace_id_joinable(trace_id: &str) -> bool {
    !trace_id.is_empty()
        && trace_id.len() <= 128
        && trace_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A28 (cycle 506): a trace id that already carries a hand
/// decision in the journal (current + rotated generation, both
/// capped) is a reused identity — e.g. boot-epoch mint failed
/// closed to 0 and the in-memory chain seq reset, repeating
/// `chain-0-1` after restart. A second shadow-accept under it
/// would be indistinguishable in supervisor replay from the
/// first. Only a journalled decision counts, so a crash before
/// the decision line still allows an honest retry.
fn trace_already_decided(data_dir: &Path, trace_id: &str) -> bool {
    for name in ["hand.log.jsonl", "hand.log.jsonl.1"] {
        if let Ok(text) = fs::read_to_string(data_dir.join(name)) {
            for line in text.lines() {
                if !line.contains("chain.hand_decision") {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if v.get("event").and_then(|e| e.as_str())
                        == Some("chain.hand_decision")
                        && v.get("trace_id").and_then(|x| x.as_str())
                            == Some(trace_id)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// A31 (cycle 509): any non-empty unparseable line in either
/// journal generation (e.g. a torn tail from a crash mid-append)
/// means checked replay can never verify a decision recorded
/// here. Appends still land (A27 checked that), so without this
/// pre-check a clean file shadow-accepts into an unverifiable
/// journal. Bounded: journal is capped at 1MiB + one generation.
fn journal_corrupt(data_dir: &Path) -> bool {
    for name in ["hand.log.jsonl", "hand.log.jsonl.1"] {
        // A32 (cycle 510): a generation that exists as a file but
        // is not valid UTF-8 (torn multi-byte crash tail) is
        // corrupt, not absent — read_to_string failing must never
        // read as "no corruption". A non-file (directory) stays
        // the A27 unwritable case, judged by the append result.
        let path = data_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => return true,
        };
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // Every journal writer appends a JSON object; a
            // scalar/array/null line is schema corruption even
            // though it parses.
            match serde_json::from_str::<Value>(line) {
                Ok(v) if v.is_object() => {}
                _ => return true,
            }
        }
    }
    false
}

/// Run the chain once. `verdict_ts` is when the guardian verdict was
/// issued; `now` is injected so freshness is testable. Every step is
/// recorded under one trace id in `hand.log.jsonl` (supervisor log),
/// and the outcome is raised as an alert event for the Eye.
pub fn run_guardian_chain(
    data_dir: &Path,
    target: &Path,
    guardian: &Guardian,
    control: &HandControl,
    trace_id: &str,
    verdict_ts: u64,
    now: u64,
) -> ChainOutcome {
    let _ = fs::create_dir_all(data_dir);
    // A31: corruption is judged on the journal as found, before
    // this run appends anything to it.
    let journal_was_corrupt = journal_corrupt(data_dir);
    let (verdict, target_identity) =
        guardian.verdict_bounded_identified(target, crate::guardian::CHAIN_MAX_BYTES);
    // A29 (cycle 507): bind the decision to the exact target the
    // guardian read. Name always; size/sha256 only when bytes were
    // actually read inside the bound, else null — never invented.
    let target_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| target.to_string_lossy().into_owned());
    let (target_size, target_sha256) = match &target_identity {
        Some((size, sha)) => (json!(size), json!(sha)),
        None => (Value::Null, Value::Null),
    };
    let verdict_name = match &verdict {
        Verdict::Clear => "clear".to_string(),
        Verdict::Block(r) => format!("block:{}", r),
        Verdict::Unknown(r) => format!("unknown:{}", r),
    };
    // Supervisor records the verdict before any decision is taken.
    let verdict_recorded = append_log_line(
        data_dir,
        "hand.log.jsonl",
        &json!({"ts": now, "event": "chain.guardian_verdict",
                "trace_id": trace_id, "verdict": verdict_name,
                "verdict_ts": verdict_ts, "target_name": target_name,
                "target_size": target_size,
                "target_sha256": target_sha256}),
    );

    let (mut decision, mut reason, mut named) = if control.stop_present() {
        // A13 (cycle 491): a stopped hand never shadow-accepts;
        // stop outranks the guardian verdict (no cached clear).
        (
            "refused",
            "hand_stopped".to_string(),
            Some("hand".to_string()),
        )
    } else if control.supervisor_heartbeat_stale() {
        control.record_supervisor_stale();
        (
            "refused",
            "supervisor_silent".to_string(),
            Some("supervisor".to_string()),
        )
    } else if !trace_id_joinable(trace_id) {
        // A28: unjoinable trace identity refuses by name before
        // verdict use; the journal verdict line still records.
        (
            "refused",
            "invalid_trace_id".to_string(),
            Some("supervisor".to_string()),
        )
    } else if trace_already_decided(data_dir, trace_id) {
        // A28: reused trace identity refuses by name before
        // verdict use; no second indistinguishable decision.
        (
            "refused",
            "duplicate_trace_id".to_string(),
            Some("supervisor".to_string()),
        )
    } else if verdict_ts > now.saturating_add(VERDICT_FRESH_SECS) {
        // A23 (cycle 501): a future-dated verdict can never go
        // stale (saturating age stays 0), so forged/skewed
        // freshness must refuse by name before verdict use.
        (
            "refused",
            "future_verdict".to_string(),
            Some("guardian".to_string()),
        )
    } else if now.saturating_sub(verdict_ts) > VERDICT_FRESH_SECS {
        (
            "refused",
            "stale_verdict".to_string(),
            Some("guardian".to_string()),
        )
    } else {
        match &verdict {
            // A31: a shadow-accept recorded in a corrupt journal
            // is unverifiable by checked replay, so it refuses by
            // name. Only the would-be accept flips — Block and
            // Unknown keep their verdict reasons (A27 principle).
            Verdict::Clear if journal_was_corrupt => (
                "refused",
                "supervisor_journal_corrupt".to_string(),
                Some("supervisor".to_string()),
            ),
            Verdict::Clear => (
                "shadow_accepted_execution_disabled",
                "clear_shadow_only".to_string(),
                None,
            ),
            Verdict::Block(r) => (
                "refused",
                format!("blocked_{}", r),
                Some("guardian".to_string()),
            ),
            Verdict::Unknown(r) => (
                "refused",
                r.clone(),
                Some("guardian".to_string()),
            ),
        }
    };

    let decision_recorded = append_log_line(
        data_dir,
        "hand.log.jsonl",
        &json!({"ts": now, "event": "chain.hand_decision",
                "trace_id": trace_id, "decision": decision,
                "reason": reason, "named_neighbour": named,
                "target_name": target_name,
                "target_size": target_size,
                "target_sha256": target_sha256}),
    );
    // A27 (cycle 505): a shadow-accept no supervisor replay can
    // verify is not an accept. If either journal line failed to
    // land, a would-be shadow-accept flips to a named refusal;
    // refusals keep their reason (journal failure never masks a
    // Block/stop/stale refusal, and never permits).
    if (!verdict_recorded || !decision_recorded)
        && decision == "shadow_accepted_execution_disabled"
    {
        decision = "refused";
        reason = "supervisor_journal_unwritable".to_string();
        named = Some("supervisor".to_string());
    }
    let (eye_title, eye_cause, eye_fix_button) = explain(&reason);
    // Vertical slice (cycle 419): guardian state -> island surface ->
    // hand journal, one trace id. Refusal pops the island to Alert;
    // a clear shadow-accept settles to Done. The surface only shows
    // state; execution stays disabled either way.
    // Monotonic across traces: one island_surface line per run, so
    // count+1 strictly increases (survives restart via the journal).
    // O(1) surface seq (council 282): persisted counter, seeded
    // once from the journal count only when the counter is absent
    // or implausible (A25: poisoned counter never mints).
    let seq_path = data_dir.join("chain-surface-seq");
    let counter_next = fs::read_to_string(&seq_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|n| *n < MAX_PLAUSIBLE_SURFACE_SEQ)
        .map(|n| n.saturating_add(1));
    // A26 (cycle 504): a rolled-back counter (backup restore /
    // partial state copy) must never mint at or below a seq the
    // journal already carries, or the island gate suppresses a
    // Block Alert as stale behind an earlier Done. The journal
    // is capped (1MiB + one rotated generation), so scanning it
    // for the max plausible island_surface seq is bounded.
    // Implausible journal seqs are ignored (A25 poisoning).
    let mut journal_next = 1u64;
    for name in ["hand.log.jsonl", "hand.log.jsonl.1"] {
        if let Ok(text) = fs::read_to_string(data_dir.join(name)) {
            for line in text.lines() {
                if !line.contains("chain.island_surface") {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if let Some(n) = v.get("seq").and_then(|x| x.as_u64()) {
                        if n < MAX_PLAUSIBLE_SURFACE_SEQ {
                            journal_next = journal_next.max(n.saturating_add(1));
                        }
                    }
                }
            }
        }
    }
    let seq = counter_next.unwrap_or(0).max(journal_next);
    let _ = fs::write(&seq_path, seq.to_string());
    let surface = NeighbourSurface {
        trace_id: trace_id.to_string(),
        part: "guardian".to_string(),
        seq,
        state: if decision == "refused" {
            IslandState::Alert
        } else {
            IslandState::Done
        },
        title: eye_title.clone(),
        cause: eye_cause.clone(),
        fix_button: eye_fix_button.clone(),
    };
    append_log_line(
        data_dir,
        "hand.log.jsonl",
        &json!({"ts": now, "event": "chain.island_surface",
                "trace_id": surface.trace_id, "part": surface.part,
                "island_state": surface.state.name(), "seq": surface.seq,
                "decision": decision, "reason": reason,
                "title": surface.title, "cause": surface.cause,
                "fix_button": surface.fix_button}),
    );
    let _ = alert_event(
        data_dir,
        "chain-outcome",
        json!({"trace_id": trace_id, "decision": decision,
               "reason": reason, "eye_title": eye_title,
               "eye_cause": eye_cause, "eye_fix_button": eye_fix_button}),
    );

    ChainOutcome {
        trace_id: trace_id.to_string(),
        decision: decision.to_string(),
        reason,
        named_neighbour: named,
        eye_title,
        eye_cause,
        eye_fix_button,
        island_state: surface.state.name().to_string(),
        surface_seq: surface.seq,
        surface,
    }
}

/// Checked replay after restart (A19, cycle 497): rebuild what
/// happened for one trace id from the supervisor log alone, or
/// refuse by name. A missing journal is `supervisor_journal_unavailable`
/// (never empty history presented as complete) and any non-empty
/// unparseable line — e.g. a torn tail from a crash mid-append — is
/// `supervisor_journal_corrupt` with its line number (never a
/// silently dropped tail feeding island Alert recovery, A14).
pub fn replay_chain_checked(
    data_dir: &Path,
    trace_id: &str,
) -> Result<Vec<Value>, String> {
    // A30 (cycle 508): rotation renames the journal to
    // `hand.log.jsonl.1` and starts a fresh current generation.
    // Replay must read the rotated generation first, then the
    // current one — a decided trace rotated away must never
    // replay as Ok(empty) complete history. Both generations
    // absent is still `supervisor_journal_unavailable` (A19),
    // and a torn line in either generation refuses by name.
    let mut events = Vec::new();
    let mut any_generation = false;
    for name in ["hand.log.jsonl.1", "hand.log.jsonl"] {
        // A32 (cycle 510): an existing generation that cannot
        // be read as UTF-8 is corrupt by name, never skipped
        // into partial history presented as complete.
        let path = data_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|_| {
            if name == "hand.log.jsonl" {
                "supervisor_journal_corrupt unreadable".to_string()
            } else {
                format!("supervisor_journal_corrupt {name} unreadable")
            }
        })?;
        any_generation = true;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            // A32: schema-invalid (non-object) lines are corrupt
            // too, not silently filtered journal entries.
            let v: Value = serde_json::from_str(line)
                .ok()
                .filter(|v: &Value| v.is_object())
                .ok_or_else(|| {
                if name == "hand.log.jsonl" {
                    format!("supervisor_journal_corrupt line {}", i + 1)
                } else {
                    format!(
                        "supervisor_journal_corrupt {} line {}",
                        name,
                        i + 1
                    )
                }
            })?;
            if v.get("trace_id").and_then(|t| t.as_str()) == Some(trace_id) {
                events.push(v);
            }
        }
    }
    if !any_generation {
        return Err("supervisor_journal_unavailable".to_string());
    }
    // A34 (cycle 512): a trace that started but never finished
    // (crash between the verdict line and the hand decision, or
    // between the decision and its island surface) must not
    // replay as complete history. An unknown trace stays
    // Ok(empty); a started trace must carry its decision and
    // its surface, or refuse by name naming what is missing.
    // A verdict-only trace can still be honestly retried under
    // the same id (no decision recorded, A28 unaffected).
    if !events.is_empty() {
        let has = |name: &str| {
            events.iter().any(|e| {
                e.get("event").and_then(|x| x.as_str()) == Some(name)
            })
        };
        // A35 (cycle 513): a decision + surface with no verdict
        // line is a decision with no recorded basis; it must
        // not replay as complete history either.
        if !has("chain.guardian_verdict") {
            return Err(
                "supervisor_journal_incomplete missing chain.guardian_verdict"
                    .to_string(),
            );
        }
        if !has("chain.hand_decision") {
            return Err(
                "supervisor_journal_incomplete missing chain.hand_decision"
                    .to_string(),
            );
        }
        if !has("chain.island_surface") {
            return Err(
                "supervisor_journal_incomplete missing chain.island_surface"
                    .to_string(),
            );
        }
        // A51 (cycle 530): closed core event field schema.
        // The chain writes a fixed field set per core line;
        // a forged extra field (e.g. executed/approved true)
        // is not history this chain produced and must not
        // replay as complete. Auxiliary lines stay open;
        // the forged key is never echoed.
        for e in &events {
            let allowed: &[&str] = match e
                .get("event")
                .and_then(|x| x.as_str())
            {
                Some("chain.guardian_verdict") => &[
                    "ts", "event", "trace_id", "verdict",
                    "verdict_ts", "target_name", "target_size",
                    "target_sha256",
                ],
                Some("chain.hand_decision") => &[
                    "ts", "event", "trace_id", "decision",
                    "reason", "named_neighbour", "target_name",
                    "target_size", "target_sha256",
                ],
                Some("chain.island_surface") => &[
                    "ts", "event", "trace_id", "part",
                    "island_state", "seq", "decision", "reason",
                    "title", "cause", "fix_button",
                ],
                _ => continue,
            };
            if e.as_object()
                .map(|o| {
                    o.keys()
                        .any(|k| !allowed.contains(&k.as_str()))
                })
                .unwrap_or(true)
            {
                return Err(
                    "supervisor_journal_invalid_event_fields"
                        .to_string(),
                );
            }
        }
        // A37 (cycle 515) + A58 (cycle 537): a trace may
        // carry later decisions only as honest duplicate
        // refusals (A28) or later precedence refusals —
        // live precedence is hand_stopped, then
        // supervisor_silent, then invalid_trace_id, and
        // only then duplicate_trace_id, so a reused trace
        // hitting a stopped hand / silent supervisor /
        // unjoinable id records that refusal instead. Any
        // other second decision — refused then
        // shadow-accepted, two shadow-accepts, or a later
        // verdict-driven refusal — is contradictory
        // history the supervisor must not pick from.
        let mut seen_decision = false;
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.hand_decision")
            {
                continue;
            }
            if seen_decision
                && !(e.get("decision").and_then(|x| x.as_str())
                    == Some("refused")
                    && matches!(
                        e.get("reason").and_then(|x| x.as_str()),
                        Some("duplicate_trace_id")
                            | Some("hand_stopped")
                            | Some("supervisor_silent")
                            | Some("invalid_trace_id")
                    ))
            {
                return Err(
                    "supervisor_journal_duplicate_event chain.hand_decision"
                        .to_string(),
                );
            }
            seen_decision = true;
        }
        // A36 (cycle 514): the locked hand records exactly two
        // decisions; any other value (forged "executed", or the
        // field missing) is not history this chain produced and
        // must not replay as complete. The forged value is
        // never echoed into the refusal.
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                == Some("chain.hand_decision")
                && !matches!(
                    e.get("decision").and_then(|x| x.as_str()),
                    Some("refused")
                        | Some("shadow_accepted_execution_disabled")
                )
            {
                return Err(
                    "supervisor_journal_invalid_decision".to_string()
                );
            }
        }
        // A38 (cycle 516): the guardian records exactly two
        // verdict shapes (`clear`, `block:<reason>`,
        // `unknown:<reason>`); any
        // other value (or the field missing) is forged
        // history, never echoed. And the governing verdict
        // (last verdict before the first decision — an
        // honest verdict-only retry may supersede an
        // earlier verdict, A34) can never be a block or an
        // unknown (fail-closed) under a shadow-accepted
        // decision: a blocked/unchecked target presented
        // as accepted is contradictory history.
        let mut governing: Option<&str> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => {
                    let v = e.get("verdict").and_then(|x| x.as_str());
                    if !matches!(v, Some("clear"))
                        && !v.map(|x| {
                            x.starts_with("block:")
                                || x.starts_with("unknown:")
                        })
                            .unwrap_or(false)
                    {
                        return Err(
                            "supervisor_journal_invalid_verdict"
                                .to_string(),
                        );
                    }
                    governing = v;
                }
                Some("chain.hand_decision") => {
                    if governing
                        .map(|v| {
                            v.starts_with("block:")
                                || v.starts_with("unknown:")
                        })
                        .unwrap_or(false)
                        && e.get("decision").and_then(|x| x.as_str())
                            == Some(
                                "shadow_accepted_execution_disabled",
                            )
                    {
                        return Err(
                            "supervisor_journal_inconsistent_verdict_decision"
                                .to_string(),
                        );
                    }
                    break;
                }
                _ => {}
            }
        }
        // A39 (cycle 517): the chain records exactly two
        // island states for a decision (`alert` on refused,
        // `done` on shadow-accept); any other value (or the
        // field missing) is forged history, never echoed.
        // Surfaces pair in order with decisions (an honest
        // duplicate refusal journals done then alert, A28):
        // a surface showing the opposite of its decision, or
        // an unpaired extra surface, presents the island as
        // having shown what it never showed.
        let decisions: Vec<&str> = events
            .iter()
            .filter(|e| {
                e.get("event").and_then(|x| x.as_str())
                    == Some("chain.hand_decision")
            })
            .filter_map(|e| e.get("decision").and_then(|x| x.as_str()))
            .collect();
        let surfaces: Vec<Option<&str>> = events
            .iter()
            .filter(|e| {
                e.get("event").and_then(|x| x.as_str())
                    == Some("chain.island_surface")
            })
            .map(|e| e.get("island_state").and_then(|x| x.as_str()))
            .collect();
        for state in &surfaces {
            if !matches!(state, Some("alert") | Some("done")) {
                return Err(
                    "supervisor_journal_invalid_surface".to_string()
                );
            }
        }
        if surfaces.len() > decisions.len() {
            return Err(
                "supervisor_journal_inconsistent_decision_surface"
                    .to_string(),
            );
        }
        for (decision, state) in decisions.iter().zip(surfaces.iter()) {
            let expected = if *decision == "refused" {
                "alert"
            } else {
                "done"
            };
            if *state != Some(expected) {
                return Err(
                    "supervisor_journal_inconsistent_decision_surface"
                        .to_string(),
                );
            }
        }
        // A40 (cycle 518): the decision is bound to the exact
        // target the guardian read (A29); replay must enforce
        // it. The governing verdict (last before the first
        // decision) and the first decision must carry the
        // same target identity — name present on both, size
        // and sha256 equal (both null for a missing target).
        // A swapped target under another file's clear verdict
        // is not complete history.
        let mut gov_event: Option<&Value> = None;
        let mut first_decision: Option<&Value> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => gov_event = Some(e),
                Some("chain.hand_decision") => {
                    first_decision = Some(e);
                    break;
                }
                _ => {}
            }
        }
        if let (Some(v), Some(d)) = (gov_event, first_decision) {
            let name_ok = matches!(
                v.get("target_name").and_then(|x| x.as_str()),
                Some(n) if !n.is_empty()
            ) && v.get("target_name") == d.get("target_name");
            let field_eq = |k: &str| {
                v.get(k).cloned().unwrap_or(Value::Null)
                    == d.get(k).cloned().unwrap_or(Value::Null)
            };
            if !name_ok
                || !field_eq("target_size")
                || !field_eq("target_sha256")
            {
                return Err(
                    "supervisor_journal_inconsistent_target"
                        .to_string(),
                );
            }
        }
        // A41 (cycle 519): the three core events replay in
        // the order the chain writes them — verdict(s),
        // then decision, then island surface — repeating
        // only as a whole new cycle (honest duplicate
        // refusal A28; verdict-retry A34 keeps extra
        // verdicts before its decision). A decision before
        // any verdict, a surface before its decision, or a
        // trailing verdict after a completed surface (an
        // interrupted second run) is not complete history.
        // Auxiliary chain.* lines sharing the trace are
        // not core events and do not break the order.
        // 0 = need verdict, 1 = verdict seen (another
        // verdict may supersede, or the decision),
        // 2 = need surface; a completed surface returns
        // to 0 and replay must end there.
        let mut stage = 0u8;
        for e in &events {
            stage = match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") if stage <= 1 => 1,
                Some("chain.hand_decision") if stage == 1 => 2,
                Some("chain.island_surface") if stage == 2 => 0,
                Some("chain.guardian_verdict")
                | Some("chain.hand_decision")
                | Some("chain.island_surface") => {
                    return Err(
                        "supervisor_journal_inconsistent_event_order"
                            .to_string(),
                    );
                }
                _ => continue,
            };
        }
        if stage != 0 {
            return Err(
                "supervisor_journal_inconsistent_event_order"
                    .to_string(),
            );
        }
        // A42 (cycle 520): every island surface the chain
        // journals carries a plausible seq (minted >= 1 and
        // under the A25 cap), strictly increasing within
        // the trace (honest duplicate refusal journals done
        // then a newer alert, A28). A missing, zero,
        // implausible, duplicate or backwards seq would let
        // island recovery present a stale or forged surface
        // as the latest word; it is not complete history.
        let mut last_seq = 0u64;
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.island_surface")
            {
                continue;
            }
            let seq = e.get("seq").and_then(|x| x.as_u64());
            if !matches!(seq, Some(n)
                if n > last_seq && n < MAX_PLAUSIBLE_SURFACE_SEQ)
            {
                return Err(
                    "supervisor_journal_invalid_surface_seq"
                        .to_string(),
                );
            }
            last_seq = seq.unwrap();
        }
        // A43 (cycle 521): decision and reason agree. The
        // chain records a shadow-accept only with reason
        // `clear_shadow_only`, and a refusal only with a
        // present, non-empty refusal reason. A shadow-accept
        // carrying a refusal reason (or none) or a refusal
        // carrying the clear reason (or none) is forged
        // history, never presented as complete.
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.hand_decision")
            {
                continue;
            }
            let reason = e.get("reason").and_then(|x| x.as_str());
            let ok = match e.get("decision").and_then(|x| x.as_str()) {
                Some("shadow_accepted_execution_disabled") => {
                    reason == Some("clear_shadow_only")
                }
                Some("refused") => matches!(reason,
                    Some(r) if !r.is_empty()
                        && r != "clear_shadow_only"),
                _ => false,
            };
            if !ok {
                return Err(
                    "supervisor_journal_inconsistent_decision_reason"
                        .to_string(),
                );
            }
        }
        // A44 (cycle 522): the island surface line carries
        // the hand decision and reason it is showing
        // (writer shape); surfaces pair in order with
        // decisions. A surface recording a different
        // decision/reason than its paired hand decision —
        // or missing either field — would let island
        // recovery present a decision the hand never made.
        // The forged value is never echoed.
        let decision_events: Vec<&Value> = events
            .iter()
            .filter(|e| {
                e.get("event").and_then(|x| x.as_str())
                    == Some("chain.hand_decision")
            })
            .collect();
        let surface_events: Vec<&Value> = events
            .iter()
            .filter(|e| {
                e.get("event").and_then(|x| x.as_str())
                    == Some("chain.island_surface")
            })
            .collect();
        for (d, surf) in
            decision_events.iter().zip(surface_events.iter())
        {
            let agree = ["decision", "reason"].iter().all(|k| {
                matches!(surf.get(k).and_then(|x| x.as_str()),
                    Some(v) if !v.is_empty())
                    && surf.get(k) == d.get(k)
            });
            if !agree {
                return Err(
                    "supervisor_journal_inconsistent_surface_decision"
                        .to_string(),
                );
            }
        }
        // A45 (cycle 523): the decision line names the
        // blocking neighbour — never anonymous. The chain
        // records a refusal only with named_neighbour one
        // of hand/supervisor/guardian, and a shadow-accept
        // only with named_neighbour null (nobody blocked
        // it). An anonymous or forged-neighbour refusal,
        // or an accept naming a blocker, is forged
        // history; the forged value is never echoed.
        for e in &decision_events {
            let named = e.get("named_neighbour");
            let ok = match e.get("decision").and_then(|x| x.as_str()) {
                Some("shadow_accepted_execution_disabled") => {
                    matches!(named, Some(v) if v.is_null())
                }
                Some("refused") => matches!(
                    named.and_then(|x| x.as_str()),
                    Some("hand") | Some("supervisor")
                        | Some("guardian")
                ),
                _ => false,
            };
            if !ok {
                return Err(
                    "supervisor_journal_inconsistent_named_neighbour"
                        .to_string(),
                );
            }
        }
        // A46 (cycle 524): the island surface line carries
        // the simple explanation it showed — part guardian
        // plus title/cause/fix_button exactly as explain()
        // derives from the paired reason (writer shape).
        // A forged calm title over a refusal, a wrong part,
        // or any explanation field missing would let island
        // recovery present words the chain never showed.
        for (d, surf) in
            decision_events.iter().zip(surface_events.iter())
        {
            let reason =
                d.get("reason").and_then(|x| x.as_str()).unwrap_or("");
            let (title, cause, fix) = explain(reason);
            let agree = surf.get("part").and_then(|x| x.as_str())
                == Some("guardian")
                && surf.get("title").and_then(|x| x.as_str())
                    == Some(title.as_str())
                && surf.get("cause").and_then(|x| x.as_str())
                    == Some(cause.as_str())
                && surf.get("fix_button").and_then(|x| x.as_str())
                    == Some(fix.as_str());
            if !agree {
                return Err(
                    "supervisor_journal_inconsistent_surface_explanation"
                        .to_string(),
                );
            }
        }
        // A47 (cycle 525): target identity shape. A40 binds
        // the governing verdict and first decision to the
        // same identity; the identity itself must be one
        // the guardian can record — size and sha256 both
        // null (nothing read inside the bound), or a size
        // within the read bound with a 64-hex sha256.
        // Matching nonsense on both lines is forged
        // identity, not complete history.
        // A60 (cycle 539): every verdict line binds the
        // identity shape, superseded and later-cycle
        // verdicts included — A47 alone checked only the
        // first governing verdict, so matching nonsense
        // identity in a later cycle replayed as complete.
        for v in events.iter().filter(|e| {
            e.get("event").and_then(|x| x.as_str())
                == Some("chain.guardian_verdict")
        }) {
            let size = v.get("target_size").cloned().unwrap_or(Value::Null);
            let sha = v.get("target_sha256").cloned().unwrap_or(Value::Null);
            let shape_ok = match (&size, &sha) {
                (Value::Null, Value::Null) => true,
                (Value::Number(n), Value::String(h)) => {
                    matches!(n.as_u64(), Some(sz)
                        if sz <= crate::guardian::CHAIN_MAX_BYTES)
                        && h.len() == 64
                        && h.bytes().all(|b| b.is_ascii_hexdigit()
                            && !b.is_ascii_uppercase())
                }
                _ => false,
            };
            if !shape_ok {
                return Err(
                    "supervisor_journal_invalid_target_identity"
                        .to_string(),
                );
            }
        }
        // A48 (cycle 526): refusal reason agreement. A43
        // only required a refusal reason to be present and
        // not the clear reason; the chain records a closed
        // set of reasons, each bound to the governing
        // verdict (last verdict before that decision) and
        // the named neighbour: blocked_<r> only over
        // block:<r>, a guardian unknown reason only over
        // unknown:<same>, hand_stopped only naming hand,
        // supervisor reasons only naming supervisor,
        // stale/future verdict only naming guardian. A
        // forged or mismatched reason is not complete
        // history; the forged value is never echoed.
        // (supervisor_journal_unwritable never lands in a
        // complete journal: the flip happens after the
        // decision line failed to record, A27.)
        let mut gov_verdict: Option<&str> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => {
                    gov_verdict =
                        e.get("verdict").and_then(|x| x.as_str());
                }
                Some("chain.hand_decision")
                    if e.get("decision").and_then(|x| x.as_str())
                        == Some("refused") =>
                {
                    let reason =
                        e.get("reason").and_then(|x| x.as_str());
                    let named = e
                        .get("named_neighbour")
                        .and_then(|x| x.as_str());
                    let ok = match reason {
                        Some("hand_stopped") => named == Some("hand"),
                        Some("supervisor_silent")
                        | Some("invalid_trace_id")
                        | Some("duplicate_trace_id")
                        | Some("supervisor_journal_corrupt") => {
                            named == Some("supervisor")
                        }
                        Some("future_verdict")
                        | Some("stale_verdict") => {
                            named == Some("guardian")
                        }
                        Some(r) if r.starts_with("blocked_") => {
                            named == Some("guardian")
                                && gov_verdict
                                    == Some(
                                        format!(
                                            "block:{}",
                                            &r["blocked_".len()..]
                                        )
                                        .as_str(),
                                    )
                        }
                        Some(r) => {
                            named == Some("guardian")
                                && gov_verdict
                                    == Some(
                                        format!("unknown:{r}")
                                            .as_str(),
                                    )
                                && (matches!(
                                    r,
                                    "guardian_unavailable"
                                        | "not_regular_file"
                                        | "file_not_found"
                                        | "permission_denied"
                                        | "read_failed"
                                        | "file_too_large"
                                        | "changed_during_scan"
                                ) || r
                                    .strip_prefix("metadata_failed:")
                                    .map(|k| {
                                        !k.is_empty()
                                            && k.bytes().all(|b| {
                                                b.is_ascii_alphabetic()
                                            })
                                    })
                                    .unwrap_or(false))
                        }
                        None => false,
                    };
                    if !ok {
                        return Err(
                            "supervisor_journal_inconsistent_reason_verdict"
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
        // A50 (cycle 528): core event timestamp agreement.
        // The chain stamps the governing verdict, the hand
        // decision and the island surface of one run with
        // the same `now` (writer shape). Spliced lines
        // disagreeing on `ts` — or missing/non-numeric —
        // are not complete history. A superseded verdict
        // (honest retry, A34) may carry an earlier ts; only
        // the governing verdict binds, and each repeated
        // cycle (honest duplicate refusal, A28) binds
        // internally.
        let mut gov_ts: Option<Option<u64>> = None;
        let mut dec_ts: Option<Option<u64>> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => {
                    gov_ts =
                        Some(e.get("ts").and_then(|x| x.as_u64()));
                }
                Some("chain.hand_decision") => {
                    dec_ts =
                        Some(e.get("ts").and_then(|x| x.as_u64()));
                }
                Some("chain.island_surface") => {
                    let surf_ts =
                        e.get("ts").and_then(|x| x.as_u64());
                    let agree = matches!(
                        (gov_ts, dec_ts, surf_ts),
                        (Some(Some(g)), Some(Some(d)), Some(s))
                            if g == d && d == s
                    );
                    if !agree {
                        return Err(
                            "supervisor_journal_inconsistent_event_ts"
                                .to_string(),
                        );
                    }
                    gov_ts = None;
                    dec_ts = None;
                }
                _ => {}
            }
        }
        // A49 (cycle 527): verdict freshness agreement.
        // The live chain refuses a stale/future verdict by
        // name before verdict use (A23), so a shadow-accept
        // or a block/unknown/journal-corrupt refusal over a
        // governing verdict whose verdict_ts is stale,
        // future, or missing relative to the decision ts
        // is history the chain never produced; likewise
        // stale_verdict/future_verdict reasons over a fresh
        // verdict. Precedence refusals (hand_stopped,
        // supervisor_silent, invalid/duplicate trace)
        // outrank freshness in the live chain and carry no
        // freshness bind here.
        let mut gov_vts: Option<Option<u64>> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => {
                    gov_vts = Some(
                        e.get("verdict_ts").and_then(|x| x.as_u64()),
                    );
                }
                Some("chain.hand_decision") => {
                    let reason =
                        e.get("reason").and_then(|x| x.as_str());
                    let precedence = matches!(
                        reason,
                        Some("hand_stopped")
                            | Some("supervisor_silent")
                            | Some("invalid_trace_id")
                            | Some("duplicate_trace_id")
                    );
                    if precedence {
                        continue;
                    }
                    let ts = e.get("ts").and_then(|x| x.as_u64());
                    let fresh = match (gov_vts, ts) {
                        (Some(Some(vts)), Some(ts)) => {
                            vts <= ts.saturating_add(VERDICT_FRESH_SECS)
                                && ts.saturating_sub(vts)
                                    <= VERDICT_FRESH_SECS
                        }
                        _ => false,
                    };
                    let ok = match reason {
                        Some("stale_verdict") => match (gov_vts, ts) {
                            (Some(Some(vts)), Some(ts)) => {
                                ts.saturating_sub(vts)
                                    > VERDICT_FRESH_SECS
                                    && vts <= ts
                            }
                            _ => false,
                        },
                        Some("future_verdict") => {
                            match (gov_vts, ts) {
                                (Some(Some(vts)), Some(ts)) => {
                                    vts > ts
                                        .saturating_add(VERDICT_FRESH_SECS)
                                }
                                _ => false,
                            }
                        }
                        _ => fresh,
                    };
                    if !ok {
                        return Err(
                            "supervisor_journal_inconsistent_verdict_freshness"
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
        // A52 (cycle 531): verdict identity presence. The
        // guardian records size+sha256 only when it read
        // the whole file inside the bound (clear/block);
        // every unknown verdict carries both-null (A29).
        // A clear/block verdict with both-null identity
        // covers no identifiable bytes, and an unknown
        // verdict carrying an identity claims bytes the
        // guardian never read — neither is complete
        // history. (A40 binds the first decision to the
        // governing verdict identity; A47 checks its
        // shape; presence by verdict class is this bind.)
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.guardian_verdict")
            {
                continue;
            }
            let present = matches!(
                e.get("target_size"),
                Some(v) if !v.is_null()
            ) && matches!(
                e.get("target_sha256"),
                Some(v) if !v.is_null()
            );
            let absent = matches!(
                e.get("target_size"),
                Some(v) if v.is_null()
            ) && matches!(
                e.get("target_sha256"),
                Some(v) if v.is_null()
            );
            let ok = match e.get("verdict").and_then(|x| x.as_str()) {
                Some("clear") => present,
                Some(v) if v.starts_with("block:") => present,
                Some(v) if v.starts_with("unknown:") => absent,
                _ => false,
            };
            if !ok {
                return Err(
                    "supervisor_journal_inconsistent_verdict_identity"
                        .to_string(),
                );
            }
        }
        // A53 (cycle 532): closed verdict vocabulary. The
        // guardian records only `clear`, `block:eicar`
        // (its sole Block reason), or `unknown:<reason>`
        // from the closed unknown set (A48, incl.
        // `metadata_failed:<Kind>`). A38 checked only the
        // prefix, so a forged block reason with a matching
        // forged refusal, or a forged unknown verdict
        // under a precedence refusal, replayed as complete
        // history the guardian never produced. Every
        // verdict line binds, superseded ones included;
        // the forged value is never echoed.
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.guardian_verdict")
            {
                continue;
            }
            let ok = match e.get("verdict").and_then(|x| x.as_str()) {
                Some("clear") | Some("block:eicar") => true,
                Some(v) => match v.strip_prefix("unknown:") {
                    Some(r) => {
                        matches!(
                            r,
                            "guardian_unavailable"
                                | "not_regular_file"
                                | "file_not_found"
                                | "permission_denied"
                                | "read_failed"
                                | "file_too_large"
                                | "changed_during_scan"
                        ) || r
                            .strip_prefix("metadata_failed:")
                            .map(|k| {
                                !k.is_empty()
                                    && k.bytes().all(|b| {
                                        b.is_ascii_alphabetic()
                                    })
                            })
                            .unwrap_or(false)
                    }
                    None => false,
                },
                None => false,
            };
            if !ok {
                return Err(
                    "supervisor_journal_invalid_verdict_vocabulary"
                        .to_string(),
                );
            }
        }
        // A54 (cycle 533): trace identity agreement. The
        // live chain refuses an unjoinable trace id by
        // name before verdict use (A28), outranked only
        // by hand_stopped and supervisor_silent. A
        // shadow-accept or verdict-driven refusal under
        // an unjoinable trace id is history the chain
        // never produced; honest invalid_trace_id and
        // precedence refusals under it still replay.
        if !trace_id_joinable(trace_id) {
            for e in &decision_events {
                let ok = e.get("decision").and_then(|x| x.as_str())
                    == Some("refused")
                    && matches!(
                        e.get("reason").and_then(|x| x.as_str()),
                        Some("hand_stopped")
                            | Some("supervisor_silent")
                            | Some("invalid_trace_id")
                    );
                if !ok {
                    return Err(
                        "supervisor_journal_inconsistent_trace_identity"
                            .to_string(),
                    );
                }
            }
        }
        // A55 (cycle 534): journal-corrupt verdict
        // agreement. The live chain flips only a would-be
        // shadow-accept (clear governing verdict) to
        // supervisor_journal_corrupt (A31); block/unknown
        // keep their verdict reasons, so a corrupt refusal
        // over a non-clear verdict masks the guardian's
        // actual verdict and is not complete history.
        let mut gov55: Option<&str> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => {
                    gov55 = e.get("verdict").and_then(|x| x.as_str());
                }
                Some("chain.hand_decision")
                    if e.get("reason").and_then(|x| x.as_str())
                        == Some("supervisor_journal_corrupt") =>
                {
                    if gov55 != Some("clear") {
                        return Err(
                            "supervisor_journal_inconsistent_corrupt_verdict"
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
        // A56 (cycle 535): invalid-trace verdict agreement.
        // The live chain records invalid_trace_id only
        // under an unjoinable trace id (A28, converse of
        // A54); under a joinable id that refusal masks the
        // governing verdict — clear would shadow-accept,
        // block/unknown would keep their verdict reasons.
        if trace_id_joinable(trace_id) {
            for e in &decision_events {
                if e.get("reason").and_then(|x| x.as_str())
                    == Some("invalid_trace_id")
                {
                    return Err(
                        "supervisor_journal_inconsistent_invalid_trace"
                            .to_string(),
                    );
                }
            }
        }
        // A57 (cycle 536): duplicate-trace prior-decision
        // agreement. The live chain records
        // duplicate_trace_id only when a hand decision
        // already exists under that trace id in the
        // journal (A28); as the first recorded decision
        // it masks the governing verdict — clear would
        // shadow-accept, block/unknown would keep their
        // verdict reasons — or claims a prior decision
        // the journal cannot show. Either way it is not
        // complete history.
        for (i, e) in decision_events.iter().enumerate() {
            if i == 0
                && e.get("reason").and_then(|x| x.as_str())
                    == Some("duplicate_trace_id")
            {
                return Err(
                    "supervisor_journal_inconsistent_duplicate_trace"
                        .to_string(),
                );
            }
        }
        // A59 (cycle 538): later-cycle target identity.
        // A40 binds only the first decision to its governing
        // verdict; every cycle's decision is bound to the
        // exact target its own governing verdict read
        // (A29), including honest duplicate/precedence
        // cycles. A swapped target name/size/sha256 in a
        // later decision is not complete history.
        let mut gov59: Option<&Value> = None;
        for e in &events {
            match e.get("event").and_then(|x| x.as_str()) {
                Some("chain.guardian_verdict") => gov59 = Some(e),
                Some("chain.hand_decision") => {
                    let bound = gov59.map(|v| {
                        matches!(
                            v.get("target_name")
                                .and_then(|x| x.as_str()),
                            Some(n) if !n.is_empty()
                        ) && ["target_name", "target_size",
                              "target_sha256"]
                            .iter()
                            .all(|k| {
                                v.get(k).cloned()
                                    .unwrap_or(Value::Null)
                                    == e.get(k).cloned()
                                        .unwrap_or(Value::Null)
                            })
                    }).unwrap_or(false);
                    if !bound {
                        return Err(
                            "supervisor_journal_inconsistent_target"
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
        // A61 (cycle 540): target name shape. The writer
        // records only the target's file_name (A29), never
        // a path; A59 binds decision to verdict but a
        // path-bearing name matching on both lines still
        // replayed as complete. Every verdict name must
        // be a plain file name (the writer's no-file_name
        // fallback forms "/" and ".." stay honest); the
        // forged name is never echoed.
        for v in events.iter().filter(|e| {
            e.get("event").and_then(|x| x.as_str())
                == Some("chain.guardian_verdict")
        }) {
            let name = v.get("target_name").and_then(|x| x.as_str());
            let plain = matches!(name, Some(n)
                if !n.is_empty()
                    && (n == "/" || n == ".."
                        || !n.contains(['/', '\\'])));
            if !plain {
                return Err(
                    "supervisor_journal_invalid_target_name"
                        .to_string(),
                );
            }
        }
        // A62 (cycle 541): core event ts order. A50 binds
        // ts inside each cycle, but the sequential chain
        // stamps runs in journal order, so core ts must
        // never run backwards across the trace — a later
        // cycle stamped before the first, or a superseded
        // verdict stamped after its governing verdict, is
        // spliced time, not complete history. Auxiliary
        // lines do not bind. (A missing/non-numeric core
        // ts already refuses under A50.)
        let mut last_ts: Option<u64> = None;
        for e in &events {
            if !matches!(
                e.get("event").and_then(|x| x.as_str()),
                Some("chain.guardian_verdict")
                    | Some("chain.hand_decision")
                    | Some("chain.island_surface")
            ) {
                continue;
            }
            let ts = e.get("ts").and_then(|x| x.as_u64());
            if matches!((last_ts, ts), (Some(prev), Some(now))
                if now < prev)
            {
                return Err(
                    "supervisor_journal_inconsistent_event_ts_order"
                        .to_string(),
                );
            }
            if ts.is_some() {
                last_ts = ts;
            }
        }
        // A63 (cycle 542): verdict_ts shape and order on
        // every verdict line. The writer always stamps a
        // numeric verdict_ts; A49 binds only the governing
        // verdict and skips precedence refusals, so a
        // missing/non-numeric verdict_ts under
        // hand_stopped, or verdict_ts running backwards
        // across verdict lines (superseded after
        // governing, later cycle before first), is
        // spliced history the chain never produced.
        let mut last_vts: Option<u64> = None;
        for e in &events {
            if e.get("event").and_then(|x| x.as_str())
                != Some("chain.guardian_verdict")
            {
                continue;
            }
            let vts = e.get("verdict_ts").and_then(|x| x.as_u64());
            let vts_ok = match (last_vts, vts) {
                (None, Some(_)) => true,
                (Some(prev), Some(now)) => now >= prev,
                _ => false,
            };
            if !vts_ok {
                return Err(
                    "supervisor_journal_inconsistent_verdict_ts"
                        .to_string(),
                );
            }
            last_vts = vts;
        }
    }
    Ok(events)
}

/// Replay after restart: recorded events in order. On journal
/// death/corruption a named marker event is appended instead of
/// silently presenting partial history as complete; supervisor
/// verification should use `replay_chain_checked`.
pub fn replay_chain(data_dir: &Path, trace_id: &str) -> Vec<Value> {
    match replay_chain_checked(data_dir, trace_id) {
        Ok(events) => events,
        Err(reason) => vec![json!({
            "event": "chain.journal_unavailable",
            "trace_id": trace_id,
            "reason": reason,
        })],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardian::EICAR;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bimo-chain-{}-{}-{}",
            tag,
            std::process::id(),
            utc_now_secs()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn live_supervisor(d: &Path) -> HandControl {
        let c = HandControl::new(d, 30);
        c.write_supervisor_heartbeat().unwrap();
        c
    }

    #[test]
    // proves: guardian->hand
    fn chain_refusal_eicar() {
        let d = dir("refuse");
        let target = d.join("bad.bin");
        fs::write(&target, EICAR).unwrap();
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &Guardian::default(), &live_supervisor(&d),
            "trace-refuse", now, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.reason, "blocked_eicar");
        assert_eq!(out.named_neighbour.as_deref(), Some("guardian"));
        assert!(!out.eye_cause.is_empty() && !out.eye_fix_button.is_empty());
    }

    #[test]
    fn chain_shadow_accept_clean() {
        let d = dir("shadow");
        let target = d.join("clean.txt");
        fs::write(&target, b"hello").unwrap();
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &Guardian::default(), &live_supervisor(&d),
            "trace-shadow", now, now,
        );
        // Clear never executes: shadow accept only, execution disabled.
        assert_eq!(out.decision, "shadow_accepted_execution_disabled");
        assert_eq!(out.reason, "clear_shadow_only");
    }

    #[test]
    // proves: hand->eye
    fn chain_meaning_flip() {
        // Same chain shape, opposite verdicts: decision AND explanation
        // must flip, proving consumers understand meaning, not arrival.
        let d = dir("flip");
        let bad = d.join("bad.bin");
        fs::write(&bad, EICAR).unwrap();
        let clean = d.join("clean.txt");
        fs::write(&clean, b"hello").unwrap();
        let now = utc_now_secs();
        let c = live_supervisor(&d);
        let a = run_guardian_chain(&d, &bad, &Guardian::default(), &c, "trace-flip-a", now, now);
        let b = run_guardian_chain(&d, &clean, &Guardian::default(), &c, "trace-flip-b", now, now);
        assert_ne!(a.decision, b.decision);
        assert_ne!(a.eye_title, b.eye_title);
        assert_ne!(a.eye_cause, b.eye_cause);
    }

    #[test]
    fn chain_cut_guardian_named() {
        let d = dir("cut-guardian");
        let target = d.join("clean.txt");
        fs::write(&target, b"hello").unwrap();
        let absent = Guardian::with_base(&d.join("no-such-guardian-base"));
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &absent, &live_supervisor(&d),
            "trace-cut-guardian", now, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.reason, "guardian_unavailable");
        assert_eq!(out.named_neighbour.as_deref(), Some("guardian"));
    }

    #[test]
    // proves: supervisor->hand
    fn chain_cut_supervisor_named() {
        let d = dir("cut-supervisor");
        let target = d.join("clean.txt");
        fs::write(&target, b"hello").unwrap();
        let silent = HandControl::new(&d, 30); // no heartbeat written
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &Guardian::default(), &silent,
            "trace-cut-supervisor", now, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.reason, "supervisor_silent");
        assert_eq!(out.named_neighbour.as_deref(), Some("supervisor"));
    }

    #[test]
    fn chain_stale_verdict_blocks_action() {
        let d = dir("stale");
        let target = d.join("clean.txt");
        fs::write(&target, b"hello").unwrap();
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &Guardian::default(), &live_supervisor(&d),
            "trace-stale", now - VERDICT_FRESH_SECS - 1, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.reason, "stale_verdict");
    }

    #[test]
    // proves: guardian->supervisor
    fn chain_replay_after_restart() {
        let d = dir("replay");
        let target = d.join("bad.bin");
        fs::write(&target, EICAR).unwrap();
        let now = utc_now_secs();
        let out = run_guardian_chain(
            &d, &target, &Guardian::default(), &live_supervisor(&d),
            "trace-replay", now, now,
        );
        // Simulate restart: fresh read from disk only, by trace id.
        let events = replay_chain(&d, "trace-replay");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["event"], "chain.guardian_verdict");
        assert_eq!(events[1]["event"], "chain.hand_decision");
        assert_eq!(events[2]["event"], "chain.island_surface");
        assert_eq!(events[2]["island_state"], "alert");
        assert_eq!(events[1]["decision"], out.decision.as_str());
        assert_eq!(events[1]["reason"], out.reason.as_str());
    }
}
