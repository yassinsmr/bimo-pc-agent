//! Supervisor refusal vocabulary (supervisor contract package §5/§10,
//! council 200): every `caller_refused:`/`enable_refused:` name the code
//! can emit, mapped to exactly one island display category.
//!
//! أ Decide («خاصك تقرر») — Yassin must decide.
//! ب SafeStop («توقف بأمان») — stopped safely, no decision needed.
//! ج NamedCorruption («فساد مسمى») — named corruption; show the
//! sanitised name and the supervisor-repair next step.
//!
//! Hard rule (council 200): a refusal name NOT in this table classifies
//! as NamedCorruption by default — never Decide, never SafeStop. The
//! coverage test below scans caller.rs+enable.rs source and fails on
//! any drift between emitted names and this table, so a new refusal
//! cannot ship unclassified.

/// Island display category for a refusal (contract §5, three only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCategory {
    /// أ — Yassin must decide.
    Decide,
    /// ب — stopped safely.
    SafeStop,
    /// ج — named corruption (also the unknown-name default).
    NamedCorruption,
}

impl RefusalCategory {
    /// Stable machine name for logs/receipts.
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalCategory::Decide => "decide",
            RefusalCategory::SafeStop => "safe_stop",
            RefusalCategory::NamedCorruption => "named_corruption",
        }
    }

    /// Island title (contract §5 wording).
    pub fn island_title(self) -> &'static str {
        match self {
            RefusalCategory::Decide => "خاصك تقرر",
            RefusalCategory::SafeStop => "توقف بأمان",
            RefusalCategory::NamedCorruption => "فساد مسمى",
        }
    }
}

/// The closed refusal table: 103 names (أ=5, ب=32, ج=66) — the 99
/// council-200 caller/enable names plus enable_act/enable_undo names
/// found by council 264's unscanned-vocabulary condition — kept
/// drift-free by the coverage test. `delegation_escape_refused:*`
/// (brake catalogue, hyphenated entries) is a separate vocabulary with
/// its own user-action mapping in brake.rs, deliberately excluded.
pub const REFUSAL_TABLE: &[(&str, RefusalCategory)] = &[
    ("caller_refused:already_approved_shadow_terminal", RefusalCategory::SafeStop),
    ("caller_refused:already_decided", RefusalCategory::SafeStop),
    ("caller_refused:approval_expired", RefusalCategory::SafeStop),
    ("caller_refused:aside_without_audit_repair_required", RefusalCategory::NamedCorruption),
    ("caller_refused:card_designated_dir_not_current_pin", RefusalCategory::NamedCorruption),
    ("caller_refused:card_hash_mismatch", RefusalCategory::NamedCorruption),
    ("caller_refused:card_quota_remaining_mismatch_recomputed", RefusalCategory::NamedCorruption),
    ("caller_refused:decision_quarantined_tombstone_terminal", RefusalCategory::NamedCorruption),
    ("caller_refused:duplicate_pending_expires_at", RefusalCategory::NamedCorruption),
    ("caller_refused:duplicate_pin_seq_recovery_required", RefusalCategory::NamedCorruption),
    ("caller_refused:duplicate_request_epoch", RefusalCategory::NamedCorruption),
    ("caller_refused:duplicate_tombstone", RefusalCategory::NamedCorruption),
    ("caller_refused:duplicate_tombstone_epoch", RefusalCategory::NamedCorruption),
    ("caller_refused:epoch_overflow", RefusalCategory::NamedCorruption),
    ("caller_refused:fencing_exemption_not_named", RefusalCategory::NamedCorruption),
    ("caller_refused:full_view_attestation_required", RefusalCategory::Decide),
    ("caller_refused:hash_not_hex64", RefusalCategory::NamedCorruption),
    ("caller_refused:hash_not_safe_name", RefusalCategory::NamedCorruption),
    ("caller_refused:incomplete_intent_pending", RefusalCategory::Decide),
    ("caller_refused:intent_dir_not_pinned", RefusalCategory::SafeStop),
    ("caller_refused:journal_audit_record_count_cap_exceeded", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_audit_repair_reserve_preserved", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_audit_total_size_cap_exceeded", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_busy_serialized", RefusalCategory::SafeStop),
    ("caller_refused:journal_corrupt", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_entry_unreadable", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_lock_fencing_lost", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_lock_future_mtime", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_lock_not_held", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_lock_wrong_journal", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_record_count_cap_exceeded", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_record_size_cap_exceeded", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_repair_rename", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_repair_write_failed", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_total_size_cap_exceeded", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_unreadable", RefusalCategory::NamedCorruption),
    ("caller_refused:journal_write_name_not_single_component", RefusalCategory::NamedCorruption),
    ("caller_refused:lock_reclaim_audit_failed", RefusalCategory::NamedCorruption),
    ("caller_refused:no_duplicate_pin_seq", RefusalCategory::SafeStop),
    ("caller_refused:no_pending_approval_request", RefusalCategory::SafeStop),
    ("caller_refused:no_pinned_policy", RefusalCategory::SafeStop),
    ("caller_refused:no_such_incomplete_intent", RefusalCategory::SafeStop),
    ("caller_refused:no_such_journal_record", RefusalCategory::SafeStop),
    ("caller_refused:orphan_decision", RefusalCategory::NamedCorruption),
    ("caller_refused:pin_history_unavailable", RefusalCategory::NamedCorruption),
    ("caller_refused:pin_journaled_policy_write_failed_repin_recovers", RefusalCategory::NamedCorruption),
    ("caller_refused:pin_recovery_audit_failed", RefusalCategory::NamedCorruption),
    ("caller_refused:pin_recovery_rename_repair_required", RefusalCategory::NamedCorruption),
    ("caller_refused:pin_sequence_overflow", RefusalCategory::NamedCorruption),
    ("caller_refused:pinned_dir_canonicalize", RefusalCategory::NamedCorruption),
    ("caller_refused:pinned_dir_missing", RefusalCategory::SafeStop),
    ("caller_refused:pinned_dir_no_longer_exists", RefusalCategory::SafeStop),
    ("caller_refused:pinned_dir_no_longer_real_dir", RefusalCategory::NamedCorruption),
    ("caller_refused:pinned_dir_not_real_dir", RefusalCategory::NamedCorruption),
    ("caller_refused:pinned_dir_reparse", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_changed_since_request_repin", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_hash_mismatch_tampered", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_malformed", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_not_latest_pin_rollback", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_quota_out_of_bounds", RefusalCategory::NamedCorruption),
    ("caller_refused:policy_unknown_or_missing_fields", RefusalCategory::NamedCorruption),
    ("caller_refused:production_mint_disabled_shadow_only_council182", RefusalCategory::SafeStop),
    ("caller_refused:production_mint_unexpectedly_open", RefusalCategory::NamedCorruption),
    ("caller_refused:quarantine_audit_failed", RefusalCategory::NamedCorruption),
    ("caller_refused:quarantine_audit_orphan_repair_required", RefusalCategory::NamedCorruption),
    ("caller_refused:quarantine_name_not_safe", RefusalCategory::NamedCorruption),
    ("caller_refused:quarantine_rename_failed_repair_required", RefusalCategory::NamedCorruption),
    ("caller_refused:quarantine_ts_future", RefusalCategory::NamedCorruption),
    ("caller_refused:quota_above_hard_ceiling", RefusalCategory::SafeStop),
    ("caller_refused:quota_approvals_per_day_exceeded", RefusalCategory::SafeStop),
    ("caller_refused:quota_content_bytes_per_day_exceeded", RefusalCategory::SafeStop),
    ("caller_refused:quota_must_be_positive", RefusalCategory::SafeStop),
    ("caller_refused:quota_overflow", RefusalCategory::NamedCorruption),
    ("caller_refused:record_not_corrupt_no_quarantine", RefusalCategory::SafeStop),
    ("caller_refused:request_quarantined_tombstone_terminal", RefusalCategory::NamedCorruption),
    ("caller_refused:target_no_longer_absent", RefusalCategory::SafeStop),
    ("caller_refused:tombstone_without_audit_repair_required", RefusalCategory::NamedCorruption),
    ("caller_refused:ts_overflow", RefusalCategory::NamedCorruption),
    ("enable_refused:content_empty", RefusalCategory::SafeStop),
    ("enable_refused:content_nul", RefusalCategory::SafeStop),
    ("enable_refused:content_over_bound", RefusalCategory::SafeStop),
    ("enable_refused:designated_dir_canonicalize", RefusalCategory::NamedCorruption),
    ("enable_refused:designated_dir_missing", RefusalCategory::SafeStop),
    ("enable_refused:designated_dir_not_dir", RefusalCategory::NamedCorruption),
    ("enable_refused:designated_dir_reparse", RefusalCategory::NamedCorruption),
    ("enable_refused:escape_debt_unacknowledged", RefusalCategory::Decide),
    ("enable_refused:extension_not_allowed", RefusalCategory::SafeStop),
    ("enable_refused:file_name_length", RefusalCategory::SafeStop),
    ("enable_refused:file_name_separator", RefusalCategory::SafeStop),
    ("enable_refused:file_name_traversal_or_trailing", RefusalCategory::SafeStop),
    ("enable_refused:gate_disabled", RefusalCategory::SafeStop),
    ("enable_refused:gate_disabled_or_revoked", RefusalCategory::SafeStop),
    ("enable_refused:incomplete_intent_pending", RefusalCategory::Decide),
    ("enable_refused:intent_already_completed_replay", RefusalCategory::NamedCorruption),
    ("enable_refused:lease_expired", RefusalCategory::SafeStop),
    ("enable_refused:lease_intent_mismatch", RefusalCategory::NamedCorruption),
    ("enable_refused:reserved_device_name", RefusalCategory::SafeStop),
    ("enable_refused:shadow_intent_mismatch", RefusalCategory::NamedCorruption),
    ("enable_refused:target_escapes_designated_dir", RefusalCategory::NamedCorruption),
    ("enable_act_refused:create_new", RefusalCategory::NamedCorruption),
    ("enable_refused:target_exists", RefusalCategory::SafeStop),
    ("enable_undo_refused:hash_mismatch_user_modified", RefusalCategory::Decide),
    ("enable_undo_refused:read", RefusalCategory::NamedCorruption),
];

/// Classify a refusal name. A trailing `:detail` suffix (kind, sanitised
/// file name) is stripped before lookup. Unknown names — including
/// empty and foreign vocabularies — are NamedCorruption, never softer.
pub fn classify_refusal(name: &str) -> RefusalCategory {
    match table_index(name) {
        Some(i) => REFUSAL_TABLE[i].1,
        None => RefusalCategory::NamedCorruption,
    }
}

/// Index of `name`'s base (`<unit>_refused:<reason>`, detail stripped)
/// in the closed table, or None for unknown/foreign names.
fn table_index(name: &str) -> Option<usize> {
    let (unit, rest) = name.split_once(':')?;
    if !unit.ends_with("_refused") {
        return None;
    }
    let reason = match rest.split_once(':') {
        Some((reason, _detail)) => reason,
        None => rest,
    };
    REFUSAL_TABLE.iter().position(|(n, _)| {
        n.split_once(':').map_or(false, |(u, r)| u == unit && r == reason)
    })
}

/// Local refusal counters (council 265 survivor M6): counts by table
/// name and by category, for supervisor health / the night audio.
/// Lifecycle (council 272): in-memory only, cumulative since process
/// start, no reset and no persistence — totals restart at zero with
/// the process and must be labelled as such by any consumer.
/// `unknown_count() > 0` means vocabulary drift or foreign input and
/// must surface in supervisor health / the night audio.
/// The `:detail` suffix is never stored — only the closed-table base
/// name (or the single unknown bucket) is counted, so no file name or
/// free text can leak into the counters. Counts saturate, never wrap.
#[derive(Debug, Clone)]
pub struct RefusalCounters {
    by_name: [u64; REFUSAL_TABLE.len()],
    unknown: u64,
    escalated_up_to: u64,
    /// Council 319 S2: boot epoch this counter instance belongs to
    /// (0 = unstamped) and a per-record sequence. A baseline clone
    /// carries both, so a reset/restart/stale baseline is detectable
    /// by identity, not only by counts going backwards.
    epoch: u64,
    seq: u64,
}

impl Default for RefusalCounters {
    fn default() -> Self {
        Self { by_name: [0; REFUSAL_TABLE.len()], unknown: 0, escalated_up_to: 0, epoch: 0, seq: 0 }
    }
}

/// Structured refusal delta value (council 319 S1). Machine
/// fields only; `render_arabic` is the sole Arabic layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalDelta {
    pub decide: u64,
    pub safe_stop: u64,
    /// Includes the unknown delta (unknowns are NamedCorruption).
    pub named_corruption: u64,
    pub unknown_delta: u64,
    pub unknown_total: u64,
    pub baseline_epoch: u64,
    pub epoch: u64,
    pub baseline_seq: u64,
    pub seq: u64,
    pub reset: bool,
}

impl RefusalDelta {
    pub fn is_silent(&self) -> bool {
        !self.reset && self.decide == 0 && self.safe_stop == 0
            && self.named_corruption == 0 && self.unknown_delta == 0
    }

    /// Arabic night-audio rendering — presentation only.
    pub fn render_arabic(&self) -> String {
        if self.reset {
            return format!(
                "عدادات الرفض تعاودات من الصفر (إعادة تشغيل أو تصفير): قرار {}، توقف بأمان {}، فساد مسمى {}، المجهولة منذ الإقلاع {}",
                self.decide, self.safe_stop, self.named_corruption, self.unknown_total);
        }
        format!(
            "رفضات جديدة: قرار {}، توقف بأمان {}، فساد مسمى {}، مجهولة {} (المجهولة منذ الإقلاع {})",
            self.decide, self.safe_stop, self.named_corruption,
            self.unknown_delta, self.unknown_total)
    }
}

impl RefusalCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn new_const() -> Self {
        Self { by_name: [0; REFUSAL_TABLE.len()], unknown: 0, escalated_up_to: 0, epoch: 0, seq: 0 }
    }

    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn seq(&self) -> u64 { self.seq }

    /// Stamp the boot epoch once (council 319 S2). Refuses to
    /// re-stamp a different epoch over recorded counts: that would
    /// launder a reset into continuity. Returns true when stamped
    /// (or already this epoch).
    pub fn stamp_epoch(&mut self, epoch: u64) -> bool {
        if epoch == 0 { return false; }
        if self.epoch == epoch { return true; }
        if self.epoch != 0 || self.seq != 0 { return false; }
        self.epoch = epoch;
        true
    }

    /// Record one refusal; returns its category (unknown = corruption).
    pub fn record(&mut self, name: &str) -> RefusalCategory {
        self.seq = self.seq.saturating_add(1);
        match table_index(name) {
            Some(i) => {
                self.by_name[i] = self.by_name[i].saturating_add(1);
                REFUSAL_TABLE[i].1
            }
            None => {
                self.unknown = self.unknown.saturating_add(1);
                RefusalCategory::NamedCorruption
            }
        }
    }

    /// Non-zero counts as (base name, category, count), table order.
    pub fn snapshot(&self) -> Vec<(&'static str, RefusalCategory, u64)> {
        REFUSAL_TABLE
            .iter()
            .zip(self.by_name.iter())
            .filter(|(_, c)| **c > 0)
            .map(|((n, cat), c)| (*n, *cat, *c))
            .collect()
    }

    pub fn unknown_count(&self) -> u64 {
        self.unknown
    }

    /// Structured refusal delta (council 319 S1): the value
    /// consumers (night audio, UI, log search) read; Arabic is a
    /// separate rendering layer (`RefusalDelta::render_arabic`),
    /// never parsed back. `reset` is true when the baseline is
    /// from another epoch, ahead in sequence, or ahead in any
    /// count — a restart/reset/corrupt baseline, never silent zero.
    pub fn delta_since(&self, baseline: &RefusalCounters) -> RefusalDelta {
        let (mut d, mut s, mut n) = (0u64, 0u64, 0u64);
        for ((_, cat), (cur, base)) in REFUSAL_TABLE.iter()
            .zip(self.by_name.iter().zip(baseline.by_name.iter())) {
            let delta = cur.saturating_sub(*base);
            match cat {
                RefusalCategory::Decide => d = d.saturating_add(delta),
                RefusalCategory::SafeStop => s = s.saturating_add(delta),
                RefusalCategory::NamedCorruption => n = n.saturating_add(delta),
            }
        }
        let reset = (self.epoch != 0 && baseline.epoch != 0 && self.epoch != baseline.epoch)
            || self.seq < baseline.seq
            || self.unknown < baseline.unknown
            || self.by_name.iter().zip(baseline.by_name.iter()).any(|(c, b)| c < b);
        // Council 350 (contrarian): a reset/other-epoch baseline
        // must not launder a refusal spike — the delta then
        // carries the full current-epoch totals, not a diff.
        let (d, s, n, unknown_delta) = if reset {
            let (td, ts, tn) = self.category_totals();
            (td, ts, tn, self.unknown)
        } else {
            (d, s, n.saturating_add(self.unknown.saturating_sub(baseline.unknown)),
             self.unknown.saturating_sub(baseline.unknown))
        };
        RefusalDelta {
            decide: d, safe_stop: s,
            named_corruption: n,
            unknown_delta, unknown_total: self.unknown,
            baseline_epoch: baseline.epoch, epoch: self.epoch,
            baseline_seq: baseline.seq, seq: self.seq,
            reset,
        }
    }

    /// Night-audio delta since a baseline clone (council 273 I8):
    /// silent (None) when nothing changed; otherwise the Arabic
    /// rendering of the structured delta. The unknown delta is
    /// always named explicitly, never folded silently into
    /// corruption, and an unknown-only change still speaks.
    pub fn night_delta_since(&self, baseline: &RefusalCounters) -> Option<String> {
        let delta = self.delta_since(baseline);
        if delta.is_silent() { None } else { Some(delta.render_arabic()) }
    }

    /// Persist counters with their epoch/sequence identity
    /// (council 319 S2) as one bounded line:
    /// `refusal-counters:v1 epoch=E seq=S unknown=U escalated=X name=count,...`
    /// Only closed-table base names, never detail. Parsing is
    /// fail-closed: any unknown field/name or malformed number
    /// rejects the whole line (None), never a partial restore.
    pub fn to_persisted_line(&self) -> String {
        let mut out = format!(
            "refusal-counters:v1 epoch={} seq={} unknown={} escalated={}",
            self.epoch, self.seq, self.unknown, self.escalated_up_to);
        for ((name, _), c) in REFUSAL_TABLE.iter().zip(self.by_name.iter()) {
            if *c > 0 { out.push_str(&format!(" {}={}", name, c)); }
        }
        out
    }

    pub fn from_persisted_line(line: &str) -> Option<RefusalCounters> {
        let mut parts = line.split_whitespace();
        if parts.next()? != "refusal-counters:v1" { return None; }
        let mut c = RefusalCounters::new();
        let (mut seen_epoch, mut seen_seq, mut seen_unknown, mut seen_esc) = (false, false, false, false);
        for part in parts {
            let (k, v) = part.split_once('=')?;
            let num: u64 = v.parse().ok()?;
            match k {
                "epoch" if !seen_epoch => { c.epoch = num; seen_epoch = true; }
                "seq" if !seen_seq => { c.seq = num; seen_seq = true; }
                "unknown" if !seen_unknown => { c.unknown = num; seen_unknown = true; }
                "escalated" if !seen_esc => { c.escalated_up_to = num; seen_esc = true; }
                name => {
                    let i = REFUSAL_TABLE.iter().position(|(n, _)| *n == name)?;
                    if c.by_name[i] != 0 { return None; }
                    c.by_name[i] = num;
                }
            }
        }
        if !seen_epoch || !seen_seq || !seen_unknown || !seen_esc
            || c.escalated_up_to > c.unknown { return None; }
        // Sequence must cover every counted record (council 350):
        // a smaller seq means replay/truncation, reject whole.
        let counted = c.by_name.iter().fold(c.unknown, |a, x| a.saturating_add(*x));
        if c.seq < counted { return None; }
        Some(c)
    }

    /// Delivery-safe escalation (council 318): peek the cumulative
    /// unknown count awaiting escalation without consuming it; the
    /// consumer acks only after the warning is durably delivered,
    /// so a crash before ack replays it. Acking an older peek never
    /// swallows unknowns that arrived after that peek.
    pub fn peek_unknown_escalation(&self) -> Option<u64> {
        if self.unknown > self.escalated_up_to { Some(self.unknown) } else { None }
    }

    pub fn ack_unknown_escalation(&mut self, acked_cumulative: u64) {
        let acked = acked_cumulative.min(self.unknown);
        if acked > self.escalated_up_to { self.escalated_up_to = acked; }
    }

    /// Aggregated unknown escalation (council 273 I14): immediate
    /// peek+ack, once per batch of unknowns. Lossy if the caller
    /// then fails to deliver — prefer peek/ack (council 318).
    pub fn take_unknown_escalation(&mut self) -> Option<u64> {
        let pending = self.peek_unknown_escalation()?;
        self.ack_unknown_escalation(pending);
        Some(pending)
    }

    /// Totals per category; unknown names count as NamedCorruption.
    pub fn category_totals(&self) -> (u64, u64, u64) {
        let (mut d, mut s, mut n) = (0u64, 0u64, self.unknown);
        for ((_, cat), c) in REFUSAL_TABLE.iter().zip(self.by_name.iter()) {
            match cat {
                RefusalCategory::Decide => d = d.saturating_add(*c),
                RefusalCategory::SafeStop => s = s.saturating_add(*c),
                RefusalCategory::NamedCorruption => n = n.saturating_add(*c),
            }
        }
        (d, s, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn emitted_names() -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        // Council 272: scan every crate source file, not only the two
        // original emitters, so a new emitter file cannot bypass the
        // table. refusal.rs itself is excluded (it holds the table and
        // spoof fixtures). delegation_escape_refused:* is the brake
        // vocabulary, documented exclusion with its own mapping.
        for src in [
            include_str!("brake.rs"), include_str!("caller.rs"),
            include_str!("chain.rs"), include_str!("control.rs"),
            include_str!("crypto.rs"), include_str!("enable.rs"),
            include_str!("executor.rs"), include_str!("guardian.rs"),
            include_str!("kill.rs"), include_str!("lib.rs"),
            include_str!("link.rs"), include_str!("msi.rs"),
            include_str!("organize.rs"), include_str!("queue.rs"),
            include_str!("revert.rs"), include_str!("supervisor.rs"),
            include_str!("test_env.rs"), include_str!("update.rs"),
            include_str!("win32.rs"),
        ] {
            // Dynamic construction of a caller/enable refusal name
            // would evade the literal scan: fail on it.
            for unit in ["caller_refused:{", "enable_refused:{", "enable_act_refused:{", "enable_undo_refused:{"] {
                assert!(!src.contains(unit), "dynamic refusal construction {}", unit);
            }
            for (i, _) in src.match_indices("_refused:") {
                let start = src[..i].rfind(|c: char| !(c.is_ascii_lowercase() || c == '_')).map(|p| p + 1).unwrap_or(0);
                let rest = &src[start..];
                let end = rest.find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == ':')).unwrap_or(rest.len());
                let name = &rest[..end];
                // Keep `<unit>_refused:<reason>` (two segments).
                let mut parts = name.split(':');
                if let (Some(u), Some(r)) = (parts.next(), parts.next()) {
                    if u.ends_with("_refused") && u != "delegation_escape_refused" && !r.is_empty() {
                        out.insert(format!("{}:{}", u, r));
                    }
                }
            }
        }
        out
    }

    #[test]
    // proves: supervisor-contract->supervisor
    fn refusal_table_covers_every_emitted_name() {
        let emitted = emitted_names();
        let table: BTreeSet<String> = REFUSAL_TABLE.iter().map(|(n, _)| n.to_string()).collect();
        assert_eq!(emitted, table, "refusal vocabulary drift: emitted vs table");
        assert_eq!(table.len(), 103);
        let count = |c: RefusalCategory| REFUSAL_TABLE.iter().filter(|(_, x)| *x == c).count();
        assert_eq!(count(RefusalCategory::Decide), 5);
        assert_eq!(count(RefusalCategory::SafeStop), 32);
        assert_eq!(count(RefusalCategory::NamedCorruption), 66);
    }

    #[test]
    fn unknown_refusal_is_named_corruption_never_softer() {
        for name in ["", "caller_refused:invented_reason", "enable_refused:nope:x", "totally_foreign", "caller_refused:"] {
            assert_eq!(classify_refusal(name), RefusalCategory::NamedCorruption, "{}", name);
        }
        // Detail suffix does not change the category.
        assert_eq!(classify_refusal("caller_refused:journal_corrupt:some_name"), RefusalCategory::NamedCorruption);
        assert_eq!(classify_refusal("caller_refused:incomplete_intent_pending"), RefusalCategory::Decide);
        assert_eq!(classify_refusal("caller_refused:approval_expired"), RefusalCategory::SafeStop);
    }

    #[test]
    fn classify_edges_never_soften() {
        for name in [
            "caller_refused:approval_expired:", // empty detail: still the named reason
            "CALLER_REFUSED:approval_expired",  // case variant: foreign
            " caller_refused:approval_expired", // whitespace: foreign
            "xcaller_refused:approval_expired", // spoofed prefix
            "note: caller_refused:incomplete_intent_pending", // embedded
        ] {
            let c = classify_refusal(name);
            if name.ends_with("approval_expired:") {
                assert_eq!(c, RefusalCategory::SafeStop, "{}", name);
            } else {
                assert_eq!(c, RefusalCategory::NamedCorruption, "{}", name);
            }
        }
        // Detail with extra colons cannot smuggle a softer category.
        assert_eq!(
            classify_refusal("caller_refused:journal_corrupt:approval_expired"),
            RefusalCategory::NamedCorruption
        );
    }

    #[test]
    fn counters_count_by_name_and_category_never_store_detail() {
        let mut c = RefusalCounters::new();
        assert_eq!(c.record("caller_refused:approval_expired"), RefusalCategory::SafeStop);
        // Detail suffix counts under the base name; detail itself stored nowhere.
        assert_eq!(c.record("caller_refused:journal_corrupt:secret_file_name.txt"), RefusalCategory::NamedCorruption);
        assert_eq!(c.record("caller_refused:journal_corrupt:other.txt"), RefusalCategory::NamedCorruption);
        assert_eq!(c.record("caller_refused:invented:secret"), RefusalCategory::NamedCorruption);
        assert_eq!(c.record("totally_foreign"), RefusalCategory::NamedCorruption);
        let snap = c.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().all(|(n, _, _)| REFUSAL_TABLE.iter().any(|(t, _)| t == n)));
        assert!(!format!("{:?}", snap).contains("secret"));
        assert_eq!(c.unknown_count(), 2);
        assert_eq!(c.category_totals(), (0, 1, 4));
    }

    #[test]
    fn fuzz_classify_never_softens() {
        // Council 265 survivor M7: deterministic mutation fuzz. Invariant:
        // a result softer than NamedCorruption only when the exact base
        // name is in the table with that category; explain surface title
        // always matches the category. No panic on any input.
        let seed: u64 = std::env::var("BIMO_FUZZ_SEED").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(0x265_265);
        let mut state: u64 = seed;
        let mut next = move || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let mut shared = RefusalCounters::new();
        let alphabet: &[u8] = b"abcxyz_:REFUSEDcaller enable\x00\xff\xd8\xa7 ";
        for case in 0..20000 {
            let s: String = if case % 2 == 0 {
                // Mutate a real table name.
                let base = REFUSAL_TABLE[next() % REFUSAL_TABLE.len()].0;
                let mut b = base.as_bytes().to_vec();
                for _ in 0..(next() % 4) {
                    if b.is_empty() { break; }
                    let i = next() % b.len();
                    match next() % 3 {
                        0 => b[i] = alphabet[next() % alphabet.len()],
                        1 => { b.remove(i); }
                        _ => b.insert(i, alphabet[next() % alphabet.len()]),
                    }
                }
                String::from_utf8_lossy(&b).into_owned()
            } else {
                let len = next() % 48;
                let b: Vec<u8> = (0..len).map(|_| alphabet[next() % alphabet.len()]).collect();
                String::from_utf8_lossy(&b).into_owned()
            };
            let cat = classify_refusal(&s);
            if cat != RefusalCategory::NamedCorruption {
                // Independent exact-base lookup in the table DATA
                // (council 272: not via table_index, which classify
                // itself uses — that assertion was near-tautological).
                let base = s.split(':').take(2).collect::<Vec<_>>().join(":");
                let found = REFUSAL_TABLE.iter().find(|(n, _)| *n == base)
                    .unwrap_or_else(|| panic!("seed {} case {} softer but not in table: {:?}", seed, case, s));
                assert_eq!(found.1, cat, "seed {} case {} {:?}", seed, case, s);
            }
            let (scat, title) = crate::supervisor::refusal_surface(&s);
            assert_eq!(scat, cat);
            assert_eq!(title, cat.island_title());
            // Counters agree with classify and never panic; one
            // shared counter accumulates across the whole sequence.
            assert_eq!(shared.record(&s), cat);
        }
        let (d, sf, n) = shared.category_totals();
        assert_eq!(d + sf + n, 20000, "seed {} accumulation", seed);
    }

    #[test]
    fn counters_saturate_never_wrap() {
        let mut c = RefusalCounters::new();
        let i = table_index("caller_refused:approval_expired").unwrap();
        c.by_name[i] = u64::MAX;
        c.unknown = u64::MAX;
        c.record("caller_refused:approval_expired");
        c.record("foreign");
        assert_eq!(c.by_name[i], u64::MAX);
        assert_eq!(c.unknown_count(), u64::MAX);
    }


    #[test]
    fn night_delta_silent_at_zero_unknown_always_named_escalation_once() {
        let mut c = RefusalCounters::new();
        let base = c.clone();
        assert_eq!(c.night_delta_since(&base), None, "zero delta must be silent");
        assert_eq!(c.take_unknown_escalation(), None);
        c.record("caller_refused:approval_expired");
        let line = c.night_delta_since(&base).expect("known delta speaks");
        assert!(line.contains("مجهولة 0"), "unknown named even at zero: {}", line);
        let base2 = c.clone();
        c.record("totally_foreign:secret_detail");
        c.record("another_foreign");
        let line = c.night_delta_since(&base2).expect("unknown-only delta speaks");
        assert!(line.contains("مجهولة 2"), "{}", line);
        assert!(!line.contains("secret_detail"), "detail never leaks: {}", line);
        assert_eq!(c.take_unknown_escalation(), Some(2));
        assert_eq!(c.take_unknown_escalation(), None, "same batch never re-escalates");
        c.record("third_foreign");
        assert_eq!(c.peek_unknown_escalation(), Some(3), "new unknown re-pends (council 318)");
        let line = c.night_delta_since(&base2).expect("later unknown in delta");
        assert!(line.contains("مجهولة 3"), "{}", line);
    }

    #[test]
    fn escalation_peek_ack_replays_and_reset_baseline_never_silent() {
        // Council 318 conditions: crash before ack replays; ack of an
        // old peek does not swallow later unknowns; backwards
        // baseline (restart/reset) is named, never silent zero.
        let mut c = RefusalCounters::new();
        c.record("foreign_a"); c.record("foreign_b");
        assert_eq!(c.peek_unknown_escalation(), Some(2));
        assert_eq!(c.peek_unknown_escalation(), Some(2), "peek must not consume");
        c.record("foreign_c");
        c.ack_unknown_escalation(2);
        assert_eq!(c.peek_unknown_escalation(), Some(3), "post-peek unknown stays pending");
        c.ack_unknown_escalation(3);
        assert_eq!(c.peek_unknown_escalation(), None);
        let fresh = RefusalCounters::new();
        let line = fresh.night_delta_since(&c).expect("reset baseline speaks");
        assert!(line.contains("تعاودات"), "{}", line);
    }

    #[test]
    fn structured_delta_epoch_seq_persisted_roundtrip_fail_closed() {
        // Council 319 S1+S2: structured value, Arabic separate;
        // epoch/seq identity detects reset; persisted line
        // round-trips and rejects foreign/malformed input whole.
        let mut c = RefusalCounters::new();
        assert!(c.stamp_epoch(7));
        assert!(c.stamp_epoch(7));
        assert!(!c.stamp_epoch(8), "no re-stamp over identity");
        assert!(!RefusalCounters::new().stamp_epoch(0));
        let base = c.clone();
        c.record("caller_refused:approval_expired");
        c.record("foreign_x");
        assert_eq!(c.seq(), 2);
        assert!(!c.stamp_epoch(9), "no re-stamp over recorded counts");
        let d = c.delta_since(&base);
        assert_eq!((d.decide, d.safe_stop, d.named_corruption, d.unknown_delta), (0, 1, 1, 1));
        assert_eq!((d.baseline_epoch, d.epoch, d.baseline_seq, d.seq, d.reset), (7, 7, 0, 2, false));
        assert!(!d.is_silent());
        assert!(d.render_arabic().contains("مجهولة 1"));
        assert_eq!(c.night_delta_since(&base), Some(d.render_arabic()));
        // Other-epoch baseline = reset even with lower counts.
        let mut other = RefusalCounters::new();
        assert!(other.stamp_epoch(8));
        let d2 = other.delta_since(&c);
        assert!(d2.reset && !d2.is_silent());
        assert!(d2.render_arabic().contains("تعاودات"));
        // Spike not laundered: c viewed from other-epoch baseline
        // carries full current totals (council 350 contrarian).
        let d3 = c.delta_since(&other);
        assert!(d3.reset);
        assert_eq!((d3.safe_stop, d3.named_corruption, d3.unknown_delta), (1, 1, 1));
        assert_eq!(d.render_arabic(),
            "رفضات جديدة: قرار 0، توقف بأمان 1، فساد مسمى 1، مجهولة 1 (المجهولة منذ الإقلاع 1)");
        // Persisted round-trip preserves identity + counts.
        let line = c.to_persisted_line();
        assert!(!line.contains("foreign_x"), "unknown detail never persisted: {}", line);
        let back = RefusalCounters::from_persisted_line(&line).expect("roundtrip");
        assert_eq!((back.epoch(), back.seq(), back.unknown_count()), (7, 2, 1));
        assert_eq!(back.snapshot(), c.snapshot());
        assert!(back.delta_since(&c).is_silent());
        // Fail-closed parse: foreign name, bad number, missing
        // epoch/seq, escalated>unknown, duplicate name.
        for bad in [
            "refusal-counters:v1 epoch=7 seq=2 unknown=0 escalated=0 foreign=1",
            "refusal-counters:v1 epoch=7 seq=x unknown=0 escalated=0",
            "refusal-counters:v1 seq=2 unknown=0 escalated=0",
            "refusal-counters:v1 epoch=7 unknown=0 escalated=0",
            "refusal-counters:v1 epoch=7 seq=2 unknown=0 escalated=1",
            "refusal-counters:v2 epoch=7 seq=2 unknown=0 escalated=0",
            "refusal-counters:v1 epoch=7 seq=2 unknown=0 escalated=0 caller_refused:approval_expired=1 caller_refused:approval_expired=2",
            "refusal-counters:v1 epoch=7 epoch=7 seq=2 unknown=0 escalated=0",
            "refusal-counters:v1 epoch=7 seq=2 unknown=0 unknown=0 escalated=0",
            "refusal-counters:v1 epoch=7 seq=1 unknown=2 escalated=0",
            "refusal-counters:v1 epoch=7 seq=2 unknown=0",
            "",
        ] {
            assert!(RefusalCounters::from_persisted_line(bad).is_none(), "{}", bad);
        }
    }

    #[test]
    fn safestop_set_matches_independent_oracle() {
        // Council 272: mirror of the Decide oracle for SafeStop — a
        // corruption quietly downgraded to «توقف بأمان» must require
        // a deliberate second edit here.
        let expected: std::collections::BTreeSet<&str> = [
            "caller_refused:already_approved_shadow_terminal",
            "caller_refused:already_decided",
            "caller_refused:approval_expired",
            "caller_refused:intent_dir_not_pinned",
            "caller_refused:journal_busy_serialized",
            "caller_refused:no_duplicate_pin_seq",
            "caller_refused:no_pending_approval_request",
            "caller_refused:no_pinned_policy",
            "caller_refused:no_such_incomplete_intent",
            "caller_refused:no_such_journal_record",
            "caller_refused:pinned_dir_missing",
            "caller_refused:pinned_dir_no_longer_exists",
            "caller_refused:production_mint_disabled_shadow_only_council182",
            "caller_refused:quota_above_hard_ceiling",
            "caller_refused:quota_approvals_per_day_exceeded",
            "caller_refused:quota_content_bytes_per_day_exceeded",
            "caller_refused:quota_must_be_positive",
            "caller_refused:record_not_corrupt_no_quarantine",
            "caller_refused:target_no_longer_absent",
            "enable_refused:content_empty",
            "enable_refused:content_nul",
            "enable_refused:content_over_bound",
            "enable_refused:designated_dir_missing",
            "enable_refused:extension_not_allowed",
            "enable_refused:file_name_length",
            "enable_refused:file_name_separator",
            "enable_refused:file_name_traversal_or_trailing",
            "enable_refused:gate_disabled",
            "enable_refused:gate_disabled_or_revoked",
            "enable_refused:lease_expired",
            "enable_refused:reserved_device_name",
            "enable_refused:target_exists"
        ].into_iter().collect();
        let got: std::collections::BTreeSet<&str> = REFUSAL_TABLE.iter()
            .filter(|(_, c)| *c == RefusalCategory::SafeStop)
            .map(|(n, _)| *n).collect();
        assert_eq!(got, expected, "safestop set drifted from oracle");
    }

    #[test]
    fn decide_set_matches_independent_oracle() {
        // Separately maintained expectation (council 264): every Decide
        // name must truly require Yassin's decision; adding one to the
        // table without updating this oracle fails.
        let decide: Vec<&str> = REFUSAL_TABLE
            .iter()
            .filter(|(_, c)| *c == RefusalCategory::Decide)
            .map(|(n, _)| *n)
            .collect();
        let expected: std::collections::BTreeSet<&str> = [
            "caller_refused:full_view_attestation_required",
            "caller_refused:incomplete_intent_pending",
            "enable_refused:incomplete_intent_pending",
            "enable_undo_refused:hash_mismatch_user_modified",
            "enable_refused:escape_debt_unacknowledged",
        ]
        .into_iter()
        .collect();
        let got: std::collections::BTreeSet<&str> = decide.into_iter().collect();
        assert_eq!(got, expected, "decide set drifted from oracle");
    }
}
