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

/// The closed refusal table: 102 names (أ=5, ب=32, ج=65) — the 99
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
    let base = match name.split_once(':') {
        // `<unit>_refused:<reason>` keeps two segments; detail follows.
        Some((unit, rest)) if unit.ends_with("_refused") => match rest.split_once(':') {
            Some((reason, _detail)) => {
                // Rebuild lookup without allocating: scan by prefix.
                return lookup(unit, reason);
            }
            None => name,
        },
        _ => name,
    };
    for (n, c) in REFUSAL_TABLE {
        if *n == base {
            return *c;
        }
    }
    RefusalCategory::NamedCorruption
}

fn lookup(unit: &str, reason: &str) -> RefusalCategory {
    for (n, c) in REFUSAL_TABLE {
        if let Some((u, r)) = n.split_once(':') {
            if u == unit && r == reason {
                return *c;
            }
        }
    }
    RefusalCategory::NamedCorruption
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn emitted_names() -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for src in [include_str!("caller.rs"), include_str!("enable.rs")] {
            for (i, _) in src.match_indices("_refused:") {
                let start = src[..i].rfind(|c: char| !(c.is_ascii_lowercase() || c == '_')).map(|p| p + 1).unwrap_or(0);
                let rest = &src[start..];
                let end = rest.find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == ':')).unwrap_or(rest.len());
                let name = &rest[..end];
                // Keep `<unit>_refused:<reason>` (two segments).
                let mut parts = name.split(':');
                if let (Some(u), Some(r)) = (parts.next(), parts.next()) {
                    if u.ends_with("_refused") && !r.is_empty() {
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
        assert_eq!(table.len(), 102);
        let count = |c: RefusalCategory| REFUSAL_TABLE.iter().filter(|(_, x)| *x == c).count();
        assert_eq!(count(RefusalCategory::Decide), 5);
        assert_eq!(count(RefusalCategory::SafeStop), 32);
        assert_eq!(count(RefusalCategory::NamedCorruption), 65);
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
