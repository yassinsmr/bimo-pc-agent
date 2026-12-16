//! Cycle 439: supervisor-contract->supervisor production caller.
//! Source scan pins the boot fence check in the agent binary;
//! behaviour proves both directions through the same surface the
//! binary calls: the shut mint fence refuses by its contract name
//! and classifies SafeStop, an unknown contract name is named
//! corruption never softer, and brake vocabulary stays excluded
//! from the counters (council 272).
use bimo_hand::refusal::RefusalCategory;
use bimo_hand::supervisor::{refusal_counters_snapshot, refusal_surface};

#[test]
fn supervisor_contract_caller_production_wiring_and_fence() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    assert!(main_rs.contains("attempt_production_lease"));
    assert!(main_rs.contains("supervisor::refusal_surface"));
    assert!(main_rs.contains("supervisor.contract_boot_check"));
    assert!(main_rs.contains("refusal_counters_snapshot"));
    assert!(main_rs.contains("production_mint_unexpectedly_open"));

    // The fence is shut and refuses by its closed-table name.
    let refusal = bimo_hand::caller::attempt_production_lease().unwrap_err();
    assert_eq!(
        refusal,
        "caller_refused:production_mint_disabled_shadow_only_council182"
    );
    let (category, title) = refusal_surface(&refusal);
    assert_eq!(category, RefusalCategory::SafeStop);
    assert_eq!(title, "توقف بأمان");

    // Counted exactly at the choke point; snapshot is consumable.
    let (rows, _unknown) = refusal_counters_snapshot();
    assert!(rows
        .iter()
        .any(|(n, c, k)| *n == refusal && *c == RefusalCategory::SafeStop && *k >= 1));

    // Unknown contract name: named corruption, never softer.
    let (category, title) = refusal_surface("caller_refused:no_such_name_439");
    assert_eq!(category, RefusalCategory::NamedCorruption);
    assert_eq!(title, "فساد مسمى");

    // Brake vocabulary excluded from counters (council 272).
    let (_, unknown_before) = refusal_counters_snapshot();
    let _ = refusal_surface("delegation_escape_refused:shell-interpreter");
    let (_, unknown_after) = refusal_counters_snapshot();
    assert_eq!(unknown_before, unknown_after);
}
