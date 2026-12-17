//! Cycle 439: supervisor-contract->supervisor production caller.
//! Source scan pins the boot fence check in the agent binary;
//! behaviour proves both directions through the same surface the
//! binary calls: the shut mint fence refuses by its contract name
//! and classifies SafeStop, an unknown contract name is named
//! corruption never softer, and brake vocabulary stays excluded
//! from the counters (council 272).
use bimo_hand::refusal::RefusalCategory;
use bimo_hand::supervisor::{
    boot_fence_decision, boot_probe_counters_snapshot, boot_probe_refusal_surface,
    refusal_counters_snapshot, refusal_surface, BootFenceDecision,
};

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
    assert!(main_rs.contains("boot_fence_decision"));
    assert!(main_rs.contains("boot_probe_refusal_surface"));
    assert!(main_rs.contains("counter_scope"));
    assert!(main_rs.contains("boot-health-digest"));
    assert!(main_rs.contains("std::process::exit(78)"));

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
    let (category, title) = refusal_surface("caller_refused:no_such_name_439"); // refusal-fixture: unknown-probe
    assert_eq!(category, RefusalCategory::NamedCorruption);
    assert_eq!(title, "فساد مسمى");

    // Brake vocabulary excluded from counters (council 272).
    let (_, unknown_before) = refusal_counters_snapshot();
    let _ = refusal_surface("delegation_escape_refused:shell-interpreter");
    let (_, unknown_after) = refusal_counters_snapshot();
    assert_eq!(unknown_before, unknown_after);
}

/// Council 289 I1 fault-injection matrix + council 288-1/3:
/// known expected refusal proceeds; unknown, foreign and a
/// forced-open Ok all halt fail-closed; boot-probe counters stay
/// in their own namespace and never inflate operational counts.
#[test]
fn supervisor_boot_fence_fault_matrix_and_probe_scope() {
    // Known: the one expected shadow-only refusal proceeds.
    assert!(matches!(
        boot_fence_decision(Err(
            "caller_refused:production_mint_disabled_shadow_only_council182".into()
        )),
        BootFenceDecision::Proceed { .. }
    ));
    // Forced open: unexpected Ok halts with the named corruption.
    match boot_fence_decision(Ok(())) {
        BootFenceDecision::Halt { refusal } => {
            assert_eq!(refusal, "caller_refused:production_mint_unexpectedly_open");
            assert_eq!(
                bimo_hand::refusal::classify_refusal(&refusal),
                RefusalCategory::NamedCorruption
            );
        }
        other => panic!("forced-open must halt, got {other:?}"),
    }
    // Unknown name and foreign vocabulary halt too, never softer.
    for bad in ["caller_refused:no_such_name_456", "totally_foreign", ""] { // refusal-fixture: unknown-probe
        assert!(
            matches!(boot_fence_decision(Err(bad.into())), BootFenceDecision::Halt { .. }),
            "{bad} must halt"
        );
    }
    // Probe scope: counting a probe refusal moves only probe rows.
    let probe_count = |name: &str| {
        boot_probe_counters_snapshot().0.iter()
            .find(|(n, _, _)| *n == name).map(|(_, _, c)| *c).unwrap_or(0)
    };
    let operational_count = |name: &str| {
        refusal_counters_snapshot().0.iter()
            .find(|(n, _, _)| *n == name).map(|(_, _, c)| *c).unwrap_or(0)
    };
    let name = "caller_refused:production_mint_disabled_shadow_only_council182";
    let (probe_before, operational_before) = (probe_count(name), operational_count(name));
    let _ = boot_probe_refusal_surface(name);
    assert_eq!(probe_count(name), probe_before + 1);
    assert_eq!(operational_count(name), operational_before);
}
