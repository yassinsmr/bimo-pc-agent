//! Council 282 now-conditions: automated caller evidence.
//! Source scan pins the production wiring; pairing test proves the
//! supervisor heartbeat convention both directions in one data dir.
use bimo_hand::chain::run_guardian_chain;
use bimo_hand::control::HandControl;
use bimo_hand::guardian::Guardian;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bimo-chain-caller-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn chain_caller_production_wiring_and_pairing() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    assert!(main_rs.contains("Event::FileChanged"));
    assert!(main_rs.contains("run_guardian_chain"));
    assert!(main_rs.contains("chain_coalesced"));
    assert!(main_rs.contains("chain_intake_not_regular_or_too_large"));
    // Cycle 437: eye->island production caller wired in the loop.
    assert!(main_rs.contains("SurfaceGate::new()") && main_rs.contains("surface_gate_volatile_restart") && main_rs.contains("flush_suppressed"));
    assert!(main_rs.contains("surface_gate_loop.borrow_mut().decide_at(&outcome.surface, now_secs)") && main_rs.contains("surface_decision.code()") && main_rs.contains("surface_coalesced"));
    assert!(main_rs.contains("surface_decision.code()")); // reason code lives in bimo-island SurfaceDecision
    assert!(main_rs.contains("arbitrate_generic_present(summary_alert, surface_presented, state)"));

    let d = temp_dir("pairing");
    let target = d.join("clean.bin");
    std::fs::write(&target, b"clean").unwrap();
    let control = HandControl::new(&d, 30);
    let now = bimo_hand::utc_now_secs();
    // No supervisor heartbeat: named refusal.
    let out = run_guardian_chain(&d, &target, &Guardian::default(), &control, "t-silent", now, now);
    assert_eq!(out.decision, "refused");
    assert_eq!(out.reason, "supervisor_silent");
    // Fresh heartbeat in the same data dir (supervisor binary writes
    // it via HandControl::write_supervisor_heartbeat): shadow accept,
    // execution still disabled.
    control.write_supervisor_heartbeat().unwrap();
    let out = run_guardian_chain(&d, &target, &Guardian::default(), &control, "t-live", now, now);
    assert_eq!(out.decision, "shadow_accepted_execution_disabled");
    assert!(out.surface_seq > 1);
    // The outcome carries the exact journaled surface; the island
    // gate accepts it once and refuses a replay of the same seq, so
    // a stale clear cannot overwrite a newer refusal (cycle 437).
    assert_eq!(out.surface.seq, out.surface_seq);
    assert_eq!(out.surface.state.name(), out.island_state);
    let mut gate = bimo_island::SurfaceGate::new();
    assert!(gate.accept(&out.surface).is_some());
    assert!(gate.accept(&out.surface).is_none());
}
