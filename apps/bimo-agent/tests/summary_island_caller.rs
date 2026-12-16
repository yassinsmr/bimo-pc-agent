//! Cycle 440: summary-gate -> island production caller.
//! Source scan pins accept_and_present + Alert latch in the agent
//! binary; behaviour proves the gate output is consumed: warning
//! summary presents Alert, calm presents Resting, refusal is
//! named and presents Alert (never quiet calm). State
//! consumption only — glass rendering unproven (Council 128),
//! summary-gate->glass-island stays unproven/planned.
mod summary_island {
use bimo_core::{Event, EyeProducer, IslandState};

#[test]
// proves: summary-gate->island
fn summary_island_caller_production_wiring_and_presentation() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    assert!(main_rs.contains("accept_and_present"));
    assert!(main_rs.contains("summary_alert"));
    assert!(main_rs.contains("!surface_presented && !summary_alert"));

    let mut eye = EyeProducer::new(1);
    let mut gate = bimo_island::SummaryGate::new();
    // Warning summary: presented Alert with Alert geometry.
    let s = eye.observe(&Event::Alert { text: "x".into() }, 1_000);
    let (geo, presented) = gate.accept_and_present(&s, 1_000).unwrap();
    assert_eq!(presented, IslandState::Alert);
    assert_eq!((geo.width, geo.height), (320.0, 72.0));
    // Replay of the same summary: refused by name, Alert surface.
    let refusal = gate.accept_and_present(&s, 1_000).unwrap_err();
    assert_eq!(refusal, "eye_summary_replayed");
    let (geo, name) = gate.refusal_surface(refusal);
    assert_eq!((geo.width, name), (320.0, "eye_summary_replayed"));
    // Calm summary after restart epoch: presented Resting.
    let mut eye2 = EyeProducer::new(2);
    let calm = eye2.observe(&Event::LinkHeartbeat, 1_010);
    let (geo, presented) = gate.accept_and_present(&calm, 1_010).unwrap();
    assert_eq!(presented, IslandState::Resting);
    assert_eq!((geo.width, geo.height), (120.0, 36.0));
    // Stale summary: refused by name, never presented as calm.
    let stale = eye2.observe(&Event::LinkHeartbeat, 1_020);
    assert_eq!(
        gate.accept_and_present(&stale, 1_020 + 121).unwrap_err(),
        "eye_summary_stale"
    );
    // Latch lifecycle (council 290): Alert is per-event; the next
    // fresh calm summary presents Resting again — no stuck Alert.
    let calm2 = eye2.observe(&Event::LinkHeartbeat, 1_030);
    let (_geo, presented) = gate.accept_and_present(&calm2, 1_030).unwrap();
    assert_eq!(presented, IslandState::Resting);
}
}
