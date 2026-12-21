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
    assert!(main_rs.contains("arbitrate_generic_present(summary_alert, surface_presented, state)"));
    // Boot present (2026-12-21 witness failure): the resting
    // island is presented once BEFORE run() blocks on the bus,
    // otherwise no event means no renderer and no island.
    let boot = main_rs.find("bimo_island::present_boot()").expect("boot present call");
    let run_loop = main_rs.find("run(bus.rx").expect("run loop");
    assert!(boot < run_loop, "boot present must precede run(bus.rx)");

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

#[test]
// proves: summary-gate->island
fn summary_island_priority_matrix_alert_coalesce_golden_replay() {
    use bimo_island::arbitrate_generic_present as arb;
    // Stub-scope label kept (290-3); privacy: state only.
    assert!(bimo_island::SUMMARY_ISLAND_SCOPE.contains("glass unproven"));
    // Full priority matrix: 5 generic x summary_alert x surface.
    let states = [IslandState::Resting, IslandState::Working,
        IslandState::Speaking, IslandState::Done, IslandState::Alert];
    for g in states {
        assert_eq!(arb(false, false, g), Some(g), "generic {g:?}");
        assert_eq!(arb(true, false, g), None, "summary alert wins {g:?}");
        assert_eq!(arb(false, true, g), None, "surface wins {g:?}");
        assert_eq!(arb(true, true, g), None, "both win {g:?}");
    }
    // Alert discipline (290-4): 250 same refusals present
    // first+100th+200th only, exact coalesced count, latch
    // (Err) every time; name change presents; accept resets.
    let mut eye = EyeProducer::new(1);
    let mut gate = bimo_island::SummaryGate::new();
    let s = eye.observe(&Event::Alert { text: "x".into() }, 1_000);
    gate.accept_and_present(&s, 1_000).unwrap();
    for _ in 0..250 {
        assert_eq!(gate.accept_and_present(&s, 1_000).unwrap_err(),
            "eye_summary_replayed");
    }
    assert_eq!(gate.refusal_alert_counts(), (3, 247));
    let stale = eye.observe(&Event::LinkHeartbeat, 1_010);
    assert_eq!(gate.accept_and_present(&stale, 1_010 + 121).unwrap_err(),
        "eye_summary_stale");
    assert_eq!(gate.refusal_alert_counts(), (4, 247));
    let calm = eye.observe(&Event::LinkHeartbeat, 1_020);
    gate.accept_and_present(&calm, 1_020).unwrap();
    assert_eq!(gate.accept_and_present(&calm, 1_020).unwrap_err(),
        "eye_summary_replayed");
    assert_eq!(gate.refusal_alert_counts(), (5, 247));
    // Golden event-sequence replay (291): same sequence twice
    // through fresh producer+gate yields identical presented
    // trace (summary state, then arbitrated generic).
    let events = [
        Event::LinkHeartbeat,
        Event::Alert { text: "warn".into() },
        Event::AgentWork { started: true, summary: "w".into() },
        Event::LinkHeartbeat,
    ];
    let mut traces = Vec::new();
    for _ in 0..2 {
        let mut eye = EyeProducer::new(7);
        let mut gate = bimo_island::SummaryGate::new();
        let mut trace = Vec::new();
        for (i, ev) in events.iter().enumerate() {
            let now = 2_000 + i as u64;
            let s = eye.observe(ev, now);
            let presented = gate.accept_and_present(&s, now)
                .map(|(_, st)| st).unwrap_or(IslandState::Alert);
            let generic = IslandState::Resting.on_event(ev);
            trace.push((presented, arb(presented == IslandState::Alert, false, generic)));
        }
        traces.push(trace);
    }
    assert_eq!(traces[0], traces[1]);
    assert_eq!(traces[0][1].0, IslandState::Alert);
    assert_eq!(traces[0][1].1, None);
    // Council 324: tail never lost (99 = 1 presented + 98
    // coalesced, exact) and alternating-name churn is globally
    // bounded (<=5 presented per 100 refusals, exact total).
    let mut eye = EyeProducer::new(1);
    let mut gate = bimo_island::SummaryGate::new();
    let s = eye.observe(&Event::Alert { text: "x".into() }, 3_000);
    gate.accept_and_present(&s, 3_000).unwrap();
    for _ in 0..99 { let _ = gate.accept_and_present(&s, 3_000); }
    assert_eq!(gate.refusal_alert_counts(), (1, 98));
    let mut eye = EyeProducer::new(1);
    let mut gate = bimo_island::SummaryGate::new();
    let a = eye.observe(&Event::Alert { text: "x".into() }, 4_000);
    gate.accept_and_present(&a, 4_000).unwrap();
    for i in 0..1000 {
        // Alternate replayed / stale refusal names.
        if i % 2 == 0 { let _ = gate.accept_and_present(&a, 4_000); }
        else { let _ = gate.accept_and_present(&a, 4_000 + 121); }
    }
    let (presented, coalesced) = gate.refusal_alert_counts();
    assert_eq!(presented + coalesced, 1000);
    assert!(presented <= 50, "churn flood: {presented}");
}
}
