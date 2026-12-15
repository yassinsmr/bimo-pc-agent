//! Vertical slice (Council 256 survivor S1, cycle 419): guardian
//! state -> island surface -> hand journal, end to end in one
//! capture. Execution stays disabled; Windows/glass rendering of
//! the surface is NOT proven here (Council 128 gate).

mod slice {
    use bimo_core::{IslandState, NeighbourSurface};
    use bimo_hand::chain::{replay_chain, run_guardian_chain};
    use bimo_hand::control::HandControl;
    use bimo_hand::guardian::{Guardian, EICAR};
    use std::fs;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bimo-slice-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    // proves: eye->island
    fn guardian_island_journal_slice() {
        let d = dir("eicar");
        let bad = d.join("bad.bin");
        fs::write(&bad, EICAR).unwrap();
        let clean = d.join("clean.txt");
        fs::write(&clean, b"hello").unwrap();
        let control = HandControl::new(&d, 30);
        control.write_supervisor_heartbeat().unwrap();
        let now = bimo_hand::utc_now_secs();

        // Blocked: guardian verdict -> Alert surface -> journal, one trace.
        let out = run_guardian_chain(
            &d, &bad, &Guardian::default(), &control, "trace-slice-block", now, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.island_state, "alert");
        let surface = NeighbourSurface {
            trace_id: out.trace_id.clone(),
            part: "guardian".into(),
            seq: out.surface_seq,
            state: IslandState::Alert,
            title: out.eye_title.clone(),
            cause: out.eye_cause.clone(),
            fix_button: out.eye_fix_button.clone(),
        };
        // Display-only (Council 258): presenting cannot mutate the
        // journal or the decision it shows.
        let journal_before = fs::read(d.join("hand.log.jsonl")).unwrap();
        let geo = bimo_island::present_surface(&surface);
        assert_eq!(fs::read(d.join("hand.log.jsonl")).unwrap(), journal_before);
        assert_eq!((geo.width, geo.height), (320.0, 72.0));
        let events = replay_chain(&d, "trace-slice-block");
        let kinds: Vec<&str> = events.iter().filter_map(|e| e["event"].as_str()).collect();
        assert_eq!(
            kinds,
            ["chain.guardian_verdict", "chain.hand_decision", "chain.island_surface"]
        );
        assert_eq!(events[2]["island_state"], "alert");
        assert_eq!(events[2]["title"], out.eye_title.as_str());

        // Clear: same flow settles to Done, still never executes.
        let out2 = run_guardian_chain(
            &d, &clean, &Guardian::default(), &control, "trace-slice-clear", now, now,
        );
        assert_eq!(out2.decision, "shadow_accepted_execution_disabled");
        assert_eq!(out2.island_state, "done");
        // Stale clear cannot erase the refusal (Council 259 S24).
        let mut gate = bimo_island::SurfaceGate::new();
        assert!(gate.accept(&surface).is_some());
        let stale_clear = NeighbourSurface {
            state: IslandState::Done,
            seq: surface.seq,
            ..surface.clone()
        };
        assert!(gate.accept(&stale_clear).is_none());
        let surface2 = NeighbourSurface {
            state: IslandState::Done,
            seq: out2.surface_seq,
            ..surface
        };
        assert!(surface2.seq > stale_clear.seq);
        assert!(gate.accept(&surface2).is_some());
        let geo2 = bimo_island::present_surface(&surface2);
        assert_eq!((geo2.width, geo2.height), (200.0, 44.0));
        let events2 = replay_chain(&d, "trace-slice-clear");
        assert_eq!(events2[2]["event"], "chain.island_surface");
        assert_eq!(events2[2]["island_state"], "done");
        assert_eq!(events2[2]["decision"], "shadow_accepted_execution_disabled");
        // Repeated refusal appends; the original trace stays intact.
        let _ = run_guardian_chain(
            &d, &bad, &Guardian::default(), &control, "trace-slice-block", now, now,
        );
        let again = replay_chain(&d, "trace-slice-block");
        assert_eq!(again.len(), 6);
        assert_eq!(again[2]["island_state"], "alert");
    }
}
