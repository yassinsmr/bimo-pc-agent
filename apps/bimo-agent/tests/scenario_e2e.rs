//! Trial-law end-to-end scenario (cycle 483): eye observes ->
//! guardian evaluates/stops -> island displays -> locked hand
//! records the reason -> supervisor verifies after restart.
//! Assertions A1/A3-A7+A9 in integration/scenario-assertions.md.
//! A2 (consciousness records) is a named declared-only obstacle:
//! that part is planned/paper and is not simulated into existence
//! here; the supervisor journal is the record until it is built.
//! Simulator proof only — unverified until the laptop arrives.
//! Execution stays disabled; shadow stays frozen.

mod scenario {
    use bimo_core::{Event, EyeProducer, IslandState, NeighbourSurface};
    use bimo_hand::chain::{replay_chain, run_guardian_chain};
    use bimo_hand::control::HandControl;
    use bimo_hand::guardian::{Guardian, EICAR};
    use std::fs;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bimo-scenario-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn scenario_eye_guardian_hand_island_supervisor_restart() {
        let d = dir("e2e");
        let bad = d.join("bad.bin");
        fs::write(&bad, EICAR).unwrap();
        let clean = d.join("clean.txt");
        fs::write(&clean, b"hello").unwrap();
        let now = bimo_hand::utc_now_secs();

        // A1: eye observes the change; fresh summary consumed.
        let mut eye = EyeProducer::new(1);
        let mut summary_gate = bimo_island::SummaryGate::new();
        let s = eye.observe(
            &Event::FileChanged { path: "bad.bin".into() },
            now as u64,
        );
        assert!(summary_gate.accept(&s, now as u64).is_ok());
        // A1 break: a stale eye summary is refused by name and the
        // refusal surface is Alert, never silent calm.
        let stale = eye.observe(
            &Event::FileChanged { path: "bad.bin".into() },
            (now - 1_000) as u64,
        );
        let err = summary_gate.accept(&stale, now as u64).err().unwrap();
        assert_eq!(err, "eye_summary_stale");
        let (geo, name) = summary_gate.refusal_surface(err);
        assert_eq!((geo.width, name), (320.0, "eye_summary_stale"));

        // A3+A4: guardian Block -> locked hand refuses, island
        // Alert, one trace; nothing executes.
        let control = HandControl::new(&d, 30);
        control.write_supervisor_heartbeat().unwrap();
        let out = run_guardian_chain(
            &d, &bad, &Guardian::default(), &control, "trace-scenario", now, now,
        );
        assert_eq!(out.decision, "refused");
        assert_eq!(out.island_state, "alert");

        // A5: presenting the surface cannot mutate the journal.
        let surface = NeighbourSurface {
            trace_id: out.trace_id.clone(),
            part: "guardian".into(),
            seq: out.surface_seq,
            state: IslandState::Alert,
            title: out.eye_title.clone(),
            cause: out.eye_cause.clone(),
            fix_button: out.eye_fix_button.clone(),
        };
        let journal_before = fs::read(d.join("hand.log.jsonl")).unwrap();
        let geo = bimo_island::present_surface(&surface);
        assert_eq!((geo.width, geo.height), (320.0, 72.0));
        assert_eq!(fs::read(d.join("hand.log.jsonl")).unwrap(), journal_before);
        // A5 break: stale Clear cannot erase the fresher Alert.
        let mut surface_gate = bimo_island::SurfaceGate::new();
        assert!(surface_gate.accept(&surface).is_some());
        let stale_clear = NeighbourSurface {
            state: IslandState::Done,
            seq: surface.seq,
            ..surface.clone()
        };
        assert!(surface_gate.accept(&stale_clear).is_none());

        // A6: supervisor verifies after restart — fresh objects,
        // journal replay from disk alone, order and reason intact.
        drop(control);
        let events = replay_chain(&d, "trace-scenario");
        let kinds: Vec<&str> = events.iter().filter_map(|e| e["event"].as_str()).collect();
        assert_eq!(
            kinds,
            ["chain.guardian_verdict", "chain.hand_decision", "chain.island_surface"]
        );
        assert_eq!(events[1]["decision"], "refused");
        assert_eq!(events[1]["reason"], out.reason.as_str());
        assert_eq!(events[2]["island_state"], "alert");

        // A6 break: silent supervisor refuses by name, even for a
        // clean file (no action on unverified liveness).
        let d2 = dir("e2e-cut-supervisor");
        let clean2 = d2.join("clean.txt");
        fs::write(&clean2, b"hello").unwrap();
        let silent = HandControl::new(&d2, 30); // no heartbeat
        let cut = run_guardian_chain(
            &d2, &clean2, &Guardian::default(), &silent, "trace-scenario-cut", now, now,
        );
        assert_eq!(cut.decision, "refused");
        assert_eq!(cut.reason, "supervisor_silent");
        assert_eq!(cut.named_neighbour.as_deref(), Some("supervisor"));

        // A3 break: unavailable guardian refuses by name.
        let absent = Guardian::with_base(&d2.join("no-such-guardian-base"));
        let live = HandControl::new(&d2, 30);
        live.write_supervisor_heartbeat().unwrap();
        let cut_g = run_guardian_chain(
            &d2, &clean2, &absent, &live, "trace-scenario-cut-guardian", now, now,
        );
        assert_eq!(cut_g.decision, "refused");
        assert_eq!(cut_g.reason, "guardian_unavailable");
        assert_eq!(cut_g.named_neighbour.as_deref(), Some("guardian"));

        // A7 relationship rule + A4: flipping only the verdict
        // flips hand decision, island state and eye wording; the
        // Clear path is shadow-only, execution still disabled.
        let control = HandControl::new(&d, 30);
        control.write_supervisor_heartbeat().unwrap();
        let clear = run_guardian_chain(
            &d, &clean, &Guardian::default(), &control, "trace-scenario-clear", now, now,
        );
        assert_eq!(clear.decision, "shadow_accepted_execution_disabled");
        assert_eq!(clear.island_state, "done");
        assert_ne!(clear.decision, out.decision);
        assert_ne!(clear.island_state, out.island_state);
        assert_ne!(clear.eye_title, out.eye_title);
        assert_ne!(clear.eye_cause, out.eye_cause);

        // A9 (cycle 484): initiative as second scenario trigger.
        // A due approved task mints exactly one shadow receipt and
        // attention debt flips 0->1 (relationship rule), yet the
        // receipt grants no permission: the chain stays
        // shadow-accepted with execution disabled.
        use bimo_core::initiative::{decision_name, parse_task_records, ShadowCore};
        let tasks =
            parse_task_records("rent-check|1000|3600|skip|normal|0|50|0\n").unwrap();
        let mut core = ShadowCore::new(30);
        assert!(core.tick(&tasks, 999).is_empty()); // not due: nothing
        assert_eq!(core.attention_debt(), 0);
        let receipts = core.tick(&tasks, 1_000);
        assert_eq!(receipts.len(), 1);
        assert_eq!(decision_name(receipts[0].decision), "would_surface");
        assert_eq!(core.attention_debt(), 1);
        assert!(core.tick(&tasks, 1_000).is_empty()); // dedup
        let control = HandControl::new(&d, 30);
        control.write_supervisor_heartbeat().unwrap();
        let after_receipt = run_guardian_chain(
            &d, &clean, &Guardian::default(), &control, "trace-scenario-initiative", now, now,
        );
        assert_eq!(after_receipt.decision, "shadow_accepted_execution_disabled");
        // A9 break: malformed task record refused by name, no
        // receipt minted, and the safety chain still refuses a
        // Block file with initiative broken (cut neighbour).
        assert_eq!(
            parse_task_records("x|1|0|burst|normal|0|50|0\n"),
            Err("initiative_task_bad_misfire")
        );
        let blocked = run_guardian_chain(
            &d, &bad, &Guardian::default(), &control, "trace-scenario-initiative-cut", now, now,
        );
        assert_eq!(blocked.decision, "refused");
        assert_eq!(blocked.island_state, "alert");
    }
}
