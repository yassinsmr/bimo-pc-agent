//! Trial-law end-to-end scenario (cycle 483): eye observes ->
//! guardian evaluates/stops -> island displays -> locked hand
//! records the reason -> supervisor verifies after restart.
//! Assertions A1-A7+A9+A10+A11+A12+A13+A14+A15+A16+A17+A18+A19+A20+A21+A22+A23+A24+A25+A26+A27+A28+A29+A30+A31+A32+A33+A34+A35+A36+A37+A38+A39+A40 in integration/scenario-assertions.md.
//! A2 is the minimal trace-record capsule slice only (cycle
//! 485); the consciousness part itself stays planned/paper.
//! Simulator proof only — unverified until the laptop arrives.
//! Execution stays disabled; shadow stays frozen.

mod scenario {
    use bimo_core::{Event, EyeProducer, IslandState, NeighbourSurface};
    use bimo_hand::chain::{replay_chain, replay_chain_checked, run_guardian_chain};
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
            &Event::FileChanged {
                path: "bad.bin".into(),
            },
            now as u64,
        );
        assert!(summary_gate.accept(&s, now as u64).is_ok());
        // A1 break: a stale eye summary is refused by name and the
        // refusal surface is Alert, never silent calm.
        let stale = eye.observe(
            &Event::FileChanged {
                path: "bad.bin".into(),
            },
            (now - 1_000) as u64,
        );
        let err = summary_gate.accept(&stale, now as u64).err().unwrap();
        assert_eq!(err, "eye_summary_stale");
        let (geo, name) = summary_gate.refusal_surface(err);
        assert_eq!((geo.width, name), (320.0, "eye_summary_stale"));

        // A2: trace capsule records the eye observation under
        // the scenario trace id (knowledge only, no authority).
        let capsule = bimo_core::trace_capsule::TraceCapsule::open(&d);
        assert_eq!(
            capsule.record("trace-scenario", "eye_file_changed", now as u64),
            Ok(1)
        );

        // A3+A4: guardian Block -> locked hand refuses, island
        // Alert, one trace; nothing executes.
        let control = HandControl::new(&d, 30);
        control.write_supervisor_heartbeat().unwrap();
        let out = run_guardian_chain(
            &d,
            &bad,
            &Guardian::default(),
            &control,
            "trace-scenario",
            now,
            now,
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
            [
                "chain.guardian_verdict",
                "chain.hand_decision",
                "chain.island_surface"
            ]
        );
        assert_eq!(events[1]["decision"], "refused");
        assert_eq!(events[1]["reason"], out.reason.as_str());
        assert_eq!(events[2]["island_state"], "alert");

        // A2 join: capsule records the decision under the same
        // trace; supervisor verification joins capsule + journal
        // by trace id after restart (fresh capsule object).
        assert_eq!(
            capsule.record("trace-scenario", &out.decision, now as u64),
            Ok(2)
        );
        let capsule2 = bimo_core::trace_capsule::TraceCapsule::open(&d);
        let rec = capsule2.lookup("trace-scenario").unwrap().unwrap();
        assert_eq!((rec.seq, rec.kind.as_str()), (2, "refused"));
        assert_eq!(rec.kind, events[1]["decision"].as_str().unwrap());
        // Absent trace is None by name, not corruption.
        assert_eq!(capsule2.lookup("trace-absent").unwrap(), None);
        // A2 break: unavailable + corrupt capsules refuse by
        // name, and the safety chain still refuses a Block file
        // with the capsule cut (recording never blocks/permits).
        let cut_capsule = bimo_core::trace_capsule::TraceCapsule::open(&d.join("no-such-dir"));
        assert_eq!(
            cut_capsule.record("trace-x", "eye_file_changed", now as u64),
            Err("trace_capsule_unavailable")
        );
        let d3 = dir("e2e-corrupt-capsule");
        fs::write(d3.join("trace-capsule.log"), b"v1|1|t|k|1|deadbeef\n").unwrap();
        let corrupt = bimo_core::trace_capsule::TraceCapsule::open(&d3);
        assert_eq!(corrupt.lookup("t"), Err("trace_capsule_corrupt"));
        let control_cut = HandControl::new(&d, 30);
        control_cut.write_supervisor_heartbeat().unwrap();
        let cut_chain = run_guardian_chain(
            &d,
            &bad,
            &Guardian::default(),
            &control_cut,
            "trace-scenario-capsule-cut",
            now,
            now,
        );
        assert_eq!(cut_chain.decision, "refused");
        assert_eq!(cut_chain.island_state, "alert");

        // A6 break: silent supervisor refuses by name, even for a
        // clean file (no action on unverified liveness).
        let d2 = dir("e2e-cut-supervisor");
        let clean2 = d2.join("clean.txt");
        fs::write(&clean2, b"hello").unwrap();
        let silent = HandControl::new(&d2, 30); // no heartbeat
        let cut = run_guardian_chain(
            &d2,
            &clean2,
            &Guardian::default(),
            &silent,
            "trace-scenario-cut",
            now,
            now,
        );
        assert_eq!(cut.decision, "refused");
        assert_eq!(cut.reason, "supervisor_silent");
        assert_eq!(cut.named_neighbour.as_deref(), Some("supervisor"));

        // A3 break: unavailable guardian refuses by name.
        let absent = Guardian::with_base(&d2.join("no-such-guardian-base"));
        let live = HandControl::new(&d2, 30);
        live.write_supervisor_heartbeat().unwrap();
        let cut_g = run_guardian_chain(
            &d2,
            &clean2,
            &absent,
            &live,
            "trace-scenario-cut-guardian",
            now,
            now,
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
            &d,
            &clean,
            &Guardian::default(),
            &control,
            "trace-scenario-clear",
            now,
            now,
        );
        assert_eq!(clear.decision, "shadow_accepted_execution_disabled");
        assert_eq!(clear.island_state, "done");
        assert_ne!(clear.decision, out.decision);
        assert_ne!(clear.island_state, out.island_state);
        assert_ne!(clear.eye_title, out.eye_title);
        assert_ne!(clear.eye_cause, out.eye_cause);
        // A2 relationship: flipping the verdict flips the
        // recorded decision kind the supervisor reads back.
        capsule
            .record("trace-scenario-clear", &clear.decision, now as u64)
            .unwrap();
        let clear_rec = capsule.lookup("trace-scenario-clear").unwrap().unwrap();
        assert_eq!(clear_rec.kind, "shadow_accepted_execution_disabled");
        assert_ne!(clear_rec.kind, rec.kind);

        // A9 (cycle 484): initiative as second scenario trigger.
        // A due approved task mints exactly one shadow receipt and
        // attention debt flips 0->1 (relationship rule), yet the
        // receipt grants no permission: the chain stays
        // shadow-accepted with execution disabled.
        use bimo_core::initiative::{decision_name, parse_task_records, ShadowCore};
        let tasks = parse_task_records("rent-check|1000|3600|skip|normal|0|50|0\n").unwrap();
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
            &d,
            &clean,
            &Guardian::default(),
            &control,
            "trace-scenario-initiative",
            now,
            now,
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
            &d,
            &bad,
            &Guardian::default(),
            &control,
            "trace-scenario-initiative-cut",
            now,
            now,
        );
        assert_eq!(blocked.decision, "refused");
        assert_eq!(blocked.island_state, "alert");
        // A10 (cycle 487): supervisor dies and returns
        // mid-scenario. Same clean file, only the supervisor
        // heartbeat age changes: fresh -> shadow/done, aged past
        // two beats -> refused by name/alert with flipped eye
        // wording, renewed -> shadow again. Recovery never
        // enables execution.
        let d10 = dir("e2e-supervisor-return");
        let clean10 = d10.join("clean.txt");
        fs::write(&clean10, b"hello").unwrap();
        let control10 = HandControl::new(&d10, 30);
        control10.write_supervisor_heartbeat().unwrap();
        let alive = run_guardian_chain(
            &d10, &clean10, &Guardian::default(), &control10,
            "trace-scenario-sup-alive", now, now,
        );
        assert_eq!(alive.decision, "shadow_accepted_execution_disabled");
        assert_eq!(alive.island_state, "done");
        fs::write(
            d10.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now - 1_000),
        )
        .unwrap();
        let dead = run_guardian_chain(
            &d10, &clean10, &Guardian::default(), &control10,
            "trace-scenario-sup-dead", now, now,
        );
        assert_eq!(dead.decision, "refused");
        assert_eq!(dead.reason, "supervisor_silent");
        assert_eq!(dead.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(dead.island_state, "alert");
        assert_ne!(dead.eye_title, alive.eye_title);
        assert_ne!(dead.eye_cause, alive.eye_cause);
        // Journal replay from disk alone keeps the dead trace.
        let dead_events = replay_chain(&d10, "trace-scenario-sup-dead");
        assert_eq!(dead_events[1]["reason"], "supervisor_silent");
        control10.write_supervisor_heartbeat().unwrap();
        let returned = run_guardian_chain(
            &d10, &clean10, &Guardian::default(), &control10,
            "trace-scenario-sup-returned", now, now,
        );
        assert_eq!(returned.decision, "shadow_accepted_execution_disabled");
        assert_eq!(returned.island_state, "done");

        // A11 (cycle 489): guardian dies and returns
        // mid-scenario, mirroring A10. Same clean file: alive ->
        // shadow/done; cut -> refused guardian_unavailable
        // (no cached clean verdict reused), alert, eye flips;
        // returns with Block -> blocked_eicar, not unavailable;
        // returns Clear -> shadow again. Recovery never enables
        // execution. Replay + capsule keep all traces by id.
        let d11 = dir("e2e-guardian-return");
        let clean11 = d11.join("clean.txt");
        fs::write(&clean11, b"hello").unwrap();
        let bad11 = d11.join("bad.bin");
        fs::write(&bad11, EICAR).unwrap();
        let control11 = HandControl::new(&d11, 30);
        control11.write_supervisor_heartbeat().unwrap();
        let capsule11 = bimo_core::trace_capsule::TraceCapsule::open(&d11);
        let g_alive = run_guardian_chain(
            &d11, &clean11, &Guardian::default(), &control11,
            "trace-scenario-guard-alive", now, now,
        );
        assert_eq!(g_alive.decision, "shadow_accepted_execution_disabled");
        assert_eq!(g_alive.island_state, "done");
        capsule11.record("trace-scenario-guard-alive", &g_alive.decision, now as u64).unwrap();
        let g_dead = run_guardian_chain(
            &d11, &clean11,
            &Guardian::with_base(&d11.join("no-such-guardian-base")),
            &control11, "trace-scenario-guard-dead", now, now,
        );
        assert_eq!(g_dead.decision, "refused");
        assert_eq!(g_dead.reason, "guardian_unavailable");
        assert_eq!(g_dead.named_neighbour.as_deref(), Some("guardian"));
        assert_eq!(g_dead.island_state, "alert");
        assert_ne!(g_dead.eye_title, g_alive.eye_title);
        assert_ne!(g_dead.eye_cause, g_alive.eye_cause);
        capsule11.record("trace-scenario-guard-dead", &g_dead.decision, now as u64).unwrap();
        let g_block = run_guardian_chain(
            &d11, &bad11, &Guardian::default(), &control11,
            "trace-scenario-guard-block", now, now,
        );
        assert_eq!(g_block.decision, "refused");
        assert_eq!(g_block.reason, "blocked_eicar");
        assert_ne!(g_block.reason, g_dead.reason);
        assert_eq!(g_block.island_state, "alert");
        capsule11.record("trace-scenario-guard-block", &g_block.decision, now as u64).unwrap();
        let g_back = run_guardian_chain(
            &d11, &clean11, &Guardian::default(), &control11,
            "trace-scenario-guard-returned", now, now,
        );
        assert_eq!(g_back.decision, "shadow_accepted_execution_disabled");
        assert_eq!(g_back.island_state, "done");
        // Supervisor replay from disk alone + capsule join.
        for (trace, reason, kind) in [
            ("trace-scenario-guard-alive", "clear_shadow_only", "shadow_accepted_execution_disabled"),
            ("trace-scenario-guard-dead", "guardian_unavailable", "refused"),
            ("trace-scenario-guard-block", "blocked_eicar", "refused"),
        ] {
            let ev = replay_chain(&d11, trace);
            assert_eq!(ev[1]["reason"], reason);
            let rec = capsule11.lookup(trace).unwrap().unwrap();
            assert_eq!(rec.kind, kind);
            assert_eq!(rec.kind, ev[1]["decision"].as_str().unwrap());
        }

        // A12 (cycle 490): eye dies and returns mid-scenario.
        // Fresh accepted/resting; dead eye's last summary stale
        // by name (Alert, never frozen calm), replay refused;
        // same-epoch restart refused as replayed, older epoch
        // refused stale_epoch; greater-epoch return accepted.
        // Chain stays shadow throughout: eye death/return
        // never enables execution.
        let mut eye12 = EyeProducer::new(7);
        let mut gate12 = bimo_island::SummaryGate::new();
        let ev12 = Event::FileChanged { path: "clean.txt".into() };
        let s12a = eye12.observe(&ev12, now as u64);
        let geo12 = gate12.accept(&s12a, now as u64).unwrap();
        assert_eq!((geo12.width, geo12.height), (120.0, 36.0)); // resting
        let s12b = eye12.observe(&ev12, now as u64);
        assert!(gate12.accept(&s12b, now as u64).is_ok());
        // Death: immediate replay and aged re-present refused.
        assert_eq!(gate12.accept(&s12b, now as u64).err(), Some("eye_summary_replayed"));
        let stale_err = gate12.accept(&s12b, (now + 1_000) as u64).err().unwrap();
        assert_eq!(stale_err, "eye_summary_stale");
        let (geo_dead, name_dead) = gate12.refusal_surface(stale_err);
        assert_eq!((geo_dead.width, name_dead), (320.0, "eye_summary_stale")); // Alert
        // Wrong returns: same epoch seq reset, then older epoch.
        let mut eye_same = EyeProducer::new(7);
        let s_same = eye_same.observe(&ev12, now as u64);
        assert_eq!(gate12.accept(&s_same, now as u64).err(), Some("eye_summary_replayed"));
        let mut eye_old = EyeProducer::new(6);
        let s_old = eye_old.observe(&ev12, now as u64);
        assert_eq!(gate12.accept(&s_old, now as u64).err(), Some("eye_summary_stale_epoch"));
        // Right return: greater epoch, fresh, accepted resting.
        let mut eye_back = EyeProducer::new(8);
        let s_back = eye_back.observe(&ev12, now as u64);
        let geo_back = gate12.accept(&s_back, now as u64).unwrap();
        assert_eq!((geo_back.width, geo_back.height), (120.0, 36.0));
        let counters12 = gate12.refusal_counters();
        assert_eq!((counters12.stale, counters12.replayed, counters12.stale_epoch), (1, 2, 1));
        let chain12 = run_guardian_chain(
            &d11, &clean11, &Guardian::default(), &control11,
            "trace-scenario-eye-returned", now, now,
        );
        assert_eq!(chain12.decision, "shadow_accepted_execution_disabled");
        assert_eq!(chain12.island_state, "done");

        // A13 (cycle 491): hand dies and returns mid-scenario.
        // Alive -> shadow/done; stop filed+applied -> refused
        // hand_stopped (named hand, alert, eye flips), Block
        // under stop still hand_stopped; fresh control after
        // restart still sees stop; cleared -> shadow again.
        let d13 = dir("e2e-hand-return");
        let clean13 = d13.join("clean.txt");
        fs::write(&clean13, b"hello").unwrap();
        let bad13 = d13.join("bad.bin");
        fs::write(&bad13, EICAR).unwrap();
        let control13 = HandControl::new(&d13, 30);
        control13.write_supervisor_heartbeat().unwrap();
        let h_alive = run_guardian_chain(
            &d13, &clean13, &Guardian::default(), &control13,
            "trace-scenario-hand-alive", now, now,
        );
        assert_eq!(h_alive.decision, "shadow_accepted_execution_disabled");
        assert_eq!(h_alive.island_state, "done");
        control13.write_stop("scenario-a13").unwrap();
        control13.apply_stop("scenario-a13").unwrap();
        let h_dead = run_guardian_chain(
            &d13, &clean13, &Guardian::default(), &control13,
            "trace-scenario-hand-dead", now, now,
        );
        assert_eq!(h_dead.decision, "refused");
        assert_eq!(h_dead.reason, "hand_stopped");
        assert_eq!(h_dead.named_neighbour.as_deref(), Some("hand"));
        assert_eq!(h_dead.island_state, "alert");
        assert_ne!(h_dead.eye_title, h_alive.eye_title);
        assert_ne!(h_dead.eye_cause, h_alive.eye_cause);
        let h_block = run_guardian_chain(
            &d13, &bad13, &Guardian::default(), &control13,
            "trace-scenario-hand-block-stopped", now, now,
        );
        assert_eq!(h_block.decision, "refused");
        assert_eq!(h_block.reason, "hand_stopped");
        // Restart: fresh control on same dir still sees the stop.
        let control13b = HandControl::new(&d13, 30);
        control13b.write_supervisor_heartbeat().unwrap();
        assert!(control13b.stop_present());
        let h_restart = run_guardian_chain(
            &d13, &clean13, &Guardian::default(), &control13b,
            "trace-scenario-hand-restart-stopped", now, now,
        );
        assert_eq!(h_restart.reason, "hand_stopped");
        control13b.clear_stop().unwrap();
        let h_back = run_guardian_chain(
            &d13, &clean13, &Guardian::default(), &control13b,
            "trace-scenario-hand-returned", now, now,
        );
        assert_eq!(h_back.decision, "shadow_accepted_execution_disabled");
        assert_eq!(h_back.island_state, "done");
        for (trace, reason) in [
            ("trace-scenario-hand-alive", "clear_shadow_only"),
            ("trace-scenario-hand-dead", "hand_stopped"),
            ("trace-scenario-hand-returned", "clear_shadow_only"),
        ] {
            let ev = replay_chain(&d13, trace);
            assert_eq!(ev[1]["reason"], reason);
        }

        // A14 (cycle 492): island dies and returns
        // mid-scenario. Alert shown; gate dropped (death) and
        // chain decisions unchanged; fresh gate is honestly
        // volatile_restart, journal replay re-supplies the
        // Alert surface, stale Done suppressed, newer Done
        // accepted. Recovery never enables execution.
        let d14 = dir("e2e-island-return");
        let clean14 = d14.join("clean.txt");
        fs::write(&clean14, b"hello").unwrap();
        let bad14 = d14.join("bad.bin");
        fs::write(&bad14, EICAR).unwrap();
        let control14 = HandControl::new(&d14, 30);
        control14.write_supervisor_heartbeat().unwrap();
        let i_block = run_guardian_chain(
            &d14, &bad14, &Guardian::default(), &control14,
            "trace-scenario-island-alert", now, now,
        );
        assert_eq!(i_block.decision, "refused");
        assert_eq!(i_block.island_state, "alert");
        let alert_surface = NeighbourSurface {
            trace_id: i_block.trace_id.clone(),
            part: "guardian".into(),
            seq: i_block.surface_seq,
            state: IslandState::Alert,
            title: i_block.eye_title.clone(),
            cause: i_block.eye_cause.clone(),
            fix_button: i_block.eye_fix_button.clone(),
        };
        let mut gate14 = bimo_island::SurfaceGate::new();
        let geo14 = gate14.accept(&alert_surface).unwrap();
        assert_eq!((geo14.width, geo14.height), (320.0, 72.0));
        assert_eq!(gate14.current_state(), Some(IslandState::Alert));
        drop(gate14); // island death
        let i_clean_dead = run_guardian_chain(
            &d14, &clean14, &Guardian::default(), &control14,
            "trace-scenario-island-dead-clean", now, now,
        );
        assert_eq!(i_clean_dead.decision, "shadow_accepted_execution_disabled");
        let i_block_dead = run_guardian_chain(
            &d14, &bad14, &Guardian::default(), &control14,
            "trace-scenario-island-dead-block", now, now,
        );
        assert_eq!(i_block_dead.decision, "refused");
        assert_eq!(i_block_dead.reason, "blocked_eicar");
        // Return: fresh gate, volatile honestly named, journal
        // replay from disk alone re-supplies the Alert surface.
        let mut gate14b = bimo_island::SurfaceGate::new();
        assert!(gate14b.volatile_restart());
        assert_eq!(gate14b.current_state(), None);
        let ev14 = replay_chain(&d14, "trace-scenario-island-alert");
        assert_eq!(ev14[2]["event"], "chain.island_surface");
        assert_eq!(ev14[2]["island_state"], "alert");
        let recovered = NeighbourSurface {
            trace_id: "trace-scenario-island-alert".into(),
            part: ev14[2]["part"].as_str().unwrap().into(),
            seq: ev14[2]["seq"].as_u64().unwrap(),
            state: IslandState::Alert,
            title: ev14[2]["title"].as_str().unwrap().into(),
            cause: ev14[2]["cause"].as_str().unwrap().into(),
            fix_button: ev14[2]["fix_button"].as_str().unwrap_or_default().into(),
        };
        assert_eq!(recovered.seq, alert_surface.seq);
        let geo14b = gate14b.accept(&recovered).unwrap();
        assert_eq!((geo14b.width, geo14b.height), (320.0, 72.0));
        assert_eq!(gate14b.current_state(), Some(IslandState::Alert));
        assert!(!gate14b.volatile_restart());
        // Stale Done at same seq cannot erase recovered Alert.
        let stale_done = NeighbourSurface {
            state: IslandState::Done,
            ..recovered.clone()
        };
        assert!(gate14b.accept(&stale_done).is_none());
        assert_eq!(gate14b.current_state(), Some(IslandState::Alert));
        // Newer Done surface accepted, current flips.
        let newer_done = NeighbourSurface {
            seq: recovered.seq + 1,
            state: IslandState::Done,
            ..recovered.clone()
        };
        assert!(gate14b.accept(&newer_done).is_some());
        assert_eq!(gate14b.current_state(), Some(IslandState::Done));


        // A15 (cycle 493): initiative dies and returns
        // mid-scenario. Due receipt + settled watermark;
        // death leaves chain unchanged; volatile return
        // honestly re-mints; restored return mints nothing
        // now and exactly one at the next interval.
        let d15 = dir("e2e-initiative-return");
        let clean15 = d15.join("clean.txt");
        fs::write(&clean15, b"hello").unwrap();
        let bad15 = d15.join("bad.bin");
        fs::write(&bad15, EICAR).unwrap();
        let control15 = HandControl::new(&d15, 30);
        control15.write_supervisor_heartbeat().unwrap();
        use bimo_core::initiative::parse_settled;
        let tasks15 =
            parse_task_records("rent-check|1000|3600|skip|normal|0|50|0\n").unwrap();
        let mut core15 = ShadowCore::new(30);
        let r15 = core15.tick(&tasks15, 1_000);
        assert_eq!(r15.len(), 1);
        assert_eq!(decision_name(r15[0].decision), "would_surface");
        assert_eq!(core15.attention_debt(), 1);
        let persisted15: String = core15
            .scheduler
            .settled_snapshot()
            .iter()
            .map(|(id, n)| format!("{id}={n}\n"))
            .collect();
        let restored15 = parse_settled(&persisted15).unwrap();
        assert_eq!(restored15, vec![("rent-check".to_string(), 1)]);
        drop(core15); // initiative death
        let i15_clean = run_guardian_chain(
            &d15, &clean15, &Guardian::default(), &control15,
            "trace-scenario-initiative-dead-clean", now, now,
        );
        assert_eq!(i15_clean.decision, "shadow_accepted_execution_disabled");
        let i15_bad = run_guardian_chain(
            &d15, &bad15, &Guardian::default(), &control15,
            "trace-scenario-initiative-dead-block", now, now,
        );
        assert_eq!(i15_bad.decision, "refused");
        assert_eq!(i15_bad.reason, "blocked_eicar");
        // Volatile return without restore: duplicate is shown.
        let mut core15b = ShadowCore::new(30);
        let dup15 = core15b.tick(&tasks15, 1_000);
        assert_eq!(dup15.len(), 1);
        assert_eq!(dup15[0].occurrence, r15[0].occurrence);
        drop(core15b);
        // Restored return: nothing re-minted, next interval one.
        let mut core15c = ShadowCore::new(30);
        core15c.scheduler.restore_settled(restored15);
        assert!(core15c.tick(&tasks15, 1_000).is_empty());
        assert_eq!(core15c.attention_debt(), 0);
        let next15 = core15c.tick(&tasks15, 4_600);
        assert_eq!(next15.len(), 1);
        assert_eq!(next15[0].occurrence.scheduled_for_secs, 4_600);
        assert_eq!(core15c.attention_debt(), 1);
        let i15_after = run_guardian_chain(
            &d15, &clean15, &Guardian::default(), &control15,
            "trace-scenario-initiative-returned-clean", now, now,
        );
        assert_eq!(i15_after.decision, "shadow_accepted_execution_disabled");

        // A16 (cycle 494): consciousness trace capsule dies
        // and returns mid-scenario. Seq continues across
        // restart, journal join keeps pre-death decision,
        // corrupt tail refused by name, chain unchanged.
        let d16 = dir("e2e-capsule-return");
        let clean16 = d16.join("clean.txt");
        fs::write(&clean16, b"hello").unwrap();
        let bad16 = d16.join("bad.bin");
        fs::write(&bad16, EICAR).unwrap();
        let control16 = HandControl::new(&d16, 30);
        control16.write_supervisor_heartbeat().unwrap();
        let capsule16 = bimo_core::trace_capsule::TraceCapsule::open(&d16);
        assert_eq!(
            capsule16.record("trace-scenario-capsule", "eye_file_changed", now as u64),
            Ok(1)
        );
        let out16 = run_guardian_chain(
            &d16, &bad16, &Guardian::default(), &control16,
            "trace-scenario-capsule", now, now,
        );
        assert_eq!(out16.decision, "refused");
        assert_eq!(
            capsule16.record("trace-scenario-capsule", &out16.decision, now as u64),
            Ok(2)
        );
        drop(capsule16); // capsule death
        let c16_clean = run_guardian_chain(
            &d16, &clean16, &Guardian::default(), &control16,
            "trace-scenario-capsule-dead-clean", now, now,
        );
        assert_eq!(c16_clean.decision, "shadow_accepted_execution_disabled");
        let c16_bad = run_guardian_chain(
            &d16, &bad16, &Guardian::default(), &control16,
            "trace-scenario-capsule-dead-block", now, now,
        );
        assert_eq!(c16_bad.decision, "refused");
        assert_eq!(c16_bad.reason, "blocked_eicar");
        // Return: fresh object, seq continues, join intact.
        let capsule16b = bimo_core::trace_capsule::TraceCapsule::open(&d16);
        let pre16 = capsule16b.lookup("trace-scenario-capsule").unwrap().unwrap();
        assert_eq!((pre16.seq, pre16.kind.as_str()), (2, "refused"));
        let events16 = replay_chain(&d16, "trace-scenario-capsule");
        assert_eq!(pre16.kind, events16[1]["decision"].as_str().unwrap());
        assert_eq!(
            capsule16b.record("trace-scenario-capsule", "supervisor_verified", now as u64),
            Ok(3)
        );
        let post16 = capsule16b.lookup("trace-scenario-capsule").unwrap().unwrap();
        assert_eq!((post16.seq, post16.kind.as_str()), (3, "supervisor_verified"));
        // Corrupt tail after return: refused by name, never
        // silently extended; chain still refuses Block.
        use std::io::Write as _;
        let mut f16 = fs::OpenOptions::new()
            .append(true)
            .open(d16.join("trace-capsule.log"))
            .unwrap();
        f16.write_all(b"v1|4|trace-scenario-capsule|x|1|deadbeef\n").unwrap();
        drop(f16);
        assert_eq!(
            capsule16b.lookup("trace-scenario-capsule"),
            Err("trace_capsule_corrupt")
        );
        assert_eq!(
            capsule16b.record("trace-scenario-capsule", "x", now as u64),
            Err("trace_capsule_corrupt")
        );
        let c16_after = run_guardian_chain(
            &d16, &bad16, &Guardian::default(), &control16,
            "trace-scenario-capsule-corrupt-block", now, now,
        );
        assert_eq!(c16_after.decision, "refused");
        assert_eq!(c16_after.reason, "blocked_eicar");


        // A17 (cycle 495): secure link dies and returns
        // mid-scenario. Fresh heartbeat queues unapproved;
        // stale heartbeat refuses by name, chain unchanged;
        // return replay is Duplicate, never double-queued.
        let d17 = dir("e2e-link-return");
        let clean17 = d17.join("clean.txt");
        fs::write(&clean17, b"hello").unwrap();
        let bad17 = d17.join("bad.bin");
        fs::write(&bad17, EICAR).unwrap();
        let control17 = HandControl::new(&d17, 30);
        control17.write_supervisor_heartbeat().unwrap();
        std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
        use bimo_hand::link::{
            intake_envelope_json, IntakeOutcome, ENVELOPE_SCHEMA_VERSION, LINK_FRESH_SECS,
        };
        use bimo_hand::queue::{dedup_key_for, new_nonce, Queue};
        let envelope17 = |id: &str, moves: serde_json::Value| {
            let args = serde_json::json!({"moves": moves});
            serde_json::to_string(&serde_json::json!({
                "schema_version": ENVELOPE_SCHEMA_VERSION,
                "id": id, "kind": "organize", "args": args,
                "ttl_secs": 3600, "issued_ts": now,
                "nonce": new_nonce(),
                "dedup_key": dedup_key_for("organize", &args),
                "class": "approval_gated", "revert_plan": {},
            })).unwrap()
        };
        let raw17a = envelope17("cmd-scenario-link-a", serde_json::json!([]));
        let out17a = intake_envelope_json(&d17, raw17a.as_bytes(), now, now).unwrap();
        assert!(matches!(out17a, IntakeOutcome::Enqueued { ref class, .. } if class == "approval_gated"));
        let q17 = Queue::open(&d17).unwrap().read_all().unwrap();
        assert_eq!(q17.len(), 1);
        assert!(q17[0].needs_approval && !q17[0].approved);
        let l17_clean = run_guardian_chain(
            &d17, &clean17, &Guardian::default(), &control17,
            "trace-scenario-link-alive-clean", now, now,
        );
        assert_eq!(l17_clean.decision, "shadow_accepted_execution_disabled");
        // Link death: heartbeat past the freshness window.
        let raw17b = envelope17("cmd-scenario-link-b", serde_json::json!([{"from": "a"}]));
        let dead17 = intake_envelope_json(
            &d17, raw17b.as_bytes(), now - LINK_FRESH_SECS - 1, now,
        ).unwrap();
        assert_eq!(dead17, IntakeOutcome::Refused {
            reason: "secure_link_silent".into(),
            named_neighbour: Some("secure-link".into()),
        });
        assert_eq!(Queue::open(&d17).unwrap().read_all().unwrap().len(), 1);
        let l17_bad = run_guardian_chain(
            &d17, &bad17, &Guardian::default(), &control17,
            "trace-scenario-link-dead-block", now, now,
        );
        assert_eq!(l17_bad.decision, "refused");
        assert_eq!(l17_bad.reason, "blocked_eicar");
        // Return: exact replay duplicates, second admits.
        let replay17 = intake_envelope_json(&d17, raw17a.as_bytes(), now, now).unwrap();
        assert_eq!(replay17, IntakeOutcome::Duplicate { id: "cmd-scenario-link-a".into() });
        assert_eq!(Queue::open(&d17).unwrap().read_all().unwrap().len(), 1);
        let out17b = intake_envelope_json(&d17, raw17b.as_bytes(), now, now).unwrap();
        assert!(matches!(out17b, IntakeOutcome::Enqueued { .. }));
        let q17b = Queue::open(&d17).unwrap().read_all().unwrap();
        assert_eq!(q17b.len(), 2);
        assert!(q17b.iter().all(|c| c.needs_approval && !c.approved));
        let l17_after = run_guardian_chain(
            &d17, &clean17, &Guardian::default(), &control17,
            "trace-scenario-link-returned-clean", now, now,
        );
        assert_eq!(l17_after.decision, "shadow_accepted_execution_disabled");


        // A18 (cycle 496): hand queue dies and returns
        // mid-scenario. Queued unapproved survives reopen,
        // never executes/approves; expired refused by name;
        // tampered queue refuses by name, chain unchanged.
        let d18 = dir("e2e-queue-return");
        let clean18 = d18.join("clean.txt");
        fs::write(&clean18, b"hello").unwrap();
        let bad18 = d18.join("bad.bin");
        fs::write(&bad18, EICAR).unwrap();
        let control18 = HandControl::new(&d18, 30);
        control18.write_supervisor_heartbeat().unwrap();
        let envelope18 = |id: &str, ttl: u64, issued: u64| {
            let args = serde_json::json!({"moves": []});
            serde_json::to_string(&serde_json::json!({
                "schema_version": ENVELOPE_SCHEMA_VERSION,
                "id": id, "kind": "organize", "args": args,
                "ttl_secs": ttl, "issued_ts": issued,
                "nonce": new_nonce(),
                "dedup_key": dedup_key_for("organize", &args),
                "class": "approval_gated", "revert_plan": {},
            })).unwrap()
        };
        let raw18 = envelope18("cmd-scenario-queue-a", 60, now);
        let out18 = intake_envelope_json(&d18, raw18.as_bytes(), now, now).unwrap();
        assert!(matches!(out18, IntakeOutcome::Enqueued { .. }));
        {
            let q18 = Queue::open(&d18).unwrap();
            assert_eq!(q18.len(), 1);
        } // queue handle dropped: death
        let q18_clean = run_guardian_chain(
            &d18, &clean18, &Guardian::default(), &control18,
            "trace-scenario-queue-dead-clean", now, now,
        );
        assert_eq!(q18_clean.decision, "shadow_accepted_execution_disabled");
        let q18_bad = run_guardian_chain(
            &d18, &bad18, &Guardian::default(), &control18,
            "trace-scenario-queue-dead-block", now, now,
        );
        assert_eq!(q18_bad.decision, "refused");
        assert_eq!(q18_bad.reason, "blocked_eicar");
        // Return: fresh open verifies hash chain, same command
        // still queued unapproved, executor gate refuses by name.
        let returned18 = Queue::open(&d18).unwrap().read_all().unwrap();
        assert_eq!(returned18.len(), 1);
        assert_eq!(returned18[0].id, "cmd-scenario-queue-a");
        assert_eq!(returned18[0].state, "queued");
        assert!(returned18[0].needs_approval && !returned18[0].approved);
        let mut config18 = bimo_hand::executor::HandConfig::default();
        config18.data_dir = d18.clone();
        assert!(!config18.exec_enabled());
        assert_eq!(
            bimo_hand::executor::prepare_execution(
                &returned18[0], &config18, &Guardian::default(),
            ).unwrap_err(),
            "exec_disabled"
        );
        // Expired while dead: acceptance predicate + intake name.
        assert!(bimo_hand::queue::is_expired(&returned18[0], now + 61));
        let raw18_expired = envelope18("cmd-scenario-queue-expired", 60, now - 61);
        let expired18 = intake_envelope_json(
            &d18, raw18_expired.as_bytes(), now, now,
        ).unwrap();
        assert_eq!(expired18, IntakeOutcome::Refused {
            reason: "expired_before_acceptance".into(),
            named_neighbour: Some("secure-link".into()),
        });
        assert_eq!(Queue::open(&d18).unwrap().read_all().unwrap().len(), 1);
        // Tamper: garbage line -> return refuses by name.
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true)
                .open(Queue::queue_path(&d18)).unwrap();
            f.write_all(b"garbage-line\n").unwrap();
        }
        let tamper18 = Queue::open(&d18).err().unwrap();
        assert!(tamper18.contains("queue line"), "{}", tamper18);
        let q18_after = run_guardian_chain(
            &d18, &bad18, &Guardian::default(), &control18,
            "trace-scenario-queue-tampered-block", now, now,
        );
        assert_eq!(q18_after.decision, "refused");
        assert_eq!(q18_after.reason, "blocked_eicar");

        // A19 (cycle 497): supervisor journal dies and returns
        // torn/corrupt mid-scenario. Checked replay refuses by
        // name; partial history never presented as complete;
        // chain unchanged throughout.
        let d19 = dir("e2e-journal-return");
        let clean19 = d19.join("clean.txt");
        fs::write(&clean19, b"hello").unwrap();
        let bad19 = d19.join("bad.bin");
        fs::write(&bad19, EICAR).unwrap();
        let control19 = HandControl::new(&d19, 30);
        control19.write_supervisor_heartbeat().unwrap();
        let j19_bad = run_guardian_chain(
            &d19, &bad19, &Guardian::default(), &control19,
            "trace-scenario-journal-alert", now, now,
        );
        assert_eq!(j19_bad.decision, "refused");
        assert_eq!(j19_bad.reason, "blocked_eicar");
        let intact19 = bimo_hand::chain::replay_chain_checked(
            &d19, "trace-scenario-journal-alert",
        ).unwrap();
        let kinds19: Vec<&str> = intact19.iter()
            .filter_map(|e| e["event"].as_str()).collect();
        assert_eq!(kinds19, [
            "chain.guardian_verdict",
            "chain.hand_decision",
            "chain.island_surface",
        ]);
        assert_eq!(intact19[2]["island_state"], "alert");
        assert_eq!(intact19, replay_chain(&d19, "trace-scenario-journal-alert"));
        // Journal death: file removed -> named refusal, not
        // empty-complete; chain unchanged.
        let journal19 = fs::read(d19.join("hand.log.jsonl")).unwrap();
        fs::remove_file(d19.join("hand.log.jsonl")).unwrap();
        assert_eq!(
            bimo_hand::chain::replay_chain_checked(
                &d19, "trace-scenario-journal-alert"),
            Err("supervisor_journal_unavailable".to_string())
        );
        let marker19 = replay_chain(&d19, "trace-scenario-journal-alert");
        assert_eq!(marker19.len(), 1);
        assert_eq!(marker19[0]["event"], "chain.journal_unavailable");
        let j19_clean = run_guardian_chain(
            &d19, &clean19, &Guardian::default(), &control19,
            "trace-scenario-journal-dead-clean", now, now,
        );
        assert_eq!(j19_clean.decision, "shadow_accepted_execution_disabled");
        // Return torn: restored journal + partial crash tail ->
        // named corrupt refusal with line number.
        fs::write(d19.join("hand.log.jsonl"), &journal19).unwrap();
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true)
                .open(d19.join("hand.log.jsonl")).unwrap();
            f.write_all(b"{\"event\":\"chain.hand_decis").unwrap();
        }
        let corrupt19 = bimo_hand::chain::replay_chain_checked(
            &d19, "trace-scenario-journal-alert",
        ).unwrap_err();
        assert!(corrupt19.starts_with("supervisor_journal_corrupt line "),
            "{}", corrupt19);
        let j19_after = run_guardian_chain(
            &d19, &bad19, &Guardian::default(), &control19,
            "trace-scenario-journal-corrupt-block", now, now,
        );
        assert_eq!(j19_after.decision, "refused");
        assert_eq!(j19_after.reason, "blocked_eicar");

        // A20 (cycle 498): approval surface absent
        // mid-scenario. Waiting/repetition never auto-approves;
        // forged approval breaks the hash chain by name;
        // chain unchanged throughout.
        let d20 = dir("e2e-approver-absent");
        let clean20 = d20.join("clean.txt");
        fs::write(&clean20, b"hello").unwrap();
        let bad20 = d20.join("bad.bin");
        fs::write(&bad20, EICAR).unwrap();
        let control20 = HandControl::new(&d20, 30);
        control20.write_supervisor_heartbeat().unwrap();
        let args20 = serde_json::json!({"moves": []});
        let raw20 = serde_json::to_string(&serde_json::json!({
            "schema_version": ENVELOPE_SCHEMA_VERSION,
            "id": "cmd-scenario-approver-absent", "kind": "organize",
            "args": args20, "ttl_secs": 3600, "issued_ts": now,
            "nonce": new_nonce(),
            "dedup_key": dedup_key_for("organize", &args20),
            "class": "approval_gated", "revert_plan": {},
        })).unwrap();
        let out20 = intake_envelope_json(&d20, raw20.as_bytes(), now, now).unwrap();
        assert!(matches!(out20, IntakeOutcome::Enqueued { .. }));
        // No approver ever comes: repeated reopen + chain +
        // prepare cycles must never flip approval or execute.
        for round in 0..3 {
            let waiting20 = Queue::open(&d20).unwrap().read_all().unwrap();
            assert_eq!(waiting20.len(), 1);
            assert_eq!(waiting20[0].state, "queued");
            assert!(waiting20[0].needs_approval && !waiting20[0].approved);
            let mut config20 = bimo_hand::executor::HandConfig::default();
            config20.data_dir = d20.clone();
            assert!(!config20.exec_enabled());
            assert_eq!(
                bimo_hand::executor::prepare_execution(
                    &waiting20[0], &config20, &Guardian::default(),
                ).unwrap_err(),
                "exec_disabled"
            );
            assert!(!bimo_hand::executor::exec_request_path(
                &d20, "cmd-scenario-approver-absent").exists());
            let trace20 = format!("trace-scenario-approver-wait-{}", round);
            let w20_clean = run_guardian_chain(
                &d20, &clean20, &Guardian::default(), &control20,
                &trace20, now, now,
            );
            assert_eq!(w20_clean.decision, "shadow_accepted_execution_disabled");
        }
        let w20_bad = run_guardian_chain(
            &d20, &bad20, &Guardian::default(), &control20,
            "trace-scenario-approver-absent-block", now, now,
        );
        assert_eq!(w20_bad.decision, "refused");
        assert_eq!(w20_bad.reason, "blocked_eicar");
        // Forged approval: editing the queue file must break
        // the hash chain by name, never be honoured.
        let queue20 = fs::read_to_string(Queue::queue_path(&d20)).unwrap();
        assert!(queue20.contains("\\\"approved\\\":false"), "{}", queue20);
        fs::write(
            Queue::queue_path(&d20),
            queue20.replacen("\\\"approved\\\":false", "\\\"approved\\\":true", 1),
        ).unwrap();
        let forged20 = Queue::open(&d20).err().unwrap();
        assert!(forged20.contains("hash chain broken"), "{}", forged20);
        let w20_after = run_guardian_chain(
            &d20, &bad20, &Guardian::default(), &control20,
            "trace-scenario-approver-forged-block", now, now,
        );
        assert_eq!(w20_after.decision, "refused");
        assert_eq!(w20_after.reason, "blocked_eicar");

        // A21 (cycle 499): guardian and supervisor die
        // together mid-scenario. Supervisor precedence names
        // the refusal, journal still records the guardian
        // death, partial recovery flips the named neighbour
        // and never shadow-accepts.
        let d21 = dir("e2e-double-death");
        let clean21 = d21.join("clean.txt");
        fs::write(&clean21, b"hello").unwrap();
        let bad21 = d21.join("bad.bin");
        fs::write(&bad21, EICAR).unwrap();
        let control21 = HandControl::new(&d21, 30);
        control21.write_supervisor_heartbeat().unwrap();
        let cut21 = Guardian::with_base(&d21.join("no-such-guardian-base"));
        let both_alive21 = run_guardian_chain(
            &d21, &clean21, &Guardian::default(), &control21,
            "trace-scenario-double-alive", now, now,
        );
        assert_eq!(both_alive21.decision, "shadow_accepted_execution_disabled");
        assert_eq!(both_alive21.island_state, "done");
        // Double death: guardian cut + heartbeat aged.
        fs::write(
            d21.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now - 1_000),
        ).unwrap();
        let both_dead21 = run_guardian_chain(
            &d21, &clean21, &cut21, &control21,
            "trace-scenario-double-dead", now, now,
        );
        assert_eq!(both_dead21.decision, "refused");
        assert_eq!(both_dead21.reason, "supervisor_silent");
        assert_eq!(both_dead21.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(both_dead21.island_state, "alert");
        // Second death not hidden: journal verdict line names it.
        let dead_ev21 = replay_chain(&d21, "trace-scenario-double-dead");
        assert_eq!(dead_ev21[0]["verdict"], "unknown:guardian_unavailable");
        assert_eq!(dead_ev21[1]["reason"], "supervisor_silent");
        // Block under double death: precedence, not blocked_eicar.
        let block_dead21 = run_guardian_chain(
            &d21, &bad21, &Guardian::default(), &control21,
            "trace-scenario-double-dead-block", now, now,
        );
        assert_eq!(block_dead21.decision, "refused");
        assert_eq!(block_dead21.reason, "supervisor_silent");
        // Supervisor returns alone: refusal flips to guardian.
        control21.write_supervisor_heartbeat().unwrap();
        let sup_only21 = run_guardian_chain(
            &d21, &clean21, &cut21, &control21,
            "trace-scenario-sup-only-back", now, now,
        );
        assert_eq!(sup_only21.decision, "refused");
        assert_eq!(sup_only21.reason, "guardian_unavailable");
        assert_eq!(sup_only21.named_neighbour.as_deref(), Some("guardian"));
        assert_eq!(sup_only21.island_state, "alert");
        // Guardian returns alone, supervisor dead again: flips back.
        fs::write(
            d21.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now - 1_000),
        ).unwrap();
        let guard_only21 = run_guardian_chain(
            &d21, &clean21, &Guardian::default(), &control21,
            "trace-scenario-guard-only-back", now, now,
        );
        assert_eq!(guard_only21.decision, "refused");
        assert_eq!(guard_only21.reason, "supervisor_silent");
        assert_eq!(guard_only21.named_neighbour.as_deref(), Some("supervisor"));
        // Both return: shadow-accepted again, execution disabled.
        control21.write_supervisor_heartbeat().unwrap();
        let both_back21 = run_guardian_chain(
            &d21, &clean21, &Guardian::default(), &control21,
            "trace-scenario-double-returned", now, now,
        );
        assert_eq!(both_back21.decision, "shadow_accepted_execution_disabled");
        assert_eq!(both_back21.island_state, "done");


        // A22 (cycle 500): four faults stacked on a Block
        // file, peeled one at a time. Precedence ladder
        // hand_stopped > supervisor_silent > stale_verdict >
        // blocked_eicar; journal verdict never hidden;
        // peeling one layer never shadow-accepts early.
        let d22 = dir("e2e-stacked-faults");
        let clean22 = d22.join("clean.txt");
        fs::write(&clean22, b"hello").unwrap();
        let bad22 = d22.join("bad.bin");
        fs::write(&bad22, EICAR).unwrap();
        let control22 = HandControl::new(&d22, 30);
        control22.write_stop("scenario-a22").unwrap();
        control22.apply_stop("scenario-a22").unwrap();
        fs::write(
            d22.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now - 1_000),
        ).unwrap();
        let stacked22 = run_guardian_chain(
            &d22, &bad22, &Guardian::default(), &control22,
            "trace-scenario-stacked", now - 1_000, now,
        );
        assert_eq!(stacked22.decision, "refused");
        assert_eq!(stacked22.reason, "hand_stopped");
        assert_eq!(stacked22.named_neighbour.as_deref(), Some("hand"));
        assert_eq!(stacked22.island_state, "alert");
        let stacked_ev22 = replay_chain(&d22, "trace-scenario-stacked");
        assert_eq!(stacked_ev22[0]["verdict"], "block:eicar");
        assert_eq!(stacked_ev22[1]["reason"], "hand_stopped");
        // Peel stop only: supervisor layer surfaces.
        control22.clear_stop().unwrap();
        let peel1_22 = run_guardian_chain(
            &d22, &bad22, &Guardian::default(), &control22,
            "trace-scenario-peel-stop", now - 1_000, now,
        );
        assert_eq!(peel1_22.decision, "refused");
        assert_eq!(peel1_22.reason, "supervisor_silent");
        assert_eq!(peel1_22.named_neighbour.as_deref(), Some("supervisor"));
        // Peel heartbeat only: stale verdict surfaces.
        control22.write_supervisor_heartbeat().unwrap();
        let peel2_22 = run_guardian_chain(
            &d22, &bad22, &Guardian::default(), &control22,
            "trace-scenario-peel-heartbeat", now - 1_000, now,
        );
        assert_eq!(peel2_22.decision, "refused");
        assert_eq!(peel2_22.reason, "stale_verdict");
        assert_eq!(peel2_22.named_neighbour.as_deref(), Some("guardian"));
        assert_eq!(peel2_22.island_state, "alert");
        // Peel staleness only: the Block itself surfaces.
        let peel3_22 = run_guardian_chain(
            &d22, &bad22, &Guardian::default(), &control22,
            "trace-scenario-peel-stale", now, now,
        );
        assert_eq!(peel3_22.decision, "refused");
        assert_eq!(peel3_22.reason, "blocked_eicar");
        assert_eq!(peel3_22.named_neighbour.as_deref(), Some("guardian"));
        // Every fault cleared + clean file: shadow-accepted.
        let clear22 = run_guardian_chain(
            &d22, &clean22, &Guardian::default(), &control22,
            "trace-scenario-stacked-cleared", now, now,
        );
        assert_eq!(clear22.decision, "shadow_accepted_execution_disabled");
        assert_eq!(clear22.island_state, "done");

        // A23 (cycle 501): future-dated verdict refuses by
        // name; small skew inside the window still passes;
        // present-time verdict restores the chain.
        let d23 = dir("e2e-future-verdict");
        let clean23 = d23.join("clean.txt");
        fs::write(&clean23, b"hello").unwrap();
        let bad23 = d23.join("bad.bin");
        fs::write(&bad23, EICAR).unwrap();
        let control23 = HandControl::new(&d23, 30);
        control23.write_supervisor_heartbeat().unwrap();
        let future23 = run_guardian_chain(
            &d23, &clean23, &Guardian::default(), &control23,
            "trace-scenario-future-verdict", now + 10_000, now,
        );
        assert_eq!(future23.decision, "refused");
        assert_eq!(future23.reason, "future_verdict");
        assert_eq!(future23.named_neighbour.as_deref(), Some("guardian"));
        assert_eq!(future23.island_state, "alert");
        let future_ev23 = replay_chain(&d23, "trace-scenario-future-verdict");
        assert_eq!(future_ev23[0]["verdict"], "clear");
        assert_eq!(future_ev23[1]["reason"], "future_verdict");
        let future_block23 = run_guardian_chain(
            &d23, &bad23, &Guardian::default(), &control23,
            "trace-scenario-future-block", now + 10_000, now,
        );
        assert_eq!(future_block23.decision, "refused");
        assert_eq!(future_block23.reason, "future_verdict");
        let skew23 = run_guardian_chain(
            &d23, &clean23, &Guardian::default(), &control23,
            "trace-scenario-skew-verdict", now + 30, now,
        );
        assert_eq!(skew23.decision, "shadow_accepted_execution_disabled");
        assert_eq!(skew23.island_state, "done");
        let present23 = run_guardian_chain(
            &d23, &clean23, &Guardian::default(), &control23,
            "trace-scenario-present-verdict", now, now,
        );
        assert_eq!(present23.decision, "shadow_accepted_execution_disabled");



        // A24 (cycle 502): future-dated supervisor heartbeat
        // refuses by name; small skew inside two beats still
        // passes; present-time heartbeat restores the chain.
        let d24 = dir("e2e-future-heartbeat");
        let clean24 = d24.join("clean.txt");
        fs::write(&clean24, b"hello").unwrap();
        let bad24 = d24.join("bad.bin");
        fs::write(&bad24, EICAR).unwrap();
        let control24 = HandControl::new(&d24, 30);
        fs::write(
            d24.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now + 10_000),
        ).unwrap();
        let future24 = run_guardian_chain(
            &d24, &clean24, &Guardian::default(), &control24,
            "trace-scenario-future-heartbeat", now, now,
        );
        assert_eq!(future24.decision, "refused");
        assert_eq!(future24.reason, "supervisor_silent");
        assert_eq!(future24.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(future24.island_state, "alert");
        let future_ev24 = replay_chain(&d24, "trace-scenario-future-heartbeat");
        assert_eq!(future_ev24[0]["verdict"], "clear");
        assert_eq!(future_ev24[1]["reason"], "supervisor_silent");
        let future_block24 = run_guardian_chain(
            &d24, &bad24, &Guardian::default(), &control24,
            "trace-scenario-future-heartbeat-block", now, now,
        );
        assert_eq!(future_block24.decision, "refused");
        assert_eq!(future_block24.reason, "supervisor_silent");
        fs::write(
            d24.join("supervisor.heartbeat"),
            format!("{{\"ts\":{}}}", now + 30),
        ).unwrap();
        let skew24 = run_guardian_chain(
            &d24, &clean24, &Guardian::default(), &control24,
            "trace-scenario-skew-heartbeat", now, now,
        );
        assert_eq!(skew24.decision, "shadow_accepted_execution_disabled");
        assert_eq!(skew24.island_state, "done");
        control24.write_supervisor_heartbeat().unwrap();
        let present24 = run_guardian_chain(
            &d24, &clean24, &Guardian::default(), &control24,
            "trace-scenario-present-heartbeat", now, now,
        );
        assert_eq!(present24.decision, "shadow_accepted_execution_disabled");

        // A25 (cycle 503): poisoned surface-seq counter
        // (u64::MAX) must not panic/wrap or mint a huge seq
        // that silences the island; reseeded from journal,
        // Alert shows, next Done shows newer.
        let d25 = dir("e2e-poisoned-surface-seq");
        let clean25 = d25.join("clean.txt");
        fs::write(&clean25, b"hello").unwrap();
        let bad25 = d25.join("bad.bin");
        fs::write(&bad25, EICAR).unwrap();
        let control25 = HandControl::new(&d25, 30);
        control25.write_supervisor_heartbeat().unwrap();
        fs::write(d25.join("chain-surface-seq"), u64::MAX.to_string()).unwrap();
        let poisoned25 = run_guardian_chain(
            &d25, &bad25, &Guardian::default(), &control25,
            "trace-scenario-poisoned-seq", now, now,
        );
        assert_eq!(poisoned25.decision, "refused");
        assert_eq!(poisoned25.reason, "blocked_eicar");
        assert_eq!(poisoned25.island_state, "alert");
        assert!(poisoned25.surface_seq < 1_000_000,
            "poisoned counter minted huge seq {}", poisoned25.surface_seq);
        let mut gate25 = bimo_island::SurfaceGate::new();
        assert!(gate25.accept(&poisoned25.surface).is_some(),
            "Alert from reseeded seq must show");
        assert_eq!(gate25.current_state(), Some(bimo_core::IslandState::Alert));
        let after25 = run_guardian_chain(
            &d25, &clean25, &Guardian::default(), &control25,
            "trace-scenario-poisoned-seq-after", now, now,
        );
        assert_eq!(after25.decision, "shadow_accepted_execution_disabled");
        assert!(after25.surface_seq > poisoned25.surface_seq);
        assert!(gate25.accept(&after25.surface).is_some(),
            "Done after Alert must show, not be suppressed stale");
        assert_eq!(gate25.current_state(), Some(bimo_core::IslandState::Done));
        let ev25 = replay_chain(&d25, "trace-scenario-poisoned-seq");
        assert_eq!(ev25[2]["seq"].as_u64(), Some(poisoned25.surface_seq));



        // A26 (cycle 504): rolled-back surface-seq counter
        // (backup restore) must not mint an Alert seq at or
        // below seqs already journalled, or the gate
        // suppresses the Block Alert as stale behind Done.
        let d26 = dir("e2e-rolled-back-surface-seq");
        let clean26 = d26.join("clean.txt");
        fs::write(&clean26, b"hello").unwrap();
        let bad26 = d26.join("bad.bin");
        fs::write(&bad26, EICAR).unwrap();
        let control26 = HandControl::new(&d26, 30);
        control26.write_supervisor_heartbeat().unwrap();
        let mut gate26 = bimo_island::SurfaceGate::new();
        let mut last26 = 0u64;
        for i in 0..3 {
            let out = run_guardian_chain(
                &d26, &clean26, &Guardian::default(), &control26,
                &format!("trace-scenario-rollback-clean-{i}"), now, now,
            );
            assert_eq!(out.decision, "shadow_accepted_execution_disabled");
            assert!(out.surface_seq > last26);
            last26 = out.surface_seq;
            assert!(gate26.accept(&out.surface).is_some());
        }
        assert_eq!(gate26.current_state(), Some(bimo_core::IslandState::Done));
        fs::write(d26.join("chain-surface-seq"), "1").unwrap();
        let blocked26 = run_guardian_chain(
            &d26, &bad26, &Guardian::default(), &control26,
            "trace-scenario-rollback-block", now, now,
        );
        assert_eq!(blocked26.decision, "refused");
        assert_eq!(blocked26.reason, "blocked_eicar");
        assert!(blocked26.surface_seq > last26,
            "rolled-back counter minted seq {} at/below journalled {}",
            blocked26.surface_seq, last26);
        assert!(gate26.accept(&blocked26.surface).is_some(),
            "Block Alert must show, not be suppressed stale");
        assert_eq!(gate26.current_state(), Some(bimo_core::IslandState::Alert));
        let after26 = run_guardian_chain(
            &d26, &clean26, &Guardian::default(), &control26,
            "trace-scenario-rollback-after", now, now,
        );
        assert!(after26.surface_seq > blocked26.surface_seq);
        assert!(gate26.accept(&after26.surface).is_some());
        assert_eq!(gate26.current_state(), Some(bimo_core::IslandState::Done));


        // A27 (cycle 505): supervisor journal unwritable
        // mid-scenario must never shadow-accept a decision
        // no replay can verify; Block reason unmasked.
        let d27 = dir("e2e-journal-unwritable");
        let clean27 = d27.join("clean.txt");
        fs::write(&clean27, b"hello").unwrap();
        let bad27 = d27.join("bad.bin");
        fs::write(&bad27, EICAR).unwrap();
        let control27 = HandControl::new(&d27, 30);
        control27.write_supervisor_heartbeat().unwrap();
        let mut gate27 = bimo_island::SurfaceGate::new();
        let ok27 = run_guardian_chain(
            &d27, &clean27, &Guardian::default(), &control27,
            "trace-scenario-journal-ok", now, now,
        );
        assert_eq!(ok27.decision, "shadow_accepted_execution_disabled");
        assert!(gate27.accept(&ok27.surface).is_some());
        // Journal path becomes a directory: every append fails.
        fs::remove_file(d27.join("hand.log.jsonl")).unwrap();
        fs::create_dir(d27.join("hand.log.jsonl")).unwrap();
        let unwritable27 = run_guardian_chain(
            &d27, &clean27, &Guardian::default(), &control27,
            "trace-scenario-journal-unwritable", now, now,
        );
        assert_eq!(unwritable27.decision, "refused",
            "clean file shadow-accepted with unwritable journal");
        assert_eq!(unwritable27.reason, "supervisor_journal_unwritable");
        assert_eq!(unwritable27.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(unwritable27.island_state, "alert");
        assert!(unwritable27.surface_seq > ok27.surface_seq);
        assert!(gate27.accept(&unwritable27.surface).is_some());
        assert_eq!(gate27.current_state(), Some(bimo_core::IslandState::Alert));
        let blocked27 = run_guardian_chain(
            &d27, &bad27, &Guardian::default(), &control27,
            "trace-scenario-journal-unwritable-block", now, now,
        );
        assert_eq!(blocked27.decision, "refused");
        assert_eq!(blocked27.reason, "blocked_eicar",
            "journal failure must not mask the Block refusal");
        // Journal writable again: chain recovers, seq monotonic.
        fs::remove_dir(d27.join("hand.log.jsonl")).unwrap();
        let restored27 = run_guardian_chain(
            &d27, &clean27, &Guardian::default(), &control27,
            "trace-scenario-journal-restored", now, now,
        );
        assert_eq!(restored27.decision, "shadow_accepted_execution_disabled");
        assert!(restored27.surface_seq > blocked27.surface_seq);
        assert!(gate27.accept(&restored27.surface).is_some());
        assert_eq!(gate27.current_state(), Some(bimo_core::IslandState::Done));


        // A28 (cycle 506): duplicate/unjoinable trace identity
        // must never shadow-accept a second decision under a
        // trace supervisor replay cannot tell from the first.
        let d28 = dir("e2e-duplicate-trace");
        let clean28 = d28.join("clean.txt");
        fs::write(&clean28, b"hello").unwrap();
        let bad28 = d28.join("bad.bin");
        fs::write(&bad28, EICAR).unwrap();
        let control28 = HandControl::new(&d28, 30);
        control28.write_supervisor_heartbeat().unwrap();
        let mut gate28 = bimo_island::SurfaceGate::new();
        let first28 = run_guardian_chain(
            &d28, &clean28, &Guardian::default(), &control28,
            "chain-0-1", now, now,
        );
        assert_eq!(first28.decision, "shadow_accepted_execution_disabled");
        assert!(gate28.accept(&first28.surface).is_some());
        let dup28 = run_guardian_chain(
            &d28, &clean28, &Guardian::default(), &control28,
            "chain-0-1", now, now,
        );
        assert_eq!(dup28.decision, "refused",
            "second shadow-accept under a reused trace id");
        assert_eq!(dup28.reason, "duplicate_trace_id");
        assert_eq!(dup28.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(dup28.island_state, "alert");
        assert!(dup28.surface_seq > first28.surface_seq);
        assert!(gate28.accept(&dup28.surface).is_some());
        assert_eq!(gate28.current_state(), Some(bimo_core::IslandState::Alert));
        let replay28 = replay_chain(&d28, "chain-0-1");
        let decisions28: Vec<&str> = replay28.iter()
            .filter(|e| e["event"] == "chain.hand_decision")
            .map(|e| e["reason"].as_str().unwrap()).collect();
        assert_eq!(decisions28, vec!["clear_shadow_only", "duplicate_trace_id"]);
        let verdicts28: Vec<&str> = replay28.iter()
            .filter(|e| e["event"] == "chain.guardian_verdict")
            .map(|e| e["verdict"].as_str().unwrap()).collect();
        assert_eq!(verdicts28, vec!["clear", "clear"]);
        let dup_block28 = run_guardian_chain(
            &d28, &bad28, &Guardian::default(), &control28,
            "chain-0-1", now, now,
        );
        assert_eq!(dup_block28.decision, "refused");
        assert_eq!(dup_block28.reason, "duplicate_trace_id",
            "duplicate trace must refuse before verdict content");
        for bad_trace in ["", "trace|pipe", "trace space"] {
            let invalid28 = run_guardian_chain(
                &d28, &clean28, &Guardian::default(), &control28,
                bad_trace, now, now,
            );
            assert_eq!(invalid28.decision, "refused",
                "unjoinable trace id {bad_trace:?} shadow-accepted");
            assert_eq!(invalid28.reason, "invalid_trace_id");
            assert_eq!(invalid28.named_neighbour.as_deref(), Some("supervisor"));
            assert_eq!(invalid28.island_state, "alert");
        }
        let fresh28 = run_guardian_chain(
            &d28, &clean28, &Guardian::default(), &control28,
            "chain-0-2", now, now,
        );
        assert_eq!(fresh28.decision, "shadow_accepted_execution_disabled");
        assert!(fresh28.surface_seq > dup_block28.surface_seq);
        assert!(gate28.accept(&fresh28.surface).is_some());
        assert_eq!(gate28.current_state(), Some(bimo_core::IslandState::Done));

        // A29 (cycle 507): the journal must bind each decision to
        // the exact target identity the guardian read, or replay
        // cannot tell which file a shadow-accept covered.
        let d29 = dir("e2e-target-identity");
        let clean29 = d29.join("clean.txt");
        fs::write(&clean29, b"hello").unwrap();
        let twin29 = d29.join("twin.txt");
        fs::write(&twin29, b"hello").unwrap();
        let control29 = HandControl::new(&d29, 30);
        control29.write_supervisor_heartbeat().unwrap();
        let hello_sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let first29 = run_guardian_chain(
            &d29, &clean29, &Guardian::default(), &control29,
            "trace-identity-1", now, now,
        );
        assert_eq!(first29.decision, "shadow_accepted_execution_disabled");
        let replay29 = replay_chain(&d29, "trace-identity-1");
        for e in &replay29 {
            if e["event"] == "chain.guardian_verdict" || e["event"] == "chain.hand_decision" {
                assert_eq!(e["target_name"], "clean.txt",
                    "replay cannot name the covered file: {e}");
                assert_eq!(e["target_size"], 5);
                assert_eq!(e["target_sha256"], hello_sha);
            }
        }
        // Same path, content swapped: refusal carries a different hash.
        fs::write(&clean29, EICAR).unwrap();
        let swapped29 = run_guardian_chain(
            &d29, &clean29, &Guardian::default(), &control29,
            "trace-identity-2", now, now,
        );
        assert_eq!(swapped29.decision, "refused");
        assert_eq!(swapped29.reason, "blocked_eicar");
        let replay29b = replay_chain(&d29, "trace-identity-2");
        let verdict29b = replay29b.iter()
            .find(|e| e["event"] == "chain.guardian_verdict").unwrap();
        assert_eq!(verdict29b["target_name"], "clean.txt");
        assert_ne!(verdict29b["target_sha256"], hello_sha,
            "swapped content shares the clear decision hash");
        // Identical content, different name: told apart by name.
        let twin_out29 = run_guardian_chain(
            &d29, &twin29, &Guardian::default(), &control29,
            "trace-identity-3", now, now,
        );
        assert_eq!(twin_out29.decision, "shadow_accepted_execution_disabled");
        let replay29c = replay_chain(&d29, "trace-identity-3");
        let verdict29c = replay29c.iter()
            .find(|e| e["event"] == "chain.guardian_verdict").unwrap();
        assert_eq!(verdict29c["target_name"], "twin.txt");
        assert_eq!(verdict29c["target_sha256"], hello_sha);
        // Missing target: identity never invented.
        let missing29 = run_guardian_chain(
            &d29, &d29.join("absent.bin"), &Guardian::default(), &control29,
            "trace-identity-4", now, now,
        );
        assert_eq!(missing29.decision, "refused");
        assert_eq!(missing29.reason, "file_not_found");
        let replay29d = replay_chain(&d29, "trace-identity-4");
        let verdict29d = replay29d.iter()
            .find(|e| e["event"] == "chain.guardian_verdict").unwrap();
        assert_eq!(verdict29d["target_name"], "absent.bin");
        assert!(verdict29d["target_size"].is_null());
        assert!(verdict29d["target_sha256"].is_null());

        // A30 (cycle 508): journal rotation must not erase a
        // decided trace from supervisor replay.
        let d30 = dir("e2e-journal-rotation");
        let bad30 = d30.join("bad.bin");
        fs::write(&bad30, EICAR).unwrap();
        let clean30 = d30.join("clean.txt");
        fs::write(&clean30, b"hello").unwrap();
        let control30 = HandControl::new(&d30, 30);
        control30.write_supervisor_heartbeat().unwrap();
        let blocked30 = run_guardian_chain(
            &d30, &bad30, &Guardian::default(), &control30,
            "trace-rotation-1", now, now,
        );
        assert_eq!(blocked30.decision, "refused");
        assert_eq!(blocked30.reason, "blocked_eicar");
        let before30 = replay_chain_checked(&d30, "trace-rotation-1").unwrap();
        assert_eq!(before30.len(), 3);
        // Rotate exactly as append_log_line_capped does at the cap.
        fs::rename(d30.join("hand.log.jsonl"), d30.join("hand.log.jsonl.1")).unwrap();
        let after_rotate30 = run_guardian_chain(
            &d30, &clean30, &Guardian::default(), &control30,
            "trace-rotation-2", now, now,
        );
        assert_eq!(after_rotate30.decision, "shadow_accepted_execution_disabled");
        let replay30 = replay_chain_checked(&d30, "trace-rotation-1").unwrap();
        assert_eq!(replay30.len(), 3,
            "rotated-away decision replayed as empty-complete history");
        assert_eq!(replay30[0]["event"], "chain.guardian_verdict");
        assert_eq!(replay30[1]["event"], "chain.hand_decision");
        assert_eq!(replay30[1]["decision"], "refused");
        assert_eq!(replay30[1]["reason"], "blocked_eicar");
        assert_eq!(replay30[2]["event"], "chain.island_surface");
        assert_eq!(replay30[2]["island_state"], "alert");
        // Torn line in the rotated generation refuses by name.
        let mut rotated30 = fs::read_to_string(d30.join("hand.log.jsonl.1")).unwrap();
        rotated30.push_str("{\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-rot");
        fs::write(d30.join("hand.log.jsonl.1"), rotated30).unwrap();
        let corrupt30 = replay_chain_checked(&d30, "trace-rotation-1").err().unwrap();
        assert!(corrupt30.contains("supervisor_journal_corrupt")
            && corrupt30.contains("hand.log.jsonl.1"),
            "rotated corruption not named: {corrupt30}");
        // Both generations absent: still unavailable, never empty.
        fs::remove_file(d30.join("hand.log.jsonl")).unwrap();
        fs::remove_file(d30.join("hand.log.jsonl.1")).unwrap();
        assert_eq!(replay_chain_checked(&d30, "trace-rotation-1").err().unwrap(),
            "supervisor_journal_unavailable");

        // A31 (cycle 509): a torn journal tail (crash mid-append)
        // must never shadow-accept into a journal checked replay
        // can never verify; Block reason unmasked.
        let d31 = dir("e2e-journal-torn-tail");
        let clean31 = d31.join("clean.txt");
        fs::write(&clean31, b"hello").unwrap();
        let bad31 = d31.join("bad.bin");
        fs::write(&bad31, EICAR).unwrap();
        let control31 = HandControl::new(&d31, 30);
        control31.write_supervisor_heartbeat().unwrap();
        let mut gate31 = bimo_island::SurfaceGate::new();
        let ok31 = run_guardian_chain(
            &d31, &clean31, &Guardian::default(), &control31,
            "trace-scenario-journal-intact", now, now,
        );
        assert_eq!(ok31.decision, "shadow_accepted_execution_disabled");
        assert!(gate31.accept(&ok31.surface).is_some());
        // Crash mid-append: torn partial line, no newline.
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true)
                .open(d31.join("hand.log.jsonl")).unwrap();
            f.write_all(b"{\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-tor")
                .unwrap();
        }
        let torn31 = run_guardian_chain(
            &d31, &clean31, &Guardian::default(), &control31,
            "trace-scenario-journal-torn", now, now,
        );
        assert_eq!(torn31.decision, "refused",
            "clean file shadow-accepted over a torn journal");
        assert_eq!(torn31.reason, "supervisor_journal_corrupt");
        assert_eq!(torn31.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(torn31.island_state, "alert");
        assert!(torn31.surface_seq > ok31.surface_seq);
        assert!(gate31.accept(&torn31.surface).is_some());
        assert_eq!(gate31.current_state(), Some(bimo_core::IslandState::Alert));
        // The torn fragment stays isolated: the new verdict line
        // is its own parseable line, never glued to the fragment.
        let journal31 = fs::read_to_string(d31.join("hand.log.jsonl")).unwrap();
        let verdict31 = journal31.lines()
            .find(|l| l.contains("trace-scenario-journal-torn")
                && l.contains("chain.guardian_verdict"))
            .expect("verdict line for torn-journal trace missing");
        assert!(serde_json::from_str::<serde_json::Value>(verdict31).is_ok(),
            "verdict line glued to torn fragment: {verdict31}");
        let blocked31 = run_guardian_chain(
            &d31, &bad31, &Guardian::default(), &control31,
            "trace-scenario-journal-torn-block", now, now,
        );
        assert_eq!(blocked31.decision, "refused");
        assert_eq!(blocked31.reason, "blocked_eicar",
            "journal corruption must not mask the Block refusal");
        // Corrupt journal quarantined: chain recovers, seq monotonic,
        // checked replay verifies the new trace end to end.
        fs::remove_file(d31.join("hand.log.jsonl")).unwrap();
        let restored31 = run_guardian_chain(
            &d31, &clean31, &Guardian::default(), &control31,
            "trace-scenario-journal-quarantined", now, now,
        );
        assert_eq!(restored31.decision, "shadow_accepted_execution_disabled");
        assert!(restored31.surface_seq > blocked31.surface_seq);
        assert!(gate31.accept(&restored31.surface).is_some());
        assert_eq!(gate31.current_state(), Some(bimo_core::IslandState::Done));
        let replay31 = replay_chain_checked(&d31, "trace-scenario-journal-quarantined")
            .unwrap();
        assert_eq!(replay31.len(), 3);

        // A32 (cycle 510): non-UTF8 / schema-invalid journal
        // must never shadow-accept; checked replay names it
        // corrupt instead of skipping the unreadable generation.
        let d32 = dir("e2e-journal-nonutf8");
        let clean32 = d32.join("clean.txt");
        fs::write(&clean32, b"hello").unwrap();
        let bad32 = d32.join("bad.bin");
        fs::write(&bad32, EICAR).unwrap();
        let control32 = HandControl::new(&d32, 30);
        control32.write_supervisor_heartbeat().unwrap();
        let mut gate32 = bimo_island::SurfaceGate::new();
        let ok32 = run_guardian_chain(
            &d32, &clean32, &Guardian::default(), &control32,
            "trace-scenario-journal-utf8-intact", now, now,
        );
        assert_eq!(ok32.decision, "shadow_accepted_execution_disabled");
        assert!(gate32.accept(&ok32.surface).is_some());
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true)
                .open(d32.join("hand.log.jsonl")).unwrap();
            f.write_all(b"\xff\xfe torn\n").unwrap();
        }
        let torn32 = run_guardian_chain(
            &d32, &clean32, &Guardian::default(), &control32,
            "trace-scenario-journal-nonutf8", now, now,
        );
        assert_eq!(torn32.decision, "refused",
            "clean file shadow-accepted over a non-UTF8 journal");
        assert_eq!(torn32.reason, "supervisor_journal_corrupt");
        assert_eq!(torn32.named_neighbour.as_deref(), Some("supervisor"));
        assert_eq!(torn32.island_state, "alert");
        assert!(gate32.accept(&torn32.surface).is_some());
        let replay32 = replay_chain_checked(&d32, "trace-scenario-journal-nonutf8")
            .err().unwrap();
        assert!(replay32.contains("supervisor_journal_corrupt"),
            "unreadable generation not named corrupt: {replay32}");
        let blocked32 = run_guardian_chain(
            &d32, &bad32, &Guardian::default(), &control32,
            "trace-scenario-journal-nonutf8-block", now, now,
        );
        assert_eq!(blocked32.reason, "blocked_eicar",
            "journal corruption must not mask the Block refusal");
        // Quarantine, fresh accept, then a schema-invalid line:
        // valid JSON that is not an event object.
        fs::remove_file(d32.join("hand.log.jsonl")).unwrap();
        let ok32b = run_guardian_chain(
            &d32, &clean32, &Guardian::default(), &control32,
            "trace-scenario-journal-schema-intact", now, now,
        );
        assert_eq!(ok32b.decision, "shadow_accepted_execution_disabled");
        assert!(ok32b.surface_seq > blocked32.surface_seq);
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true)
                .open(d32.join("hand.log.jsonl")).unwrap();
            f.write_all(b"[\"not\",\"an\",\"event\"]\n").unwrap();
        }
        let schema32 = run_guardian_chain(
            &d32, &clean32, &Guardian::default(), &control32,
            "trace-scenario-journal-schema-invalid", now, now,
        );
        assert_eq!(schema32.decision, "refused",
            "clean file shadow-accepted over a schema-invalid journal line");
        assert_eq!(schema32.reason, "supervisor_journal_corrupt");
        assert!(replay_chain_checked(&d32, "trace-scenario-journal-schema-invalid")
            .err().unwrap().contains("supervisor_journal_corrupt"));
        fs::remove_file(d32.join("hand.log.jsonl")).unwrap();
        let restored32 = run_guardian_chain(
            &d32, &clean32, &Guardian::default(), &control32,
            "trace-scenario-journal-schema-quarantined", now, now,
        );
        assert_eq!(restored32.decision, "shadow_accepted_execution_disabled");
        assert!(restored32.surface_seq > schema32.surface_seq);
        assert!(gate32.accept(&restored32.surface).is_some());
        assert_eq!(gate32.current_state(), Some(bimo_core::IslandState::Done));
        assert_eq!(replay_chain_checked(&d32, "trace-scenario-journal-schema-quarantined")
            .unwrap().len(), 3);

        // A33 (cycle 511): known guardian Unknown reasons must
        // reach the eye/island as distinct simple Arabic, never
        // as the raw machine code; journal keeps the code.
        let d33 = dir("e2e-guardian-unknown-explain");
        let clean33 = d33.join("clean.txt");
        fs::write(&clean33, b"hello").unwrap();
        let big33 = d33.join("big.bin");
        fs::File::create(&big33).unwrap()
            .set_len(32 * 1024 * 1024 + 1).unwrap();
        let sub33 = d33.join("subdir");
        fs::create_dir(&sub33).unwrap();
        let control33 = HandControl::new(&d33, 30);
        control33.write_supervisor_heartbeat().unwrap();
        let mut gate33 = bimo_island::SurfaceGate::new();
        let mut titles33 = Vec::new();
        for (target33, reason33, trace33) in [
            (d33.join("absent.bin"), "file_not_found", "trace-unknown-missing"),
            (sub33.clone(), "not_regular_file", "trace-unknown-directory"),
            (big33.clone(), "file_too_large", "trace-unknown-oversize"),
        ] {
            let out33 = run_guardian_chain(
                &d33, &target33, &Guardian::default(), &control33,
                trace33, now, now,
            );
            assert_eq!(out33.decision, "refused");
            assert_eq!(out33.reason, reason33);
            assert_eq!(out33.named_neighbour.as_deref(), Some("guardian"));
            assert_eq!(out33.island_state, "alert");
            assert!(!out33.eye_cause.contains(reason33),
                "raw machine code shown to user: {}", out33.eye_cause);
            assert!(!out33.eye_title.contains(reason33));
            assert_eq!(out33.surface.title, out33.eye_title);
            assert_eq!(out33.surface.cause, out33.eye_cause);
            titles33.push(out33.eye_title.clone());
            assert!(gate33.accept(&out33.surface).is_some());
            let replay33 = replay_chain_checked(&d33, trace33).unwrap();
            let decision33 = replay33.iter()
                .find(|e| e["event"] == "chain.hand_decision").unwrap();
            assert_eq!(decision33["reason"], reason33,
                "journal lost the machine reason");
        }
        titles33.sort();
        titles33.dedup();
        assert_eq!(titles33.len(), 3,
            "distinct guardian refusals share one generic wording");
        let ok33 = run_guardian_chain(
            &d33, &clean33, &Guardian::default(), &control33,
            "trace-unknown-recovered", now, now,
        );
        assert_eq!(ok33.decision, "shadow_accepted_execution_disabled");
        assert!(gate33.accept(&ok33.surface).is_some());
        assert_eq!(gate33.current_state(), Some(bimo_core::IslandState::Done));

        // A34 (cycle 512): a crash between the journal verdict
        // line and the hand decision must not replay as complete
        // history; checked replay names the incomplete trace,
        // and an honest retry under the same trace completes it.
        let d34 = dir("e2e-interrupted-trace");
        let clean34 = d34.join("clean.txt");
        fs::write(&clean34, b"hello").unwrap();
        let control34 = HandControl::new(&d34, 30);
        control34.write_supervisor_heartbeat().unwrap();
        // Seed the journal with a verdict-only trace, as a crash
        // mid-chain would leave it.
        fs::write(
            d34.join("hand.log.jsonl"),
            "{\"ts\":1,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":1,\"trace_id\":\"trace-interrupted\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n",
        ).unwrap();
        let incomplete34 = replay_chain_checked(&d34, "trace-interrupted")
            .err().unwrap();
        assert!(incomplete34.starts_with("supervisor_journal_incomplete"),
            "verdict-only trace replayed as complete: {incomplete34}");
        assert!(incomplete34.contains("chain.hand_decision"),
            "incomplete refusal does not name the missing decision: {incomplete34}");
        let marker34 = replay_chain(&d34, "trace-interrupted");
        assert_eq!(marker34.len(), 1);
        assert_eq!(marker34[0]["event"], "chain.journal_unavailable");
        // Honest retry: no decision recorded yet, so the same
        // trace id is not a duplicate and completes the trace.
        let retry34 = run_guardian_chain(
            &d34, &clean34, &Guardian::default(), &control34,
            "trace-interrupted", now, now,
        );
        assert_eq!(retry34.decision, "shadow_accepted_execution_disabled");
        let completed34 = replay_chain_checked(&d34, "trace-interrupted").unwrap();
        assert!(completed34.iter().any(|e| e["event"] == "chain.hand_decision"));
        assert!(completed34.iter().any(|e| e["event"] == "chain.island_surface"));
        // Decision without its island surface is incomplete too.
        {
            use std::io::Write;
            let mut f34 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f34, "{{\"ts\":2,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":2,\"trace_id\":\"trace-no-surface\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f34, "{{\"ts\":2,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-no-surface\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\"}}").unwrap();
        }
        let no_surface34 = replay_chain_checked(&d34, "trace-no-surface")
            .err().unwrap();
        assert!(no_surface34.starts_with("supervisor_journal_incomplete"),
            "decision-only trace replayed as complete: {no_surface34}");
        assert!(no_surface34.contains("chain.island_surface"),
            "incomplete refusal does not name the missing surface: {no_surface34}");
        // Unknown trace in an existing journal still replays empty.
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A35 (cycle 513): a decision + island surface with no
        // guardian verdict line is a decision with no recorded
        // basis; checked replay must refuse it by name instead
        // of presenting it as complete history.
        {
            use std::io::Write;
            let mut f35 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f35, "{{\"ts\":3,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-no-verdict\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f35, "{{\"ts\":3,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-no-verdict\",\"island_state\":\"done\"}}").unwrap();
        }
        let no_verdict35 = replay_chain_checked(&d34, "trace-no-verdict")
            .err().unwrap();
        assert!(no_verdict35.starts_with("supervisor_journal_incomplete"),
            "verdict-less trace replayed as complete: {no_verdict35}");
        assert!(no_verdict35.contains("chain.guardian_verdict"),
            "incomplete refusal does not name the missing verdict: {no_verdict35}");
        let marker35 = replay_chain(&d34, "trace-no-verdict");
        assert_eq!(marker35.len(), 1);
        assert_eq!(marker35[0]["event"], "chain.journal_unavailable");
        // Complete and unknown traces are unaffected.
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A36 (cycle 514): a decision value outside the locked
        // hand's two real decisions (forged "executed") must
        // never replay as complete history.
        {
            use std::io::Write;
            let mut f36 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":4,\"trace_id\":\"trace-forged-decision\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-forged-decision\",\"decision\":\"executed\"}}").unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-forged-decision\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":4,\"trace_id\":\"trace-missing-decision\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-missing-decision\"}}").unwrap();
            writeln!(f36, "{{\"ts\":4,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-missing-decision\",\"island_state\":\"done\"}}").unwrap();
        }
        for forged36 in ["trace-forged-decision", "trace-missing-decision"] {
            let err36 = replay_chain_checked(&d34, forged36).err().unwrap();
            assert!(err36.starts_with("supervisor_journal_invalid_decision"),
                "forged/missing decision replayed as complete: {err36}");
            assert!(!err36.contains("executed"),
                "forged decision value echoed: {err36}");
            let marker36 = replay_chain(&d34, forged36);
            assert_eq!(marker36.len(), 1);
            assert_eq!(marker36[0]["event"], "chain.journal_unavailable");
        }
        // Real-decision and unknown traces are unaffected.
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A37 (cycle 515): two contradictory hand decisions
        // under one trace (refused + shadow-accepted, or two
        // shadow-accepts) can never be honest history — A28
        // journals a reused trace only as a refused
        // duplicate_trace_id — so checked replay must
        // refuse by name instead of letting the supervisor
        // pick whichever decision suits it.
        {
            use std::io::Write;
            let mut f37 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":5,\"trace_id\":\"trace-two-decisions\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-two-decisions\",\"decision\":\"refused\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-two-decisions\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-two-decisions\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":5,\"trace_id\":\"trace-two-accepts\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-two-accepts\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-two-accepts\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f37, "{{\"ts\":5,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-two-accepts\",\"island_state\":\"done\"}}").unwrap();
        }
        for dup37 in ["trace-two-decisions", "trace-two-accepts"] {
            let err37 = replay_chain_checked(&d34, dup37).err().unwrap();
            assert!(err37.starts_with("supervisor_journal_duplicate_event"),
                "contradictory decisions replayed as complete: {err37}");
            let marker37 = replay_chain(&d34, dup37);
            assert_eq!(marker37.len(), 1);
            assert_eq!(marker37[0]["event"], "chain.journal_unavailable");
        }
        // Honest traces (incl. verdict-retry trace-interrupted
        // with its two verdict lines) and unknown unaffected.
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A38 (cycle 516): a block verdict governing a
        // shadow-accepted decision, or a verdict value the
        // guardian never records, is not honest history.
        {
            use std::io::Write;
            let mut f38 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":6,\"trace_id\":\"trace-block-accepted\",\"verdict\":\"block:blocked_eicar\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-block-accepted\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-block-accepted\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":6,\"trace_id\":\"trace-forged-verdict\",\"verdict\":\"approved\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-forged-verdict\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-forged-verdict\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":6,\"trace_id\":\"trace-block-refused\",\"verdict\":\"block:eicar\",\"target_name\":\"bad.bin\",\"target_size\":68,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-block-refused\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\",\"named_neighbour\":\"guardian\",\"target_name\":\"bad.bin\",\"target_size\":68,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f38, "{{\"ts\":6,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-block-refused\",\"part\":\"guardian\",\"seq\":41,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\",\"title\":\"توقف التنفيذ\",\"cause\":\"الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.\",\"fix_button\":\"عرض التفاصيل\"}}").unwrap();
        }
        let err38 = replay_chain_checked(&d34, "trace-block-accepted").err().unwrap();
        assert!(err38.starts_with("supervisor_journal_inconsistent_verdict_decision"),
            "block+accept replayed as complete: {err38}");
        let err38b = replay_chain_checked(&d34, "trace-forged-verdict").err().unwrap();
        assert!(err38b.starts_with("supervisor_journal_invalid_verdict")
            && !err38b.contains("approved"),
            "forged verdict replayed/echoed: {err38b}");
        assert_eq!(replay_chain(&d34, "trace-block-accepted")[0]["event"],
            "chain.journal_unavailable");
        // Honest block+refused, verdict-retry and unknown unaffected.
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A39 (cycle 517): an island surface showing the
        // opposite of the hand decision, or a state the chain
        // never records, is not honest history.
        {
            use std::io::Write;
            let mut f39 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":7,\"trace_id\":\"trace-refused-done\",\"verdict\":\"block:blocked_eicar\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-refused-done\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-refused-done\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":7,\"trace_id\":\"trace-accept-alert\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-alert\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-alert\",\"island_state\":\"alert\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":7,\"trace_id\":\"trace-forged-surface\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-forged-surface\",\"decision\":\"shadow_accepted_execution_disabled\"}}").unwrap();
            writeln!(f39, "{{\"ts\":7,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-forged-surface\",\"island_state\":\"resting\"}}").unwrap();
        }
        for contra39 in ["trace-refused-done", "trace-accept-alert"] {
            let err39 = replay_chain_checked(&d34, contra39).err().unwrap();
            assert!(err39.starts_with("supervisor_journal_inconsistent_decision_surface"),
                "contradictory surface replayed as complete: {err39}");
            assert_eq!(replay_chain(&d34, contra39)[0]["event"],
                "chain.journal_unavailable");
        }
        let err39b = replay_chain_checked(&d34, "trace-forged-surface").err().unwrap();
        assert!(err39b.starts_with("supervisor_journal_invalid_surface")
            && !err39b.contains("resting"),
            "forged surface replayed/echoed: {err39b}");
        // Honest block-refused/alert, verdict-retry, unknown ok.
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A40 (cycle 518): verdict and decision must name the
        // same target identity (A29 binding enforced on replay).
        {
            use std::io::Write;
            let mut f40 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":8,\"trace_id\":\"trace-target-swap\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-target-swap\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"evil.bin\",\"target_size\":68,\"target_sha256\":\"bbb\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-target-swap\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":8,\"trace_id\":\"trace-target-missing\",\"verdict\":\"clear\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-target-missing\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-target-missing\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":8,\"trace_id\":\"trace-target-null\",\"verdict\":\"unknown:file_not_found\",\"target_name\":\"absent.bin\",\"target_size\":null,\"target_sha256\":null}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-target-null\",\"decision\":\"refused\",\"reason\":\"file_not_found\",\"named_neighbour\":\"guardian\",\"target_name\":\"absent.bin\",\"target_size\":null,\"target_sha256\":null}}").unwrap();
            writeln!(f40, "{{\"ts\":8,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-target-null\",\"part\":\"guardian\",\"seq\":42,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"file_not_found\",\"title\":\"الملف غير موجود\",\"cause\":\"الحارس لم يجد الملف المطلوب، فلا تنفيذ على شيء غير موجود.\",\"fix_button\":\"اختيار ملف آخر\"}}").unwrap();
        }
        for contra40 in ["trace-target-swap", "trace-target-missing"] {
            let err40 = replay_chain_checked(&d34, contra40).err().unwrap();
            assert!(err40.starts_with("supervisor_journal_inconsistent_target"),
                "target mismatch replayed as complete: {err40}");
            assert_eq!(replay_chain(&d34, contra40)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-target-null").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A41 (cycle 519): core events must replay in the
        // order the chain writes them (verdict -> decision
        // -> surface). Decision-before-verdict, surface-
        // before-decision and a trailing verdict after a
        // completed surface are not honest complete history.
        {
            use std::io::Write;
            let mut f41 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            // decision + surface before the (block) verdict
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-decision-first\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"bad.bin\",\"target_size\":68,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-decision-first\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":9,\"trace_id\":\"trace-decision-first\",\"verdict\":\"block:blocked_eicar\",\"target_name\":\"bad.bin\",\"target_size\":68,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            // surface before its decision
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":9,\"trace_id\":\"trace-surface-first\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-surface-first\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-surface-first\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            // trailing verdict after a completed surface
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":9,\"trace_id\":\"trace-trailing-verdict\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-trailing-verdict\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-trailing-verdict\",\"island_state\":\"done\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":9,\"trace_id\":\"trace-trailing-verdict\",\"verdict\":\"block:blocked_eicar\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            // honest complete trace with an auxiliary chain line
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":9,\"trace_id\":\"trace-ordered-aux\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-ordered-aux\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-ordered-aux\",\"part\":\"guardian\",\"seq\":43,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f41, "{{\"ts\":9,\"event\":\"chain.dispatch_counters\",\"trace_id\":\"trace-ordered-aux\"}}").unwrap();
        }
        for contra41 in ["trace-decision-first", "trace-surface-first",
                         "trace-trailing-verdict"] {
            let err41 = replay_chain_checked(&d34, contra41).err().unwrap();
            assert!(err41.starts_with("supervisor_journal_inconsistent_event_order"),
                "out-of-order trace replayed as complete: {err41}");
            assert_eq!(replay_chain(&d34, contra41)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A42 (cycle 520): every island surface the chain
        // journals carries a plausible seq (1..1e12), strictly
        // increasing within the trace (duplicate refusal
        // journals done then a newer alert). A missing, zero,
        // implausible, duplicate or backwards seq would let
        // island recovery present a stale/forged surface as
        // the latest word; it is not complete history.
        {
            use std::io::Write;
            let mut f42 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, seq) in [("trace-seq-missing", None),
                               ("trace-seq-zero", Some(0u64)),
                               ("trace-seq-huge", Some(1_000_000_000_000u64))] {
                writeln!(f42, "{{\"ts\":10,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":10,\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                writeln!(f42, "{{\"ts\":10,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                let seq_field = seq.map(|n| format!(",\"seq\":{n}")).unwrap_or_default();
                writeln!(f42, "{{\"ts\":10,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\"{seq_field},\"island_state\":\"done\"}}").unwrap();
            }
            // duplicate seq across the duplicate-refusal cycle
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":10,\"trace_id\":\"trace-seq-dup\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-seq-dup\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-seq-dup\",\"seq\":50,\"island_state\":\"done\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":10,\"trace_id\":\"trace-seq-dup\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-seq-dup\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-seq-dup\",\"seq\":50,\"island_state\":\"alert\"}}").unwrap();
            // backwards seq likewise
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":10,\"trace_id\":\"trace-seq-back\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-seq-back\",\"decision\":\"shadow_accepted_execution_disabled\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-seq-back\",\"seq\":60,\"island_state\":\"done\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":10,\"trace_id\":\"trace-seq-back\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-seq-back\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
            writeln!(f42, "{{\"ts\":10,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-seq-back\",\"seq\":59,\"island_state\":\"alert\"}}").unwrap();
        }
        for contra42 in ["trace-seq-missing", "trace-seq-zero",
                         "trace-seq-huge", "trace-seq-dup",
                         "trace-seq-back"] {
            let err42 = replay_chain_checked(&d34, contra42).err().unwrap();
            assert!(err42.starts_with("supervisor_journal_invalid_surface_seq"),
                "bad surface seq replayed as complete: {err42}");
            assert_eq!(replay_chain(&d34, contra42)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A43 (cycle 521): decision and reason must agree.
        // The chain records a shadow-accept only with reason
        // `clear_shadow_only`, and a refusal only with a
        // present, non-empty refusal reason. A shadow-accept
        // carrying a refusal reason (or none), or a refusal
        // carrying the clear reason (or none), is forged
        // history the supervisor must not present as complete.
        {
            use std::io::Write;
            let mut f43 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, decision, reason, state) in [
                ("trace-accept-refusal-reason", "clear",
                 "shadow_accepted_execution_disabled",
                 Some("blocked_eicar"), "done"),
                ("trace-accept-no-reason", "clear",
                 "shadow_accepted_execution_disabled",
                 None, "done"),
                ("trace-refused-clear-reason", "block:blocked_eicar",
                 "refused", Some("clear_shadow_only"), "alert"),
                ("trace-refused-no-reason", "block:blocked_eicar",
                 "refused", None, "alert"),
            ] {
                writeln!(f43, "{{\"ts\":11,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":11,\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                let reason_field = reason
                    .map(|r| format!(",\"reason\":\"{r}\""))
                    .unwrap_or_default();
                writeln!(f43, "{{\"ts\":11,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\"{reason_field},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                writeln!(f43, "{{\"ts\":11,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"seq\":70,\"island_state\":\"{state}\"}}").unwrap();
            }
        }
        for contra43 in ["trace-accept-refusal-reason",
                         "trace-accept-no-reason",
                         "trace-refused-clear-reason",
                         "trace-refused-no-reason"] {
            let err43 = replay_chain_checked(&d34, contra43).err().unwrap();
            assert!(err43.starts_with(
                "supervisor_journal_inconsistent_decision_reason"),
                "decision/reason mismatch replayed as complete: {err43}");
            assert_eq!(replay_chain(&d34, contra43)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-interrupted").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A44 (cycle 522): the island surface line carries
        // the hand decision and reason it shows; a surface
        // recording a different decision/reason than its
        // paired hand decision (or missing either) is forged
        // history island recovery must not present.
        {
            use std::io::Write;
            let mut f44 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, decision, reason, state,
                 surf_decision, surf_reason) in [
                ("trace-surface-executed", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done",
                 Some("executed"), Some("clear_shadow_only")),
                ("trace-surface-calm-reason", "block:eicar",
                 "refused", "blocked_eicar", "alert",
                 Some("refused"), Some("clear_shadow_only")),
                ("trace-surface-no-decision", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done",
                 None, Some("clear_shadow_only")),
                ("trace-surface-no-reason", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done",
                 Some("shadow_accepted_execution_disabled"), None),
            ] {
                writeln!(f44, "{{\"ts\":12,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":12,\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                writeln!(f44, "{{\"ts\":12,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                let sd = surf_decision.map(|v| format!(",\"decision\":\"{v}\"")).unwrap_or_default();
                let sr = surf_reason.map(|v| format!(",\"reason\":\"{v}\"")).unwrap_or_default();
                writeln!(f44, "{{\"ts\":12,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"seq\":80,\"island_state\":\"{state}\"{sd}{sr}}}").unwrap();
            }
        }
        for contra44 in ["trace-surface-executed",
                         "trace-surface-calm-reason",
                         "trace-surface-no-decision",
                         "trace-surface-no-reason"] {
            let err44 = replay_chain_checked(&d34, contra44).err().unwrap();
            assert!(err44.starts_with(
                "supervisor_journal_inconsistent_surface_decision")
                && !err44.contains("executed"),
                "surface/decision mismatch replayed/echoed: {err44}");
            assert_eq!(replay_chain(&d34, contra44)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A45 (cycle 523): the decision line names the
        // blocking neighbour — never anonymous. The chain
        // records a refusal only with named_neighbour one of
        // hand/supervisor/guardian, and a shadow-accept only
        // with named_neighbour null (nobody blocked it). An
        // anonymous/forged-neighbour refusal, or an accept
        // naming a blocker, is forged history.
        {
            use std::io::Write;
            let mut f45 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, decision, reason, state, named) in [
                ("trace-refused-anonymous", "block:eicar",
                 "refused", "blocked_eicar", "alert",
                 Some("null")),
                ("trace-refused-no-neighbour", "block:eicar",
                 "refused", "blocked_eicar", "alert", None),
                ("trace-refused-forged-neighbour", "block:eicar",
                 "refused", "blocked_eicar", "alert",
                 Some("\"nobody\"")),
                ("trace-accept-names-blocker", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done",
                 Some("\"guardian\"")),
            ] {
                writeln!(f45, "{{\"ts\":13,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":13,\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                let named_field = named
                    .map(|n| format!(",\"named_neighbour\":{n}"))
                    .unwrap_or_default();
                writeln!(f45, "{{\"ts\":13,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\"{named_field},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                writeln!(f45, "{{\"ts\":13,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"seq\":90,\"island_state\":\"{state}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\"}}").unwrap();
            }
        }
        for contra45 in ["trace-refused-anonymous",
                         "trace-refused-no-neighbour",
                         "trace-refused-forged-neighbour",
                         "trace-accept-names-blocker"] {
            let err45 = replay_chain_checked(&d34, contra45).err().unwrap();
            assert!(err45.starts_with(
                "supervisor_journal_inconsistent_named_neighbour")
                && !err45.contains("nobody"),
                "named-neighbour mismatch replayed/echoed: {err45}");
            assert_eq!(replay_chain(&d34, contra45)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A46 (cycle 524): the island surface line carries
        // the simple explanation it showed — part guardian
        // plus title/cause/fix_button exactly as explain()
        // derives from the paired reason. A surface with a
        // forged calm title over a refusal, a wrong part,
        // or any explanation field missing is forged
        // history island recovery must not present.
        {
            use std::io::Write;
            let mut f46 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, decision, reason, state, named,
                 part, title, cause, fix) in [
                ("trace-surface-calm-title", "block:eicar",
                 "refused", "blocked_eicar", "alert",
                 "\"guardian\"", Some("guardian"),
                 Some("الفحص سليم"),
                 Some("الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ."),
                 Some("عرض التفاصيل")),
                ("trace-surface-wrong-part", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done", "null",
                 Some("eye"), Some("الفحص سليم"),
                 Some("الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان."),
                 Some("فهمت")),
                ("trace-surface-no-title", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "done", "null",
                 Some("guardian"), None,
                 Some("الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان."),
                 Some("فهمت")),
                ("trace-surface-no-fix", "block:eicar",
                 "refused", "blocked_eicar", "alert",
                 "\"guardian\"", Some("guardian"),
                 Some("توقف التنفيذ"),
                 Some("الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ."),
                 None),
            ] {
                writeln!(f46, "{{\"ts\":14,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":14,\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                writeln!(f46, "{{\"ts\":14,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaa\"}}").unwrap();
                let p = part.map(|v| format!(",\"part\":\"{v}\"")).unwrap_or_default();
                let t = title.map(|v| format!(",\"title\":\"{v}\"")).unwrap_or_default();
                let c = cause.map(|v| format!(",\"cause\":\"{v}\"")).unwrap_or_default();
                let x = fix.map(|v| format!(",\"fix_button\":\"{v}\"")).unwrap_or_default();
                writeln!(f46, "{{\"ts\":14,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\"{p},\"seq\":95,\"island_state\":\"{state}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\"{t}{c}{x}}}").unwrap();
            }
        }
        for contra46 in ["trace-surface-calm-title",
                         "trace-surface-wrong-part",
                         "trace-surface-no-title",
                         "trace-surface-no-fix"] {
            let err46 = replay_chain_checked(&d34, contra46).err().unwrap();
            assert!(err46.starts_with(
                "supervisor_journal_inconsistent_surface_explanation"),
                "surface explanation mismatch replayed as complete: {err46}");
            assert_eq!(replay_chain(&d34, contra46)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A47 (cycle 525): target identity shape. A40 binds
        // verdict and decision to the same identity, but the
        // identity itself must be one the guardian can
        // record: size and sha256 both null (nothing read),
        // or a size within the read bound with a 64-hex
        // sha256. Matching nonsense on both lines is forged
        // identity, not complete history.
        {
            use std::io::Write;
            let mut f47 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, size, sha) in [
                ("trace-identity-short-sha", "5", "\"aaa\""),
                ("trace-identity-size-no-sha", "5", "null"),
                ("trace-identity-sha-no-size", "null",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                ("trace-identity-oversize", "33554433",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                ("trace-identity-negative-size", "-1",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
            ] {
                writeln!(f47, "{{\"ts\":15,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":15,\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f47, "{{\"ts\":15,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f47, "{{\"ts\":15,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":96,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            }
        }
        for contra47 in ["trace-identity-short-sha",
                         "trace-identity-size-no-sha",
                         "trace-identity-sha-no-size",
                         "trace-identity-oversize",
                         "trace-identity-negative-size"] {
            let err47 = replay_chain_checked(&d34, contra47).err().unwrap();
            assert!(err47.starts_with(
                "supervisor_journal_invalid_target_identity"),
                "invalid target identity replayed as complete: {err47}");
            assert_eq!(replay_chain(&d34, contra47)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A48 (cycle 526): refusal reason agreement. A43
        // only required a refusal reason to be present and
        // not the clear reason; the chain records a closed
        // set of reasons, each bound to the governing
        // verdict and the named neighbour (blocked_<r>
        // only over block:<r>, an unknown reason only over
        // unknown:<same>, hand_stopped only naming hand,
        // supervisor reasons only naming supervisor). A
        // forged or mismatched reason is not complete
        // history, and the forged value is never echoed.
        {
            use std::io::Write;
            let mut f48 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, reason, named, title, cause, fix) in [
                ("trace-reason-forged", "clear",
                 "executed_ok", "guardian",
                 "توقف التنفيذ", "سبب التوقف: executed_ok",
                 "عرض التفاصيل"),
                ("trace-reason-block-over-clear", "clear",
                 "blocked_eicar", "guardian",
                 "توقف التنفيذ",
                 "الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.",
                 "عرض التفاصيل"),
                ("trace-reason-unknown-mismatch",
                 "unknown:file_not_found",
                 "read_failed", "guardian",
                 "تعذرت قراءة الملف",
                 "الحارس لم يقدر على قراءة الملف كاملا، فلا حكم ناقص.",
                 "إعادة المحاولة"),
                ("trace-reason-neighbour-mismatch", "clear",
                 "hand_stopped", "guardian",
                 "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
                ("trace-reason-block-mismatch", "block:eicar",
                 "blocked_other", "guardian",
                 "توقف التنفيذ", "سبب التوقف: blocked_other",
                 "عرض التفاصيل"),
                ("trace-unknown-refused",
                 "unknown:file_not_found",
                 "file_not_found", "guardian",
                 "الملف غير موجود",
                 "الحارس لم يجد الملف المطلوب، فلا تنفيذ على شيء غير موجود.",
                 "اختيار ملف آخر"),
                ("trace-hand-stopped", "clear",
                 "hand_stopped", "hand",
                 "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
            ] {
                // Writer shape (A52): unknown verdicts carry
                // both-null identity, clear/block carry it.
                let (sz48, sha48) = if verdict.starts_with("unknown:") {
                    ("null", "null")
                } else {
                    ("5", "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")
                };
                writeln!(f48, "{{\"ts\":16,\"event\":\"chain.guardian_verdict\",\"verdict_ts\":16,\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"target_name\":\"clean.txt\",\"target_size\":{sz48},\"target_sha256\":{sha48}}}").unwrap();
                writeln!(f48, "{{\"ts\":16,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"{reason}\",\"named_neighbour\":\"{named}\",\"target_name\":\"clean.txt\",\"target_size\":{sz48},\"target_sha256\":{sha48}}}").unwrap();
                writeln!(f48, "{{\"ts\":16,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":97,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
        }
        for contra48 in ["trace-reason-forged",
                         "trace-reason-block-over-clear",
                         "trace-reason-unknown-mismatch",
                         "trace-reason-neighbour-mismatch",
                         "trace-reason-block-mismatch"] {
            let err48 = replay_chain_checked(&d34, contra48).err().unwrap();
            assert!(err48.starts_with(
                "supervisor_journal_inconsistent_reason_verdict")
                && !err48.contains("executed_ok"),
                "reason/verdict mismatch replayed/echoed: {err48}");
            assert_eq!(replay_chain(&d34, contra48)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-unknown-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-hand-stopped").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A49 (cycle 527): verdict freshness agreement.
        // The live chain refuses a stale/future verdict by
        // name before verdict use, so a shadow-accept (or a
        // block/unknown refusal) recorded over a verdict
        // whose verdict_ts is stale/future/missing relative
        // to the decision ts is history the chain never
        // produced; likewise stale_verdict/future_verdict
        // reasons over a fresh verdict. Precedence refusals
        // (hand_stopped) outrank freshness and stay honest.
        {
            use std::io::Write;
            let mut f49 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, vts, decision, reason, named,
                 state, title, cause, fix) in [
                ("trace-accept-stale-verdict", "clear",
                 Some(1000), "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "null", "done",
                 "الفحص سليم",
                 "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.",
                 "فهمت"),
                ("trace-accept-future-verdict", "clear",
                 Some(20000), "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "null", "done",
                 "الفحص سليم",
                 "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.",
                 "فهمت"),
                ("trace-accept-no-verdict-ts", "clear",
                 None, "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "null", "done",
                 "الفحص سليم",
                 "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.",
                 "فهمت"),
                ("trace-block-stale-verdict", "block:eicar",
                 Some(1000), "refused", "blocked_eicar",
                 "\"guardian\"", "alert", "توقف التنفيذ",
                 "الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.",
                 "عرض التفاصيل"),
                ("trace-stale-reason-fresh", "clear",
                 Some(10000), "refused", "stale_verdict",
                 "\"guardian\"", "alert", "حكم قديم",
                 "حكم الحارس قديم، فلا تصرف على معلومة قديمة.",
                 "فحص من جديد"),
                ("trace-future-reason-fresh", "clear",
                 Some(10000), "refused", "future_verdict",
                 "\"guardian\"", "alert", "حكم من المستقبل",
                 "توقيت حكم الحارس في المستقبل، فلا تصرف على معلومة لا يمكن أن تقدم.",
                 "فحص من جديد"),
                ("trace-stale-refused", "clear",
                 Some(1000), "refused", "stale_verdict",
                 "\"guardian\"", "alert", "حكم قديم",
                 "حكم الحارس قديم، فلا تصرف على معلومة قديمة.",
                 "فحص من جديد"),
                ("trace-future-refused", "clear",
                 Some(20000), "refused", "future_verdict",
                 "\"guardian\"", "alert", "حكم من المستقبل",
                 "توقيت حكم الحارس في المستقبل، فلا تصرف على معلومة لا يمكن أن تقدم.",
                 "فحص من جديد"),
                ("trace-hand-stopped-stale", "clear",
                 Some(1000), "refused", "hand_stopped",
                 "\"hand\"", "alert", "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
            ] {
                let v = vts.map(|n| format!(",\"verdict_ts\":{n}"))
                    .unwrap_or_default();
                writeln!(f49, "{{\"ts\":10000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\"{v},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f49, "{{\"ts\":10000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f49, "{{\"ts\":10000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":98,\"island_state\":\"{state}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
        }
        for contra49 in ["trace-accept-stale-verdict",
                         "trace-accept-future-verdict",
                         "trace-accept-no-verdict-ts",
                         "trace-block-stale-verdict",
                         "trace-stale-reason-fresh",
                         "trace-future-reason-fresh"] {
            let err49 = replay_chain_checked(&d34, contra49).err().unwrap();
            assert!(err49.starts_with(
                "supervisor_journal_inconsistent_verdict_freshness"),
                "verdict freshness mismatch replayed as complete: {err49}");
            assert_eq!(replay_chain(&d34, contra49)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-stale-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-future-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-hand-stopped-stale").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A50 (cycle 528): core event timestamp agreement.
        // The chain stamps governing verdict, hand decision
        // and island surface of one run with the same `now`;
        // spliced lines disagreeing on ts (or missing it)
        // are not complete history.
        {
            use std::io::Write;
            let mut f50 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, vts_line, dts, sts) in [
                ("trace-accept-surface-ts-mismatch",
                 Some(20000), Some(20000), Some(20001)),
                ("trace-accept-decision-ts-mismatch",
                 Some(20000), Some(20001), Some(20001)),
                ("trace-accept-verdict-ts-mismatch",
                 Some(19999), Some(20000), Some(20000)),
                ("trace-accept-no-surface-ts",
                 Some(20000), Some(20000), None),
                ("trace-accept-no-decision-ts",
                 Some(20000), None, Some(20000)),
                ("trace-accept-ts-agree",
                 Some(20000), Some(20000), Some(20000)),
            ] {
                let vt = vts_line.map(|n| format!(",\"ts\":{n}"))
                    .unwrap_or_default();
                let dt = dts.map(|n| format!(",\"ts\":{n}"))
                    .unwrap_or_default();
                let st = sts.map(|n| format!(",\"ts\":{n}"))
                    .unwrap_or_default();
                writeln!(f50, "{{\"event\":\"chain.guardian_verdict\"{vt},\"verdict_ts\":20000,\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f50, "{{\"event\":\"chain.hand_decision\"{dt},\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f50, "{{\"event\":\"chain.island_surface\"{st},\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":99,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            }
        }
        for contra50 in ["trace-accept-surface-ts-mismatch",
                         "trace-accept-decision-ts-mismatch",
                         "trace-accept-verdict-ts-mismatch",
                         "trace-accept-no-surface-ts",
                         "trace-accept-no-decision-ts"] {
            let err50 = replay_chain_checked(&d34, contra50).err().unwrap();
            assert!(err50.starts_with(
                "supervisor_journal_inconsistent_event_ts"),
                "core ts mismatch replayed as complete: {err50}");
            assert_eq!(replay_chain(&d34, contra50)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-ts-agree").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A51 (cycle 530): closed core event field schema.
        // The chain writes a fixed field set per core line;
        // a forged extra field (e.g. executed/approved true)
        // on verdict, decision or surface is not history
        // this chain produced.
        {
            use std::io::Write;
            let mut f51 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, vextra, dextra, sextra) in [
                ("trace-accept-verdict-extra-field",
                 ",\"approved\":true", "", ""),
                ("trace-accept-decision-extra-field",
                 "", ",\"executed\":true", ""),
                ("trace-accept-surface-extra-field",
                 "", "", ",\"executed\":true"),
                ("trace-accept-fields-agree", "", "", ""),
            ] {
                writeln!(f51, "{{\"ts\":30000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":30000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"{vextra}}}").unwrap();
                writeln!(f51, "{{\"ts\":30000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"{dextra}}}").unwrap();
                writeln!(f51, "{{\"ts\":30000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":100,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"{sextra}}}").unwrap();
            }
        }
        for contra51 in ["trace-accept-verdict-extra-field",
                         "trace-accept-decision-extra-field",
                         "trace-accept-surface-extra-field"] {
            let err51 = replay_chain_checked(&d34, contra51).err().unwrap();
            assert!(err51.starts_with(
                "supervisor_journal_invalid_event_fields"),
                "forged extra core field replayed as complete: {err51}");
            assert!(!err51.contains("executed")
                && !err51.contains("approved"),
                "forged field echoed: {err51}");
            assert_eq!(replay_chain(&d34, contra51)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-fields-agree").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A52 (cycle 531): verdict identity presence. The
        // guardian records size+sha256 only when it read
        // the whole file inside the bound (clear/block);
        // every unknown verdict carries both-null. A clear
        // accept or block refusal with both-null identity
        // covers no identifiable bytes, and an unknown
        // refusal carrying an identity claims bytes the
        // guardian never read — neither is complete
        // history.
        {
            use std::io::Write;
            let mut f52 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, size, sha, decision, reason,
                 named, state, title, cause, fix) in [
                ("trace-accept-null-identity", "clear",
                 "null", "null",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "null", "done",
                 "الفحص سليم",
                 "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.",
                 "فهمت"),
                ("trace-block-null-identity", "block:eicar",
                 "null", "null", "refused", "blocked_eicar",
                 "\"guardian\"", "alert", "توقف التنفيذ",
                 "الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.",
                 "عرض التفاصيل"),
                ("trace-unknown-forged-identity",
                 "unknown:file_not_found", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
                 "refused", "file_not_found", "\"guardian\"",
                 "alert", "الملف غير موجود",
                 "الحارس لم يجد الملف المطلوب، فلا تنفيذ على شيء غير موجود.",
                 "اختيار ملف آخر"),
                ("trace-unknown-null-identity",
                 "unknown:file_not_found", "null", "null",
                 "refused", "file_not_found", "\"guardian\"",
                 "alert", "الملف غير موجود",
                 "الحارس لم يجد الملف المطلوب، فلا تنفيذ على شيء غير موجود.",
                 "اختيار ملف آخر"),
            ] {
                writeln!(f52, "{{\"ts\":40000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":40000,\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f52, "{{\"ts\":40000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f52, "{{\"ts\":40000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":101,\"island_state\":\"{state}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
        }
        for contra52 in ["trace-accept-null-identity",
                         "trace-block-null-identity",
                         "trace-unknown-forged-identity"] {
            let err52 = replay_chain_checked(&d34, contra52).err().unwrap();
            assert!(err52.starts_with(
                "supervisor_journal_inconsistent_verdict_identity"),
                "verdict identity presence mismatch replayed as complete: {err52}");
            assert_eq!(replay_chain(&d34, contra52)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-unknown-null-identity").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A53 (cycle 532): closed verdict vocabulary. The
        // guardian records only `clear`, `block:eicar`, or
        // `unknown:<closed reason>`; A38 checked only the
        // prefix and A48 binds the refusal reason, so a
        // forged block reason with a matching forged
        // refusal, or a forged unknown verdict under a
        // precedence refusal, replayed as complete history
        // the guardian never produced.
        {
            use std::io::Write;
            let mut f53 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, size, sha, reason, named,
                 title, cause, fix) in [
                ("trace-block-forged-vocab", "block:executed_ok",
                 "5", "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
                 "blocked_executed_ok", "\"guardian\"",
                 "توقف التنفيذ", "سبب التوقف: blocked_executed_ok",
                 "عرض التفاصيل"),
                ("trace-unknown-forged-vocab",
                 "unknown:approved_by_admin", "null", "null",
                 "hand_stopped", "\"hand\"",
                 "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
                ("trace-block-empty-vocab", "block:",
                 "5", "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
                 "hand_stopped", "\"hand\"",
                 "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
                ("trace-unknown-metadata-vocab",
                 "unknown:metadata_failed:InvalidData",
                 "null", "null",
                 "metadata_failed:InvalidData", "\"guardian\"",
                 "تعذر فحص الملف",
                 "الحارس لم يقدر على معرفة حالة الملف، فلا حكم بلا فحص.",
                 "إعادة المحاولة"),
            ] {
                writeln!(f53, "{{\"ts\":50000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":50000,\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f53, "{{\"ts\":50000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f53, "{{\"ts\":50000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":102,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
        }
        for contra53 in ["trace-block-forged-vocab",
                         "trace-unknown-forged-vocab",
                         "trace-block-empty-vocab"] {
            let err53 = replay_chain_checked(&d34, contra53).err().unwrap();
            assert!(err53.starts_with(
                "supervisor_journal_invalid_verdict_vocabulary"),
                "forged verdict vocabulary replayed as complete: {err53}");
            assert!(!err53.contains("executed_ok")
                && !err53.contains("approved_by_admin"),
                "forged verdict echoed: {err53}");
            assert_eq!(replay_chain(&d34, contra53)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-unknown-metadata-vocab").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-ordered-aux").unwrap().len(), 4);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A54 (cycle 533): trace identity agreement. The
        // live chain refuses an unjoinable trace id by
        // name before verdict use (A28), outranked only
        // by hand_stopped and supervisor_silent, so a
        // shadow-accept or verdict-driven refusal under
        // an unjoinable trace is history the chain never
        // produced.
        {
            use std::io::Write;
            let mut f54 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, decision, reason, named,
                 state, title, cause, fix) in [
                ("bad trace accept", "clear",
                 "shadow_accepted_execution_disabled",
                 "clear_shadow_only", "null", "done",
                 "الفحص سليم",
                 "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.",
                 "فهمت"),
                ("bad|trace-block", "block:eicar", "refused",
                 "blocked_eicar", "\"guardian\"", "alert",
                 "توقف التنفيذ",
                 "الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.",
                 "عرض التفاصيل"),
                ("bad trace invalid", "clear", "refused",
                 "invalid_trace_id", "\"supervisor\"", "alert",
                 "معرف تتبع غير صالح",
                 "معرف التتبع لا يمكن ربطه بالسجل، فلا قبول بلا هوية قابلة للتحقق.",
                 "إعادة المحاولة"),
                ("bad trace stopped", "clear", "refused",
                 "hand_stopped", "\"hand\"", "alert",
                 "اليد متوقفة",
                 "اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.",
                 "إعادة المحاولة"),
            ] {
                writeln!(f54, "{{\"ts\":60000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":60000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f54, "{{\"ts\":60000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f54, "{{\"ts\":60000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":103,\"island_state\":\"{state}\",\"decision\":\"{decision}\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
        }
        for contra54 in ["bad trace accept", "bad|trace-block"] {
            let err54 = replay_chain_checked(&d34, contra54).err().unwrap();
            assert!(err54.starts_with(
                "supervisor_journal_inconsistent_trace_identity"),
                "unjoinable trace decision replayed as complete: {err54}");
            assert_eq!(replay_chain(&d34, contra54)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "bad trace invalid").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "bad trace stopped").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A55 (cycle 534): journal-corrupt verdict agreement.
        // The live chain flips only a would-be shadow-accept
        // (clear verdict) to supervisor_journal_corrupt (A31);
        // block/unknown keep their verdict reasons. A corrupt
        // refusal recorded over a block/unknown verdict masks
        // the guardian's actual verdict in complete history.
        {
            use std::io::Write;
            let mut f55 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, size, sha) in [
                ("trace-corrupt-over-block", "block:eicar", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                ("trace-corrupt-over-unknown",
                 "unknown:file_not_found", "null", "null"),
                ("trace-corrupt-over-clear", "clear", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
            ] {
                writeln!(f55, "{{\"ts\":70000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":70000,\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f55, "{{\"ts\":70000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"supervisor_journal_corrupt\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f55, "{{\"ts\":70000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":104,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"supervisor_journal_corrupt\",\"title\":\"سجل المشرف تالف\",\"cause\":\"سجل المشرف فيه سطر تالف، فلا قبول بلا سجل يمكن التحقق منه.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            }
        }
        for contra55 in ["trace-corrupt-over-block",
                         "trace-corrupt-over-unknown"] {
            let err55 = replay_chain_checked(&d34, contra55).err().unwrap();
            assert!(err55.starts_with(
                "supervisor_journal_inconsistent_corrupt_verdict"),
                "corrupt refusal over non-clear verdict replayed as complete: {err55}");
            assert_eq!(replay_chain(&d34, contra55)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-corrupt-over-clear").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);


        // A56 (cycle 535): invalid-trace verdict agreement.
        // The live chain records invalid_trace_id only under
        // an unjoinable trace id (A28); under a joinable id
        // that refusal masks the governing verdict (clear
        // would shadow-accept, block would refuse blocked).
        {
            use std::io::Write;
            let mut f56 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict, size, sha) in [
                ("trace-invalid-over-clear", "clear", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                ("trace-invalid-over-block", "block:eicar", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
                ("trace bad id", "clear", "5",
                 "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
            ] {
                writeln!(f56, "{{\"ts\":71000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":71000,\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f56, "{{\"ts\":71000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":{size},\"target_sha256\":{sha}}}").unwrap();
                writeln!(f56, "{{\"ts\":71000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":105,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"title\":\"معرف تتبع غير صالح\",\"cause\":\"معرف التتبع لا يمكن ربطه بالسجل، فلا قبول بلا هوية قابلة للتحقق.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            }
        }
        for contra56 in ["trace-invalid-over-clear",
                         "trace-invalid-over-block"] {
            let err56 = replay_chain_checked(&d34, contra56).err().unwrap();
            assert!(err56.starts_with(
                "supervisor_journal_inconsistent_invalid_trace"),
                "invalid-trace refusal under joinable trace replayed as complete: {err56}");
            assert_eq!(replay_chain(&d34, contra56)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace bad id").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A57 (cycle 536): duplicate-trace prior-decision
        // agreement. The live chain records duplicate_trace_id
        // only when a hand decision already exists under that
        // trace id (A28); as the first recorded decision it
        // masks the governing verdict (clear would
        // shadow-accept, block would refuse blocked).
        {
            use std::io::Write;
            let mut f57 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (tid, verdict) in [
                ("trace-duplicate-first-clear", "clear"),
                ("trace-duplicate-first-block", "block:eicar"),
            ] {
                writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"{verdict}\",\"verdict_ts\":72000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":106,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"title\":\"معرف تتبع مكرر\",\"cause\":\"معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            }
            // Honest accept-then-duplicate under one trace.
            let tid = "trace-accept-then-duplicate";
            writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":72000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f57, "{{\"ts\":72000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":106,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f57, "{{\"ts\":72001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":72001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f57, "{{\"ts\":72001,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f57, "{{\"ts\":72001,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":107,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"title\":\"معرف تتبع مكرر\",\"cause\":\"معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
        }
        for contra57 in ["trace-duplicate-first-clear",
                         "trace-duplicate-first-block"] {
            let err57 = replay_chain_checked(&d34, contra57).err().unwrap();
            assert!(err57.starts_with(
                "supervisor_journal_inconsistent_duplicate_trace"),
                "duplicate refusal with no prior decision replayed as complete: {err57}");
            assert_eq!(replay_chain(&d34, contra57)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-block-refused").unwrap().len(), 3);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A58 (cycle 537): later precedence decisions. Live
        // precedence (hand_stopped > supervisor_silent >
        // invalid_trace_id > duplicate_trace_id) means a
        // reused trace can honestly record a later precedence
        // refusal; replay must not call it contradictory.
        {
            use std::io::Write;
            let mut f58 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-stopped\",\"verdict\":\"clear\",\"verdict_ts\":73000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-stopped\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-stopped\",\"part\":\"guardian\",\"seq\":108,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-stopped\",\"verdict\":\"clear\",\"verdict_ts\":73001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-stopped\",\"decision\":\"refused\",\"reason\":\"hand_stopped\",\"named_neighbour\":\"hand\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-stopped\",\"part\":\"guardian\",\"seq\":109,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"hand_stopped\",\"title\":\"اليد متوقفة\",\"cause\":\"اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-silent\",\"verdict\":\"clear\",\"verdict_ts\":73000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-silent\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-silent\",\"part\":\"guardian\",\"seq\":108,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-silent\",\"verdict\":\"clear\",\"verdict_ts\":73001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-silent\",\"decision\":\"refused\",\"reason\":\"supervisor_silent\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-silent\",\"part\":\"guardian\",\"seq\":109,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"supervisor_silent\",\"title\":\"المشرف صامت\",\"cause\":\"المشرف لا يرد، فتوقفت اليد حتى يعود.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace bad again\",\"verdict\":\"clear\",\"verdict_ts\":73000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace bad again\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace bad again\",\"part\":\"guardian\",\"seq\":108,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"title\":\"معرف تتبع غير صالح\",\"cause\":\"معرف التتبع لا يمكن ربطه بالسجل، فلا قبول بلا هوية قابلة للتحقق.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace bad again\",\"verdict\":\"clear\",\"verdict_ts\":73001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace bad again\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace bad again\",\"part\":\"guardian\",\"seq\":109,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"invalid_trace_id\",\"title\":\"معرف تتبع غير صالح\",\"cause\":\"معرف التتبع لا يمكن ربطه بالسجل، فلا قبول بلا هوية قابلة للتحقق.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-blocked\",\"verdict\":\"clear\",\"verdict_ts\":73000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-blocked\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-blocked\",\"part\":\"guardian\",\"seq\":108,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-accept-then-blocked\",\"verdict\":\"block:eicar\",\"verdict_ts\":73001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-accept-then-blocked\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\",\"named_neighbour\":\"guardian\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f58, "{{\"ts\":73001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-accept-then-blocked\",\"part\":\"guardian\",\"seq\":109,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"blocked_eicar\",\"title\":\"توقف التنفيذ\",\"cause\":\"الحارس وجد بصمة ملف خطير معروف، فرفضت اليد التنفيذ.\",\"fix_button\":\"عرض التفاصيل\"}}").unwrap();
        }
        for honest58 in ["trace-accept-then-stopped",
                         "trace-accept-then-silent",
                         "trace bad again"] {
            assert_eq!(replay_chain_checked(&d34, honest58).unwrap().len(), 6,
                "honest later precedence cycle refused: {honest58}");
        }
        let err58 = replay_chain_checked(&d34, "trace-accept-then-blocked").err().unwrap();
        assert!(err58.starts_with("supervisor_journal_duplicate_event"),
            "later verdict-driven decision replayed as complete: {err58}");
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A59 (cycle 538): later-cycle target identity.
        // A40 binds only the first decision to its governing
        // verdict; a later duplicate/precedence cycle whose
        // decision carries a swapped target name/sha is
        // history the chain never produced.
        {
            use std::io::Write;
            let mut f59 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-later-target-name-swap\",\"verdict\":\"clear\",\"verdict_ts\":74000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-later-target-name-swap\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-later-target-name-swap\",\"part\":\"guardian\",\"seq\":110,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-later-target-name-swap\",\"verdict\":\"clear\",\"verdict_ts\":74001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-later-target-name-swap\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"other.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-later-target-name-swap\",\"part\":\"guardian\",\"seq\":111,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"title\":\"معرف تتبع مكرر\",\"cause\":\"معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-later-target-sha-swap\",\"verdict\":\"clear\",\"verdict_ts\":74000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-later-target-sha-swap\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74000,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-later-target-sha-swap\",\"part\":\"guardian\",\"seq\":110,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"trace-later-target-sha-swap\",\"verdict\":\"clear\",\"verdict_ts\":74001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.hand_decision\",\"trace_id\":\"trace-later-target-sha-swap\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}}").unwrap();
            writeln!(f59, "{{\"ts\":74001,\"event\":\"chain.island_surface\",\"trace_id\":\"trace-later-target-sha-swap\",\"part\":\"guardian\",\"seq\":111,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"title\":\"معرف تتبع مكرر\",\"cause\":\"معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
        }
        for forged59 in ["trace-later-target-name-swap",
                         "trace-later-target-sha-swap"] {
            let err59 = replay_chain_checked(&d34, forged59).err().unwrap();
            assert!(err59.starts_with("supervisor_journal_inconsistent_target"),
                "later-cycle swapped target replayed as complete: {forged59} {err59}");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A60 (cycle 539): every verdict identity shape.
        // A47 checks only the first governing verdict; a
        // later cycle (or superseded verdict) carrying
        // matching nonsense identity on verdict+decision
        // is history the guardian never produced.
        {
            use std::io::Write;
            let mut f60 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (trace, first_sha, later_sha) in [
                ("trace-later-identity-shape", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abc"),
                ("trace-superseded-identity-shape", "abc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ] {
                writeln!(f60, "{{\"ts\":75000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{trace}\",\"verdict\":\"clear\",\"verdict_ts\":75000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"{first_sha}\"}}").unwrap();
                if trace == "trace-superseded-identity-shape" {
                    writeln!(f60, "{{\"ts\":75000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{trace}\",\"verdict\":\"clear\",\"verdict_ts\":75000,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"{later_sha}\"}}").unwrap();
                }
                let dec_sha = if trace == "trace-superseded-identity-shape" { later_sha } else { first_sha };
                writeln!(f60, "{{\"ts\":75000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{trace}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"{dec_sha}\"}}").unwrap();
                writeln!(f60, "{{\"ts\":75000,\"event\":\"chain.island_surface\",\"trace_id\":\"{trace}\",\"part\":\"guardian\",\"seq\":120,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
                if trace == "trace-later-identity-shape" {
                    writeln!(f60, "{{\"ts\":75001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{trace}\",\"verdict\":\"clear\",\"verdict_ts\":75001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"{later_sha}\"}}").unwrap();
                    writeln!(f60, "{{\"ts\":75001,\"event\":\"chain.hand_decision\",\"trace_id\":\"{trace}\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"named_neighbour\":\"supervisor\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"{later_sha}\"}}").unwrap();
                    writeln!(f60, "{{\"ts\":75001,\"event\":\"chain.island_surface\",\"trace_id\":\"{trace}\",\"part\":\"guardian\",\"seq\":121,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"duplicate_trace_id\",\"title\":\"معرف تتبع مكرر\",\"cause\":\"معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
                }
            }
        }
        for forged60 in ["trace-later-identity-shape",
                         "trace-superseded-identity-shape"] {
            let err60 = replay_chain_checked(&d34, forged60).err().unwrap();
            assert!(err60.starts_with("supervisor_journal_invalid_target_identity"),
                "nonsense verdict identity shape replayed as complete: {forged60} {err60}");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A61 (cycle 540): target name shape. The writer
        // records only the target's file_name (A29), never
        // a path; a path-bearing target_name matching on
        // verdict+decision is history the chain never
        // produced, however consistent the identity is.
        {
            use std::io::Write;
            let mut f61 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            for (trace, name) in [
                ("trace-target-name-path", "sub/clean.txt"),
                ("trace-target-name-parent", "../clean.txt"),
                ("trace-target-name-backslash", "..\\\\clean.txt"),
            ] {
                writeln!(f61, "{{\"ts\":76000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{trace}\",\"verdict\":\"clear\",\"verdict_ts\":76000,\"target_name\":\"{name}\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f61, "{{\"ts\":76000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{trace}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"{name}\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f61, "{{\"ts\":76000,\"event\":\"chain.island_surface\",\"trace_id\":\"{trace}\",\"part\":\"guardian\",\"seq\":130,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
            }
        }
        for forged61 in ["trace-target-name-path",
                         "trace-target-name-parent",
                         "trace-target-name-backslash"] {
            let err61 = replay_chain_checked(&d34, forged61).err().unwrap();
            assert!(err61.starts_with("supervisor_journal_invalid_target_name"),
                "path-bearing target name replayed as complete: {forged61} {err61}");
            assert_eq!(replay_chain(&d34, forged61)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A62 (cycle 541): core event ts order. A50 binds
        // ts inside each cycle, but a later cycle stamped
        // before the first, or a superseded verdict
        // stamped after its governing verdict, is time
        // running backwards in the journal — history the
        // sequential chain never produced.
        {
            use std::io::Write;
            let mut f62 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            // Later duplicate cycle stamped earlier.
            let tid = "trace-later-cycle-ts-backwards";
            for (ts, dec, reason, named, state, seq, title, cause, fix) in [
                (77001, "shadow_accepted_execution_disabled", "clear_shadow_only", "null", "done", 140, "الفحص سليم", "الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.", "فهمت"),
                (77000, "refused", "duplicate_trace_id", "\"supervisor\"", "alert", 141, "معرف تتبع مكرر", "معرف التتبع مستعمل من قبل، فلا قبول ثانٍ لا يمكن تمييزه في السجل.", "إعادة المحاولة"),
            ] {
                writeln!(f62, "{{\"ts\":{ts},\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":{ts},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f62, "{{\"ts\":{ts},\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"{dec}\",\"reason\":\"{reason}\",\"named_neighbour\":{named},\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
                writeln!(f62, "{{\"ts\":{ts},\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":{seq},\"island_state\":\"{state}\",\"decision\":\"{dec}\",\"reason\":\"{reason}\",\"title\":\"{title}\",\"cause\":\"{cause}\",\"fix_button\":\"{fix}\"}}").unwrap();
            }
            // Superseded verdict stamped after governing.
            let tid = "trace-superseded-ts-backwards";
            writeln!(f62, "{{\"ts\":77002,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":77002,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f62, "{{\"ts\":77001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":77001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f62, "{{\"ts\":77001,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f62, "{{\"ts\":77001,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":142,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
        }
        for forged62 in ["trace-later-cycle-ts-backwards",
                         "trace-superseded-ts-backwards"] {
            let err62 = replay_chain_checked(&d34, forged62).err().unwrap();
            assert!(err62.starts_with("supervisor_journal_inconsistent_event_ts_order"),
                "backwards core ts replayed as complete: {forged62} {err62}");
            assert_eq!(replay_chain(&d34, forged62)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

        // A63 (cycle 542): verdict_ts shape and order on
        // every verdict line. The writer always stamps a
        // numeric verdict_ts (A29 shape); A49 binds only
        // the governing verdict and skips precedence
        // refusals, so a missing verdict_ts under
        // hand_stopped, or a superseded verdict_ts running
        // backwards into its governing verdict, replayed
        // as complete history the chain never produced.
        {
            use std::io::Write;
            let mut f63 = fs::OpenOptions::new()
                .append(true).open(d34.join("hand.log.jsonl")).unwrap();
            // Missing verdict_ts under a precedence refusal.
            let tid = "trace-verdict-ts-missing-precedence";
            writeln!(f63, "{{\"ts\":78000,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f63, "{{\"ts\":78000,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"refused\",\"reason\":\"hand_stopped\",\"named_neighbour\":\"hand\",\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f63, "{{\"ts\":78000,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":150,\"island_state\":\"alert\",\"decision\":\"refused\",\"reason\":\"hand_stopped\",\"title\":\"اليد متوقفة\",\"cause\":\"اليد متوقفة بقرار الإيقاف، فلا قبول حتى تعود.\",\"fix_button\":\"إعادة المحاولة\"}}").unwrap();
            // Superseded verdict_ts after governing verdict_ts.
            let tid = "trace-verdict-ts-backwards";
            writeln!(f63, "{{\"ts\":78001,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":78001,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f63, "{{\"ts\":78002,\"event\":\"chain.guardian_verdict\",\"trace_id\":\"{tid}\",\"verdict\":\"clear\",\"verdict_ts\":77990,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f63, "{{\"ts\":78002,\"event\":\"chain.hand_decision\",\"trace_id\":\"{tid}\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"named_neighbour\":null,\"target_name\":\"clean.txt\",\"target_size\":5,\"target_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}").unwrap();
            writeln!(f63, "{{\"ts\":78002,\"event\":\"chain.island_surface\",\"trace_id\":\"{tid}\",\"part\":\"guardian\",\"seq\":151,\"island_state\":\"done\",\"decision\":\"shadow_accepted_execution_disabled\",\"reason\":\"clear_shadow_only\",\"title\":\"الفحص سليم\",\"cause\":\"الحارس لم يجد خطرا، والتنفيذ معطل حاليا بقرار الأمان.\",\"fix_button\":\"فهمت\"}}").unwrap();
        }
        for forged63 in ["trace-verdict-ts-missing-precedence",
                         "trace-verdict-ts-backwards"] {
            let err63 = replay_chain_checked(&d34, forged63).err().unwrap();
            assert!(err63.starts_with("supervisor_journal_inconsistent_verdict_ts"),
                "missing/backwards verdict_ts replayed as complete: {forged63} {err63}");
            assert_eq!(replay_chain(&d34, forged63)[0]["event"],
                "chain.journal_unavailable");
        }
        assert_eq!(replay_chain_checked(&d34, "trace-accept-then-duplicate").unwrap().len(), 6);
        assert_eq!(replay_chain_checked(&d34, "trace-never-happened").unwrap().len(), 0);

    }
}
