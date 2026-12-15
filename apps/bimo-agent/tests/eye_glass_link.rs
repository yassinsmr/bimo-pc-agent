//! eye->summary-gate (cycle 425, relabelled 434): fresh eye summary consumed by the
//! island gate; stale/silent/future/replayed refused by name (cut
//! test). State consumption only — glass rendering unproven (128).
mod eye_glass {
    use bimo_eye::EyeEvent;
    #[test]
    // proves: eye->summary-gate
    fn eye_summary_fresh_consumed_stale_named() {
        let ev = vec![EyeEvent::Heartbeat, EyeEvent::Warning { message: "x".into() }];
        let s = bimo_eye::summarize(&ev, 1, 1, 1_000);
        assert_eq!((s.events_total, s.warnings, s.last_event_type.as_str()), (2, 1, "eye.warning"));
        let mut gate = bimo_island::SummaryGate::new();
        let geo = gate.accept(&s, 1_030).unwrap();
        assert_eq!((geo.width, geo.height), (320.0, 72.0)); // Alert geometry
        assert_eq!(gate.accept(&s, 1_031).err(), Some("eye_summary_replayed"));
        let stale = bimo_eye::summarize(&ev, 1, 2, 1_000);
        assert_eq!(gate.accept(&stale, 1_121).err(), Some("eye_summary_stale"));
        let silent = bimo_eye::summarize(&[], 1, 0, 1_121);
        assert_eq!(gate.accept(&silent, 1_121).err(), Some("eye_summary_silent"));
        let future = bimo_eye::summarize(&ev, 1, 3, 2_000);
        assert_eq!(gate.accept(&future, 1_121).err(), Some("eye_summary_from_future"));
        let calm = bimo_eye::summarize(&[EyeEvent::Heartbeat], 1, 4, 1_121);
        let geo = gate.accept(&calm, 1_121).unwrap();
        assert_eq!((geo.width, geo.height), (120.0, 36.0)); // Resting
    }

    #[test]
    fn eye_summary_window_boundary_and_refusal_surface() {
        // Window: old warning falls out -> Resting again.
        let mut ev = vec![EyeEvent::Warning { message: "x".into() }];
        ev.extend((0..100).map(|_| EyeEvent::Heartbeat));
        let s = bimo_eye::summarize(&ev, 1, 1, 1_000);
        assert_eq!(s.warnings, 0);
        assert!(!s.last_event_type.contains('/')); // closed vocab, no paths
        // Boundary: exactly 120s accepted, 121 refused.
        let mut gate = bimo_island::SummaryGate::new();
        assert!(gate.accept(&s, 1_120).is_ok());
        let s2 = bimo_eye::summarize(&ev, 1, 2, 1_000);
        assert_eq!(gate.accept(&s2, 1_121).err(), Some("eye_summary_stale"));
        // Same-epoch seq reset: refused named; refusal shows Alert,
        // not Resting. (A real reboot carries a greater boot_epoch.)
        let s3 = bimo_eye::summarize(&ev, 1, 1, 1_121);
        let err = gate.accept(&s3, 1_121).err().unwrap();
        let (geo, name) = gate.refusal_surface(err);
        assert_eq!((geo.width, name), (320.0, "eye_summary_replayed"));
    }

    #[test]
    fn eye_summary_boot_epoch_and_refusal_counters() {
        let ev = vec![EyeEvent::Heartbeat];
        let mut gate = bimo_island::SummaryGate::new();
        // Restart accepted: epoch 1 seq 50, then epoch 2 seq 1.
        assert!(gate.accept(&bimo_eye::summarize(&ev, 1, 50, 1_000), 1_000).is_ok());
        assert!(gate.accept(&bimo_eye::summarize(&ev, 2, 1, 1_010), 1_010).is_ok());
        // Stale epoch refused by name even with huge seq.
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 1, 999, 1_020), 1_020).err(),
            Some("eye_summary_stale_epoch"));
        // Epoch zero refused; same-epoch replay still refused.
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 0, 5, 1_020), 1_020).err(),
            Some("eye_summary_epoch_unknown"));
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 2, 1, 1_020), 1_020).err(),
            Some("eye_summary_replayed"));
        // Bad new epoch does not lock: stale epoch-3 refused, then a
        // fresh epoch-3 seq 1 is still accepted.
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 3, 1, 1_000), 1_121).err(),
            Some("eye_summary_stale"));
        assert!(gate.accept(&bimo_eye::summarize(&ev, 3, 1, 1_121), 1_121).is_ok());
        // Remaining refusals once each.
        assert_eq!(gate.accept(&bimo_eye::summarize(&[], 3, 0, 1_121), 1_121).err(),
            Some("eye_summary_silent"));
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 3, 2, 2_000), 1_121).err(),
            Some("eye_summary_from_future"));
        // Counters exactly once per refusal; display never counts.
        let before = gate.refusal_counters();
        let _ = gate.refusal_surface("eye_summary_stale");
        assert_eq!(gate.refusal_counters(), before);
        assert_eq!(before, bimo_island::SummaryRefusalCounters {
            silent: 1, from_future: 1, stale: 1, replayed: 1,
            epoch_unknown: 1, stale_epoch: 1 });
    }

    #[test]
    fn eye_producer_production_path_and_restart() {
        // Cycle 432: the production caller path — bus events ->
        // EyeProducer summary -> SummaryGate, as wired in main.rs.
        use bimo_core::{Event, EyeProducer};
        let mut eye = EyeProducer::new(1);
        let mut gate = bimo_island::SummaryGate::new();
        let s = eye.observe(&Event::Alert { text: "x".into() }, 1_000);
        assert_eq!(gate.accept(&s, 1_000).unwrap().width, 320.0);
        // Same summary again: replayed, named.
        assert_eq!(gate.accept(&s, 1_000).err(), Some("eye_summary_replayed"));
        // Restart with minted greater epoch: seq reset accepted.
        let mut eye2 = EyeProducer::new(2);
        let s2 = eye2.observe(&Event::FileChanged { path: "p".into() }, 1_010);
        assert_eq!(s2.seq, 1);
        assert!(gate.accept(&s2, 1_010).is_ok());
        // Mint failure epoch 0: refused named, never silent calm.
        let mut eye0 = EyeProducer::new(0);
        let s0 = eye0.observe(&Event::FileChanged { path: "p".into() }, 1_020);
        assert_eq!(gate.accept(&s0, 1_020).err(), Some("eye_summary_epoch_unknown"));
    }

    #[test]
    fn eye_summary_epoch_poisoning_and_gate_restart_window() {
        // Council 274: poisoning is named behaviour, not hidden.
        let ev = vec![EyeEvent::Heartbeat];
        let mut gate = bimo_island::SummaryGate::new();
        assert!(gate.accept(&bimo_eye::summarize(&ev, u64::MAX, 1, 1_000), 1_000).is_ok());
        assert_eq!(gate.accept(&bimo_eye::summarize(&ev, 2, 1, 1_010), 1_010).err(),
            Some("eye_summary_stale_epoch"));
        // Recovery is a new gate/session (no in-band reset); the
        // same restart reopens replay of an old summary — declared
        // volatility window until arrival persistence/rollover.
        let mut gate2 = bimo_island::SummaryGate::new();
        assert!(gate2.accept(&bimo_eye::summarize(&ev, 2, 1, 1_010), 1_010).is_ok());
    }
}
