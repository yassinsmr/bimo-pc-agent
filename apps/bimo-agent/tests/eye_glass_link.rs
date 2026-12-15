//! eye->glass-island (cycle 425): fresh eye summary consumed by the
//! island gate; stale/silent/future/replayed refused by name (cut
//! test). State consumption only — glass rendering unproven (128).
mod eye_glass {
    use bimo_eye::EyeEvent;
    #[test]
    // proves: eye->glass-island
    fn eye_summary_fresh_consumed_stale_named() {
        let ev = vec![EyeEvent::Heartbeat, EyeEvent::Warning { message: "x".into() }];
        let s = bimo_eye::summarize(&ev, 1, 1_000);
        assert_eq!((s.events_total, s.warnings, s.last_event_type.as_str()), (2, 1, "eye.warning"));
        let mut gate = bimo_island::SummaryGate::new();
        let geo = gate.accept(&s, 1_030).unwrap();
        assert_eq!((geo.width, geo.height), (320.0, 72.0)); // Alert geometry
        assert_eq!(gate.accept(&s, 1_031).err(), Some("eye_summary_replayed"));
        let stale = bimo_eye::summarize(&ev, 2, 1_000);
        assert_eq!(gate.accept(&stale, 1_121).err(), Some("eye_summary_stale"));
        let silent = bimo_eye::summarize(&[], 0, 1_121);
        assert_eq!(gate.accept(&silent, 1_121).err(), Some("eye_summary_silent"));
        let future = bimo_eye::summarize(&ev, 3, 2_000);
        assert_eq!(gate.accept(&future, 1_121).err(), Some("eye_summary_from_future"));
        let calm = bimo_eye::summarize(&[EyeEvent::Heartbeat], 4, 1_121);
        let geo = gate.accept(&calm, 1_121).unwrap();
        assert_eq!((geo.width, geo.height), (120.0, 36.0)); // Resting
    }
}
