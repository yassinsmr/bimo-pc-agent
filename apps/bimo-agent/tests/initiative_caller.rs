//! Cycle 442: initiative -> supervisor production caller.
//! Source scan pins the shadow tick + receipt journal + settled
//! persistence in the agent binary; behaviour proves records parse
//! strict, a due task mints a shadow receipt (never permission),
//! restart dedup holds via settled watermarks, and misfire
//! receipts stay truthful. Shadow only — nothing presented or
//! executed, wake never acted on.
mod initiative_caller {
use bimo_core::initiative::{
    decision_name, parse_settled, parse_task_records, ShadowCore, ShadowDecision,
};

#[test]
// proves: initiative->supervisor
fn initiative_caller_production_wiring_and_shadow_receipts() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    assert!(main_rs.contains("initiative-tasks.txt"));
    assert!(main_rs.contains("initiative.receipt"));
    assert!(main_rs.contains("initiative-shadow-settled.txt"));
    assert!(main_rs.contains("initiative-shadow.log.jsonl"));
    assert!(main_rs.contains("shadow_only"));
    // Shadow law: the caller must not present or execute receipts.
    assert!(!main_rs.contains("initiative_present"));

    let tasks = parse_task_records(
        "rent-check|1000|3600|skip|normal|0|50|0\nold-ask|1000|3600|ask|urgent|0|90|0\n",
    )
    .unwrap();
    let mut core = ShadowCore::new(30);
    // On time: one would_surface receipt, debt measured, no permit.
    let r = core.tick(&tasks[..1], 1_000);
    assert_eq!(r.len(), 1);
    assert_eq!(decision_name(r[0].decision), "would_surface");
    assert_eq!(core.attention_debt(), 1);
    // Same tick again: duplicate prevented.
    assert!(core.tick(&tasks[..1], 1_000).is_empty());
    // Restart: settled watermark restored from persisted form.
    let persisted = core
        .scheduler
        .settled_snapshot()
        .iter()
        .map(|(id, n)| format!("{id}={n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut core2 = ShadowCore::new(30);
    core2.scheduler.restore_settled(parse_settled(&persisted).unwrap());
    assert!(core2.tick(&tasks[..1], 1_000).is_empty());
    // Misfire ask after long sleep: one would_ask, folded truthful.
    let r = core2.tick(&tasks[1..], 1_000 + 50 * 3_600);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].decision, ShadowDecision::WouldAsk);
    assert!(r[0].folded >= 50);
    // Burst bound (council 294): 10k ticks mint no extra receipts
    // once settled — tick cost/receipts stay bounded per occurrence.
    let mut burst = ShadowCore::new(30);
    let mut minted = 0usize;
    for i in 0..10_000u64 {
        minted += burst.tick(&tasks[..1], 1_000 + i).len();
    }
    assert_eq!(minted, 3); // 1000, 4600, 8200 hourly occurrences only
    // Crash-order duplicate is detectable by occurrence key.
    let dup_key = (r[0].occurrence.task_id.clone(), r[0].occurrence.scheduled_for_secs);
    assert_eq!(dup_key, ("old-ask".to_string(), 1_000 + 50 * 3_600));
    // Malformed records refuse whole file by name.
    assert_eq!(
        parse_task_records("x|1|0|burst|normal|0|50|0\n"),
        Err("initiative_task_bad_misfire")
    );
}
}
