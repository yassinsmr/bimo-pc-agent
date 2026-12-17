//! Council 283 survivors (cycle 448): verdict cache + bounded
//! worker queue wired into the production agent loop. Source scan
//! pins the wiring; behaviour is proven in bimo-core chain_dispatch
//! tests and re-checked here through the public API the loop uses.
use bimo_core::chain_dispatch::{
    BlockAggregateDecision, BoundedWorkerQueue, CacheableVerdict, FileFingerprint,
    RepeatBlockAggregator, RetryLedger, RetryOffer, VerdictCache, CHAIN_QUEUE_CAP, QUEUE_FULL,
};

#[test]
fn chain_dispatch_caller_production_wiring_and_bounds() {
    let main_rs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .unwrap();
    for needle in [
        "VerdictCache::new",
        "BoundedWorkerQueue::<ChainJob>::new",
        "verdict_cache.lookup_clear",
        "verdict_cache.store",
        "chain_queue.try_push",
        "chain.queue_refused",
        "outcome_rx.try_recv()",
        "CacheableVerdict::Block",
        "ChainOutcomeReady",
        "chain_in_flight",
        "chain.dispatch_counters",
        "chain.worker_dead",
        "chain.identity_changed_after_scan",
        "RepeatBlockAggregator::new",
        "block_aggregator_loop.borrow_mut().observe",
        "chain.block_repeat_aggregate",
        "chain.block_repeat_resolved",
        "chain.block_repeat_flush",
        "RetryLedger::<ChainJob>::new",
        "retry_ledger_loop.borrow_mut().offer",
        "chain_queue.try_push_recover",
        "chain.retry_enqueued",
        "chain.retry_expired",
        "chain.retry_exhausted",
        "chain.retry_ledger_flush",
        "chain.block_repeat_evicted",
        "chain.dispatch_volatile_restart",
        "chain.retry_ledger_pending",
        "take_evicted",
        "pending_summaries",
    ] {
        assert!(main_rs.contains(needle), "missing wiring: {needle}");
    }
    // The old coalesce-everything dedup must be gone: it suppressed
    // repeat Block alerts, which the never-cache law forbids.
    assert!(!main_rs.contains("chain_seen"));

    // Behaviour through the same public API: Block never caches.
    let mut cache = VerdictCache::new(4);
    let evil = FileFingerprint {
        path: "evil.exe".into(),
        size: 66,
        mtime_secs: 1,
        mtime_nanos: 0,
    };
    assert!(cache.store(evil.clone(), CacheableVerdict::Block, 1000).is_err());
    assert!(!cache.lookup_clear(&evil, 1000));

    // Queue bound is the production cap and refusal is named.
    let (mut q, _rx) = BoundedWorkerQueue::<u32>::new(CHAIN_QUEUE_CAP);
    for i in 0..CHAIN_QUEUE_CAP as u32 {
        assert_eq!(q.try_push(i), Ok(()));
    }
    assert_eq!(q.try_push(999), Err(QUEUE_FULL));
    assert_eq!(q.refused_full, 1);

    // Council 307-1 through the public API: first Block journals,
    // repeats aggregate with exact count/first/last, flush exact.
    let mut agg = RepeatBlockAggregator::new(4);
    assert!(matches!(
        agg.observe(&evil, "blocked_eicar", 1000),
        BlockAggregateDecision::Journal { count: 1, coalesced: 0, .. }
    ));
    assert!(matches!(
        agg.observe(&evil, "blocked_eicar", 1001),
        BlockAggregateDecision::Aggregated { count: 2, pending: 1, .. }
    ));
    let flushed = agg.flush();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].count, 2);
    assert_eq!(flushed[0].pending, 1);

    // Council 307-2: queue-full job enters the ledger, dedups,
    // and comes back due with the original payload.
    let mut ledger = RetryLedger::<u32>::new(2);
    assert_eq!(ledger.offer(evil.clone(), 42, 1000), Ok(RetryOffer::Offered));
    assert_eq!(ledger.offer(evil.clone(), 43, 1001), Ok(RetryOffer::Deduped));
    let entry = ledger.take_due(1002).expect("retry due");
    assert_eq!(entry.item, 42);
}
