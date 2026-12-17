//! Guardian-chain dispatch bounds (council 283 survivors, cycle 448).
//!
//! Two bounds for the production chain caller, std only:
//! - A verdict cache keyed by path+size+mtime that stores ONLY a
//!   Clear verdict. Block/Unknown are refused storage by name, so a
//!   dangerous or undecided file is re-scanned and re-alerted on
//!   every repeat event, never coalesced away. A changed size or
//!   mtime is a miss. Capacity is hard; oldest entry evicts first.
//! - A bounded worker queue: pushing past capacity is a named
//!   refusal (`chain_queue_full`), counted, never a silent drop
//!   and never unbounded memory under a burst.
//!
//! Honest scope: cache identity is path+size+mtime, not content
//! hash; a same-size same-mtime content swap inside one mtime tick
//! can hit a stale Clear. That residual is named here and in the
//! council record; content-hash identity is arrival work. The
//! cache grants no authority: a hit only skips a re-scan of an
//! unchanged file, execution stays disabled in the chain.

use std::collections::{HashMap, VecDeque};

pub const VERDICT_CACHE_CAP: usize = 256;
/// A cached Clear expires: rules and files both age (council 306).
pub const VERDICT_CACHE_TTL_SECS: u64 = 3600;
pub const CHAIN_QUEUE_CAP: usize = 64;
pub const QUEUE_FULL: &str = "chain_queue_full";
pub const NEVER_CACHE_BLOCK: &str = "verdict_cache_never_store_block";
pub const NEVER_CACHE_UNKNOWN: &str = "verdict_cache_never_store_unknown";

/// File identity for cache purposes: path + size + mtime (secs,nanos).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub path: String,
    pub size: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
}

/// The only verdicts the caller may offer the cache. Block and
/// Unknown exist as variants so the refusal is explicit and
/// counted, not a caller-side convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheableVerdict {
    Clear,
    Block,
    Unknown,
}

#[derive(Debug, Default)]
pub struct VerdictCache {
    cap: usize,
    order: VecDeque<FileFingerprint>,
    entries: HashMap<FileFingerprint, u64>, // fingerprint -> stored_at secs
    policy_epoch: u64,
    pub hits: u64,
    pub misses: u64,
    pub stored: u64,
    pub evicted: u64,
    pub refused_block: u64,
    pub refused_unknown: u64,
    pub expired: u64,
    pub policy_flushes: u64,
}

impl VerdictCache {
    pub fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), ..Default::default() }
    }

    /// True only for an unchanged file previously judged Clear
    /// under the current policy epoch and inside the TTL. An
    /// expired entry is removed and counted, never served.
    /// NOT execution-grade (council 306 reliance fence): metadata
    /// identity can be preserved across a content swap, so a hit
    /// may only skip a re-scan while execution is disabled; it
    /// must never become authority to execute.
    pub fn lookup_clear(&mut self, fp: &FileFingerprint, now_secs: u64) -> bool {
        match self.entries.get(fp).copied() {
            Some(stored_at) if now_secs.saturating_sub(stored_at) <= VERDICT_CACHE_TTL_SECS => {
                self.hits = self.hits.saturating_add(1);
                true
            }
            Some(_) => {
                self.entries.remove(fp);
                self.order.retain(|e| e != fp);
                self.expired = self.expired.saturating_add(1);
                self.misses = self.misses.saturating_add(1);
                false
            }
            None => {
                self.misses = self.misses.saturating_add(1);
                false
            }
        }
    }

    /// Rules/policy change flushes every cached Clear at once.
    pub fn set_policy_epoch(&mut self, epoch: u64) {
        if epoch != self.policy_epoch {
            self.policy_epoch = epoch;
            self.entries.clear();
            self.order.clear();
            self.policy_flushes = self.policy_flushes.saturating_add(1);
        }
    }
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    /// Store a verdict. Clear stores (evicting oldest at cap);
    /// Block/Unknown are refused by name and counted.
    pub fn store(&mut self, fp: FileFingerprint, verdict: CacheableVerdict, now_secs: u64) -> Result<(), &'static str> {
        match verdict {
            CacheableVerdict::Block => {
                self.refused_block = self.refused_block.saturating_add(1);
                Err(NEVER_CACHE_BLOCK)
            }
            CacheableVerdict::Unknown => {
                self.refused_unknown = self.refused_unknown.saturating_add(1);
                Err(NEVER_CACHE_UNKNOWN)
            }
            CacheableVerdict::Clear => {
                if !self.entries.contains_key(&fp) {
                    while self.entries.len() >= self.cap {
                        match self.order.pop_front() {
                            Some(old) => {
                                self.entries.remove(&old);
                                self.evicted = self.evicted.saturating_add(1);
                            }
                            None => break,
                        }
                    }
                    self.order.push_back(fp.clone());
                    self.entries.insert(fp, now_secs);
                }
                self.stored = self.stored.saturating_add(1);
                Ok(())
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bounded worker queue over a std sync_channel: the worker thread
/// owns the receiver, producers try_push and get a named, counted
/// refusal at capacity instead of blocking the event loop or
/// growing memory under a burst. A disconnected worker is also a
/// named refusal, never a silent drop.
pub struct BoundedWorkerQueue<T> {
    tx: std::sync::mpsc::SyncSender<T>,
    cap: usize,
    pub pushed: u64,
    pub refused_full: u64,
    pub refused_disconnected: u64,
}

pub const QUEUE_DISCONNECTED: &str = "chain_queue_worker_disconnected";

impl<T> BoundedWorkerQueue<T> {
    pub fn new(cap: usize) -> (Self, std::sync::mpsc::Receiver<T>) {
        let cap = cap.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel(cap);
        (Self { tx, cap, pushed: 0, refused_full: 0, refused_disconnected: 0 }, rx)
    }

    pub fn try_push(&mut self, item: T) -> Result<(), &'static str> {
        self.try_push_recover(item).map_err(|(reason, _)| reason)
    }

    /// Council 307 survivor 2: a refused job is handed back to
    /// the caller intact so it can enter the bounded retry
    /// ledger instead of being silently lost with the refusal.
    pub fn try_push_recover(&mut self, item: T) -> Result<(), (&'static str, T)> {
        match self.tx.try_send(item) {
            Ok(()) => {
                self.pushed = self.pushed.saturating_add(1);
                Ok(())
            }
            Err(std::sync::mpsc::TrySendError::Full(item)) => {
                self.refused_full = self.refused_full.saturating_add(1);
                Err((QUEUE_FULL, item))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(item)) => {
                self.refused_disconnected = self.refused_disconnected.saturating_add(1);
                Err((QUEUE_DISCONNECTED, item))
            }
        }
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// Council 307 survivor 1: aggregated repeat-Block journal/alert
/// rate bound. A Block is never cached and never suppressed as a
/// decision: every repeat still scans, still blocks and still
/// presents Alert. Only the repeated journal/alert *lines* are
/// rate-bounded, with exact first/last/count accounting: the
/// first Block of a (fingerprint, reason) always journals, repeats
/// aggregate, and the aggregate journals again at
/// BLOCK_JOURNAL_EVERY pending repeats or after
/// BLOCK_AGGREGATE_WINDOW_SECS, whichever comes first. A reason or
/// fingerprint change is a new first. resolve() (a later Clear for
/// the same file) and flush() (shutdown) return pending summaries
/// so no count is lost on a clean exit; crash loss is bounded by
/// BLOCK_JOURNAL_EVERY-1 pending repeats per key and the first
/// Block is never in that window. The key map is hard-capped;
/// eviction is counted with its pending and total counts carried
/// in counters, never silent.
pub const BLOCK_AGGREGATE_CAP: usize = 256;
pub const BLOCK_JOURNAL_EVERY: u64 = 100;
pub const BLOCK_AGGREGATE_WINDOW_SECS: u64 = 300;
/// Council 334: per-key aggregation alone does not bound a
/// distinct-fingerprint flood (10k first Blocks each journal).
/// First-Block journal lines are globally rate-bounded per
/// window; overflow firsts defer their journal line (counted
/// pending, recovered on repeat-after-window, resolve, eviction
/// summary or shutdown flush) while the Block surface still
/// presents every time.
pub const BLOCK_FIRST_JOURNAL_PER_WINDOW: u64 = 60;
pub const BLOCK_FIRST_JOURNAL_WINDOW_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockAggregateDecision {
    Journal { count: u64, first_seen: u64, last_seen: u64, coalesced: u64 },
    Aggregated { count: u64, first_seen: u64, last_seen: u64, pending: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockAggregateSummary {
    pub fingerprint: FileFingerprint,
    pub reason: String,
    pub count: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub pending: u64,
}

#[derive(Debug, Clone)]
struct BlockEntry {
    count: u64,
    first_seen: u64,
    last_seen: u64,
    pending: u64,
    window_start: u64,
}

#[derive(Debug, Default)]
pub struct RepeatBlockAggregator {
    cap: usize,
    order: VecDeque<(FileFingerprint, String)>,
    entries: HashMap<(FileFingerprint, String), BlockEntry>,
    evicted_summaries: VecDeque<BlockAggregateSummary>,
    first_window_start: u64,
    first_journaled_in_window: u64,
    pub total_blocks: u64,
    pub journaled: u64,
    pub aggregated_repeats: u64,
    pub deferred_firsts: u64,
    pub evicted_entries: u64,
    pub evicted_pending: u64,
    pub evicted_count: u64,
}

impl RepeatBlockAggregator {
    pub fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), ..Default::default() }
    }

    pub fn observe(&mut self, fp: &FileFingerprint, reason: &str, now_secs: u64) -> BlockAggregateDecision {
        self.total_blocks = self.total_blocks.saturating_add(1);
        let key = (fp.clone(), reason.to_string());
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.count = entry.count.saturating_add(1);
            entry.last_seen = now_secs;
            entry.pending = entry.pending.saturating_add(1);
            if entry.pending >= BLOCK_JOURNAL_EVERY
                || now_secs.saturating_sub(entry.window_start) >= BLOCK_AGGREGATE_WINDOW_SECS
            {
                let decision = BlockAggregateDecision::Journal {
                    count: entry.count,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                    coalesced: entry.pending,
                };
                entry.pending = 0;
                entry.window_start = now_secs;
                self.journaled = self.journaled.saturating_add(1);
                decision
            } else {
                self.aggregated_repeats = self.aggregated_repeats.saturating_add(1);
                BlockAggregateDecision::Aggregated {
                    count: entry.count,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                    pending: entry.pending,
                }
            }
        } else {
            while self.entries.len() >= self.cap {
                match self.order.pop_front() {
                    Some(old) => {
                        if let Some(evicted) = self.entries.remove(&old) {
                            self.evicted_entries = self.evicted_entries.saturating_add(1);
                            self.evicted_pending = self.evicted_pending.saturating_add(evicted.pending);
                            self.evicted_count = self.evicted_count.saturating_add(evicted.count);
                            // Council 334: eviction flushes a named
                            // summary for the caller to journal;
                            // a counter alone is silent amnesia.
                            self.evicted_summaries.push_back(BlockAggregateSummary {
                                fingerprint: old.0,
                                reason: old.1,
                                count: evicted.count,
                                first_seen: evicted.first_seen,
                                last_seen: evicted.last_seen,
                                pending: evicted.pending,
                            });
                        }
                    }
                    None => break,
                }
            }
            // Global first-Block journal rate bound (334).
            if now_secs.saturating_sub(self.first_window_start) >= BLOCK_FIRST_JOURNAL_WINDOW_SECS {
                self.first_window_start = now_secs;
                self.first_journaled_in_window = 0;
            }
            let defer_first = self.first_journaled_in_window >= BLOCK_FIRST_JOURNAL_PER_WINDOW;
            self.order.push_back(key.clone());
            self.entries.insert(key, BlockEntry {
                count: 1,
                first_seen: now_secs,
                last_seen: now_secs,
                pending: if defer_first { 1 } else { 0 },
                // Deferred first recovers on a repeat one global
                // window later, not a full aggregate window.
                window_start: if defer_first {
                    now_secs.saturating_sub(
                        BLOCK_AGGREGATE_WINDOW_SECS - BLOCK_FIRST_JOURNAL_WINDOW_SECS,
                    )
                } else {
                    now_secs
                },
            });
            if defer_first {
                self.deferred_firsts = self.deferred_firsts.saturating_add(1);
                self.aggregated_repeats = self.aggregated_repeats.saturating_add(1);
                BlockAggregateDecision::Aggregated {
                    count: 1,
                    first_seen: now_secs,
                    last_seen: now_secs,
                    pending: 1,
                }
            } else {
                self.first_journaled_in_window = self.first_journaled_in_window.saturating_add(1);
                self.journaled = self.journaled.saturating_add(1);
                BlockAggregateDecision::Journal {
                    count: 1,
                    first_seen: now_secs,
                    last_seen: now_secs,
                    coalesced: 0,
                }
            }
        }
    }

    /// A later Clear for the same file ends the incident: pending
    /// summaries return for journaling and the next Block of that
    /// file is a new first, never an aggregated repeat.
    pub fn resolve(&mut self, fp: &FileFingerprint) -> Vec<BlockAggregateSummary> {
        let keys: Vec<_> = self.order.iter().filter(|(f, _)| f == fp).cloned().collect();
        let mut out = Vec::new();
        for key in keys {
            self.order.retain(|k| k != &key);
            if let Some(entry) = self.entries.remove(&key) {
                if entry.pending > 0 {
                    out.push(BlockAggregateSummary {
                        fingerprint: key.0,
                        reason: key.1,
                        count: entry.count,
                        first_seen: entry.first_seen,
                        last_seen: entry.last_seen,
                        pending: entry.pending,
                    });
                }
            }
        }
        out
    }

    /// Shutdown flush: every pending summary, exact; a second
    /// call returns empty.
    pub fn flush(&mut self) -> Vec<BlockAggregateSummary> {
        let mut out = Vec::new();
        for key in self.order.clone() {
            if let Some(entry) = self.entries.get_mut(&key) {
                if entry.pending > 0 {
                    out.push(BlockAggregateSummary {
                        fingerprint: key.0.clone(),
                        reason: key.1.clone(),
                        count: entry.count,
                        first_seen: entry.first_seen,
                        last_seen: entry.last_seen,
                        pending: entry.pending,
                    });
                    entry.pending = 0;
                }
            }
        }
        out
    }

    /// Drain evicted-key summaries for the caller to journal by
    /// name (council 334); empty when nothing was evicted.
    pub fn take_evicted(&mut self) -> Vec<BlockAggregateSummary> {
        self.evicted_summaries.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Council 307 survivor 2: bounded retry ledger for queue-full
/// refusals. A job refused `chain_queue_full` is not lost: it
/// enters this ledger (hard cap, dedup by fingerprint, expiry,
/// bounded attempts with backoff) and the caller drains due
/// entries back into the worker queue. Dedup keeps the original
/// job and counts the repeat; a full ledger, an expired entry
/// and an exhausted entry are all named, counted refusals, never
/// silent drops. Only queue-full is retried: a disconnected
/// worker is a dead-worker latch, not a retry candidate. The
/// ledger is volatile by design; shutdown journals its pending
/// count and a crash loses at most the capped pending jobs,
/// which the next file event re-creates. Execution stays
/// disabled: a retried job only re-enters the same shadow chain.
pub const RETRY_LEDGER_CAP: usize = 64;
pub const RETRY_TTL_SECS: u64 = 900;
pub const RETRY_MAX_ATTEMPTS: u64 = 5;
pub const RETRY_LEDGER_FULL: &str = "chain_retry_ledger_full";
pub const RETRY_EXHAUSTED: &str = "chain_retry_attempts_exhausted";
pub const RETRY_NO_FINGERPRINT: &str = "chain_retry_no_fingerprint";

pub fn retry_backoff_secs(attempts: u64) -> u64 {
    // 2,4,8,16,32 then capped at 60.
    1u64.checked_shl(attempts.min(6) as u32).unwrap_or(64).min(60)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryOffer {
    Offered,
    Deduped,
}

pub struct RetryEntry<T> {
    pub fingerprint: FileFingerprint,
    pub item: T,
    pub first_seen: u64,
    pub last_seen: u64,
    pub attempts: u64,
    pub next_retry: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryExpiredSummary {
    pub fingerprint: FileFingerprint,
    pub attempts: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

pub struct RetryLedger<T> {
    cap: usize,
    entries: VecDeque<RetryEntry<T>>,
    pub offered: u64,
    pub deduped: u64,
    pub refused_full: u64,
    pub expired: u64,
    pub exhausted: u64,
    pub re_enqueued: u64,
}

impl<T> RetryLedger<T> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: VecDeque::new(),
            offered: 0,
            deduped: 0,
            refused_full: 0,
            expired: 0,
            exhausted: 0,
            re_enqueued: 0,
        }
    }

    pub fn offer(&mut self, fp: FileFingerprint, item: T, now_secs: u64) -> Result<RetryOffer, &'static str> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.fingerprint == fp) {
            entry.last_seen = now_secs;
            self.deduped = self.deduped.saturating_add(1);
            return Ok(RetryOffer::Deduped);
        }
        if self.entries.len() >= self.cap {
            self.refused_full = self.refused_full.saturating_add(1);
            return Err(RETRY_LEDGER_FULL);
        }
        self.entries.push_back(RetryEntry {
            fingerprint: fp,
            item,
            first_seen: now_secs,
            last_seen: now_secs,
            attempts: 0,
            next_retry: now_secs.saturating_add(retry_backoff_secs(1)),
            expires_at: now_secs.saturating_add(RETRY_TTL_SECS),
        });
        self.offered = self.offered.saturating_add(1);
        Ok(RetryOffer::Offered)
    }

    /// Remove and return every entry past its expiry, counted.
    pub fn expire(&mut self, now_secs: u64) -> Vec<RetryExpiredSummary> {
        let mut out = Vec::new();
        let mut kept = VecDeque::new();
        while let Some(entry) = self.entries.pop_front() {
            if now_secs >= entry.expires_at {
                self.expired = self.expired.saturating_add(1);
                out.push(RetryExpiredSummary {
                    fingerprint: entry.fingerprint,
                    attempts: entry.attempts,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                });
            } else {
                kept.push_back(entry);
            }
        }
        self.entries = kept;
        out
    }

    /// Take the earliest due, unexpired entry for a retry push.
    pub fn take_due(&mut self, now_secs: u64) -> Option<RetryEntry<T>> {
        let idx = self.entries.iter().position(|e| e.next_retry <= now_secs && now_secs < e.expires_at)?;
        self.entries.remove(idx)
    }

    /// A retry push refused queue-full again: back off and
    /// requeue, or refuse by name once attempts are exhausted.
    /// Expiry is preserved from the original offer, never
    /// extended by retries.
    pub fn requeue(&mut self, mut entry: RetryEntry<T>, now_secs: u64) -> Result<(), &'static str> {
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_seen = now_secs;
        if entry.attempts >= RETRY_MAX_ATTEMPTS {
            self.exhausted = self.exhausted.saturating_add(1);
            return Err(RETRY_EXHAUSTED);
        }
        entry.next_retry = now_secs.saturating_add(retry_backoff_secs(entry.attempts + 1));
        self.entries.push_back(entry);
        Ok(())
    }

    pub fn mark_re_enqueued(&mut self) {
        self.re_enqueued = self.re_enqueued.saturating_add(1);
    }

    /// Council 334: shutdown names every pending entry (bounded
    /// by the cap), not just a count, so lost intent is
    /// actionable after a restart.
    pub fn pending_summaries(&self) -> Vec<RetryExpiredSummary> {
        self.entries
            .iter()
            .map(|e| RetryExpiredSummary {
                fingerprint: e.fingerprint.clone(),
                attempts: e.attempts,
                first_seen: e.first_seen,
                last_seen: e.last_seen,
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(path: &str, size: u64, secs: u64, nanos: u32) -> FileFingerprint {
        FileFingerprint { path: path.into(), size, mtime_secs: secs, mtime_nanos: nanos }
    }

    #[test]
    fn chain_dispatch_cache_clear_only_and_bounded_queue_named_refusal() {
        let mut cache = VerdictCache::new(2);
        let a = fp("a.exe", 10, 100, 5);
        // Miss before store, hit after Clear, miss on any identity change.
        assert!(!cache.lookup_clear(&a, 1000));
        assert_eq!(cache.store(a.clone(), CacheableVerdict::Clear, 1000), Ok(()));
        assert!(cache.lookup_clear(&a, 1000));
        assert!(!cache.lookup_clear(&fp("a.exe", 11, 100, 5), 1000), "size change must miss");
        assert!(!cache.lookup_clear(&fp("a.exe", 10, 101, 5), 1000), "mtime change must miss");
        assert!(!cache.lookup_clear(&fp("a.exe", 10, 100, 6), 1000), "mtime nanos change must miss");
        assert!(!cache.lookup_clear(&fp("b.exe", 10, 100, 5), 1000), "path change must miss");
        // Block/Unknown never store, refused by name, repeat stays a miss.
        let evil = fp("evil.exe", 66, 100, 0);
        assert_eq!(cache.store(evil.clone(), CacheableVerdict::Block, 1000), Err(NEVER_CACHE_BLOCK));
        assert_eq!(cache.store(evil.clone(), CacheableVerdict::Unknown, 1000), Err(NEVER_CACHE_UNKNOWN));
        assert!(!cache.lookup_clear(&evil, 1000));
        assert_eq!(cache.refused_block, 1);
        assert_eq!(cache.refused_unknown, 1);
        // Hard cap with oldest-first eviction.
        assert_eq!(cache.store(fp("c.exe", 1, 1, 0), CacheableVerdict::Clear, 1000), Ok(()));
        assert_eq!(cache.store(fp("d.exe", 1, 1, 0), CacheableVerdict::Clear, 1000), Ok(()));
        assert_eq!(cache.len(), 2);
        assert!(!cache.lookup_clear(&a, 1000), "oldest evicted");
        assert!(cache.lookup_clear(&fp("d.exe", 1, 1, 0), 1000));
        assert_eq!(cache.evicted, 1);
        // TTL expiry and policy-epoch flush: a stale Clear is never served.
        assert!(!cache.lookup_clear(&fp("d.exe", 1, 1, 0), 1000 + VERDICT_CACHE_TTL_SECS + 1));
        assert_eq!(cache.expired, 1);
        assert_eq!(cache.store(fp("e.exe", 1, 1, 0), CacheableVerdict::Clear, 2000), Ok(()));
        cache.set_policy_epoch(7);
        assert!(!cache.lookup_clear(&fp("e.exe", 1, 1, 0), 2000));
        assert_eq!(cache.policy_flushes, 1);

        // Bounded worker queue: FIFO to the worker receiver, named
        // counted refusal at cap, queued jobs never dropped.
        let (mut q, rx) = BoundedWorkerQueue::<u32>::new(2);
        assert_eq!(q.try_push(1), Ok(()));
        assert_eq!(q.try_push(2), Ok(()));
        assert_eq!(q.try_push(3), Err(QUEUE_FULL));
        assert_eq!(q.refused_full, 1);
        assert_eq!(rx.recv(), Ok(1));
        assert_eq!(q.try_push(3), Ok(()));
        assert_eq!(rx.recv(), Ok(2));
        assert_eq!(rx.recv(), Ok(3));
        assert_eq!(q.pushed, 3);
        // Dead worker: named refusal, counted.
        drop(rx);
        assert_eq!(q.try_push(4), Err(QUEUE_DISCONNECTED));
        assert_eq!(q.refused_disconnected, 1);
        // Refused job is recoverable intact for the retry ledger.
        let (mut q2, _rx2) = BoundedWorkerQueue::<u32>::new(1);
        assert_eq!(q2.try_push(1), Ok(()));
        assert_eq!(q2.try_push_recover(2), Err((QUEUE_FULL, 2)));
    }

    #[test]
    fn repeat_block_aggregates_exactly_without_suppressing_decision() {
        let mut agg = RepeatBlockAggregator::new(2);
        let evil = fp("evil.exe", 66, 100, 0);
        // First always journals; 250 repeats journal at 100/200
        // pending with exact coalesced counts and first/last.
        assert_eq!(
            agg.observe(&evil, "blocked_eicar", 1000),
            BlockAggregateDecision::Journal { count: 1, first_seen: 1000, last_seen: 1000, coalesced: 0 }
        );
        let mut journals = Vec::new();
        for i in 1..=250u64 {
            if let BlockAggregateDecision::Journal { count, first_seen, last_seen, coalesced } =
                agg.observe(&evil, "blocked_eicar", 1000 + i)
            {
                journals.push((count, first_seen, last_seen, coalesced));
            }
        }
        assert_eq!(journals, vec![(101, 1000, 1100, 100), (201, 1000, 1200, 100)]);
        let flushed = agg.flush();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].count, 251);
        assert_eq!(flushed[0].pending, 50);
        assert_eq!(flushed[0].first_seen, 1000);
        assert_eq!(flushed[0].last_seen, 1250);
        assert!(agg.flush().is_empty());
        // Accounting identity: first + coalesced + flushed tail
        // == every Block observed, nothing invented or lost.
        assert_eq!(1 + 100 + 100 + 50, agg.total_blocks);
        assert_eq!(agg.aggregated_repeats, 248);
        // Reason change and fingerprint change are new firsts.
        assert!(matches!(
            agg.observe(&evil, "blocked_other", 2000),
            BlockAggregateDecision::Journal { count: 1, .. }
        ));
        assert!(matches!(
            agg.observe(&fp("evil2.exe", 66, 100, 0), "blocked_eicar", 2000),
            BlockAggregateDecision::Journal { count: 1, .. }
        ));
        // Cap 2: the third key evicted the oldest, counted with
        // its total; a returning evicted key is a new first.
        assert_eq!(agg.len(), 2);
        assert_eq!(agg.evicted_entries, 1);
        assert_eq!(agg.evicted_count, 251);
        // Slow drip re-journals at the window below the count cap.
        let drip = fp("drip.exe", 1, 1, 0);
        let mut agg2 = RepeatBlockAggregator::new(4);
        assert!(matches!(agg2.observe(&drip, "blocked_eicar", 5000),
            BlockAggregateDecision::Journal { coalesced: 0, .. }));
        assert!(matches!(agg2.observe(&drip, "blocked_eicar", 5000 + BLOCK_AGGREGATE_WINDOW_SECS - 1),
            BlockAggregateDecision::Aggregated { pending: 1, .. }));
        assert_eq!(
            agg2.observe(&drip, "blocked_eicar", 5000 + BLOCK_AGGREGATE_WINDOW_SECS),
            BlockAggregateDecision::Journal {
                count: 3,
                first_seen: 5000,
                last_seen: 5000 + BLOCK_AGGREGATE_WINDOW_SECS,
                coalesced: 2,
            }
        );
        // Clear resolves: pending returns, next Block is a first.
        assert!(matches!(agg2.observe(&drip, "blocked_eicar", 5400),
            BlockAggregateDecision::Aggregated { pending: 1, .. }));
        let resolved = agg2.resolve(&drip);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].pending, 1);
        assert!(matches!(agg2.observe(&drip, "blocked_eicar", 5500),
            BlockAggregateDecision::Journal { count: 1, coalesced: 0, .. }));
    }

    #[test]
    fn retry_ledger_dedup_expiry_backoff_and_exhaustion_are_named() {
        let mut ledger = RetryLedger::<u32>::new(2);
        let a = fp("a.exe", 10, 100, 0);
        let b = fp("b.exe", 10, 100, 0);
        let c = fp("c.exe", 10, 100, 0);
        assert_eq!(ledger.offer(a.clone(), 1, 1000), Ok(RetryOffer::Offered));
        // Dedup keeps the original job, counts the repeat.
        assert_eq!(ledger.offer(a.clone(), 99, 1001), Ok(RetryOffer::Deduped));
        assert_eq!(ledger.deduped, 1);
        // Not due before backoff, due at it, original item intact.
        assert!(ledger.take_due(1001).is_none());
        let entry = ledger.take_due(1002).expect("due at backoff");
        assert_eq!(entry.item, 1);
        assert_eq!(entry.attempts, 0);
        // Refused again: backoff grows, expiry never extends.
        let expiry = entry.expires_at;
        assert_eq!(ledger.requeue(entry, 1002), Ok(()));
        assert!(ledger.take_due(1005).is_none());
        let entry = ledger.take_due(1006).expect("due after second backoff");
        assert_eq!(entry.attempts, 1);
        assert_eq!(entry.expires_at, expiry);
        // Re-enqueue success is counted by the caller.
        ledger.mark_re_enqueued();
        // Hard cap: named refusal, counted, never a silent drop.
        assert_eq!(ledger.offer(b.clone(), 2, 1000), Ok(RetryOffer::Offered));
        assert_eq!(ledger.offer(c.clone(), 3, 1000), Ok(RetryOffer::Offered));
        assert_eq!(ledger.offer(fp("d.exe", 10, 100, 0), 4, 1000), Err(RETRY_LEDGER_FULL));
        assert_eq!(ledger.refused_full, 1);
        // Expiry removes and counts what remains, by name data.
        let expired = ledger.expire(1000 + RETRY_TTL_SECS);
        assert_eq!(expired.len(), 2);
        assert_eq!(expired[0].fingerprint, b);
        assert_eq!(expired[1].fingerprint, c);
        assert_eq!(ledger.expired, 2);
        assert!(ledger.is_empty());
        // Accounting: offered == re-enqueued + expired + exhausted.
        assert_eq!(ledger.offered, ledger.re_enqueued + ledger.expired + ledger.exhausted);
        // Exhaustion is named and counted (single-entry ledger).
        let mut ledger2 = RetryLedger::<u32>::new(1);
        assert_eq!(ledger2.offer(a.clone(), 7, 0), Ok(RetryOffer::Offered));
        let mut now = 0u64;
        loop {
            let entry = ledger2.take_due(now + 60).expect("due again");
            match ledger2.requeue(entry, now + 60) {
                Ok(()) => now += 60,
                Err(reason) => {
                    assert_eq!(reason, RETRY_EXHAUSTED);
                    break;
                }
            }
        }
        assert_eq!(ledger2.exhausted, 1);
        assert!(ledger2.is_empty());
        assert_eq!(retry_backoff_secs(1), 2);
        assert_eq!(retry_backoff_secs(10), 60);
        // Poison entry fairness (334): a not-due head entry does
        // not starve a due entry behind it.
        let mut ledger3 = RetryLedger::<u32>::new(4);
        assert_eq!(ledger3.offer(a.clone(), 1, 0), Ok(RetryOffer::Offered));
        assert_eq!(ledger3.offer(b.clone(), 2, 0), Ok(RetryOffer::Offered));
        let head = ledger3.take_due(2).expect("head due");
        assert_eq!(ledger3.requeue(head, 2), Ok(())); // backoff to 6, behind b
        let next = ledger3.take_due(2).expect("b still drains");
        assert_eq!(next.item, 2);
        // Pending summaries name every entry for shutdown (334).
        let pending = ledger3.pending_summaries();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].fingerprint, a);
        assert_eq!(pending[0].attempts, 1);
    }

    #[test]
    fn distinct_fingerprint_flood_journal_rate_bounded_and_eviction_named() {
        // Council 334: 100 distinct first Blocks in one second
        // journal at most the global window cap; the rest defer
        // counted and recover exactly at flush.
        let mut agg = RepeatBlockAggregator::new(BLOCK_AGGREGATE_CAP);
        let mut journaled = 0u64;
        for i in 0..100u64 {
            let key = fp(&format!("flood{i}.exe"), i, 100, 0);
            if matches!(agg.observe(&key, "blocked_eicar", 10_000),
                BlockAggregateDecision::Journal { .. })
            {
                journaled += 1;
            }
        }
        assert_eq!(journaled, BLOCK_FIRST_JOURNAL_PER_WINDOW);
        assert_eq!(agg.deferred_firsts, 40);
        let flushed_pending: u64 = agg.flush().iter().map(|s| s.pending).sum();
        assert_eq!(flushed_pending, 40);
        assert_eq!(journaled + flushed_pending, agg.total_blocks);
        // Eviction returns a named summary, not just a counter.
        let mut agg2 = RepeatBlockAggregator::new(1);
        let x = fp("x.exe", 1, 1, 0);
        assert!(matches!(agg2.observe(&x, "blocked_eicar", 100),
            BlockAggregateDecision::Journal { .. }));
        assert!(matches!(agg2.observe(&x, "blocked_eicar", 101),
            BlockAggregateDecision::Aggregated { pending: 1, .. }));
        assert!(matches!(agg2.observe(&fp("y.exe", 1, 1, 0), "blocked_eicar", 102),
            BlockAggregateDecision::Journal { .. }));
        let evicted = agg2.take_evicted();
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].fingerprint, x);
        assert_eq!(evicted[0].count, 2);
        assert_eq!(evicted[0].pending, 1);
        assert!(agg2.take_evicted().is_empty());
        // Reconciliation: total = live counts + evicted counts.
        assert_eq!(agg2.total_blocks, 1 + agg2.evicted_count);
    }
}
