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
        match self.tx.try_send(item) {
            Ok(()) => {
                self.pushed = self.pushed.saturating_add(1);
                Ok(())
            }
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                self.refused_full = self.refused_full.saturating_add(1);
                Err(QUEUE_FULL)
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                self.refused_disconnected = self.refused_disconnected.saturating_add(1);
                Err(QUEUE_DISCONNECTED)
            }
        }
    }

    pub fn cap(&self) -> usize {
        self.cap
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
    }
}
