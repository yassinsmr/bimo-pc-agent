//! Council 286 condition 3 + 287 survivor 2: coalesce repeated
//! secure-link intake refusals so a refusal flood cannot grow the
//! journal or spam the island Alert without bound.
//!
//! Contract (mirrors the surface-gate coalescing law, cycle 449):
//! - the first refusal of a reason always journals + alerts;
//! - repeats of the same reason are suppressed, counted exactly;
//! - every JOURNAL_EVERY-th repeat journals + alerts again with
//!   the exact coalesced count since the last journal entry;
//! - a reason change journals immediately and carries the pending
//!   suppressed count of the previous reason (never lost);
//! - flush() at shutdown returns the pending suppressed count so
//!   the exact total survives a clean exit. Crash loss is bounded
//!   by JOURNAL_EVERY-1 suppressed repeats and is named as such;
//!   the first refusal is never in the loss window.
//! Coalescing touches journal/alert only: intake itself still runs
//! (and refuses) for every envelope, and nothing is ever queued
//! by this guard. Execution stays disabled.

pub const JOURNAL_EVERY: u64 = 100;
/// Council 310: count alone is not a bound — a slow drip of
/// repeats must re-journal after this window even below 100.
pub const COALESCE_WINDOW_SECS: u64 = 300;
/// Council 311 survivor 1: per-reason totals for the read-only
/// health snapshot are capped — a flood of distinct reason
/// strings must not grow memory without bound. Reasons past the
/// cap fold into a named overflow total, never silently dropped.
pub const MAX_TRACKED_REASONS: usize = 32;
/// Council 338: stored reason keys are bounded to this many
/// characters (control characters become '_').
pub const MAX_REASON_CHARS: usize = 128;

/// Read-only health snapshot (council 311 survivor 1) for the
/// supervisor / night-audio consumer. Taking it mutates nothing
/// and grants no authority: it only names totals, the pending
/// suppressed count, and the crash-loss bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescerHealth {
    pub last_reason: Option<String>,
    pub pending_suppressed: u64,
    pub total_refused: u64,
    pub total_suppressed: u64,
    /// Exact totals per tracked reason (insertion order, capped
    /// at MAX_TRACKED_REASONS entries).
    pub per_reason: Vec<(String, u64)>,
    /// Refusals whose reason fell past the tracking cap.
    pub overflow_reason_total: u64,
    pub current_first_seen: Option<u64>,
    pub current_last_seen: Option<u64>,
    /// Abrupt-kill loss bound for pending suppressed repeats.
    pub crash_loss_bound: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalDecision {
    /// Journal + alert now. `coalesced` is the exact number of
    /// suppressed repeats folded into this entry (0 for a first).
    Journal {
        coalesced: u64,
        first_seen: u64,
        last_seen: u64,
    },
    /// Suppress journal + alert; the repeat is counted exactly.
    Suppress,
}

#[derive(Debug, Default)]
pub struct RefusalCoalescer {
    last_reason: Option<String>,
    first_seen: u64,
    last_seen: u64,
    pending_suppressed: u64,
    total_refused: u64,
    total_suppressed: u64,
    per_reason: Vec<(String, u64)>,
    overflow_reason_total: u64,
}

impl RefusalCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, reason: &str, now: u64) -> RefusalDecision {
        // Council 338: reason strings are a data boundary —
        // stored/journaled keys are length-bounded and control
        // characters neutralised, so a hostile or buggy reason
        // cannot bloat or break the health journal.
        let sanitized: String = reason
            .chars()
            .map(|c| if c.is_control() { '_' } else { c })
            .take(MAX_REASON_CHARS)
            .collect();
        let reason: &str = &sanitized;
        self.total_refused += 1;
        match self.per_reason.iter().position(|(r, _)| r == reason) {
            Some(i) => self.per_reason[i].1 += 1,
            None if self.per_reason.len() < MAX_TRACKED_REASONS => {
                self.per_reason.push((reason.to_string(), 1));
            }
            None => self.overflow_reason_total += 1,
        }
        match &self.last_reason {
            Some(last) if last == reason => {
                self.pending_suppressed += 1;
                self.total_suppressed += 1;
                self.last_seen = now;
                if self.pending_suppressed >= JOURNAL_EVERY
                    || now.saturating_sub(self.first_seen) >= COALESCE_WINDOW_SECS
                {
                    let coalesced = self.pending_suppressed;
                    let (first_seen, last_seen) = (self.first_seen, self.last_seen);
                    self.pending_suppressed = 0;
                    self.first_seen = now;
                    RefusalDecision::Journal {
                        coalesced,
                        first_seen,
                        last_seen,
                    }
                } else {
                    RefusalDecision::Suppress
                }
            }
            _ => {
                // First refusal ever, or a reason change: journal
                // now, carrying any pending suppressed count of
                // the previous reason so no count is ever lost.
                let coalesced = self.pending_suppressed;
                let (first_seen, last_seen) = if coalesced > 0 {
                    (self.first_seen, self.last_seen)
                } else {
                    (now, now)
                };
                self.pending_suppressed = 0;
                self.last_reason = Some(reason.to_string());
                self.first_seen = now;
                self.last_seen = now;
                RefusalDecision::Journal {
                    coalesced,
                    first_seen,
                    last_seen,
                }
            }
        }
    }

    /// Council 310: a success ends the incident — the next
    /// refusal of the same reason is a new first, never a
    /// suppressed repeat of an old incident. Returns pending
    /// suppressed count for the caller to journal.
    pub fn reset(&mut self) -> u64 {
        let pending = self.pending_suppressed;
        self.pending_suppressed = 0;
        self.last_reason = None;
        pending
    }

    /// Shutdown flush: pending suppressed repeats not yet folded
    /// into a journal entry. Exact; calling twice returns 0.
    pub fn flush(&mut self) -> u64 {
        let pending = self.pending_suppressed;
        self.pending_suppressed = 0;
        pending
    }

    pub fn total_refused(&self) -> u64 {
        self.total_refused
    }

    pub fn total_suppressed(&self) -> u64 {
        self.total_suppressed
    }

    /// Council 311 survivor 1: read-only snapshot; calling it
    /// never changes pending counts or the next decision.
    pub fn health_snapshot(&self) -> CoalescerHealth {
        CoalescerHealth {
            last_reason: self.last_reason.clone(),
            pending_suppressed: self.pending_suppressed,
            total_refused: self.total_refused,
            total_suppressed: self.total_suppressed,
            per_reason: self.per_reason.clone(),
            overflow_reason_total: self.overflow_reason_total,
            current_first_seen: self.last_reason.as_ref().map(|_| self.first_seen),
            current_last_seen: self.last_reason.as_ref().map(|_| self.last_seen),
            crash_loss_bound: JOURNAL_EVERY - 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_refusal_always_journals_and_repeats_coalesce_exactly() {
        let mut g = RefusalCoalescer::new();
        assert_eq!(
            g.observe("secure_link_silent", 1000),
            RefusalDecision::Journal {
                coalesced: 0,
                first_seen: 1000,
                last_seen: 1000
            }
        );
        // 250 repeats: journal at repeat 100 and 200 with exact
        // coalesced counts, suppress the rest, flush the tail.
        let mut journaled_coalesced = 0u64;
        let mut journals = 0u64;
        for _ in 0..250 {
            if let RefusalDecision::Journal { coalesced, .. } =
                g.observe("secure_link_silent", 1000)
            {
                journals += 1;
                journaled_coalesced += coalesced;
            }
        }
        assert_eq!(journals, 2);
        assert_eq!(journaled_coalesced, 200);
        assert_eq!(g.flush(), 50);
        assert_eq!(g.flush(), 0);
        assert_eq!(g.total_refused(), 251);
        assert_eq!(g.total_suppressed(), 250);
        // Accounting identity: 1 first + coalesced + flushed tail
        // == every refusal observed, nothing invented or lost.
        assert_eq!(1 + journaled_coalesced + 50, g.total_refused());
    }

    #[test]
    fn reason_change_journals_and_carries_pending_count() {
        let mut g = RefusalCoalescer::new();
        assert_eq!(
            g.observe("malformed_envelope_json", 1000),
            RefusalDecision::Journal {
                coalesced: 0,
                first_seen: 1000,
                last_seen: 1000
            }
        );
        for _ in 0..7 {
            assert_eq!(
                g.observe("malformed_envelope_json", 1000),
                RefusalDecision::Suppress
            );
        }
        // New reason: journals immediately, carrying the 7 pending.
        assert_eq!(
            g.observe("envelope_too_large", 1000),
            RefusalDecision::Journal {
                coalesced: 7,
                first_seen: 1000,
                last_seen: 1000
            }
        );
        // Returning to the old reason is a change again, not a
        // suppressed repeat of the distant past.
        assert_eq!(
            g.observe("malformed_envelope_json", 1000),
            RefusalDecision::Journal {
                coalesced: 0,
                first_seen: 1000,
                last_seen: 1000
            }
        );
        assert_eq!(g.total_refused(), 10);
        assert_eq!(g.flush(), 0);
    }

    #[test]
    fn flood_of_distinct_reasons_never_suppresses() {
        // Coalescing must not become a silencer: alternating
        // reasons each journal (bounded by reason vocabulary,
        // which intake owns), so a new failure mode is visible.
        let mut g = RefusalCoalescer::new();
        for i in 0..20 {
            let reason = if i % 2 == 0 { "a" } else { "b" };
            assert!(matches!(
                g.observe(reason, 1000),
                RefusalDecision::Journal { .. }
            ));
        }
        assert_eq!(g.total_suppressed(), 0);
    }

    #[test]
    fn success_reset_and_time_window_bound_suppression() {
        // Council 310: refusal -> success -> same refusal is a
        // new first; a slow drip re-journals at the window.
        let mut g = RefusalCoalescer::new();
        assert!(matches!(
            g.observe("secure_link_silent", 1000),
            RefusalDecision::Journal { coalesced: 0, .. }
        ));
        assert_eq!(
            g.observe("secure_link_silent", 1010),
            RefusalDecision::Suppress
        );
        assert_eq!(g.reset(), 1);
        assert!(matches!(
            g.observe("secure_link_silent", 1020),
            RefusalDecision::Journal {
                coalesced: 0,
                first_seen: 1020,
                ..
            }
        ));
        // Drip: one repeat just before window suppresses, the
        // repeat at the window journals with first/last seen.
        assert_eq!(
            g.observe("secure_link_silent", 1020 + COALESCE_WINDOW_SECS - 1),
            RefusalDecision::Suppress
        );
        assert_eq!(
            g.observe("secure_link_silent", 1020 + COALESCE_WINDOW_SECS),
            RefusalDecision::Journal {
                coalesced: 2,
                first_seen: 1020,
                last_seen: 1020 + COALESCE_WINDOW_SECS,
            }
        );
    }

    #[test]
    fn coalescer_property_count_conservation_over_random_sequences() {
        // Council 311 survivor 2: deterministic pseudo-random
        // sequences (reasons, time jumps, reset/flush) must
        // conserve every count exactly against an oracle.
        let reasons = ["a", "b", "c", "secure_link_silent", "duplicate"];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        let mut g = RefusalCoalescer::new();
        let mut now = 1000u64;
        let mut prev: Option<&str> = None;
        let mut oracle_firsts = 0u64;
        let mut oracle_per_reason = [0u64; 5];
        let mut journaled_coalesced = 0u64;
        let mut returned_pending = 0u64;
        for step in 0..5000 {
            match next() % 17 {
                0 => {
                    returned_pending += g.reset();
                    prev = None;
                    continue;
                }
                1 => {
                    returned_pending += g.flush();
                    continue;
                }
                _ => {}
            }
            let idx = (next() % 5) as usize;
            let reason = reasons[idx];
            now += next() % 400;
            if prev != Some(reason) {
                oracle_firsts += 1;
            }
            prev = Some(reason);
            oracle_per_reason[idx] += 1;
            if let RefusalDecision::Journal { coalesced, .. } = g.observe(reason, now) {
                journaled_coalesced += coalesced;
            }
            if step % 500 == 499 {
                let h = g.health_snapshot();
                assert_eq!(h, g.health_snapshot(), "snapshot must be read-only");
                assert_eq!(
                    h.total_suppressed,
                    journaled_coalesced + returned_pending + h.pending_suppressed,
                    "suppressed conservation at step {step}"
                );
                assert_eq!(h.total_refused, oracle_firsts + h.total_suppressed);
                let tracked: u64 = h.per_reason.iter().map(|(_, c)| c).sum();
                assert_eq!(tracked + h.overflow_reason_total, h.total_refused);
            }
        }
        let h = g.health_snapshot();
        assert_eq!(h.overflow_reason_total, 0);
        for (i, reason) in reasons.iter().enumerate() {
            let got = h
                .per_reason
                .iter()
                .find(|(r, _)| r == reason)
                .map(|(_, c)| *c)
                .unwrap_or(0);
            assert_eq!(got, oracle_per_reason[i], "per-reason {reason}");
        }
        assert_eq!(h.crash_loss_bound, JOURNAL_EVERY - 1);
    }

    #[test]
    fn coalescer_flood_1000_and_health_snapshot_read_only() {
        // Council 311 survivor 2: 1000 refusals + 1000 duplicates
        // journal a bounded number of entries with exact totals.
        for reason in ["secure_link_silent", "duplicate"] {
            let mut g = RefusalCoalescer::new();
            let mut journals = 0u64;
            let mut journaled_coalesced = 0u64;
            for _ in 0..1000 {
                if let RefusalDecision::Journal { coalesced, .. } = g.observe(reason, 1000) {
                    journals += 1;
                    journaled_coalesced += coalesced;
                }
            }
            assert_eq!(journals, 10, "{reason}: 1 first + 9 re-journals");
            assert_eq!(journaled_coalesced, 900);
            let h = g.health_snapshot();
            assert_eq!(h, g.health_snapshot());
            assert_eq!(h.total_refused, 1000);
            assert_eq!(h.total_suppressed, 999);
            assert_eq!(h.pending_suppressed, 99);
            assert_eq!(h.per_reason, vec![(reason.to_string(), 1000)]);
            assert_eq!(h.last_reason.as_deref(), Some(reason));
            assert_eq!(g.flush(), 99);
            assert_eq!(1 + journaled_coalesced + 99, 1000);
        }
        // Distinct-reason flood: tracking cap holds, overflow is
        // named and exact, nothing is silently dropped.
        let mut g = RefusalCoalescer::new();
        for i in 0..100 {
            let reason = format!("reason_{i}");
            assert!(matches!(
                g.observe(&reason, 1000),
                RefusalDecision::Journal { .. }
            ));
        }
        let h = g.health_snapshot();
        assert_eq!(h.per_reason.len(), MAX_TRACKED_REASONS);
        assert_eq!(h.overflow_reason_total, 100 - MAX_TRACKED_REASONS as u64);
        let tracked: u64 = h.per_reason.iter().map(|(_, c)| c).sum();
        assert_eq!(tracked + h.overflow_reason_total, 100);
        // Council 338: hostile reason strings are bounded and
        // control characters neutralised in stored keys.
        let mut g = RefusalCoalescer::new();
        let hostile = format!("bad\nreason\t{}", "x".repeat(500));
        g.observe(&hostile, 1000);
        let h = g.health_snapshot();
        assert_eq!(h.per_reason.len(), 1);
        assert!(h.per_reason[0].0.chars().count() <= MAX_REASON_CHARS);
        assert!(!h.per_reason[0].0.chars().any(|c| c.is_control()));
        assert_eq!(h.last_reason, Some(h.per_reason[0].0.clone()));
    }
}
