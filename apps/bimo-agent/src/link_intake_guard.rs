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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalDecision {
    /// Journal + alert now. `coalesced` is the exact number of
    /// suppressed repeats folded into this entry (0 for a first).
    Journal { coalesced: u64 },
    /// Suppress journal + alert; the repeat is counted exactly.
    Suppress,
}

#[derive(Debug, Default)]
pub struct RefusalCoalescer {
    last_reason: Option<String>,
    pending_suppressed: u64,
    total_refused: u64,
    total_suppressed: u64,
}

impl RefusalCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, reason: &str) -> RefusalDecision {
        self.total_refused += 1;
        match &self.last_reason {
            Some(last) if last == reason => {
                self.pending_suppressed += 1;
                self.total_suppressed += 1;
                if self.pending_suppressed >= JOURNAL_EVERY {
                    let coalesced = self.pending_suppressed;
                    self.pending_suppressed = 0;
                    RefusalDecision::Journal { coalesced }
                } else {
                    RefusalDecision::Suppress
                }
            }
            _ => {
                // First refusal ever, or a reason change: journal
                // now, carrying any pending suppressed count of
                // the previous reason so no count is ever lost.
                let coalesced = self.pending_suppressed;
                self.pending_suppressed = 0;
                self.last_reason = Some(reason.to_string());
                RefusalDecision::Journal { coalesced }
            }
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_refusal_always_journals_and_repeats_coalesce_exactly() {
        let mut g = RefusalCoalescer::new();
        assert_eq!(
            g.observe("secure_link_silent"),
            RefusalDecision::Journal { coalesced: 0 }
        );
        // 250 repeats: journal at repeat 100 and 200 with exact
        // coalesced counts, suppress the rest, flush the tail.
        let mut journaled_coalesced = 0u64;
        let mut journals = 0u64;
        for _ in 0..250 {
            if let RefusalDecision::Journal { coalesced } = g.observe("secure_link_silent") {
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
            g.observe("malformed_envelope_json"),
            RefusalDecision::Journal { coalesced: 0 }
        );
        for _ in 0..7 {
            assert_eq!(
                g.observe("malformed_envelope_json"),
                RefusalDecision::Suppress
            );
        }
        // New reason: journals immediately, carrying the 7 pending.
        assert_eq!(
            g.observe("envelope_too_large"),
            RefusalDecision::Journal { coalesced: 7 }
        );
        // Returning to the old reason is a change again, not a
        // suppressed repeat of the distant past.
        assert_eq!(
            g.observe("malformed_envelope_json"),
            RefusalDecision::Journal { coalesced: 0 }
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
            assert!(matches!(g.observe(reason), RefusalDecision::Journal { .. }));
        }
        assert_eq!(g.total_suppressed(), 0);
    }
}
