//! Initiative + scheduled tasks — SHADOW deterministic core
//! (council 2026-12-14, adopted by Yassin 2026-12-14; cycle 441).
//!
//! Two separated responsibilities, divorce-tested below:
//! - [`Scheduler`] owns time, occurrence identity, misfire policy
//!   and duplicate prevention. It never judges worth.
//! - [`InitiativeGate`] owns worth, attention tier and cooldown.
//!   It never owns time and never permits anything.
//!
//! Binding laws from the council synthesis:
//! - Due never means permitted; worth never means permitted. The
//!   only output is a shadow receipt for measurement — there is
//!   deliberately no `Permitted`/`Execute` variant anywhere here.
//!   Guardian/confirmation gates stay independent; Hand closed.
//! - Shadow/read-only first: no adoption, no percentage raise, no
//!   central bus. Demand is measured from receipts before any
//!   adoption decision.
//! - Wake-from-sleep off by default, opt-in per task.
//! - Misfire is conservative: coalesce / skip-and-report / ask.
//!   Unbounded catch-up never happens (hard cap per task).
//! - Learning may tune ranking/timing visibly and reversibly,
//!   never tier or permission — there is no learning input here
//!   that can raise a tier; tier comes only from the task record
//!   Yassin approved.
//! - Escalation by age may raise visibility, never authority:
//!   [`AttentionReceipt::visibility`] grows with age, the decision
//!   kind never does.

use std::collections::HashSet;

/// What to do when occurrences were missed while the machine slept
/// or the agent was down. Conservative by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MisfirePolicy {
    /// Collapse all missed occurrences into one shadow occurrence.
    Coalesce,
    /// Drop missed occurrences, but report how many were dropped.
    SkipAndReport,
    /// Surface one receipt asking Yassin; never act on the rest.
    Ask,
}

/// Attention tier, set only by the approved task record. Age and
/// learning can never raise it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Quiet,
    Normal,
    Urgent,
}

/// One scheduled task record (as approved; who may create/modify
/// records and ledger retention are arrival design items named in
/// the council conditions — this shadow core only reads records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRecord {
    pub id: String,
    /// First due time, unix seconds.
    pub first_due_secs: u64,
    /// Repeat interval; 0 = one-shot.
    pub interval_secs: u64,
    pub misfire: MisfirePolicy,
    /// Wake-from-sleep opt-in. Default false; only an explicit
    /// per-task opt-in in the record may set it.
    pub wake_opt_in: bool,
    pub tier: Tier,
    /// Minimum seconds between two surfaced receipts for this task.
    pub cooldown_secs: u64,
    /// Worth score 0..=100 from the proposer. Worth is not
    /// permission; below the gate floor the receipt is suppressed.
    pub worth: u8,
}

impl TaskRecord {
    pub fn new(id: &str, first_due_secs: u64) -> Self {
        TaskRecord {
            id: id.to_string(),
            first_due_secs,
            interval_secs: 0,
            misfire: MisfirePolicy::SkipAndReport,
            wake_opt_in: false, // off by default, always
            tier: Tier::Normal,
            cooldown_secs: 0,
            worth: 50,
        }
    }
}

/// One occurrence identity: task + scheduled time. The same
/// occurrence can never be emitted twice (duplicate prevention),
/// even across restarts if the seen set is persisted by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OccurrenceId {
    pub task_id: String,
    pub scheduled_for_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    pub id: OccurrenceId,
    /// How many missed occurrences this one stands for (>=1).
    /// Coalesce folds them here instead of emitting each.
    pub folded: u64,
    /// True when this occurrence was missed and policy applied.
    pub was_misfire: bool,
    pub wake_opt_in: bool,
}

/// Scheduler: time/occurrence/misfire/dedup only. Knows nothing
/// about worth, tier or permission — divorce test proves it runs
/// with the gate deleted.
#[derive(Debug, Default)]
pub struct Scheduler {
    seen: HashSet<OccurrenceId>,
}

impl Scheduler {
    /// Hard cap: one poll never emits more than this many
    /// occurrences for one task, whatever the backlog. Unbounded
    /// catch-up is structurally impossible.
    pub const MAX_PER_POLL: usize = 4;

    pub fn new() -> Self {
        Scheduler { seen: HashSet::new() }
    }

    /// Restore persisted seen-identities after a restart so an
    /// occurrence already receipted is never re-emitted.
    pub fn restore_seen(&mut self, ids: impl IntoIterator<Item = OccurrenceId>) {
        self.seen.extend(ids);
    }

    pub fn seen_snapshot(&self) -> Vec<OccurrenceId> {
        self.seen.iter().cloned().collect()
    }

    /// Occurrences due at `now_secs` for one task, misfire policy
    /// applied, duplicates suppressed. Pure bookkeeping: emitting
    /// an occurrence grants nothing.
    pub fn poll(&mut self, task: &TaskRecord, now_secs: u64) -> PollOutcome {
        let mut out = PollOutcome::default();
        if now_secs < task.first_due_secs {
            return out;
        }
        // All scheduled times <= now.
        let mut times: Vec<u64> = Vec::new();
        let mut t = task.first_due_secs;
        loop {
            times.push(t);
            if task.interval_secs == 0 {
                break;
            }
            match t.checked_add(task.interval_secs) {
                Some(next) if next <= now_secs => t = next,
                _ => break,
            }
            // Backlog scan is bounded too: beyond the cap we only
            // need the count, computed arithmetically below.
            if times.len() > Self::MAX_PER_POLL + 1 {
                break;
            }
        }
        let total_due: u64 = if task.interval_secs == 0 {
            1
        } else {
            1 + (now_secs - task.first_due_secs) / task.interval_secs
        };
        let fresh: Vec<u64> = times
            .into_iter()
            .filter(|&s| {
                !self.seen.contains(&OccurrenceId {
                    task_id: task.id.clone(),
                    scheduled_for_secs: s,
                })
            })
            .collect();
        // The newest scheduled time is "on time" if it is within
        // one interval (or the task is one-shot); older ones are
        // misfires. A one-shot long past due is a misfire too.
        let latest = if task.interval_secs == 0 {
            task.first_due_secs
        } else {
            task.first_due_secs + (total_due - 1) * task.interval_secs
        };
        // Latest already handled (emitted, folded, asked or
        // skip-reported): the whole backlog up to it is settled,
        // never re-emitted or re-reported.
        if self.seen.contains(&OccurrenceId {
            task_id: task.id.clone(),
            scheduled_for_secs: latest,
        }) {
            return out;
        }
        if fresh.is_empty() && total_due <= (Self::MAX_PER_POLL as u64 + 1) {
            return out; // everything due was already emitted
        }
        let on_time = now_secs.saturating_sub(latest) < task.interval_secs.max(1)
            && total_due == fresh.len() as u64;
        if on_time {
            for s in fresh.into_iter().take(Self::MAX_PER_POLL) {
                out.occurrences.push(self.emit(task, s, 1, false));
            }
            return out;
        }
        // Misfire path: conservative, capped, always reported.
        let missed = total_due.max(fresh.len() as u64);
        match task.misfire {
            MisfirePolicy::Coalesce => {
                out.occurrences.push(self.emit(task, latest, missed, true));
            }
            MisfirePolicy::SkipAndReport => {
                out.skipped_reported = missed;
                // Mark the latest seen so the same backlog is not
                // re-reported every poll; the report is the receipt.
                self.seen.insert(OccurrenceId {
                    task_id: task.id.clone(),
                    scheduled_for_secs: latest,
                });
            }
            MisfirePolicy::Ask => {
                out.ask = Some(self.emit(task, latest, missed, true));
            }
        }
        out
    }

    fn emit(&mut self, task: &TaskRecord, at: u64, folded: u64, was_misfire: bool) -> Occurrence {
        let id = OccurrenceId { task_id: task.id.clone(), scheduled_for_secs: at };
        self.seen.insert(id.clone());
        Occurrence { id, folded, was_misfire, wake_opt_in: task.wake_opt_in }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PollOutcome {
    pub occurrences: Vec<Occurrence>,
    /// Misfires dropped under SkipAndReport — reported, never silent.
    pub skipped_reported: u64,
    /// Misfire under Ask policy: one receipt, Yassin decides.
    pub ask: Option<Occurrence>,
}

/// Shadow decision kinds. Note what is absent: no Permitted, no
/// Execute. Worth and due-ness can only ever produce a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowDecision {
    /// Worth below floor: measured, not surfaced.
    SuppressedLowWorth,
    /// Inside cooldown: measured, not surfaced again yet.
    SuppressedCooldown,
    /// Would surface to Yassin at this tier (shadow: only logged).
    WouldSurface,
    /// Misfire ask: would ask Yassin what to do (shadow: logged).
    WouldAsk,
}

/// Attention-debt receipt (council survivor): every shadow
/// decision leaves one, so demand and debt are measurable before
/// any adoption. Age raises visibility only, never authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionReceipt {
    pub occurrence: OccurrenceId,
    pub decision: ShadowDecision,
    pub tier: Tier,
    pub worth: u8,
    /// Seconds this occurrence waited before the receipt.
    pub age_secs: u64,
    /// 0 = silent log, 1 = island glance, 2 = island alert.
    /// Grows with age within the tier; decision kind never grows.
    pub visibility: u8,
    pub folded: u64,
}

/// Initiative gate: worth/attention/tier/cooldown only. Knows
/// nothing about schedules — divorce test proves it runs with the
/// scheduler deleted.
#[derive(Debug)]
pub struct InitiativeGate {
    worth_floor: u8,
    last_surfaced: std::collections::HashMap<String, u64>,
}

impl InitiativeGate {
    pub fn new(worth_floor: u8) -> Self {
        InitiativeGate { worth_floor, last_surfaced: std::collections::HashMap::new() }
    }

    /// Judge one occurrence. `ask` occurrences bypass worth (a
    /// misfire question is Yassin's to answer) but never cooldown
    /// spam: repeated asks inside cooldown are suppressed.
    pub fn judge(&mut self, task: &TaskRecord, occ: &Occurrence, ask: bool, now_secs: u64) -> AttentionReceipt {
        let age_secs = now_secs.saturating_sub(occ.id.scheduled_for_secs);
        let in_cooldown = self
            .last_surfaced
            .get(&task.id)
            .map(|&last| now_secs.saturating_sub(last) < task.cooldown_secs)
            .unwrap_or(false);
        let decision = if in_cooldown {
            ShadowDecision::SuppressedCooldown
        } else if ask {
            ShadowDecision::WouldAsk
        } else if task.worth < self.worth_floor {
            ShadowDecision::SuppressedLowWorth
        } else {
            ShadowDecision::WouldSurface
        };
        if matches!(decision, ShadowDecision::WouldSurface | ShadowDecision::WouldAsk) {
            self.last_surfaced.insert(task.id.clone(), now_secs);
        }
        // Visibility: tier base + age pressure, capped. Authority
        // (decision kind) is untouched by age.
        let base: u8 = match task.tier {
            Tier::Quiet => 0,
            Tier::Normal => 1,
            Tier::Urgent => 2,
        };
        let aged = if age_secs >= 86_400 && base < 2 { base + 1 } else { base };
        AttentionReceipt {
            occurrence: occ.id.clone(),
            decision,
            tier: task.tier,
            worth: task.worth,
            age_secs,
            visibility: aged,
            folded: occ.folded,
        }
    }
}

/// Shadow core wiring the two halves. Still shadow: receipts only,
/// nothing executes, nothing wakes the machine (wake_opt_in is
/// carried on the occurrence for arrival measurement, never acted
/// on here).
#[derive(Debug)]
pub struct ShadowCore {
    pub scheduler: Scheduler,
    pub gate: InitiativeGate,
    pub receipts: Vec<AttentionReceipt>,
}

impl ShadowCore {
    pub fn new(worth_floor: u8) -> Self {
        ShadowCore { scheduler: Scheduler::new(), gate: InitiativeGate::new(worth_floor), receipts: Vec::new() }
    }

    /// One shadow tick over approved task records. Returns the
    /// receipts minted this tick (also kept for demand measurement).
    pub fn tick(&mut self, tasks: &[TaskRecord], now_secs: u64) -> Vec<AttentionReceipt> {
        let mut minted = Vec::new();
        for task in tasks {
            let outcome = self.scheduler.poll(task, now_secs);
            for occ in &outcome.occurrences {
                minted.push(self.gate.judge(task, occ, false, now_secs));
            }
            if let Some(occ) = &outcome.ask {
                minted.push(self.gate.judge(task, occ, true, now_secs));
            }
            if outcome.skipped_reported > 0 {
                // Skipped misfires still leave a debt receipt:
                // silent dropping is forbidden.
                minted.push(AttentionReceipt {
                    occurrence: OccurrenceId {
                        task_id: task.id.clone(),
                        scheduled_for_secs: now_secs,
                    },
                    decision: ShadowDecision::SuppressedLowWorth,
                    tier: task.tier,
                    worth: task.worth,
                    age_secs: 0,
                    visibility: 0,
                    folded: outcome.skipped_reported,
                });
            }
        }
        self.receipts.extend(minted.iter().cloned());
        minted
    }

    /// Attention debt: occurrences that would have surfaced or
    /// asked, still unacknowledged in shadow measurement.
    pub fn attention_debt(&self) -> usize {
        self.receipts
            .iter()
            .filter(|r| matches!(r.decision, ShadowDecision::WouldSurface | ShadowDecision::WouldAsk))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hourly() -> TaskRecord {
        let mut t = TaskRecord::new("rent-check", 1_000);
        t.interval_secs = 3_600;
        t
    }

    #[test]
    fn divorce_scheduler_without_gate() {
        // Scheduler alone: due, dedup, misfire — no worth anywhere.
        let mut s = Scheduler::new();
        let t = hourly();
        let out = s.poll(&t, 1_000);
        assert_eq!(out.occurrences.len(), 1);
        assert!(!out.occurrences[0].was_misfire);
        // Same poll again: duplicate prevented.
        assert!(s.poll(&t, 1_000).occurrences.is_empty());
        // Restart with restored seen-set: still no duplicate.
        let mut s2 = Scheduler::new();
        s2.restore_seen(s.seen_snapshot());
        assert!(s2.poll(&t, 1_000).occurrences.is_empty());
    }

    #[test]
    fn divorce_gate_without_scheduler() {
        // Gate alone: worth/cooldown/tier — no schedule anywhere.
        let mut g = InitiativeGate::new(30);
        let mut t = TaskRecord::new("idea", 0);
        t.worth = 10;
        let occ = Occurrence {
            id: OccurrenceId { task_id: "idea".into(), scheduled_for_secs: 0 },
            folded: 1,
            was_misfire: false,
            wake_opt_in: false,
        };
        assert_eq!(g.judge(&t, &occ, false, 10).decision, ShadowDecision::SuppressedLowWorth);
        t.worth = 90;
        t.cooldown_secs = 600;
        assert_eq!(g.judge(&t, &occ, false, 20).decision, ShadowDecision::WouldSurface);
        assert_eq!(g.judge(&t, &occ, false, 30).decision, ShadowDecision::SuppressedCooldown);
        assert_eq!(g.judge(&t, &occ, false, 700).decision, ShadowDecision::WouldSurface);
    }

    #[test]
    fn misfire_policies_are_conservative_and_capped() {
        // 100 hourly occurrences missed.
        let now = 1_000 + 100 * 3_600;
        let mut t = hourly();
        t.misfire = MisfirePolicy::Coalesce;
        let out = Scheduler::new().poll(&t, now);
        assert_eq!(out.occurrences.len(), 1); // folded, not 101
        assert!(out.occurrences[0].folded >= 100);
        assert!(out.occurrences[0].was_misfire);

        t.misfire = MisfirePolicy::SkipAndReport;
        let mut s = Scheduler::new();
        let out = s.poll(&t, now);
        assert!(out.occurrences.is_empty());
        assert!(out.skipped_reported >= 100); // reported, never silent
        assert_eq!(s.poll(&t, now).skipped_reported, 0); // not re-reported

        t.misfire = MisfirePolicy::Ask;
        let out = Scheduler::new().poll(&t, now);
        assert!(out.ask.is_some());
        assert!(out.occurrences.is_empty());
    }

    #[test]
    fn wake_off_by_default_and_due_never_permits() {
        let t = TaskRecord::new("x", 0);
        assert!(!t.wake_opt_in);
        let mut core = ShadowCore::new(0);
        let receipts = core.tick(&[t], 0);
        assert_eq!(receipts.len(), 1);
        // The strongest shadow outcome is WouldSurface — there is
        // no permitted/execute state to reach.
        assert_eq!(receipts[0].decision, ShadowDecision::WouldSurface);
        assert_eq!(core.attention_debt(), 1);
    }

    #[test]
    fn age_raises_visibility_never_authority() {
        let mut g = InitiativeGate::new(0);
        let mut t = TaskRecord::new("old", 0);
        t.tier = Tier::Quiet;
        let occ = Occurrence {
            id: OccurrenceId { task_id: "old".into(), scheduled_for_secs: 0 },
            folded: 1,
            was_misfire: true,
            wake_opt_in: false,
        };
        let young = g.judge(&t, &occ, false, 60);
        let old = g.judge(&t, &occ, false, 200_000);
        assert_eq!(young.visibility, 0);
        assert_eq!(old.visibility, 1); // more visible…
        assert_eq!(young.decision, old.decision); // …same authority
        assert_eq!(old.tier, Tier::Quiet); // tier never raised by age
    }
}
