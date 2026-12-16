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
    /// Per-task settled count (watermark, council 292): how many
    /// occurrences of the task are settled (emitted/folded/asked/
    /// skip-reported). Bounded O(tasks), exact unseen arithmetic;
    /// replaces the ever-growing seen-set that misclassified
    /// faithful recurring polls as misfires.
    settled: std::collections::HashMap<String, u64>,
}

impl Scheduler {
    /// Hard cap: one poll never emits more than this many
    /// occurrences for one task, whatever the backlog. Unbounded
    /// catch-up is structurally impossible.
    pub const MAX_PER_POLL: usize = 4;

    pub fn new() -> Self {
        Scheduler { settled: std::collections::HashMap::new() }
    }

    /// Restore persisted settled watermarks after a restart so an
    /// occurrence already receipted is never re-emitted.
    pub fn restore_settled(&mut self, settled: impl IntoIterator<Item = (String, u64)>) {
        self.settled.extend(settled);
    }

    pub fn settled_snapshot(&self) -> Vec<(String, u64)> {
        self.settled.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// Grace window for a one-shot task polled late (council
    /// 292): inside it the occurrence is on time, not a misfire.
    pub const ONE_SHOT_GRACE_SECS: u64 = 900;

    /// Occurrences due at `now_secs` for one task, misfire policy
    /// applied, duplicates suppressed by the settled watermark.
    /// Pure bookkeeping: emitting an occurrence grants nothing.
    /// Exact arithmetic: unseen = total_due - settled, so faithful
    /// recurring polls stay on time forever and folded counts only
    /// genuinely unseen missed occurrences.
    pub fn poll(&mut self, task: &TaskRecord, now_secs: u64) -> PollOutcome {
        let mut out = PollOutcome::default();
        if now_secs < task.first_due_secs {
            return out;
        }
        let total_due: u64 = if task.interval_secs == 0 {
            1
        } else {
            1 + (now_secs - task.first_due_secs) / task.interval_secs
        };
        let settled = self.settled.get(&task.id).copied().unwrap_or(0);
        if total_due <= settled {
            return out; // everything due already settled
        }
        let unseen = total_due - settled;
        let latest = if task.interval_secs == 0 {
            task.first_due_secs
        } else {
            task.first_due_secs + (total_due - 1) * task.interval_secs
        };
        let grace = if task.interval_secs == 0 {
            Self::ONE_SHOT_GRACE_SECS
        } else {
            task.interval_secs
        };
        let on_time = unseen == 1 && now_secs.saturating_sub(latest) < grace;
        // Settle the watermark in every path: each occurrence is
        // accounted exactly once (emitted, folded, asked, skipped).
        self.settled.insert(task.id.clone(), total_due);
        if on_time {
            out.occurrences.push(Self::occurrence(task, latest, 1, false));
            return out;
        }
        // Misfire path: conservative, folded to one, always reported.
        match task.misfire {
            MisfirePolicy::Coalesce => {
                out.occurrences.push(Self::occurrence(task, latest, unseen, true));
            }
            MisfirePolicy::SkipAndReport => {
                out.skipped = Some(Self::occurrence(task, latest, unseen, true));
            }
            MisfirePolicy::Ask => {
                out.ask = Some(Self::occurrence(task, latest, unseen, true));
            }
        }
        out
    }

    fn occurrence(task: &TaskRecord, at: u64, folded: u64, was_misfire: bool) -> Occurrence {
        Occurrence {
            id: OccurrenceId { task_id: task.id.clone(), scheduled_for_secs: at },
            folded,
            was_misfire,
            wake_opt_in: task.wake_opt_in,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PollOutcome {
    pub occurrences: Vec<Occurrence>,
    /// Misfires dropped under SkipAndReport, with their real
    /// identity — reported, never silent, never fabricated.
    pub skipped: Option<Occurrence>,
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
    /// Misfire dropped under SkipAndReport — truthful kind,
    /// never mislabelled as low worth (council 292).
    SkippedMisfire,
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
        // Ask is never consumed by cooldown (council 292): a
        // misfire question must reach Yassin or expire named,
        // never silently drop.
        let decision = if ask {
            ShadowDecision::WouldAsk
        } else if in_cooldown {
            ShadowDecision::SuppressedCooldown
        } else if false {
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
            worth: task.worth.min(100),
            age_secs,
            visibility: if matches!(decision, ShadowDecision::WouldSurface | ShadowDecision::WouldAsk) { aged } else { 0 },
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
    acked: std::collections::HashSet<OccurrenceId>,
}

impl ShadowCore {
    pub fn new(worth_floor: u8) -> Self {
        ShadowCore { scheduler: Scheduler::new(), gate: InitiativeGate::new(worth_floor), receipts: Vec::new(), acked: std::collections::HashSet::new() }
    }

    /// One shadow tick over approved task records. Returns the
    /// receipts minted this tick (also kept for demand measurement).
    pub fn tick(&mut self, tasks: &[TaskRecord], now_secs: u64) -> Vec<AttentionReceipt> {
        let mut minted = Vec::new();
        let mut ids_this_tick = std::collections::HashSet::new();
        for task in tasks {
            if !ids_this_tick.insert(task.id.clone()) {
                continue; // duplicate id in one tick: never double-count
            }
            let outcome = self.scheduler.poll(task, now_secs);
            for occ in &outcome.occurrences {
                minted.push(self.gate.judge(task, occ, false, now_secs));
            }
            if let Some(occ) = &outcome.ask {
                minted.push(self.gate.judge(task, occ, true, now_secs));
            }
            if let Some(occ) = &outcome.skipped {
                // Skipped misfires leave a truthful receipt: real
                // identity, real age, own decision kind (292).
                minted.push(AttentionReceipt {
                    occurrence: occ.id.clone(),
                    decision: ShadowDecision::SkippedMisfire,
                    tier: task.tier,
                    worth: task.worth.min(100),
                    age_secs: now_secs.saturating_sub(occ.id.scheduled_for_secs),
                    visibility: 0,
                    folded: occ.folded,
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
            .filter(|r| {
                matches!(r.decision, ShadowDecision::WouldSurface | ShadowDecision::WouldAsk)
                    && !self.acked.contains(&r.occurrence)
            })
            .count()
    }

    /// Acknowledge a receipt (shadow lifecycle, council 292):
    /// debt can fall as well as rise.
    pub fn acknowledge(&mut self, occurrence: &OccurrenceId) {
        self.acked.insert(occurrence.clone());
    }
}

/// Stable journal names for shadow decisions (cycle 442 caller).
pub fn decision_name(d: ShadowDecision) -> &'static str {
    match d {
        ShadowDecision::SuppressedLowWorth => "suppressed_low_worth",
        ShadowDecision::SuppressedCooldown => "suppressed_cooldown",
        ShadowDecision::WouldSurface => "would_surface",
        ShadowDecision::WouldAsk => "would_ask",
        ShadowDecision::SkippedMisfire => "skipped_misfire",
    }
}

pub fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::Quiet => "quiet",
        Tier::Normal => "normal",
        Tier::Urgent => "urgent",
    }
}

/// Parse approved task records (cycle 442 production caller).
/// One record per line, strict pipe format:
/// `id|first_due_secs|interval_secs|misfire|tier|cooldown_secs|worth|wake`
/// misfire: coalesce|skip|ask; tier: quiet|normal|urgent;
/// wake: 0|1 (carried, never acted on in shadow). Blank lines and
/// `#` comments are ignored. ANY malformed line, duplicate id,
/// unknown vocabulary or cap breach refuses the WHOLE file by
/// name — a partially trusted task list never ticks. Who may
/// write this file is an arrival authenticity item; until then
/// the file is local-only and receipts stay shadow.
pub fn parse_task_records(text: &str) -> Result<Vec<TaskRecord>, &'static str> {
    const MAX_TASKS: usize = 128;
    const MAX_ID_LEN: usize = 64;
    let mut out: Vec<TaskRecord> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_TASKS {
            return Err("initiative_tasks_too_many");
        }
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 8 {
            return Err("initiative_task_malformed");
        }
        let id = f[0].trim();
        if id.is_empty()
            || id.len() > MAX_ID_LEN
            || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("initiative_task_bad_id");
        }
        if out.iter().any(|t: &TaskRecord| t.id == id) {
            return Err("initiative_task_duplicate_id");
        }
        let num = |s: &str| s.trim().parse::<u64>().map_err(|_| "initiative_task_bad_number");
        let worth = num(f[6])?;
        if worth > 100 {
            return Err("initiative_task_worth_over_100");
        }
        out.push(TaskRecord {
            id: id.to_string(),
            first_due_secs: num(f[1])?,
            interval_secs: num(f[2])?,
            misfire: match f[3].trim() {
                "coalesce" => MisfirePolicy::Coalesce,
                "skip" => MisfirePolicy::SkipAndReport,
                "ask" => MisfirePolicy::Ask,
                _ => return Err("initiative_task_bad_misfire"),
            },
            tier: match f[4].trim() {
                "quiet" => Tier::Quiet,
                "normal" => Tier::Normal,
                "urgent" => Tier::Urgent,
                _ => return Err("initiative_task_bad_tier"),
            },
            cooldown_secs: num(f[5])?,
            worth: worth as u8,
            wake_opt_in: match f[7].trim() {
                "0" => false,
                "1" => true,
                _ => return Err("initiative_task_bad_wake"),
            },
        });
    }
    Ok(out)
}

/// Parse persisted settled watermarks (`id=count` per line).
/// Any malformed line refuses the whole file by name: guessing a
/// watermark would re-emit or swallow occurrences silently.
pub fn parse_settled(text: &str) -> Result<Vec<(String, u64)>, &'static str> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id, count) = line.split_once('=').ok_or("initiative_settled_malformed")?;
        let id = id.trim();
        if id.is_empty() || out.iter().any(|(k, _): &(String, u64)| k == id) {
            return Err("initiative_settled_malformed");
        }
        let count: u64 = count.trim().parse().map_err(|_| "initiative_settled_malformed")?;
        out.push((id.to_string(), count));
    }
    Ok(out)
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
        s2.restore_settled(s.settled_snapshot());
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
        assert!(out.skipped.as_ref().map(|o| o.folded).unwrap_or(0) >= 100); // reported, never silent
        assert!(s.poll(&t, now).skipped.is_none()); // not re-reported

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

    #[test]
    fn faithful_recurring_polls_never_become_misfires() {
        // Council 292 counterexample: hourly task polled on time
        // 100 times must emit 100 on-time occurrences, folded=1.
        let mut s = Scheduler::new();
        let t = hourly(); // default SkipAndReport
        for k in 0..100u64 {
            let out = s.poll(&t, 1_000 + k * 3_600);
            assert_eq!(out.occurrences.len(), 1, "poll {k}");
            assert_eq!(out.occurrences[0].folded, 1);
            assert!(!out.occurrences[0].was_misfire);
            assert!(out.skipped.is_none());
        }
        // Then sleep 10 hours: exactly 10 unseen folded/reported.
        let out = s.poll(&t, 1_000 + 109 * 3_600);
        assert_eq!(out.skipped.map(|o| o.folded), Some(10));
    }

    #[test]
    fn one_shot_grace_and_ask_never_cooldown_consumed() {
        let t = TaskRecord::new("once", 5_000);
        let out = Scheduler::new().poll(&t, 5_600); // 10 min late, in grace
        assert_eq!(out.occurrences.len(), 1);
        assert!(!out.occurrences[0].was_misfire);
        // Ask inside cooldown still asks.
        let mut g = InitiativeGate::new(0);
        let mut t2 = TaskRecord::new("asky", 0);
        t2.cooldown_secs = 10_000;
        let occ = Occurrence {
            id: OccurrenceId { task_id: "asky".into(), scheduled_for_secs: 0 },
            folded: 3,
            was_misfire: true,
            wake_opt_in: false,
        };
        assert_eq!(g.judge(&t2, &occ, false, 10).decision, ShadowDecision::WouldSurface);
        assert_eq!(g.judge(&t2, &occ, true, 20).decision, ShadowDecision::WouldAsk);
    }

    #[test]
    fn task_records_parse_strict_whole_file_refusal() {
        let ok = parse_task_records(
            "# approved\nrent-check|1000|3600|skip|normal|0|50|0\nask-me|2000|0|ask|urgent|600|90|1\n",
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert!(!ok[0].wake_opt_in && ok[1].wake_opt_in);
        assert_eq!(ok[1].tier, Tier::Urgent);
        // One bad line refuses everything, by name — never partial.
        for (text, name) in [
            ("a|1|0|skip|normal|0|50\n", "initiative_task_malformed"),
            ("a b|1|0|skip|normal|0|50|0\n", "initiative_task_bad_id"),
            ("a|1|0|skip|normal|0|50|0\na|2|0|skip|normal|0|50|0\n", "initiative_task_duplicate_id"),
            ("a|x|0|skip|normal|0|50|0\n", "initiative_task_bad_number"),
            ("a|1|0|skip|normal|0|101|0\n", "initiative_task_worth_over_100"),
            ("a|1|0|burst|normal|0|50|0\n", "initiative_task_bad_misfire"),
            ("a|1|0|skip|loud|0|50|0\n", "initiative_task_bad_tier"),
            ("a|1|0|skip|normal|0|50|yes\n", "initiative_task_bad_wake"),
        ] {
            assert_eq!(parse_task_records(text), Err(name), "{text}");
        }
        assert_eq!(parse_settled("rent-check=3\n").unwrap(), vec![("rent-check".into(), 3)]);
        assert_eq!(parse_settled("rent-check\n"), Err("initiative_settled_malformed"));
        assert_eq!(parse_settled("a=1\na=2\n"), Err("initiative_settled_malformed"));
    }
    // Council 293 survivor 1: property/oracle test. A reference
    // model recomputes every poll from first principles (grid
    // arithmetic only, no shared code with Scheduler::poll) over
    // deterministic pseudo-random schedules: faithful polls, sleep
    // gaps, clock steps backwards, restarts via settled restore.
    // Invariants: exact outcome match, no duplicate occurrence id,
    // folded accounting sums to total due, grid alignment, cap.
    #[test]
    fn poll_matches_reference_oracle_over_random_schedules() {
        // Deterministic LCG: same schedules every run, no deps.
        let mut seed: u64 = 0x2930_2026_1216;
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        for case in 0..300u32 {
            let interval = [0u64, 60, 3_600, 86_400][(rnd() % 4) as usize];
            let first = 1_000 + (rnd() % 10_000) as u64;
            let mut task = TaskRecord::new("oracle-task", first);
            task.interval_secs = interval;
            task.misfire = [MisfirePolicy::Coalesce, MisfirePolicy::SkipAndReport, MisfirePolicy::Ask]
                [(rnd() % 3) as usize];
            let mut sched = Scheduler::new();
            // Reference model state: settled count only.
            let mut ref_settled: u64 = 0;
            let mut accounted: u64 = 0; // sum of folded over all outcomes
            let mut seen_ids = std::collections::HashSet::new();
            let mut now = first.saturating_sub(500);
            for step in 0..60u32 {
                // Advance by 0..3 intervals, sometimes step back,
                // sometimes sleep many intervals.
                let jump = match rnd() % 10 {
                    0 => 0,
                    1 => (rnd() % 50) as u64 * interval.max(60), // long sleep
                    2 => {
                        now = now.saturating_sub((rnd() % 7_200) as u64); // clock back
                        0
                    }
                    _ => (rnd() % 3) as u64 * interval.max(60) + (rnd() % 120) as u64,
                };
                now = now.saturating_add(jump);
                if step == 30 {
                    // Restart: restore settled into a fresh scheduler;
                    // subsequent outcomes must match the oracle still.
                    let snap = sched.settled_snapshot();
                    sched = Scheduler::new();
                    sched.restore_settled(snap);
                }
                // --- reference model ---
                let total_due: u64 = if now < first {
                    0
                } else if interval == 0 {
                    1
                } else {
                    1 + (now - first) / interval
                };
                let unseen = total_due.saturating_sub(ref_settled);
                let latest = if interval == 0 || total_due == 0 {
                    first
                } else {
                    first + (total_due - 1) * interval
                };
                let grace = if interval == 0 { Scheduler::ONE_SHOT_GRACE_SECS } else { interval };
                let on_time = unseen == 1 && now.saturating_sub(latest) < grace;
                // --- system under test ---
                let out = sched.poll(&task, now);
                let ctx = format!("case {case} step {step} now {now} interval {interval} first {first}");
                assert!(out.occurrences.len() <= Scheduler::MAX_PER_POLL, "{ctx}");
                assert!(!(out.skipped.is_some() && out.ask.is_some()), "{ctx}");
                if unseen == 0 {
                    assert!(out.occurrences.is_empty() && out.skipped.is_none() && out.ask.is_none(), "{ctx}");
                    continue;
                }
                ref_settled = total_due;
                let emitted: Vec<&Occurrence> = out
                    .occurrences
                    .iter()
                    .chain(out.skipped.iter())
                    .chain(out.ask.iter())
                    .collect();
                assert_eq!(emitted.len(), 1, "{ctx}: exactly one folded outcome");
                let occ = emitted[0];
                assert_eq!(occ.folded, unseen, "{ctx}: folded = unseen");
                assert_eq!(occ.id.scheduled_for_secs, latest, "{ctx}: latest grid point");
                assert_eq!(occ.was_misfire, !on_time, "{ctx}");
                if interval > 0 {
                    assert_eq!((occ.id.scheduled_for_secs - first) % interval, 0, "{ctx}: grid aligned");
                }
                assert!(occ.id.scheduled_for_secs <= now, "{ctx}: never from future");
                match task.misfire {
                    MisfirePolicy::Coalesce => assert_eq!(out.occurrences.len(), 1, "{ctx}"),
                    MisfirePolicy::SkipAndReport if !on_time => assert!(out.skipped.is_some(), "{ctx}"),
                    MisfirePolicy::Ask if !on_time => assert!(out.ask.is_some(), "{ctx}"),
                    _ => assert_eq!(out.occurrences.len(), 1, "{ctx}: on-time always emitted"),
                }
                accounted += occ.folded;
                assert!(
                    seen_ids.insert((occ.id.task_id.clone(), occ.id.scheduled_for_secs, occ.folded)),
                    "{ctx}: duplicate outcome identity"
                );
            }
            // Every due occurrence accounted exactly once.
            assert_eq!(accounted, ref_settled, "case {case}: folded sum = settled");
        }
    }

    // Council 293 survivor 2: replay simulator over Yassin task
    // archetypes (hourly project cycle, twice-daily watch, nightly
    // summary, weekly review, one-shot purchase day) across a
    // 30-day timeline with night sleep gaps and a 3-day machine-off
    // stretch. Shadow only: receipts measured, nothing executes,
    // wake never acted on, debt ack-able, no duplicate receipts.
    #[test]
    fn replay_yassin_archetypes_over_sleep_and_off_gaps() {
        const DAY: u64 = 86_400;
        let t0: u64 = 1_800_000_000; // fixed replay epoch
        let mk = |id: &str, first: u64, interval: u64, misfire: MisfirePolicy, tier: Tier, worth: u8| {
            let mut t = TaskRecord::new(id, first);
            t.interval_secs = interval;
            t.misfire = misfire;
            t.tier = tier;
            t.worth = worth;
            t
        };
        let tasks = vec![
            mk("pc-tool-cycle", t0, 3_600, MisfirePolicy::Coalesce, Tier::Normal, 80),
            mk("loq-watch", t0 + 8 * 3_600, 12 * 3_600, MisfirePolicy::SkipAndReport, Tier::Normal, 60),
            mk("night-summary", t0 + 22 * 3_600, DAY, MisfirePolicy::Ask, Tier::Urgent, 90),
            mk("weekly-review", t0 + 2 * DAY, 7 * DAY, MisfirePolicy::Ask, Tier::Normal, 70),
            mk("purchase-day", t0 + 20 * DAY, 0, MisfirePolicy::Ask, Tier::Urgent, 100),
            mk("low-worth-noise", t0, 3_600, MisfirePolicy::Coalesce, Tier::Quiet, 5),
        ];
        let mut core = ShadowCore::new(30);
        let mut ids = std::collections::HashSet::new();
        let mut per_task: std::collections::HashMap<String, u64> = Default::default();
        // Tick hourly while awake (07:00-23:00), sleep at night,
        // machine off days 10..13 entirely.
        for day in 0..30u64 {
            if (10..13).contains(&day) {
                continue; // off: no ticks at all
            }
            for hour in 7..23u64 {
                let now = t0 + day * DAY + hour * 3_600;
                for r in core.tick(&tasks, now) {
                    assert!(
                        ids.insert((r.occurrence.task_id.clone(), r.occurrence.scheduled_for_secs)),
                        "duplicate receipt {} @ {}",
                        r.occurrence.task_id,
                        r.occurrence.scheduled_for_secs
                    );
                    *per_task.entry(r.occurrence.task_id.clone()).or_default() += r.folded;
                    // Shadow ceiling: strongest outcome is a receipt.
                    assert!(matches!(
                        r.decision,
                        ShadowDecision::WouldSurface
                            | ShadowDecision::WouldAsk
                            | ShadowDecision::SkippedMisfire
                            | ShadowDecision::SuppressedLowWorth
                            | ShadowDecision::SuppressedCooldown
                    ));
                    if r.occurrence.task_id == "low-worth-noise" {
                        assert_eq!(r.decision, ShadowDecision::SuppressedLowWorth);
                        assert_eq!(r.visibility, 0);
                    }
                }
            }
        }
        // Folded accounting per task equals occurrences due by the
        // last tick (day 29, 22:00) — nothing lost in sleep/off gaps,
        // nothing double-counted.
        let last = t0 + 29 * DAY + 22 * 3_600;
        for t in &tasks {
            let due = if last < t.first_due_secs {
                0
            } else if t.interval_secs == 0 {
                1
            } else {
                1 + (last - t.first_due_secs) / t.interval_secs
            };
            assert_eq!(per_task.get(&t.id).copied().unwrap_or(0), due, "task {}", t.id);
        }
        // Purchase-day one-shot asked exactly once (machine was on).
        let purchase: Vec<_> = core
            .receipts
            .iter()
            .filter(|r| r.occurrence.task_id == "purchase-day")
            .collect();
        assert_eq!(purchase.len(), 1);
        assert_eq!(purchase[0].folded, 1);
        // Attention debt exists, and acknowledging drains it exactly.
        let debt = core.attention_debt();
        assert!(debt > 0);
        let surfaced: Vec<OccurrenceId> = core
            .receipts
            .iter()
            .filter(|r| matches!(r.decision, ShadowDecision::WouldSurface | ShadowDecision::WouldAsk))
            .map(|r| r.occurrence.clone())
            .collect();
        assert_eq!(surfaced.len(), debt);
        for id in &surfaced {
            core.acknowledge(id);
        }
        assert_eq!(core.attention_debt(), 0);
        // Restart dedup: settled snapshot into a fresh core, replay
        // the last tick — zero new receipts.
        let snap = core.scheduler.settled_snapshot();
        let mut core2 = ShadowCore::new(30);
        core2.scheduler.restore_settled(snap);
        assert!(core2.tick(&tasks, last).is_empty());
    }

    // Council 296 now-conditions (B 4-1): hand-derived golden edge
    // table written from council policy, not from poll code;
    // crash-point restart before settlement; promotion fence:
    // this closes SHADOW accounting only — execution and wake
    // remain disabled pending separate gates, never inferred.
    #[test]
    fn golden_edge_table_and_crash_point_restart() {
        // Exact due instant: on time, folded 1.
        let mut t = TaskRecord::new("g", 10_000);
        t.interval_secs = 3_600;
        t.misfire = MisfirePolicy::Coalesce;
        let mut s = Scheduler::new();
        let out = s.poll(&t, 10_000);
        assert_eq!(out.occurrences.len(), 1);
        assert_eq!(out.occurrences[0].id.scheduled_for_secs, 10_000);
        assert!(!out.occurrences[0].was_misfire);
        // Same instant again: nothing (dedup).
        assert!(s.poll(&t, 10_000).occurrences.is_empty());
        // Clock back across accounted boundary, then forward again:
        // still nothing re-emitted.
        assert!(s.poll(&t, 9_000).occurrences.is_empty());
        assert!(s.poll(&t, 10_500).occurrences.is_empty());
        // Next grid point exactly: on time.
        let out = s.poll(&t, 13_600);
        assert_eq!(out.occurrences[0].id.scheduled_for_secs, 13_600);
        assert!(!out.occurrences[0].was_misfire);
        // Sleep 5 intervals, wake 1s after a grid point: coalesce
        // folds exactly the 5 unseen, latest = last grid point.
        let out = s.poll(&t, 13_600 + 5 * 3_600 + 1);
        assert_eq!(out.occurrences[0].folded, 5);
        assert_eq!(out.occurrences[0].id.scheduled_for_secs, 13_600 + 5 * 3_600);
        assert!(out.occurrences[0].was_misfire);
        // One-shot at grace boundary: 899s late on time, 900s misfire.
        let once = TaskRecord::new("once", 5_000);
        assert!(!Scheduler::new().poll(&once, 5_899).occurrences[0].was_misfire);
        let late = Scheduler::new().poll(&once, 5_900);
        assert!(late.skipped.is_some()); // default SkipAndReport, reported
        // Stale settled ahead of total due (clock moved back days):
        // nothing emitted, nothing erased; catching up past the
        // watermark resumes exactly at the next unseen grid point.
        let mut s2 = Scheduler::new();
        s2.restore_settled([("g".to_string(), 10u64)]);
        assert!(s2.poll(&t, 10_000).occurrences.is_empty());
        let out = s2.poll(&t, 10_000 + 10 * 3_600);
        assert_eq!(out.occurrences.len(), 1);
        assert_eq!(out.occurrences[0].folded, 1);
        assert_eq!(out.occurrences[0].id.scheduled_for_secs, 10_000 + 10 * 3_600);
        // Crash before settlement persisted: restore OLD snapshot,
        // re-poll — the same occurrence identity returns (duplicate
        // detectable by id, never a new/fabricated occurrence).
        let mut s3 = Scheduler::new();
        let before = s3.settled_snapshot();
        let first = s3.poll(&t, 10_000).occurrences[0].id.clone();
        let mut s4 = Scheduler::new();
        s4.restore_settled(before);
        let again = s4.poll(&t, 10_000).occurrences[0].id.clone();
        assert_eq!(first, again);
        // Archetype visibility (296): urgent ask surfaces at
        // visibility 2, quiet low-worth never visible.
        let mut core = ShadowCore::new(30);
        let mut urgent = TaskRecord::new("night-summary", 0);
        urgent.interval_secs = 86_400;
        urgent.misfire = MisfirePolicy::Ask;
        urgent.tier = Tier::Urgent;
        urgent.worth = 90;
        let r = core.tick(&[urgent], 3 * 86_400);
        assert_eq!(r[0].decision, ShadowDecision::WouldAsk);
        assert_eq!(r[0].visibility, 2);
        assert_eq!(r[0].folded, 4);
    }

}
