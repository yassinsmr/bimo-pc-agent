//! bimo-agent — the single BIMO PC agent binary.
//!
//! One process, one thread, blocking on the event bus. No polling,
//! no timers, no background threads at rest. The secure link, the
//! event feed, the guard and the island all plug into the same bus.

use bimo_core::{mint_boot_epoch, run, Bus, Event, EyeProducer};
use std::io::Write;

mod link_intake_guard;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Windows proof gate: --gate [--gate-out path]
    // Runs the draw experiment on a real Windows host and exits with
    // the gate verdict (0 pass / 1 fail / 2 could not run).
    if args.iter().any(|a| a == "--glass-trial") {
        std::process::exit(bimo_island::run_glass_trial());
    }
    if args.iter().any(|a| a == "--gate") {
        let out = args
            .windows(2)
            .find(|w| w[0] == "--gate-out")
            .map(|w| w[1].as_str());
        std::process::exit(bimo_island::run_gate(out));
    }

    let bus = Bus::new();
    let tx = bus.tx.clone();

    // Demo producer (dev only): feeds one synthetic event sequence so
    // the state machine can be exercised end-to-end on Linux, then
    // the agent settles into pure idle. In production the producers
    // are the Windows event hooks + the secure link, not this thread.
    let demo = std::env::args().any(|a| a == "--demo");
    if demo {
        std::thread::spawn(move || {
            let seq = [
                Event::AgentWork { started: true, summary: "demo install".into() },
                Event::AgentSpeaking { speaking: true },
                Event::AgentSpeaking { speaking: false },
                // Exercises the guardian-chain production caller.
                Event::FileChanged { path: "Cargo.toml".into() },
                // Exercises the secure-link intake caller (cycle
                // 438): heartbeat, then a malformed envelope that
                // intake must refuse by name, queueing nothing.
                Event::LinkHeartbeat,
                Event::LinkEnvelope { raw_json: "{}".into() },
                Event::Shutdown,
            ];
            for ev in seq {
                std::thread::sleep(std::time::Duration::from_millis(300));
                if tx.send(ev).is_err() {
                    return;
                }
            }
            // Then silence: the agent must sit idle forever.
        });
    }

    let log = std::env::args().any(|a| a == "--log");

    // Eye -> island production caller (cycle 432, integration law):
    // every bus event is observed by the eye producer and its fresh
    // summary is consumed by the island SummaryGate in this loop —
    // the link's production caller, not a test fixture. The boot
    // epoch is minted from a persisted counter (council 274
    // contract); mint failure yields 0 and the gate refuses every
    // summary named eye_summary_epoch_unknown (Alert surface, never
    // silent calm) until the counter is repaired. Display only:
    // the gate grants no authority and glass rendering stays
    // unproven (Council 128).
    // Guardian chain production caller (cycle 436, integration law):
    // a FileChanged bus event runs the guardian -> supervisor ->
    // Hand -> Eye chain in this loop (run_guardian_chain), so the
    // four chain links have a production caller, not only tests.
    // Execution stays DISABLED inside the chain (Clear yields
    // shadow_accepted_execution_disabled); a silent supervisor
    // heartbeat refuses named supervisor_silent. Bounded intake:
    // only regular files up to MAX_CHAIN_FILE_BYTES are read by the
    // guardian; anything else is refused named in the hand log,
    // never silently skipped and never read unbounded.
    const MAX_CHAIN_FILE_BYTES: u64 = 32 * 1024 * 1024;
    let guardian = bimo_hand::guardian::Guardian::default();
    let hand_control = bimo_hand::control::HandControl::new(
        &std::env::var_os("BIMO_DATA_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(".bimo")),
        30,
    );
    let mut chain_seq: u64 = 0;
    // Verdict cache + bounded worker queue (council 283, cycle 448):
    // only a Clear verdict is cached by path+size+mtime, so an
    // unchanged clean file is not re-scanned, while Block/Unknown
    // are never cached and re-alert on every repeat. Chain jobs run
    // on one worker thread fed by a bounded queue (cap 64); a full
    // or dead queue is a named journaled refusal, never a silent
    // drop and never a frozen event loop under a burst. Outcomes
    // return over a channel and are presented in this loop through
    // the stale-surface gate. Cache identity is not a content hash
    // (same-size same-mtime swap residual named in chain_dispatch).
    let mut verdict_cache =
        bimo_core::chain_dispatch::VerdictCache::new(bimo_core::chain_dispatch::VERDICT_CACHE_CAP);
    let mut chain_coalesced: u64 = 0;
    // Council 307 survivor 1: repeat-Block journal/alert rate
    // bound. The Block decision itself is never suppressed or
    // cached; only repeated journal lines aggregate with exact
    // first/last/count, first always journaled.
    let block_aggregator = std::rc::Rc::new(std::cell::RefCell::new(
        bimo_core::chain_dispatch::RepeatBlockAggregator::new(
            bimo_core::chain_dispatch::BLOCK_AGGREGATE_CAP,
        ),
    ));
    let block_aggregator_loop = block_aggregator.clone();
    struct ChainJob {
        trace_id: String,
        path: String,
        fingerprint: Option<bimo_core::chain_dispatch::FileFingerprint>,
        verdict_ts: u64,
    }
    let (mut chain_queue, chain_rx) = bimo_core::chain_dispatch::BoundedWorkerQueue::<ChainJob>::new(
        bimo_core::chain_dispatch::CHAIN_QUEUE_CAP,
    );
    // (fingerprint, identity_still_matches, queue_wait_secs, outcome)
    let (outcome_tx, outcome_rx) = std::sync::mpsc::channel::<(
        Option<bimo_core::chain_dispatch::FileFingerprint>,
        bool,
        u64,
        bimo_hand::chain::ChainOutcome,
    )>();
    let wake_tx = bus.tx.clone();
    // In-flight coalescing (council 307 survivor): duplicate events
    // for a file already queued/scanning share that job instead of
    // consuming queue slots; the eventual Block/Unknown alert is
    // preserved because nothing is cached or suppressed by result.
    let mut chain_in_flight: std::collections::HashSet<
        bimo_core::chain_dispatch::FileFingerprint,
    > = std::collections::HashSet::new();
    let mut chain_worker_dead_logged = false;
    // Council 307 survivor 2: bounded retry ledger for
    // queue-full refusals (dedup by fingerprint, expiry,
    // bounded attempts/backoff). A refused job re-enters the
    // same shadow chain; execution stays disabled.
    let retry_ledger = std::rc::Rc::new(std::cell::RefCell::new(
        bimo_core::chain_dispatch::RetryLedger::<ChainJob>::new(
            bimo_core::chain_dispatch::RETRY_LEDGER_CAP,
        ),
    ));
    let retry_ledger_loop = retry_ledger.clone();
    {
        let worker_guardian = guardian.clone();
        let worker_control = hand_control.clone();
        let worker_data_dir = std::env::var_os("BIMO_DATA_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(".bimo"));
        std::thread::spawn(move || {
            while let Ok(job) = chain_rx.recv() {
                // verdict_ts is the worker scan time (council 306):
                // queue wait is measured and journaled separately,
                // it must not make a fresh verdict look stale.
                let scan_now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let queue_wait = scan_now.saturating_sub(job.verdict_ts);
                let outcome = bimo_hand::chain::run_guardian_chain(
                    &worker_data_dir,
                    std::path::Path::new(&job.path),
                    &worker_guardian,
                    &worker_control,
                    &job.trace_id,
                    scan_now,
                    scan_now,
                );
                // Identity re-check after the scan: a file changed
                // during queue/scan must not earn a Clear cache
                // entry under its earlier fingerprint.
                let identity_matches = match &job.fingerprint {
                    Some(fp) => std::fs::metadata(&job.path)
                        .map(|m| {
                            let (secs, nanos) = m
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| (d.as_secs(), d.subsec_nanos()))
                                .unwrap_or((0, 0));
                            m.len() == fp.size && secs == fp.mtime_secs && nanos == fp.mtime_nanos
                        })
                        .unwrap_or(false),
                    None => false,
                };
                if outcome_tx
                    .send((job.fingerprint, identity_matches, queue_wait, outcome))
                    .is_err()
                {
                    return;
                }
                // Wake the loop so the outcome is presented now,
                // not at the next unrelated bus event.
                let _ = wake_tx.send(Event::ChainOutcomeReady);
            }
        });
    }
    let data_dir = std::env::var_os("BIMO_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(".bimo"));
    let _ = std::fs::create_dir_all(&data_dir);
    let boot_epoch = mint_boot_epoch(&data_dir.join("boot-epoch"));
    let mut eye = EyeProducer::new(boot_epoch);
    let mut summary_gate = bimo_island::SummaryGate::new();
    let mut eye_refusal_last: Option<&'static str> = None;
    let mut eye_refusal_run: u64 = 0;
    // Eye -> island production caller (cycle 437, integration law):
    // the chain outcome's exact journaled surface is presented
    // through the stale-surface gate in this loop, so a replayed
    // clear can never overwrite a newer refusal on the island.
    // Display only; glass rendering stays unproven (Council 128).
    let surface_gate = std::rc::Rc::new(std::cell::RefCell::new(bimo_island::SurfaceGate::new()));
    let surface_gate_loop = surface_gate.clone();
    // Council 308: volatile-restart marker journaled at boot —
    // low-seq replay window is named, never disguised as durable.
    if surface_gate.borrow().volatile_restart() {
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "chain.surface_gate_volatile_restart",
                "reason": "surface_gate_volatile_restart_epoch_arrival"}));
    }
    // Secure-link -> Hand production caller (cycle 438, integration
    // law): LinkEnvelope bus events run the full Hand intake in
    // this loop (classification/expiry/dedup recomputed, execution
    // DISABLED — a valid envelope only enqueues, approval-gated
    // kinds still need approval). Link liveness comes only from
    // LinkHeartbeat events (transport producer = arrival; demo
    // producer until then, labelled): no heartbeat ever seen
    // means intake refuses secure_link_silent, never stale trust.
    // Every outcome is journaled; a refusal is presented as an
    // Alert the generic present cannot overwrite (council 284
    // condition 2, visible intake refusal).
    let mut link_last_seen: Option<u64> = None;
    // Council 286-3: repeated intake refusals coalesce in the
    // journal + Alert (first always visible, exact counts,
    // shutdown flush); intake itself still refuses every time.
    let link_refusals = std::rc::Rc::new(std::cell::RefCell::new(
        link_intake_guard::RefusalCoalescer::new(),
    ));
    let link_refusals_loop = link_refusals.clone();
    let link_duplicates = std::rc::Rc::new(std::cell::RefCell::new(
        link_intake_guard::RefusalCoalescer::new(),
    ));
    let link_duplicates_loop = link_duplicates.clone();
    // Council 317 S1 / 346: content-free refusal counters by
    // (field, reason); the production intake path is the counted
    // one, totals journaled with every intake outcome.
    let mut link_refusal_counters = bimo_hand::link::LinkRefusalCounters::new();
    // Council 310: crash-loss bound named at every boot — exact
    // counts hold for graceful shutdown; an abrupt kill loses
    // at most JOURNAL_EVERY-1 pending suppressed repeats, and
    // this marker makes that window visible, never silent.
    bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
        &serde_json::json!({"event": "link.intake_coalescer_volatile_restart",
            "reason": "pending_suppressed_counts_volatile_crash_loss_bounded_99"}));
    // Council 334: same abrupt-termination honesty for the
    // Block aggregator + retry ledger — pending repeats/retries
    // are volatile, first Blocks and named refusals are not.
    bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
        &serde_json::json!({"event": "chain.dispatch_volatile_restart",
            "reason": "block_aggregate_pending_and_retry_ledger_volatile_crash_loss_bounded"}));

    // Supervisor-contract -> supervisor production caller (cycle
    // 439, integration law; council 288 conditions cycle 456):
    // every boot verifies the production mint fence is still shut
    // and explains the refusal through the supervisor contract
    // surface. Only the expected shadow-only refusal proceeds: an
    // unexpected Ok (mint door open), an unknown name or a foreign
    // vocabulary HALTS fail-closed after journaling — never
    // journal-only continuation. Boot-probe counters live in their
    // own labelled namespace so routine probes cannot drown
    // operational refusals. The journal consumer is
    // scripts/boot-health-digest.py (night audio): it requires a
    // fresh supervisor.contract_boot_check and surfaces
    // missing/stale/open by name. Journal growth under a crash
    // loop is bounded by append_log_line rotation (288-4).
    // Execution stays DISABLED; actor identity/auth is arrival.
    {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let decision = bimo_hand::supervisor::boot_fence_decision(
            bimo_hand::caller::attempt_production_lease(),
        );
        let (refusal, fence_shut, halt) = match &decision {
            bimo_hand::supervisor::BootFenceDecision::Proceed { refusal } => {
                (refusal.clone(), true, false)
            }
            bimo_hand::supervisor::BootFenceDecision::Halt { refusal } => {
                (refusal.clone(), false, true)
            }
        };
        let (category, title) = bimo_hand::supervisor::boot_probe_refusal_surface(&refusal);
        let (rows, unknown) = bimo_hand::supervisor::boot_probe_counters_snapshot();
        let (_, operational_unknown) = bimo_hand::supervisor::refusal_counters_snapshot();
        bimo_hand::append_log_line(
            &data_dir,
            "hand.log.jsonl",
            &serde_json::json!({"ts": now_secs,
                "event": "supervisor.contract_boot_check",
                "refusal": refusal, "fence_shut": fence_shut,
                "halt": halt,
                "category": category.as_str(), "title": title,
                "execution_disabled": true,
                "counter_scope": "boot_probe",
                "refusal_counters": rows.iter().map(|(n, c, k)|
                    serde_json::json!({"name": n, "category": c.as_str(), "count": k,
                        "scope": "boot_probe"}))
                    .collect::<Vec<_>>(),
                "refusal_unknown": unknown,
                "operational_refusal_unknown": operational_unknown}),
        );
        if log || halt {
            let _ = writeln!(
                std::io::stderr(),
                "[supervisor] contract boot check fence_shut={fence_shut} halt={halt} {refusal} {} {title}",
                category.as_str()
            );
        }
        if halt {
            // First halt cause survives rotation (council 322/323).
            bimo_hand::supervisor::write_halt_tombstone(&data_dir, &refusal, now_secs);
            // Fail closed (council 288-1): a mint door found open
            // or an unrecognised fence answer stops the agent.
            std::process::exit(78);
        }
    }

    // Initiative -> supervisor production caller (cycle 442,
    // integration law): the shadow scheduler/gate core (441) gets
    // its named consumer — every bus event ticks it over the
    // approved task records in initiative-tasks.txt (event-driven,
    // no timer, idle stays ~0), receipts are journaled to the disposable
    // initiative-shadow.log.jsonl (schema-tagged, never Hand
    // actions) for supervisor/night-audio demand measurement;
    // and settled watermarks persist atomically so a restart never
    // re-emits an occurrence. Shadow only: WouldSurface/WouldAsk
    // are logged, never presented or executed; wake_opt_in is
    // carried, never acted on. A malformed tasks/settled file
    // refuses by name and nothing ticks (fail-closed, journaled).
    // Who may write the records file is arrival authenticity.
    // Council 294 semantic freeze: ticking is bus-dependent (a due
    // task waits for the next bus event; no delivery guarantee),
    // attention_debt is shadow-only bookkeeping, and the proven
    // link means wiring only, never scheduler readiness. Shadow
    // state is a disposable namespace (initiative-shadow-*): on
    // any future adoption it is wiped, so shadow ticking can never
    // consume a real occurrence. Crash ordering is journal-first
    // then settled-persist: a crash between them may duplicate a
    // receipt on restart, detectable by its (task, scheduled_for)
    // key; it can never silently settle an unjournaled occurrence.
    // Records are parsed once at boot; per-event tick cost is
    // bounded by the 128-task cap.
    let mut initiative_core = bimo_core::initiative::ShadowCore::new(30);
    let mut initiative_tasks: Vec<bimo_core::initiative::TaskRecord> = Vec::new();
    let mut initiative_blocked: Option<&'static str> = None;
    {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match std::fs::read_to_string(data_dir.join("initiative-tasks.txt")) {
            Ok(text) if text.len() <= 256 * 1024 => {
                match bimo_core::initiative::parse_task_records(&text) {
                    Ok(tasks) => initiative_tasks = tasks,
                    Err(name) => initiative_blocked = Some(name),
                }
            }
            Ok(_) => initiative_blocked = Some("initiative_tasks_too_large"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => initiative_blocked = Some("initiative_tasks_unreadable"),
        }
        if initiative_blocked.is_none() {
            match std::fs::read_to_string(data_dir.join("initiative-shadow-settled.txt")) {
                Ok(text) => match bimo_core::initiative::parse_settled(&text) {
                    Ok(settled) => initiative_core.scheduler.restore_settled(settled),
                    Err(name) => initiative_blocked = Some(name),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => initiative_blocked = Some("initiative_settled_unreadable"),
            }
        }
        bimo_hand::append_log_line(
            &data_dir,
            "hand.log.jsonl",
            &serde_json::json!({"ts": now_secs,
                "event": "initiative.boot",
                "tasks": initiative_tasks.len(),
                "blocked": initiative_blocked,
                "shadow_only": true, "execution_disabled": true}),
        );
        // Night-audio consumer exists even on a zero-receipt day.
        // Boot refresh failure is named, never swallowed (298):
        // a stale summary must not masquerade as today.
        if let Err(reason) = bimo_core::shadow_journal::refresh_daily_summary(
            &data_dir,
            "initiative-shadow.log.jsonl",
            now_secs,
            bimo_core::shadow_journal::SHADOW_JOURNAL_CAP_BYTES,
        ) {
            bimo_hand::append_log_line(
                &data_dir,
                "hand.log.jsonl",
                &serde_json::json!({"ts": now_secs,
                    "event": "initiative.shadow_summary_failed",
                    "reason": reason, "at_boot": true}),
            );
        }
        // Named health consumer (council 326): boot reads the
        // derived sidecar back and logs Fresh vs Unknown as its
        // own state — Unknown is never rendered as healthy.
        {
            let health = bimo_core::shadow_journal::read_journal_health(
                &data_dir, "initiative-shadow.log.jsonl", now_secs, 3600,
            );
            let (state, evicted) = match health {
                bimo_core::shadow_journal::JournalHealth::Fresh {
                    evicted_receipts_cumulative, ..
                } => ("fresh", evicted_receipts_cumulative),
                bimo_core::shadow_journal::JournalHealth::Unknown => ("unknown", 0),
            };
            bimo_hand::append_log_line(
                &data_dir,
                "hand.log.jsonl",
                &serde_json::json!({"ts": now_secs,
                    "event": "initiative.shadow_health",
                    "state": state,
                    "evicted_receipts_cumulative": evicted,
                    "shadow_only": true}),
            );
        }
        if log {
            let _ = writeln!(
                std::io::stderr(),
                "[initiative] boot tasks={} blocked={:?} shadow_only",
                initiative_tasks.len(),
                initiative_blocked
            );
        }
    }

    // Council 298: once a journal append fails, settled never
    // persists again this process; failure logged once (bounded).
    let mut settled_guard = bimo_core::shadow_journal::SettledGuard::default();
    let mut journal_failure_logged = false;
    let chain_data_dir = data_dir.clone();
    // Boot present: show the honest resting island once before
    // run() blocks on the bus. Without this, no event = no
    // present = renderer never created = no island (witnessed
    // 2026-12-21 on the ASUS, MainWindowHandle=0). Execution
    // stays disabled; the surface says so.
    // Mailbox boot reader (cycle 603): only an explicitly
    // configured machine-format ledger is read; the human-visible
    // session ledger (spec 558, outside the tool folder) is never
    // parsed. Unconfigured/missing/corrupt present the generic
    // boot surface and log the named reason — never "empty".
    {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        let ledger = std::env::var_os("BIMO_MAILBOX_LEDGER")
            .map(std::path::PathBuf::from);
        match bimo_core::mailbox::read_boot_state(ledger.as_deref(), now_secs) {
            bimo_core::mailbox::BootMailbox::State { state, entries } => {
                let _ = bimo_island::present_mailbox(state, entries);
                bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "mailbox.boot", "entries": entries,
                        "state": format!("{state:?}"),
                        "execution_disabled": true}));
            }
            other => {
                let reason = match &other {
                    bimo_core::mailbox::BootMailbox::Unconfigured => "unconfigured".to_string(),
                    bimo_core::mailbox::BootMailbox::Missing => "missing".to_string(),
                    bimo_core::mailbox::BootMailbox::Corrupt(name) => name.clone(),
                    bimo_core::mailbox::BootMailbox::State { .. } => unreachable!(),
                };
                let _ = bimo_island::present_boot();
                bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "mailbox.boot_unread", "reason": reason,
                        "execution_disabled": true}));
            }
        }
    }
    run(bus.rx, move |state, ev| {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let summary = eye.observe(ev, now_secs);
        // Summary -> island production caller (cycle 440): the
        // gate output is presented on the island, never discarded.
        // A summary Alert (warnings/gaps, or any refusal) is
        // latched for this event so the generic bus-state present
        // below cannot overwrite it with Done/Resting; a calm
        // summary does not cancel Working/Speaking. Chain/link
        // surfaces presented later in this same event still win
        // (newer, more specific outcome). Glass unproven (128).
        let summary_alert;
        match summary_gate.accept_and_present(&summary, now_secs) {
            Ok((_geo, presented)) => {
                summary_alert = presented == bimo_core::IslandState::Alert;
                if log && summary_alert {
                    let _ = writeln!(std::io::stderr(), "[eye] summary alert presented");
                }
            }
            Err(refusal) => {
                let (_geo, name) = summary_gate.refusal_surface(refusal);
                summary_alert = true;
                if log {
                    let _ = writeln!(std::io::stderr(), "[eye] summary refused: {name}");
                }
                // Council 336: eye refusals journal plain language
                // for night audio, coalesced first/name-change/100.
                if eye_refusal_last == Some(name) { eye_refusal_run += 1; }
                else { eye_refusal_last = Some(name); eye_refusal_run = 1; }
                if eye_refusal_run == 1 || eye_refusal_run % 100 == 0 {
                    bimo_hand::append_log_line(&chain_data_dir, "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "eye.summary_refused", "reason": name,
                            "reason_plain": bimo_island::reason_plain(name),
                            "coalesced_run": eye_refusal_run}));
                }
            }
        }
        let mut surface_presented = false;
        // Present finished chain outcomes (worker thread, cycle 448):
        // cache Clear only, present through the stale-surface gate,
        // refused surfaces journaled by name.
        loop {
            let (fp, identity_matches, queue_wait, outcome) = match outcome_rx.try_recv() {
                Ok(v) => v,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if !chain_worker_dead_logged {
                        chain_worker_dead_logged = true;
                        bimo_hand::append_log_line(
                            &chain_data_dir,
                            "hand.log.jsonl",
                            &serde_json::json!({"ts": now_secs,
                                "event": "chain.worker_dead",
                                "reason": "chain_queue_worker_disconnected",
                                "degraded_latched": true}),
                        );
                        bimo_island::present(bimo_core::IslandState::Alert, ev);
                        surface_presented = true;
                    }
                    break;
                }
            };
            if let Some(fp) = &fp {
                chain_in_flight.remove(fp);
            }
            // Council 307-1: aggregate repeat-Block journal lines
            // (exact count/first/last); the Block surface below is
            // presented every time, never suppressed. No
            // fingerprint = no aggregation, journal always.
            let mut journal_counters = true;
            if outcome.reason.starts_with("blocked_") {
                if let Some(fp) = &fp {
                    match block_aggregator_loop.borrow_mut().observe(fp, &outcome.reason, now_secs) {
                        bimo_core::chain_dispatch::BlockAggregateDecision::Journal {
                            count,
                            first_seen,
                            last_seen,
                            coalesced,
                        } => {
                            bimo_hand::append_log_line(
                                &chain_data_dir,
                                "hand.log.jsonl",
                                &serde_json::json!({"ts": now_secs,
                                    "event": "chain.block_repeat_aggregate",
                                    "trace_id": outcome.trace_id,
                                    "reason": outcome.reason,
                                    "count": count,
                                    "first_seen": first_seen,
                                    "last_seen": last_seen,
                                    "coalesced": coalesced}),
                            );
                        }
                        bimo_core::chain_dispatch::BlockAggregateDecision::Aggregated { .. } => {
                            // Cumulative counters ride the next
                            // journaled line; nothing is lost.
                            journal_counters = false;
                        }
                    }
                    // Council 334: evicted keys journal by name.
                    for evicted in block_aggregator_loop.borrow_mut().take_evicted() {
                        bimo_hand::append_log_line(
                            &chain_data_dir,
                            "hand.log.jsonl",
                            &serde_json::json!({"ts": now_secs,
                                "event": "chain.block_repeat_evicted",
                                "trace_id": outcome.trace_id,
                                "reason": evicted.reason,
                                "count": evicted.count,
                                "first_seen": evicted.first_seen,
                                "last_seen": evicted.last_seen,
                                "coalesced": evicted.pending}),
                        );
                    }
                }
            } else if outcome.decision == "shadow_accepted_execution_disabled" {
                if let Some(fp) = &fp {
                    for summary in block_aggregator_loop.borrow_mut().resolve(fp) {
                        bimo_hand::append_log_line(
                            &chain_data_dir,
                            "hand.log.jsonl",
                            &serde_json::json!({"ts": now_secs,
                                "event": "chain.block_repeat_resolved",
                                "trace_id": outcome.trace_id,
                                "reason": summary.reason,
                                "count": summary.count,
                                "first_seen": summary.first_seen,
                                "last_seen": summary.last_seen,
                                "coalesced": summary.pending}),
                        );
                    }
                }
            }
            if let Some(fp) = fp {
                if !identity_matches {
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "chain.identity_changed_after_scan",
                            "trace_id": outcome.trace_id,
                            "reason": "chain_identity_changed_not_cached"}),
                    );
                }
                let verdict = if outcome.decision == "shadow_accepted_execution_disabled" {
                    bimo_core::chain_dispatch::CacheableVerdict::Clear
                } else if outcome.reason.starts_with("blocked_") {
                    bimo_core::chain_dispatch::CacheableVerdict::Block
                } else {
                    bimo_core::chain_dispatch::CacheableVerdict::Unknown
                };
                // Block/Unknown refusal here is the never-cache law
                // working, counted inside the cache, not an error.
                if identity_matches {
                    let _ = verdict_cache.store(fp, verdict, now_secs);
                }
            }
            // Council 284-4/285: every show/suppress carries a
            // reason code; stale-refusal journal lines coalesce
            // (first of run + every 100, exact count carried).
            let (surface_geo, surface_decision, surface_journal, surface_coalesced) =
                surface_gate_loop.borrow_mut().decide_at(&outcome.surface, now_secs);
            match surface_geo {
                Some(geo) => {
                    surface_presented = true;
                    if log {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[island] surface seq={} state={} geo={}x{}",
                            outcome.surface.seq,
                            outcome.surface.state.name(),
                            geo.width,
                            geo.height
                        );
                    }
                }
                None => {
                    if surface_journal {
                        let storm = surface_gate_loop.borrow().replay_storm_health(now_secs);
                        bimo_hand::append_log_line(
                            &chain_data_dir,
                            "hand.log.jsonl",
                            &serde_json::json!({"ts": now_secs,
                                "event": "chain.surface_refused",
                                "trace_id": outcome.trace_id,
                                "reason": surface_decision.code(),
                                "reason_plain": bimo_island::reason_plain(surface_decision.code()),
                                "replay_storm": storm.level_code,
                                "replay_storm_plain": bimo_island::reason_plain(storm.level_code),
                                "replay_storm_window_lower_bound": storm.window_count,
                                "replay_storm_window_capped": storm.window_capped,
                                "coalesced": surface_coalesced,
                                "suppressed_total": surface_gate_loop.borrow().suppressed_total(),
                                "seq": outcome.surface.seq}),
                        );
                    }
                }
            }
            if log {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chain] {} {} {}",
                    outcome.trace_id, outcome.decision, outcome.reason
                );
            }
            // Bounded counters for supervisor/night audio (306/307).
            // Aggregated repeat Blocks skip this line (307-1); the
            // cumulative values ride the next journaled line.
            if journal_counters {
                bimo_hand::append_log_line(
                    &chain_data_dir,
                    "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "chain.dispatch_counters",
                        "trace_id": outcome.trace_id,
                        "queue_wait_secs": queue_wait,
                        "cache_hits": verdict_cache.hits,
                        "cache_misses": verdict_cache.misses,
                        "cache_evicted": verdict_cache.evicted,
                        "cache_expired": verdict_cache.expired,
                        "cache_refused_block": verdict_cache.refused_block,
                        "cache_refused_unknown": verdict_cache.refused_unknown,
                        "queue_pushed": chain_queue.pushed,
                        "queue_refused_full": chain_queue.refused_full,
                        "coalesced": chain_coalesced,
                        "block_total": block_aggregator_loop.borrow().total_blocks,
                        "block_aggregated_repeats": block_aggregator_loop.borrow().aggregated_repeats,
                        "block_evicted_entries": block_aggregator_loop.borrow().evicted_entries,
                        "retry_pending": retry_ledger_loop.borrow().len(),
                        "retry_offered": retry_ledger_loop.borrow().offered,
                        "retry_deduped": retry_ledger_loop.borrow().deduped,
                        "retry_expired": retry_ledger_loop.borrow().expired,
                        "retry_exhausted": retry_ledger_loop.borrow().exhausted,
                        "retry_re_enqueued": retry_ledger_loop.borrow().re_enqueued,
                        "in_flight": chain_in_flight.len()}),
                );
            }
        }
        // Council 307-2: drain due retry-ledger entries back
        // into the worker queue, bounded per event so a retry
        // burst cannot starve the loop. Expired entries journal
        // by name; a full queue requeues with backoff; a dead
        // worker drops the entry by name (latch, not retry).
        for expired in retry_ledger_loop.borrow_mut().expire(now_secs) {
            bimo_hand::append_log_line(
                &chain_data_dir,
                "hand.log.jsonl",
                &serde_json::json!({"ts": now_secs,
                    "event": "chain.retry_expired",
                    "reason": "chain_retry_expired",
                    "attempts": expired.attempts,
                    "first_seen": expired.first_seen,
                    "last_seen": expired.last_seen}),
            );
        }
        for _ in 0..4 {
            let entry = match retry_ledger_loop.borrow_mut().take_due(now_secs) {
                Some(entry) => entry,
                None => break,
            };
            let retry_fp = entry.fingerprint.clone();
            let attempts = entry.attempts;
            let trace_id = entry.item.trace_id.clone();
            if chain_in_flight.contains(&retry_fp) {
                // Already queued/scanning via a newer event: the
                // retry is a duplicate, counted, never double-run.
                retry_ledger_loop.borrow_mut().deduped += 1;
                bimo_hand::append_log_line(
                    &chain_data_dir,
                    "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "chain.retry_deduped_in_flight",
                        "trace_id": trace_id,
                        "attempts": attempts}),
                );
                continue;
            }
            match chain_queue.try_push_recover(entry.item) {
                Ok(()) => {
                    chain_in_flight.insert(retry_fp);
                    retry_ledger_loop.borrow_mut().mark_re_enqueued();
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "chain.retry_enqueued",
                            "trace_id": trace_id,
                            "attempts": attempts}),
                    );
                }
                Err((reason, item)) if reason == bimo_core::chain_dispatch::QUEUE_FULL => {
                    let back = bimo_core::chain_dispatch::RetryEntry {
                        fingerprint: retry_fp,
                        item,
                        first_seen: entry.first_seen,
                        last_seen: entry.last_seen,
                        attempts: entry.attempts,
                        next_retry: entry.next_retry,
                        expires_at: entry.expires_at,
                    };
                    if let Err(exhausted) = retry_ledger_loop.borrow_mut().requeue(back, now_secs) {
                        bimo_hand::append_log_line(
                            &chain_data_dir,
                            "hand.log.jsonl",
                            &serde_json::json!({"ts": now_secs,
                                "event": "chain.retry_exhausted",
                                "trace_id": trace_id,
                                "reason": exhausted,
                                "attempts": attempts + 1}),
                        );
                        bimo_island::present(bimo_core::IslandState::Alert, ev);
                        surface_presented = true;
                    }
                    break;
                }
                Err((reason, _item)) => {
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "chain.retry_worker_dead",
                            "trace_id": trace_id,
                            "reason": reason,
                            "attempts": attempts}),
                    );
                    break;
                }
            }
        }
        // Initiative shadow tick (cycle 442): receipts journaled,
        // never presented/executed; settled watermarks persisted
        // atomically whenever they move so restart dedup is real.
        if initiative_blocked.is_none() && !initiative_tasks.is_empty() {
            let mut before = initiative_core.scheduler.settled_snapshot();
            before.sort();
            let receipts = initiative_core.tick(&initiative_tasks, now_secs);
            // Bounded shadow journal (council 295+297, cycle 444):
            // one batch append under a hard cap with one rotated
            // generation. A failed append is NAMED and blocks the
            // settled persist below, so a restart re-emits these
            // receipts (duplicate-detectable) instead of the old
            // silent-append loss. Daily plain summary refreshed for
            // the night audio after every successful batch.
            let mut journal_ok = true;
            if !receipts.is_empty() {
                let mut batch = String::new();
                for r in &receipts {
                    batch.push_str(&serde_json::json!({"ts": now_secs, "schema": 1,
                        "event": "initiative.receipt",
                        "task": r.occurrence.task_id,
                        "scheduled_for": r.occurrence.scheduled_for_secs,
                        "decision": bimo_core::initiative::decision_name(r.decision),
                        "tier": bimo_core::initiative::tier_name(r.tier),
                        "worth": r.worth, "age_secs": r.age_secs,
                        "visibility": r.visibility, "folded": r.folded,
                        "attention_debt": initiative_core.attention_debt(),
                        "shadow_only": true}).to_string());
                    batch.push('\n');
                    if log {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[initiative] {} {} debt={}",
                            r.occurrence.task_id,
                            bimo_core::initiative::decision_name(r.decision),
                            initiative_core.attention_debt()
                        );
                    }
                }
                match bimo_core::shadow_journal::append_bounded_chunked(
                    &chain_data_dir,
                    "initiative-shadow.log.jsonl",
                    &batch,
                    bimo_core::shadow_journal::SHADOW_JOURNAL_CAP_BYTES,
                ) {
                    Ok(_) => {
                        settled_guard.record_append(true);
                        if let Err(reason) =
                            bimo_core::shadow_journal::refresh_daily_summary(
                                &chain_data_dir,
                                "initiative-shadow.log.jsonl",
                                now_secs,
                                bimo_core::shadow_journal::SHADOW_JOURNAL_CAP_BYTES,
                            )
                        {
                            bimo_hand::append_log_line(
                                &chain_data_dir,
                                "hand.log.jsonl",
                                &serde_json::json!({"ts": now_secs,
                                    "event": "initiative.shadow_summary_failed",
                                    "reason": reason}),
                            );
                        }
                    }
                    Err(reason) => {
                        journal_ok = false;
                        settled_guard.record_append(false);
                        if !journal_failure_logged {
                            journal_failure_logged = true;
                            bimo_hand::append_log_line(
                                &chain_data_dir,
                                "hand.log.jsonl",
                                &serde_json::json!({"ts": now_secs,
                                    "event": "initiative.journal_failed",
                                    "reason": reason,
                                    "receipts_unsettled": receipts.len(),
                                    "settled_persist_latched_off": true}),
                            );
                        }
                    }
                }
            }
            let mut after = initiative_core.scheduler.settled_snapshot();
            after.sort();
            if journal_ok && settled_guard.may_persist_settled() && after != before {
                let mut rows: Vec<String> =
                    after.iter().map(|(id, n)| format!("{id}={n}")).collect();
                rows.sort();
                let tmp = chain_data_dir.join("initiative-shadow-settled.tmp");
                let write = (|| -> std::io::Result<()> {
                    std::fs::write(&tmp, rows.join("\n") + "\n")?;
                    std::fs::rename(&tmp, chain_data_dir.join("initiative-shadow-settled.txt"))
                })();
                if write.is_err() {
                    // Named, never silent: dedup across restart is
                    // at risk until the next successful persist.
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "initiative.settled_persist_failed",
                            "reason": "initiative_settled_persist_failed"}),
                    );
                }
            }
        }
        if matches!(ev, Event::LinkHeartbeat) {
            link_last_seen = Some(now_secs);
            if log {
                let _ = writeln!(std::io::stderr(), "[link] heartbeat");
            }
        }
        if let Event::LinkEnvelope { raw_json } = ev {
            let outcome = bimo_hand::link::intake_envelope_json_counted(
                &chain_data_dir,
                raw_json.as_bytes(),
                link_last_seen.unwrap_or(0),
                now_secs,
                &mut link_refusal_counters,
            );
            let (name, detail) = match &outcome {
                Ok(bimo_hand::link::IntakeOutcome::Enqueued { id, class }) => (
                    "enqueued_execution_disabled",
                    format!("id={id} class={class}"),
                ),
                Ok(bimo_hand::link::IntakeOutcome::Duplicate { id }) => {
                    ("duplicate", format!("id={id}"))
                }
                Ok(bimo_hand::link::IntakeOutcome::Refused { reason, .. }) => {
                    ("refused", reason.clone())
                }
                Err(e) => ("refused", format!("intake_error:{e}")),
            };
            // Council 286-3: refusals coalesce (first of a reason
            // journals + alerts, repeats counted exactly, every
            // 100th re-journals); enqueued/duplicate always
            // journal. Suppression never skips intake itself.
            // Council 310: duplicates coalesce too (flood bypass
            // closed); a success resets refusal suppression so a
            // later same-reason refusal is a new incident.
            if name == "enqueued_execution_disabled" {
                let pending = link_refusals_loop.borrow_mut().reset();
                if pending > 0 {
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "link.intake_refused_flush",
                            "coalesced": pending,
                            "reset": "on_success"}),
                    );
                }
            }
            let refusal_decision = if name == "refused" {
                Some(link_refusals_loop.borrow_mut().observe(&detail, now_secs))
            } else if name == "duplicate" {
                Some(
                    link_duplicates_loop
                        .borrow_mut()
                        .observe("duplicate", now_secs),
                )
            } else {
                None
            };
            let journal_now = match &refusal_decision {
                None => true,
                Some(link_intake_guard::RefusalDecision::Journal { .. }) => true,
                Some(link_intake_guard::RefusalDecision::Suppress) => false,
            };
            if journal_now {
                let (coalesced, first_seen, last_seen) =
                    match &refusal_decision {
                        Some(link_intake_guard::RefusalDecision::Journal {
                            coalesced,
                            first_seen,
                            last_seen,
                        }) => (*coalesced, *first_seen, *last_seen),
                        _ => (0, now_secs, now_secs),
                    };
                bimo_hand::append_log_line(
                    &chain_data_dir,
                    "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "link.intake",
                        "outcome": name, "detail": detail,
                        "coalesced": coalesced,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "refused_total":
                            link_refusals_loop.borrow().total_refused(),
                        "refusal_counters_total": link_refusal_counters.total(),
                        "refusal_counters_unknown": link_refusal_counters.unknown_count(),
                        "caps_profile": bimo_hand::link::CAPS_PROFILE_ID}),
                );
            }
            if log {
                let _ = writeln!(std::io::stderr(), "[link] intake {name} {detail}");
            }
            if name == "refused" && journal_now {
                // Contract-vocabulary refusals are explained through
                // the supervisor contract surface (cycle 439, counted
                // once there). Foreign intake reasons (secure_link_*
                // etc.) are NOT contract names and are never fed to
                // it, so they cannot inflate the corruption bucket.
                if detail.starts_with("caller_refused:")
                    || detail.starts_with("enable_refused:")
                    || detail.starts_with("enable_act_refused:")
                    || detail.starts_with("enable_undo_refused:")
                {
                    let (category, title) =
                        bimo_hand::supervisor::refusal_surface(&detail);
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "supervisor.refusal_surface",
                            "refusal": detail,
                            "category": category.as_str(), "title": title}),
                    );
                }
                // Visible refusal (council 284-2): Alert surface,
                // generic present must not overwrite it.
                bimo_island::present(bimo_core::IslandState::Alert, ev);
                surface_presented = true;
            }
        }
        if let Event::FileChanged { path } = ev {
            chain_seq += 1;
            let trace_id = format!("chain-{}-{}", boot_epoch, chain_seq);
            let target = std::path::Path::new(path);
            let meta = std::fs::metadata(target).ok();
            // Unavailable mtime = no fingerprint = scan without
            // caching; never manufacture (0,0) identity (306).
            let fingerprint = meta.as_ref().and_then(|m| {
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| bimo_core::chain_dispatch::FileFingerprint {
                        path: path.clone(),
                        size: m.len(),
                        mtime_secs: d.as_secs(),
                        mtime_nanos: d.subsec_nanos(),
                    })
            });
            if let Some(fp) = &fingerprint {
                if verdict_cache.lookup_clear(fp, now_secs) {
                    chain_coalesced += 1;
                    if log {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[chain] coalesced clear-cache hit {path} (total {chain_coalesced})"
                        );
                    }
                    bimo_island::present(state, ev);
                    return;
                }
            }
            if let Some(fp) = &fingerprint {
                if chain_in_flight.contains(fp) {
                    chain_coalesced += 1;
                    if log {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[chain] coalesced in-flight {path} (total {chain_coalesced})"
                        );
                    }
                    bimo_island::present(state, ev);
                    return;
                }
            }
            let eligible = meta
                .map(|m| m.is_file() && m.len() <= MAX_CHAIN_FILE_BYTES)
                .unwrap_or(false);
            if eligible {
                let job = ChainJob {
                    trace_id: trace_id.clone(),
                    path: path.clone(),
                    fingerprint,
                    verdict_ts: now_secs,
                };
                let push_fp = job.fingerprint.clone();
                match chain_queue.try_push_recover(job) {
                    Ok(()) => {
                        if let Some(fp) = push_fp {
                            chain_in_flight.insert(fp);
                        }
                    }
                    Err((reason, job)) => {
                    // Named refusal: burst overflow or dead worker.
                    // Council 307-2: queue-full with a fingerprint
                    // enters the bounded retry ledger (dedup,
                    // expiry, backoff) instead of being lost;
                    // no fingerprint or a full ledger refuses by
                    // name. Dead worker is never retried.
                    let mut retry_disposition = "not_retried";
                    if reason == bimo_core::chain_dispatch::QUEUE_FULL {
                        match push_fp {
                            Some(fp) => match retry_ledger_loop.borrow_mut().offer(fp, job, now_secs) {
                                Ok(bimo_core::chain_dispatch::RetryOffer::Offered) => {
                                    retry_disposition = "retry_ledger_offered";
                                }
                                Ok(bimo_core::chain_dispatch::RetryOffer::Deduped) => {
                                    retry_disposition = "retry_ledger_deduped";
                                }
                                Err(full) => {
                                    retry_disposition = full;
                                }
                            },
                            None => {
                                retry_disposition =
                                    bimo_core::chain_dispatch::RETRY_NO_FINGERPRINT;
                            }
                        }
                    }
                    bimo_hand::append_log_line(
                        &chain_data_dir,
                        "hand.log.jsonl",
                        &serde_json::json!({"ts": now_secs,
                            "event": "chain.queue_refused",
                            "trace_id": trace_id,
                            "reason": reason,
                            "retry_disposition": retry_disposition,
                            "retry_pending": retry_ledger_loop.borrow().len(),
                            "queue_cap": chain_queue.cap(),
                            "refused_full": chain_queue.refused_full,
                            "refused_disconnected": chain_queue.refused_disconnected}),
                    );
                    bimo_island::present(bimo_core::IslandState::Alert, ev);
                    surface_presented = true;
                    if log {
                        let _ = writeln!(std::io::stderr(), "[chain] {trace_id} refused {reason}");
                    }
                    }
                }
            } else {
                // Named refusal, no unbounded read, no silent skip.
                bimo_hand::append_log_line(
                    &chain_data_dir,
                    "hand.log.jsonl",
                    &serde_json::json!({"ts": now_secs,
                        "event": "chain.intake_refused",
                        "trace_id": trace_id,
                        "reason": "chain_intake_not_regular_or_too_large"}),
                );
                if log {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chain] {trace_id} refused chain_intake_not_regular_or_too_large"
                    );
                }
            }
        }
        // A presented chain surface is the island state for this
        // event; the generic present must not overwrite an Alert
        // refusal with the bus state machine's Done (cycle 437).
        if let Some(generic) =
            bimo_island::arbitrate_generic_present(summary_alert, surface_presented, state)
        {
            bimo_island::present(generic, ev);
        }
        if log {
            let _ = writeln!(
                std::io::stderr(),
                "[{}] {:?} -> {:?}",
                bimo_core::now_iso(),
                ev,
                state
            );
        }
    });
    // Council 308: flush coalesced suppressions at shutdown so
    // the exact count survives clean exit (crash loss bounded by
    // JOURNAL_EVERY-1, named in the gate contract).
    let flushed = surface_gate.borrow_mut().flush_suppressed();
    if flushed > 0 {
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "chain.surface_refused_flush",
                "coalesced": flushed,
                "suppressed_total": surface_gate.borrow().suppressed_total()}));
    }
    // Council 311 survivor 1: read-only coalescer health
    // snapshot journaled at every shutdown (even at zero, so
    // the supervisor/night consumer can tell "no refusals"
    // from "no snapshot"); grants no authority, mutates
    // nothing, pending is named before the flush below.
    for (scope, coalescer) in [
        ("refused", &link_refusals),
        ("duplicate", &link_duplicates),
    ] {
        let h = coalescer.borrow().health_snapshot();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "link.intake_coalescer_health",
                "schema": "coalescer-health:v1",
                "ts": ts, "boot_epoch": boot_epoch,
                "scope": scope,
                "consumer": "supervisor_night",
                "last_reason": h.last_reason,
                "pending_suppressed": h.pending_suppressed,
                "refused_total": h.total_refused,
                "suppressed_total": h.total_suppressed,
                "per_reason": h.per_reason.iter().map(|(r, c)|
                    serde_json::json!({"reason": r, "count": c}))
                    .collect::<Vec<_>>(),
                "overflow_reason_total": h.overflow_reason_total,
                "overflow_label": "unattributed_degraded_observability",
                "crash_loss_scope": "per_scope_pending_suppressed_only",
                "current_first_seen": h.current_first_seen,
                "current_last_seen": h.current_last_seen,
                "crash_loss_bound": h.crash_loss_bound,
                "execution_disabled": true}));
    }
    // Council 286-3: same shutdown flush for coalesced intake
    // refusals, so the exact refused total survives clean exit.
    let dup_flushed = link_duplicates.borrow_mut().flush();
    if dup_flushed > 0 {
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "link.intake_duplicate_flush",
                "coalesced": dup_flushed}));
    }
    let link_flushed = link_refusals.borrow_mut().flush();
    if link_flushed > 0 {
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "link.intake_refused_flush",
                "coalesced": link_flushed,
                "refused_total": link_refusals.borrow().total_refused(),
                "suppressed_total":
                    link_refusals.borrow().total_suppressed()}));
    }
    // Council 307: shutdown flush for aggregated repeat Blocks
    // (exact pending counts) and the volatile retry ledger
    // (pending count named; jobs re-created by the next event).
    for summary in block_aggregator.borrow_mut().flush() {
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "chain.block_repeat_flush",
                "reason": summary.reason,
                "count": summary.count,
                "first_seen": summary.first_seen,
                "last_seen": summary.last_seen,
                "coalesced": summary.pending}));
    }
    let retry_pending = retry_ledger.borrow().len();
    if retry_pending > 0 {
        // Council 334: name each pending entry (cap-bounded),
        // not just the count, so lost intent is actionable.
        for pending in retry_ledger.borrow().pending_summaries() {
            bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
                &serde_json::json!({"event": "chain.retry_ledger_pending",
                    "reason": "chain_retry_ledger_volatile_pending",
                    "path": pending.fingerprint.path,
                    "attempts": pending.attempts,
                    "first_seen": pending.first_seen,
                    "last_seen": pending.last_seen}));
        }
        bimo_hand::append_log_line(&data_dir, "hand.log.jsonl",
            &serde_json::json!({"event": "chain.retry_ledger_flush",
                "reason": "chain_retry_ledger_volatile_pending",
                "retry_pending": retry_pending,
                "retry_offered": retry_ledger.borrow().offered,
                "retry_re_enqueued": retry_ledger.borrow().re_enqueued}));
    }
}

