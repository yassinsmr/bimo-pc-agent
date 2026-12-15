//! bimo-agent — the single BIMO PC agent binary.
//!
//! One process, one thread, blocking on the event bus. No polling,
//! no timers, no background threads at rest. The secure link, the
//! event feed, the guard and the island all plug into the same bus.

use bimo_core::{mint_boot_epoch, run, Bus, Event, EyeProducer};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Windows proof gate: --gate [--gate-out path]
    // Runs the draw experiment on a real Windows host and exits with
    // the gate verdict (0 pass / 1 fail / 2 could not run).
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
    let data_dir = std::env::var_os("BIMO_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(".bimo"));
    let _ = std::fs::create_dir_all(&data_dir);
    let boot_epoch = mint_boot_epoch(&data_dir.join("boot-epoch"));
    let mut eye = EyeProducer::new(boot_epoch);
    let mut summary_gate = bimo_island::SummaryGate::new();

    run(bus.rx, move |state, ev| {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let summary = eye.observe(ev, now_secs);
        if let Err(refusal) = summary_gate.accept(&summary, now_secs) {
            let (_geo, name) = summary_gate.refusal_surface(refusal);
            if log {
                let _ = writeln!(std::io::stderr(), "[eye] summary refused: {name}");
            }
        }
        bimo_island::present(state, ev);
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
}
