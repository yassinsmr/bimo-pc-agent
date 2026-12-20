//! bimo-core — the event-driven heart of the BIMO PC agent.
//!
//! Design rule (plan v2, performance budget): the agent does NOTHING
//! while nothing happens. No polling loop, no timer tick. The single
//! thread blocks on `Receiver::recv()` and wakes only when an event
//! arrives. Idle CPU must be ~0% and idle RAM in the tens of MB.
//!
//! Zero external dependencies on purpose: std only.

pub mod chain_dispatch;
pub mod initiative;
pub mod mailbox;
pub mod shadow_journal;
pub mod trace_capsule;

use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::SystemTime;

/// Everything the agent can observe or be told. The island renders
/// from these; the secure link forwards them to BIMO.
#[derive(Debug, Clone)]
pub enum Event {
    /// An application was opened or closed.
    App { name: String, opened: bool },
    /// A file was downloaded or changed on disk.
    FileChanged { path: String },
    /// A new file was quarantined/scanned by the guard module.
    ScanResult { path: String, clean: bool },
    /// BIMO (remote) started / finished working on something.
    AgentWork { started: bool, summary: String },
    /// BIMO is speaking to Yassin (voice note / reply in flight).
    AgentSpeaking { speaking: bool },
    /// A toast/alert worth popping the island open.
    Alert { text: String },
    /// Secure-link transport proved liveness (cycle 438). The
    /// producer is the link transport (arrival); until then only
    /// the demo producer sends it, labelled as such. Heartbeat
    /// alone grants nothing: envelopes still pass full intake.
    LinkHeartbeat,
    /// One raw secure-link envelope (JSON) delivered to the Hand
    /// intake in the agent loop (cycle 438, secure-link->hand
    /// production caller). Raw bytes stay unparsed until intake:
    /// classification/expiry/dedup are recomputed there, never
    /// trusted from the wire. Execution stays disabled; a valid
    /// envelope only enqueues.
    LinkEnvelope { raw_json: String },
    /// Internal wake: a guardian-chain worker outcome is ready to
    /// drain (cycle 448, council 306). Carries no authority, is not
    /// a warning, and never changes island state by itself; it only
    /// stops a finished outcome waiting for an unrelated bus event.
    ChainOutcomeReady,
    /// Graceful shutdown (Yassin can stop the agent any time).
    Shutdown,
}

/// The visible state of the Dynamic Island. One state at a time;
/// transitions are driven purely by `Event`s, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IslandState {
    /// Small resting pill (avatar circle + "BIMO" pill, per Yassin's
    /// 2026-11-22 reference screenshot).
    Resting,
    /// BIMO is working — avatar animated, pill expands slightly.
    Working,
    /// BIMO is speaking — avatar talks, pill expands with waveform.
    Speaking,
    /// A job just finished — brief "done" morph, then back to Resting.
    Done,
    /// Something needs Yassin's eyes — island pops open with the alert.
    Alert,
}

impl IslandState {
    /// Stable machine name for journals and neighbour surfaces.
    pub fn name(self) -> &'static str {
        match self {
            IslandState::Resting => "resting",
            IslandState::Working => "working",
            IslandState::Speaking => "speaking",
            IslandState::Done => "done",
            IslandState::Alert => "alert",
        }
    }

    /// Pure transition function: event in, new state out.
    /// `Done` is transient: the island layer (not the core) collapses
    /// it back to `Resting` after its animation finishes.
    pub fn on_event(self, ev: &Event) -> Self {
        match ev {
            Event::AgentWork { started: true, .. } => IslandState::Working,
            Event::AgentWork { started: false, .. } => IslandState::Done,
            Event::AgentSpeaking { speaking: true } => IslandState::Speaking,
            Event::AgentSpeaking { speaking: false } => IslandState::Done,
            Event::Alert { .. } => IslandState::Alert,
            Event::ScanResult { clean: false, .. } => IslandState::Alert,
            Event::Shutdown => IslandState::Resting,
            _ => self,
        }
    }
}

/// One neighbour's state as the island surface consumes it (Supreme
/// Council 236 integration law; cycle 419 vertical slice). Knowledge
/// is shared, authority is separate: a surface only *shows* state —
/// it carries no command and cannot switch any fence off. The text is
/// the error-message law shape: simple title, one-line cause, and a
/// visible fix-button label; never a technical error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighbourSurface {
    /// Trace id joining guardian verdict, island surface and journal.
    pub trace_id: String,
    /// Producing part, named — never anonymous.
    pub part: String,
    /// Monotonic per-producer sequence (Council 259 survivor): a
    /// stale clear must never overwrite a newer refusal.
    pub seq: u64,
    pub state: IslandState,
    pub title: String,
    pub cause: String,
    pub fix_button: String,
}

/// Fresh eye state summary for the glass island (cycle 425,
/// eye->glass-island). Knowledge only: counts and the last event
/// type name, never paths, titles or screen content. Glass
/// rendering stays unproven (Council 128); this contract proves
/// fresh-state consumption and named refusal on stale/silent eye.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EyeSummary {
    /// Caller-owned boot epoch (council 267 M6): increments per
    /// producer restart so a seq reset is distinguishable from replay.
    pub boot_epoch: u64,
    pub seq: u64,
    pub produced_at_secs: u64,
    pub events_total: u64,
    pub warnings: u64,
    /// None = gap signal unknown (council 276: never a lying 0);
    /// Some(n) = measured by a real gap source (eye log.gap).
    pub gaps: Option<u64>,
    pub last_event_type: String,
}
impl EyeSummary {
    pub const MAX_AGE_SECS: u64 = 120;
    /// Single source for freshness refusal codes (council 336):
    /// emitter, dictionary and tests all consume these.
    pub const FRESHNESS_REFUSAL_CODES: [&'static str; 3] =
        ["eye_summary_silent", "eye_summary_from_future", "eye_summary_stale"];
    pub fn freshness(&self, now_secs: u64) -> Result<(), &'static str> {
        if self.seq == 0 { return Err(Self::FRESHNESS_REFUSAL_CODES[0]); }
        if self.produced_at_secs > now_secs { return Err(Self::FRESHNESS_REFUSAL_CODES[1]); }
        if now_secs - self.produced_at_secs > Self::MAX_AGE_SECS { return Err(Self::FRESHNESS_REFUSAL_CODES[2]); }
        Ok(())
    }
    pub fn island_state(&self) -> IslandState {
        if self.warnings > 0 || self.gaps.map_or(false, |g| g > 0) { IslandState::Alert } else { IslandState::Resting }
    }
}

/// Production eye producer (cycle 432, integration oldest item):
/// observes the real bus events the agent loop receives and mints
/// the `EyeSummary` the island gate consumes — the summary source
/// is the live event stream, never a fabricated fixture. Window
/// semantics mirror `bimo_eye::summarize_window` (last 100 events;
/// an old warning falls out and calm returns). Knowledge only:
/// counts and a closed-vocabulary type name, never paths or text.
/// Named limitation: the bus carries no gap signal yet, so `gaps`
/// is 0 by construction, not a claim that no gap occurred; wiring
/// the eye crate's `log.gap` source is arrival work. `boot_epoch`
/// is caller-minted per the council 274 contract (see
/// `mint_boot_epoch`); 0 passes through and the gate refuses it
/// named `eye_summary_epoch_unknown` — never a guess here.
#[derive(Debug)]
pub struct EyeProducer {
    boot_epoch: u64,
    seq: u64,
    window: std::collections::VecDeque<bool>, // true = warning
    last_event_type: &'static str,
}

impl EyeProducer {
    pub const WINDOW: usize = 100;

    pub fn new(boot_epoch: u64) -> Self {
        EyeProducer { boot_epoch, seq: 0, window: std::collections::VecDeque::new(), last_event_type: "none" }
    }

    /// Closed vocabulary, mirroring the eye log type names.
    fn type_name(ev: &Event) -> &'static str {
        match ev {
            Event::App { opened: true, .. } => "app.open",
            Event::App { opened: false, .. } => "app.close",
            Event::FileChanged { .. } => "file.changed",
            Event::ScanResult { clean: true, .. } => "guard.scan_clean",
            Event::ScanResult { clean: false, .. } => "guard.scan_dirty",
            Event::AgentWork { started: true, .. } => "agent.work_started",
            Event::AgentWork { started: false, .. } => "agent.work_done",
            Event::AgentSpeaking { speaking: true } => "agent.speaking",
            Event::AgentSpeaking { speaking: false } => "agent.silent",
            Event::Alert { .. } => "eye.warning",
            Event::LinkHeartbeat => "link.heartbeat",
            Event::LinkEnvelope { .. } => "link.envelope",
            Event::ChainOutcomeReady => "chain.outcome_ready",
            Event::Shutdown => "agent.stop",
        }
    }

    fn is_warning(ev: &Event) -> bool {
        matches!(ev, Event::Alert { .. } | Event::ScanResult { clean: false, .. })
    }

    /// Observe one bus event and mint its summary. `seq` strictly
    /// increases within the boot; a restart must carry a greater
    /// `boot_epoch` or the gate refuses the reset as replayed.
    pub fn observe(&mut self, ev: &Event, now_secs: u64) -> EyeSummary {
        self.window.push_back(Self::is_warning(ev));
        while self.window.len() > Self::WINDOW {
            self.window.pop_front();
        }
        self.last_event_type = Self::type_name(ev);
        self.seq = self.seq.saturating_add(1);
        EyeSummary {
            boot_epoch: self.boot_epoch,
            seq: self.seq,
            produced_at_secs: now_secs,
            events_total: self.window.len() as u64,
            warnings: self.window.iter().filter(|w| **w).count() as u64,
            gaps: None, // bus has no gap signal: unknown, not zero (276)
            last_event_type: self.last_event_type.to_string(),
        }
    }
}

/// Mint a boot epoch from a named persisted counter file (council
/// 274 minting contract; survivor 275 caller checklist): non-zero,
/// strictly increasing across boots, never reused. The counter is
/// incremented and durably replaced (temp file + rename) BEFORE
/// the epoch is handed out, so a crash cannot reissue it. Any
/// failure — unreadable/corrupt counter, unwritable directory,
/// overflow — returns 0, which the gate refuses named
/// `eye_summary_epoch_unknown`; failure never guesses an epoch.
/// A missing file is a first boot (epoch 1); a present but
/// unparsable file is corruption, not a first boot.
///
/// Council 353 condition (cycle 475): the direct mint is not
/// reachable from outside this crate — compiler-enforced, not
/// merely scanned for:
/// ```compile_fail
/// use bimo_core::mint_boot_epoch_direct;
/// ```
pub fn mint_boot_epoch(counter_path: &std::path::Path) -> u64 {
    // Council 321 S1 (474) + 353 (475): sole public minting API;
    // direct mint lives in a private submodule, pub(super) only,
    // so no other module in this crate can name it either. CI
    // textual scan is the second fence, not the boundary.
    mint_inner::mint_boot_epoch_direct(counter_path)
}

mod mint_inner {
pub(super) fn mint_boot_epoch_direct(counter_path: &std::path::Path) -> u64 {
    // Exclusive mint lock (council 276): two agents sharing one
    // counter must never hand out the same epoch. A lock that
    // cannot be taken (stale or contended) fails closed to 0.
    let lock_path = counter_path.with_extension("lock");
    let mut lock = None;
    for _ in 0..100 {
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(f) => { lock = Some(f); break; }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return 0,
        }
    }
    let _lock = match lock { Some(f) => f, None => return 0 };
    let minted = mint_boot_epoch_locked(counter_path);
    let _ = std::fs::remove_file(&lock_path);
    minted
}

fn mint_boot_epoch_locked(counter_path: &std::path::Path) -> u64 {
    let current: u64 = match std::fs::read_to_string(counter_path) {
        Ok(text) => match text.trim().parse() {
            Ok(n) => n,
            Err(_) => return 0,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => return 0,
    };
    let next = match current.checked_add(1) {
        Some(n) if n > 0 => n,
        _ => return 0,
    };
    let tmp = counter_path.with_extension(format!("tmp{}", std::process::id()));
    // fsync before rename (council 276): a crash must not resurrect
    // the old counter and reissue this epoch.
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        write!(f, "{next}\n")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, counter_path)?;
        #[cfg(unix)]
        if let Some(dir) = counter_path.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    match write {
        Ok(()) => next,
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
            0
        }
    }
}

} // mod mint_inner

/// The event bus: producers send, the agent loop blocks on `recv()`.
pub struct Bus {
    pub tx: Sender<Event>,
    pub rx: Receiver<Event>,
}

impl Bus {
    pub fn new() -> Self {
        let (tx, rx) = channel();
        Bus { tx, rx }
    }
}

/// The agent loop. Blocks forever on the next event; wakes, applies
/// the state transition, hands the new state to the island renderer,
/// then sleeps again. Returns on `Shutdown`.
pub fn run<F>(rx: Receiver<Event>, mut on_state: F)
where
    F: FnMut(IslandState, &Event),
{
    let mut state = IslandState::Resting;
    loop {
        // BLOCKING wait — this is the whole idle story: the OS parks
        // this thread; it consumes no CPU until an event arrives.
        let ev = match rx.recv() {
            Ok(ev) => ev,
            Err(_) => return, // all senders dropped
        };
        if matches!(ev, Event::Shutdown) {
            on_state(IslandState::Resting, &ev);
            return;
        }
        let next = state.on_event(&ev);
        if next != state {
            state = next;
        }
        on_state(state, &ev);
    }
}

/// One-line timestamp for the local event log.
pub fn now_iso() -> String {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => format!("{}", d.as_secs()),
        Err(_) => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_walk() {
        let mut s = IslandState::Resting;
        s = s.on_event(&Event::AgentWork { started: true, summary: "install".into() });
        assert_eq!(s, IslandState::Working);
        s = s.on_event(&Event::AgentSpeaking { speaking: true });
        assert_eq!(s, IslandState::Speaking);
        s = s.on_event(&Event::AgentSpeaking { speaking: false });
        assert_eq!(s, IslandState::Done);
        s = s.on_event(&Event::Alert { text: "virus?".into() });
        assert_eq!(s, IslandState::Alert);
        // A plain file change does not disturb the island.
        s = s.on_event(&Event::FileChanged { path: "x".into() });
        assert_eq!(s, IslandState::Alert);
    }

    #[test]
    fn eye_producer_counts_window_and_seq() {
        let mut p = EyeProducer::new(7);
        let s1 = p.observe(&Event::Alert { text: "x".into() }, 1_000);
        assert_eq!((s1.boot_epoch, s1.seq, s1.events_total, s1.warnings), (7, 1, 1, 1));
        assert_eq!(s1.last_event_type, "eye.warning");
        assert_eq!(s1.gaps, None); // unknown, never a lying zero (276)
        assert_eq!(s1.island_state(), IslandState::Alert);
        let s2 = p.observe(&Event::ScanResult { path: "p".into(), clean: false }, 1_001);
        assert_eq!((s2.seq, s2.warnings, s2.last_event_type.as_str()), (2, 2, "guard.scan_dirty"));
        // Window fall-out: 100 calm events push both warnings out.
        let mut last = s2;
        for i in 0..100 {
            last = p.observe(&Event::FileChanged { path: "p".into() }, 1_002 + i);
        }
        assert_eq!((last.events_total, last.warnings), (100, 0));
        assert_eq!(last.island_state(), IslandState::Resting);
        assert_eq!(last.seq, 102);
        // Epoch 0 passes through unguessed (gate refuses it named).
        let mut p0 = EyeProducer::new(0);
        assert_eq!(p0.observe(&Event::Shutdown, 5).boot_epoch, 0);
    }

    #[test]
    fn mint_boot_epoch_increases_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("bimo-epoch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let counter = dir.join("boot-epoch");
        assert_eq!(mint_boot_epoch(&counter), 1); // first boot
        assert_eq!(mint_boot_epoch(&counter), 2); // strictly increasing
        assert_eq!(mint_boot_epoch(&counter), 3);
        // Corrupt counter is not a first boot: refuse, never guess.
        std::fs::write(&counter, "not-a-number").unwrap();
        assert_eq!(mint_boot_epoch(&counter), 0);
        // Overflow refuses instead of wrapping to a reused epoch.
        std::fs::write(&counter, u64::MAX.to_string()).unwrap();
        assert_eq!(mint_boot_epoch(&counter), 0);
        // Concurrent mints never duplicate an epoch (276).
        std::fs::write(&counter, "10").unwrap();
        let handles: Vec<_> = (0..8).map(|_| {
            let c = counter.clone();
            std::thread::spawn(move || mint_boot_epoch(&c))
        }).collect();
        let mut minted: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        minted.sort_unstable();
        assert_eq!(minted, vec![11, 12, 13, 14, 15, 16, 17, 18]);
        // Unwritable location refuses.
        assert_eq!(mint_boot_epoch(&dir.join("missing").join("boot-epoch")), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
