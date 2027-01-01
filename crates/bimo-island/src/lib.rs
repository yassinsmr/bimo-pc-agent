//! bimo-island — the Dynamic Island + Liquid Glass renderer.
//!
//! Windows target (the Legion): a top-center popup window drawn
//! with Direct2D (native, GPU-paced). The window is drawn ONLY
//! while an animation or state change is in flight; at rest it
//! presents one static frame and sleeps — same rule as Oyenza Studio
//! and DockSide ("draws nothing while nothing moves").
//!
//! Glass in v1: DWM glass frame (DwmExtendFrameIntoClientArea, full
//! frame) gives the real blur-behind through the compositor; Direct2D
//! draws the capsule fill + specular rim + avatar circle on top.
//! A D2D GaussianBlur effect pass (device-context rendering) is a
//! later refinement — the blur-behind here is the compositor's, which
//! is also what HyperLand relies on.
//!
//! On non-Windows hosts this crate compiles to a stub so the core
//! can be built, tested and measured on BIMO's Linux machine.

use bimo_core::mailbox::MailboxState;
use bimo_core::{Event, EyeSummary, IslandState, NeighbourSurface};

/// Liquid Glass recipe, from Apple's HIG principles + the Windows
/// references (HyperLand v2.6, Oyenza Glass theme, DockSide):
///  1. Real blur-behind (DWM backdrop / Direct2D Gaussian blur),
///     strongest at the edges — refraction lives at the rim.
///  2. Specular rim: a bright 1px edge highlight, slightly stronger
///     on dark backgrounds (glass has no fill of its own).
///  3. Adaptive tint: ~35% dark dimming layer behind clear glass
///     when the content underneath is bright (HIG guidance).
///  4. Spring morph: island size animates with an iPhone-style
///     spring (overshoot on expand, firmer collapse).
///  5. Glass ONLY on the control layer (the island itself) — never
///     on content, never glass-on-glass.
///  6. Motion with a purpose: animation explains where the island
///     came from / what just happened; nothing decorative loops.
#[derive(Debug, Clone, Copy)]
pub struct GlassSpec {
    /// Gaussian blur radius behind the glass (px).
    pub blur_radius: f32,
    /// Dark dimming layer opacity behind clear glass (0.0–1.0).
    pub dim_opacity: f32,
    /// Specular rim brightness (0.0–1.0).
    pub rim_brightness: f32,
    /// Saturation boost of the blurred backdrop.
    pub saturation: f32,
}

impl Default for GlassSpec {
    fn default() -> Self {
        GlassSpec {
            blur_radius: 28.0, // HyperLand `$Liquid` default
            dim_opacity: 0.35, // Apple HIG guidance
            rim_brightness: 0.6,
            saturation: 1.4,
        }
    }
}

/// Island geometry per state. Resting = the reference screenshot:
/// avatar circle on top, glass "BIMO" pill below it.
#[derive(Debug, Clone, Copy)]
pub struct IslandGeometry {
    pub width: f32,
    pub height: f32,
    /// Avatar circle diameter (px) — 0 when the avatar is hidden.
    pub avatar_diameter: f32,
}

impl IslandGeometry {
    pub fn for_state(state: IslandState) -> Self {
        match state {
            IslandState::Resting => IslandGeometry { width: 120.0, height: 36.0, avatar_diameter: 56.0 },
            IslandState::Working => IslandGeometry { width: 220.0, height: 44.0, avatar_diameter: 56.0 },
            IslandState::Speaking => IslandGeometry { width: 260.0, height: 52.0, avatar_diameter: 64.0 },
            IslandState::Done => IslandGeometry { width: 200.0, height: 44.0, avatar_diameter: 56.0 },
            IslandState::Alert => IslandGeometry { width: 320.0, height: 72.0, avatar_diameter: 56.0 },
        }
    }

    fn lerp(a: IslandGeometry, b: IslandGeometry, t: f32) -> IslandGeometry {
        IslandGeometry {
            width: a.width + (b.width - a.width) * t,
            height: a.height + (b.height - a.height) * t,
            avatar_diameter: a.avatar_diameter + (b.avatar_diameter - a.avatar_diameter) * t,
        }
    }
}

/// Called by the core loop on every state change. On Windows this
/// drives the Direct2D window; elsewhere it is a no-op stub that
/// keeps the core measurable.
pub fn present(state: IslandState, _ev: &Event) {
    #[cfg(windows)]
    {
        let (title, cause) = state_surface_text(state);
        windows_impl::present_surface(state, title, cause);
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        // Stub: no window on Linux. Rendering is Windows-only.
    }
}

/// Present one neighbour surface on the island and return the
/// geometry it occupies — the single capture a caller journals.
/// On Windows this drives the same Direct2D window as `present`;
/// elsewhere it is the measurable stub. Glass rendering stays
/// unproven (Council 128 gate); this proves state consumption only.
pub fn present_surface(surface: &NeighbourSurface) -> IslandGeometry {
    #[cfg(windows)]
    windows_impl::present_surface(surface.state, &surface.title, &surface.cause);
    IslandGeometry::for_state(surface.state)
}

/// Black-island fallback (Council 128: glass unproven -> black
/// island). Witnessed 2026-12-21: the translucent glass fill
/// (white at 16% alpha, no text drawn) was unreadable against a
/// light Chrome bar. Until glass passes its proof gate the live
/// surface is opaque black with white text — contrast does not
/// depend on whatever is behind the window.
pub const ISLAND_FILL_RGBA: (f32, f32, f32, f32) = (0.02, 0.02, 0.02, 1.0);
pub const ISLAND_TEXT_RGBA: (f32, f32, f32, f32) = (1.0, 1.0, 1.0, 1.0);
/// Minimum painted pill size so title + cause stay readable even
/// in the small Resting geometry (120x36 logical state size).
pub const ISLAND_MIN_PILL_W: f32 = 360.0;
pub const ISLAND_MIN_PILL_H: f32 = 56.0;

/// Glass trial (Yassin order 2027-01-01: start the glass trial now).
/// Opt-in only: the black island stays the default until his blind
/// eye verdict on real captures (Council 128). Predecessors: the
/// documented Windows 11 route is DWM system backdrop
/// DWMSBT_TRANSIENTWINDOW (Desktop Acrylic, real compositor
/// blur-behind) + frame extended into the client area + a
/// translucent dim fill so white text survives bright backdrops;
/// undocumented SetWindowCompositionAttribute acrylic is declined.
/// Mica is wallpaper-tinted and opaque-ish, wrong for an overlay
/// that must blur what is actually behind it.
pub const GLASS_TRIAL_ENV: &str = "BIMO_GLASS_TRIAL";
/// DWM_SYSTEMBACKDROP_TYPE value: DWMSBT_TRANSIENTWINDOW = 3.
pub const GLASS_BACKDROP_TYPE: i32 = 3;
/// v4 light tint over the acrylic blur. Yassin verdict
/// 2027-01-01 on v3: glass means transparent see-through, the
/// island read black and the glass did not show (dark gradient
/// 35% stacked on dark fill 22%). v4: light tint only, alpha
/// 0.07, blurred backdrop colours/shapes show through; white
/// text stays readable via a dark text shadow, not dark fill.
pub const GLASS_TRIAL_FILL_RGBA: (f32, f32, f32, f32) = (1.0, 1.0, 1.0, 0.07);
/// Accent acrylic gradient, ABGR byte order: alpha 0x1A (10%),
/// white tint. Acrylic misbehaves at alpha 0 (predecessors raise
/// it to 1); 10% keeps the blur visible without a grey wash.
pub const GLASS_GRADIENT_ABGR: u32 = 0x1AFF_FFFF;

pub fn glass_trial_enabled_from(value: Option<&str>) -> bool {
    value == Some("1")
}

pub fn glass_trial_enabled() -> bool {
    glass_trial_enabled_from(std::env::var(GLASS_TRIAL_ENV).ok().as_deref())
}

/// Painted pill rectangle (left, top, right, bottom) inside the
/// window: single geometry shared by the Direct2D draw and the
/// window region that clips the acrylic backdrop to the capsule,
/// so blur never shows as a rectangle around the island.
pub fn pill_rect(geo: IslandGeometry, win_w: f32, win_h: f32) -> (f32, f32, f32, f32) {
    let pill_w = geo.width.max(ISLAND_MIN_PILL_W).min(win_w);
    let pill_h = geo.height.max(ISLAND_MIN_PILL_H).min(win_h - 10.0);
    let left = (win_w - pill_w) / 2.0;
    let top = win_h - 10.0 - pill_h;
    (left, top, left + pill_w, top + pill_h)
}

/// Monday-entry step 2 (cycle 545): honest island surface derived
/// ONLY from the in-PC mailbox ledger state. No fabricated content:
/// Idle rests, an unreviewed proposal shows Working (the other
/// agent owes a review), a reviewed proposal pops Alert because
/// only Yassin's decision is missing. The surface carries no
/// authority and executes nothing; execution stays disabled and
/// the label says so on the surface itself. Glass unproven
/// (Council 128); this proves mailbox-state consumption only.
pub const MAILBOX_ISLAND_SCOPE: &str =
    "mailbox-state-consumption-only; execution disabled; glass unproven council128";

/// Honest text for a bare state present: a state change must never
/// erase the readable surface into a blank pill (cycle 598 defect).
/// Display only; execution stays disabled and the cause says so.
pub fn state_surface_text(state: IslandState) -> (&'static str, &'static str) {
    match state {
        IslandState::Resting => ("BIMO كيتسنى", "حتى حدث ما خدام، والتنفيذ معطّل"),
        IslandState::Working => ("BIMO خدام", "خدمة جارية، والتنفيذ معطّل"),
        IslandState::Speaking => ("BIMO كيهضر", "صوت جاري، والتنفيذ معطّل"),
        IslandState::Done => ("سالات الخدمة", "الحدث سالا، والتنفيذ معطّل"),
        IslandState::Alert => ("تنبيه", "خاصك تشوف شنو وقع، والتنفيذ معطّل"),
    }
}

pub fn mailbox_surface(state: MailboxState, seq: u64) -> NeighbourSurface {
    let (island, title, cause, fix) = match state {
        // Idle means no proposal is pending, NOT that the ledger
        // is empty: decided/expired proposals and messages still
        // derive Idle (cycle 605). Never claim "mailbox empty".
        MailboxState::Idle => (
            IslandState::Resting,
            "حتى اقتراح ما كيتسنى",
            "السجل تقرا وما كاين حتى قرار معلق، والتنفيذ معطّل",
            "شوف السجل",
        ),
        MailboxState::AwaitingReview { .. } => (
            IslandState::Working,
            "اقتراح كيتسنى المراجعة",
            "الوكيل الآخر خاصو يراجع قبل قرارك، والتنفيذ معطّل",
            "شوف الاقتراح",
        ),
        MailboxState::AwaitingYassin { .. } => (
            IslandState::Alert,
            "اقتراح واجد لقرارك",
            "المراجعة سالات وبقى غير قرارك، والتنفيذ معطّل",
            "قرر في الاقتراح",
        ),
    };
    let proposal_seq = match state {
        MailboxState::Idle => 0,
        MailboxState::AwaitingReview { proposal_seq }
        | MailboxState::AwaitingYassin { proposal_seq } => proposal_seq,
    };
    NeighbourSurface {
        trace_id: format!("mailbox:{proposal_seq}"),
        part: "mailbox".to_string(),
        seq,
        state: island,
        title: title.to_string(),
        cause: cause.to_string(),
        fix_button: fix.to_string(),
    }
}

/// Present the mailbox-derived surface; returns its geometry.
pub fn present_mailbox(state: MailboxState, seq: u64) -> IslandGeometry {
    present_surface(&mailbox_surface(state, seq))
}

/// Boot surface: generic Resting, NOT mailbox Idle. Shown when
/// the configured machine ledger is unconfigured/missing/corrupt
/// (cycle 603 reader); the visible human ledger lives outside
/// the tool folder (spec 558) and is never parsed, so this
/// surface must not claim anything about mailbox contents.
pub fn boot_surface() -> NeighbourSurface {
    let (title, cause) = state_surface_text(IslandState::Resting);
    NeighbourSurface {
        trace_id: "boot".to_string(),
        part: "boot".to_string(),
        seq: 0,
        state: IslandState::Resting,
        title: title.to_string(),
        cause: cause.to_string(),
        fix_button: "شوف السجل".to_string(),
    }
}

/// Boot present (2026-12-21 island witness failure): the agent
/// loop blocks on the event bus and present() only ran inside
/// per-event handling, so with no production event producer the
/// renderer was never created and no island ever appeared.
/// Present the honest resting surface once at boot, before the
/// loop blocks. The surface itself states execution is
/// disabled. Display only, grants no authority.
pub fn present_boot() -> IslandGeometry {
    present_surface(&boot_surface())
}

/// Stub scope (council 290 condition 3): summary->island proves
/// state consumption only. Not Windows-visual, not glass
/// (Council 128 gate + Yassin blind judgment), not integration
/// completeness. Registry/capsule must keep this label.
pub const SUMMARY_ISLAND_SCOPE: &str =
    "state-consumption-only; glass unproven council128; not windows-visual";

/// Priority arbitration (council 290 condition 2 / 291 survivor):
/// a summary Alert latch or a presented chain/link surface wins
/// over the generic bus-state present for this event; otherwise
/// the generic state presents (so a calm summary never cancels
/// Working/Speaking, and a later specific surface still wins
/// because it sets surface_presented). Pure + table-tested.
pub fn arbitrate_generic_present(
    summary_alert: bool,
    surface_presented: bool,
    generic: IslandState,
) -> Option<IslandState> {
    if summary_alert || surface_presented { None } else { Some(generic) }
}

/// Stale-surface gate (Council 259 survivor S24): accepts a surface
/// only if its sequence is newer than the last accepted one, so a
/// replayed/stale clear cannot erase a current refusal. Display
/// only — accepting grants no authority.
/// Fail-closed reason code for every show/suppress decision
/// (council 285 survivor): no surface is shown or hidden without
/// a named reason the journal and night audio can consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceDecision {
    /// Newer seq: shown, replacing whatever was displayed
    /// (a newer Done replaces an Alert — it never sticks).
    ShownNewer,
    /// Seq not newer than last accepted: suppressed, counted,
    /// journal-coalesced (council 284 condition 4).
    SuppressedStaleOrReplayed,
    /// Same seq as last accepted, identical payload: duplicate.
    SuppressedDuplicate,
    /// Same seq, different payload: producer bug, never lumped
    /// silently with stale (council 308 condition).
    SuppressedEqualSeqConflict,
}
impl SurfaceDecision {
    pub fn code(self) -> &'static str {
        match self {
            SurfaceDecision::ShownNewer => "surface_shown_newer",
            SurfaceDecision::SuppressedStaleOrReplayed => "island_surface_stale_or_replayed",
            SurfaceDecision::SuppressedDuplicate => "island_surface_duplicate",
            SurfaceDecision::SuppressedEqualSeqConflict => "island_surface_equal_seq_conflict",
        }
    }
}

#[derive(Debug, Default)]
pub struct SurfaceGate {
    last_seq: u64,
    current: Option<IslandState>,
    suppressed_total: u64,
    suppressed_since_journal: u64,
    last_was_suppressed: bool,
    last_fingerprint: Option<(IslandState, String, String)>,
    storm: ReplayStormTracker,
}

impl SurfaceGate {
    /// Journal at most one stale-refusal line per this many
    /// suppressions (plus the first of a run): a replay flood
    /// cannot grow the journal unboundedly; the exact count is
    /// carried in the coalesced line and `suppressed_total`.
    pub const JOURNAL_EVERY: u64 = 100;

    pub fn new() -> Self {
        SurfaceGate::default()
    }

    pub fn current_state(&self) -> Option<IslandState> { self.current }
    /// True until first surface accepted: gate state is volatile,
    /// restart reopens low-seq window (epoch = arrival). Caller
    /// journals this marker at boot (council 308).
    pub fn volatile_restart(&self) -> bool { self.last_seq == 0 }
    pub fn suppressed_total(&self) -> u64 { self.suppressed_total }
    /// Caller records each suppressed surface with its clock;
    /// health is display-only (supervisor/night), never a gate.
    pub fn record_suppressed(&mut self, now_secs: u64) { self.storm.record_suppressed(now_secs); }
    /// Production path (council 336): suppression and storm
    /// recording are one call, so totals cannot diverge.
    pub fn decide_at(&mut self, surface: &NeighbourSurface, now_secs: u64)
        -> (Option<IslandGeometry>, SurfaceDecision, bool, u64) {
        let out = self.decide(surface);
        if out.0.is_none() { self.storm.record_suppressed(now_secs); }
        out
    }
    pub fn replay_storm_health(&self, now_secs: u64) -> ReplayStormHealth { self.storm.health(now_secs) }

    /// Decide + present. Returns (geometry if shown, decision,
    /// journal-worthy, coalesced suppressions since last journal
    /// line). Restart honesty: gate state is volatile — a fresh
    /// gate reopens a replay window for low seqs until a
    /// producer epoch exists (arrival); tested, named, not hidden.
    pub fn decide(&mut self, surface: &NeighbourSurface) -> (Option<IslandGeometry>, SurfaceDecision, bool, u64) {
        if surface.seq <= self.last_seq {
            let decision = if surface.seq == self.last_seq {
                match &self.last_fingerprint {
                    Some((st, ti, ca)) if *st == surface.state && *ti == surface.title && *ca == surface.cause
                        => SurfaceDecision::SuppressedDuplicate,
                    _ => SurfaceDecision::SuppressedEqualSeqConflict,
                }
            } else { SurfaceDecision::SuppressedStaleOrReplayed };
            self.suppressed_total = self.suppressed_total.saturating_add(1);
            self.suppressed_since_journal = self.suppressed_since_journal.saturating_add(1);
            let journal = !self.last_was_suppressed
                || self.suppressed_since_journal >= Self::JOURNAL_EVERY;
            self.last_was_suppressed = true;
            let coalesced = if journal { let c = self.suppressed_since_journal; self.suppressed_since_journal = 0; c } else { 0 };
            return (None, decision, journal, coalesced);
        }
        self.last_seq = surface.seq;
        self.last_was_suppressed = false;
        self.last_fingerprint = Some((surface.state, surface.title.clone(), surface.cause.clone()));
        self.current = Some(surface.state);
        (Some(present_surface(surface)), SurfaceDecision::ShownNewer, true, 0)
    }

    /// Flush coalesced suppressions not yet journaled (shutdown /
    /// night summary consumer): exact remainder, never lost.
    pub fn flush_suppressed(&mut self) -> u64 {
        let c = self.suppressed_since_journal;
        self.suppressed_since_journal = 0;
        c
    }

    /// Some(geometry) if accepted and presented, None if stale.
    pub fn accept(&mut self, surface: &NeighbourSurface) -> Option<IslandGeometry> {
        self.decide(surface).0
    }
}


/// Plain-language reason dictionary (council 309 survivor 1):
/// generated from the codes this crate actually emits — every
/// SurfaceDecision code and every eye-summary refusal name has
/// exactly one simple sentence for the island / night audio.
/// Unknown code = None, never an invented explanation.
pub const REASON_PLAIN_DICTIONARY: &[(&str, &str)] = &[
    ("surface_shown_newer", "بان سطح جديد وخدا بلاصة اللي كان"),
    ("island_surface_stale_or_replayed", "سطح قديم ولا معاود ما بانش"),
    ("island_surface_duplicate", "نفس السطح تعاود، ما بانش مرة أخرى"),
    ("island_surface_equal_seq_conflict", "جوج أسطح بنفس الرقم ومختلفين، الثاني ما بانش"),
    ("eye_summary_silent", "العين ساكتة، ما وصل حتى ملخص"),
    ("eye_summary_from_future", "ملخص العين جاي من وقت في المستقبل، ترفض"),
    ("eye_summary_stale", "ملخص العين قديم، ترفض"),
    ("eye_summary_replayed", "ملخص العين تعاود، ترفض"),
    ("eye_summary_epoch_unknown", "ما معروفش من أي إقلاع جا ملخص العين، ترفض"),
    ("eye_summary_stale_epoch", "ملخص العين من إقلاع قديم، ترفض"),
    ("replay_storm_normal", "تكرار الأسطح المكبوتة في الحد العادي"),
    ("replay_storm_elevated", "تكرار الأسطح المكبوتة زاد على العادي"),
    ("replay_storm_storm", "عاصفة تكرار: أسطح مكبوتة كتعاود بزاف"),
];
pub fn reason_plain(code: &str) -> Option<&'static str> {
    REASON_PLAIN_DICTIONARY.iter().find(|(c, _)| *c == code).map(|(_, t)| *t)
}

/// Replay-storm health signal (council 309 survivor 2): display
/// only for supervisor / night audio — it never changes a gate
/// decision. Bounded ring of suppression timestamps; exact total
/// kept separately so overflow loses timing, never the count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayStormHealth {
    pub level_code: &'static str,
    pub window_count: u64,
    pub window_capped: bool,
    pub total_suppressed: u64,
}
#[derive(Debug)]
pub struct ReplayStormTracker {
    ring: [u64; 128],
    head: usize,
    filled: usize,
    total: u64,
}
impl Default for ReplayStormTracker {
    fn default() -> Self { Self { ring: [0; 128], head: 0, filled: 0, total: 0 } }
}
impl ReplayStormTracker {
    pub const WINDOW_SECS: u64 = 60;
    pub const ELEVATED_AT: u64 = 20;
    pub const STORM_AT: u64 = 100;
    pub fn new() -> Self { Self::default() }
    pub fn record_suppressed(&mut self, now_secs: u64) {
        self.ring[self.head] = now_secs;
        self.head = (self.head + 1) % self.ring.len();
        self.filled = (self.filled + 1).min(self.ring.len());
        self.total = self.total.saturating_add(1);
    }
    /// Window count is a lower bound once the ring wraps (named:
    /// timing beyond 128 in-window suppressions is not retained,
    /// but STORM_AT < ring size so the level stays exact).
    pub fn health(&self, now_secs: u64) -> ReplayStormHealth {
        let window_count = self.ring[..self.filled].iter()
            .filter(|&&t| now_secs.saturating_sub(t) < Self::WINDOW_SECS && t <= now_secs)
            .count() as u64;
        let level_code = if window_count >= Self::STORM_AT { "replay_storm_storm" }
            else if window_count >= Self::ELEVATED_AT { "replay_storm_elevated" }
            else { "replay_storm_normal" };
        ReplayStormHealth { level_code, window_count, window_capped: window_count as usize >= self.ring.len(), total_suppressed: self.total }
    }
}

/// Eye-summary gate (cycle 425): accepts only a fresh, newer eye
/// summary; stale/silent/future/replayed summaries are refused by
/// name so the island never shows old calm over a dead eye.
/// Display only — no authority. Glass rendering unproven (128).
///
/// Epoch contract (council 274 now-conditions): the caller mints
/// boot_epoch — non-zero, strictly increasing across producer
/// boots, never reused, from a named persisted source; failure to
/// establish it must send 0 (refused unknown), never a guess.
/// Any greater epoch is accepted deliberately (missed boots must
/// not wedge the gate); the trust boundary is therefore the
/// caller: epoch+seq is ordering, not authenticity. A poisoned
/// huge epoch locks this gate instance (tested, named); recovery
/// is a new gate/session, never an in-band reset. Gate state and
/// counters are volatile in-memory: gate restart reopens a replay
/// window until a production caller forces epoch rollover or
/// persists state (arrival). Counter consumer is deferred to the
/// night-audio delta survivor (council 273); until then counters
/// are diagnostic-only, claimed as nothing more.
/// Read-only refusal counters (council 267 M10): knowledge for
/// the night-audio delta, never authority — nothing reads them to
/// change gate behaviour. Fields, not a map: unknown names cannot
/// enter. No reset, no detail stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SummaryRefusalCounters {
    pub silent: u64,
    pub from_future: u64,
    pub stale: u64,
    pub replayed: u64,
    pub epoch_unknown: u64,
    pub stale_epoch: u64,
}
#[derive(Debug, Default)]
pub struct SummaryGate {
    last_epoch: u64,
    last_seq: u64,
    counters: SummaryRefusalCounters,
    // Alert discipline (council 290 condition 4): repeated same
    // refusal re-presents Alert only first + every 100th; a name
    // change or an accepted summary resets. Latch semantics are
    // unchanged: every refusal still blocks the generic present.
    last_refusal_alert: Option<&'static str>,
    refusal_alert_run: u64,
    refusal_alert_presented: u64,
    refusal_alert_coalesced: u64,
    // Global bucket (council 324): name/accept churn cannot buy
    // unbounded presentations — at most 5 presented per rolling
    // 100-refusal window; counts stay exact globally.
    refusal_window: u64,
    refusal_window_presented: u64,
}
impl SummaryGate {
    /// Single source for gate refusal codes (council 336).
    pub const GATE_REFUSAL_CODES: [&'static str; 3] =
        ["eye_summary_replayed", "eye_summary_epoch_unknown", "eye_summary_stale_epoch"];
    pub fn new() -> Self { SummaryGate::default() }
    pub fn refusal_counters(&self) -> SummaryRefusalCounters { self.counters }
    /// (presented, coalesced) refusal-Alert counts, exact.
    pub fn refusal_alert_counts(&self) -> (u64, u64) {
        (self.refusal_alert_presented, self.refusal_alert_coalesced)
    }
    fn refusal_alert_decision(&mut self, refusal: &'static str) -> bool {
        if self.last_refusal_alert == Some(refusal) {
            self.refusal_alert_run = self.refusal_alert_run.saturating_add(1);
        } else {
            self.last_refusal_alert = Some(refusal);
            self.refusal_alert_run = 1;
        }
        if self.refusal_window >= 100 {
            self.refusal_window = 0;
            self.refusal_window_presented = 0;
        }
        self.refusal_window = self.refusal_window.saturating_add(1);
        let due = self.refusal_alert_run == 1 || self.refusal_alert_run % 100 == 0;
        let present = due && self.refusal_window_presented < 5;
        if present {
            self.refusal_window_presented =
                self.refusal_window_presented.saturating_add(1);
            self.refusal_alert_presented = self.refusal_alert_presented.saturating_add(1);
        } else {
            self.refusal_alert_coalesced = self.refusal_alert_coalesced.saturating_add(1);
        }
        present
    }
    fn refuse(&mut self, name: &'static str) -> &'static str {
        let c = &mut self.counters;
        let slot = match name {
            "eye_summary_silent" => &mut c.silent,
            "eye_summary_from_future" => &mut c.from_future,
            "eye_summary_stale" => &mut c.stale,
            "eye_summary_replayed" => &mut c.replayed,
            "eye_summary_epoch_unknown" => &mut c.epoch_unknown,
            "eye_summary_stale_epoch" => &mut c.stale_epoch,
            _ => return name,
        };
        *slot = slot.saturating_add(1);
        name
    }
    pub fn accept(&mut self, summary: &EyeSummary, now_secs: u64) -> Result<IslandGeometry, &'static str> {
        // Freshness first: a stale/future summary from a new epoch
        // must not advance last_epoch and lock out the real boot.
        if let Err(e) = summary.freshness(now_secs) { return Err(self.refuse(e)); }
        if summary.boot_epoch == 0 { return Err(self.refuse(Self::GATE_REFUSAL_CODES[1])); }
        if summary.boot_epoch < self.last_epoch { return Err(self.refuse(Self::GATE_REFUSAL_CODES[2])); }
        if summary.boot_epoch == self.last_epoch && summary.seq <= self.last_seq {
            return Err(self.refuse(Self::GATE_REFUSAL_CODES[0]));
        }
        // Greater epoch = new boot: seq baseline resets (any greater
        // epoch accepted; requiring +1 would wedge after two restarts).
        self.last_epoch = summary.boot_epoch;
        self.last_seq = summary.seq;
        self.last_refusal_alert = None;
        self.refusal_alert_run = 0;
        Ok(IslandGeometry::for_state(summary.island_state()))
    }
    /// Refusal display (council 266): a refused summary shows Alert
    /// geometry with the refusal name — never quiet Resting, never
    /// frozen last state.
    pub fn refusal_surface(&self, refusal: &'static str) -> (IslandGeometry, &'static str) {
        (IslandGeometry::for_state(IslandState::Alert), refusal)
    }
    /// Summary -> island production consumption (cycle 440,
    /// integration law): an accepted summary is presented on the
    /// island surface (its state drives the window on Windows),
    /// and a refused summary presents Alert — the gate output is
    /// consumed, never discarded. Returns the presented state so
    /// the caller can arbitrate priority (a summary Alert must
    /// not be overwritten by the generic bus-state present; a
    /// calm summary must not cancel Working/Speaking). Display
    /// only, no authority; glass rendering stays unproven
    /// (Council 128) — this proves state consumption, not glass.
    pub fn accept_and_present(
        &mut self,
        summary: &EyeSummary,
        now_secs: u64,
    ) -> Result<(IslandGeometry, IslandState), &'static str> {
        match self.accept(summary, now_secs) {
            Ok(geo) => {
                let state = summary.island_state();
                #[cfg(windows)]
                {
                    let (title, cause) = state_surface_text(state);
                    windows_impl::present_surface(state, title, cause);
                }
                Ok((geo, state))
            }
            Err(refusal) => {
                if self.refusal_alert_decision(refusal) {
                    #[cfg(windows)]
                    windows_impl::present_surface(IslandState::Alert, "ملخص ترفض", refusal);
                }
                Err(refusal)
            }
        }
    }
}

/// Windows proof-gate entry point. Runs the draw experiment and
/// returns the process exit code: 0 = gate passed, 1 = gate failed
/// (measurements outside budget), 2 = gate could not run (no window
/// / no D2D). The JSON report goes to stdout and, when given, to a file.
#[cfg(windows)]
pub fn run_gate(out_path: Option<&str>) -> i32 {
    windows_impl::run_gate(out_path)
}

/// Glass trial sequence for the capture set: collapsed, expanded,
/// alert, expand morph (fast then ease-out), collapse morph (slow
/// then accelerate), idle hold. Prints one phase line per phase so
/// the capture script can sync full-screen shots. Display only;
/// execution stays disabled. Non-Windows: refuses named.
#[cfg(not(windows))]
pub fn run_glass_trial() -> i32 {
    eprintln!("glass trial requires a real Windows host");
    3
}

#[cfg(windows)]
pub fn run_glass_trial() -> i32 {
    windows_impl::run_glass_trial()
}

#[cfg(not(windows))]
pub fn run_gate(_out_path: Option<&str>) -> i32 {
    eprintln!("gate requires a real Windows host (use the GitHub Actions workflow)");
    3
}

#[cfg(windows)]
mod windows_impl {
    use super::{
        glass_trial_enabled, pill_rect, GlassSpec, IslandGeometry, IslandState,
        GLASS_TRIAL_FILL_RGBA, ISLAND_FILL_RGBA, ISLAND_TEXT_RGBA,
    };
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows::core::{w, HSTRING};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Direct2D::Common::*;
    use windows::Win32::Graphics::Direct2D::*;
    use windows::Win32::Graphics::DirectWrite::*;
    use windows::Win32::Graphics::Dwm::{
        DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
        DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    };
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_UNKNOWN};
use windows::Win32::Graphics::Gdi::UpdateWindow;
    use windows::Win32::Graphics::Imaging::*;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    use windows::Win32::UI::Controls::MARGINS;
    use windows::Win32::UI::WindowsAndMessaging::*;

    const WIN_W: i32 = 400;
    const WIN_H: i32 = 120;
    const CLASS_NAME: windows::core::PCWSTR = w!("BimoIsland");

    // Performance budget for the gate (starting thresholds — [مستنتجة],
    // to be ratified against the real Legion, not Apple numbers):
    // idle CPU < 1% (one core), idle RSS < 100 MB, morph >= 50 fps,
    // morph CPU < 25% (one core) during continuous animation.
    const IDLE_CPU_MAX_PCT: f64 = 1.0;
    const IDLE_RSS_MAX_MB: f64 = 100.0;
    const MORPH_FPS_MIN: f64 = 50.0;
    const MORPH_CPU_MAX_PCT: f64 = 25.0;

    /// Draws the capsule + avatar circle into any Direct2D render
    /// target (live HWND window or offscreen WIC bitmap). `bg`
    /// fills the whole surface first when given (dark backdrop for
    /// snapshots so the glass reads on its own); None clears to
    /// transparent (the live window, where DWM glass is the backdrop).
    struct CapsulePainter {
        fill_brush: ID2D1SolidColorBrush,
        rim_brush: ID2D1SolidColorBrush,
        avatar_brush: ID2D1SolidColorBrush,
        text_brush: ID2D1SolidColorBrush,
        shadow_brush: ID2D1SolidColorBrush,
        glass: bool,
        title_format: IDWriteTextFormat,
        cause_format: IDWriteTextFormat,
    }

    fn text_format(
        factory: &IDWriteFactory,
        size: f32,
        weight: DWRITE_FONT_WEIGHT,
    ) -> Result<IDWriteTextFormat, String> {
        unsafe {
            let fmt = factory
                .CreateTextFormat(
                    w!("Segoe UI"),
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    size,
                    w!("ar"),
                )
                .map_err(|e| format!("text format: {e}"))?;
            let _ = fmt.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
            let _ = fmt.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            let _ = fmt.SetReadingDirection(DWRITE_READING_DIRECTION_RIGHT_TO_LEFT);
            Ok(fmt)
        }
    }

    impl CapsulePainter {
        fn new(target: &ID2D1RenderTarget, spec: &GlassSpec, glass: bool) -> Result<Self, String> {
            unsafe {
                // Default: black-island fallback, opaque fill
                // (translucent tint was unreadable witnessed
                // 2026-12-21). Glass trial only: dim layer over
                // the compositor acrylic blur-behind.
                let (r, g, b, a) = if glass { GLASS_TRIAL_FILL_RGBA } else { ISLAND_FILL_RGBA };
                let fill_brush = target
                    .CreateSolidColorBrush(&D2D1_COLOR_F { r, g, b, a }, None)
                    .map_err(|e| format!("fill brush: {e}"))?;
                let rim_brush = target
                    .CreateSolidColorBrush(
                        &D2D1_COLOR_F { r: 1.0, g: 1.0, b: 1.0, a: if glass { 0.85 } else { spec.rim_brightness * 0.6 } },
                        None,
                    )
                    .map_err(|e| format!("rim brush: {e}"))?;
                let avatar_brush = target
                    .CreateSolidColorBrush(
                        &D2D1_COLOR_F { r: 0.25, g: 0.55, b: 1.0, a: 1.0 },
                        None,
                    )
                    .map_err(|e| format!("avatar brush: {e}"))?;
                let (r, g, b, a) = ISLAND_TEXT_RGBA;
                let text_brush = target
                    .CreateSolidColorBrush(&D2D1_COLOR_F { r, g, b, a }, None)
                    .map_err(|e| format!("text brush: {e}"))?;
                // v4 glass: dark text shadow carries readability
                // over bright blurred backdrops, fill stays light.
                let shadow_brush = target
                    .CreateSolidColorBrush(
                        &D2D1_COLOR_F { r: 0.0, g: 0.0, b: 0.05, a: 0.65 },
                        None,
                    )
                    .map_err(|e| format!("shadow brush: {e}"))?;
                let dw_factory: IDWriteFactory =
                    DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
                        .map_err(|e| format!("DWrite factory: {e}"))?;
                let title_format = text_format(&dw_factory, 16.0, DWRITE_FONT_WEIGHT_BOLD)?;
                let cause_format = text_format(&dw_factory, 12.0, DWRITE_FONT_WEIGHT_NORMAL)?;
                Ok(CapsulePainter {
                    fill_brush,
                    rim_brush,
                    avatar_brush,
                    text_brush,
                    shadow_brush,
                    glass,
                    title_format,
                    cause_format,
                })
            }
        }

        fn draw(
            &self,
            target: &ID2D1RenderTarget,
            geo: IslandGeometry,
            bg: Option<D2D1_COLOR_F>,
            text: Option<(&str, &str)>,
        ) -> Result<(), String> {
            self.draw_sized(target, geo, bg, text, WIN_W as f32, WIN_H as f32, false)
        }

        fn draw_sized(
            &self,
            target: &ID2D1RenderTarget,
            geo: IslandGeometry,
            bg: Option<D2D1_COLOR_F>,
            text: Option<(&str, &str)>,
            win_w: f32,
            win_h: f32,
            glass: bool,
        ) -> Result<(), String> {
            unsafe {
                target.BeginDraw();
                match bg {
                    Some(c) => target.Clear(Some(&c)),
                    None => {
                        target.Clear(Some(&D2D1_COLOR_F { r: 0.0, g: 0.0, b: 0.0, a: 0.0 }));
                    }
                }
                // Pill: bottom-anchored, centered, capsule radius.
                // Painted at least ISLAND_MIN_PILL_* so the text
                // stays readable in the small Resting geometry.
                let (left, top, right, bottom) = if glass {
                    (1.0, 1.0, win_w - 1.0, win_h - 1.0)
                } else {
                    pill_rect(geo, win_w, win_h)
                };
                let pill_w = right - left;
                let pill_h = bottom - top;
                let pill = D2D1_ROUNDED_RECT {
                    rect: D2D_RECT_F { left, top, right, bottom },
                    radiusX: pill_h / 2.0,
                    radiusY: pill_h / 2.0,
                };
                target.FillRoundedRectangle(&pill, &self.fill_brush);
                target.DrawRoundedRectangle(&pill, &self.rim_brush, 1.0, None);
                // Avatar circle above the pill (reference screenshot),
                // capped so it never covers the text lines.
                let d = if glass { 34.0 } else { geo.avatar_diameter.min(36.0) };
                let mut avatar = D2D1_ELLIPSE::default();
                if glass {
                    avatar.point.X = right - 30.0;
                    avatar.point.Y = top + pill_h / 2.0;
                } else {
                    avatar.point.X = win_w / 2.0;
                    avatar.point.Y = d / 2.0 + 6.0;
                }
                avatar.radiusX = d / 2.0;
                avatar.radiusY = d / 2.0;
                target.FillEllipse(&avatar, &self.avatar_brush);
                // Title + cause, white on opaque black. DirectWrite
                // shapes the Arabic and lays it out right-to-left.
                if let Some((title, cause)) = text {
                    let title_rect = D2D_RECT_F {
                        left: left + 16.0,
                        right: if glass { right - 56.0 } else { left + pill_w - 16.0 },
                        top,
                        bottom: top + pill_h * 0.55,
                    };
                    let title_w: Vec<u16> = title.encode_utf16().collect();
                    if self.glass {
                        for (dx, dy) in [(1.0, 1.0), (-1.0, 1.0), (1.0, -1.0), (-1.0, -1.0)] {
                            let shadow_rect = D2D_RECT_F {
                                left: title_rect.left + dx,
                                right: title_rect.right + dx,
                                top: title_rect.top + dy,
                                bottom: title_rect.bottom + dy,
                            };
                            target.DrawText(
                                &title_w,
                                &self.title_format,
                                &shadow_rect,
                                &self.shadow_brush,
                                D2D1_DRAW_TEXT_OPTIONS_NONE,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                    }
                    target.DrawText(
                        &title_w,
                        &self.title_format,
                        &title_rect,
                        &self.text_brush,
                        D2D1_DRAW_TEXT_OPTIONS_NONE,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                    let cause_rect = D2D_RECT_F {
                        left: left + 16.0,
                        top: top + pill_h * 0.52,
                        right: if glass { right - 56.0 } else { left + pill_w - 16.0 },
                        bottom: top + pill_h,
                    };
                    let cause_w: Vec<u16> = cause.encode_utf16().collect();
                    if self.glass {
                        for (dx, dy) in [(1.0, 1.0), (-1.0, 1.0), (1.0, -1.0), (-1.0, -1.0)] {
                            let shadow_rect = D2D_RECT_F {
                                left: cause_rect.left + dx,
                                right: cause_rect.right + dx,
                                top: cause_rect.top + dy,
                                bottom: cause_rect.bottom + dy,
                            };
                            target.DrawText(
                                &cause_w,
                                &self.cause_format,
                                &shadow_rect,
                                &self.shadow_brush,
                                D2D1_DRAW_TEXT_OPTIONS_NONE,
                                DWRITE_MEASURING_MODE_NATURAL,
                            );
                        }
                    }
                    target.DrawText(
                        &cause_w,
                        &self.cause_format,
                        &cause_rect,
                        &self.text_brush,
                        D2D1_DRAW_TEXT_OPTIONS_NONE,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }
                target
                    .EndDraw(None, None)
                    .map_err(|e| format!("EndDraw: {e}"))?;
                Ok(())
            }
        }
    }

    struct Renderer {
        // Kept for future resize/recreate; the render target owns the
        // live HWND reference today.
        _hwnd: HWND,
        target: ID2D1HwndRenderTarget,
        painter: CapsulePainter,
        dwm_glass: bool,
        glass: bool,
        win_w: i32,
        win_h: i32,
    }

    static RENDERER: OnceLock<Mutex<Option<Renderer>>> = OnceLock::new();

    // COM interfaces wrap raw pointers: the renderer lives on the
    // main thread only (gate + present both run there).
    unsafe impl Send for Renderer {}

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return LRESULT(0);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn pump_messages() {
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }


    #[repr(C)]
    struct AccentPolicy { state: i32, flags: i32, gradient: u32, animation: i32 }
    #[repr(C)]
    struct WindowCompositionAttribData {
        attrib: i32,
        pv_data: *mut core::ffi::c_void,
        cb_data: usize,
    }

    fn apply_accent_acrylic(hwnd: HWND) -> bool {
        use windows::core::s;
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        unsafe {
            let Ok(user32) = LoadLibraryA(s!("user32.dll")) else { return false };
            let Some(proc) = GetProcAddress(user32, s!("SetWindowCompositionAttribute")) else {
                return false;
            };
            let set_attr: unsafe extern "system" fn(
                HWND,
                *mut WindowCompositionAttribData,
            ) -> i32 = std::mem::transmute(proc);
            // ACCENT_ENABLE_ACRYLICBLURBEHIND=4, WCA_ACCENT_POLICY=19.
            // v4: light gradient at 10% alpha (ABGR) so blurred
            // backdrop detail shows through as real glass; flags 0
            // for acrylic (window-vibrancy predecessor fix).
            let mut policy = AccentPolicy {
                state: 4,
                flags: 0,
                gradient: crate::GLASS_GRADIENT_ABGR,
                animation: 0,
            };
            let mut data = WindowCompositionAttribData {
                attrib: 19,
                pv_data: &mut policy as *mut _ as *mut core::ffi::c_void,
                cb_data: std::mem::size_of::<AccentPolicy>(),
            };
            set_attr(hwnd, &mut data) != 0
        }
    }

    impl Renderer {
        fn create() -> Result<Renderer, String> {
            unsafe {
                let hinstance = windows::Win32::Foundation::HINSTANCE(
                    GetModuleHandleW(None).map_err(|e| format!("GetModuleHandleW: {e}"))?.0,
                );
                let wc = WNDCLASSW {
                    style: CS_HREDRAW | CS_VREDRAW,
                    lpfnWndProc: Some(wnd_proc),
                    hInstance: hinstance,
                    lpszClassName: CLASS_NAME,
                    ..Default::default()
                };
                if RegisterClassW(&wc) == 0 {
                    return Err("RegisterClassW failed".into());
                }
                let glass = glass_trial_enabled();
                let (win_w, win_h) = if glass { (380, 84) } else { (WIN_W, WIN_H) };
                let screen_w = GetSystemMetrics(SM_CXSCREEN);
                let x = (screen_w - win_w) / 2;
                let hwnd = CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    CLASS_NAME,
                    w!("BIMO"),
                    WS_POPUP,
                    x,
                    12,
                    win_w,
                    win_h,
                    None,
                    None,
                    Some(hinstance),
                    None,
                )
                .map_err(|e| format!("CreateWindowExW: {e}"))?;

                // Full-frame DWM glass: the compositor blurs the
                // backdrop behind the whole window (real blur-behind).
                let margins = MARGINS {
                    cxLeftWidth: -1,
                    cxRightWidth: -1,
                    cyTopHeight: -1,
                    cyBottomHeight: -1,
                };
                let mut dwm_glass = DwmExtendFrameIntoClientArea(hwnd, &margins).is_ok();
                if glass {
                    // Overlay predecessors (WinIsland/HyperLand class):
                    // documented Desktop Acrylic (transient backdrop)
                    // witnessed flat bright grey on this device, detail
                    // behind invisible. The shaped-overlay route is the
                    // accent acrylic blur-behind with a dark gradient:
                    // real compositor blur, focus-independent.
                    let ok = apply_accent_acrylic(hwnd);
                    let corner = DWMWCP_ROUND;
                    let _ = DwmSetWindowAttribute(
                        hwnd,
                        DWMWA_WINDOW_CORNER_PREFERENCE,
                        &corner as *const _ as *const core::ffi::c_void,
                        std::mem::size_of_val(&corner) as u32,
                    );
                    dwm_glass = dwm_glass && ok;
                    eprintln!("[island] glass trial backdrop ok={ok}");
                }
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                let _ = UpdateWindow(hwnd);

                let factory = D2D1CreateFactory::<ID2D1Factory>(
                    D2D1_FACTORY_TYPE_SINGLE_THREADED,
                    None,
                )
                .map_err(|e| format!("D2D1CreateFactory: {e}"))?;
                let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                    r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
                    pixelFormat: D2D1_PIXEL_FORMAT {
                        format: DXGI_FORMAT_UNKNOWN,
                        alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                    },
                    dpiX: 0.0,
                    dpiY: 0.0,
                    usage: D2D1_RENDER_TARGET_USAGE_NONE,
                    minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
                };
                let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                    hwnd,
                    pixelSize: D2D_SIZE_U { width: win_w as u32, height: win_h as u32 },
                    presentOptions: D2D1_PRESENT_OPTIONS_NONE,
                };
                let target = factory
                    .CreateHwndRenderTarget(&rt_props, &hwnd_props)
                    .map_err(|e| format!("CreateHwndRenderTarget: {e}"))?;
                target.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

                let spec = GlassSpec::default();
                let painter = CapsulePainter::new(&target, &spec, glass)?;

                Ok(Renderer { _hwnd: hwnd, target, painter, dwm_glass, glass, win_w, win_h })
            }
        }

        fn draw(
            &self,
            geo: IslandGeometry,
            text: Option<(&str, &str)>,
        ) -> Result<(), String> {
            if self.glass {
                // Window IS the capsule: DWM backdrop fills window
                // bounds and ignores region clipping (witnessed in
                // first capture set), so size the window to the pill.
                let w = (geo.width.max(360.0) + 20.0) as i32;
                let h = (geo.height.max(56.0) + 28.0) as i32;
                unsafe {
                    let screen_w = GetSystemMetrics(SM_CXSCREEN);
                    let _ = SetWindowPos(
                        self._hwnd,
                        Some(HWND_TOPMOST),
                        (screen_w - w) / 2,
                        12,
                        w,
                        h,
                        SWP_NOACTIVATE,
                    );
                    let _ = self.target.Resize(&D2D_SIZE_U { width: w as u32, height: h as u32 });
                }
                return self.painter.draw_sized(
                    &self.target, geo, None, text, w as f32, h as f32, true,
                );
            }
            self.painter.draw(&self.target, geo, None, text)
        }
    }

    fn renderer() -> &'static Mutex<Option<Renderer>> {
        RENDERER.get_or_init(|| Mutex::new(None))
    }

    pub fn present_surface(state: IslandState, title: &str, cause: &str) {
        present_inner(state, Some((title, cause)));
    }

    fn present_inner(state: IslandState, text: Option<(&str, &str)>) {
        let mut slot = match renderer().lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if slot.is_none() {
            match Renderer::create() {
                Ok(r) => *slot = Some(r),
                Err(e) => {
                    eprintln!("[island] renderer unavailable: {e}");
                    return;
                }
            }
        }
        if let Some(r) = slot.as_ref() {
            let geo = IslandGeometry::for_state(state);
            if let Err(e) = r.draw(geo, text) {
                eprintln!("[island] draw failed: {e}");
            }
        }
        // Settle the window (show/paint messages) before the
        // caller blocks on the bus again; without a pump the
        // boot frame can sit unpainted.
        pump_messages();
    }

    /// Renders the same capsule offscreen (WIC bitmap target) and
    /// saves it as a PNG, so Yassin can SEE the island — the gate
    /// runner has no screen to look at. Two shots per gate run:
    /// resting + mid-morph. A failed shot is reported in the JSON
    /// but does not fail the performance gate.
    fn save_snapshot(path: &str, geo: IslandGeometry) -> Result<(), String> {
        unsafe {
            // WIC is COM: the thread must be initialized before any
            // CoCreateInstance call (missing this was the 2026-11-23
            // gate-run failure: 0x800401F0 CO_E_NOTINITIALIZED).
            // S_FALSE (already initialized) is fine — ignore the result.
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let wic: IWICImagingFactory = CoCreateInstance(
                &CLSID_WICImagingFactory,
                None,
                CLSCTX_INPROC_SERVER,
            )
            .map_err(|e| format!("WIC factory: {e}"))?;
            let bitmap = wic
                .CreateBitmap(
                    WIN_W as u32,
                    WIN_H as u32,
                    &GUID_WICPixelFormat32bppPBGRA,
                    WICBitmapCacheOnDemand,
                )
                .map_err(|e| format!("WIC bitmap: {e}"))?;
            let factory = D2D1CreateFactory::<ID2D1Factory>(
                D2D1_FACTORY_TYPE_SINGLE_THREADED,
                None,
            )
            .map_err(|e| format!("D2D factory: {e}"))?;
            let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 0.0,
                dpiY: 0.0,
                usage: D2D1_RENDER_TARGET_USAGE_NONE,
                minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
            };
            let wic_target = factory
                .CreateWicBitmapRenderTarget(&bitmap, &rt_props)
                .map_err(|e| format!("WIC render target: {e}"))?;
            wic_target.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            let spec = GlassSpec::default();
            let painter = CapsulePainter::new(&wic_target, &spec, false)?;
            // Dark slate backdrop (phone-wallpaper stand-in) so the
            // glass capsule is visible in the PNG on its own.
            painter.draw(
                &wic_target,
                geo,
                Some(D2D1_COLOR_F { r: 0.07, g: 0.08, b: 0.14, a: 1.0 }),
                None,
            )?;

            let stream = wic
                .CreateStream()
                .map_err(|e| format!("WIC stream: {e}"))?;
            stream
                .InitializeFromFilename(&HSTRING::from(path), 0x4000_0000)
                .map_err(|e| format!("WIC stream file: {e}"))?;
            let encoder = wic
                .CreateEncoder(&GUID_ContainerFormatPng, std::ptr::null())
                .map_err(|e| format!("PNG encoder: {e}"))?;
            encoder
                .Initialize(&stream, WICBitmapEncoderNoCache)
                .map_err(|e| format!("encoder init: {e}"))?;
            let mut frame: Option<IWICBitmapFrameEncode> = None;
            let mut bag: Option<
                windows::Win32::System::Com::StructuredStorage::IPropertyBag2,
            > = None;
            encoder
                .CreateNewFrame(&mut frame, &mut bag)
                .map_err(|e| format!("PNG frame: {e}"))?;
            let frame = frame.ok_or("PNG frame missing")?;
            frame
                .Initialize(bag.as_ref())
                .map_err(|e| format!("frame init: {e}"))?;
            frame
                .SetSize(WIN_W as u32, WIN_H as u32)
                .map_err(|e| format!("frame size: {e}"))?;
            let mut fmt = GUID_WICPixelFormat32bppPBGRA;
            frame
                .SetPixelFormat(&mut fmt)
                .map_err(|e| format!("frame format: {e}"))?;
            frame
                .WriteSource(&bitmap, std::ptr::null())
                .map_err(|e| format!("frame write: {e}"))?;
            frame.Commit().map_err(|e| format!("frame commit: {e}"))?;
            encoder.Commit().map_err(|e| format!("encoder commit: {e}"))?;
            Ok(())
        }
    }

    // ---- measurement helpers ----

    fn sample_process() -> (u64, u64) {
        // Returns (working-set bytes, total CPU time in 100ns units).
        unsafe {
            let h = GetCurrentProcess();
            let mut mem = PROCESS_MEMORY_COUNTERS_EX::default();
            mem.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            let rss = if GetProcessMemoryInfo(
                h,
                &mut mem as *mut PROCESS_MEMORY_COUNTERS_EX
                    as *mut windows::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS,
                mem.cb,
            )
            .is_ok() {
                mem.WorkingSetSize as u64
            } else {
                0
            };
            let mut _creation = windows::Win32::Foundation::FILETIME::default();
            let mut _exit = windows::Win32::Foundation::FILETIME::default();
            let mut kernel = windows::Win32::Foundation::FILETIME::default();
            let mut user = windows::Win32::Foundation::FILETIME::default();
            let cpu = if GetProcessTimes(h, &mut _creation, &mut _exit, &mut kernel, &mut user)
                .is_ok()
            {
                let k = ((kernel.dwHighDateTime as u64) << 32) | kernel.dwLowDateTime as u64;
                let u = ((user.dwHighDateTime as u64) << 32) | user.dwLowDateTime as u64;
                k + u
            } else {
                0
            };
            (rss, cpu)
        }
    }

    fn cpu_pct(cpu0: u64, cpu1: u64, wall: Duration) -> f64 {
        if wall.is_zero() {
            return 0.0;
        }
        let delta_100ns = cpu1.saturating_sub(cpu0) as f64;
        let wall_100ns = wall.as_secs_f64() * 10_000_000.0;
        delta_100ns / wall_100ns * 100.0
    }

    pub fn run_glass_trial() -> i32 {
        use std::io::Write;
        let phases: [(IslandState, &str, &str, u64); 3] = [
            (IslandState::Resting, "BIMO كيتسنى", "حتى حدث ما خدام، والتنفيذ معطّل", 4000),
            (IslandState::Working, "BIMO خدام", "خدمة جارية، والتنفيذ معطّل", 4000),
            (IslandState::Alert, "اقتراح واجد لقرارك", "المراجعة سالات وبقى غير قرارك، والتنفيذ معطّل", 4000),
        ];
        for (state, title, cause, ms) in phases {
            println!("phase={state:?}");
            let _ = std::io::stdout().flush();
            present_surface(state, title, cause);
            std::thread::sleep(Duration::from_millis(ms));
        }
        // Morph expand: fast entry, ease-out. Collapse: slow, accelerate.
        let resting = IslandGeometry::for_state(IslandState::Resting);
        let alert = IslandGeometry::for_state(IslandState::Alert);
        for (name, from, to, ease_out) in [
            ("morph_expand", resting, alert, true),
            ("morph_collapse", alert, resting, false),
        ] {
            println!("phase={name}");
            let _ = std::io::stdout().flush();
            let start = Instant::now();
            loop {
                let u = (start.elapsed().as_secs_f32() / 1.2).min(1.0);
                let t = if ease_out { 1.0 - (1.0 - u).powi(3) } else { u * u };
                present_geo(IslandGeometry::lerp(from, to, t), Some(("BIMO", "التنفيذ معطّل")));
                if u >= 1.0 { break; }
                std::thread::sleep(Duration::from_millis(16));
            }
            std::thread::sleep(Duration::from_millis(1500));
        }
        println!("phase=idle");
        let _ = std::io::stdout().flush();
        present_surface(IslandState::Resting, "BIMO كيتسنى", "حتى حدث ما خدام، والتنفيذ معطّل");
        std::thread::sleep(Duration::from_secs(12));
        // Hold mode: keep the island live top-centre for Yassin's
        // eye verdict until the process is stopped externally.
        if std::env::var("BIMO_GLASS_HOLD").ok().as_deref() == Some("1") {
            println!("phase=hold");
            let _ = std::io::stdout().flush();
            loop {
                for (state, title, cause, _) in phases {
                    present_surface(state, title, cause);
                    std::thread::sleep(Duration::from_secs(6));
                }
            }
        }
        println!("phase=done");
        let _ = std::io::stdout().flush();
        0
    }

    fn present_geo(geo: IslandGeometry, text: Option<(&str, &str)>) {
        let mut slot = match renderer().lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if slot.is_none() {
            match Renderer::create() {
                Ok(r) => *slot = Some(r),
                Err(e) => {
                    eprintln!("[island] renderer unavailable: {e}");
                    return;
                }
            }
        }
        if let Some(r) = slot.as_ref() {
            let _ = r.draw(geo, text);
        }
        pump_messages();
    }

    /// The gate experiment. Prints the JSON report to stdout.
    pub fn run_gate(out_path: Option<&str>) -> i32 {
        let spec = GlassSpec::default();
        let resting = IslandGeometry::for_state(IslandState::Resting);
        let working = IslandGeometry::for_state(IslandState::Working);

        let mut renderer = match Renderer::create() {
            Ok(r) => r,
            Err(e) => {
                let json = format!(
                    "{{\"gate\":\"error\",\"reason\":\"renderer creation failed: {}\"}}",
                    e.replace('"', "'")
                );
                println!("{json}");
                return 2;
            }
        };
        let dwm_glass = renderer.dwm_glass;
        if renderer.draw(resting, None).is_err() {
            println!("{{\"gate\":\"error\",\"reason\":\"first draw failed\"}}");
            return 2;
        }

        // Screenshots for Yassin (offscreen PNGs, taken before the
        // timed phases so file I/O never touches the measurements).
        let mid_morph = IslandGeometry::lerp(resting, working, 0.5);
        let mut shots_ok = true;
        let mut shots_error: Option<String> = None;
        for (path, geo) in [
            ("island-resting.png", resting),
            ("island-morph.png", mid_morph),
        ] {
            if let Err(e) = save_snapshot(path, geo) {
                shots_ok = false;
                shots_error = Some(format!("{path}: {e}"));
                eprintln!("[gate] snapshot failed: {path}: {e}");
                break;
            }
        }

        // Phase A — idle 60 s: one static frame, then nothing.
        let mut rss_min = u64::MAX;
        let mut rss_max = 0u64;
        let mut rss_sum = 0u64;
        let idle_start = Instant::now();
        let (_rss0, cpu0) = sample_process();
        for _ in 0..60 {
            std::thread::sleep(Duration::from_secs(1));
            pump_messages();
            let (rss, _) = sample_process();
            if rss > 0 {
                rss_min = rss_min.min(rss);
                rss_max = rss_max.max(rss);
                rss_sum += rss;
            }
        }
        let idle_wall = idle_start.elapsed();
        let (rss1, cpu1) = sample_process();
        let idle_cpu = cpu_pct(cpu0, cpu1, idle_wall);
        let idle_rss_mean_kb = if rss_sum > 0 { rss_sum / 60 / 1024 } else { rss1 / 1024 };
        let idle_rss_min_kb = if rss_min == u64::MAX { 0 } else { rss_min / 1024 };
        let idle_rss_max_kb = rss_max / 1024;

        // Phase B — continuous morph 10 s: Resting <-> Working spring.
        let morph_start = Instant::now();
        let (_m_rss0, m_cpu0) = sample_process();
        let mut v: f32 = 0.0;
        let mut vel: f32 = 0.0;
        let mut target: f32 = 1.0;
        let mut last_switch = Instant::now();
        let mut frames: u64 = 0;
        let omega: f32 = 2.0 * std::f32::consts::PI / 0.5; // ~0.5 s response
        let k: f32 = omega * omega;
        let c: f32 = 2.0 * 0.8 * omega; // damping ~0.8
        let dt: f32 = 1.0 / 60.0;
        let mut draw_error: Option<String> = None;
        while morph_start.elapsed() < Duration::from_secs(10) {
            pump_messages();
            if last_switch.elapsed() > Duration::from_millis(700) {
                target = 1.0 - target;
                last_switch = Instant::now();
            }
            let accel = -k * (v - target) - c * vel;
            vel += accel * dt;
            v += vel * dt;
            let geo = IslandGeometry::lerp(resting, working, v.clamp(0.0, 1.0));
            match renderer.draw(geo, None) {
                Ok(()) => frames += 1,
                Err(e) => {
                    draw_error = Some(e);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(16));
        }
        let morph_wall = morph_start.elapsed();
        let (m_rss1, m_cpu1) = sample_process();
        let morph_cpu = cpu_pct(m_cpu0, m_cpu1, morph_wall);
        let morph_fps = frames as f64 / morph_wall.as_secs_f64();
        let morph_rss_kb = m_rss1 / 1024;
        let _ = &mut renderer;

        let pass = draw_error.is_none()
            && idle_cpu < IDLE_CPU_MAX_PCT
            && (idle_rss_max_kb as f64) < IDLE_RSS_MAX_MB * 1024.0
            && morph_fps >= MORPH_FPS_MIN
            && morph_cpu < MORPH_CPU_MAX_PCT;
        let gate = if pass { "pass" } else { "fail" };
        let json = format!(
            "{{\"gate\":\"{gate}\",\"dwm_glass\":{dwm_glass},\"shots\":{{\"resting\":\"island-resting.png\",\"morph\":\"island-morph.png\",\"ok\":{shots_ok},\"error\":{}}},\"glass\":{{\"blur_radius\":{},\"dim_opacity\":{},\"rim_brightness\":{},\"saturation\":{}}},\"idle\":{{\"seconds\":60,\"cpu_pct\":{idle_cpu:.2},\"rss_kb\":{{\"min\":{idle_rss_min_kb},\"mean\":{idle_rss_mean_kb},\"max\":{idle_rss_max_kb}}}}},\"morph\":{{\"seconds\":{:.1},\"frames\":{frames},\"fps\":{morph_fps:.1},\"cpu_pct\":{morph_cpu:.2},\"rss_kb\":{morph_rss_kb}}},\"draw_error\":{}}}",
            match &shots_error {
                Some(e) => format!("\"{}\"", e.replace('"', "'")),
                None => "null".to_string(),
            },
            spec.blur_radius,
            spec.dim_opacity,
            spec.rim_brightness,
            spec.saturation,
            morph_wall.as_secs_f64(),
            match &draw_error {
                Some(e) => format!("\"{}\"", e.replace('"', "'")),
                None => "null".to_string(),
            }
        );
        println!("{json}");
        if let Some(path) = out_path {
            let _ = std::fs::write(path, &json);
        }
        if pass {
            0
        } else {
            1
        }
    }
}

#[cfg(test)]
mod bus_replay_tests {
    use super::*;
    use bimo_core::EyeProducer;

    /// Golden bus replay (council 277 survivor): one fixed event
    /// sequence through the production producer + gate must yield
    /// the exact golden trace, deterministically, twice. Replaying
    /// the same summaries is refused by name; a corrupt (0) epoch
    /// and a stale epoch are refused by name and counted. This
    /// proves replay determinism of the contract, not device truth.
    /// Golden discipline (council 302): never auto-regenerate this
    /// trace; a diff is a behaviour change needing a named reason
    /// in the dev log, derived from the protocol contract.
    #[test]
    fn bus_replay_golden_trace_and_corrupt_epoch() {
        let events = [
            Event::App { name: "code".into(), opened: true },
            Event::FileChanged { path: "a.txt".into() },
            Event::ScanResult { path: "a.txt".into(), clean: false },
            Event::AgentWork { started: true, summary: "scan".into() },
            Event::Alert { text: "dirty".into() },
            Event::ScanResult { path: "a.txt".into(), clean: true },
            Event::AgentWork { started: false, summary: "done".into() },
            Event::LinkHeartbeat,
            Event::Shutdown,
        ];
        let golden: Vec<(&str, u64, u64)> = vec![
            ("app.open", 1, 0), ("file.changed", 2, 0),
            ("guard.scan_dirty", 3, 1), ("agent.work_started", 4, 1),
            ("eye.warning", 5, 2), ("guard.scan_clean", 6, 2),
            ("agent.work_done", 7, 2), ("link.heartbeat", 8, 2),
            ("agent.stop", 9, 2),
        ];
        for _ in 0..2 {
            let mut producer = EyeProducer::new(3);
            let mut gate = SummaryGate::new();
            let mut summaries = Vec::new();
            for (i, ev) in events.iter().enumerate() {
                let s = producer.observe(ev, 1_000 + i as u64);
                assert_eq!((s.last_event_type.as_str(), s.seq, s.warnings), golden[i]);
                assert!(gate.accept(&s, 1_000 + i as u64).is_ok());
                summaries.push(s);
            }
            // Full replay of the same boot: every summary refused.
            for s in &summaries {
                assert_eq!(gate.accept(s, 1_100).unwrap_err(), "eye_summary_replayed");
            }
            assert_eq!(gate.refusal_counters().replayed, 9);
            // Corrupt epoch 0 and stale epoch refused by name.
            let mut bad = summaries[8].clone();
            bad.boot_epoch = 0; bad.seq = 99;
            assert_eq!(gate.accept(&bad, 1_100).unwrap_err(), "eye_summary_epoch_unknown");
            bad.boot_epoch = 2;
            assert_eq!(gate.accept(&bad, 1_100).unwrap_err(), "eye_summary_stale_epoch");
            // New boot (greater epoch) resets seq baseline.
            bad.boot_epoch = 4; bad.seq = 1;
            assert!(gate.accept(&bad, 1_100).is_ok());
        }
    }
}

#[cfg(test)]
mod surface_gate_tests {
    use super::*;
    fn surf(seq: u64, state: IslandState) -> NeighbourSurface {
        NeighbourSurface { trace_id: format!("t{seq}"), part: "guardian".into(), seq, state,
            title: "t".into(), cause: "c".into(), fix_button: "f".into() }
    }
    /// Council 284-3 + 285 golden trace: Alert replaced by newer
    /// Done (never sticks), stale replay suppressed with reason
    /// code, restart replay window named, journal coalescing
    /// bounded with exact counts.
    #[test]
    fn surface_gate_golden_trace_alert_done_restart_coalesce() {
        let mut g = SurfaceGate::new();
        let trace: Vec<(u64, IslandState, &str, Option<IslandState>)> = vec![
            (1, IslandState::Alert, "surface_shown_newer", Some(IslandState::Alert)),
            (2, IslandState::Done, "surface_shown_newer", Some(IslandState::Done)),
            (1, IslandState::Alert, "island_surface_stale_or_replayed", Some(IslandState::Done)),
            (2, IslandState::Alert, "island_surface_equal_seq_conflict", Some(IslandState::Done)),
            (3, IslandState::Alert, "surface_shown_newer", Some(IslandState::Alert)),
            (4, IslandState::Resting, "surface_shown_newer", Some(IslandState::Resting)),
        ];
        for (seq, state, code, current) in trace {
            let (geo, decision, _, _) = g.decide(&surf(seq, state));
            assert_eq!(decision.code(), code, "seq {seq}");
            assert_eq!(geo.is_some(), code == "surface_shown_newer");
            assert_eq!(g.current_state(), current, "seq {seq}");
        }
        // Restart: volatile gate reopens low-seq window (named
        // residual until producer epoch, arrival) — not hidden.
        let mut fresh = SurfaceGate::new();
        assert_eq!(fresh.decide(&surf(1, IslandState::Alert)).1.code(), "surface_shown_newer");
        // Coalescing: 1000 stale -> journal lines bounded, count exact.
        let mut g2 = SurfaceGate::new();
        g2.decide(&surf(10, IslandState::Alert));
        let mut journal_lines = 0u64; let mut coalesced_sum = 0u64;
        for _ in 0..1000 {
            let (_, d, journal, coalesced) = g2.decide(&surf(9, IslandState::Done));
            assert_eq!(d, SurfaceDecision::SuppressedStaleOrReplayed);
            if journal { journal_lines += 1; coalesced_sum += coalesced; }
        }
        assert_eq!(g2.suppressed_total(), 1000);
        assert!(journal_lines <= 12, "journal flood: {journal_lines}");
        assert_eq!(coalesced_sum + g2.flush_suppressed(), 1000);
        assert_eq!(g2.current_state(), Some(IslandState::Alert));
    }
}

#[cfg(test)]
mod surface_gate_property_tests {
    use super::*;
    fn surf(seq: u64, state: IslandState, title: &str) -> NeighbourSurface {
        NeighbourSurface { trace_id: "t".into(), part: "g".into(), seq, state,
            title: title.into(), cause: "c".into(), fix_button: "f".into() }
    }
    #[test]
    fn surface_gate_property_monotonic_exact_accounting() {
        // Equal-seq duplicate vs conflict distinct codes.
        let mut g = SurfaceGate::new();
        assert!(g.volatile_restart());
        g.decide(&surf(5, IslandState::Alert, "a"));
        assert!(!g.volatile_restart());
        assert_eq!(g.decide(&surf(5, IslandState::Alert, "a")).1.code(), "island_surface_duplicate");
        assert_eq!(g.decide(&surf(5, IslandState::Done, "b")).1.code(), "island_surface_equal_seq_conflict");
        assert_eq!(g.current_state(), Some(IslandState::Alert));
        // Randomized invariant: shown seq strictly increasing,
        // every decision accounted exactly once.
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        let mut g2 = SurfaceGate::new();
        let (mut shown, mut last_shown) = (0u64, 0u64);
        let mut journaled = 0u64;
        for _ in 0..5000 {
            let seq = rnd() % 200;
            let (geo, d, journal, coalesced) = g2.decide(&surf(seq, IslandState::Working, "x"));
            if geo.is_some() { assert!(seq > last_shown); last_shown = seq; shown += 1; assert_eq!(d, SurfaceDecision::ShownNewer); }
            if journal { journaled += coalesced; }
        }
        journaled += g2.flush_suppressed();
        assert_eq!(shown + journaled, 5000);
        assert_eq!(journaled, g2.suppressed_total());
    }
}

#[cfg(test)]
mod epoch_adversarial_tests {
    use super::*;
    fn summary(epoch: u64, seq: u64, produced: u64) -> EyeSummary {
        EyeSummary { boot_epoch: epoch, seq, produced_at_secs: produced,
            events_total: 1, warnings: 0, gaps: Some(0),
            last_event_type: "app.open".into() }
    }
    /// Council 275 survivor (15): full adversarial vectors, table
    /// harness. Double producer on one epoch, race interleaving,
    /// freshness attacks from a huge epoch, jump and MAX poisoning.
    /// Named truth: ordering is not authenticity — a second
    /// producer sharing the epoch steals the baseline by seq.
    #[test]
    fn epoch_adversarial_vectors_double_producer_race_and_table_harness() {
        // (epoch, seq, produced_at, now, expected) — Err name or Ok.
        let vectors: &[(u64, u64, u64, u64, Result<(), &str>)] = &[
            (5, 1, 1000, 1000, Ok(())),                       // producer A
            (5, 1, 1000, 1000, Err("eye_summary_replayed")),  // producer B same seq
            (5, 2, 1000, 1000, Ok(())),                       // B steals baseline
            (5, 2, 1000, 1000, Err("eye_summary_replayed")),  // A now replayed
            (5, 3, 1000, 1000, Ok(())),
            (4, 99, 1000, 1000, Err("eye_summary_stale_epoch")),
            (0, 99, 1000, 1000, Err("eye_summary_epoch_unknown")),
            (99, 1, 2000, 1000, Err("eye_summary_from_future")),
            (6, 1, 1000, 1000, Ok(())),  // future attack did not advance epoch
            (99, 1, 800, 1000, Err("eye_summary_stale")),
            (6, 2, 1000, 1000, Ok(())),  // stale attack did not advance epoch
            (7, 0, 1000, 1000, Err("eye_summary_silent")),
            (6, 3, 1000, 1000, Ok(())),  // silent attack did not advance epoch
            (100, 1, 1000, 1000, Ok(())), // epoch jump (missed boots)
            (99, 999, 1000, 1000, Err("eye_summary_stale_epoch")),
            (100, 1, 1000, 1000, Err("eye_summary_replayed")),
            (100, 2, 1000, 1000, Ok(())),
            (u64::MAX, 1, 1000, 1000, Ok(())), // poisoning locks this gate
            (100, 3, 1000, 1000, Err("eye_summary_stale_epoch")),
            (u64::MAX, 2, 1000, 1000, Ok(())),
            (u64::MAX, 2, 1000, 1000, Err("eye_summary_replayed")),
        ];
        let mut gate = SummaryGate::new();
        for (i, &(epoch, seq, produced, now, expected)) in vectors.iter().enumerate() {
            let got = gate.accept(&summary(epoch, seq, produced), now).map(|_| ());
            assert_eq!(got, expected, "vector {i} epoch={epoch} seq={seq}");
        }
        let c = gate.refusal_counters();
        assert_eq!((c.replayed, c.stale_epoch, c.epoch_unknown,
                    c.from_future, c.stale, c.silent), (4, 3, 1, 1, 1, 1));
        // Deterministic random harness: accepted (epoch, seq) is
        // strictly lexicographically increasing; every refusal is
        // counted exactly once; nothing panics on hostile input.
        let mut seed = 0x2545f4914f6cdd1du64;
        let mut rnd = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        let mut g = SummaryGate::new();
        let (mut accepted, mut last) = (0u64, (0u64, 0u64));
        for _ in 0..5000 {
            let epoch = rnd() % 9;               // includes corrupt 0
            let seq = rnd() % 21;                // includes silent 0
            let produced = 1000 + (rnd() % 3) * 500 - 500; // stale/fresh/future
            if g.accept(&summary(epoch, seq, produced), 1000).is_ok() {
                assert!((epoch, seq) > last, "accepted not increasing");
                last = (epoch, seq);
                accepted += 1;
            }
        }
        let c = g.refusal_counters();
        let refused = c.silent + c.from_future + c.stale + c.replayed
            + c.epoch_unknown + c.stale_epoch;
        assert_eq!(accepted + refused, 5000);
        assert!(accepted > 0 && refused > 0);
    }
}

#[cfg(test)]
mod summary_gate_property_tests {
    use super::*;
    fn summary(epoch: u64, seq: u64, produced: u64) -> EyeSummary {
        EyeSummary { boot_epoch: epoch, seq, produced_at_secs: produced,
            events_total: 1, warnings: 0, gaps: Some(0),
            last_event_type: "app.open".into() }
    }
    /// Council 303 survivor I2: property/fuzz sequences (duplicates,
    /// out-of-order, epoch jumps/regressions, freshness attacks)
    /// against an independent oracle + gate invariants. Oracle:
    /// accept iff fresh (seq>0, not future, age<=120) AND epoch>0
    /// AND (epoch,seq) strictly greater than last accepted; every
    /// refusal is named, counted once, alert-accounted exactly
    /// (presented+coalesced=refusals), presented bounded by the
    /// global bucket (<=5 per 100-refusal window), and a refusal
    /// never advances the baseline (oracle equality proves it).
    /// Deterministic seeds: a failure replays byte-for-byte.
    #[test]
    fn summary_gate_property_sequences_match_oracle_and_invariants() {
        for seed0 in [0x1234_5678_9abc_def0u64, 0x0fed_cba9_8765_4321,
                      0x9e37_79b9_7f4a_7c15] {
            let mut seed = seed0;
            let mut rnd = move || {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                seed
            };
            let mut gate = SummaryGate::new();
            let mut last: Option<(u64, u64)> = None;
            let (mut accepted, mut refused) = (0u64, 0u64);
            // History pool forces true duplicates/replays, not just
            // random near-misses.
            let mut history: Vec<(u64, u64, u64)> = Vec::new();
            for step in 0..6000u64 {
                let (epoch, seq, produced) = if step % 7 == 3
                    && !history.is_empty() {
                    history[(rnd() as usize) % history.len()]
                } else {
                    // Epochs cluster near the baseline so regressions,
                    // equal-epoch replays and jumps all occur often.
                    let base = last.map(|(e, _)| e).unwrap_or(3);
                    let epoch = match rnd() % 10 {
                        0 => 0,
                        1 => base.saturating_sub(1),
                        2 => base + 1 + rnd() % 5,
                        _ => base,
                    };
                    let seq = rnd() % 30; // includes silent 0
                    let produced = match rnd() % 6 {
                        0 => 1000 + 1 + rnd() % 500,   // future
                        1 => 1000 - 121 - rnd() % 500, // stale
                        _ => 1000 - rnd() % 121,       // fresh
                    };
                    (epoch, seq, produced)
                };
                history.push((epoch, seq, produced));
                let fresh = seq > 0 && produced <= 1000
                    && 1000 - produced <= 120;
                let expect_ok = fresh && epoch > 0
                    && last.map_or(true, |l| (epoch, seq) > l);
                let got = gate.accept_and_present(
                    &summary(epoch, seq, produced), 1000);
                assert_eq!(got.is_ok(), expect_ok,
                    "seed {seed0:#x} step {step} epoch={epoch} \
                     seq={seq} produced={produced} last={last:?}");
                if expect_ok {
                    last = Some((epoch, seq));
                    accepted += 1;
                } else {
                    refused += 1;
                    let name = got.unwrap_err();
                    assert!(matches!(name,
                        "eye_summary_silent" | "eye_summary_from_future"
                        | "eye_summary_stale" | "eye_summary_replayed"
                        | "eye_summary_epoch_unknown"
                        | "eye_summary_stale_epoch"),
                        "unnamed refusal {name}");
                }
            }
            assert!(accepted > 0 && refused > 1000,
                "sequence must exercise both paths: {accepted}/{refused}");
            let c = gate.refusal_counters();
            assert_eq!(c.silent + c.from_future + c.stale + c.replayed
                + c.epoch_unknown + c.stale_epoch, refused,
                "every refusal counted exactly once");
            let (presented, coalesced) = gate.refusal_alert_counts();
            assert_eq!(presented + coalesced, refused,
                "alert accounting exact: none lost, none invented");
            assert!(presented <= 5 * refused.div_ceil(100),
                "global bucket bound: {presented} presented / \
                 {refused} refusals");
            assert!(presented > 0, "first refusal must present");
        }
    }

    /// Council 325 survivor F2: adversarial coalesce sequences
    /// against an independent oracle of the alert discipline
    /// (council 290/324 spec, re-derived here, not copied from the
    /// gate): same-name run re-presents first + every 100th, name
    /// change or accepted summary resets the run, at most 5
    /// presented per 100-refusal window (window survives accepts),
    /// restart = new gate (counts zero, first refusal presents).
    /// Every step's presented/coalesced delta must equal the oracle.
    #[test]
    fn refusal_coalesce_adversarial_sequences_match_oracle() {
        #[derive(Default)]
        struct Oracle {
            last: Option<&'static str>, run: u64,
            window: u64, window_presented: u64,
            presented: u64, coalesced: u64,
        }
        impl Oracle {
            fn refusal(&mut self, name: &'static str) -> bool {
                self.run = if self.last == Some(name) {
                    self.run + 1
                } else { self.last = Some(name); 1 };
                if self.window >= 100 {
                    self.window = 0; self.window_presented = 0;
                }
                self.window += 1;
                let due = self.run == 1 || self.run % 100 == 0;
                let present = due && self.window_presented < 5;
                if present {
                    self.window_presented += 1; self.presented += 1;
                } else { self.coalesced += 1; }
                present
            }
            fn accept(&mut self) { self.last = None; self.run = 0; }
        }
        const NAMES: [&str; 6] = [
            "eye_summary_silent", "eye_summary_from_future",
            "eye_summary_stale", "eye_summary_replayed",
            "eye_summary_epoch_unknown", "eye_summary_stale_epoch"];
        fn step(gate: &mut SummaryGate, oracle: &mut Oracle,
                name: &'static str, ctx: &str) {
            let before = gate.refusal_alert_counts();
            let want = oracle.refusal(name);
            let got = gate.refusal_alert_decision(name);
            assert_eq!(got, want, "{ctx} name={name}");
            let after = gate.refusal_alert_counts();
            assert_eq!(after, (oracle.presented, oracle.coalesced),
                "{ctx} counts name={name}");
            assert_eq!(after.0 - before.0, u64::from(want), "{ctx}");
        }
        // Boundary runs crossing 99/100/101 and 199/200/201, then
        // name churn that tries to buy presentations past the cap.
        let mut gate = SummaryGate::new();
        let mut oracle = Oracle::default();
        for (i, len) in [1u64, 2, 5, 6, 99, 100, 101, 199, 200, 201]
            .iter().enumerate() {
            for _ in 0..*len {
                step(&mut gate, &mut oracle, NAMES[i % 6],
                     "boundary-run");
            }
        }
        for i in 0..250u64 { // two-name churn
            step(&mut gate, &mut oracle, NAMES[(i % 2) as usize],
                 "two-name-churn");
        }
        for i in 0..250u64 { // six-name churn
            step(&mut gate, &mut oracle, NAMES[(i % 6) as usize],
                 "six-name-churn");
        }
        // Accept resets the run but not the window: drive through
        // the real accept path, oracle mirrors the spec.
        let mut seq = 0u64;
        for round in 0..30u64 {
            seq += 1;
            assert!(gate.accept(&summary(7, seq, 1000), 1000).is_ok());
            oracle.accept();
            for _ in 0..(round % 7 + 1) {
                step(&mut gate, &mut oracle, NAMES[3], "accept-reset");
            }
        }
        // Restart: a new gate reopens presentation, counts zero.
        let mut gate = SummaryGate::new();
        let mut oracle = Oracle::default();
        assert_eq!(gate.refusal_alert_counts(), (0, 0));
        for _ in 0..205 {
            step(&mut gate, &mut oracle, NAMES[0], "restart-run");
        }
        assert_eq!(oracle.presented, 3, "first + 100th + 200th");
        // Random adversarial mix: name churn + accept resets.
        let mut gate = SummaryGate::new();
        let mut oracle = Oracle::default();
        let mut seed = 0x325_325u64;
        let mut rnd = move || {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            seed
        };
        let mut seq = 0u64;
        for i in 0..20000u64 {
            match rnd() % 16 {
                0 => { // accepted summary resets run only
                    seq += 1;
                    assert!(gate.accept(&summary(9, seq, 1000), 1000)
                        .is_ok(), "step {i}");
                    oracle.accept();
                }
                1 => { // burst of one name crossing a boundary
                    let name = NAMES[(rnd() % 6) as usize];
                    for _ in 0..(95 + rnd() % 12) {
                        step(&mut gate, &mut oracle, name, "burst");
                    }
                }
                _ => {
                    let name = NAMES[(rnd() % 6) as usize];
                    step(&mut gate, &mut oracle, name, "random");
                }
            }
        }
        let (presented, coalesced) = gate.refusal_alert_counts();
        assert_eq!(presented + coalesced,
                   oracle.presented + oracle.coalesced);
        assert!(presented > 0 && coalesced > presented,
            "sequence must coalesce most: {presented}/{coalesced}");
    }
}

#[cfg(test)]
mod reason_dictionary_storm_tests {
    use super::*;
    #[test]
    fn dictionary_covers_every_emitted_code_exactly_once() {
        let emitted = [
            SurfaceDecision::ShownNewer.code(),
            SurfaceDecision::SuppressedStaleOrReplayed.code(),
            SurfaceDecision::SuppressedDuplicate.code(),
            SurfaceDecision::SuppressedEqualSeqConflict.code(),
        ];
        let emitted: Vec<&str> = emitted.iter().copied()
            .chain(EyeSummary::FRESHNESS_REFUSAL_CODES)
            .chain(SummaryGate::GATE_REFUSAL_CODES).collect();
        for code in emitted {
            let plain = reason_plain(code).unwrap_or_else(|| panic!("no plain text for {code}"));
            assert!(!plain.is_empty() && !plain.contains('_'), "{code}: {plain}");
            assert_eq!(REASON_PLAIN_DICTIONARY.iter().filter(|(c, _)| *c == code).count(), 1);
        }
        assert_eq!(reason_plain("no_such_code"), None);
        let mut codes: Vec<_> = REASON_PLAIN_DICTIONARY.iter().map(|(c, _)| *c).collect();
        codes.sort(); codes.dedup();
        assert_eq!(codes.len(), REASON_PLAIN_DICTIONARY.len(), "duplicate dictionary code");
    }
    #[test]
    fn replay_storm_levels_window_and_exact_total() {
        let mut t = ReplayStormTracker::new();
        assert_eq!(t.health(1000).level_code, "replay_storm_normal");
        for _ in 0..19 { t.record_suppressed(1000); }
        assert_eq!(t.health(1000).level_code, "replay_storm_normal");
        t.record_suppressed(1000);
        assert_eq!(t.health(1000).level_code, "replay_storm_elevated");
        for _ in 0..200 { t.record_suppressed(1000); }
        let h = t.health(1000);
        assert_eq!(h.level_code, "replay_storm_storm");
        assert_eq!(h.total_suppressed, 220);
        assert!(h.window_count <= 128);
        // Window expires; future timestamps never count.
        assert_eq!(t.health(1061).level_code, "replay_storm_normal");
        assert_eq!(t.health(999).window_count, 0);
        assert!(reason_plain(h.level_code).is_some());
        assert!(h.window_capped);
        // decide_at: storm total == suppressed_total always.
        let mut g = SurfaceGate::new();
        let surf = |seq: u64| NeighbourSurface { trace_id: "t".into(), part: "g".into(), seq,
            state: IslandState::Alert, title: "t".into(), cause: "c".into(), fix_button: "f".into() };
        g.decide_at(&surf(5), 1000);
        for _ in 0..30 { g.decide_at(&surf(5), 1000); }
        assert_eq!(g.replay_storm_health(1000).total_suppressed, g.suppressed_total());
        assert_eq!(g.suppressed_total(), 30);
    }
}

#[cfg(test)]
mod mailbox_island_tests {
    use super::*;

    #[test]
    fn mailbox_states_map_to_honest_island_states() {
        let idle = mailbox_surface(MailboxState::Idle, 1);
        assert_eq!(idle.state, IslandState::Resting);
        // Idle != empty ledger (decided/expired/message entries
        // derive Idle): the surface must never claim emptiness.
        assert!(!idle.title.contains("خاوي"), "{}", idle.title);
        assert_eq!(idle.trace_id, "mailbox:0");
        let review = mailbox_surface(MailboxState::AwaitingReview { proposal_seq: 7 }, 2);
        assert_eq!(review.state, IslandState::Working);
        assert_eq!(review.trace_id, "mailbox:7");
        let decide = mailbox_surface(MailboxState::AwaitingYassin { proposal_seq: 7 }, 3);
        assert_eq!(decide.state, IslandState::Alert);
        // Execution-disabled is stated on every surface, and the
        // fix button names its action (never a vague OK).
        for surf in [&idle, &review, &decide] {
            assert!(surf.cause.contains("التنفيذ معطّل"), "{}", surf.cause);
            assert!(!surf.fix_button.is_empty() && surf.fix_button != "موافق");
            assert_eq!(surf.part, "mailbox");
        }
        // Geometry follows the derived state, nothing invented.
        let geo = present_mailbox(MailboxState::AwaitingYassin { proposal_seq: 7 }, 4);
        assert_eq!(geo.width, IslandGeometry::for_state(IslandState::Alert).width);
        assert!(MAILBOX_ISLAND_SCOPE.contains("execution disabled"));
    }

    #[test]
    fn black_island_fallback_is_opaque_with_white_text() {
        // Council 128 fallback, witnessed unreadable 2026-12-21:
        // fill must be fully opaque and near-black, text white,
        // painted pill big enough for title + cause.
        let (r, g, b, a) = ISLAND_FILL_RGBA;
        assert_eq!(a, 1.0);
        assert!(r < 0.1 && g < 0.1 && b < 0.1);
        assert_eq!(ISLAND_TEXT_RGBA, (1.0, 1.0, 1.0, 1.0));
        assert!(ISLAND_MIN_PILL_W >= 320.0 && ISLAND_MIN_PILL_H >= 52.0);
    }


    #[test]
    fn glass_trial_is_opt_in_only_and_fill_is_real_dim_not_opaque() {
        // Council 128: black stays default until Yassin blind verdict.
        assert!(!glass_trial_enabled_from(None));
        assert!(!glass_trial_enabled_from(Some("0")));
        assert!(!glass_trial_enabled_from(Some("true")));
        assert!(glass_trial_enabled_from(Some("1")));
        // v4 (Yassin verdict 2027-01-01: v3 read black, glass did
        // not show): fill is a LIGHT tint only, alpha <= 0.10, so
        // blurred backdrop colours/shapes show through; text
        // readability comes from a text shadow, not a dark fill.
        let (r, g, b, a) = GLASS_TRIAL_FILL_RGBA;
        assert!(a > 0.0 && a <= 0.10, "alpha {a}");
        assert!(r > 0.8 && g > 0.8 && b > 0.8, "light tint {r} {g} {b}");
        // Accent gradient ABGR: alpha byte <= 0x26 (15%), light
        // tint, never the v3 dark 0x59 stack that read black.
        let grad_alpha = (GLASS_GRADIENT_ABGR >> 24) & 0xff;
        assert!(grad_alpha >= 1 && grad_alpha <= 0x26, "grad alpha {grad_alpha:#x}");
        assert_eq!(GLASS_GRADIENT_ABGR & 0x00ff_ffff, 0x00ff_ffff);
        // Documented DWM backdrop: transient window = Desktop Acrylic.
        assert_eq!(GLASS_BACKDROP_TYPE, 3);
        assert_eq!(GLASS_TRIAL_ENV, "BIMO_GLASS_TRIAL");
    }

    #[test]
    fn pill_rect_is_shared_geometry_inside_window() {
        let geo = IslandGeometry::for_state(IslandState::Alert);
        let (l, t, r, b) = pill_rect(geo, 400.0, 120.0);
        assert!(l >= 0.0 && r <= 400.0 && t >= 0.0 && b <= 120.0);
        assert!(r - l >= ISLAND_MIN_PILL_W && b - t >= ISLAND_MIN_PILL_H);
        assert!(((l + r) / 2.0 - 200.0).abs() < 0.01);
    }

    #[test]
    fn state_surface_text_never_blank_and_states_execution_disabled() {
        for state in [
            IslandState::Resting,
            IslandState::Working,
            IslandState::Speaking,
            IslandState::Done,
            IslandState::Alert,
        ] {
            let (title, cause) = state_surface_text(state);
            assert!(!title.is_empty() && !cause.is_empty());
            assert!(cause.contains("التنفيذ معطّل"));
        }
    }

    #[test]
    fn boot_present_shows_honest_resting_surface() {
        // Boot path must produce the Resting geometry (the
        // renderer-creating present call), stating execution
        // disabled — and must NOT claim anything about mailbox
        // contents: it is the unread-ledger surface (cycle 603).
        let geo = present_boot();
        let resting = IslandGeometry::for_state(IslandState::Resting);
        assert_eq!((geo.width, geo.height), (resting.width, resting.height));
        let surf = boot_surface();
        assert_eq!(surf.state, IslandState::Resting);
        assert_eq!(surf.part, "boot");
        assert!(surf.cause.contains("التنفيذ معطّل"));
        assert!(!surf.title.contains("صندوق البريد"), "{}", surf.title);
        assert!(!surf.cause.contains("اقتراح"), "{}", surf.cause);
    }
}
