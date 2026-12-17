//! Secure-link ingress (integration law, Supreme Council 236): the
//! classified-command envelope the link delivers to the Hand, and the
//! Hand-side intake that validates it before it may enter the queue.
//!
//! Honest scope: this proves the envelope contract between the link
//! and the Hand — classification recomputed locally (never trusted
//! from the envelope), expiry, dedup key recomputed (never trusted),
//! nonce shape, and a silent link named as a neighbour. It does NOT
//! prove transport authentication (Tailscale identity / signing):
//! that stays unproven until the arrival device exists, and nothing
//! here claims it. Execution stays DISABLED; intake only enqueues
//! through the production queue entrance (`Queue::append`).

use crate::queue::{dedup_key_for, Command, EnqueueOutcome, Queue};
use crate::update::update_dedup_key;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// A link heartbeat older than this means the neighbour is silent:
/// envelopes are refused by name, never queued on stale trust.
pub const LINK_FRESH_SECS: u64 = 120;
/// Clock-skew allowance for `issued_ts` from the sender.
pub const ISSUED_SKEW_SECS: u64 = 60;
/// TTL bounds for a link command (total lifetime, queue semantics).
pub const MAX_TTL_SECS: u64 = 24 * 3600;
/// Serialized envelope size cap (council 262): unbounded args or
/// revert_plan must never poison the queue file.
pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
/// Per-field caps inside the envelope cap (council 271 survivor):
/// no single field may consume the whole budget, so a bloated
/// `args` cannot starve `revert_plan` (or vice versa) and scalar
/// fields refuse by name instead of hiding inside the total.
/// Invariant (unit-tested): every cap <= half the envelope cap and
/// the caps sum to less than the envelope cap.
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_KIND_BYTES: usize = 64;
pub const MAX_CLASS_BYTES: usize = 32;
pub const MAX_DEDUP_KEY_BYTES: usize = 256;
pub const MAX_ARGS_BYTES: usize = 32 * 1024;
pub const MAX_REVERT_PLAN_BYTES: usize = 16 * 1024;
/// Structural caps (council 316): small bytes can still be deep or
/// node-heavy; bound both iteratively before recursive cloning.
pub const MAX_VALUE_DEPTH: usize = 32;
pub const MAX_VALUE_NODES: usize = 4096;
/// Aggregate cap (council 316): many valid at-cap envelopes must
/// not exhaust the queue; link intake refuses by name past this
/// many queued/running commands (queue file itself rotates at
/// MAX_QUEUE_BYTES in queue.rs).
pub const MAX_LINK_QUEUED: usize = 512;

const _: () = {
    assert!(MAX_ARGS_BYTES <= MAX_ENVELOPE_BYTES / 2);
    assert!(MAX_REVERT_PLAN_BYTES <= MAX_ENVELOPE_BYTES / 2);
    assert!(
        MAX_ID_BYTES + MAX_KIND_BYTES + MAX_CLASS_BYTES + MAX_DEDUP_KEY_BYTES
            + MAX_ARGS_BYTES + MAX_REVERT_PLAN_BYTES
            < MAX_ENVELOPE_BYTES
    );
};

fn structure_violation(v: &Value) -> Option<&'static str> {
    let mut stack: Vec<(&Value, usize)> = vec![(v, 1)];
    let mut nodes = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_VALUE_NODES {
            return Some("too_many_nodes");
        }
        if depth > MAX_VALUE_DEPTH {
            return Some("too_deep");
        }
        match cur {
            Value::Array(items) => stack.extend(items.iter().map(|i| (i, depth + 1))),
            Value::Object(map) => stack.extend(map.values().map(|i| (i, depth + 1))),
            _ => {}
        }
    }
    None
}

fn value_bytes(v: &Value) -> usize {
    serde_json::to_string(v).map(|s| s.len()).unwrap_or(usize::MAX)
}

/// First per-field cap violation, named; `None` when every field
/// fits its own budget.
fn oversized_field(env: &LinkEnvelope) -> Option<&'static str> {
    if env.kind.len() > MAX_KIND_BYTES {
        Some("kind_too_large")
    } else if env.class.len() > MAX_CLASS_BYTES {
        Some("class_too_large")
    } else if env.dedup_key.len() > MAX_DEDUP_KEY_BYTES {
        Some("dedup_key_too_large")
    } else if value_bytes(&env.args) > MAX_ARGS_BYTES {
        Some("args_too_large")
    } else if value_bytes(&env.revert_plan) > MAX_REVERT_PLAN_BYTES {
        Some("revert_plan_too_large")
    } else if structure_violation(&env.args).is_some() {
        Some("args_structure_too_complex")
    } else if structure_violation(&env.revert_plan).is_some() {
        Some("revert_plan_structure_too_complex")
    } else {
        None
    }
}

/// Only envelope schema this intake understands (council 263 M6).
/// Any other version refuses by name; a future schema must bump
/// this deliberately, never slip in as ignored fields.
pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;

/// Versioned cap profile (council 317 survivor S2): the caps above
/// are one named profile tied to the envelope schema, so a producer
/// and this intake can compare `caps:v1` instead of silently
/// drifting apart. Bumping the schema without bumping the profile
/// (or vice versa) fails compilation.
pub const CAPS_PROFILE_ID: &str = "caps:v1";
const _: () = assert!(ENVELOPE_SCHEMA_VERSION == 1);

/// Serializable snapshot of the cap profile: numbers only, no
/// envelope content. Consumer: producers / arrival checklist /
/// night report comparing profiles before blaming a refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapProfile {
    pub profile_id: &'static str,
    pub schema_version: u32,
    pub max_envelope_bytes: usize,
    pub max_id_bytes: usize,
    pub max_kind_bytes: usize,
    pub max_class_bytes: usize,
    pub max_dedup_key_bytes: usize,
    pub max_args_bytes: usize,
    pub max_revert_plan_bytes: usize,
    pub max_value_depth: usize,
    pub max_value_nodes: usize,
    pub max_link_queued: usize,
}

impl CapProfile {
    /// Reject a stale/crafted profile (council 346): identity must
    /// match this build and every cap must be non-zero and inside
    /// the envelope budget — a serialized profile can never widen
    /// limits past the compiled ones.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.profile_id != CAPS_PROFILE_ID {
            return Err("caps_profile_id_mismatch");
        }
        if self.schema_version != ENVELOPE_SCHEMA_VERSION {
            return Err("caps_schema_version_mismatch");
        }
        let caps = [
            self.max_envelope_bytes, self.max_id_bytes, self.max_kind_bytes,
            self.max_class_bytes, self.max_dedup_key_bytes, self.max_args_bytes,
            self.max_revert_plan_bytes, self.max_value_depth, self.max_value_nodes,
            self.max_link_queued,
        ];
        if caps.iter().any(|c| *c == 0) {
            return Err("caps_zero_value");
        }
        if self.max_envelope_bytes > MAX_ENVELOPE_BYTES
            || self.max_args_bytes > MAX_ARGS_BYTES
            || self.max_revert_plan_bytes > MAX_REVERT_PLAN_BYTES
            || self.max_id_bytes > MAX_ID_BYTES
            || self.max_kind_bytes > MAX_KIND_BYTES
            || self.max_class_bytes > MAX_CLASS_BYTES
            || self.max_dedup_key_bytes > MAX_DEDUP_KEY_BYTES
            || self.max_value_depth > MAX_VALUE_DEPTH
            || self.max_value_nodes > MAX_VALUE_NODES
            || self.max_link_queued > MAX_LINK_QUEUED
        {
            return Err("caps_wider_than_compiled");
        }
        Ok(())
    }
}

pub fn cap_profile() -> CapProfile {
    CapProfile {
        profile_id: CAPS_PROFILE_ID,
        schema_version: ENVELOPE_SCHEMA_VERSION,
        max_envelope_bytes: MAX_ENVELOPE_BYTES,
        max_id_bytes: MAX_ID_BYTES,
        max_kind_bytes: MAX_KIND_BYTES,
        max_class_bytes: MAX_CLASS_BYTES,
        max_dedup_key_bytes: MAX_DEDUP_KEY_BYTES,
        max_args_bytes: MAX_ARGS_BYTES,
        max_revert_plan_bytes: MAX_REVERT_PLAN_BYTES,
        max_value_depth: MAX_VALUE_DEPTH,
        max_value_nodes: MAX_VALUE_NODES,
        max_link_queued: MAX_LINK_QUEUED,
    }
}

/// Closed refusal vocabulary of this intake, mapped to the field
/// blamed (council 317 survivor S1). Counters key on these static
/// pairs only — never on envelope content, ids, or free text.
pub const LINK_REFUSAL_FIELDS: &[(&str, &str)] = &[
    ("link_heartbeat_in_future", "link"),
    ("secure_link_silent", "link"),
    ("envelope_too_large", "envelope"),
    ("malformed_envelope_json", "envelope"),
    ("unknown_schema_version", "schema_version"),
    ("bad_id", "id"),
    ("kind_too_large", "kind"),
    ("unknown_kind", "kind"),
    ("class_too_large", "class"),
    ("class_mismatch", "class"),
    ("dedup_key_too_large", "dedup_key"),
    ("dedup_key_mismatch", "dedup_key"),
    ("args_too_large", "args"),
    ("args_structure_too_complex", "args"),
    ("revert_plan_too_large", "revert_plan"),
    ("revert_plan_structure_too_complex", "revert_plan"),
    ("bad_ttl", "ttl_secs"),
    ("issued_in_future", "issued_ts"),
    ("expired_before_acceptance", "issued_ts"),
    ("bad_nonce", "nonce"),
    ("nonce_reused", "nonce"),
    ("link_queue_full", "queue"),
];

/// Content-free link refusal counters by (field, reason), for the
/// supervisor health / night report. In-memory, saturating, fixed
/// size; an unlisted reason lands in the single unknown bucket and
/// its text is never stored.
#[derive(Debug, Clone)]
pub struct LinkRefusalCounters {
    by_pair: [u64; LINK_REFUSAL_FIELDS.len()],
    unknown: u64,
}

impl Default for LinkRefusalCounters {
    fn default() -> Self {
        Self { by_pair: [0; LINK_REFUSAL_FIELDS.len()], unknown: 0 }
    }
}

impl LinkRefusalCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, reason: &str) {
        match LINK_REFUSAL_FIELDS.iter().position(|(r, _)| *r == reason) {
            Some(i) => self.by_pair[i] = self.by_pair[i].saturating_add(1),
            None => self.unknown = self.unknown.saturating_add(1),
        }
    }

    /// Non-zero counts as (field, reason, count), table order.
    pub fn snapshot(&self) -> Vec<(&'static str, &'static str, u64)> {
        LINK_REFUSAL_FIELDS
            .iter()
            .zip(self.by_pair.iter())
            .filter(|(_, c)| **c > 0)
            .map(|((reason, field), c)| (*field, *reason, *c))
            .collect()
    }

    pub fn unknown_count(&self) -> u64 {
        self.unknown
    }

    pub fn total(&self) -> u64 {
        self.by_pair.iter().fold(self.unknown, |a, c| a.saturating_add(*c))
    }
}

/// The envelope as delivered by the secure link. Every field that can
/// be recomputed on this side (`class`, `dedup_key`) is recomputed;
/// a mismatch is a named refusal, not a silent correction.
/// Unknown fields refuse at JSON parse (deny_unknown_fields): a
/// field this side does not understand is never silently dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkEnvelope {
    pub schema_version: u32,
    pub id: String,
    pub kind: String,
    pub args: Value,
    pub ttl_secs: u64,
    pub issued_ts: u64,
    pub nonce: String,
    pub dedup_key: String,
    /// Claimed class; must equal [`classify_kind`] or intake refuses.
    pub class: String,
    pub revert_plan: Value,
}

/// Local classification of a command kind. `None` = unknown kind:
/// refused at intake, never queued. Test-only kinds
/// (`probe-grandchild`) are deliberately absent.
pub fn classify_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "download" | "transfer" => Some("reversible"),
        "organize" | "install" | "update" => Some("approval_gated"),
        "hand.stop" => Some("control"),
        _ => None,
    }
}

fn expected_dedup_key(env: &LinkEnvelope) -> Option<String> {
    if env.kind == "update" {
        let package = env.args.get("package")?.as_str()?;
        let frozen = env.args.get("frozen_version")?.as_str()?;
        Some(update_dedup_key(package, frozen))
    } else {
        Some(dedup_key_for(&env.kind, &env.args))
    }
}

/// Outcome of one intake attempt. Refusals name the neighbour/cause;
/// nothing is queued on a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntakeOutcome {
    Enqueued { id: String, class: String },
    Duplicate { id: String },
    Refused { reason: String, named_neighbour: Option<String> },
}

fn refused(reason: &str, neighbour: Option<&str>) -> IntakeOutcome {
    IntakeOutcome::Refused {
        reason: reason.to_string(),
        named_neighbour: neighbour.map(|s| s.to_string()),
    }
}

/// Validate one envelope from the link and, only if every check
/// passes, enqueue it through the production queue. `link_last_seen`
/// is when the link last proved liveness; `now` is injected so
/// freshness/expiry are testable. Pure validation failures never
/// touch the queue file.
pub fn intake_envelope(
    data_dir: &Path,
    env: &LinkEnvelope,
    link_last_seen: u64,
    now: u64,
) -> Result<IntakeOutcome, String> {
    // Cut neighbour first: a silent link's envelopes are not queued
    // on stale trust, and the silence is named.
    if link_last_seen > now {
        // A future heartbeat is forged or clock-broken, never fresh.
        return Ok(refused("link_heartbeat_in_future", Some("secure-link")));
    }
    if now - link_last_seen > LINK_FRESH_SECS {
        return Ok(refused("secure_link_silent", Some("secure-link")));
    }
    let serialized = serde_json::to_string(env).map(|v| v.len()).unwrap_or(usize::MAX);
    if serialized > MAX_ENVELOPE_BYTES {
        return Ok(refused("envelope_too_large", Some("secure-link")));
    }
    if env.schema_version != ENVELOPE_SCHEMA_VERSION {
        return Ok(refused("unknown_schema_version", Some("secure-link")));
    }
    if env.id.is_empty() || env.id.len() > MAX_ID_BYTES {
        return Ok(refused("bad_id", Some("secure-link")));
    }
    // Per-field caps before any content validation: an oversized
    // field refuses by its own name even when the total envelope
    // fits, and before dedup recomputation hashes a bloated args.
    if let Some(reason) = oversized_field(env) {
        return Ok(refused(reason, Some("secure-link")));
    }
    let class = match classify_kind(&env.kind) {
        Some(c) => c,
        None => return Ok(refused("unknown_kind", Some("secure-link"))),
    };
    // Meaning, not arrival: the claimed class must match the locally
    // recomputed one (a relabelled approval-gated command refuses).
    if env.class != class {
        return Ok(refused("class_mismatch", Some("secure-link")));
    }
    if env.ttl_secs == 0 || env.ttl_secs > MAX_TTL_SECS {
        return Ok(refused("bad_ttl", Some("secure-link")));
    }
    if env.issued_ts > now.saturating_add(ISSUED_SKEW_SECS) {
        return Ok(refused("issued_in_future", Some("secure-link")));
    }
    if now > env.issued_ts.saturating_add(env.ttl_secs) {
        return Ok(refused("expired_before_acceptance", Some("secure-link")));
    }
    if env.nonce.len() != 32 || !env.nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(refused("bad_nonce", Some("secure-link")));
    }
    // Dedup key is recomputed, never trusted: a forged key that
    // would dodge the replay window refuses by name.
    match expected_dedup_key(env) {
        Some(expected) if expected == env.dedup_key => {}
        _ => return Ok(refused("dedup_key_mismatch", Some("secure-link"))),
    }

    let mut cmd = Command {
        id: env.id.clone(),
        kind: env.kind.clone(),
        args: env.args.clone(),
        ttl_secs: env.ttl_secs,
        dedup_key: env.dedup_key.clone(),
        nonce: env.nonce.clone(),
        issued_ts: env.issued_ts,
        state: "queued".to_string(),
        revert_plan: env.revert_plan.clone(),
        needs_approval: class == "approval_gated",
        approved: false,
        reason: None,
        hash: None,
    };
    let mut queue = Queue::open(data_dir)?;
    // Nonce uniqueness against everything already queued (council
    // 262): shape alone is not replay defence; a reused nonce with
    // tweaked args (fresh dedup key) still refuses by name.
    let existing = queue.read_all()?;
    if existing.iter().any(|c| c.nonce == env.nonce && c.dedup_key != env.dedup_key) {
        return Ok(refused("nonce_reused", Some("secure-link")));
    }
    // Aggregate bound: duplicates still report Duplicate via append,
    // but a fresh envelope past the cap refuses by name.
    let active = existing
        .iter()
        .filter(|c| c.state == "queued" || c.state == "running")
        .count();
    if active >= MAX_LINK_QUEUED
        && !existing.iter().any(|c| c.dedup_key == env.dedup_key)
    {
        return Ok(refused("link_queue_full", Some("secure-link")));
    }
    match queue.append(&mut cmd)? {
        EnqueueOutcome::Enqueued => Ok(IntakeOutcome::Enqueued {
            id: env.id.clone(),
            class: class.to_string(),
        }),
        EnqueueOutcome::Duplicate => Ok(IntakeOutcome::Duplicate { id: env.id.clone() }),
    }
}

/// Wire entry (council 263 M7): parse one envelope from raw JSON
/// bytes as delivered by the link, then run the same intake.
/// Adversarial JSON — malformed, wrong types, unknown fields,
/// duplicate keys, deep nesting, oversized — refuses by name and
/// queues nothing; it never panics and never partially enqueues.
/// The size cap is enforced before parsing so a hostile payload
/// cannot make the parser allocate without bound.
pub fn intake_envelope_json(
    data_dir: &Path,
    raw: &[u8],
    link_last_seen: u64,
    now: u64,
) -> Result<IntakeOutcome, String> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Ok(refused("envelope_too_large", Some("secure-link")));
    }
    let env: LinkEnvelope = match serde_json::from_slice(raw) {
        Ok(env) => env,
        Err(_) => return Ok(refused("malformed_envelope_json", Some("secure-link"))),
    };
    intake_envelope(data_dir, &env, link_last_seen, now)
}

/// Counted intake (council 317 S1): same validation, and every
/// refusal is recorded once in `counters` by (field, reason) —
/// content-free. Enqueued/Duplicate record nothing.
pub fn intake_envelope_counted(
    data_dir: &Path,
    env: &LinkEnvelope,
    link_last_seen: u64,
    now: u64,
    counters: &mut LinkRefusalCounters,
) -> Result<IntakeOutcome, String> {
    let out = intake_envelope(data_dir, env, link_last_seen, now)?;
    if let IntakeOutcome::Refused { reason, .. } = &out {
        counters.record(reason);
    }
    Ok(out)
}

/// Counted wire entry: malformed/oversized JSON refusals count too.
pub fn intake_envelope_json_counted(
    data_dir: &Path,
    raw: &[u8],
    link_last_seen: u64,
    now: u64,
    counters: &mut LinkRefusalCounters,
) -> Result<IntakeOutcome, String> {
    let out = intake_envelope_json(data_dir, raw, link_last_seen, now)?;
    if let IntakeOutcome::Refused { reason, .. } = &out {
        counters.record(reason);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::new_nonce;
    use crate::test_env::PlaintextEnvGuard;
    use crate::utc_now_secs;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bimo-link-{}-{}-{}",
            tag,
            std::process::id(),
            utc_now_secs()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn envelope(kind: &str, args: Value, now: u64) -> LinkEnvelope {
        LinkEnvelope {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            id: format!("cmd-{}", kind),
            kind: kind.to_string(),
            dedup_key: dedup_key_for(kind, &args),
            args,
            ttl_secs: 3600,
            issued_ts: now,
            nonce: new_nonce(),
            class: classify_kind(kind).unwrap_or("reversible").to_string(),
            revert_plan: json!({}),
        }
    }

    #[test]
    // proves: secure-link->hand
    fn link_envelope_classified_expiry_dedup() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("ok");
        let now = utc_now_secs();
        let env = envelope("download", json!({"url": "https://example.invalid/x"}), now);
        let out = intake_envelope(&d, &env, now, now).unwrap();
        assert_eq!(
            out,
            IntakeOutcome::Enqueued { id: "cmd-download".into(), class: "reversible".into() }
        );
        // The command really entered through the production queue.
        let q = Queue::open(&d).unwrap();
        let cmds = q.read_all().unwrap();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].state, "queued");
        assert!(!cmds[0].needs_approval);
        // Replay of the same envelope: duplicate, never re-queued.
        let again = intake_envelope(&d, &env, now, now).unwrap();
        assert_eq!(again, IntakeOutcome::Duplicate { id: "cmd-download".into() });
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 1);
        // Approval-gated kind arrives marked needs_approval, unapproved.
        let org = envelope("organize", json!({"moves": []}), now);
        let out = intake_envelope(&d, &org, now, now).unwrap();
        assert!(matches!(out, IntakeOutcome::Enqueued { ref class, .. } if class == "approval_gated"));
        let cmds = Queue::open(&d).unwrap().read_all().unwrap();
        let org_cmd = cmds.iter().find(|c| c.kind == "organize").unwrap();
        assert!(org_cmd.needs_approval && !org_cmd.approved);
    }

    #[test]
    fn link_cut_silent_named() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("cut");
        let now = utc_now_secs();
        let env = envelope("download", json!({}), now);
        let out = intake_envelope(&d, &env, now - LINK_FRESH_SECS - 1, now).unwrap();
        assert_eq!(
            out,
            IntakeOutcome::Refused {
                reason: "secure_link_silent".into(),
                named_neighbour: Some("secure-link".into()),
            }
        );
        // Nothing queued on stale trust.
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 0);
    }

    #[test]
    fn link_refusals_named_and_nothing_queued() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("refuse");
        let now = utc_now_secs();
        // Expired before acceptance.
        let mut env = envelope("download", json!({}), now - 7200);
        assert!(matches!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "expired_before_acceptance"
        ));
        // Unknown / test-only kind.
        env = envelope("probe-grandchild", json!({}), now);
        assert!(matches!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "unknown_kind"
        ));
        // Relabelled class: approval-gated kind claiming reversible.
        env = envelope("install", json!({"msi": "x.msi"}), now);
        env.class = "reversible".into();
        assert!(matches!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "class_mismatch"
        ));
        // Forged dedup key (replay-window dodge).
        env = envelope("download", json!({"url": "y"}), now);
        env.dedup_key = "v1:download:forged".into();
        assert!(matches!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "dedup_key_mismatch"
        ));
        // Update with the design-form dedup key is accepted as gated.
        let args = json!({"package": "Pkg", "frozen_version": "1.2.3"});
        let mut upd = envelope("update", args, now);
        upd.dedup_key = update_dedup_key("Pkg", "1.2.3");
        assert!(matches!(
            intake_envelope(&d, &upd, now, now).unwrap(),
            IntakeOutcome::Enqueued { ref class, .. } if class == "approval_gated"
        ));
        // Future heartbeat refuses (never fresh by saturating_sub).
        env = envelope("download", json!({"url": "z"}), now);
        assert!(matches!(
            intake_envelope(&d, &env, now + 3600, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "link_heartbeat_in_future"
        ));
        // Oversized envelope refuses before queueing.
        env = envelope("download", json!({"blob": "x".repeat(70_000)}), now);
        assert!(matches!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "envelope_too_large"
        ));
        // Only the valid update ever queued.
        let cmds = Queue::open(&d).unwrap().read_all().unwrap();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].kind, "update");
        // Reused nonce with tweaked args (fresh dedup) refuses.
        let mut replay = envelope("download", json!({"url": "other"}), now);
        replay.nonce = upd.nonce.clone();
        assert!(matches!(
            intake_envelope(&d, &replay, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "nonce_reused"
        ));
    }

    #[test]
    fn link_unknown_schema_version_refused_by_name() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("schema");
        let now = utc_now_secs();
        // Struct path: unknown version refuses by name, queues nothing.
        let mut env = envelope("download", json!({"url": "s"}), now);
        env.schema_version = ENVELOPE_SCHEMA_VERSION + 1;
        assert_eq!(
            intake_envelope(&d, &env, now, now).unwrap(),
            IntakeOutcome::Refused {
                reason: "unknown_schema_version".into(),
                named_neighbour: Some("secure-link".into()),
            }
        );
        // Wire path: version 0 and a missing version both refuse.
        let good = envelope("download", json!({"url": "s"}), now);
        let mut wire = serde_json::to_value(&good).unwrap();
        wire["schema_version"] = json!(0);
        assert!(matches!(
            intake_envelope_json(&d, wire.to_string().as_bytes(), now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "unknown_schema_version"
        ));
        wire.as_object_mut().unwrap().remove("schema_version");
        assert!(matches!(
            intake_envelope_json(&d, wire.to_string().as_bytes(), now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "malformed_envelope_json"
        ));
        // Unknown field refuses: never silently dropped.
        let mut wire = serde_json::to_value(&good).unwrap();
        wire["surprise"] = json!(true);
        assert!(matches!(
            intake_envelope_json(&d, wire.to_string().as_bytes(), now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "malformed_envelope_json"
        ));
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 0);
        // The well-formed wire envelope still enqueues.
        let raw = serde_json::to_vec(&good).unwrap();
        assert!(matches!(
            intake_envelope_json(&d, &raw, now, now).unwrap(),
            IntakeOutcome::Enqueued { .. }
        ));
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 1);
    }

    #[test]
    fn link_adversarial_json_fuzz_no_crash_no_queue_on_refusal() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("fuzz");
        let now = utc_now_secs();
        let good = envelope("download", json!({"url": "fuzz"}), now);
        let base = serde_json::to_vec(&good).unwrap();
        // Deterministic xorshift: same mutations every run.
        let mut state: u64 = 0x9E3779B97F4A7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut queued_before = 0usize;
        let mut refusals = 0usize;
        for i in 0..2000 {
            let mut raw = base.clone();
            match i % 5 {
                0 => {
                    // Byte flips.
                    for _ in 0..(next() % 8 + 1) {
                        let pos = (next() as usize) % raw.len();
                        raw[pos] = (next() % 256) as u8;
                    }
                }
                1 => raw.truncate((next() as usize) % (raw.len() + 1)),
                2 => {
                    // Type swaps via JSON surgery on a random field.
                    let mut v: Value = serde_json::from_slice(&base).unwrap();
                    let keys: Vec<String> =
                        v.as_object().unwrap().keys().cloned().collect();
                    let k = keys[(next() as usize) % keys.len()].clone();
                    v[&k] = match next() % 4 {
                        0 => json!(null),
                        1 => json!(-1),
                        2 => json!([1, 2, 3]),
                        _ => json!({"nested": {"deep": [true, null]}}),
                    };
                    raw = v.to_string().into_bytes();
                }
                3 => {
                    // Deep nesting / duplicate keys / trailing garbage.
                    raw = match next() % 3 {
                        0 => format!("{{\"a\":{}}}", "[".repeat(500)).into_bytes(),
                        1 => {
                            let mut s = String::from_utf8(base.clone()).unwrap();
                            s.insert_str(1, "\"id\":\"dup\",");
                            s.into_bytes()
                        }
                        _ => {
                            let mut r = base.clone();
                            r.extend_from_slice(b"garbage");
                            r
                        }
                    };
                }
                _ => {
                    // Random garbage bytes.
                    raw = (0..(next() % 512)).map(|_| (next() % 256) as u8).collect();
                }
            }
            // Must never panic; refusal must queue nothing.
            let out = intake_envelope_json(&d, &raw, now, now).unwrap();
            let queued_now = Queue::open(&d).unwrap().read_all().unwrap().len();
            match out {
                IntakeOutcome::Refused { .. } => {
                    refusals += 1;
                    assert_eq!(queued_now, queued_before, "refusal queued at case {}", i);
                }
                IntakeOutcome::Enqueued { .. } => {
                    assert_eq!(queued_now, queued_before + 1);
                }
                IntakeOutcome::Duplicate { .. } => {
                    assert_eq!(queued_now, queued_before);
                }
            }
            queued_before = queued_now;
        }
        // The fuzz really exercised refusals, not only accepts.
        assert!(refusals > 1500, "only {} refusals", refusals);
    }

    #[test]
    fn link_wire_golden_fixtures_and_size_boundary() {
        // Council 270 now-conditions: frozen golden v1 fixtures per
        // refusal class + exact size boundary, explicit assertions
        // (not only aggregate fuzz counts).
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("golden");
        let now = utc_now_secs();
        let args = json!({"url": "https://example.invalid/fixture"});
        let valid = include_str!("../tests/fixtures/link/valid-v1.template.json")
            .replace("__ISSUED_TS__", &now.to_string())
            .replace("__NONCE__", &new_nonce())
            .replace("__DEDUP_KEY__", &dedup_key_for("download", &args));
        assert!(matches!(
            intake_envelope_json(&d, valid.as_bytes(), now, now).unwrap(),
            IntakeOutcome::Enqueued { .. }
        ));
        for (raw, reason) in [
            (include_str!("../tests/fixtures/link/unknown-schema.json"), "unknown_schema_version"),
            (include_str!("../tests/fixtures/link/unknown-field.json"), "malformed_envelope_json"),
            (include_str!("../tests/fixtures/link/duplicate-key.json"), "malformed_envelope_json"),
            (include_str!("../tests/fixtures/link/truncated.json"), "malformed_envelope_json"),
        ] {
            assert_eq!(
                intake_envelope_json(&d, raw.as_bytes(), now, now).unwrap(),
                IntakeOutcome::Refused {
                    reason: reason.into(),
                    named_neighbour: Some("secure-link".into()),
                }
            );
        }
        // Deep nesting refuses by name, no stack overflow.
        let deep = format!("{{\"a\":{}}}", "[".repeat(10_000));
        assert!(matches!(
            intake_envelope_json(&d, deep.as_bytes(), now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "malformed_envelope_json"
        ));
        // Exact boundary: 64 KiB parses (refused later for content),
        // 64 KiB + 1 refuses as too large before parsing.
        let at_cap = vec![b' '; MAX_ENVELOPE_BYTES];
        assert!(matches!(
            intake_envelope_json(&d, &at_cap, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "malformed_envelope_json"
        ));
        let over_cap = vec![b' '; MAX_ENVELOPE_BYTES + 1];
        assert!(matches!(
            intake_envelope_json(&d, &over_cap, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "envelope_too_large"
        ));
        // Only the golden valid envelope ever queued.
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 1);
    }

    #[test]
    fn link_per_field_caps_no_field_consumes_budget() {
        // Council 271 survivor: each field capped inside the total.
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("fieldcaps");
        let now = utc_now_secs();
        // Invariant: no cap over half the envelope; caps sum below it.
        let caps = [
            MAX_ID_BYTES,
            MAX_KIND_BYTES,
            MAX_CLASS_BYTES,
            MAX_DEDUP_KEY_BYTES,
            MAX_ARGS_BYTES,
            MAX_REVERT_PLAN_BYTES,
        ];
        assert!(caps.iter().all(|c| *c <= MAX_ENVELOPE_BYTES / 2));
        assert!(caps.iter().sum::<usize>() < MAX_ENVELOPE_BYTES);
        // Each oversized field refuses by name while the total
        // envelope still fits the 64 KiB cap; nothing queues.
        let mut cases: Vec<(LinkEnvelope, &str)> = Vec::new();
        let mut e = envelope("download", json!({}), now);
        e.kind = "k".repeat(MAX_KIND_BYTES + 1);
        cases.push((e, "kind_too_large"));
        let mut e = envelope("download", json!({}), now);
        e.class = "c".repeat(MAX_CLASS_BYTES + 1);
        cases.push((e, "class_too_large"));
        let mut e = envelope("download", json!({}), now);
        e.dedup_key = "d".repeat(MAX_DEDUP_KEY_BYTES + 1);
        cases.push((e, "dedup_key_too_large"));
        // args over its cap but well under the envelope cap.
        let e = envelope("download", json!({"blob": "x".repeat(MAX_ARGS_BYTES)}), now);
        cases.push((e, "args_too_large"));
        let mut e = envelope("download", json!({}), now);
        e.revert_plan = json!({"blob": "x".repeat(MAX_REVERT_PLAN_BYTES)});
        cases.push((e, "revert_plan_too_large"));
        for (env, reason) in &cases {
            assert!(serde_json::to_string(env).unwrap().len() <= MAX_ENVELOPE_BYTES);
            assert_eq!(
                intake_envelope(&d, env, now, now).unwrap(),
                IntakeOutcome::Refused {
                    reason: reason.to_string(),
                    named_neighbour: Some("secure-link".into()),
                }
            );
        }
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 0);
        // At-cap args + at-cap revert_plan together still enqueue:
        // the caps leave room for both, neither starves the other.
        let blob = "x".repeat(MAX_ARGS_BYTES - 16);
        let mut e = envelope("download", json!({"blob": blob}), now);
        assert!(value_bytes(&e.args) <= MAX_ARGS_BYTES);
        e.revert_plan = json!({"blob": "y".repeat(MAX_REVERT_PLAN_BYTES - 16)});
        assert!(value_bytes(&e.revert_plan) <= MAX_REVERT_PLAN_BYTES);
        assert!(matches!(
            intake_envelope(&d, &e, now, now).unwrap(),
            IntakeOutcome::Enqueued { .. }
        ));
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 1);
    }

    #[test]
    fn link_council316_structure_multibyte_and_flood() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("c316");
        let now = utc_now_secs();
        // Deep nesting well under byte caps refuses by name.
        let mut deep = json!(1);
        for _ in 0..(MAX_VALUE_DEPTH + 2) {
            deep = json!([deep]);
        }
        let e = envelope("download", deep, now);
        assert!(matches!(
            intake_envelope(&d, &e, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. }
                if reason == "args_structure_too_complex"
        ));
        // Node-heavy flat args refuse too.
        let e = envelope(
            "download",
            json!({"items": (0..=MAX_VALUE_NODES).collect::<Vec<_>>()}),
            now,
        );
        assert!(matches!(
            intake_envelope(&d, &e, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. }
                if reason == "args_structure_too_complex"
        ));
        // Multibyte: char count under cap, serialized bytes over.
        let e = envelope(
            "download",
            json!({"blob": "é".repeat(MAX_ARGS_BYTES / 2)}),
            now,
        );
        assert!(matches!(
            intake_envelope(&d, &e, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "args_too_large"
        ));
        assert_eq!(Queue::open(&d).unwrap().read_all().unwrap().len(), 0);
        // Flood: fill to aggregate cap, fresh envelope refuses named,
        // a duplicate of an existing one still reports Duplicate.
        let mut first = None;
        for i in 0..MAX_LINK_QUEUED {
            let e = envelope("download", json!({"i": i}), now);
            if i == 0 {
                first = Some(e.clone());
            }
            assert!(matches!(
                intake_envelope(&d, &e, now, now).unwrap(),
                IntakeOutcome::Enqueued { .. }
            ));
        }
        let fresh = envelope("download", json!({"i": "fresh"}), now);
        assert!(matches!(
            intake_envelope(&d, &fresh, now, now).unwrap(),
            IntakeOutcome::Refused { ref reason, .. } if reason == "link_queue_full"
        ));
        assert!(matches!(
            intake_envelope(&d, &first.unwrap(), now, now).unwrap(),
            IntakeOutcome::Duplicate { .. }
        ));
    }

    #[test]
    fn caps_profile_tied_to_schema() {
        let prof = cap_profile();
        assert_eq!(prof.profile_id, "caps:v1");
        assert_eq!(prof.schema_version, ENVELOPE_SCHEMA_VERSION);
        assert_eq!(prof.max_args_bytes, MAX_ARGS_BYTES);
        assert_eq!(prof.max_envelope_bytes, MAX_ENVELOPE_BYTES);
        assert_eq!(prof.max_link_queued, MAX_LINK_QUEUED);
        let json = serde_json::to_string(&prof).unwrap();
        assert!(json.contains("\"profile_id\":\"caps:v1\""));
        // Golden serialized numbers (council 346): any cap change
        // must bump the profile deliberately, never drift silently.
        assert_eq!(json, "{\"profile_id\":\"caps:v1\",\"schema_version\":1,\"max_envelope_bytes\":65536,\"max_id_bytes\":128,\"max_kind_bytes\":64,\"max_class_bytes\":32,\"max_dedup_key_bytes\":256,\"max_args_bytes\":32768,\"max_revert_plan_bytes\":16384,\"max_value_depth\":32,\"max_value_nodes\":4096,\"max_link_queued\":512}");
        assert_eq!(prof.validate(), Ok(()));
        let mut wide = prof.clone();
        wide.max_args_bytes = MAX_ARGS_BYTES + 1;
        assert_eq!(wide.validate(), Err("caps_wider_than_compiled"));
        let mut stale = prof.clone();
        stale.profile_id = "caps:v0";
        assert_eq!(stale.validate(), Err("caps_profile_id_mismatch"));
        let mut zero = prof;
        zero.max_link_queued = 0;
        assert_eq!(zero.validate(), Err("caps_zero_value"));
    }

    #[test]
    fn refusal_counters_by_field_reason_content_free() {
        let _guard = PlaintextEnvGuard::opt_in();
        let d = dir("counters");
        let now = utc_now_secs();
        let mut counters = LinkRefusalCounters::new();
        // Oversized args twice, bad nonce once, malformed json once.
        let big = envelope("download", json!({"blob": "x".repeat(MAX_ARGS_BYTES)}), now);
        for _ in 0..2 {
            assert!(matches!(
                intake_envelope_counted(&d, &big, now, now, &mut counters).unwrap(),
                IntakeOutcome::Refused { .. }
            ));
        }
        let mut bad = envelope("download", json!({}), now);
        bad.nonce = "not-hex".into();
        intake_envelope_counted(&d, &bad, now, now, &mut counters).unwrap();
        intake_envelope_json_counted(&d, b"{nope", now, now, &mut counters).unwrap();
        // A good envelope records nothing.
        let good = envelope("download", json!({}), now);
        intake_envelope_counted(&d, &good, now, now, &mut counters).unwrap();
        assert_eq!(counters.total(), 4);
        assert_eq!(counters.unknown_count(), 0);
        let snap = counters.snapshot();
        assert!(snap.contains(&("args", "args_too_large", 2)));
        assert!(snap.contains(&("nonce", "bad_nonce", 1)));
        assert!(snap.contains(&("envelope", "malformed_envelope_json", 1)));
        // Unknown reason text is never stored, only the bucket.
        counters.record("some-secret-content-xyz");
        assert_eq!(counters.unknown_count(), 1);
        assert!(!format!("{:?}", counters.snapshot()).contains("secret"));
    }

    #[test]
    fn refusal_vocabulary_covers_emitted_reasons() {
        // Every refused("...") literal in this file is in the table.
        let src = include_str!("link.rs").split("#[cfg(test)]").next().unwrap();
        for (i, _) in src.match_indices("refused(\"") {
            let rest = &src[i + 9..];
            let reason = rest.split('"').next().unwrap();
            assert!(
                LINK_REFUSAL_FIELDS.iter().any(|(r, _)| *r == reason),
                "reason {reason} missing from LINK_REFUSAL_FIELDS"
            );
        }
        // oversized_field reasons too.
        for reason in ["kind_too_large","class_too_large","dedup_key_too_large",
                       "args_too_large","revert_plan_too_large",
                       "args_structure_too_complex","revert_plan_structure_too_complex"] {
            assert!(LINK_REFUSAL_FIELDS.iter().any(|(r, _)| *r == reason));
        }
    }
}
