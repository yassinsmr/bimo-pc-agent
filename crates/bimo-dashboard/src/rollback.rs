//! Rollback dry-run preview — the read-only screen before confirmation 1
//! (cycle 114; council 56 conditions closed in the same cycle).
//!
//! Spec: dashboard spec §13 (b) (rollback dry-run) + §12.1 (the preview
//! is confirmation 1 of the two-confirmation rollback path) + §12.2
//! (a stale target package stays flagged: the rollback does not un-hold
//! held files) + §12.5 (the supervisor re-scans every held/isolated file
//! under the rolled-back definitions; the rollback itself releases
//! nothing).
//!
//! This is pure computation over data the caller already loaded: the
//! target (previous) manifest, the list of held files with their stored
//! hashes and current verdicts, and the target package's known-bad hash
//! set. No I/O, no clock of its own, no mutation of anything — a preview
//! that releases a file would be a bug, so there is no code path here
//! that can release one.
//!
//! Rules enforced here, by construction:
//! - A missing target manifest makes the preview unavailable: every
//!   count renders "unknown" at the display layer (§12.4), never a
//!   silent `0`.
//! - `files_to_rescan` counts held **and** isolated files (§12.5 —
//!   council 56 condition 4): the caller passes both lists; the scope
//!   is named in the display row, never silently "held only".
//! - Hashes are normalised (trim + lowercase) on both sides before the
//!   retro-match (council 56 condition 2): a mixed-case hash in the
//!   target set still counts as a verdict flip. The match runs over a
//!   `HashSet` built once, not a linear scan per file.
//! - `target_is_current` requires version **and** package hash to match
//!   the running package (council 56 condition 3): same version with a
//!   different hash is a different package.
//! - The target's signature state rides with the preview (council 56
//!   condition 1): `Unknown` until the signing unit verifies it —
//!   never assumed verified. A preview over an unverified target is
//!   flagged not-ready-for-confirmation.
//! - Direction is the caller's fact (council 56 condition 4): the
//!   caller passes `is_previous` — whether this target is the stored
//!   previous package. A target that is not the previous package is
//!   flagged in the display, never previewed as a lawful rollback.
//! - `verdicts_would_change` counts held/isolated files whose known-bad
//!   membership differs between the current definitions and the target
//!   package's definitions (retro-match on the stored hashes): a file
//!   known-bad now but absent from the target set would become clean,
//!   and a file clean now but present in the target set would become
//!   known-bad. The paths are listed so the supervisor can check them
//!   (council 56 condition 5: the display shows the first 10 + a count).
//! - A target older than 24h is flagged `target_stale` (§12.2): the
//!   rollback is still previewable (its purpose is fixing a bad export),
//!   but the display must say the rolled-back definitions are stale and
//!   the rollback does not un-hold held files.
//! - The word "safe" never appears in any value this module produces.
//!
//! Council 56 adopted ideas (built here):
//! - (c) `receipt()`: a short SHA-256 over the preview's displayed
//!   values — screen 2 recomputes it and cancels the rollback on any
//!   mismatch (§12.1). The first 12 hex chars are the human-facing
//!   fingerprint (idea (a)'s face, merged into (c)).
//! - (b) `preview_event(...)`: the `definitions.rollback_previewed`
//!   audit line (who + when + target + counts). Pure string builder —
//!   the supervisor writes the line to `dashboard.log.jsonl` when a
//!   preview is shown, never on every redraw, so the preview stays pure.

use crate::manifest::{Freshness, Manifest};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// One held file, as the dashboard knows it: stored hash + current
/// verdict under the current definitions. The hash is the only thing
/// retro-match needs — the file itself is never read here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFile {
    /// Display path (for the changed-paths list only).
    pub path: String,
    /// Stored SHA-256 hex of the file, as recorded at hold time.
    pub sha256: String,
    /// Whether the file is known-bad under the *current* definitions.
    pub known_bad_now: bool,
}

/// Signature state of the target package, as known by the caller.
/// `Unknown` is the honest default until the signing unit verifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSignature {
    /// The signing unit verified the target package.
    Verified,
    /// The target package is known unverified (no signature / failed).
    Unverified,
    /// No verification result yet — never read as verified.
    Unknown,
}

/// Inputs to the preview. One struct because nine parameters lie.
pub struct RollbackPreviewInputs<'a> {
    /// The previous package to roll back to (`None` = no target was
    /// supplied, preview unavailable).
    pub target: Option<&'a Manifest>,
    /// The running package's version, for the no-op flag (`None` =
    /// unknown — the flag stays `false`).
    pub current_version: Option<&'a str>,
    /// The running package's hash, for the no-op flag (`None` =
    /// unknown — the flag stays `false`).
    pub current_package_hash: Option<&'a str>,
    /// Every file currently held (from the guardian).
    pub held_files: &'a [HeldFile],
    /// Every file currently isolated (from the guardian) — §12.5
    /// re-scans held **and** isolated files; pass both lists.
    pub isolated_files: &'a [HeldFile],
    /// The target package's known-bad hash set (hex strings, as stored
    /// in the definitions).
    pub target_known_bad: &'a [&'a str],
    /// Whether this target is the stored previous package — the
    /// caller's fact (the preview cannot know the package store).
    pub is_previous: bool,
    /// Signature verification state of the target package.
    pub target_signature: TargetSignature,
    /// Unix epoch seconds (UTC), supplied by the caller.
    pub now: i64,
}

/// Normalise a hex hash for comparison: trim + lowercase. Two hashes
/// that differ only in case or surrounding whitespace are the same hash.
pub fn normalize_hash(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// The computed preview. `available == false` means "no target manifest
/// was supplied" — the display renders every count "unknown".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackPreview {
    /// False when no target manifest was supplied.
    pub available: bool,
    /// Target package version, when available.
    pub target_version: Option<String>,
    /// Target package hash, when available.
    pub target_package_hash: Option<String>,
    /// Target age in seconds since `fetched_at`; `None` on a negative
    /// age (clock before fetch — "unknown", §12.4).
    pub target_age_secs: Option<i64>,
    /// True when the target package is stale or degraded (> 24h, §12.2).
    pub target_stale: bool,
    /// True when the target version **and** package hash equal the
    /// running package's (council 56 condition 3).
    pub target_is_current: bool,
    /// True when the target is NOT the stored previous package
    /// (council 56 condition 4).
    pub target_not_previous: bool,
    /// Signature state of the target package (council 56 condition 1).
    pub target_signature: TargetSignature,
    /// Held + isolated files that would be re-scanned under the
    /// rolled-back definitions (§12.5). Real `0` when nothing is
    /// held/isolated.
    pub files_to_rescan: usize,
    /// Held files among the re-scan set (for the scope row).
    pub held_count: usize,
    /// Isolated files among the re-scan set (for the scope row).
    pub isolated_count: usize,
    /// Held/isolated files whose known-bad verdict would flip under the
    /// target definitions (retro-match on stored hashes).
    pub verdicts_would_change: usize,
    /// Paths of the files whose verdict would flip.
    pub changed_paths: Vec<String>,
}

impl RollbackPreview {
    /// Compute the preview. Pure: reads only its arguments.
    pub fn build(i: RollbackPreviewInputs<'_>) -> RollbackPreview {
        let Some(t) = i.target else {
            return RollbackPreview {
                available: false,
                target_version: None,
                target_package_hash: None,
                target_age_secs: None,
                target_stale: false,
                target_is_current: false,
                target_not_previous: false,
                target_signature: i.target_signature,
                files_to_rescan: 0,
                held_count: 0,
                isolated_count: 0,
                verdicts_would_change: 0,
                changed_paths: Vec::new(),
            };
        };
        let target_is_current = i.current_version == Some(t.version.as_str())
            && i.current_package_hash == Some(t.package_hash.as_str());
        let target_stale = matches!(t.freshness(i.now), Freshness::Stale | Freshness::Degraded);
        // Council 56 condition 2: normalise both sides once, match over
        // a HashSet — a mixed-case hash still counts as a flip.
        let target_set: HashSet<String> = i
            .target_known_bad
            .iter()
            .map(|h| normalize_hash(h))
            .collect();
        let mut changed_paths: Vec<String> = Vec::new();
        for f in i.held_files.iter().chain(i.isolated_files.iter()) {
            let in_target = target_set.contains(&normalize_hash(&f.sha256));
            if in_target != f.known_bad_now {
                changed_paths.push(f.path.clone());
            }
        }
        RollbackPreview {
            available: true,
            target_version: Some(t.version.clone()),
            target_package_hash: Some(t.package_hash.clone()),
            target_age_secs: t.age_secs(i.now),
            target_stale,
            target_is_current,
            target_not_previous: !i.is_previous,
            target_signature: i.target_signature,
            files_to_rescan: i.held_files.len() + i.isolated_files.len(),
            held_count: i.held_files.len(),
            isolated_count: i.isolated_files.len(),
            verdicts_would_change: changed_paths.len(),
            changed_paths,
        }
    }

    /// Confirmation receipt (council 56 idea (c)): SHA-256 over the
    /// preview's displayed values. Screen 2 recomputes it from the
    /// values it shows; any mismatch cancels the rollback (§12.1).
    /// Returns `None` when the preview is unavailable.
    pub fn receipt(&self) -> Option<String> {
        if !self.available {
            return None;
        }
        Some(receipt_for(
            self.target_version.as_deref().unwrap_or_default(),
            self.target_package_hash.as_deref().unwrap_or_default(),
            self.target_age_secs,
            self.files_to_rescan,
            self.verdicts_would_change,
            self.target_stale,
            self.target_is_current,
            self.target_signature,
        ))
    }

    /// First 12 hex chars of `receipt()` — the human-facing fingerprint
    /// (council 56 idea (a)'s face, merged into (c)).
    pub fn receipt_short(&self) -> Option<String> {
        self.receipt().map(|r| r.chars().take(12).collect())
    }

    /// Audit line for the `definitions.rollback_previewed` event
    /// (council 56 idea (b)): who asked for the preview, when, and
    /// what it showed. Pure string builder — the supervisor writes the
    /// returned line to `dashboard.log.jsonl` when a preview is shown,
    /// never on every redraw. Returns `None` when unavailable.
    /// Built with `serde_json`, never raw `format!` (council 64
    /// condition 4 — same class of defect as the screen-2 builders).
    pub fn preview_event(&self, requested_by: &str, ts: i64) -> Option<String> {
        if !self.available {
            return None;
        }
        Some(
            serde_json::json!({
                "event": "definitions.rollback_previewed",
                "requested_by": requested_by,
                "ts": ts,
                "target_version": self.target_version.clone().unwrap_or_default(),
                "target_package_hash": self.target_package_hash.clone().unwrap_or_default(),
                "files_to_rescan": self.files_to_rescan,
                "verdicts_would_change": self.verdicts_would_change,
            })
            .to_string(),
        )
    }
}

/// Shared receipt computation (cycle 126 — screen 2): SHA-256 over the
/// preview's displayed values, in a fixed order, `|`-separated. Screen
/// 1 (`receipt()`) and screen 2 (`RollbackConfirmation::receipt()`)
/// must hash the same values in the same order, or the comparison is
/// meaningless — so both call this one function, never their own copy.
pub fn receipt_for(
    target_version: &str,
    target_package_hash: &str,
    target_age_secs: Option<i64>,
    files_to_rescan: usize,
    verdicts_would_change: usize,
    target_stale: bool,
    target_is_current: bool,
    target_signature: TargetSignature,
) -> String {
    let mut h = Sha256::new();
    for part in [
        target_version.to_string(),
        target_package_hash.to_string(),
        target_age_secs
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".into()),
        files_to_rescan.to_string(),
        verdicts_would_change.to_string(),
        target_stale.to_string(),
        target_is_current.to_string(),
        format!("{target_signature:?}"),
    ] {
        h.update(part.as_bytes());
        h.update(b"|");
    }
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest as M;

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z
    const CUR_HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn target_manifest(fetched: &str, signed: &str) -> M {
        M {
            schema: 1,
            version: "2026-11-28.1".into(),
            fetched_at: fetched.into(),
            signed_at: signed.into(),
            package_hash: "bb".repeat(32),
            seed_date: "2026-11-28".into(),
            signature: "sig".into(),
        }
    }

    fn held(path: &str, sha: &str, known_bad_now: bool) -> HeldFile {
        HeldFile {
            path: path.into(),
            sha256: sha.into(),
            known_bad_now,
        }
    }

    fn inputs<'a>(
        target: Option<&'a M>,
        held_files: &'a [HeldFile],
        isolated_files: &'a [HeldFile],
        target_known_bad: &'a [&'a str],
    ) -> RollbackPreviewInputs<'a> {
        RollbackPreviewInputs {
            target,
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files,
            isolated_files,
            target_known_bad,
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        }
    }

    #[test]
    fn retro_match_counts_both_directions() {
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        // A: known-bad now, absent from the target set -> would become clean.
        // B: clean now, present in the target set -> would become known-bad.
        // C: known-bad now and in the target set -> no change.
        // D: clean now and absent -> no change.
        let files = vec![
            held("a.exe", "aa", true),
            held("b.exe", "bb", false),
            held("c.exe", "cc", true),
            held("d.exe", "dd", false),
        ];
        let p = RollbackPreview::build(inputs(Some(&t), &files, &[], &["bb", "cc"]));
        assert!(p.available);
        assert_eq!(p.files_to_rescan, 4);
        assert_eq!(p.verdicts_would_change, 2);
        assert_eq!(
            p.changed_paths,
            vec!["a.exe".to_string(), "b.exe".to_string()]
        );
        assert!(!p.target_stale);
        assert!(!p.target_is_current);
        assert!(!p.target_not_previous);
        assert_eq!(p.target_version.as_deref(), Some("2026-11-28.1"));
        assert_eq!(p.target_age_secs, Some(6 * 3600));
    }

    #[test]
    fn missing_target_is_unavailable_not_zero() {
        let files = vec![held("a.exe", "aa", true)];
        let p = RollbackPreview::build(inputs(None, &files, &[], &["aa"]));
        assert!(!p.available);
        assert_eq!(p.target_version, None);
        assert_eq!(p.target_age_secs, None);
        // The counts stay 0 in the struct; the display must render them
        // "unknown" when `available` is false — never a silent 0.
        assert_eq!(p.files_to_rescan, 0);
        assert_eq!(p.verdicts_would_change, 0);
        assert!(p.changed_paths.is_empty());
        assert_eq!(p.receipt(), None);
        assert_eq!(p.preview_event("supervisor", NOW), None);
    }

    #[test]
    fn stale_target_is_flagged_but_still_previewable() {
        // Fetched 30h ago: stale, but the preview still computes (§12.2 —
        // the rollback's purpose is fixing a bad export, so refusal
        // would defeat it; the display must carry the warning instead).
        let t = target_manifest("2026-11-28T06:00:00Z", "2026-11-28T06:05:00Z");
        let files = vec![held("a.exe", "aa", false)];
        let p = RollbackPreview::build(inputs(Some(&t), &files, &[], &[]));
        assert!(p.available);
        assert!(p.target_stale);
        assert_eq!(p.target_age_secs, Some(30 * 3600));
        assert_eq!(p.files_to_rescan, 1);
        assert_eq!(p.verdicts_would_change, 0);
    }

    #[test]
    fn target_is_current_version_is_a_noop() {
        let mut t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        t.version = "2026-11-29.1".into();
        t.package_hash = "cc".repeat(32);
        let p = RollbackPreview::build(inputs(Some(&t), &[], &[], &[]));
        assert!(p.available);
        assert!(p.target_is_current);
        assert_eq!(p.files_to_rescan, 0);
        assert_eq!(p.verdicts_would_change, 0);
    }

    #[test]
    fn same_version_different_hash_is_not_current() {
        // Council 56 condition 3: version alone is not identity.
        let mut t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        t.version = "2026-11-29.1".into();
        t.package_hash = "dd".repeat(32); // same version, other content
        let p = RollbackPreview::build(inputs(Some(&t), &[], &[], &[]));
        assert!(p.available);
        assert!(!p.target_is_current);
    }

    #[test]
    fn no_held_files_is_a_real_zero() {
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = RollbackPreview::build(inputs(Some(&t), &[], &[], &["aa"]));
        assert!(p.available);
        assert_eq!(p.files_to_rescan, 0);
        assert_eq!(p.verdicts_would_change, 0);
    }

    #[test]
    fn preview_is_pure_and_releases_nothing() {
        // Build twice over the same inputs: identical result, inputs
        // untouched — there is no code path here that can release a file.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", true), held("b.exe", "bb", false)];
        let p1 = RollbackPreview::build(inputs(Some(&t), &files, &[], &["bb"]));
        let p2 = RollbackPreview::build(inputs(Some(&t), &files, &[], &["bb"]));
        assert_eq!(p1, p2);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].known_bad_now, true);
    }

    #[test]
    fn negative_target_age_is_unknown_not_stale() {
        // Clock before the target's fetch time: age unknown (§12.4),
        // and a freshness-Unknown target is not called stale.
        let t = target_manifest("2026-11-29T13:00:00Z", "2026-11-29T13:05:00Z");
        let p = RollbackPreview::build(inputs(Some(&t), &[], &[], &[]));
        assert!(p.available);
        assert_eq!(p.target_age_secs, None);
        assert!(!p.target_stale);
    }

    // --- Council 56 conditions (closed in cycle 114) ---

    #[test]
    fn hash_normalization_counts_mixed_case_flip() {
        // Condition 2: a mixed-case hash in the target set still flips.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![
            held("a.exe", "aabbcc", false),    // clean now...
            held("b.exe", "  DDEEFF  ", true), // ...stored with spaces
        ];
        // ...but present in the target set in upper case -> flip;
        // ...and absent from the target set -> flip the other way.
        let p = RollbackPreview::build(inputs(Some(&t), &files, &[], &["AABBCC", "112233"]));
        assert_eq!(p.verdicts_would_change, 2);
        assert_eq!(
            p.changed_paths,
            vec!["a.exe".to_string(), "b.exe".to_string()]
        );
        assert_eq!(normalize_hash("  AbC123 "), "abc123");
    }

    #[test]
    fn not_previous_target_is_flagged() {
        // Condition 4 (a): the caller says this is not the stored
        // previous package — the preview must say so, never preview it
        // as a lawful rollback.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let mut i = inputs(Some(&t), &[], &[], &[]);
        i.is_previous = false;
        let p = RollbackPreview::build(i);
        assert!(p.available);
        assert!(p.target_not_previous);
    }

    #[test]
    fn rescan_counts_held_and_isolated() {
        // Condition 4 (b): §12.5 re-scans held AND isolated files.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let held_files = vec![held("a.exe", "aa", false)];
        let isolated = vec![held("x.exe", "bb", false), held("y.exe", "cc", true)];
        let p = RollbackPreview::build(inputs(Some(&t), &held_files, &isolated, &["bb", "cc"]));
        assert_eq!(p.files_to_rescan, 3);
        assert_eq!(p.held_count, 1);
        assert_eq!(p.isolated_count, 2);
        // x flips clean->known-bad; y stays known-bad; a stays clean.
        assert_eq!(p.verdicts_would_change, 1);
        assert_eq!(p.changed_paths, vec!["x.exe".to_string()]);
    }

    #[test]
    fn receipt_is_stable_and_changes_with_values() {
        // Council 56 idea (c): same preview -> same receipt; any value
        // change -> different receipt; short form is the first 12 chars.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", true)];
        let p1 = RollbackPreview::build(inputs(Some(&t), &files, &[], &["aa"]));
        let p2 = RollbackPreview::build(inputs(Some(&t), &files, &[], &["aa"]));
        let r1 = p1.receipt().unwrap();
        assert_eq!(r1, p2.receipt().unwrap());
        assert_eq!(r1.len(), 64);
        assert_eq!(
            p1.receipt_short().unwrap(),
            r1.chars().take(12).collect::<String>()
        );
        let p3 = RollbackPreview::build(inputs(Some(&t), &files, &[], &[]));
        assert_ne!(p3.receipt().unwrap(), r1);
    }

    #[test]
    fn preview_event_line_carries_who_when_what() {
        // Council 56 idea (b): the audit line for screen 2 to read.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", false)];
        let p = RollbackPreview::build(inputs(Some(&t), &files, &[], &["aa"]));
        let line = p.preview_event("supervisor", NOW).unwrap();
        assert!(
            line.contains("\"event\":\"definitions.rollback_previewed\""),
            "{line}"
        );
        assert!(line.contains("\"requested_by\":\"supervisor\""), "{line}");
        assert!(
            line.contains("\"target_version\":\"2026-11-28.1\""),
            "{line}"
        );
        assert!(line.contains("\"files_to_rescan\":1"), "{line}");
        assert!(line.contains("\"verdicts_would_change\":1"), "{line}");
    }

    #[test]
    fn preview_event_escapes_quotes_in_requested_by() {
        // Council 64 condition 4: the same raw-format! defect as the
        // screen-2 builders — a `"` in the requester must not corrupt
        // the JSONL line.
        let t = target_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let files = vec![held("a.exe", "aa", false)];
        let p = RollbackPreview::build(inputs(Some(&t), &files, &[], &["aa"]));
        let weird = "supervisor \"x\" \\ y";
        let line = p.preview_event(weird, NOW).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["requested_by"], weird);
        assert_eq!(v["event"], "definitions.rollback_previewed");
    }
}
