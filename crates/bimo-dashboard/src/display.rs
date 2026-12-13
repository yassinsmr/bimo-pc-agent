//! Dashboard display surface — the rows the guardian dashboard shows
//! (cycle 113).
//!
//! Spec: dashboard spec §2 (freshness stamp), §3 (Run-unchecked counter),
//! §4 (hold-stuck alert surface), §7 (health), §12.2 (stamp display rule
//! + coverage line), §12.4 (fail to "unknown"), §12.6 (fixed health line),
//! §13 (a) (hash-chain indicator).
//!
//! This is a data model, not a window: it turns the readers' results
//! (`Manifest`, `Counters`, watermark) into labelled rows the island /
//! dashboard window renders. No network, no clock of its own — the caller
//! supplies `now` (Unix epoch seconds, UTC), exactly like the readers.
//!
//! Rules enforced here, by construction:
//! - Every row has a value or "unknown" — a failed load never renders a
//!   silent `0` (§12.4). A missing manifest renders "no definitions";
//!   a corrupt one renders "stamp unknown".
//! - The stamp row always carries the signature state (§12.2 display
//!   rule): "signature unverified" until the signing unit verifies the
//!   package. A clean-looking stamp on an unverified package is
//!   impossible to build through this API.
//! - The word "safe" never appears in any row (§3 of the guardian
//!   constitution — the word is banned from the dashboard vocabulary).
//! - The hold-stuck section is an alert surface (§4): a stuck count > 0
//!   renders an explicit ALERT row; a stuck count of 0 renders "no files
//!   stuck"; an unreadable counters file renders "unknown".
//! - The chain indicator (§13 (a)) has three states: "intact" /
//!   "broken" / "not verified". A broken chain makes every derived
//!   number "unknown" (§12.4) — `build()` ignores any `Counters` value
//!   when the error is `ChainBroken`, so the guarantee lives in the
//!   construction, never in caller discipline (council 55 condition 1).
//!   The row is named "counters hash chain": only the counters file's
//!   chain was verified, never the event-log chain (condition 2).

use crate::counters::{Counters, CountersError};
use crate::manifest::{Freshness, Manifest, ManifestError};
use crate::rollback::RollbackPreview;

/// State of the event-log hash chain (§13 (a)): the log chain is
/// verified by whoever reads the log — the dashboard only displays its
/// state. `None` on the inputs means "not verified yet" (§12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogChainStatus {
    /// The log chain was verified intact.
    Intact,
    /// The log chain is broken.
    Broken,
    /// The log was never verified.
    NotVerified,
}

/// State of the stop-integrity canary probe (§7): the probe itself is
/// built with the guardian/supervisor; the dashboard only displays its
/// state. `None` on the inputs means "not tested yet" (§12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryStatus {
    /// The probe ran and the stop is intact.
    Healthy,
    /// The probe ran and the stop is broken.
    Broken,
    /// The probe has never run.
    NotTested,
}

/// Everything the display needs, supplied by the caller. `None` on a
/// field means "could not be loaded" — never a silent default.
pub struct DashboardInputs<'a> {
    /// Loaded manifest, if the file loaded.
    pub manifest: Option<&'a Manifest>,
    /// Why the manifest did not load (when `manifest` is `None`).
    pub manifest_error: Option<&'a ManifestError>,
    /// Loaded counters, if the file loaded with a valid chain.
    pub counters: Option<&'a Counters>,
    /// Why the counters did not load (when `counters` is `None`).
    pub counters_error: Option<&'a CountersError>,
    /// Current time, Unix epoch seconds (UTC).
    pub now: i64,
    /// From the event log (`definitions.rollback`), never from the
    /// manifest itself. `None` = unknown (no log reader yet — council 57
    /// condition 2); the stamp says so instead of claiming "not rolled
    /// back" with no source.
    pub rolled_back: Option<bool>,
    /// From the signing unit; `false` until it exists (§12.2).
    pub signature_verified: bool,
    /// Stored clock watermark ("last seen hour"), if one exists.
    pub watermark_last_seen: Option<i64>,
    /// Canary probe state, if the caller knows it (`None` = "not tested").
    pub canary: Option<CanaryStatus>,
    /// Event-log hash-chain state (§13 (a), cycle 114), if the caller
    /// verified it (`None` = "not verified").
    pub log_chain: Option<LogChainStatus>,
    /// Rollback dry-run preview (§13 (b), cycle 114), if one was
    /// computed (`None` = "not previewed").
    pub rollback: Option<&'a RollbackPreview>,
}

/// One display row: which section it belongs to, its label, its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub section: &'static str,
    pub label: &'static str,
    pub value: String,
}

/// The whole dashboard view, built once per open. Render with
/// `render_text()` (plain text, one row per line) or read `rows`
/// directly for the island/window renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardView {
    pub rows: Vec<Row>,
    /// Structured alert state (cycle 114 — council 55 improvement):
    /// files stuck in hold. `has_alert()` reads these flags, never the
    /// rendered text, so a wording change can never silence an alert.
    pub alert_hold_stuck: bool,
    /// Structured alert state: a broken hash chain (counters or event
    /// log). Same rule — read from the flag, never from the text.
    pub alert_chain_broken: bool,
}

/// Format an age in seconds as "Xd Yh", "Xh Ym", "Xm" or "Xs".
/// `None` renders "unknown" at the call site.
pub fn format_age_secs(secs: i64) -> String {
    if secs < 0 {
        return "unknown".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{seconds}s")
    }
}

/// Short reason for an "unknown" row (council 57 adopted idea (a)):
/// the row keeps the value "unknown" (§12.4) and names WHY in the same
/// row, so the supervisor can tell "missing file" (act now) from "no
/// reader built yet" (expected) at a glance.
fn manifest_reason(e: &ManifestError) -> &'static str {
    match e {
        ManifestError::Missing => "manifest file missing",
        ManifestError::Unreadable(_) => "manifest unreadable",
        ManifestError::Corrupt(_) => "manifest corrupt",
        ManifestError::UnsupportedSchema(_) => "manifest schema unsupported",
    }
}

/// Same, for the counters file.
fn counters_reason(e: &CountersError) -> &'static str {
    match e {
        CountersError::Missing => "counters file missing",
        CountersError::Unreadable(_) => "counters file unreadable",
        CountersError::Corrupt(_) => "counters file corrupt",
        CountersError::ChainBroken { .. } => "counters hash chain broken",
        CountersError::UnsupportedSchema(_) => "counters schema unsupported",
    }
}

impl DashboardView {
    /// Build the view from the readers' results. Fails nothing: every
    /// unreadable source becomes an "unknown" row (§12.4).
    pub fn build(i: DashboardInputs<'_>) -> DashboardView {
        // Council 55 condition 1 (named harm — "prevents a named harm"):
        // a broken chain outranks any counters value the caller passed.
        // `build()` ignores `counters` outright when the error is
        // `ChainBroken`, even if both were supplied — the guarantee must
        // live in the construction, never in caller discipline.
        let counters = match i.counters_error {
            Some(CountersError::ChainBroken { .. }) => None,
            _ => i.counters,
        };
        let mut rows: Vec<Row> = Vec::new();

        // --- Definitions stamp (§2 / §12.2) ---
        let stamp_value = match i.manifest {
            Some(m) => m
                .stamp_with_signature(i.now, i.rolled_back, i.signature_verified)
                .to_string(),
            None => match i.manifest_error {
                Some(ManifestError::Missing) => "no definitions".to_string(),
                Some(e) => format!("stamp unknown ({})", manifest_reason(e)),
                None => "stamp unknown".to_string(),
            },
        };
        rows.push(Row {
            section: "definitions",
            label: "stamp",
            value: stamp_value,
        });
        rows.push(Row {
            section: "definitions",
            label: "coverage",
            value: match i.manifest {
                Some(m) => m.coverage_line(),
                None => match i.manifest_error {
                    Some(e) => format!("unknown ({})", manifest_reason(e)),
                    None => "unknown".to_string(),
                },
            },
        });

        // --- Counters (§3 / §12.3 / §12.4) ---
        // Council 57 idea (a): an unreadable counters file renders
        // "unknown (reason)" — the reason names the load failure.
        let counters_unknown = match i.counters_error {
            Some(e) => format!("unknown ({})", counters_reason(e)),
            None => "unknown".to_string(),
        };
        let num = |v: Option<u64>| match v {
            Some(n) => n.to_string(),
            None => counters_unknown.clone(),
        };
        rows.push(Row {
            section: "counters",
            label: "run_unchecked",
            value: num(counters.map(|c| c.run_unchecked)),
        });
        rows.push(Row {
            section: "counters",
            label: "known_bad_override",
            value: num(counters.map(|c| c.known_bad_override)),
        });
        rows.push(Row {
            section: "counters",
            label: "unverified_release_current",
            value: num(counters.map(|c| c.unverified_release_current)),
        });
        rows.push(Row {
            section: "counters",
            label: "unverified_release_total",
            value: num(counters.map(|c| c.unverified_release_total)),
        });
        rows.push(Row {
            section: "counters",
            label: "hold_stuck_current",
            value: num(counters.map(|c| c.hold_stuck_current)),
        });
        rows.push(Row {
            section: "counters",
            label: "hold_stuck_total",
            value: num(counters.map(|c| c.hold_stuck_total)),
        });
        // Council 55 adopted idea (a), cycle 114: the counters' age —
        // from `updated_at`, never from the load time. Unparseable or
        // future timestamps render "unknown" (§12.4).
        let counters_age = match counters {
            Some(c) => match crate::manifest::parse_iso8601_utc(&c.updated_at) {
                Some(ts) => {
                    let age = i.now - ts;
                    if age < 0 {
                        "unknown (updated_at in the future)".to_string()
                    } else {
                        format_age_secs(age)
                    }
                }
                None => "unknown (updated_at unparseable)".to_string(),
            },
            None => counters_unknown.clone(),
        };
        rows.push(Row {
            section: "counters",
            label: "counters age",
            value: counters_age,
        });

        // --- Hold-stuck alert surface (§4) ---
        let hold_value = match counters {
            Some(c) if c.hold_stuck_current > 0 => format!(
                "ALERT: {} file(s) held — receipt write failed; awaiting janitor release (total {})",
                c.hold_stuck_current, c.hold_stuck_total
            ),
            Some(c) => format!(
                "no files stuck in hold (total {})",
                c.hold_stuck_total
            ),
            None => counters_unknown.clone(),
        };
        rows.push(Row {
            section: "hold-stuck",
            label: "alert",
            value: hold_value,
        });

        // --- Hash-chain indicator (§13 (a)) ---
        // Council 55 condition 2: the row is named for what was actually
        // verified — the counters file's chain only, never the event-log
        // chain (§13(a) asks for both; the log-chain input rides with the
        // dry-run cycle, which reads the log chain for retro-match).
        let chain_value = match (counters, i.counters_error) {
            (Some(_), _) => "intact".to_string(),
            (None, Some(CountersError::ChainBroken { .. })) => "broken".to_string(),
            (None, _) => "not verified".to_string(),
        };
        rows.push(Row {
            section: "chain",
            label: "counters hash chain",
            value: chain_value,
        });
        // Cycle 114: the second half of §13 (a) — the event-log chain
        // state, supplied by the caller that verified it. "not verified"
        // until anyone does; a broken log chain is an alert (§12.4).
        let log_chain_broken = matches!(i.log_chain, Some(LogChainStatus::Broken));
        rows.push(Row {
            section: "chain",
            label: "event log hash chain",
            value: match i.log_chain {
                Some(LogChainStatus::Intact) => "intact".to_string(),
                Some(LogChainStatus::Broken) => "broken".to_string(),
                Some(LogChainStatus::NotVerified) | None => "not verified".to_string(),
            },
        });

        // --- Rollback dry-run preview (§13 (b), cycle 114) ---
        // Confirmation 1 of the two-confirmation rollback path (§12.1):
        // read-only, computed before any confirmation. No preview
        // supplied means no rollback is being considered — "not
        // previewed", never a silent absence.
        match i.rollback {
            Some(p) if p.available => {
                rows.push(Row {
                    section: "rollback",
                    label: "target",
                    value: p.target_version.clone().unwrap_or_else(|| "unknown".into()),
                });
                rows.push(Row {
                    section: "rollback",
                    label: "target package hash",
                    value: p.target_package_hash.clone().unwrap_or_else(|| "unknown".into()),
                });
                // Council 56 condition 1: the target's signature state
                // is a row of its own — never assumed verified.
                rows.push(Row {
                    section: "rollback",
                    label: "target signature",
                    value: match p.target_signature {
                        crate::rollback::TargetSignature::Verified => {
                            "verified".to_string()
                        }
                        crate::rollback::TargetSignature::Unverified => {
                            "unverified".to_string()
                        }
                        crate::rollback::TargetSignature::Unknown => "unknown".to_string(),
                    },
                });
                // Council 56 condition 4 (a): is this the stored
                // previous package at all?
                rows.push(Row {
                    section: "rollback",
                    label: "target predecessor",
                    value: if p.target_not_previous {
                        "not the previous package".to_string()
                    } else {
                        "previous package".to_string()
                    },
                });
                rows.push(Row {
                    section: "rollback",
                    label: "target age",
                    value: match p.target_age_secs {
                        Some(a) => format_age_secs(a),
                        None => "unknown".to_string(),
                    },
                });
                rows.push(Row {
                    section: "rollback",
                    label: "files to re-scan",
                    value: p.files_to_rescan.to_string(),
                });
                // Council 56 condition 4 (b): name the re-scan scope —
                // held + isolated (§12.5), never silently "held only".
                rows.push(Row {
                    section: "rollback",
                    label: "re-scan scope",
                    value: if p.isolated_count > 0 {
                        format!("held + isolated ({} held, {} isolated)", p.held_count, p.isolated_count)
                    } else {
                        format!("held only ({} held)", p.held_count)
                    },
                });
                rows.push(Row {
                    section: "rollback",
                    label: "verdicts that would change",
                    value: p.verdicts_would_change.to_string(),
                });
                // Council 56 condition 5: show the paths, first 10 +
                // a count — a supervisor confirms names, not a number.
                let paths_value = if p.changed_paths.is_empty() {
                    "none".to_string()
                } else if p.changed_paths.len() <= 10 {
                    p.changed_paths.join("; ")
                } else {
                    format!(
                        "{}; and {} more",
                        p.changed_paths[..10].join("; "),
                        p.changed_paths.len() - 10
                    )
                };
                rows.push(Row {
                    section: "rollback",
                    label: "verdicts changing in",
                    value: paths_value,
                });
                // Council 56 idea (c): the confirmation receipt — screen
                // 2 recomputes it; any mismatch cancels the rollback.
                rows.push(Row {
                    section: "rollback",
                    label: "confirmation receipt",
                    value: match p.receipt_short() {
                        Some(r) => r,
                        None => "unknown".to_string(),
                    },
                });
                // Warnings join, never hide each other (council 56
                // condition 3): stale, no-op, unverified signature, and
                // not-the-previous-package can all be true at once.
                let mut warnings: Vec<&str> = Vec::new();
                if p.target_is_current {
                    warnings.push("target is the current package — nothing would change");
                }
                if p.target_stale {
                    warnings
                        .push("target definitions are stale — rollback does not un-hold held files");
                }
                if p.target_signature != crate::rollback::TargetSignature::Verified {
                    warnings.push("target signature not verified — rollback would be refused (§12.1)");
                }
                if p.target_not_previous {
                    warnings.push("target is not the stored previous package");
                }
                rows.push(Row {
                    section: "rollback",
                    label: "warning",
                    value: if warnings.is_empty() {
                        "none".to_string()
                    } else {
                        warnings.join("; ")
                    },
                });
            }
            Some(_) => {
                // Preview computed but unavailable (no target manifest):
                // counts are "unknown", never a silent 0 (§12.4) — with
                // the reason (council 57 idea (a)).
                for label in [
                    "target",
                    "target package hash",
                    "target signature",
                    "target predecessor",
                    "target age",
                    "files to re-scan",
                    "re-scan scope",
                    "verdicts that would change",
                    "verdicts changing in",
                    "confirmation receipt",
                    "warning",
                ] {
                    rows.push(Row {
                        section: "rollback",
                        label,
                        value: "unknown (no target manifest)".to_string(),
                    });
                }
            }
            None => {
                for label in [
                    "target",
                    "target package hash",
                    "target signature",
                    "target predecessor",
                    "target age",
                    "files to re-scan",
                    "re-scan scope",
                    "verdicts that would change",
                    "verdicts changing in",
                    "confirmation receipt",
                    "warning",
                ] {
                    rows.push(Row {
                        section: "rollback",
                        label,
                        value: "not previewed".to_string(),
                    });
                }
            }
        }

        // --- Health (§7 / §12.6) ---
        let health_value = match i.manifest {
            Some(m) => match m.freshness(i.now) {
                Freshness::Fresh => "definitions fresh".to_string(),
                Freshness::Stale => "definitions stale".to_string(),
                Freshness::Degraded => "definitions stale (degraded)".to_string(),
                Freshness::Unknown => "health unknown".to_string(),
            },
            None => match i.manifest_error {
                Some(e) => format!("health unknown ({})", manifest_reason(e)),
                None => "health unknown".to_string(),
            },
        };
        rows.push(Row {
            section: "health",
            label: "health",
            value: health_value,
        });
        // Council 55 condition 3 (spec §7 / §12.4): the canary probe row
        // exists from now on, at "not tested" until the probe itself is
        // built with the guardian/supervisor — the dashboard never stays
        // silent about a health field.
        rows.push(Row {
            section: "health",
            label: "canary probe",
            value: match i.canary {
                Some(CanaryStatus::Healthy) => "healthy".to_string(),
                Some(CanaryStatus::Broken) => "broken".to_string(),
                Some(CanaryStatus::NotTested) | None => "not tested".to_string(),
            },
        });
        rows.push(Row {
            section: "health",
            label: "game-account ACE binding",
            value: "unverified — until the §18.7 test passes on arrival day"
                .to_string(),
        });
        rows.push(Row {
            section: "health",
            label: "last seen hour",
            value: match i.watermark_last_seen {
                Some(v) => format!(
                    "{} (unix {})",
                    crate::watermark::format_unix_utc(v),
                    v
                ),
                // Council 57 idea (a): the reason is part of the row —
                // no watermark was ever recorded, not a missing clock.
                None => "unknown (no watermark recorded)".to_string(),
            },
        });

        // Structured alert state (cycle 114 — council 55 improvement):
        // computed from the typed inputs, never from the rendered text.
        let alert_hold_stuck = matches!(counters, Some(c) if c.hold_stuck_current > 0);
        let alert_chain_broken = matches!(
            (counters, i.counters_error),
            (None, Some(CountersError::ChainBroken { .. }))
        ) || log_chain_broken;

        DashboardView {
            rows,
            alert_hold_stuck,
            alert_chain_broken,
        }
    }

    /// True when something needs the supervisor's attention right now:
    /// files stuck in hold, or a broken hash chain (counters or event
    /// log). Reads the structured flags set in `build()` — never the
    /// rendered text, so a wording change can never silence an alert.
    pub fn has_alert(&self) -> bool {
        self.alert_hold_stuck || self.alert_chain_broken
    }

    /// True when a CRITICAL row is unknown (council 57 adopted idea (c),
    /// `--strict` mode): the definitions stamp, any counter, the
    /// hold-stuck surface, or a hash chain. "Critical" is this explicit
    /// section list — a snapshot with a critical unknown cannot support
    /// an install decision, so the strict snapshot exits 3 instead of 0.
    /// Rows in other sections ("not previewed" rollback rows, "not
    /// tested" canary) are never critical: they name an expected absence.
    pub fn has_critical_unknown(&self) -> bool {
        self.rows.iter().any(|r| {
            matches!(r.section, "definitions" | "counters" | "hold-stuck" | "chain")
                && (r.value.starts_with("unknown")
                    || r.value == "no definitions"
                    || r.value.starts_with("stamp unknown"))
        })
    }

    /// Plain-text rendering, one row per line: `[section] label: value`.
    pub fn render_text(&self) -> String {
        self.rows
            .iter()
            .map(|r| format!("[{}] {}: {}", r.section, r.label, r.value))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counters::GENESIS_CHAIN_PREV;
    use crate::manifest::Manifest as M;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    const NOW: i64 = 1_795_953_600; // 2026-11-29T12:00:00Z
    const CUR_HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn test_dir() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("bimo-display-test-{n}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample_manifest(fetched: &str, signed: &str) -> M {
        M {
            schema: 1,
            version: "2026-11-29.1".into(),
            fetched_at: fetched.into(),
            signed_at: signed.into(),
            package_hash: "aa".repeat(32),
            seed_date: "2026-11-29".into(),
            signature: "sig".into(),
        }
    }

    fn sample_counters(run_unchecked: u64, hold: u64, total_hold: u64) -> Counters {
        let mut c = Counters {
            schema: 1,
            run_unchecked,
            known_bad_override: 0,
            unverified_release_current: 0,
            unverified_release_total: 0,
            hold_stuck_current: hold,
            hold_stuck_total: total_hold,
            chain_prev: GENESIS_CHAIN_PREV.to_string(),
            chain_hash: String::new(),
            updated_at: "2026-11-29T12:00:00Z".into(),
        };
        c.chain_hash = c.compute_chain_hash();
        c
    }

    fn inputs<'a>(
        manifest: Option<&'a M>,
        counters: Option<&'a Counters>,
    ) -> DashboardInputs<'a> {
        DashboardInputs {
            manifest,
            manifest_error: None,
            counters,
            counters_error: None,
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: Some(NOW),
            canary: None,
            log_chain: None,
            rollback: None,
        }
    }

    #[test]
    fn stamp_row_always_carries_signature_state() {
        let dir = test_dir();
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let c = sample_counters(1, 0, 0);
        // Unverified (the honest default — no signing unit yet).
        let v = DashboardView::build(inputs(Some(&m), Some(&c)));
        let stamp = v.rows.iter().find(|r| r.label == "stamp").unwrap();
        assert!(stamp.value.contains("signature unverified"), "{}", stamp.value);
        assert!(stamp.value.contains("fresh"), "{}", stamp.value);
        // Verified, once the signing unit supplies it.
        let mut i2 = inputs(Some(&m), Some(&c));
        i2.signature_verified = true;
        let v2 = DashboardView::build(i2);
        let stamp2 = v2.rows.iter().find(|r| r.label == "stamp").unwrap();
        assert!(stamp2.value.contains("signature verified"), "{}", stamp2.value);
        assert!(!stamp2.value.contains("unverified"), "{}", stamp2.value);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_sources_render_unknown_never_zero() {
        let v = DashboardView::build(DashboardInputs {
            manifest: None,
            manifest_error: Some(&ManifestError::Missing),
            counters: None,
            counters_error: Some(&CountersError::Missing),
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: None,
            canary: None,
            log_chain: None,
            rollback: None,
        });
        let text = v.render_text();
        assert!(text.contains("stamp: no definitions"), "{text}");
        assert!(text.contains("run_unchecked: unknown"), "{text}");
        assert!(text.contains("hold_stuck_current: unknown"), "{text}");
        assert!(text.contains("alert: unknown"), "{text}");
        assert!(text.contains("counters hash chain: not verified"), "{text}");
        assert!(text.contains("health: health unknown"), "{text}");
        assert!(text.contains("last seen hour: unknown"), "{text}");
        assert!(!v.has_alert());
    }

    #[test]
    fn corrupt_manifest_renders_stamp_unknown() {
        let v = DashboardView::build(DashboardInputs {
            manifest: None,
            manifest_error: Some(&ManifestError::Corrupt("bad json".into())),
            counters: None,
            counters_error: None,
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: None,
            canary: None,
            log_chain: None,
            rollback: None,
        });
        let stamp = v.rows.iter().find(|r| r.label == "stamp").unwrap();
        assert_eq!(stamp.value, "stamp unknown (manifest corrupt)");
    }

    #[test]
    fn hold_stuck_alert_surface() {
        // Stuck files -> explicit ALERT row + has_alert.
        let c = sample_counters(2, 3, 5);
        let v = DashboardView::build(inputs(None, Some(&c)));
        let alert = v.rows.iter().find(|r| r.section == "hold-stuck").unwrap();
        assert!(alert.value.starts_with("ALERT: 3 file(s) held"), "{}", alert.value);
        assert!(alert.value.contains("awaiting janitor release"), "{}", alert.value);
        assert!(v.has_alert());
        // No stuck files -> calm row, no alert.
        let c2 = sample_counters(2, 0, 5);
        let v2 = DashboardView::build(inputs(None, Some(&c2)));
        let alert2 = v2.rows.iter().find(|r| r.section == "hold-stuck").unwrap();
        assert!(alert2.value.starts_with("no files stuck"), "{}", alert2.value);
        assert!(!v2.has_alert());
    }

    #[test]
    fn broken_chain_makes_numbers_unknown_and_alerts() {
        let err = CountersError::ChainBroken {
            stored: "00".into(),
            computed: "ff".into(),
        };
        let v = DashboardView::build(DashboardInputs {
            manifest: None,
            manifest_error: None,
            counters: None,
            counters_error: Some(&err),
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: None,
            canary: None,
            log_chain: None,
            rollback: None,
        });
        let chain = v.rows.iter().find(|r| r.label == "counters hash chain").unwrap();
        assert_eq!(chain.value, "broken");
        assert!(v.rows.iter().any(|r| r.label == "run_unchecked" && r.value == "unknown (counters hash chain broken)"));
        assert!(v.has_alert());
    }

    #[test]
    fn intact_chain_and_fixed_health_line() {
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let c = sample_counters(1, 0, 0);
        let v = DashboardView::build(inputs(Some(&m), Some(&c)));
        let chain = v.rows.iter().find(|r| r.label == "counters hash chain").unwrap();
        assert_eq!(chain.value, "intact");
        let ace = v
            .rows
            .iter()
            .find(|r| r.label == "game-account ACE binding")
            .unwrap();
        assert!(ace.value.contains("unverified"), "{}", ace.value);
        assert!(ace.value.contains("§18.7"), "{}", ace.value);
        let wm = v.rows.iter().find(|r| r.label == "last seen hour").unwrap();
        assert!(wm.value.contains("1795953600"), "{}", wm.value);
    }

    #[test]
    fn banned_word_safe_never_appears() {
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let c = sample_counters(1, 2, 3);
        let v = DashboardView::build(inputs(Some(&m), Some(&c)));
        let text = v.render_text().to_lowercase();
        assert!(!text.contains("safe"), "{text}");
        // Also on the all-unknown view.
        let v2 = DashboardView::build(DashboardInputs {
            manifest: None,
            manifest_error: Some(&ManifestError::Missing),
            counters: None,
            counters_error: Some(&CountersError::Missing),
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: None,
            canary: None,
            log_chain: None,
            rollback: None,
        });
        assert!(!v2.render_text().to_lowercase().contains("safe"));
    }

    // --- Council 55 conditions (closed in cycle 113) ---

    #[test]
    fn chain_broken_error_overrides_supplied_counters() {
        // Condition 1: even when the caller passes BOTH a counters value
        // AND a ChainBroken error, the numbers must not render — the
        // guarantee lives in `build()`, never in caller discipline.
        let c = sample_counters(7, 2, 3);
        let err = CountersError::ChainBroken {
            stored: "00".into(),
            computed: "ff".into(),
        };
        let v = DashboardView::build(DashboardInputs {
            manifest: None,
            manifest_error: None,
            counters: Some(&c),
            counters_error: Some(&err),
            now: NOW,
            rolled_back: Some(false),
            signature_verified: false,
            watermark_last_seen: None,
            canary: None,
            log_chain: None,
            rollback: None,
        });
        let chain = v.rows.iter().find(|r| r.label == "counters hash chain").unwrap();
        assert_eq!(chain.value, "broken");
        assert!(v.rows.iter().any(|r| r.label == "run_unchecked" && r.value == "unknown (counters hash chain broken)"));
        assert!(v.rows.iter().any(|r| r.label == "hold_stuck_current" && r.value == "unknown (counters hash chain broken)"));
        assert!(v.has_alert());
    }

    #[test]
    fn chain_row_named_for_what_was_verified() {
        // Condition 2: the row says "counters hash chain" — it never
        // promises the event-log chain, which §13(a) also asks for.
        let c = sample_counters(1, 0, 0);
        let v = DashboardView::build(inputs(None, Some(&c)));
        assert!(v.rows.iter().any(|r| r.label == "counters hash chain"));
        assert!(!v.rows.iter().any(|r| r.label == "hash chain"));
    }

    #[test]
    fn canary_row_present_as_not_tested() {
        // Condition 3 (spec §7 / §12.4): the canary row exists from now
        // on, at "not tested" until the probe itself is built.
        let c = sample_counters(1, 0, 0);
        let v = DashboardView::build(inputs(None, Some(&c)));
        let row = v.rows.iter().find(|r| r.label == "canary probe").unwrap();
        assert_eq!(row.value, "not tested");
        let mut i2 = inputs(None, Some(&c));
        i2.canary = Some(CanaryStatus::Healthy);
        let v2 = DashboardView::build(i2);
        let row2 = v2.rows.iter().find(|r| r.label == "canary probe").unwrap();
        assert_eq!(row2.value, "healthy");
        let mut i3 = inputs(None, Some(&c));
        i3.canary = Some(CanaryStatus::Broken);
        let v3 = DashboardView::build(i3);
        let row3 = v3.rows.iter().find(|r| r.label == "canary probe").unwrap();
        assert_eq!(row3.value, "broken");
    }

    // --- Cycle 114: counters age row, log-chain row, rollback preview,
    // structured has_alert ---

    #[test]
    fn counters_age_row_from_updated_at() {
        // updated_at is 2026-11-29T12:00:00Z == NOW: age 0s.
        let c = sample_counters(1, 0, 0);
        let v = DashboardView::build(inputs(None, Some(&c)));
        let row = v.rows.iter().find(|r| r.label == "counters age").unwrap();
        assert_eq!(row.value, "0s");
        // 6h older counters: "6h 0m".
        let mut c2 = sample_counters(1, 0, 0);
        c2.updated_at = "2026-11-29T06:00:00Z".into();
        let v2 = DashboardView::build(inputs(None, Some(&c2)));
        let row2 = v2.rows.iter().find(|r| r.label == "counters age").unwrap();
        assert_eq!(row2.value, "6h 0m");
        // Unparseable updated_at: "unknown", never a silent age.
        let mut c3 = sample_counters(1, 0, 0);
        c3.updated_at = "not-a-date".into();
        let v3 = DashboardView::build(inputs(None, Some(&c3)));
        let row3 = v3.rows.iter().find(|r| r.label == "counters age").unwrap();
        assert_eq!(row3.value, "unknown (updated_at unparseable)");
        // No counters at all: "unknown".
        let v4 = DashboardView::build(inputs(None, None));
        let row4 = v4.rows.iter().find(|r| r.label == "counters age").unwrap();
        assert_eq!(row4.value, "unknown");
    }

    #[test]
    fn log_chain_row_and_structured_alert() {
        let c = sample_counters(1, 0, 0);
        // Not verified by default.
        let v = DashboardView::build(inputs(None, Some(&c)));
        let row = v.rows.iter().find(|r| r.label == "event log hash chain").unwrap();
        assert_eq!(row.value, "not verified");
        assert!(!v.has_alert());
        // Intact log chain: calm.
        let mut i2 = inputs(None, Some(&c));
        i2.log_chain = Some(LogChainStatus::Intact);
        let v2 = DashboardView::build(i2);
        let row2 = v2.rows.iter().find(|r| r.label == "event log hash chain").unwrap();
        assert_eq!(row2.value, "intact");
        assert!(!v2.has_alert());
        // Broken log chain: alert — from the structured flag, and the
        // counters rows stay intact (the two chains are independent).
        let mut i3 = inputs(None, Some(&c));
        i3.log_chain = Some(LogChainStatus::Broken);
        let v3 = DashboardView::build(i3);
        let row3 = v3.rows.iter().find(|r| r.label == "event log hash chain").unwrap();
        assert_eq!(row3.value, "broken");
        assert!(v3.has_alert());
        assert!(v3.alert_chain_broken);
        assert!(!v3.alert_hold_stuck);
        let chain = v3.rows.iter().find(|r| r.label == "counters hash chain").unwrap();
        assert_eq!(chain.value, "intact");
    }

    #[test]
    fn has_alert_is_structured_not_text_matched() {
        // A canary-Broken health row must NOT raise has_alert (the
        // canary is a health signal, not one of the two alert conditions:
        // hold-stuck or a broken chain). This pins the structured
        // definition against text-matching drift.
        let c = sample_counters(1, 0, 0);
        let mut i = inputs(None, Some(&c));
        i.canary = Some(CanaryStatus::Broken);
        let v = DashboardView::build(i);
        assert!(!v.has_alert());
        assert!(!v.alert_hold_stuck && !v.alert_chain_broken);
        // And a hold-stuck alert fires from the flag even though the
        // wording is what it is.
        let c2 = sample_counters(1, 2, 3);
        let v2 = DashboardView::build(inputs(None, Some(&c2)));
        assert!(v2.has_alert());
        assert!(v2.alert_hold_stuck);
        assert!(!v2.alert_chain_broken);
    }

    #[test]
    fn rollback_preview_rows() {
        use crate::rollback::{HeldFile, RollbackPreview, RollbackPreviewInputs, TargetSignature};
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let target = crate::manifest::Manifest {
            schema: 1,
            version: "2026-11-28.1".into(),
            fetched_at: "2026-11-28T06:00:00Z".into(),
            signed_at: "2026-11-28T06:05:00Z".into(),
            package_hash: "bb".repeat(32),
            seed_date: "2026-11-28".into(),
            signature: "sig".into(),
        };
        let files = vec![
            HeldFile { path: "a.exe".into(), sha256: "aa".into(), known_bad_now: true },
            HeldFile { path: "b.exe".into(), sha256: "bb".into(), known_bad_now: false },
        ];
        let p = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&target),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["bb"],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        });
        let mut i = inputs(Some(&m), None);
        i.rollback = Some(&p);
        let v = DashboardView::build(i);
        let get = |label: &str| {
            v.rows.iter().find(|r| r.label == label).unwrap().value.clone()
        };
        assert_eq!(get("target"), "2026-11-28.1");
        assert_eq!(get("target age"), "1d 6h");
        assert_eq!(get("files to re-scan"), "2");
        assert_eq!(get("verdicts that would change"), "2");
        assert_eq!(get("verdicts changing in"), "a.exe; b.exe");
        assert_eq!(get("re-scan scope"), "held only (2 held)");
        assert_eq!(get("target predecessor"), "previous package");
        // 30h old target: stale warning, in the §12.2 wording — and the
        // unknown signature warning joins it instead of hiding it.
        assert!(get("warning").contains("stale"), "{}", get("warning"));
        assert!(get("warning").contains("does not un-hold held files"), "{}", get("warning"));
        assert!(get("warning").contains("signature not verified"), "{}", get("warning"));
        assert_eq!(get("target signature"), "unknown");
        // The receipt row carries the short fingerprint.
        assert_eq!(get("confirmation receipt").len(), 12);
        // No preview supplied: "not previewed", never a silent absence.
        let v2 = DashboardView::build(inputs(Some(&m), None));
        assert_eq!(get2(&v2, "target"), "not previewed");
        assert_eq!(get2(&v2, "files to re-scan"), "not previewed");
        // Preview unavailable (no target): counts "unknown".
        let p3 = RollbackPreview::build(RollbackPreviewInputs {
            target: None,
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &[],
            is_previous: true,
            target_signature: TargetSignature::Unknown,
            now: NOW,
        });
        let mut i3 = inputs(Some(&m), None);
        i3.rollback = Some(&p3);
        let v3 = DashboardView::build(i3);
        assert_eq!(get2(&v3, "files to re-scan"), "unknown (no target manifest)");
        assert_eq!(get2(&v3, "verdicts that would change"), "unknown (no target manifest)");
        assert_eq!(get2(&v3, "target signature"), "unknown (no target manifest)");
    }

    #[test]
    fn rollback_paths_capped_at_ten_and_warnings_join() {
        // Council 56 conditions 3 + 5: 12 changing paths show the first
        // 10 + "and 2 more"; a current AND stale target shows both
        // warnings together, never one hiding the other.
        use crate::rollback::{HeldFile, RollbackPreview, RollbackPreviewInputs, TargetSignature};
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let target = crate::manifest::Manifest {
            schema: 1,
            version: "2026-11-29.1".into(),
            fetched_at: "2026-11-28T06:00:00Z".into(),
            signed_at: "2026-11-28T06:05:00Z".into(),
            package_hash: "cc".repeat(32),
            seed_date: "2026-11-28".into(),
            signature: "sig".into(),
        };
        let files: Vec<HeldFile> = (0..12)
            .map(|n| HeldFile {
                path: format!("f{n}.exe"),
                sha256: format!("h{n:02}"),
                known_bad_now: false,
            })
            .collect();
        let bad_owned: Vec<String> = (0..12).map(|n| format!("h{n:02}")).collect();
        let bad: Vec<&str> = bad_owned.iter().map(|s| s.as_str()).collect();
        let p = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&target),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &bad,
            is_previous: true,
            target_signature: TargetSignature::Verified,
            now: NOW,
        });
        let mut i = inputs(Some(&m), None);
        i.rollback = Some(&p);
        let v = DashboardView::build(i);
        let get = |label: &str| {
            v.rows.iter().find(|r| r.label == label).unwrap().value.clone()
        };
        assert_eq!(get("verdicts that would change"), "12");
        let paths = get("verdicts changing in");
        assert!(paths.starts_with("f0.exe; f1.exe"), "{paths}");
        assert!(paths.ends_with("and 2 more"), "{paths}");
        // Current (version + hash match) AND stale (30h): both warnings.
        let warning = get("warning");
        assert!(warning.contains("nothing would change"), "{warning}");
        assert!(warning.contains("stale"), "{warning}");
        // Verified signature: no signature warning.
        assert!(!warning.contains("signature"), "{warning}");
    }

    #[test]
    fn building_the_view_changes_nothing() {
        // Sealed chair condition: the display is read-only in fact —
        // building a view from a preview + counters leaves the inputs
        // byte-identical (no counter moved, no event recorded).
        use crate::rollback::{HeldFile, RollbackPreview, RollbackPreviewInputs, TargetSignature};
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let target = crate::manifest::Manifest {
            schema: 1,
            version: "2026-11-28.1".into(),
            fetched_at: "2026-11-29T06:00:00Z".into(),
            signed_at: "2026-11-29T06:05:00Z".into(),
            package_hash: "bb".repeat(32),
            seed_date: "2026-11-28".into(),
            signature: "sig".into(),
        };
        let files = vec![HeldFile { path: "a.exe".into(), sha256: "aa".into(), known_bad_now: false }];
        let p = RollbackPreview::build(RollbackPreviewInputs {
            target: Some(&target),
            current_version: Some("2026-11-29.1"),
            current_package_hash: Some(CUR_HASH),
            held_files: &files,
            isolated_files: &[],
            target_known_bad: &["aa"],
            is_previous: true,
            target_signature: TargetSignature::Verified,
            now: NOW,
        });
        let c = sample_counters(1, 0, 0);
        let c_before = c.clone();
        let mut i = inputs(Some(&m), Some(&c));
        i.rollback = Some(&p);
        let v = DashboardView::build(i);
        assert_eq!(c, c_before);
        assert_eq!(p.changed_paths, vec!["a.exe".to_string()]);
        assert!(v.rows.iter().any(|r| r.label == "verdicts changing in" && r.value == "a.exe"));
    }

    // --- Council 57: reason for "unknown" (idea (a)) + critical
    // unknown (idea (c)) ---

    #[test]
    fn unknown_rows_carry_their_reason() {
        let m_err = ManifestError::Missing;
        let c_err = CountersError::Missing;
        let mut i = inputs(None, None);
        i.manifest_error = Some(&m_err);
        i.counters_error = Some(&c_err);
        i.watermark_last_seen = None;
        let v = DashboardView::build(i);
        assert_eq!(get2(&v, "stamp"), "no definitions");
        assert_eq!(get2(&v, "coverage"), "unknown (manifest file missing)");
        assert_eq!(get2(&v, "run_unchecked"), "unknown (counters file missing)");
        assert_eq!(get2(&v, "hold_stuck_current"), "unknown (counters file missing)");
        assert_eq!(get2(&v, "health"), "health unknown (manifest file missing)");
        assert_eq!(get2(&v, "last seen hour"), "unknown (no watermark recorded)");
        // The stamp says the rollback status is unknown by default
        // (council 57 condition 2) — tested here through the view.
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let mut i2 = inputs(Some(&m), None);
        i2.rolled_back = None;
        let v2 = DashboardView::build(i2);
        assert!(get2(&v2, "stamp").contains("rollback status unknown"));
    }

    #[test]
    fn has_critical_unknown_sections() {
        // Clean state: no critical unknown (canary "not tested" and
        // rollback "not previewed" are expected absences, never critical).
        let m = sample_manifest("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let c = sample_counters(1, 0, 0);
        let v = DashboardView::build(inputs(Some(&m), Some(&c)));
        assert!(!v.has_critical_unknown());
        // Missing files: the definitions and counters sections are
        // unknown — critical.
        let m_err = ManifestError::Missing;
        let c_err = CountersError::Missing;
        let mut i = inputs(None, None);
        i.manifest_error = Some(&m_err);
        i.counters_error = Some(&c_err);
        assert!(DashboardView::build(i).has_critical_unknown());
    }

    fn get2(v: &DashboardView, label: &str) -> String {
        v.rows.iter().find(|r| r.label == label).unwrap().value.clone()
    }
}
