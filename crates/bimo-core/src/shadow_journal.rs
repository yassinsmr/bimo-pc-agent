//! Bounded initiative shadow journal + plain daily summary
//! (council 295 + 297 survivors, merged cycle 444).
//!
//! The shadow journal is measurement only: it never presents,
//! executes, wakes, or permits anything. Two files maximum
//! (active + one rotated generation), each capped, so shadow
//! accounting can never grow without bound on Yassin's disk.
//! Append failures are named errors, never silent: the caller
//! must not persist settled watermarks for receipts whose journal
//! append failed, so a restart re-emits them (duplicate-detectable
//! by (task, scheduled_for)) instead of silently losing them.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;

/// Per-generation cap. Active + rotated together stay <= 2x this.
pub const SHADOW_JOURNAL_CAP_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendReport {
    pub rotated: bool,
    pub active_bytes_after: u64,
}

/// Settled-persist guard (council 298 condition 1): once any
/// journal append fails in this process, settled watermarks must
/// never persist again until restart — the in-memory snapshot
/// already contains the unjournaled receipts, so a later
/// successful tick persisting it would lose them silently.
/// Restart re-emits everything since the failure; duplicates are
/// detectable by (task, scheduled_for).
#[derive(Debug, Default)]
pub struct SettledGuard {
    journal_failed: bool,
}
impl SettledGuard {
    pub fn record_append(&mut self, ok: bool) {
        if !ok {
            self.journal_failed = true;
        }
    }
    pub fn may_persist_settled(&self) -> bool {
        !self.journal_failed
    }
}

/// Append a batch of any size by chunking whole lines under the
/// cap (council 298: an oversized post-sleep batch must make
/// progress, never wedge). A single line over the cap is a named
/// refusal; chunks already appended stay appended (duplicates on
/// restart are detectable, loss is not silent).
pub fn append_bounded_chunked(
    dir: &Path,
    file: &str,
    batch: &str,
    cap: u64,
) -> Result<AppendReport, &'static str> {
    if batch.is_empty() || !batch.ends_with('\n') {
        return Err("shadow_journal_batch_malformed");
    }
    let mut chunk = String::new();
    let mut last = AppendReport { rotated: false, active_bytes_after: 0 };
    for line in batch.split_inclusive('\n') {
        if line.len() as u64 > cap {
            return Err("shadow_journal_line_too_large");
        }
        let chunk_limit = if cap >= 384 { cap - 192 } else { cap };
        if !chunk.is_empty() && (chunk.len() + line.len()) as u64 > chunk_limit {
            last = append_bounded(dir, file, &chunk, cap)?;
            chunk.clear();
        }
        chunk.push_str(line);
    }
    if !chunk.is_empty() {
        last = append_bounded(dir, file, &chunk, cap)?;
    }
    Ok(last)
}

/// Append one batch (complete newline-terminated lines) under a
/// hard cap, rotating active -> `<file>.1` first when needed.
/// Fail-closed: an oversized batch, a failed rotation, or a
/// failed append writes nothing new and returns a named error.
pub fn append_bounded(
    dir: &Path,
    file: &str,
    batch: &str,
    cap: u64,
) -> Result<AppendReport, &'static str> {
    if batch.is_empty() || !batch.ends_with('\n') {
        return Err("shadow_journal_batch_malformed");
    }
    // Cap includes the tombstone (council 326): for real caps a
    // batch must leave room for the ~110-byte tombstone line, so
    // tombstone+batch never exceeds the stated cap. Tiny test
    // caps keep the plain limit.
    let batch_limit = if cap >= 384 { cap - 192 } else { cap };
    if batch.len() as u64 > batch_limit {
        return Err("shadow_journal_batch_too_large");
    }
    let active = dir.join(file);
    let rotated_path = dir.join(format!("{file}.1"));
    reconcile_leftover_bak(dir, file, cap)?;
    let active_len = match std::fs::metadata(&active) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return Err("shadow_journal_active_not_file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => return Err("shadow_journal_active_unreadable"),
    };
    let mut rotated = false;
    let mut tombstone = String::new();
    if active_len > 0 && active_len + batch.len() as u64 > cap {
        // Never destroy the old rotated generation before the new
        // one lands (council 298): park it as .1.bak, restore on
        // failure, remove only after success.
        let bak = dir.join(format!("{file}.1.bak"));
        let parked = if rotated_path.exists() {
            std::fs::rename(&rotated_path, &bak)
                .map_err(|_| "shadow_journal_rotate_failed")?;
            true
        } else {
            false
        };
        if std::fs::rename(&active, &rotated_path).is_err() {
            if parked {
                let _ = std::fs::rename(&bak, &rotated_path);
            }
            return Err("shadow_journal_rotate_failed");
        }
        rotated = true;
        // Eviction tombstone (council 299 survivor I3): the parked
        // generation is about to be deleted forever, so its receipt
        // count is folded into a cumulative tombstone line that
        // becomes the first line of the new active generation
        // BEFORE the parked file is removed (removal happens only
        // after the tombstone+batch write below succeeds). The
        // summary can then always say how much history rotation
        // evicted, instead of the retained window silently
        // pretending to be the whole story.
        if parked {
            tombstone = eviction_tombstone_line(&bak, &rotated_path, cap);
        }
    }
    // Torn-tail isolation (council 298): a crash mid-append can
    // leave a newline-less partial line; appending onto it would
    // merge and eat the next receipt. Isolate it with a newline
    // so it counts corrupt and the new batch stays whole.
    let mut prefix = "";
    if !rotated && active_len > 0 {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&active)
            .map_err(|_| "shadow_journal_active_unreadable")?;
        f.seek(SeekFrom::End(-1))
            .map_err(|_| "shadow_journal_active_unreadable")?;
        let mut last = [0u8; 1];
        f.read_exact(&mut last)
            .map_err(|_| "shadow_journal_active_unreadable")?;
        if last[0] != b'\n' {
            prefix = "\n";
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active)
        .map_err(|_| "shadow_journal_append_failed")?;
    f.write_all(tombstone.as_bytes())
        .and_then(|()| f.write_all(prefix.as_bytes()))
        .and_then(|()| f.write_all(batch.as_bytes()))
        .and_then(|()| f.sync_all())
        .map_err(|_| "shadow_journal_append_failed")?;
    if rotated {
        // Tombstone is durable in the new active generation; only
        // now may the evicted generation actually be deleted.
        let _ = std::fs::remove_file(dir.join(format!("{file}.1.bak")));
    }
    let after = if rotated {
        tombstone.len() as u64 + batch.len() as u64
    } else {
        active_len + prefix.len() as u64 + batch.len() as u64
    };
    Ok(AppendReport { rotated, active_bytes_after: after })
}

/// Count parseable receipt lines in a bounded generation text.
fn count_receipt_lines(text: &str) -> u64 {
    text.lines()
        .filter(|l| {
            l.contains("\"initiative.receipt\"")
                && field_u64(l, "ts").is_some()
                && field_str(l, "task").is_some()
                && field_u64(l, "scheduled_for").is_some()
                && field_str(l, "decision").is_some()
        })
        .count() as u64
}

/// Highest cumulative evicted count already tombstoned in a text
/// (max, never sum: the same tombstone can appear in two
/// generations during rotation and must not double-count).
/// Strict tombstone shape (council 326): only a line that STARTS
/// with the tombstone event counts. A receipt body containing the
/// event string mid-line can never forge an eviction count.
fn is_tombstone_line(line: &str) -> bool {
    line.starts_with("{\"event\":\"initiative.journal_evicted\",")
}

fn tombstoned_evicted(text: &str) -> u64 {
    text.lines()
        .filter(|l| is_tombstone_line(l))
        .filter_map(|l| field_u64(l, "evicted_receipts_cumulative"))
        .max()
        .unwrap_or(0)
}

/// Crash-leftover reconciliation (council 326): a `.1.bak` still
/// present at append time means a crash hit between parking the
/// evicted generation and deleting it. If the active generation
/// already carries a tombstone covering the parked receipts
/// (crash after tombstone sync), delete the leftover. Otherwise
/// (crash before the tombstone write) fold the parked count into
/// a tombstone appended to active first, then delete. Either way
/// rotation never wedges on a stale .bak (Windows rename-over
/// would fail) and no eviction is double-counted or lost.
fn reconcile_leftover_bak(dir: &Path, file: &str, cap: u64) -> Result<(), &'static str> {
    let bak = dir.join(format!("{file}.1.bak"));
    if !bak.exists() {
        return Ok(());
    }
    // A non-file .bak is a blocked rotation, not a leftover:
    // named failure, active untouched.
    match std::fs::metadata(&bak) {
        Ok(m) if m.is_file() => {}
        _ => return Err("shadow_journal_rotate_failed"),
    }
    let read_bounded = |p: &Path| -> Option<String> {
        let m = std::fs::metadata(p).ok()?;
        if !m.is_file() || m.len() > cap {
            return None;
        }
        std::fs::read_to_string(p).ok()
    };
    let active_text = read_bounded(&dir.join(file)).unwrap_or_default();
    let rotated_text = read_bounded(&dir.join(format!("{file}.1"))).unwrap_or_default();
    let bak_text = read_bounded(&bak);
    let covered = match &bak_text {
        Some(text) => {
            tombstoned_evicted(&active_text)
                >= tombstoned_evicted(&rotated_text)
                    .max(tombstoned_evicted(text))
                    .saturating_add(count_receipt_lines(text))
                && tombstoned_evicted(&active_text) > 0
        }
        None => false,
    };
    if !covered {
        let line = eviction_tombstone_line(&bak, &dir.join(format!("{file}.1")), cap);
        // If active already tombstoned part of this, eviction line
        // above is computed from rotated+parked; take the max so
        // the appended tombstone never goes backwards.
        let line = {
            let want = tombstoned_evicted(&active_text)
                .max(tombstoned_evicted(&line));
            let unknown = line.contains("evicted_count_unknown")
                || active_text.lines().any(|l| {
                    is_tombstone_line(l) && l.contains("\"evicted_count_unknown\":true")
                });
            if unknown {
                format!("{{\"event\":\"initiative.journal_evicted\",\"evicted_receipts_cumulative\":{want},\"evicted_count_unknown\":true,\"shadow_only\":true}}\n")
            } else {
                format!("{{\"event\":\"initiative.journal_evicted\",\"evicted_receipts_cumulative\":{want},\"shadow_only\":true}}\n")
            }
        };
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(file))
            .map_err(|_| "shadow_journal_append_failed")?;
        f.write_all(line.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|_| "shadow_journal_append_failed")?;
    }
    std::fs::remove_file(&bak).map_err(|_| "shadow_journal_rotate_failed")?;
    Ok(())
}

/// Build the cumulative eviction tombstone for the parked
/// generation about to be deleted. Previous cumulative is read
/// from the surviving rotated generation (which carried the last
/// tombstone as its first line) and from the parked one; the
/// parked generation's own receipts are added. An unreadable or
/// oversized parked generation is marked unknown, never guessed.
fn eviction_tombstone_line(bak: &Path, rotated_path: &Path, cap: u64) -> String {
    let read_bounded = |p: &Path| -> Option<String> {
        let m = std::fs::metadata(p).ok()?;
        if !m.is_file() || m.len() > cap {
            return None;
        }
        std::fs::read_to_string(p).ok()
    };
    let rotated_text = read_bounded(rotated_path);
    let prev = rotated_text
        .as_deref()
        .map(tombstoned_evicted)
        .unwrap_or(0);
    // Unknown is sticky: once any evicted generation could not be
    // counted, the cumulative is a floor forever, and every later
    // tombstone must keep saying so.
    let prev_unknown = rotated_text
        .as_deref()
        .map(|t| t.lines().any(|l| is_tombstone_line(l) && l.contains("\"evicted_count_unknown\":true")))
        .unwrap_or(false);
    match read_bounded(bak) {
        Some(text) => {
            let cumulative = prev
                .max(tombstoned_evicted(&text))
                .saturating_add(count_receipt_lines(&text));
            let unknown = prev_unknown || text.lines().any(|l| is_tombstone_line(l) && l.contains("\"evicted_count_unknown\":true"));
            if unknown {
                format!(
                    "{{\"event\":\"initiative.journal_evicted\",\"evicted_receipts_cumulative\":{cumulative},\"evicted_count_unknown\":true,\"shadow_only\":true}}\n"
                )
            } else {
                format!(
                    "{{\"event\":\"initiative.journal_evicted\",\"evicted_receipts_cumulative\":{cumulative},\"shadow_only\":true}}\n"
                )
            }
        }
        None => format!(
            "{{\"event\":\"initiative.journal_evicted\",\"evicted_receipts_cumulative\":{prev},\"evicted_count_unknown\":true,\"shadow_only\":true}}\n"
        ),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShadowDaySummary {
    pub receipts: u64,
    pub would_surface: u64,
    pub would_ask: u64,
    pub suppressed: u64,
    pub skip_reported: u64,
    pub unknown_decision: u64,
    pub folded_total: u64,
    pub attention_debt_max: u64,
    /// Same (task, scheduled_for) seen again: crash-between-journal
    /// -and-settled duplicates, counted, never hidden.
    pub duplicates: u64,
    /// Lines that claim to be receipts but do not parse whole
    /// (e.g. a partial append cut by a crash). Counted, never
    /// silently dropped, never counted as receipts.
    pub corrupt_lines: u64,
    /// Cumulative receipts rotation has evicted beyond the
    /// retained window (council 299 I3 tombstone). The retained
    /// window is never presented as the whole history.
    pub evicted_receipts_cumulative: u64,
    /// An evicted generation could not be counted (unreadable /
    /// oversized): the cumulative is a floor, not exact.
    pub evicted_count_unknown: bool,
}

fn field_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn field_u64(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat)? + pat.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Summarize receipt lines whose ts falls in [day_start, day_end).
/// Non-receipt lines are ignored; receipt-shaped lines missing a
/// required field are corrupt, by count.
pub fn summarize_day<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    day_start: u64,
    day_end: u64,
) -> ShadowDaySummary {
    let mut s = ShadowDaySummary::default();
    let mut seen: HashSet<(String, u64)> = HashSet::new();
    let mut by_decision: HashMap<&str, u64> = HashMap::new();
    for text in texts {
        for line in text.lines() {
            if is_tombstone_line(line) {
                if let Some(c) = field_u64(line, "evicted_receipts_cumulative") {
                    s.evicted_receipts_cumulative =
                        s.evicted_receipts_cumulative.max(c);
                }
                if line.contains("\"evicted_count_unknown\":true") {
                    s.evicted_count_unknown = true;
                }
                continue;
            }
            if !line.contains("\"initiative.receipt\"") {
                continue;
            }
            let parsed = (
                field_u64(line, "ts"),
                field_str(line, "task"),
                field_u64(line, "scheduled_for"),
                field_str(line, "decision"),
            );
            let (ts, task, scheduled_for, decision) = match parsed {
                (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
                _ => {
                    s.corrupt_lines += 1;
                    continue;
                }
            };
            if ts < day_start || ts >= day_end {
                continue;
            }
            // Headline counts are unique-key counts (council 298):
            // a crash re-emission must not inflate the rates.
            if !seen.insert((task.to_string(), scheduled_for)) {
                s.duplicates += 1;
                continue;
            }
            s.receipts += 1;
            *by_decision.entry(decision).or_insert(0) += 1;
            s.folded_total += field_u64(line, "folded").unwrap_or(0);
            s.attention_debt_max = s
                .attention_debt_max
                .max(field_u64(line, "attention_debt").unwrap_or(0));
        }
    }
    s.would_surface = by_decision.get("would_surface").copied().unwrap_or(0);
    s.would_ask = by_decision.get("would_ask").copied().unwrap_or(0);
    s.suppressed = by_decision.get("suppressed_low_worth").copied().unwrap_or(0)
        + by_decision.get("suppressed_cooldown").copied().unwrap_or(0);
    s.skip_reported = by_decision.get("skipped_misfire").copied().unwrap_or(0);
    s.unknown_decision = by_decision
        .iter()
        .filter(|(k, _)| {
            !matches!(**k, "would_surface" | "would_ask" | "suppressed_low_worth" | "suppressed_cooldown" | "skipped_misfire")
        })
        .map(|(_, v)| *v)
        .sum();
    s
}

/// One plain-language line for the night audio. Shadow only: it
/// says what would have happened, never that anything ran.
/// Corruption/duplicates appear only when real (never a lying 0
/// claim about the whole journal — only this day window).
fn civil_date(day_start: u64) -> String {
    // Days-from-epoch to Y-M-D (Howard Hinnant algorithm), std-only.
    let z = (day_start / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn render_plain_arabic(s: &ShadowDaySummary, day_start: u64) -> String {
    let mut out = format!(
        "دفتر الظل نهار {} (النافذة المحفوظة فقط، ماشي بالضرورة النهار كامل): {} إيصال فريد، كان غادي يبان {}، كان غادي يسول {}، تسكت {}، تفوت وتسجل {}، مجموع المطوي {}، أعلى دين انتباه {}. حتى حاجة ما تنفذات، غير قياس ظلي.",
        civil_date(day_start),
        s.receipts, s.would_surface, s.would_ask, s.suppressed,
        s.skip_reported, s.folded_total, s.attention_debt_max
    );
    if s.duplicates > 0 {
        out += &format!(" تكرارات مكشوفة بعد انهيار: {}.", s.duplicates);
    }
    if s.corrupt_lines > 0 {
        out += &format!(" سطور ناقصة بلا تاريخ في النافذة المحفوظة ما تحسباتش إيصالات: {}.", s.corrupt_lines);
    }
    if s.evicted_receipts_cumulative > 0 || s.evicted_count_unknown {
        out += &format!(
            " إيصالات قديمة حذفها التدوير من النافذة المحفوظة (مجموع تراكمي{}): {}.",
            if s.evicted_count_unknown { "، على الأقل" } else { "" },
            s.evicted_receipts_cumulative
        );
    }
    if s.unknown_decision > 0 {
        out += &format!(" قرارات مجهولة الاسم: {}.", s.unknown_decision);
    }
    out.push('\n');
    out
}

/// Machine-readable journal health, derived at refresh time.
/// Consumer policy (council 357): Fresh means only "sidecar
/// consistent with the journal bytes it was derived from" —
/// accidental-integrity triage, NEVER authenticity, guardian, or
/// execution evidence. Unknown blocks nothing and permits
/// nothing; it is logged as its own state and recovery is the
/// next refresh re-deriving the sidecar, never trusting a
/// regenerated one retroactively.
/// (council 299 survivor I5). Derived, never authoritative: a
/// stale, missing, or corrupt sidecar reads as Unknown, and
/// writing it must never block journaling or the summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalHealth {
    Fresh { generated_at: u64, receipts: u64, duplicates: u64, corrupt_lines: u64, evicted_receipts_cumulative: u64 },
    Unknown,
}

/// Journal identity binding (council 327 survivor I16): FNV-1a
/// over both generations' bytes (presence-marked, rotated first)
/// plus the summary counters, so a sidecar only reads Fresh for
/// the exact journal state it was derived from. A swapped,
/// truncated, appended-after, or counter-forged state mismatches
/// and reads Unknown — never fresh. Not a MAC: it binds identity
/// against crash/staleness confusion, not against an attacker who
/// can rewrite both files (arrival authenticity owns that).
fn journal_identity(dir: &Path, journal_file: &str, counters: [u64; 4]) -> Option<(u64, u64)> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut total: u64 = 0;
    let mix = |hash: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *hash ^= b as u64;
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for name in [format!("{journal_file}.1"), journal_file.to_string()] {
        match std::fs::read(dir.join(&name)) {
            Ok(bytes) => {
                if bytes.len() as u64 > SHADOW_JOURNAL_CAP_BYTES {
                    return None;
                }
                mix(&mut hash, &[0xA5]);
                mix(&mut hash, &bytes);
                total += bytes.len() as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => mix(&mut hash, &[0x5A]),
            Err(_) => return None,
        }
    }
    for c in counters {
        mix(&mut hash, &c.to_le_bytes());
    }
    Some((hash, total))
}

pub fn read_journal_health(
    dir: &Path,
    journal_file: &str,
    now_secs: u64,
    max_age_secs: u64,
) -> JournalHealth {
    let Ok(text) = std::fs::read_to_string(dir.join("initiative-shadow-health.json")) else {
        return JournalHealth::Unknown;
    };
    if text.len() > 4096 || !text.contains("\"bimo.shadow_journal_health.v2\"") {
        return JournalHealth::Unknown;
    }
    let (Some(generated_at), Some(receipts), Some(duplicates), Some(corrupt), Some(evicted)) = (
        field_u64(&text, "generated_at"),
        field_u64(&text, "receipts"),
        field_u64(&text, "duplicates"),
        field_u64(&text, "corrupt_lines"),
        field_u64(&text, "evicted_receipts_cumulative"),
    ) else {
        return JournalHealth::Unknown;
    };
    // Identity must match the journal as it stands now (I16):
    // missing identity (old v1 sidecar), swapped/truncated/
    // appended journal, or forged counters all read Unknown.
    let (Some(journal_id), Some(journal_bytes)) = (
        field_str(&text, "journal_id").and_then(|s| u64::from_str_radix(s, 16).ok()),
        field_u64(&text, "journal_bytes"),
    ) else {
        return JournalHealth::Unknown;
    };
    match journal_identity(dir, journal_file, [receipts, duplicates, corrupt, evicted]) {
        Some((id, bytes)) if id == journal_id && bytes == journal_bytes => {}
        _ => return JournalHealth::Unknown,
    }
    // Stale or future-dated sidecar = unknown, never trusted.
    if generated_at > now_secs || now_secs - generated_at > max_age_secs {
        return JournalHealth::Unknown;
    }
    JournalHealth::Fresh {
        generated_at,
        receipts,
        duplicates,
        corrupt_lines: corrupt,
        evicted_receipts_cumulative: evicted,
    }
}

fn write_health_sidecar(dir: &Path, journal_file: &str, s: &ShadowDaySummary, now_secs: u64) {
    // Best-effort by design (I5): failure here never fails the
    // refresh and never touches the journal append path. Identity
    // (I16) is computed from the journal as it stands; if it
    // cannot be read bounded, no sidecar is written at all, so a
    // stale one can never pair with an unreadable journal.
    let Some((journal_id, journal_bytes)) = journal_identity(
        dir,
        journal_file,
        [s.receipts, s.duplicates, s.corrupt_lines, s.evicted_receipts_cumulative],
    ) else {
        return;
    };
    let body = format!(
        "{{\"schema\":\"bimo.shadow_journal_health.v2\",\"generated_at\":{now_secs},\"receipts\":{},\"duplicates\":{},\"corrupt_lines\":{},\"evicted_receipts_cumulative\":{},\"evicted_count_unknown\":{},\"journal_id\":\"{journal_id:016x}\",\"journal_bytes\":{journal_bytes},\"shadow_only\":true}}\n",
        s.receipts, s.duplicates, s.corrupt_lines,
        s.evicted_receipts_cumulative, s.evicted_count_unknown
    );
    let tmp = dir.join("initiative-shadow-health.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("initiative-shadow-health.json"));
    }
}

/// Refresh `initiative-shadow-summary.txt` atomically from the
/// active + rotated generations (each read bounded by the cap;
/// an oversized generation is a named error, never read whole).
pub fn refresh_daily_summary(
    dir: &Path,
    journal_file: &str,
    now_secs: u64,
    cap: u64,
) -> Result<ShadowDaySummary, &'static str> {
    let mut texts = Vec::new();
    for name in [format!("{journal_file}.1"), journal_file.to_string()] {
        let path = dir.join(&name);
        match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => {
                if m.len() > cap {
                    return Err("shadow_journal_generation_oversized");
                }
                texts.push(
                    std::fs::read_to_string(&path)
                        .map_err(|_| "shadow_journal_read_failed")?,
                );
            }
            Ok(_) => return Err("shadow_journal_active_not_file"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("shadow_journal_read_failed"),
        }
    }
    let day_start = now_secs - (now_secs % 86_400);
    let summary = summarize_day(texts.iter().map(|t| t.as_str()), day_start, day_start + 86_400);
    let tmp = dir.join("initiative-shadow-summary.tmp");
    std::fs::write(&tmp, render_plain_arabic(&summary, day_start))
        .and_then(|()| {
            std::fs::rename(&tmp, dir.join("initiative-shadow-summary.txt"))
        })
        .map_err(|_| "shadow_summary_write_failed")?;
    write_health_sidecar(dir, journal_file, &summary, now_secs);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bimo-shadow-journal-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn receipt(ts: u64, task: &str, sched: u64, decision: &str) -> String {
        format!(
            "{{\"ts\":{ts},\"event\":\"initiative.receipt\",\"task\":\"{task}\",\"scheduled_for\":{sched},\"decision\":\"{decision}\",\"folded\":2,\"attention_debt\":3,\"shadow_only\":true}}\n"
        )
    }

    // proves: initiative->supervisor (bounded shadow journal leg)
    #[test]
    fn shadow_journal_bounded_rotation_faults_and_daily_summary() {
        let dir = tmpdir("main");
        let cap = 400u64;
        // Fill past the cap repeatedly: total on disk stays bounded.
        for i in 0..30u64 {
            let batch = receipt(1_700_000_000 + i, "t1", 100 + i, "would_surface");
            append_bounded(&dir, "initiative-shadow.log.jsonl", &batch, cap).unwrap();
            let active = std::fs::metadata(dir.join("initiative-shadow.log.jsonl"))
                .unwrap()
                .len();
            let rotated = std::fs::metadata(dir.join("initiative-shadow.log.jsonl.1"))
                .map(|m| m.len())
                .unwrap_or(0);
            assert!(active <= cap && rotated <= cap, "unbounded: {active}+{rotated}");
        }
        // Oversized batch: named refusal, nothing written.
        let before = std::fs::read_to_string(dir.join("initiative-shadow.log.jsonl")).unwrap();
        let big = "x".repeat((cap + 1) as usize) + "\n";
        assert_eq!(
            append_bounded(&dir, "initiative-shadow.log.jsonl", &big, cap),
            Err("shadow_journal_batch_too_large")
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("initiative-shadow.log.jsonl")).unwrap(),
            before
        );
        // Malformed batch (no trailing newline = partial line) refused.
        assert_eq!(
            append_bounded(&dir, "initiative-shadow.log.jsonl", "half-line", cap),
            Err("shadow_journal_batch_malformed")
        );

        // Crash-point matrix on a fresh dir:
        // (1) crash before append: no journal, nothing settled.
        let dir2 = tmpdir("crash");
        assert!(!dir2.join("initiative-shadow.log.jsonl").exists());
        // (2) crash after rotate, before append: rotated generation
        // preserved whole, active absent, summary still reads it.
        append_bounded(&dir2, "initiative-shadow.log.jsonl",
                       &receipt(1_700_000_100, "a", 1, "would_ask"), 10_000).unwrap();
        std::fs::rename(dir2.join("initiative-shadow.log.jsonl"),
                        dir2.join("initiative-shadow.log.jsonl.1")).unwrap();
        let s = refresh_daily_summary(&dir2, "initiative-shadow.log.jsonl",
                                      1_700_000_100, 10_000).unwrap();
        assert_eq!((s.receipts, s.would_ask), (1, 1));
        // (3) partial append cut by crash + duplicate after restart:
        // corrupt counted, duplicate counted, neither hidden.
        let mut text = receipt(1_700_000_200, "a", 2, "would_surface");
        text += &receipt(1_700_000_300, "a", 2, "would_surface"); // duplicate key
        text += "{\"ts\":1700000400,\"event\":\"initiative.receipt\",\"task\":\"a\",\"sched";
        let s = summarize_day([text.as_str()], 1_699_920_000, 1_700_006_400);
        assert_eq!(s.receipts, 1); // unique-key headline (council 298)
        assert_eq!(s.duplicates, 1);
        assert_eq!(s.corrupt_lines, 1);
        assert_eq!(s.folded_total, 2);
        let plain = render_plain_arabic(&s, 1_699_920_000);
        assert!(plain.contains("حتى حاجة ما تنفذات"));
        assert!(plain.contains("تكرارات مكشوفة"));
        assert!(plain.contains("سطور ناقصة"));
        // (4) rotation target blocked (non-empty dir): named failure,
        // active untouched — caller must not persist settled.
        let dir3 = tmpdir("blocked");
        append_bounded(&dir3, "initiative-shadow.log.jsonl",
                       &receipt(1_700_000_100, "a", 1, "suppressed_cooldown"), 200).unwrap();
        std::fs::write(dir3.join("initiative-shadow.log.jsonl.1"), "old\n").unwrap();
        std::fs::create_dir_all(dir3.join("initiative-shadow.log.jsonl.1.bak")).unwrap();
        std::fs::write(dir3.join("initiative-shadow.log.jsonl.1.bak").join("x"), "y").unwrap();
        let before3 = std::fs::read_to_string(dir3.join("initiative-shadow.log.jsonl")).unwrap();
        assert_eq!(
            append_bounded(&dir3, "initiative-shadow.log.jsonl",
                           &receipt(1_700_000_200, "a", 2, "suppressed_cooldown"), 200),
            Err("shadow_journal_rotate_failed")
        );
        assert_eq!(
            std::fs::read_to_string(dir3.join("initiative-shadow.log.jsonl")).unwrap(),
            before3
        );
        // Unknown decision names surface, never soften into a known one.
        let weird = receipt(1_700_000_200, "a", 9, "permitted_now");
        let s = summarize_day([weird.as_str()], 1_699_920_000, 1_700_006_400);
        assert_eq!(s.unknown_decision, 1);
        assert_eq!(s.would_surface, 0);
        // Council 298 regressions:
        // (a) torn tail: append after partial line keeps next receipt whole.
        let dir4 = tmpdir("torn");
        std::fs::write(dir4.join("initiative-shadow.log.jsonl"),
                       "{\"ts\":1700000100,\"event\":\"initiative.receipt\",\"task\":\"a\",\"sched").unwrap();
        append_bounded(&dir4, "initiative-shadow.log.jsonl",
                       &receipt(1_700_000_200, "a", 2, "would_surface"), 10_000).unwrap();
        let text4 = std::fs::read_to_string(dir4.join("initiative-shadow.log.jsonl")).unwrap();
        let s4 = summarize_day([text4.as_str()], 1_699_920_000, 1_700_006_400);
        assert_eq!((s4.receipts, s4.corrupt_lines), (1, 1));
        // (b) oversized batch chunks and makes progress under cap.
        let dir5 = tmpdir("chunk");
        let mut big_batch = String::new();
        for i in 0..20u64 {
            big_batch += &receipt(1_700_000_100 + i, "a", i, "would_ask");
        }
        append_bounded_chunked(&dir5, "initiative-shadow.log.jsonl", &big_batch, 400).unwrap();
        let a5 = std::fs::metadata(dir5.join("initiative-shadow.log.jsonl")).unwrap().len();
        let r5 = std::fs::metadata(dir5.join("initiative-shadow.log.jsonl.1")).map(|m| m.len()).unwrap_or(0);
        assert!(a5 <= 400 && r5 <= 400);
        // (c) settled guard: failure latches, later success never reopens.
        let mut guard = SettledGuard::default();
        assert!(guard.may_persist_settled());
        guard.record_append(false);
        guard.record_append(true);
        assert!(!guard.may_persist_settled());
        // (d) date stamp renders the real day.
        assert!(render_plain_arabic(&ShadowDaySummary::default(), 1_699_920_000)
            .contains("2023-11-14"));
    }

    // proves: initiative->supervisor (eviction tombstone + health sidecar leg)
    #[test]
    fn shadow_journal_eviction_tombstone_cumulative_and_health_sidecar() {
        let dir = tmpdir("tombstone");
        let cap = 400u64;
        // Drive several rotations: evicted receipts must accumulate
        // in the tombstone, and retained + evicted must account
        // for every receipt ever appended (no silent loss).
        let total = 30u64;
        for i in 0..total {
            append_bounded(&dir, "initiative-shadow.log.jsonl",
                           &receipt(1_700_000_000 + i, "t1", 100 + i, "would_surface"), cap).unwrap();
        }
        let active = std::fs::read_to_string(dir.join("initiative-shadow.log.jsonl")).unwrap();
        let rotated = std::fs::read_to_string(dir.join("initiative-shadow.log.jsonl.1")).unwrap();
        assert!(active.len() as u64 <= cap + 200, "tombstone must stay bounded");
        let s = summarize_day([rotated.as_str(), active.as_str()], 1_699_920_000, 1_700_086_400);
        assert!(s.evicted_receipts_cumulative > 0, "evictions must be tombstoned");
        assert_eq!(s.receipts + s.evicted_receipts_cumulative, total,
                   "retained + evicted must equal appended");
        assert!(!s.evicted_count_unknown);
        let plain = render_plain_arabic(&s, 1_699_920_000);
        assert!(plain.contains("حذفها التدوير"));
        // Health sidecar: derived at refresh, fresh reads back,
        // stale/missing/corrupt read Unknown, never blocks.
        let now = 1_700_000_100u64;
        refresh_daily_summary(&dir, "initiative-shadow.log.jsonl", now, 10_000).unwrap();
        match read_journal_health(&dir, "initiative-shadow.log.jsonl", now + 60, 3600) {
            JournalHealth::Fresh { evicted_receipts_cumulative, .. } => {
                assert_eq!(evicted_receipts_cumulative, s.evicted_receipts_cumulative);
            }
            other => panic!("expected fresh health, got {other:?}"),
        }
        assert_eq!(read_journal_health(&dir, "initiative-shadow.log.jsonl", now + 7200, 3600), JournalHealth::Unknown);
        assert_eq!(read_journal_health(&dir, "initiative-shadow.log.jsonl", now - 10, 3600), JournalHealth::Unknown);
        std::fs::write(dir.join("initiative-shadow-health.json"), "garbage").unwrap();
        assert_eq!(read_journal_health(&dir, "initiative-shadow.log.jsonl", now, 3600), JournalHealth::Unknown);
        // Health write blocked (path is a directory): refresh and
        // journaling still succeed — sidecar never blocks.
        std::fs::remove_file(dir.join("initiative-shadow-health.json")).unwrap();
        std::fs::create_dir_all(dir.join("initiative-shadow-health.json")).unwrap();
        refresh_daily_summary(&dir, "initiative-shadow.log.jsonl", now, 10_000).unwrap();
        append_bounded(&dir, "initiative-shadow.log.jsonl",
                       &receipt(now + 1, "t1", 999, "would_ask"), 10_000).unwrap();
        // Unknown-count tombstone: oversized parked generation is
        // marked unknown, cumulative stays a floor.
        let dir2 = tmpdir("tombstone-unknown");
        std::fs::write(dir2.join("initiative-shadow.log.jsonl.1"), "x".repeat(5000)).unwrap();
        append_bounded(&dir2, "initiative-shadow.log.jsonl",
                       &receipt(now, "a", 1, "would_ask"), 400).unwrap();
        for i in 2..8u64 {
            append_bounded(&dir2, "initiative-shadow.log.jsonl",
                           &receipt(now + i, "a", i, "would_ask"), 400).unwrap();
        }
        let a2 = std::fs::read_to_string(dir2.join("initiative-shadow.log.jsonl")).unwrap();
        let r2 = std::fs::read_to_string(dir2.join("initiative-shadow.log.jsonl.1")).unwrap();
        let s2 = summarize_day([r2.as_str(), a2.as_str()], 1_699_920_000, 1_700_086_400);
        assert!(s2.evicted_count_unknown);
        // Council 326: forged tombstone inside a receipt body is
        // ignored (strict line-start shape).
        let forged = format!(
            "{{\"ts\":1700000100,\"event\":\"initiative.receipt\",\"task\":\"x\",\"scheduled_for\":1,\"decision\":\"would_ask\",\"note\":\"{{\\\"event\\\":\\\"initiative.journal_evicted\\\",\\\"evicted_receipts_cumulative\\\":9999}}\"}}\n"
        );
        let sf = summarize_day([forged.as_str()], 1_699_920_000, 1_700_086_400);
        assert_eq!(sf.evicted_receipts_cumulative, 0);
        // Council 326: crash-leftover .bak, tombstone already
        // synced (covered) -> deleted, count unchanged, no wedge.
        let dir3 = tmpdir("bak-covered");
        for i in 0..12u64 {
            append_bounded(&dir3, "initiative-shadow.log.jsonl",
                           &receipt(1_700_000_000 + i, "t", i, "would_ask"), 400).unwrap();
        }
        // Simulate leftover: copy rotated generation to .bak.
        std::fs::copy(dir3.join("initiative-shadow.log.jsonl.1"),
                      dir3.join("initiative-shadow.log.jsonl.1.bak")).unwrap();
        append_bounded(&dir3, "initiative-shadow.log.jsonl",
                       &receipt(1_700_000_100, "t", 100, "would_ask"), 400).unwrap();
        assert!(!dir3.join("initiative-shadow.log.jsonl.1.bak").exists());
        // Crash before tombstone: .bak with receipts, no covering
        // tombstone -> folded in, then deleted.
        let dir4 = tmpdir("bak-uncovered");
        let mut parked = String::new();
        for i in 0..3u64 {
            parked += &receipt(1_700_000_000 + i, "t", i, "would_ask");
        }
        std::fs::write(dir4.join("initiative-shadow.log.jsonl.1.bak"), &parked).unwrap();
        append_bounded(&dir4, "initiative-shadow.log.jsonl",
                       &receipt(1_700_000_100, "t", 100, "would_ask"), 10_000).unwrap();
        assert!(!dir4.join("initiative-shadow.log.jsonl.1.bak").exists());
        let a4 = std::fs::read_to_string(dir4.join("initiative-shadow.log.jsonl")).unwrap();
        let s4 = summarize_day([a4.as_str()], 1_699_920_000, 1_700_086_400);
        assert_eq!(s4.evicted_receipts_cumulative, 3);
        assert_eq!(s4.receipts, 1);
        // Cap includes tombstone: active never exceeds cap in the
        // many-rotation run above (cap 400 >= 384 reserve path).
        assert!(active.len() as u64 <= cap, "active {} > cap {cap}", active.len());
    }

    // proves: initiative->supervisor (crash matrix + health identity leg, council 327)
    #[test]
    fn shadow_journal_crash_matrix_and_health_identity() {
        let now = 1_700_000_100u64;
        let f = "initiative-shadow.log.jsonl";
        // I16: fresh sidecar binds to exact journal state.
        let dir = tmpdir("identity");
        for i in 0..3u64 {
            append_bounded(&dir, f, &receipt(now + i, "t", i, "would_ask"), 10_000).unwrap();
        }
        refresh_daily_summary(&dir, f, now + 10, 10_000).unwrap();
        assert!(matches!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Fresh { .. }));
        let sidecar = std::fs::read_to_string(dir.join("initiative-shadow-health.json")).unwrap();
        let journal = std::fs::read_to_string(dir.join(f)).unwrap();
        // Appended after sidecar: stale identity -> Unknown.
        append_bounded(&dir, f, &receipt(now + 9, "t", 9, "would_ask"), 10_000).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        // Swapped journal, same byte length, different content.
        std::fs::write(dir.join(f), journal.replace("\"t\"", "\"u\"")).unwrap();
        assert_eq!(std::fs::metadata(dir.join(f)).unwrap().len(), journal.len() as u64);
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        // Truncated journal.
        std::fs::write(dir.join(f), &journal[..journal.len() / 2]).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        // Forged counters with the true journal restored.
        std::fs::write(dir.join(f), &journal).unwrap();
        std::fs::write(dir.join("initiative-shadow-health.json"),
                       sidecar.replace("\"receipts\":3", "\"receipts\":0")).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        // Torn sidecar write and old v1 schema: Unknown.
        std::fs::write(dir.join("initiative-shadow-health.json"), &sidecar[..40]).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        std::fs::write(dir.join("initiative-shadow-health.json"),
                       sidecar.replace("health.v2", "health.v1")).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        // Missing sidecar with non-empty journal: Unknown, and one
        // corrupt byte in the journal never reads fresh either.
        std::fs::remove_file(dir.join("initiative-shadow-health.json")).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);
        std::fs::write(dir.join("initiative-shadow-health.json"), &sidecar).unwrap();
        let mut bad = journal.clone().into_bytes();
        bad[10] ^= 1;
        std::fs::write(dir.join(f), bad).unwrap();
        assert_eq!(read_journal_health(&dir, f, now + 20, 3600), JournalHealth::Unknown);

        // I3 crash matrix, filesystem-state per named point:
        // (a) mid-line append then restart append: torn line counts
        // corrupt, next receipt whole, nothing double-counted.
        let d2 = tmpdir("crash-midline");
        let whole = receipt(now, "a", 1, "would_ask");
        std::fs::write(d2.join(f), &whole[..whole.len() / 2]).unwrap();
        append_bounded(&d2, f, &receipt(now + 1, "a", 2, "would_ask"), 10_000).unwrap();
        let s = refresh_daily_summary(&d2, f, now + 10, 10_000).unwrap();
        assert_eq!((s.receipts, s.corrupt_lines), (1, 1));
        // (b) crash after .bak park, before tombstone fold: parked
        // receipts fold into tombstone on next append, .bak gone.
        let d3 = tmpdir("crash-parked");
        std::fs::write(d3.join(format!("{f}.1.bak")), receipt(now, "a", 1, "would_ask")).unwrap();
        append_bounded(&d3, f, &receipt(now + 1, "a", 2, "would_ask"), 10_000).unwrap();
        assert!(!d3.join(format!("{f}.1.bak")).exists());
        let s = refresh_daily_summary(&d3, f, now + 10, 10_000).unwrap();
        assert_eq!((s.receipts, s.evicted_receipts_cumulative), (1, 1));
        // (c) non-file .bak: named failure, active untouched.
        let d4 = tmpdir("crash-bakdir");
        append_bounded(&d4, f, &receipt(now, "a", 1, "would_ask"), 10_000).unwrap();
        std::fs::create_dir_all(d4.join(format!("{f}.1.bak"))).unwrap();
        let before = std::fs::read_to_string(d4.join(f)).unwrap();
        assert_eq!(append_bounded(&d4, f, &receipt(now + 1, "a", 2, "would_ask"), 10_000),
                   Err("shadow_journal_rotate_failed"));
        assert_eq!(std::fs::read_to_string(d4.join(f)).unwrap(), before);
        // (d) evict mid-batch at the cap-192 chunk boundary:
        // retained + evicted accounts for every receipt, bounded.
        let d5 = tmpdir("crash-chunk");
        let mut batch = String::new();
        for i in 0..40u64 { batch += &receipt(now + i, "a", i, "would_ask"); }
        append_bounded_chunked(&d5, f, &batch, 400).unwrap();
        let s = refresh_daily_summary(&d5, f, now + 100, 10_000).unwrap();
        assert_eq!(s.receipts + s.evicted_receipts_cumulative, 40);
        // Semantic eviction (council 357): survivors are exactly
        // the newest scheduled_for values, contiguous to 39.
        let retained = format!("{}{}",
            std::fs::read_to_string(d5.join(format!("{f}.1"))).unwrap_or_default(),
            std::fs::read_to_string(d5.join(f)).unwrap());
        let mut scheds: Vec<u64> = retained.lines()
            .filter_map(|l| field_u64(l, "scheduled_for")).collect();
        scheds.sort_unstable();
        assert_eq!(scheds.len() as u64, s.receipts);
        assert_eq!(*scheds.last().unwrap(), 39);
        assert!(scheds.windows(2).all(|w| w[1] == w[0] + 1),
                "survivors must be a contiguous newest suffix: {scheds:?}");
        assert!(std::fs::metadata(d5.join(f)).unwrap().len() <= 400);
        // (e) duplicate re-emit after crash-after-sync: counted as
        // duplicate, headline receipts unchanged (no double-count).
        let d6 = tmpdir("crash-dupe");
        append_bounded(&d6, f, &receipt(now, "a", 1, "would_ask"), 10_000).unwrap();
        append_bounded(&d6, f, &receipt(now, "a", 1, "would_ask"), 10_000).unwrap();
        let s = refresh_daily_summary(&d6, f, now + 10, 10_000).unwrap();
        assert_eq!((s.receipts, s.duplicates), (1, 1));
        // Cap invariant (council 357): production cap equals the
        // identity cap and append bounds each generation to it, so
        // a legitimate journal never exceeds identity coverage. A
        // foreign oversized generation gets NO sidecar (named
        // blindness, reads Unknown), never a false Fresh.
        let d7 = tmpdir("oversize");
        std::fs::write(d7.join(f), "x".repeat((SHADOW_JOURNAL_CAP_BYTES + 1) as usize)).unwrap();
        let _ = refresh_daily_summary(&d7, f, now + 10, SHADOW_JOURNAL_CAP_BYTES + 100);
        assert!(!d7.join("initiative-shadow-health.json").exists());
        assert_eq!(read_journal_health(&d7, f, now + 20, 3600), JournalHealth::Unknown);
    }
}
