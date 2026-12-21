//! In-PC mailbox / visible ledger (Monday entry step 3, cycle 544).
//!
//! Append-only, hash-chained, local-only. Identities are exactly
//! Yassin / BIMO / Ganter. Ganter is proposer/reviewer only: a
//! Decision entry by anyone but Yassin is rejected at append and at
//! replay. Two-key envelope: Proposal (BIMO or Ganter) -> Review
//! (the other of BIMO/Ganter) -> Decision (Yassin only). Yassin may
//! decide without a review; that is recorded honestly as an
//! override, never disguised as two-key. Proposals carry an expiry;
//! review/decision after expiry is rejected, not silently accepted.
//!
//! The ledger records only. It executes nothing: there is no code
//! path from a Decision to an action here, and execution stays
//! disabled in the build. Hash is FNV-1a 64 (tamper-evident chain
//! consistent with shadow_journal), not a cryptographic signature;
//! authenticity of who typed an entry is an arrival gate, not
//! claimed by this module.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    Yassin,
    Bimo,
    Ganter,
}

impl Author {
    pub fn as_str(&self) -> &'static str {
        match self {
            Author::Yassin => "yassin",
            Author::Bimo => "bimo",
            Author::Ganter => "ganter",
        }
    }
    fn parse(s: &str) -> Option<Author> {
        match s {
            "yassin" => Some(Author::Yassin),
            "bimo" => Some(Author::Bimo),
            "ganter" => Some(Author::Ganter),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Message,
    Proposal,
    Review,
    Decision,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Message => "message",
            Kind::Proposal => "proposal",
            Kind::Review => "review",
            Kind::Decision => "decision",
        }
    }
    fn parse(s: &str) -> Option<Kind> {
        match s {
            "message" => Some(Kind::Message),
            "proposal" => Some(Kind::Proposal),
            "review" => Some(Kind::Review),
            "decision" => Some(Kind::Decision),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub ts: u64,
    pub author: Author,
    pub kind: Kind,
    /// Proposal seq this entry refers to (0 for message/proposal).
    pub ref_seq: u64,
    /// Expiry (unix secs) for proposals; 0 otherwise.
    pub expires_ts: u64,
    pub body: String,
    pub hash: String,
}

/// Honest island-facing state derived from the ledger alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxState {
    Idle,
    AwaitingReview { proposal_seq: u64 },
    AwaitingYassin { proposal_seq: u64 },
}

fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape(s: &str) -> String {
    s.replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%7C", "|")
        .replace("%25", "%")
}

fn entry_hash(prev: &str, seq: u64, ts: u64, author: Author, kind: Kind, ref_seq: u64, expires_ts: u64, body: &str) -> String {
    let material = format!(
        "{prev}|{seq}|{ts}|{}|{}|{ref_seq}|{expires_ts}|{}",
        author.as_str(),
        kind.as_str(),
        escape(body)
    );
    format!("{:016x}", fnv1a64(material.as_bytes()))
}

fn serialize(e: &Entry, prev: &str) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        e.seq,
        e.ts,
        e.author.as_str(),
        e.kind.as_str(),
        e.ref_seq,
        e.expires_ts,
        prev,
        e.hash,
        escape(&e.body)
    )
}

/// Validate one entry against the entries before it (shared by
/// append and replay so a forged file cannot pass replay either).
fn validate(prior: &[Entry], e: &Entry) -> Result<(), String> {
    if e.seq != prior.len() as u64 + 1 {
        return Err(format!("mailbox_seq_gap: expected {} got {}", prior.len() + 1, e.seq));
    }
    if let Some(last) = prior.last() {
        if e.ts < last.ts {
            return Err("mailbox_ts_backwards".to_string());
        }
    }
    let proposal = |seq: u64| prior.iter().find(|p| p.seq == seq && p.kind == Kind::Proposal);
    match e.kind {
        Kind::Message => {
            if e.ref_seq != 0 || e.expires_ts != 0 {
                return Err("mailbox_message_shape".to_string());
            }
        }
        Kind::Proposal => {
            if e.author == Author::Yassin {
                return Err("mailbox_proposal_author: yassin decides, agents propose".to_string());
            }
            if e.ref_seq != 0 || e.expires_ts <= e.ts {
                return Err("mailbox_proposal_expiry: expiry must be after ts".to_string());
            }
        }
        Kind::Review => {
            let p = proposal(e.ref_seq).ok_or("mailbox_review_unknown_proposal")?;
            if e.author == Author::Yassin || e.author == p.author {
                return Err("mailbox_review_author: reviewer is the other agent".to_string());
            }
            if e.ts > p.expires_ts {
                return Err("mailbox_proposal_expired".to_string());
            }
            if prior.iter().any(|x| x.kind == Kind::Review && x.ref_seq == e.ref_seq) {
                return Err("mailbox_duplicate_review".to_string());
            }
            if prior.iter().any(|x| x.kind == Kind::Decision && x.ref_seq == e.ref_seq) {
                return Err("mailbox_already_decided".to_string());
            }
        }
        Kind::Decision => {
            if e.author != Author::Yassin {
                return Err("mailbox_decision_author: only yassin decides".to_string());
            }
            let p = proposal(e.ref_seq).ok_or("mailbox_decision_unknown_proposal")?;
            if e.ts > p.expires_ts {
                return Err("mailbox_proposal_expired".to_string());
            }
            if prior.iter().any(|x| x.kind == Kind::Decision && x.ref_seq == e.ref_seq) {
                return Err("mailbox_duplicate_decision".to_string());
            }
        }
    }
    Ok(())
}

/// True when a decision had no prior review (Yassin override).
pub fn is_override(entries: &[Entry], decision: &Entry) -> bool {
    decision.kind == Kind::Decision
        && !entries
            .iter()
            .any(|x| x.kind == Kind::Review && x.ref_seq == decision.ref_seq && x.seq < decision.seq)
}

/// State at `now_secs`: an undecided proposal past its expiry is
/// not awaiting anything — review/decision after expiry are
/// rejected at append, so showing it as awaiting forever would
/// latch the island on an impossible action (cycle 601).
pub fn derive_state(entries: &[Entry], now_secs: u64) -> MailboxState {
    for p in entries.iter().rev().filter(|e| e.kind == Kind::Proposal) {
        let decided = entries.iter().any(|x| x.kind == Kind::Decision && x.ref_seq == p.seq);
        if decided || now_secs > p.expires_ts {
            continue;
        }
        let reviewed = entries.iter().any(|x| x.kind == Kind::Review && x.ref_seq == p.seq);
        return if reviewed {
            MailboxState::AwaitingYassin { proposal_seq: p.seq }
        } else {
            MailboxState::AwaitingReview { proposal_seq: p.seq }
        };
    }
    MailboxState::Idle
}

/// Replay + verify a ledger file. Missing file = empty ledger.
/// Any corrupt/tampered line fails closed by name, never skipped.
pub fn replay(path: &Path) -> Result<Vec<Entry>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("mailbox_unreadable: {e}")),
    };
    let mut entries: Vec<Entry> = Vec::new();
    let mut prev = "0".repeat(16);
    for (i, line) in text.lines().enumerate() {
        let f: Vec<&str> = line.splitn(9, '|').collect();
        if f.len() != 9 {
            return Err(format!("mailbox_corrupt_line_{}", i + 1));
        }
        let parse_u64 = |s: &str| s.parse::<u64>().map_err(|_| format!("mailbox_corrupt_line_{}", i + 1));
        let e = Entry {
            seq: parse_u64(f[0])?,
            ts: parse_u64(f[1])?,
            author: Author::parse(f[2]).ok_or_else(|| format!("mailbox_corrupt_line_{}", i + 1))?,
            kind: Kind::parse(f[3]).ok_or_else(|| format!("mailbox_corrupt_line_{}", i + 1))?,
            ref_seq: parse_u64(f[4])?,
            expires_ts: parse_u64(f[5])?,
            body: unescape(f[8]),
            hash: f[7].to_string(),
        };
        if f[6] != prev {
            return Err(format!("mailbox_chain_broken_line_{}", i + 1));
        }
        let expect = entry_hash(&prev, e.seq, e.ts, e.author, e.kind, e.ref_seq, e.expires_ts, &e.body);
        if expect != e.hash {
            return Err(format!("mailbox_hash_mismatch_line_{}", i + 1));
        }
        validate(&entries, &e)?;
        prev = e.hash.clone();
        entries.push(e);
    }
    Ok(entries)
}

/// Boot-time read outcome (cycle 603). The human-visible session
/// ledger (spec 558) is free text outside the tool folder and is
/// NEVER parsed here; only an explicitly configured machine-format
/// ledger (BIMO_MAILBOX_LEDGER) is read. Unconfigured, missing and
/// corrupt are distinct from a verified empty ledger: none of them
/// may be rendered as "mailbox empty".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootMailbox {
    Unconfigured,
    Missing,
    Corrupt(String),
    State { state: MailboxState, entries: u64 },
}

pub fn read_boot_state(path: Option<&Path>, now_secs: u64) -> BootMailbox {
    let Some(path) = path else { return BootMailbox::Unconfigured };
    // An empty configured value (BIMO_MAILBOX_LEDGER="") is
    // unconfigured, not a missing file at an empty path.
    if path.as_os_str().is_empty() { return BootMailbox::Unconfigured; }
    if !path.exists() { return BootMailbox::Missing; }
    match replay(path) {
        Ok(entries) => BootMailbox::State {
            state: derive_state(&entries, now_secs),
            entries: entries.len() as u64,
        },
        Err(name) => BootMailbox::Corrupt(name),
    }
}

/// Append one entry after verifying the existing chain. Returns
/// the stored entry. Records only; never executes anything.
pub fn append(
    path: &Path,
    ts: u64,
    author: Author,
    kind: Kind,
    ref_seq: u64,
    expires_ts: u64,
    body: &str,
) -> Result<Entry, String> {
    let prior = replay(path)?;
    let prev = prior.last().map(|e| e.hash.clone()).unwrap_or_else(|| "0".repeat(16));
    let seq = prior.len() as u64 + 1;
    let hash = entry_hash(&prev, seq, ts, author, kind, ref_seq, expires_ts, body);
    let e = Entry { seq, ts, author, kind, ref_seq, expires_ts, body: body.to_string(), hash };
    validate(&prior, &e)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| format!("mailbox_unwritable: {err}"))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("mailbox_unwritable: {err}"))?;
    writeln!(file, "{}", serialize(&e, &prev)).map_err(|err| format!("mailbox_unwritable: {err}"))?;
    file.sync_all().map_err(|err| format!("mailbox_unwritable: {err}"))?;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("bimo-mailbox-{name}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn two_key_flow_and_state() {
        let p = tmp("twokey");
        append(&p, 100, Author::Bimo, Kind::Proposal, 0, 1000, "settings: night profile").unwrap();
        assert_eq!(derive_state(&replay(&p).unwrap(), 110), MailboxState::AwaitingReview { proposal_seq: 1 });
        // proposer cannot review own proposal; yassin cannot review
        assert!(append(&p, 110, Author::Bimo, Kind::Review, 1, 0, "ok").is_err());
        assert!(append(&p, 110, Author::Yassin, Kind::Review, 1, 0, "ok").is_err());
        append(&p, 120, Author::Ganter, Kind::Review, 1, 0, "checked, reversible").unwrap();
        assert_eq!(derive_state(&replay(&p).unwrap(), 130), MailboxState::AwaitingYassin { proposal_seq: 1 });
        // ganter/bimo can never decide
        assert!(append(&p, 130, Author::Ganter, Kind::Decision, 1, 0, "approve").is_err());
        assert!(append(&p, 130, Author::Bimo, Kind::Decision, 1, 0, "approve").is_err());
        let d = append(&p, 140, Author::Yassin, Kind::Decision, 1, 0, "approve").unwrap();
        let entries = replay(&p).unwrap();
        assert!(!is_override(&entries, &d));
        assert_eq!(derive_state(&entries, 150), MailboxState::Idle);
        // duplicate decision rejected
        assert!(append(&p, 150, Author::Yassin, Kind::Decision, 1, 0, "again").is_err());
    }

    #[test]
    fn yassin_override_is_recorded_honestly_and_expiry_bites() {
        let p = tmp("override");
        append(&p, 100, Author::Ganter, Kind::Proposal, 0, 200, "research batch").unwrap();
        let d = append(&p, 150, Author::Yassin, Kind::Decision, 1, 0, "approve").unwrap();
        assert!(is_override(&replay(&p).unwrap(), &d));
        append(&p, 160, Author::Bimo, Kind::Proposal, 0, 170, "late").unwrap();
        assert!(append(&p, 180, Author::Ganter, Kind::Review, 3, 0, "ok").is_err());
        assert!(append(&p, 180, Author::Yassin, Kind::Decision, 3, 0, "approve").is_err());
        // Expired undecided proposal awaits nothing (cycle 601):
        // before expiry it awaits review, after it the state is
        // Idle, never a latched impossible action.
        let entries = replay(&p).unwrap();
        assert_eq!(derive_state(&entries, 170), MailboxState::AwaitingReview { proposal_seq: 3 });
        assert_eq!(derive_state(&entries, 180), MailboxState::Idle);
    }

    #[test]
    fn tamper_breaks_replay_and_body_roundtrips() {
        let p = tmp("tamper");
        append(&p, 100, Author::Bimo, Kind::Message, 0, 0, "a|b\nc%d").unwrap();
        let entries = replay(&p).unwrap();
        assert_eq!(entries[0].body, "a|b\nc%d");
        let text = std::fs::read_to_string(&p).unwrap().replace("a%7Cb", "a%7Cx");
        std::fs::write(&p, text).unwrap();
        assert!(replay(&p).unwrap_err().contains("hash_mismatch"));
        // append on corrupt ledger fails closed
        assert!(append(&p, 110, Author::Bimo, Kind::Message, 0, 0, "hi").is_err());
    }

    #[test]
    fn boot_read_distinguishes_unconfigured_missing_corrupt_empty() {
        assert_eq!(read_boot_state(None, 100), BootMailbox::Unconfigured);
        assert_eq!(read_boot_state(Some(Path::new("")), 100), BootMailbox::Unconfigured);
        let missing = std::env::temp_dir().join(format!("bimo-mailbox-absent-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        assert_eq!(read_boot_state(Some(&missing), 100), BootMailbox::Missing);
        let p = tmp("boot");
        std::fs::write(&p, "").unwrap();
        assert_eq!(read_boot_state(Some(&p), 100),
            BootMailbox::State { state: MailboxState::Idle, entries: 0 });
        std::fs::write(&p, "human ledger line, not machine format\n").unwrap();
        assert!(matches!(read_boot_state(Some(&p), 100), BootMailbox::Corrupt(_)));
        let _ = std::fs::remove_file(&p);
    }
}
