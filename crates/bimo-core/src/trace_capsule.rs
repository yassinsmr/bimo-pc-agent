//! Minimal consciousness trace-record capsule (trial law A2,
//! cycle 485).
//!
//! This is only the trace-record slice of the planned
//! consciousness part: an append-only local record joining an
//! observation and a chain decision under one trace id, so the
//! supervisor can verify both after a restart. It is knowledge
//! only — recording never permits, blocks, or executes anything,
//! and a cut/unavailable capsule must never stop the safety
//! chain. The consciousness part itself stays planned/outside
//! the link metric; the capsule v2.2 load is arrival work.
//! Simulator grade only — unverified until the laptop arrives.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const TRACE_CAPSULE_FILE: &str = "trace-capsule.log";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRecord {
    pub seq: u64,
    pub trace_id: String,
    pub kind: String,
    pub at_secs: u64,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn field_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_line(line: &str) -> Result<TraceRecord, &'static str> {
    let (body, sum) = line.rsplit_once('|').ok_or("trace_capsule_corrupt")?;
    if format!("{:016x}", fnv1a(body.as_bytes())) != sum {
        return Err("trace_capsule_corrupt");
    }
    let mut it = body.split('|');
    if it.next() != Some("v1") {
        return Err("trace_capsule_corrupt");
    }
    let seq: u64 = it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or("trace_capsule_corrupt")?;
    let trace_id = it.next().ok_or("trace_capsule_corrupt")?;
    let kind = it.next().ok_or("trace_capsule_corrupt")?;
    let at_secs: u64 = it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or("trace_capsule_corrupt")?;
    if it.next().is_some() || !field_ok(trace_id) || !field_ok(kind) {
        return Err("trace_capsule_corrupt");
    }
    Ok(TraceRecord {
        seq,
        trace_id: trace_id.to_string(),
        kind: kind.to_string(),
        at_secs,
    })
}

#[derive(Debug, Clone)]
pub struct TraceCapsule {
    path: PathBuf,
}

impl TraceCapsule {
    pub fn open(dir: &Path) -> Self {
        Self {
            path: dir.join(TRACE_CAPSULE_FILE),
        }
    }

    fn read_all(&self) -> Result<Vec<TraceRecord>, &'static str> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err("trace_capsule_unavailable"),
        };
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let rec = parse_line(line)?;
            if rec.seq != (i as u64) + 1 {
                return Err("trace_capsule_corrupt");
            }
            out.push(rec);
        }
        Ok(out)
    }

    /// Append one record; returns its sequence. A corrupt
    /// existing capsule is refused by name rather than extended.
    pub fn record(&self, trace_id: &str, kind: &str, at_secs: u64) -> Result<u64, &'static str> {
        if !field_ok(trace_id) || !field_ok(kind) {
            return Err("trace_capsule_bad_field");
        }
        let seq = (self.read_all()?.len() as u64) + 1;
        let body = format!("v1|{seq}|{trace_id}|{kind}|{at_secs}");
        let line = format!("{body}|{:016x}\n", fnv1a(body.as_bytes()));
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| "trace_capsule_unavailable")?;
        f.write_all(line.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|_| "trace_capsule_unavailable")?;
        Ok(seq)
    }

    /// Latest record for a trace id; `Ok(None)` is the named
    /// absent case, never confused with corruption.
    pub fn lookup(&self, trace_id: &str) -> Result<Option<TraceRecord>, &'static str> {
        Ok(self
            .read_all()?
            .into_iter()
            .rev()
            .find(|r| r.trace_id == trace_id))
    }
}
