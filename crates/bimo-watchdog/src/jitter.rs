//! Heartbeat-jitter probe — council 59 idea (b), adopted directly.
//!
//! Records the gap between consecutive heartbeats (by `ts` and by
//! arrival time) and summarises it as p50 / p95 / max. The consumer is
//! the first review of the 15-second missing-beat margin after a week
//! of real running: if p95 sits far below 45s the margin is generous;
//! if it crowds 45s the margin is too tight. The probe itself decides
//! nothing — it only measures.
//!
//! The daily summary is one JSON line in the watchdog log:
//! `watchdog.jitter_daily` with `count`, `p50_s`, `p95_s`, `max_s`.

use serde_json::json;

/// One observed beat: its `seq`, its `ts`, and when the watchdog saw it.
#[derive(Debug, Clone, Copy)]
pub struct Beat {
  pub seq: u64,
  pub ts: u64,
  pub seen_at: u64,
}

#[derive(Debug, Default)]
pub struct JitterProbe {
  beats: Vec<Beat>,
}

impl JitterProbe {
  pub fn new() -> Self {
    JitterProbe { beats: Vec::new() }
  }

  /// Record a beat. Returns the gap since the previous beat in
  /// seconds, when the sequence advanced by exactly one (a jump in
  /// `seq` means beats were missed entirely — that gap is not a
  /// jitter sample, it is a silence, and is excluded).
  pub fn record(&mut self, beat: Beat) -> Option<u64> {
    let gap = self.beats.last().and_then(|prev| {
      if beat.seq == prev.seq + 1 && beat.ts >= prev.ts {
        Some(beat.ts - prev.ts)
      } else {
        None
      }
    });
    self.beats.push(beat);
    gap
  }

  /// Gaps between consecutive beats, in seconds.
  pub fn gaps(&self) -> Vec<u64> {
    let mut out = Vec::new();
    for w in self.beats.windows(2) {
      if w[1].seq == w[0].seq + 1 && w[1].ts >= w[0].ts {
        out.push(w[1].ts - w[0].ts);
      }
    }
    out
  }

  pub fn count(&self) -> usize {
    self.beats.len()
  }

  /// (count, p50, p95, max) over the gaps. Percentiles use the
  /// nearest-rank method on the sorted gaps.
  pub fn summary(&self) -> (usize, Option<u64>, Option<u64>, Option<u64>) {
    let mut gaps = self.gaps();
    if gaps.is_empty() {
      return (self.beats.len(), None, None, None);
    }
    gaps.sort_unstable();
    let pct = |p: f64| -> u64 {
      let rank = (p * gaps.len() as f64).ceil() as usize;
      gaps[rank.max(1).min(gaps.len()) - 1]
    };
    (self.beats.len(), Some(pct(0.50)), Some(pct(0.95)), Some(*gaps.last().unwrap()))
  }

  pub fn summary_json(&self) -> serde_json::Value {
    let (count, p50, p95, max) = self.summary();
    json!({
      "event": "watchdog.jitter_daily",
      "count": count,
      "p50_s": p50,
      "p95_s": p95,
      "max_s": max,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn percentiles_and_seq_jump_exclusion() {
    let mut p = JitterProbe::new();
    // steady 30s beats
    for i in 0..10 {
      p.record(Beat { seq: i + 1, ts: 1_796_000_000 + i * 30, seen_at: 1_796_000_000 + i * 30 });
    }
    // one slow beat: 90s gap
    p.record(Beat { seq: 11, ts: 1_796_000_000 + 10 * 30 + 60, seen_at: 1_796_000_000 + 10 * 30 + 60 });
    // a seq jump (beats missed entirely): excluded from gaps
    p.record(Beat { seq: 15, ts: 1_796_000_000 + 11 * 30 + 60, seen_at: 1_796_000_000 + 11 * 30 + 60 });
    let (count, p50, p95, max) = p.summary();
    assert_eq!(count, 12);
    assert_eq!(p50, Some(30));
    assert_eq!(max, Some(90));
    assert_eq!(p95, Some(90));
    assert_eq!(p.gaps().len(), 10); // 9 steady + 1 slow; the jump excluded
  }

  #[test]
  fn empty_probe_has_no_percentiles() {
    let p = JitterProbe::new();
    assert_eq!(p.summary(), (0, None, None, None));
    let mut p2 = JitterProbe::new();
    p2.record(Beat { seq: 1, ts: 100, seen_at: 100 });
    assert_eq!(p2.summary(), (1, None, None, None));
  }
}
