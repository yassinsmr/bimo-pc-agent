//! Definitions package manifest (`manifest.json`) — reader + freshness stamp.
//!
//! Spec: dashboard spec §12.2 (the two `manifest` stamps + the rolled-back
//! package rule) and §12.4 (fail to "unknown"), §2 (freshness stamp).
//!
//! Rules:
//! - Age is computed from `fetched_at` (the older stamp), never from
//!   `signed_at` and never from rollback time.
//! - `signed_at` older than `fetched_at` is impossible by construction, so
//!   such a manifest is corrupt and the stamp is "unknown".
//! - No manifest (first install) is `Missing` — displayed as "no
//!   definitions", never as a clean stamp.
//! - Freshness: age <= 24h fresh; > 24h "definitions stale" (grey, not
//!   orange); > 48h general degradation shown. Fingerprint matches stay
//!   matches at any age — age only lowers coverage confidence.
//! - The "rolled back" marker does NOT come from the manifest: it comes
//!   from the event log (`definitions.rollback`). This reader never invents
//!   it; the caller supplies it as a display flag.
//! - Council 54 closures (cycle 112): the date parser does real calendar
//!   validation (impossible dates are `Corrupt`); `load()` rejects empty /
//!   malformed identity fields (`version`, `signature`, `package_hash`,
//!   `seed_date`); the stamp API takes `rolled_back: Option<bool>` and shows the
//!   marker + the "rollback does not un-hold held files" notice on an old
//!   package; a device clock behind `signed_at` yields an "unknown" stamp.
//! - This crate has no clock dependency by design: the caller supplies
//!   `now` as Unix epoch seconds (UTC).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::Path;

/// Schema version of `manifest.json`. Only `1` is accepted.
pub const MANIFEST_SCHEMA: u64 = 1;

/// Freshness thresholds (§2 / §6 staleness law).
pub const FRESH_MAX_SECS: i64 = 24 * 3600;
pub const DEGRADED_AFTER_SECS: i64 = 48 * 3600;

/// Every way a manifest file can fail to load. Each maps to a display
/// state in §12.4 — never to a clean stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// No manifest yet (e.g. first install) — display "no definitions".
    Missing,
    /// File exists but cannot be read (permissions / I/O).
    Unreadable(String),
    /// JSON is malformed, a stamp is missing/unparseable, or
    /// `signed_at` is older than `fetched_at`.
    Corrupt(String),
    /// `schema` field is not `1`.
    UnsupportedSchema(u64),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Missing => write!(f, "manifest file missing"),
            ManifestError::Unreadable(e) => write!(f, "manifest file unreadable: {e}"),
            ManifestError::Corrupt(e) => write!(f, "manifest file corrupt: {e}"),
            ManifestError::UnsupportedSchema(v) => {
                write!(f, "unsupported manifest schema: {v}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

/// Freshness of the definitions package, from the manifest stamps alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Age <= 24h.
    Fresh,
    /// Age > 24h: "definitions stale" — fail-closed for new executables.
    Stale,
    /// Age > 48h: general degradation shown.
    Degraded,
    /// Age cannot be computed (clock behind `fetched_at`) — stamp "unknown".
    Unknown,
}

impl fmt::Display for Freshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Freshness::Fresh => write!(f, "fresh"),
            Freshness::Stale => write!(f, "definitions stale"),
            Freshness::Degraded => write!(f, "definitions stale (degraded)"),
            Freshness::Unknown => write!(f, "stamp unknown"),
        }
    }
}

/// A freshness stamp bound to its evidence (council 54 condition 4 +
/// adopted idea 2): classification + age + raw `fetched_at` + the
/// rollback flag, in one struct, so the display layer cannot show a clean
/// verdict without the marker the spec demands beside it.
///
/// Cycle 113 completes the bundle with the signature flag (adopted idea 2,
/// second half): the stamp also carries whether the package signature was
/// verified. There is no signing unit yet, so `Manifest::stamp()` sets it
/// `false` and the display says "signature unverified" beside every stamp
/// (§12.2 display rule) — a stamp never looks verified by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessStamp {
    pub freshness: Freshness,
    pub age_hours: Option<i64>,
    pub fetched_at: String,
    /// Whether this package is the stored previous package, from the
    /// event log (`definitions.rollback`) — never from the manifest.
    /// `None` = unknown (no log reader exists yet, so no claim is made:
    /// council 57 condition 2 — a default `false` would assert "no
    /// rollback happened" with no source behind it).
    pub rolled_back: Option<bool>,
    /// `true` only when the signing unit verified this package's signature.
    /// `false` until then — the display must say so (§12.2).
    pub signature_verified: bool,
}

impl fmt::Display for FreshnessStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.age_hours {
            Some(h) => write!(f, "{} ({}h, fetched {})", self.freshness, h, self.fetched_at)?,
            None => write!(f, "{} (fetched {})", self.freshness, self.fetched_at)?,
        }
        // Council 57 condition 2: `None` renders the rollback status as
        // unknown — never a silent "not rolled back" from no source.
        match self.rolled_back {
            Some(true) => {
                write!(f, " — rolled back to previous package")?;
                if matches!(self.freshness, Freshness::Stale | Freshness::Degraded) {
                    write!(f, "; rollback does not un-hold held files")?;
                }
            }
            Some(false) => {}
            None => {
                write!(f, " — rollback status unknown")?;
            }
        }
        // §12.2 display rule (cycle 113): the signature state rides with
        // the stamp, always — never a clean-looking stamp on an unverified
        // package.
        if self.signature_verified {
            write!(f, " — signature verified")?;
        } else {
            write!(f, " — signature unverified")?;
        }
        Ok(())
    }
}

/// The definitions package manifest, exactly as specified in §12.2.
///
/// `signed_at` is validated to be >= `fetched_at` on load; `package_hash`
/// is the package hash shown in the rollback dry-run preview (§12.1);
/// `seed_date` feeds the coverage line (§12.2); `signature` is BIMO's
/// signature — its verification lives in the signing unit, not this reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Must be `1`.
    pub schema: u64,
    /// Signed definitions package version.
    pub version: String,
    /// When BIMO fetched the export from abuse.ch (ISO 8601 UTC).
    pub fetched_at: String,
    /// When BIMO signed the package (ISO 8601 UTC).
    pub signed_at: String,
    /// Hash of the signed package (hex).
    pub package_hash: String,
    /// Date of the seed ("YYYY-MM-DD").
    pub seed_date: String,
    /// BIMO's signature over the package.
    pub signature: String,
}

impl Manifest {
    /// Load and fully validate. Any failure is an error — the caller
    /// displays "no definitions" (`Missing`) or "stamp unknown", never a
    /// clean verdict without a stamp (§12.4).
    pub fn load(path: &Path) -> Result<Manifest, ManifestError> {
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ManifestError::Missing)
            }
            Err(e) => return Err(ManifestError::Unreadable(e.to_string())),
        };
        Self::parse(&raw)
    }

    /// Parse and fully validate manifest text (cycle 133, §23): the
    /// gate fingerprint hashes the exact raw bytes gate 7 read, so
    /// the parser must run on those same bytes — never on a second
    /// read. `load` delegates here, so its behaviour is unchanged.
    pub fn parse(raw: &str) -> Result<Manifest, ManifestError> {
        let m: Manifest =
            serde_json::from_str(raw).map_err(|e| ManifestError::Corrupt(e.to_string()))?;
        if m.schema != MANIFEST_SCHEMA {
            return Err(ManifestError::UnsupportedSchema(m.schema));
        }
        // Council 54 condition 2: identity fields must be present and
        // well-formed — a "fresh" stamp on a package with no signature or
        // no verifiable hash is a lie, not a stamp.
        if m.version.trim().is_empty() {
            return Err(ManifestError::Corrupt("version is empty".into()));
        }
        if m.signature.trim().is_empty() {
            return Err(ManifestError::Corrupt("signature is empty".into()));
        }
        if m.package_hash.is_empty()
            || !m.package_hash.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(ManifestError::Corrupt(
                "package_hash is empty or not hex".into(),
            ));
        }
        if parse_date_ymd(&m.seed_date).is_none() {
            return Err(ManifestError::Corrupt(
                "seed_date is not a real YYYY-MM-DD date".into(),
            ));
        }
        let fetched = parse_iso8601_utc(&m.fetched_at)
            .ok_or_else(|| ManifestError::Corrupt("fetched_at is not ISO 8601 UTC".into()))?;
        let signed = parse_iso8601_utc(&m.signed_at)
            .ok_or_else(|| ManifestError::Corrupt("signed_at is not ISO 8601 UTC".into()))?;
        if signed < fetched {
            return Err(ManifestError::Corrupt(
                "signed_at is older than fetched_at (impossible by construction)".into(),
            ));
        }
        Ok(m)
    }

    /// Age in seconds since fetch, against the caller-supplied `now`
    /// (Unix epoch seconds, UTC). `None` when the clock is behind the
    /// fetch time (negative age).
    pub fn age_secs(&self, now: i64) -> Option<i64> {
        let fetched = parse_iso8601_utc(&self.fetched_at)?;
        let age = now - fetched;
        if age < 0 {
            None
        } else {
            Some(age)
        }
    }

    /// Age in whole hours since fetch. `None` on a negative age.
    pub fn age_hours(&self, now: i64) -> Option<i64> {
        self.age_secs(now).map(|a| a / 3600)
    }

    /// Freshness category from the age (§2 / §6).
    ///
    /// Council 54 condition 5: a device clock behind `signed_at` yields
    /// `Unknown` even when `now` is after `fetched_at` — a "fresh" stamp
    /// from a lagging clock is a false stamp. A manifest whose `signed_at`
    /// cannot be parsed at all is also `Unknown` (fail-closed; `load()`
    /// rejects such a file anyway).
    pub fn freshness(&self, now: i64) -> Freshness {
        match parse_iso8601_utc(&self.signed_at) {
            Some(signed) if now < signed => return Freshness::Unknown,
            None => return Freshness::Unknown,
            _ => {}
        }
        match self.age_secs(now) {
            None => Freshness::Unknown,
            Some(a) if a <= FRESH_MAX_SECS => Freshness::Fresh,
            Some(a) if a <= DEGRADED_AFTER_SECS => Freshness::Stale,
            Some(_) => Freshness::Degraded,
        }
    }

    /// The stamp with its evidence, in one bundle (council 54 condition 4
    /// + idea 2, adopted directly: the stamp carries its classification,
    /// age, raw `fetched_at` and the rollback flag together, so a caller
    /// cannot display a clean verdict and forget the marker).
    ///
    /// `rolled_back` comes from the event log (`definitions.rollback`),
    /// never from the manifest itself. `None` = unknown (no log reader
    /// exists yet) — the display says so (council 57 condition 2). The
    /// marker is shown whenever the package is a rollback; on a
    /// stale/degraded package the display also carries the notice that a
    /// rollback does not un-hold held files (§12.2 — "beside every clean
    /// verdict, no exception").
    ///
    /// `signature_verified` is `false` here: no signing unit exists yet,
    /// so no stamp may present as verified. The signing unit will call
    /// `stamp_with_signature` instead (cycle 113).
    pub fn stamp(&self, now: i64, rolled_back: Option<bool>) -> FreshnessStamp {
        self.stamp_with_signature(now, rolled_back, false)
    }

    /// Same as `stamp`, with the signature state supplied by the caller
    /// (the signing unit, once it exists). The display rule is unchanged:
    /// `false` prints "signature unverified" beside the stamp (§12.2).
    pub fn stamp_with_signature(
        &self,
        now: i64,
        rolled_back: Option<bool>,
        signature_verified: bool,
    ) -> FreshnessStamp {
        FreshnessStamp {
            freshness: self.freshness(now),
            age_hours: self.age_hours(now),
            fetched_at: self.fetched_at.clone(),
            rolled_back,
            signature_verified,
        }
    }

    /// One-line display of the stamp, including the rollback marker and
    /// (on an old package) the un-hold notice.
    pub fn stamp_display(&self, now: i64, rolled_back: Option<bool>) -> String {
        self.stamp(now, rolled_back).to_string()
    }

    /// Coverage line shown beside the stamp (§12.2): freshness is never
    /// read as completeness. The row label is "coverage", so the line
    /// itself carries no "coverage:" prefix (council 57 improvement (a):
    /// the old prefix rendered "coverage: coverage: ..." in the snapshot).
    pub fn coverage_line(&self) -> String {
        format!(
            "additions of the last 48 hours + seed dated {}",
            self.seed_date
        )
    }
}

/// Days in a month on the proleptic Gregorian calendar (council 54
/// condition 1).
pub fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Strict `YYYY-MM-DD` to (year, month, day), calendar-validated
/// (council 54 condition 2: `seed_date` must be a real date).
pub fn parse_date_ymd(s: &str) -> Option<(i64, i64, i64)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for &c in &b[a..z] {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    let year = num(0, 4)?;
    let month = num(5, 7)?;
    let day = num(8, 10)?;
    if month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

/// Strict `YYYY-MM-DDTHH:MM:SSZ` (ISO 8601 UTC) to Unix epoch seconds.
/// Anything else is rejected — the manifest writer produces exactly this
/// form, so a different form is a corrupt manifest, not a parsing quirk.
pub fn parse_iso8601_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for &c in &b[a..z] {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    let year = num(0, 4)?;
    let month = num(5, 7)?;
    let day = num(8, 10)?;
    let hour = num(11, 13)?;
    let minute = num(14, 16)?;
    let second = num(17, 19)?;
    // Council 54 condition 1: real calendar validation — a day that does
    // not exist (30/31 February, 31 April, 29 February in a non-leap
    // year) is rejected, never silently rolled into the next month.
    if month < 1
        || month > 12
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm) — valid for all years.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> std::path::PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir()
            .join(format!("bimo-dashboard-manifest-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample(fetched: &str, signed: &str) -> Manifest {
        Manifest {
            schema: MANIFEST_SCHEMA,
            version: "2026-11-29.1".into(),
            fetched_at: fetched.into(),
            signed_at: signed.into(),
            package_hash: "aabbcc".into(),
            seed_date: "2026-11-27".into(),
            signature: "sig".into(),
        }
    }

    fn write_manifest(dir: &std::path::Path, m: &Manifest) -> std::path::PathBuf {
        let p = dir.join("manifest.json");
        fs::write(&p, serde_json::to_string_pretty(m).unwrap()).unwrap();
        p
    }

    // 2026-11-29T12:00:00Z == epoch 1795953600 (verified: 20786 days
    // since 1970-01-01 * 86400 + 43200).
    const NOW: i64 = 1795953600;

    #[test]
    fn fresh_load_and_age_from_fetched_at() {
        let dir = test_dir();
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.version, "2026-11-29.1");
        // Age is 6h from fetched_at, NOT 5h55m from signed_at.
        assert_eq!(loaded.age_hours(NOW), Some(6));
        assert_eq!(loaded.freshness(NOW), Freshness::Fresh);
        assert_eq!(
            loaded.coverage_line(),
            "additions of the last 48 hours + seed dated 2026-11-27"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn signed_before_fetched_is_corrupt() {
        let dir = test_dir();
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T05:00:00Z");
        let p = write_manifest(&dir, &m);
        let err = Manifest::load(&p).unwrap_err();
        assert!(matches!(err, ManifestError::Corrupt(_)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_file_is_no_definitions_not_clean() {
        let dir = test_dir();
        let p = dir.join("manifest.json");
        let err = Manifest::load(&p).unwrap_err();
        assert_eq!(err, ManifestError::Missing);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_schema_is_rejected() {
        let dir = test_dir();
        let mut m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        m.schema = 2;
        let p = write_manifest(&dir, &m);
        let err = Manifest::load(&p).unwrap_err();
        assert_eq!(err, ManifestError::UnsupportedSchema(2));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stale_after_24h_degraded_after_48h() {
        let dir = test_dir();
        // Fetched 30h before NOW -> stale.
        let m = sample("2026-11-28T06:00:00Z", "2026-11-28T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_hours(NOW), Some(30));
        assert_eq!(loaded.freshness(NOW), Freshness::Stale);
        // Fetched 50h before NOW -> degraded.
        let m2 = sample("2026-11-27T10:00:00Z", "2026-11-27T10:05:00Z");
        let p2 = write_manifest(&dir, &m2);
        let loaded2 = Manifest::load(&p2).unwrap();
        assert_eq!(loaded2.age_hours(NOW), Some(50));
        assert_eq!(loaded2.freshness(NOW), Freshness::Degraded);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn negative_age_is_unknown() {
        let dir = test_dir();
        // Fetched 1h AFTER now (device clock behind) -> unknown, never fresh.
        let m = sample("2026-11-29T13:00:00Z", "2026-11-29T13:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_secs(NOW), None);
        assert_eq!(loaded.freshness(NOW), Freshness::Unknown);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn iso8601_parser_roundtrip() {
        // 2026-11-29T12:00:00Z must equal the NOW constant used above.
        assert_eq!(parse_iso8601_utc("2026-11-29T12:00:00Z"), Some(NOW));
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc("2026-11-29 12:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("2026-11-29T12:00:00"), None);
        assert_eq!(parse_iso8601_utc("2026-13-29T12:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("not-a-date"), None);
    }

    // --- Council 54 condition 1: calendar validation ---

    #[test]
    fn calendar_validation_rejects_impossible_dates() {
        // The exact cases the council proved the old parser accepted.
        assert_eq!(parse_iso8601_utc("2026-02-30T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("2026-02-31T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("2026-04-31T00:00:00Z"), None);
        // 2026 is not a leap year: 29 February does not exist.
        assert_eq!(parse_iso8601_utc("2026-02-29T00:00:00Z"), None);
        // 2024 IS a leap year: 29 February exists.
        assert_eq!(
            parse_iso8601_utc("2024-02-29T00:00:00Z"),
            Some(1709164800)
        );
        // Real month ends still parse.
        assert!(parse_iso8601_utc("2026-02-28T23:59:59Z").is_some());
        assert!(parse_iso8601_utc("2026-04-30T00:00:00Z").is_some());
        // A manifest carrying an impossible stamp is corrupt, not fresh.
        let dir = test_dir();
        let m = sample("2026-02-30T00:00:00Z", "2026-02-30T00:05:00Z");
        let p = write_manifest(&dir, &m);
        assert!(matches!(
            Manifest::load(&p).unwrap_err(),
            ManifestError::Corrupt(_)
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn seed_date_parser_is_calendar_validated() {
        assert_eq!(parse_date_ymd("2026-11-27"), Some((2026, 11, 27)));
        assert_eq!(parse_date_ymd("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_date_ymd("2026-02-30"), None);
        assert_eq!(parse_date_ymd("2026-02-29"), None);
        assert_eq!(parse_date_ymd("2026-13-01"), None);
        assert_eq!(parse_date_ymd("27-11-2026"), None);
        assert_eq!(parse_date_ymd("2026-11-27T00:00:00Z"), None);
    }

    // --- Council 54 condition 2: empty / malformed identity fields ---

    #[test]
    fn empty_or_malformed_identity_fields_rejected() {
        let dir = test_dir();
        let bad = |m: Manifest| -> ManifestError {
            let p = write_manifest(&dir, &m);
            Manifest::load(&p).unwrap_err()
        };
        let base = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");

        let mut m = base.clone();
        m.version = "".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.version = "   ".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.signature = "".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.package_hash = "".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.package_hash = "zz".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.package_hash = "aabbzz".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.seed_date = "2026-02-30".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));
        let mut m = base.clone();
        m.seed_date = "27-11-2026".into();
        assert!(matches!(bad(m), ManifestError::Corrupt(_)));

        // Uppercase hex is still hex; a well-formed manifest still loads.
        let mut m = base.clone();
        m.package_hash = "AABBCC".into();
        let p = write_manifest(&dir, &m);
        assert!(Manifest::load(&p).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Council 54 condition 3: boundary tests ---

    #[test]
    fn signed_at_equal_to_fetched_at_is_accepted() {
        let dir = test_dir();
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:00:00Z");
        let p = write_manifest(&dir, &m);
        assert!(Manifest::load(&p).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn freshness_boundaries_exact() {
        let dir = test_dir();
        // Exactly 24h old -> still fresh.
        let m = sample("2026-11-28T12:00:00Z", "2026-11-28T12:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_secs(NOW), Some(86400));
        assert_eq!(loaded.freshness(NOW), Freshness::Fresh);
        // 24h + 1s -> stale.
        let m = sample("2026-11-28T11:59:59Z", "2026-11-28T12:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_secs(NOW), Some(86401));
        assert_eq!(loaded.freshness(NOW), Freshness::Stale);
        // Exactly 48h old -> stale (not yet degraded).
        let m = sample("2026-11-27T12:00:00Z", "2026-11-27T12:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_secs(NOW), Some(172800));
        assert_eq!(loaded.freshness(NOW), Freshness::Stale);
        // 48h + 1s -> degraded.
        let m = sample("2026-11-27T11:59:59Z", "2026-11-27T12:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        assert_eq!(loaded.age_secs(NOW), Some(172801));
        assert_eq!(loaded.freshness(NOW), Freshness::Degraded);
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Council 54 condition 4: rollback flag through the reader API ---

    #[test]
    fn rollback_flag_flows_through_stamp_api() {
        let dir = test_dir();
        // Fresh package, rolled back: marker shown, no un-hold notice
        // (the package is not old).
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        let s = loaded.stamp(NOW, Some(true));
        assert_eq!(s.freshness, Freshness::Fresh);
        assert_eq!(s.rolled_back, Some(true));
        let d = s.to_string();
        assert!(d.contains("rolled back"), "{d}");
        assert!(!d.contains("does not un-hold"), "{d}");
        // Same package, not rolled back: no marker at all.
        let d2 = loaded.stamp_display(NOW, Some(false));
        assert!(!d2.contains("rolled back"), "{d2}");
        // Stale package, rolled back: marker + un-hold notice (§12.2).
        let m2 = sample("2026-11-28T06:00:00Z", "2026-11-28T06:05:00Z");
        let p2 = write_manifest(&dir, &m2);
        let loaded2 = Manifest::load(&p2).unwrap();
        let d3 = loaded2.stamp_display(NOW, Some(true));
        assert!(d3.contains("rolled back"), "{d3}");
        assert!(d3.contains("does not un-hold held files"), "{d3}");
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Council 57 condition 2: no log reader yet -> "rollback status
    // unknown", never a silent "not rolled back". ---

    #[test]
    fn rollback_unknown_by_default() {
        let dir = test_dir();
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        let d = loaded.stamp_display(NOW, None);
        assert!(d.contains("rollback status unknown"), "{d}");
        assert!(!d.contains("rolled back to previous package"), "{d}");
        assert_eq!(loaded.stamp(NOW, None).rolled_back, None);
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Council 54 condition 5: clock behind signed_at -> unknown ---

    #[test]
    fn clock_behind_signed_at_is_unknown() {
        let dir = test_dir();
        // Fetched 06:00, signed 06:05; now is 06:02 — after fetch, before
        // signing. Without the fix this would read "fresh" (2 minutes old).
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let loaded = Manifest::load(&p).unwrap();
        let now = NOW - 6 * 3600 + 120; // 2026-11-29T06:02:00Z
        assert_eq!(loaded.freshness(now), Freshness::Unknown);
        assert_eq!(loaded.stamp(now, Some(false)).freshness, Freshness::Unknown);
        fs::remove_dir_all(&dir).unwrap();
    }

    // --- Cycle 133 (§23): Manifest::parse runs on the same bytes ---

    #[test]
    fn parse_matches_load_on_the_same_text() {
        // The gate fingerprint hashes the bytes gate 7 read and parses
        // from those same bytes — so `parse` must accept exactly what
        // `load` accepts, and reject exactly what it rejects.
        let dir = test_dir();
        let m = sample("2026-11-29T06:00:00Z", "2026-11-29T06:05:00Z");
        let p = write_manifest(&dir, &m);
        let raw = fs::read_to_string(&p).unwrap();
        assert_eq!(Manifest::parse(&raw).unwrap(), Manifest::load(&p).unwrap());
        assert!(matches!(
            Manifest::parse("{ not json"),
            Err(ManifestError::Corrupt(_))
        ));
        assert!(matches!(
            Manifest::parse(&raw.replace("\"2026-11-29.1\"", "\"\"")),
            Err(ManifestError::Corrupt(_))
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
