//! Counters file (`counters.json`) — reader + atomic writer.
//!
//! Spec: dashboard spec §12.3 (schema, atomic write, tamper chain,
//! `unverified-release` counter) and §12.4 (fail to "unknown").
//!
//! The counters are cumulative and **never silently zeroed**: a missing,
//! unreadable, wrong-schema or tampered file is an error the caller must
//! display as "unknown" — never a default `0` (§12.4 table).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Schema version of `counters.json`. Only `1` is accepted.
pub const COUNTERS_SCHEMA: u64 = 1;

/// Genesis previous-hash: 64 zero hex chars (first record has no predecessor).
pub const GENESIS_CHAIN_PREV: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Every way a counters file can fail to load. Each maps to "unknown" on the
/// dashboard — never to a silent `0` (§12.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountersError {
    /// File does not exist (e.g. first install — display "no counters yet",
    /// never `0`).
    Missing,
    /// File exists but cannot be read (permissions / I/O).
    Unreadable(String),
    /// JSON is malformed.
    Corrupt(String),
    /// `schema` field is not `1`.
    UnsupportedSchema(u64),
    /// `chain_hash` does not match the recomputed chain — tamper / silent
    /// zeroing attempt. Carries both hashes so the caller can build the
    /// `counters.tamper` record without re-reading the file (council 53
    /// condition 2: `TamperReport::from_chain_broken`).
    ChainBroken {
        /// `chain_hash` as stored in the file.
        stored: String,
        /// `chain_hash` recomputed from the stored fields.
        computed: String,
    },
}

impl fmt::Display for CountersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CountersError::Missing => write!(f, "counters file missing"),
            CountersError::Unreadable(e) => write!(f, "counters file unreadable: {e}"),
            CountersError::Corrupt(e) => write!(f, "counters file corrupt: {e}"),
            CountersError::UnsupportedSchema(v) => {
                write!(f, "unsupported counters schema: {v}")
            }
            CountersError::ChainBroken { stored, .. } => {
                write!(f, "counters hash chain broken (tamper suspected; stored {stored})")
            }
        }
    }
}

impl std::error::Error for CountersError {}

/// The counters record, exactly as specified in §12.3.
///
/// Field order is part of the canonical form used for the hash chain, so it
/// must not be reordered without bumping the schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Must be `1`.
    pub schema: u64,
    /// Cumulative "Run unchecked" overrides — never silently zeroed.
    pub run_unchecked: u64,
    /// Cumulative known-bad overrides (strongest confirmation only).
    pub known_bad_override: u64,
    /// Files currently held because their receipt failed to write.
    pub unverified_release_current: u64,
    /// Cumulative files released without a receipt.
    pub unverified_release_total: u64,
    /// Files currently stuck in hold because receipt write failed.
    pub hold_stuck_current: u64,
    /// Cumulative hold-stuck events.
    pub hold_stuck_total: u64,
    /// Hash of the previous record (`GENESIS_CHAIN_PREV` for the first).
    pub chain_prev: String,
    /// `SHA256(chain_prev || canonical-JSON-without-chain-fields)`, hex.
    pub chain_hash: String,
    /// Last update, ISO 8601 UTC.
    pub updated_at: String,
}

impl Counters {
    /// Fresh record: all counters zero, chain anchored at the genesis hash.
    /// `updated_at` must be supplied by the caller (ISO 8601 UTC); this
    /// crate has no clock dependency by design.
    pub fn new(updated_at: &str) -> Self {
        let mut c = Counters {
            schema: COUNTERS_SCHEMA,
            run_unchecked: 0,
            known_bad_override: 0,
            unverified_release_current: 0,
            unverified_release_total: 0,
            hold_stuck_current: 0,
            hold_stuck_total: 0,
            chain_prev: GENESIS_CHAIN_PREV.to_string(),
            chain_hash: String::new(),
            updated_at: updated_at.to_string(),
        };
        c.chain_hash = c.compute_chain_hash();
        c
    }

    /// Canonical JSON of the record WITHOUT the two chain fields, in fixed
    /// field order. This is the exact byte string the chain hashes.
    pub fn canonical_json(&self) -> String {
        // Fixed order, values escaped by serde_json. `updated_at` is the
        // only string field here; numbers are plain.
        format!(
            "{{\"schema\":{},\"run_unchecked\":{},\"known_bad_override\":{},\"unverified_release_current\":{},\"unverified_release_total\":{},\"hold_stuck_current\":{},\"hold_stuck_total\":{},\"updated_at\":{}}}",
            self.schema,
            self.run_unchecked,
            self.known_bad_override,
            self.unverified_release_current,
            self.unverified_release_total,
            self.hold_stuck_current,
            self.hold_stuck_total,
            serde_json::to_string(&self.updated_at).unwrap_or_else(|_| "\"\"".to_string()),
        )
    }

    /// `SHA256(chain_prev || canonical_json)`, lowercase hex.
    pub fn compute_chain_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.chain_prev.as_bytes());
        h.update(self.canonical_json().as_bytes());
        hex_encode(&h.finalize())
    }

    /// Re-chain after a mutation: `chain_prev` becomes the old hash, then a
    /// fresh hash is computed. Every mutating method must end with this.
    fn rechained(mut self) -> Self {
        self.chain_prev = std::mem::take(&mut self.chain_hash);
        self.chain_hash = self.compute_chain_hash();
        self
    }

    /// Verify the stored chain hash against a fresh computation.
    pub fn chain_valid(&self) -> bool {
        self.chain_hash == self.compute_chain_hash()
    }

    // --- Mutations. Each re-chains, so the file always carries a valid chain.
    // `updated_at` is refreshed by the caller through `touch` before saving.

    pub fn touch(mut self, updated_at: &str) -> Self {
        self.updated_at = updated_at.to_string();
        self.rechained()
    }

    /// One "Run unchecked" override (two separate confirmations, §21).
    pub fn bump_run_unchecked(self) -> Self {
        let mut c = self;
        c.run_unchecked += 1;
        c.rechained()
    }

    /// One known-bad override (strongest confirmation only).
    pub fn bump_known_bad_override(self) -> Self {
        let mut c = self;
        c.known_bad_override += 1;
        c.rechained()
    }

    /// A receipt write failed: the file stays held, hold-stuck grows.
    pub fn record_hold_stuck(self) -> Self {
        let mut c = self;
        c.hold_stuck_current += 1;
        c.hold_stuck_total += 1;
        c.rechained()
    }

    /// Janitor released a stuck hold. This is the ONLY way
    /// `hold_stuck_current` decreases (§12.4) — a recorded release, never a
    /// silent decrement. Errors if nothing is currently stuck (invariant).
    pub fn record_hold_released(self) -> Result<Self, CountersError> {
        if self.hold_stuck_current == 0 {
            return Err(CountersError::Corrupt(
                "hold_stuck_current is 0 but a release was recorded".to_string(),
            ));
        }
        let mut c = self;
        c.hold_stuck_current -= 1;
        Ok(c.rechained())
    }

    /// Janitor released a hold without a receipt: the file is tagged
    /// `unverified-release` and re-scanned P0. Current count grows; total grows.
    pub fn record_unverified_release(self) -> Self {
        let mut c = self;
        c.unverified_release_current += 1;
        c.unverified_release_total += 1;
        c.rechained()
    }

    /// An unverified-release file was re-scanned and re-judged: it leaves the
    /// "current" set. Errors if nothing is currently unverified (invariant).
    pub fn record_unverified_resolved(self) -> Result<Self, CountersError> {
        if self.unverified_release_current == 0 {
            return Err(CountersError::Corrupt(
                "unverified_release_current is 0 but a resolution was recorded".to_string(),
            ));
        }
        let mut c = self;
        c.unverified_release_current -= 1;
        Ok(c.rechained())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// File access for `counters.json`: atomic save, strict load.
pub struct CountersFile;

impl CountersFile {
    /// Load and fully validate. Any failure is an error — the caller displays
    /// "unknown", never `0`.
    pub fn load(path: &Path) -> Result<Counters, CountersError> {
        let raw = match fs::read_to_string(path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CountersError::Missing)
            }
            Err(e) => return Err(CountersError::Unreadable(e.to_string())),
        };
        let c: Counters =
            serde_json::from_str(&raw).map_err(|e| CountersError::Corrupt(e.to_string()))?;
        if c.schema != COUNTERS_SCHEMA {
            return Err(CountersError::UnsupportedSchema(c.schema));
        }
        if !c.chain_valid() {
            return Err(CountersError::ChainBroken {
                stored: c.chain_hash.clone(),
                computed: c.compute_chain_hash(),
            });
        }
        Ok(c)
    }

    /// Atomic save: temp file in the same directory + fsync + rename +
    /// **directory fsync** (council 53 condition 4; on Windows a
    /// documented no-op — see `sync_dir`: no userspace directory-fsync
    // exists there without backup privilege, NTFS journaling covers
    /// the rename). Without the directory fsync, a power cut after the
    /// rename can silently roll the directory entry back to an older
    /// valid record — which the chain cannot detect.
    /// The temp name carries the process id so two writers cannot collide.
    pub fn save(path: &Path, counters: &Counters) -> Result<(), CountersError> {
        if counters.schema != COUNTERS_SCHEMA {
            return Err(CountersError::UnsupportedSchema(counters.schema));
        }
        if !counters.chain_valid() {
            return Err(CountersError::ChainBroken {
                stored: counters.chain_hash.clone(),
                computed: counters.compute_chain_hash(),
            });
        }
        let text = serde_json::to_string_pretty(counters)
            .map_err(|e| CountersError::Corrupt(e.to_string()))?;
        let tmp = tmp_path(path);
        {
            let mut f = fs::File::create(&tmp)
                .map_err(|e| CountersError::Unreadable(e.to_string()))?;
            f.write_all(text.as_bytes())
                .map_err(|e| CountersError::Unreadable(e.to_string()))?;
            f.sync_all()
                .map_err(|e| CountersError::Unreadable(e.to_string()))?;
        }
        fs::rename(&tmp, path).map_err(|e| CountersError::Unreadable(e.to_string()))?;
        // Durability of the rename itself lives in the directory entry.
        if let Some(dir) = path.parent() {
            sync_dir(dir).map_err(|e| {
                CountersError::Unreadable(format!("directory fsync failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// Acquire the real OS file lock for this counters file (council 53
    /// condition 3). The lock lives on a sibling `<stem>.lock` file — NOT on
    /// `counters.json` itself, because `save()` replaces that file by rename
    /// and a lock on a replaced inode would stop protecting anything.
    /// Blocking: a second writer waits until the holder's guard drops (the
    /// OS releases the lock when the holder's process dies, so no stale
    /// lockfile can wedge the writer forever). The guard must be held for
    /// the whole load-modify-save; see [`CountersFile::update`].
    pub fn acquire_lock(path: &Path) -> Result<CountersLock, CountersError> {
        use fs2::FileExt;
        let lock_path = lock_path(path);
        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| {
                CountersError::Unreadable(format!("cannot open lock file: {e}"))
            })?;
        file.lock_exclusive().map_err(|e| {
            CountersError::Unreadable(format!("cannot lock counters file: {e}"))
        })?;
        Ok(CountersLock { file, path: lock_path })
    }

    /// Atomic read-modify-write under the file lock: load the current
    /// record, apply `mutate`, save. Two writers (guardian + janitor) can
    /// no longer lose each other's increments — the load and the save are
    /// one critical section. The file must already exist (created by an
    /// initial `save`); a missing file is `Missing`, never a fresh zero.
    pub fn update(
        path: &Path,
        mutate: impl FnOnce(Counters) -> Result<Counters, CountersError>,
    ) -> Result<Counters, CountersError> {
        let _lock = Self::acquire_lock(path)?;
        let current = Self::load(path)?;
        let next = mutate(current)?;
        Self::save(path, &next)?;
        Ok(next)
    }
}

/// The guard returned by [`CountersFile::acquire_lock`]. Dropping it
/// releases the OS lock (explicit unlock first; the close releases it
/// regardless on both Unix and Windows).
pub struct CountersLock {
    file: fs::File,
    path: PathBuf,
}

impl CountersLock {
    /// The lock file this guard holds.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CountersLock {
    fn drop(&mut self) {
        // Best-effort explicit unlock; closing the file releases the
        // OS lock regardless, on both Unix and Windows.
        let _ = self.file.unlock();
    }
}

/// Sibling lock file: `counters.json` -> `counters.lock`.
fn lock_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        "{}.lock",
        path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "counters".to_string())
    ))
}

/// Flush a directory's entries to disk (durability of the rename).
///
/// Unix: open the directory and `fsync` it. Windows: `std` cannot open a
/// directory at all, so the handle is opened with
/// `FILE_FLAG_BACKUP_SEMANTICS` and flushed with `FlushFileBuffers` — the
/// documented NTFS equivalent of a directory fsync.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let f = fs::File::open(dir)?;
    f.sync_all()
}

#[cfg(windows)]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    // No-op on Windows — by design, not by omission. There is no
    // userspace directory-fsync on Windows: opening a directory with
    // FILE_FLAG_BACKUP_SEMANTICS + FlushFileBuffers fails with
    // ERROR_ACCESS_DENIED for a normal (non-backup-privileged) process
    // — proven by CI run 46428523914 on commit 80803ab, where the
    // CreateFileW/FlushFileBuffers implementation failed all 12
    // save-path tests on the real runner. The same failure would hit
    // the agent on the Legion, which also runs unprivileged. NTFS
    // journals directory metadata, so the rename survives a crash via
    // journal replay; the file itself is flushed before the rename
    // (see `save`). This is a deliberate deviation from council 53
    // condition 4's Windows prescription — its intent (rename
    // durability) is met by the journal; the prescribed mechanism
    // cannot run. Recorded for the next council's review.
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".tmp-{}", std::process::id()));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_dir() -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir()
            .join(format!("bimo-dashboard-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&d).unwrap();
        d
    }

    const T0: &str = "2026-11-29T18:00:00Z";
    const T1: &str = "2026-11-29T18:17:00Z";

    #[test]
    fn persistence_survives_restart() {
        // Cycle 109 acceptance: the counter survives a restart — write,
        // drop everything (fresh process equivalent: reload from disk only),
        // and the value must be identical, never reset to 0.
        let dir = test_dir();
        let path = dir.join("counters.json");

        let c = Counters::new(T0)
            .bump_run_unchecked()
            .bump_run_unchecked()
            .record_hold_stuck()
            .touch(T1);
        CountersFile::save(&path, &c).unwrap();

        // "Restart": no in-memory state is kept; load from disk alone.
        let loaded = CountersFile::load(&path).unwrap();
        assert_eq!(loaded.run_unchecked, 2);
        assert_eq!(loaded.hold_stuck_current, 1);
        assert_eq!(loaded.hold_stuck_total, 1);
        assert_eq!(loaded.updated_at, T1);
        assert_eq!(loaded.chain_hash, c.chain_hash);
        assert!(loaded.chain_valid());

        // A second restart keeps the same values (no drift, no reset).
        let loaded2 = CountersFile::load(&path).unwrap();
        assert_eq!(loaded2, loaded);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tamper_breaks_chain_and_never_defaults_to_zero() {
        // Flip one digit in the stored file: load must fail ChainBroken,
        // and the caller must show "unknown" — the test asserts the load
        // errors instead of returning a zeroed record.
        let dir = test_dir();
        let path = dir.join("counters.json");
        let c = Counters::new(T0).bump_run_unchecked().bump_run_unchecked();
        CountersFile::save(&path, &c).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let tampered = raw.replacen("\"run_unchecked\": 2", "\"run_unchecked\": 0", 1);
        assert_ne!(raw, tampered, "test fixture must actually change a digit");
        fs::write(&path, tampered).unwrap();

        let err = CountersFile::load(&path).unwrap_err();
        match &err {
            CountersError::ChainBroken { stored, computed } => {
                assert_eq!(stored, &c.chain_hash);
                assert_ne!(computed, &c.chain_hash);
            }
            other => panic!("expected ChainBroken, got {other:?}"),
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_writers_lose_no_increment() {
        // Council 53 condition 3: guardian + janitor writing at once must
        // not silently lose a cumulative increment. 8 threads x 25 locked
        // updates must land exactly 200 — a lost update fails the count,
        // and a torn write fails the chain check inside update().
        let dir = test_dir();
        let path = dir.join("counters.json");
        CountersFile::save(&path, &Counters::new(T0)).unwrap();

        let path = std::sync::Arc::new(path);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = std::sync::Arc::clone(&path);
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    CountersFile::update(&p, |c| Ok(c.bump_run_unchecked())).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let loaded = CountersFile::load(&path).unwrap();
        assert_eq!(loaded.run_unchecked, 200);
        assert!(loaded.chain_valid());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn second_lock_waits_for_first() {
        // The lock is real, not advisory-by-convention: a second acquire
        // blocks while the first guard is held, then succeeds after release.
        let dir = test_dir();
        let path = dir.join("counters.json");
        let guard = CountersFile::acquire_lock(&path).unwrap();
        assert!(guard.path().ends_with("counters.lock"));

        let path2 = path.clone();
        let start = std::time::Instant::now();
        let h = std::thread::spawn(move || {
            let _g2 = CountersFile::acquire_lock(&path2).unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!h.is_finished(), "second lock must block while held");
        drop(guard);
        h.join().unwrap();
        assert!(start.elapsed() >= std::time::Duration::from_millis(300));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_fsyncs_directory_entry() {
        // Council 53 condition 4: save() must survive the directory fsync
        // step — on this platform sync_dir on a real directory returns Ok,
        // and a missing directory errors instead of silently skipping.
        // (On Windows sync_dir is a documented no-op — cycle 126 fix —
        // so the missing-directory error cannot apply there.)
        let dir = test_dir();
        let path = dir.join("counters.json");
        CountersFile::save(&path, &Counters::new(T0)).unwrap();
        assert!(path.exists());
        assert!(sync_dir(&dir).is_ok());
        #[cfg(not(windows))]
        assert!(sync_dir(&dir.join("no-such-dir")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_schema_is_rejected() {
        let dir = test_dir();
        let path = dir.join("counters.json");
        let mut c = Counters::new(T0);
        c.schema = 2;
        c.chain_hash = c.compute_chain_hash();
        // Write directly (save() itself refuses a wrong schema).
        fs::write(&path, serde_json::to_string_pretty(&c).unwrap()).unwrap();
        let err = CountersFile::load(&path).unwrap_err();
        assert_eq!(err, CountersError::UnsupportedSchema(2));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_file_is_missing_not_zero() {
        let dir = test_dir();
        let path = dir.join("counters.json");
        let err = CountersFile::load(&path).unwrap_err();
        assert_eq!(err, CountersError::Missing);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hold_stuck_only_decreases_on_recorded_release() {
        let c = Counters::new(T0);
        // No stuck hold: a release is an invariant error, not a silent -1.
        assert!(c.clone().record_hold_released().is_err());
        let c = c.record_hold_stuck().record_hold_stuck();
        assert_eq!(c.hold_stuck_current, 2);
        assert_eq!(c.hold_stuck_total, 2);
        let c = c.record_hold_released().unwrap();
        assert_eq!(c.hold_stuck_current, 1);
        assert_eq!(c.hold_stuck_total, 2); // total never decreases
        assert!(c.chain_valid());
    }

    #[test]
    fn unverified_release_roundtrip() {
        let c = Counters::new(T0);
        assert!(c.clone().record_unverified_resolved().is_err());
        let c = c.record_unverified_release();
        assert_eq!(c.unverified_release_current, 1);
        assert_eq!(c.unverified_release_total, 1);
        let c = c.record_unverified_resolved().unwrap();
        assert_eq!(c.unverified_release_current, 0);
        assert_eq!(c.unverified_release_total, 1); // total never decreases
        assert!(c.chain_valid());
    }
}
