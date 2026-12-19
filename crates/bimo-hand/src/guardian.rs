//! The guardian gate (council condition 2).
//!
//! `verdict(path) -> Clear | Block(reason) | Unknown`. v1 is a fingerprint
//! blocklist: the EICAR content string and the file SHA-256. Any file whose
//! fingerprint matches known confirmed malware NEVER runs.
//!
//! FAIL-CLOSED: when the guardian is absent or unresponsive, the hand
//! executes NOTHING and commands stay `queued` with reason
//! `guardian_unavailable` — no silent skip.
//!
//! Containment (named technique): a Job Object with no breakaway + an
//! active-process limit of 32 + execution only from the command's working
//! directory. Proof (8.5): a child in the job spawns a grandchild, and the
//! grandchild IS in the job (`IsProcessInJob` true) — no escape.
//!
//! A3 branch (owner decision 2026-11-26): when a game binary ITSELF is
//! confirmed malicious (fingerprint match), the hand stops and presents the
//! three options (clean swap / do not run / run by the owner's decision) as
//! state `needs_approval` — NO silent cleaning and NO silent swap. In v1
//! the presentation is the queue state + an alert file; the choice UI
//! comes later.
//!
//! Honest description: best-effort user-mode detection and containment;
//! the only hard guarantee is the fingerprint check.

use crate::{file_sha256, sha256_hex};
use std::fs;
use std::path::{Path, PathBuf};

/// The standard 68-byte EICAR antivirus test string. NOT malware — the
/// industry-standard test file. `EICAR_SHA256` is its known SHA-256.
pub const EICAR: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
pub const EICAR_SHA256: &str =
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// The guardian's verdict on one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The fingerprint list does not match; the file may proceed.
    Clear,
    /// Fingerprint match: never execute. The reason names the match.
    Block(String),
    /// The guardian (or the file) could not be checked: fail closed.
    Unknown(String),
}

/// Memory bound for the chain's bounded judgment (council 315
/// survivor, corrected cycle 467): `verdict_bounded` refuses files
/// over this size by name. `verdict`/`gate` judge installers of any
/// size by streaming (bounded memory, full content) — capping the
/// gate at this size refused every installer over 32 MiB before it
/// started (Windows Hand runs 102/103: handler-never-fired because
/// prepare_execution failed in 18 ms, no install ever ran).
pub const CHAIN_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// The guardian. `base` is an optional path the guardian depends on; when
/// it is set and does not exist, the guardian is absent (proof 8.7).
/// `Guardian::default()` is the built-in fingerprint list, always present.
#[derive(Debug, Clone)]
pub struct Guardian {
    pub base: Option<PathBuf>,
}

impl Default for Guardian {
    fn default() -> Self {
        Guardian { base: None }
    }
}

impl Guardian {
    pub fn with_base(base: &Path) -> Self {
        Guardian {
            base: Some(base.to_path_buf()),
        }
    }

    pub fn is_available(&self) -> bool {
        match &self.base {
            None => true,
            Some(p) => p.exists(),
        }
    }

    /// The fingerprint verdict for one file: streamed in bounded
    /// chunks, so memory stays flat at any file size while the
    /// whole content is judged (EICAR substring with chunk-boundary
    /// overlap + incremental SHA-256). One judgment semantics for
    /// every size — no size-based refusal, no unbounded read.
    pub fn verdict(&self, path: &Path) -> Verdict {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        if !self.is_available() {
            return Verdict::Unknown("guardian_unavailable".to_string());
        }
        match fs::metadata(path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Verdict::Unknown("not_regular_file".to_string()),
            Err(e) => return Verdict::Unknown(metadata_error_name(&e)),
        }
        let mut f = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) => return Verdict::Unknown(metadata_error_name(&e)),
        };
        let snapshot_len = match f.metadata() {
            Ok(m) if m.is_file() => m.len(),
            _ => return Verdict::Unknown("not_regular_file".to_string()),
        };
        let mut hasher = Sha256::new();
        let mut total_read: u64 = 0;
        let mut tail: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            // Council 344: work is bounded by the snapshot length
            // (+1 growth probe); a file that grows/shrinks during
            // the scan is Unknown, never a torn Clear.
            let want = ((snapshot_len + 1).saturating_sub(total_read) as usize).min(buf.len());
            if want == 0 {
                return Verdict::Unknown("changed_during_scan".to_string());
            }
            let n = match f.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return Verdict::Unknown("read_failed".to_string()),
            };
            total_read += n as u64;
            if total_read > snapshot_len {
                return Verdict::Unknown("changed_during_scan".to_string());
            }
            hasher.update(&buf[..n]);
            let mut window = std::mem::take(&mut tail);
            window.extend_from_slice(&buf[..n]);
            if contains_eicar(&window) {
                return Verdict::Block("eicar".to_string());
            }
            let keep = (EICAR.len() - 1).min(window.len());
            tail = window[window.len() - keep..].to_vec();
        }
        if total_read != snapshot_len {
            return Verdict::Unknown("changed_during_scan".to_string());
        }
        if crate::hex_encode(&hasher.finalize()) == EICAR_SHA256 {
            return Verdict::Block("eicar".to_string());
        }
        Verdict::Clear
    }

    /// Bounded verdict (council 282 condition): reads at most
    /// max_bytes+1 from the opened handle, so a file that grows or
    /// is swapped after a metadata check cannot force an unbounded
    /// read. Oversize is Unknown("file_too_large"), fail-closed.
    pub fn verdict_bounded(&self, path: &Path, max_bytes: u64) -> Verdict {
        self.verdict_bounded_identified(path, max_bytes).0
    }

    /// Bounded verdict plus the identity of the exact bytes read
    /// (cycle 507, A29): `Some((size, sha256))` only when the whole
    /// file was read inside the bound (Clear/Block); every Unknown
    /// carries `None` — identity is never invented for a file the
    /// guardian did not actually read. The chain journals this so
    /// supervisor replay can name which target a decision covered
    /// and swapped content can never share a clear decision's hash.
    pub fn verdict_bounded_identified(
        &self,
        path: &Path,
        max_bytes: u64,
    ) -> (Verdict, Option<(u64, String)>) {
        use std::io::Read;
        if !self.is_available() {
            return (Verdict::Unknown("guardian_unavailable".to_string()), None);
        }
        // Metadata BEFORE open: File::open on a directory succeeds
        // on Linux but fails on Windows, which misnamed a directory
        // file_not_found there (Windows Hand runs 87-90, first
        // failed step test-locked). The opened handle is rechecked
        // below so a swap between the two cannot widen the claim.
        match fs::metadata(path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return (Verdict::Unknown("not_regular_file".to_string()), None),
            // Council 314: only genuine absence is file_not_found;
            // permission/other errors keep their own name so the
            // explanation never claims a locked file is missing.
            Err(e) => return (Verdict::Unknown(metadata_error_name(&e)), None),
        }
        let mut f = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) => return (Verdict::Unknown(metadata_error_name(&e)), None),
        };
        match f.metadata() {
            Ok(m) if m.is_file() => {}
            _ => return (Verdict::Unknown("not_regular_file".to_string()), None),
        }
        let mut bytes = Vec::new();
        if f.by_ref().take(max_bytes + 1).read_to_end(&mut bytes).is_err() {
            return (Verdict::Unknown("read_failed".to_string()), None);
        }
        if bytes.len() as u64 > max_bytes {
            return (Verdict::Unknown("file_too_large".to_string()), None);
        }
        let identity = Some((bytes.len() as u64, sha256_hex(&bytes)));
        if contains_eicar(&bytes) || sha256_hex(&bytes) == EICAR_SHA256 {
            return (Verdict::Block("eicar".to_string()), identity);
        }
        (Verdict::Clear, identity)
    }

    /// The gate the executor must pass before any execution. Returns
    /// `Ok(())` only on `Clear`; a block or an unknown guardian is an
    /// error naming the reason (`blocked_eicar` /
    /// `guardian_unavailable`).
    pub fn gate(&self, path: &Path) -> Result<(), String> {
        match self.verdict(path) {
            Verdict::Clear => Ok(()),
            Verdict::Block(reason) => Err(format!("blocked_{}", reason)),
            Verdict::Unknown(reason) => Err(reason),
        }
    }
}

fn metadata_error_name(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => "file_not_found".to_string(),
        ErrorKind::PermissionDenied => "permission_denied".to_string(),
        kind => format!("metadata_failed:{kind:?}"),
    }
}

fn contains_eicar(bytes: &[u8]) -> bool {
    if bytes.len() < EICAR.len() {
        return false;
    }
    bytes.windows(EICAR.len()).any(|w| w == EICAR)
}

/// Copy a blocked file into the quarantine directory untouched, verifying
/// the checksum before and after. The original is never executed.
pub fn quarantine_copy(src: &Path, quarantine_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(quarantine_dir).map_err(|e| e.to_string())?;
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let dest = quarantine_dir.join(name);
    let before = file_sha256(src)?;
    fs::copy(src, &dest).map_err(|e| e.to_string())?;
    let after = file_sha256(&dest)?;
    if before != after {
        return Err("quarantine copy checksum mismatch".to_string());
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bimo-hand-gtest-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn verdict_bounded_refuses_oversize_and_directory() {
        let g = Guardian::default();
        let big = write_temp("big.bin", &vec![b'x'; 2048]);
        assert_eq!(
            g.verdict_bounded(&big, 1024),
            Verdict::Unknown("file_too_large".to_string())
        );
        assert_eq!(g.verdict_bounded(&big, 4096), Verdict::Clear);
        let dir = big.parent().unwrap().to_path_buf();
        assert_eq!(
            g.verdict_bounded(&dir, 4096),
            Verdict::Unknown("not_regular_file".to_string())
        );
        // Missing stays file_not_found, distinct from a directory
        // on every platform (the Windows runs 87-90 regression).
        assert_eq!(
            g.verdict_bounded(&dir.join("absent.bin"), 4096),
            Verdict::Unknown("file_not_found".to_string())
        );
    }

    #[test]
    fn metadata_error_names_are_truthful() {
        use std::io::{Error, ErrorKind};
        assert_eq!(metadata_error_name(&Error::from(ErrorKind::NotFound)), "file_not_found");
        assert_eq!(
            metadata_error_name(&Error::from(ErrorKind::PermissionDenied)),
            "permission_denied"
        );
        assert!(metadata_error_name(&Error::from(ErrorKind::InvalidData))
            .starts_with("metadata_failed:"));
    }

    #[test]
    fn eicar_is_blocked_and_a_clean_file_is_clear() {
        let g = Guardian::default();
        let eicar_path = write_temp("eicar.com", EICAR);
        assert_eq!(g.verdict(&eicar_path), Verdict::Block("eicar".to_string()));
        assert!(g.gate(&eicar_path).is_err());
        let clean_path = write_temp("clean.bin", b"hello, this is a clean file");
        assert_eq!(g.verdict(&clean_path), Verdict::Clear);
        assert!(g.gate(&clean_path).is_ok());
        let _ = fs::remove_dir_all(eicar_path.parent().unwrap());
        let _ = fs::remove_dir_all(clean_path.parent().unwrap());
    }

    #[test]
    fn absent_guardian_is_unknown_fail_closed() {
        let dead = std::env::temp_dir().join("bimo-hand-guardian-dead-path-xyz");
        let g = Guardian::with_base(&dead);
        assert!(!g.is_available());
        let clean_path = write_temp("clean2.bin", b"clean");
        assert_eq!(
            g.verdict(&clean_path),
            Verdict::Unknown("guardian_unavailable".to_string())
        );
        assert_eq!(g.gate(&clean_path), Err("guardian_unavailable".to_string()));
        let _ = fs::remove_dir_all(clean_path.parent().unwrap());
    }

    #[test]
    fn eicar_constant_is_68_bytes() {
        assert_eq!(EICAR.len(), 68);
        assert_eq!(sha256_hex(EICAR), EICAR_SHA256);
    }

    #[test]
    fn gate_is_bounded_and_names_directory() {
        // Council 315 survivor: gate() must refuse oversize and
        // directories by name, never read unbounded.
        let g = Guardian::default();
        let dir = std::env::temp_dir().join(format!("bimo-hand-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(g.gate(&dir), Err("not_regular_file".to_string()));
        // Cycle 467 regression: a clean installer over the old cap
        // is judged (streamed), not refused by size; EICAR buried
        // past the cap and across a chunk boundary still blocks.
        let big = dir.join("big.bin");
        fs::write(&big, vec![0u8; (CHAIN_MAX_BYTES + 1) as usize]).unwrap();
        assert_eq!(g.gate(&big), Ok(()));
        assert_eq!(g.verdict(&big), Verdict::Clear);
        let mut poisoned = vec![0u8; (CHAIN_MAX_BYTES + 1) as usize];
        poisoned.extend_from_slice(EICAR);
        fs::write(&big, &poisoned).unwrap();
        assert_eq!(g.verdict(&big), Verdict::Block("eicar".to_string()));
        assert_eq!(g.gate(&big), Err("blocked_eicar".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn eicar_straddling_chunk_boundary_blocks() {
        // Council 344: EICAR starting at 1MiB-k for k in 1..68 must
        // block (overlap logic), and streamed verdict must equal
        // bounded verdict on every file at/under the chain cap.
        let g = Guardian::default();
        for k in [1usize, 17, 34, 67] {
            let mut bytes = vec![0u8; 1024 * 1024 - k];
            bytes.extend_from_slice(EICAR);
            bytes.extend_from_slice(&[0u8; 64]);
            let path = write_temp(&format!("straddle{k}.bin"), &bytes);
            assert_eq!(g.verdict(&path), Verdict::Block("eicar".to_string()), "k={k}");
            assert_eq!(g.verdict(&path), g.verdict_bounded(&path, CHAIN_MAX_BYTES), "k={k}");
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
        for (name, bytes) in [("d1.bin", &b"clean"[..]), ("d2.bin", EICAR), ("d3.bin", &[][..])] {
            let path = write_temp(name, bytes);
            assert_eq!(g.verdict(&path), g.verdict_bounded(&path, CHAIN_MAX_BYTES), "{name}");
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
        // Intentional divergence, test-locked (council 344): the
        // chain refuses oversize by name; the gate judges it.
        let big = write_temp("diverge.bin", &vec![0u8; (CHAIN_MAX_BYTES + 1) as usize]);
        assert_eq!(g.verdict(&big), Verdict::Clear);
        assert_eq!(g.verdict_bounded(&big, CHAIN_MAX_BYTES),
                   Verdict::Unknown("file_too_large".to_string()));
        let _ = fs::remove_dir_all(big.parent().unwrap());
    }

    #[test]
    fn gate_boundary_exact_cap() {
        // Council 342 boundary, corrected cycle 467: at-cap and
        // cap+1 clean files are both judged by streaming; the cap
        // bounds only verdict_bounded (chain), asserted there.
        let g = Guardian::default();
        let dir = std::env::temp_dir().join(format!("bimo-hand-gateb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let at = dir.join("at.bin");
        fs::write(&at, vec![0u8; CHAIN_MAX_BYTES as usize]).unwrap();
        assert_eq!(g.gate(&at), Ok(()));
        let over = dir.join("over.bin");
        fs::write(&over, vec![0u8; (CHAIN_MAX_BYTES + 1) as usize]).unwrap();
        assert_eq!(g.gate(&over), Ok(()));
        assert_eq!(g.verdict_bounded(&over, CHAIN_MAX_BYTES), Verdict::Unknown("file_too_large".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }
}
