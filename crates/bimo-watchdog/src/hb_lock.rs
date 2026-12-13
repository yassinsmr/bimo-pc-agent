//! Heartbeat-file lock: a liveness signal for the agent (council 60,
//! idea (b) — spike in cycle 120, verdict decides replace vs.
//! complement; the daemon does NOT use it yet).
//!
//! The agent opens a sidecar lock file (`guardian.heartbeat.lock`)
//! once at startup and holds an exclusive lock on it for its whole
//! lifetime. The watchdog's probe is: try to take the same exclusive
//! lock — success means the agent is dead (the OS releases a dead
//! process's locks, even on a crash/kill), failure means it is alive.
//!
//! Why a sidecar file, not the heartbeat file itself: the heartbeat
//! is written atomically (tmp + rename), so a lock held on the
//! heartbeat file would be lost — or block — at every rename. The
//! lock file is never renamed, only locked.
//!
//! Limits (recorded by the spike, cycle 120): the probe answers the
//! liveness question only inside one user account — a service-account
//! watchdog probing a user-session agent's lock file is the same
//! §18.7 unknown as the exe-path snapshot, and anyone with write
//! access to the data dir can delete the lock file. So the lock can
//! complement the snapshot, never silently replace it.

use std::fs::{File, OpenOptions};
use std::path::Path;

/// What the probe found.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LockProbe {
  /// The lock was taken: no live agent holds it (dead, crashed, or
  /// never started).
  Free,
  /// The lock is held: a live agent owns it.
  Held,
  /// The probe itself failed (not an answer about the agent).
  Error,
}

/// Agent side: open (creating) the lock file and take the exclusive
/// lock. The returned `File` must be kept alive for the whole
/// process lifetime — dropping it releases the lock.
pub fn hold_lock(path: &Path) -> Result<File, String> {
  let f = OpenOptions::new()
    .create(true)
    .read(true)
    .write(true)
    .open(path)
    .map_err(|e| format!("open lock file {}: {e}", path.display()))?;
  {
    use fs2::FileExt;
    // try_lock, never the blocking lock: a second holder must fail
    // at once, never hang the agent's startup (a blocking second
    // hold hung the unit test for 60s+ in cycle 120).
    f.try_lock_exclusive().map_err(|e| format!("lock {}: {e}", path.display()))?;
  }
  Ok(f)
}

/// Watchdog side: try to take the exclusive lock. A missing lock
/// file is `Free` (no agent ever held it — same as dead for the
/// launch decision). The probe never blocks: a held lock answers at
/// once.
pub fn probe_lock(path: &Path) -> LockProbe {
  if !path.exists() {
    return LockProbe::Free;
  }
  let f = match OpenOptions::new().read(true).write(true).open(path) {
    Ok(f) => f,
    Err(_) => return LockProbe::Error,
  };
  use fs2::FileExt;
  match f.try_lock_exclusive() {
    Ok(()) => {
      let _ = FileExt::unlock(&f);
      LockProbe::Free
    }
    // A held lock answers `WouldBlock` on Unix — but on Windows a
    // conflicting `LockFileEx` fails with `ERROR_LOCK_VIOLATION`
    // (33), which `std` does NOT map to `WouldBlock`: it is still
    // "the lock is held". Run 5 (cycle 120) proved the naive check
    // wrong: the probe read `Error` on a live-held lock.
    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || is_lock_violation(&e) => LockProbe::Held,
    Err(_) => LockProbe::Error,
  }
}

/// On Windows a conflicting `LockFileEx` fails with
/// `ERROR_LOCK_VIOLATION` (33), which `std` leaves uncategorised —
/// it is still "the lock is held", not a probe failure.
#[cfg(windows)]
fn is_lock_violation(e: &std::io::Error) -> bool {
  e.raw_os_error() == Some(33)
}

#[cfg(not(windows))]
fn is_lock_violation(_e: &std::io::Error) -> bool {
  false
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;

  fn tmpdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("bimo-watchdog-hblock-{name}"));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
  }

  #[test]
  fn missing_file_is_free() {
    let dir = tmpdir("missing");
    assert_eq!(probe_lock(&dir.join("guardian.heartbeat.lock")), LockProbe::Free);
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn held_lock_probes_held_then_free_after_drop() {
    let dir = tmpdir("held");
    let path = dir.join("guardian.heartbeat.lock");
    let held = hold_lock(&path).unwrap();
    assert_eq!(probe_lock(&path), LockProbe::Held);
    drop(held);
    assert_eq!(probe_lock(&path), LockProbe::Free);
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn second_hold_on_same_file_blocks() {
    // Two holders cannot both hold the exclusive lock: the second
    // hold attempt fails instead of silently sharing it.
    let dir = tmpdir("second");
    let path = dir.join("guardian.heartbeat.lock");
    let _held = hold_lock(&path).unwrap();
    assert!(hold_lock(&path).is_err());
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  #[cfg(windows)]
  fn lock_violation_33_is_held() {
    // Run 5 (cycle 120): a conflicting LockFileEx fails with
    // ERROR_LOCK_VIOLATION (33), which std leaves uncategorised —
    // the probe must still read it as "held", never "error".
    assert!(is_lock_violation(&std::io::Error::from_raw_os_error(33)));
    assert!(!is_lock_violation(&std::io::Error::from_raw_os_error(2)));
  }
}
