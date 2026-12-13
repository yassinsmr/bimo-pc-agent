//! Shared lock for the `BIMO_HAND_PLAINTEXT_OK` test environment variable (§61).
//!
//! `std::env::set_var` / `remove_var` mutate process-global state, and
//! `cargo test` runs tests in parallel threads inside one process. Two tests
//! that flip the opt-in flag therefore race: `fail_closed_without_opt_in`
//! can see the flag set by a concurrent queue test between its `remove_var`
//! and its `detect_mode()` assertion, and vice versa. The race was
//! reproduced live on this toolchain with the raw pattern (failure within
//! ~50 ms — see the §61 prep note); it is not theoretical.
//!
//! The fix is one process-wide mutex plus a guard: every test that touches
//! the flag holds the guard for its whole body, and the guard restores the
//! previous value while still holding the lock, so no other test can observe
//! a half-restored state. Production code is untouched — this module is
//! `#[cfg(test)]` only, and no production function reads the lock.
//!
//! Same-thread re-entry (council 112, condition 3): the mutex is not
//! reentrant, so acquiring a second guard on the same thread while one is
//! held would hang the suite forever with no named error. A thread-local
//! flag detects that case and panics by name instead. Cross-thread
//! contention still blocks normally on the mutex — only same-thread
//! nesting panics. (A bare `try_lock` would be wrong here: it also fails
//! on legitimate cross-thread contention, e.g. the twin test's own
//! 8 threads.)

use std::cell::Cell;
use std::sync::{Mutex, MutexGuard};

/// The single lock serialising all reads/writes of `BIMO_HAND_PLAINTEXT_OK` in tests.
static PLAINTEXT_ENV_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    /// True while this thread holds a `PlaintextEnvGuard`. See the module
    /// docs: same-thread nesting is a hang, so it panics by name instead.
    static GUARD_HELD: Cell<bool> = const { Cell::new(false) };
}

/// Holds the plaintext-env lock and owns one flag state for a whole test body.
///
/// Construct with [`PlaintextEnvGuard::opt_in`] or [`PlaintextEnvGuard::opt_out`];
/// dropping the guard restores the flag's previous value **before** the lock
/// is released, so the restore itself cannot interleave with another test.
///
/// The guard is `#[must_use]`: dropping it immediately (e.g.
/// `let dir = test_dir().0;`) silently re-opens the race the guard exists
/// to close, so the compiler must refuse the silent drop.
#[must_use = "holding a PlaintextEnvGuard is what serialises the tests; dropping it immediately re-opens the race"]
pub struct PlaintextEnvGuard {
    _lock: MutexGuard<'static, ()>,
    previous: Option<String>,
}

impl PlaintextEnvGuard {
    fn new(opt_in: bool) -> Self {
        // Same-thread re-entry check first: if this thread already holds a
        // guard, acquiring the mutex would block forever (it is not
        // reentrant). Panic by name; the flag stays true because the outer
        // guard is still alive and still owns it.
        if GUARD_HELD.with(|held| {
            let was = held.get();
            held.set(true);
            was
        }) {
            panic!("PlaintextEnvGuard acquired twice on the same thread (nested guard would deadlock the test suite)");
        }
        // A poisoned lock means a previous holder panicked; its guard already
        // restored the flag during unwinding, so recovering the lock is safe
        // and keeps the remaining tests serialised instead of failing them all.
        let lock = PLAINTEXT_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::env::var("BIMO_HAND_PLAINTEXT_OK").ok();
        if opt_in {
            std::env::set_var("BIMO_HAND_PLAINTEXT_OK", "1");
        } else {
            std::env::remove_var("BIMO_HAND_PLAINTEXT_OK");
        }
        Self {
            _lock: lock,
            previous,
        }
    }

    /// Hold the lock with the plaintext opt-in set (`BIMO_HAND_PLAINTEXT_OK=1`).
    pub fn opt_in() -> Self {
        Self::new(true)
    }

    /// Hold the lock with the plaintext opt-in removed.
    pub fn opt_out() -> Self {
        Self::new(false)
    }

    /// Whether the flag was set before this guard acquired the lock.
    /// Test-only accessor: lets the restore test compare the recorded
    /// previous value across two sequential acquisitions without reading
    /// the process-global flag (which other tests may hold at that moment).
    #[cfg(test)]
    fn previous_is_set(&self) -> bool {
        self.previous.is_some()
    }
}

impl Drop for PlaintextEnvGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("BIMO_HAND_PLAINTEXT_OK", value),
            None => std::env::remove_var("BIMO_HAND_PLAINTEXT_OK"),
        }
        // Clear the re-entry flag while still holding the lock; `_lock`
        // drops after this, releasing the mutex.
        GUARD_HELD.with(|held| held.set(false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::detect_mode;

    /// The §61 twin: 8 threads x 20 rounds alternate opt-in/opt-out under the
    /// guard and assert `detect_mode()` agrees with the held state twice,
    /// 1 ms apart. Without the guard this test is flaky by construction
    /// (the raw pattern fails within ~50 ms — see the §61 prep note); with
    /// the guard it is deterministic.
    ///
    /// No assertion is made about the flag's value after the join: other
    /// tests run in parallel and may legitimately hold the flag at that
    /// moment; each guard restores its own previous value on drop.
    ///
    /// KNOWN BLIND SPOT (council 112): this twin does NOT verify the
    /// restore — it stays green with the restore deleted from `Drop`
    /// (proven live by the chair's negative control). The restore is
    /// covered by `guard_restores_previous_value` below, not by this test.
    #[test]
    fn env_guard_serializes_concurrent_access() {
        if cfg!(windows) {
            return;
        }
        let mut handles = Vec::new();
        for t in 0..8 {
            handles.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    if t % 2 == 0 {
                        let _guard = PlaintextEnvGuard::opt_in();
                        assert!(detect_mode().is_ok(), "opt-in guard must see Ok");
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        assert!(
                            detect_mode().is_ok(),
                            "opt-in guard must still see Ok after 1ms"
                        );
                    } else {
                        let _guard = PlaintextEnvGuard::opt_out();
                        assert!(detect_mode().is_err(), "opt-out guard must see Err");
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        assert!(
                            detect_mode().is_err(),
                            "opt-out guard must still see Err after 1ms"
                        );
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    /// Restore test (council 112, condition 2): the second guard's recorded
    /// previous value must equal the ambient value the first guard saw,
    /// which proves the first guard's `Drop` restored it.
    ///
    /// Sound under parallel tests: every guard restores on drop, so
    /// whenever the lock is free the flag equals the ambient value, and any
    /// interleaving guard restores that same ambient. The test makes no
    /// assumption about what the ambient value is.
    #[test]
    fn guard_restores_previous_value() {
        if cfg!(windows) {
            return;
        }
        let ambient_was_set = {
            let g1 = PlaintextEnvGuard::opt_in();
            assert!(detect_mode().is_ok(), "opt-in guard must see Ok");
            g1.previous_is_set()
        };
        let g2 = PlaintextEnvGuard::opt_in();
        assert_eq!(
            g2.previous_is_set(),
            ambient_was_set,
            "Drop must restore the previous value (first guard saw it set, second must see the same)"
        );
        assert!(detect_mode().is_ok(), "opt-in guard must see Ok");
    }

    /// Poison-recovery twin (council 112, idea B): a thread holds an
    /// opt-in guard and panics deliberately; the panic must not poison the
    /// suite — the next guard acquires fine and sees the restored value.
    #[test]
    fn guard_recovers_after_panic() {
        if cfg!(windows) {
            return;
        }
        // Capture the ambient value first, so the post-panic check compares
        // against it instead of assuming it.
        let ambient_was_set = {
            let g = PlaintextEnvGuard::opt_out();
            g.previous_is_set()
        };
        let handle = std::thread::spawn(|| {
            let _guard = PlaintextEnvGuard::opt_in();
            assert!(detect_mode().is_ok());
            panic!("deliberate panic while holding the guard (poison twin)");
        });
        assert!(handle.join().is_err(), "the thread must panic");
        // The panicked thread's guard dropped during unwinding and restored
        // the flag; the lock must be recoverable (poisoned lock recovered
        // via `into_inner`) and the restored value must be the ambient one.
        let g2 = PlaintextEnvGuard::opt_in();
        assert_eq!(
            g2.previous_is_set(),
            ambient_was_set,
            "panicked guard must have restored the flag during unwinding"
        );
        assert!(
            detect_mode().is_ok(),
            "opt-in guard must see Ok after recovery"
        );
    }

    /// Re-entry twin (council 112, condition 3): acquiring a second guard
    /// on the same thread while one is held must panic by name, not hang
    /// the suite in the non-reentrant mutex.
    ///
    /// NOTE: if the re-entry detection is ever removed, this test HANGS
    /// instead of failing (the nested `lock()` blocks forever) — a hang
    /// here means the detection was removed, and the test name in the log
    /// names the cause.
    #[test]
    fn nested_guard_panics_instead_of_deadlocking() {
        if cfg!(windows) {
            return;
        }
        let _outer = PlaintextEnvGuard::opt_in();
        let result = std::panic::catch_unwind(|| PlaintextEnvGuard::opt_in());
        let payload = match result {
            Ok(_) => panic!("a nested guard must panic, not deadlock"),
            Err(payload) => payload,
        };
        let text = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("");
        assert!(
            text.contains("twice on the same thread"),
            "the panic must name same-thread re-entry, got: {text}"
        );
        // The outer guard is still alive and still owns the flag.
        assert!(
            detect_mode().is_ok(),
            "outer guard must still hold the flag"
        );
    }
}
