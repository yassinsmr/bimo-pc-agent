"""Adversarial holes for isolated_callback (2027-01-01 hunt).

Failing-first: every test here was run against the pre-fix module;
the count that failed is recorded in the commit/card. Pins that
already held are named as pins in the report, not claimed as holes.
Linux only (fork/subreaper warden); win32 refusal is covered by
test_isolated_callback.py.
"""
import os
import signal
import sys
import tempfile
import threading
import time

import isolated_callback
from isolated_callback import (CallbackFailed, CircuitBreaker, CircuitOpen,
                               run_isolated)


def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


def _kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except Exception:
        pass


def _wait_dead(pid, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.02)
    return not _alive(pid)


def _touch(path):
    with open(path, "w") as fh:
        fh.write("ran")
    return True


def _sleeper(seconds=30):
    time.sleep(seconds)
    return "never"


def _expect_failed(fn, **kw):
    try:
        run_isolated(fn, **kw)
    except CallbackFailed as exc:
        return exc
    raise AssertionError("expected CallbackFailed")


# --- malformed inputs: refuse pre-fork, zero effect -------------------

def test_malformed_timeout_refused_zero_effect():
    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "ran")
        for bad in (float("nan"), float("inf"), -1.0, 0, 0.0, "1",
                    True, None, 10 ** 9, [1]):
            try:
                run_isolated(_touch, (marker,), timeout_s=bad)
                raise AssertionError(f"timeout {bad!r} accepted")
            except ValueError:
                pass
            assert not os.path.exists(marker), f"timeout {bad!r} ran fn"


def test_malformed_call_refused_zero_effect():
    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "ran")
        bad_calls = [
            (42, (), None),                      # fn not callable
            (_touch, marker, None),              # args bare string
            (_touch, [marker], None),            # args list, not tuple
            (_touch, (marker,), [("x", 1)]),     # kwargs not dict
            (_touch, (marker,), {1: "x"}),       # kwargs key not str
            (_touch, (marker,), {"": 1}),        # kwargs key empty
        ]
        for fn, args, kwargs in bad_calls:
            try:
                run_isolated(fn, args, kwargs=kwargs, timeout_s=1.0)
                raise AssertionError(f"call {fn!r} {args!r} accepted")
            except ValueError:
                pass
            assert not os.path.exists(marker), "malformed call ran fn"
        try:
            run_isolated(_touch, (marker,), timeout_s=1.0,
                         breaker=object())
            raise AssertionError("fake breaker accepted")
        except ValueError:
            pass
        assert not os.path.exists(marker)


def test_breaker_params_validated():
    for kw in ({"failure_threshold": 0}, {"failure_threshold": True},
               {"failure_threshold": 2.5}, {"failure_threshold": "3"},
               {"reset_after_s": -1}, {"reset_after_s": float("nan")},
               {"reset_after_s": float("inf")},
               {"reset_after_s": "30"}, {"clock": 42}):
        try:
            CircuitBreaker(**kw)
            raise AssertionError(f"breaker params {kw} accepted")
        except ValueError:
            pass


def test_bad_clock_return_does_not_wedge_breaker():
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=0.0,
                             clock=lambda: float("nan"))
    _expect_failed(lambda: (_ for _ in ()).throw(ValueError("x")),
                   timeout_s=1.0, breaker=breaker)
    assert breaker.state == "open"
    # reset_after 0: a trial must be allowed, not wedged by nan clock
    assert run_isolated(lambda: 7, timeout_s=1.0, breaker=breaker) == 7
    assert breaker.state == "closed"


def test_half_open_trial_not_consumed_by_malformed_call():
    now = [1000.0]
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=30.0,
                             clock=lambda: now[0])
    _expect_failed(lambda: (_ for _ in ()).throw(ValueError("x")),
                   timeout_s=1.0, breaker=breaker)
    now[0] += 31.0
    try:
        run_isolated(lambda: 1, timeout_s=float("nan"), breaker=breaker)
        raise AssertionError("nan timeout accepted")
    except ValueError:
        pass
    assert breaker.state == "open", "malformed call consumed the trial"
    assert run_isolated(lambda: 5, timeout_s=1.0, breaker=breaker) == 5
    assert breaker.state == "closed"


def test_fork_failure_records_failure_not_stuck_half_open():
    now = [1000.0]
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=30.0,
                             clock=lambda: now[0])
    _expect_failed(lambda: (_ for _ in ()).throw(ValueError("x")),
                   timeout_s=1.0, breaker=breaker)
    now[0] += 31.0
    real_fork = os.fork

    def boom():
        raise OSError("fork refused")

    os.fork = boom
    try:
        _expect_failed(lambda: 1, timeout_s=1.0, breaker=breaker)
    finally:
        os.fork = real_fork
    assert breaker.state == "open", f"breaker stuck in {breaker.state}"
    now[0] += 31.0
    assert run_isolated(lambda: 9, timeout_s=1.0, breaker=breaker) == 9


def test_subreaper_failure_refuses_before_running():
    real_prctl = isolated_callback._prctl

    def fake_prctl(option, arg):
        if option == 36:  # PR_SET_CHILD_SUBREAPER
            return False
        return real_prctl(option, arg)

    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "ran")
        isolated_callback._prctl = fake_prctl
        try:
            exc = _expect_failed(_touch, args=(marker,), timeout_s=1.0)
        finally:
            isolated_callback._prctl = real_prctl
        assert not os.path.exists(marker), \
            "callback ran without subreaper containment"
        assert "subreaper" in str(exc)


# --- result channel: plain data only, capped, no pickle execution ----

class _Evil:
    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        return (_touch, (self.marker,))


def test_evil_reduce_result_never_executes():
    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "pwned")
        _expect_failed(lambda: _Evil(marker), timeout_s=1.0)
        assert not os.path.exists(marker), \
            "result __reduce__ executed outside the callback child"


def test_non_plain_result_refused_clearly():
    for value in (object(), lambda: 1, {"k": object()}, [object()]):
        exc = _expect_failed(lambda v=value: v, timeout_s=1.0)
        assert "plain" in str(exc), f"unclear refusal: {exc}"


def test_plain_result_round_trip():
    value = {"a": [1, 2.5, "x", None, True, b"bytes", (3, 4)],
             7: {1, 2}, "f": float("inf")}
    got = run_isolated(lambda: value, timeout_s=1.0)
    assert got == value
    assert type(got["a"][6]) is tuple and type(got[7]) is set


def test_large_result_capped():
    start = time.monotonic()
    exc = _expect_failed(lambda: "x" * (5 * 1024 * 1024), timeout_s=5.0)
    assert time.monotonic() - start < 3.0
    assert "large" in str(exc) or "plain" in str(exc)


def test_deep_nesting_result_refused_not_crash():
    def deep():
        value = []
        cur = value
        for _ in range(500):
            nxt = []
            cur.append(nxt)
            cur = nxt
        return value
    _expect_failed(deep, timeout_s=2.0)


def test_huge_error_message_truncated():
    def thrower():
        raise ValueError("y" * (1024 * 1024))
    exc = _expect_failed(thrower, timeout_s=2.0)
    assert len(str(exc)) < 5000, f"error message {len(str(exc))} chars"


def test_pipe_garbage_flood_fails_fast():
    def flood():
        for name in os.listdir("/proc/self/fd"):
            fd = int(name)
            if fd > 2:
                try:
                    os.write(fd, b"G" * (5 * 1024 * 1024))
                except OSError:
                    pass
        return "ok"
    start = time.monotonic()
    _expect_failed(flood, timeout_s=5.0)
    assert time.monotonic() - start < 2.5, "garbage flood not cut fast"


# --- child environment: fds, env, stdio, rlimits ----------------------

def test_inherited_fd_not_readable_by_callback():
    with tempfile.TemporaryDirectory() as tmp:
        secret = os.path.join(tmp, "secret")
        with open(secret, "w") as fh:
            fh.write("topsecret")
        fd = os.open(secret, os.O_RDONLY)
        try:
            def read_fd():
                try:
                    return os.read(fd, 100).decode()
                except OSError:
                    return "closed"
            assert run_isolated(read_fd, timeout_s=1.0) == "closed"
        finally:
            os.close(fd)


def test_env_scrubbed_allowlist_only():
    os.environ["ISOLATED_CALLBACK_SECRET"] = "hunter2"
    try:
        def probe():
            return (os.environ.get("ISOLATED_CALLBACK_SECRET"),
                    bool(os.environ.get("PATH")))
        assert run_isolated(probe, timeout_s=1.0) == (None, True)
        # explicit env is the caller's choice and is honoured
        assert run_isolated(
            probe, timeout_s=1.0,
            env={"ISOLATED_CALLBACK_SECRET": "given",
                 "PATH": "/usr/bin"}) == ("given", True)
        try:
            run_isolated(probe, timeout_s=1.0, env={"BAD=KEY": "x"})
            raise AssertionError("malformed env accepted")
        except ValueError:
            pass
    finally:
        del os.environ["ISOLATED_CALLBACK_SECRET"]


def test_stdio_is_devnull():
    def probe():
        return [os.fstat(fd).st_rdev for fd in (0, 1, 2)]
    assert run_isolated(probe, timeout_s=1.0) == [os.makedev(1, 3)] * 3


def test_rlimits_applied():
    def probe():
        import resource
        return (resource.getrlimit(resource.RLIMIT_CORE)[0],
                resource.getrlimit(resource.RLIMIT_CPU)[0],
                resource.getrlimit(resource.RLIMIT_NOFILE)[0])
    core, cpu, nofile = run_isolated(probe, timeout_s=1.0)
    assert core == 0
    assert 0 < cpu <= 10
    assert nofile <= 4096


# --- warden death / stop / parent interrupt: no survivor --------------

def _pidfile_callback(path, action):
    def cb():
        with open(path, "w") as fh:
            fh.write(f"{os.getpid()} {os.getppid()}")
        action()
        time.sleep(30)
        return "never"
    return cb


def test_callback_killing_warden_does_not_survive():
    with tempfile.TemporaryDirectory() as tmp:
        pidfile = os.path.join(tmp, "pids")
        cb = _pidfile_callback(
            pidfile, lambda: os.kill(os.getppid(), signal.SIGKILL))
        _expect_failed(cb, timeout_s=2.0)
        with open(pidfile) as fh:
            child_pid = int(fh.read().split()[0])
        try:
            assert _wait_dead(child_pid), \
                "callback survived killing its warden"
        finally:
            _kill(child_pid)


def test_stopped_warden_callback_does_not_survive():
    with tempfile.TemporaryDirectory() as tmp:
        pidfile = os.path.join(tmp, "pids")
        cb = _pidfile_callback(pidfile, lambda: None)

        def stop_warden():
            for _ in range(100):
                if os.path.exists(pidfile):
                    break
                time.sleep(0.02)
            with open(pidfile) as fh:
                warden_pid = int(fh.read().split()[1])
            os.kill(warden_pid, signal.SIGSTOP)

        threading.Thread(target=stop_warden, daemon=True).start()
        start = time.monotonic()
        _expect_failed(cb, timeout_s=0.5)
        assert time.monotonic() - start < 6.0, "parent hung on stopped warden"
        with open(pidfile) as fh:
            child_pid = int(fh.read().split()[0])
        try:
            assert _wait_dead(child_pid), \
                "callback survived stopped-warden kill"
        finally:
            _kill(child_pid)


def test_parent_interrupt_kills_callback_and_records_failure():
    with tempfile.TemporaryDirectory() as tmp:
        pidfile = os.path.join(tmp, "pids")
        cb = _pidfile_callback(pidfile, lambda: None)
        breaker = CircuitBreaker(failure_threshold=1)
        timer = threading.Timer(
            0.4, lambda: os.kill(os.getpid(), signal.SIGINT))
        timer.start()
        try:
            run_isolated(cb, timeout_s=10.0, breaker=breaker)
            raise AssertionError("interrupt swallowed")
        except KeyboardInterrupt:
            pass
        finally:
            timer.cancel()
        with open(pidfile) as fh:
            child_pid = int(fh.read().split()[0])
        try:
            assert _wait_dead(child_pid), "callback survived parent interrupt"
        finally:
            _kill(child_pid)
        assert breaker.state == "open", \
            f"interrupt left breaker {breaker.state}, trial wedged"


# --- pins: behaviour that must keep holding ---------------------------

def test_daemon_grandchild_swept_on_ok():
    with tempfile.TemporaryDirectory() as tmp:
        pidfile = os.path.join(tmp, "daemon")

        def cb():
            if os.fork() == 0:
                os.setsid()
                if os.fork() == 0:
                    with open(pidfile, "w") as fh:
                        fh.write(str(os.getpid()))
                    time.sleep(30)
                os._exit(0)
            os.wait()
            for _ in range(100):
                if os.path.exists(pidfile):
                    break
                time.sleep(0.02)
            return "ok"

        assert run_isolated(cb, timeout_s=3.0) == "ok"
        with open(pidfile) as fh:
            daemon_pid = int(fh.read())
        try:
            assert _wait_dead(daemon_pid), "daemon grandchild survived ok"
        finally:
            _kill(daemon_pid)


def test_forked_sleeper_swept_on_ok():
    with tempfile.TemporaryDirectory() as tmp:
        pidfile = os.path.join(tmp, "sleeper")

        def cb():
            pid = os.fork()
            if pid == 0:
                with open(pidfile, "w") as fh:
                    fh.write(str(os.getpid()))
                time.sleep(30)
                os._exit(0)
            return "ok"

        assert run_isolated(cb, timeout_s=3.0) == "ok"
        with open(pidfile) as fh:
            sleeper_pid = int(fh.read())
        try:
            assert _wait_dead(sleeper_pid), "forked sleeper survived ok"
        finally:
            _kill(sleeper_pid)


def test_sigterm_ignoring_callback_cut_by_kill():
    def cb():
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(30)
    start = time.monotonic()
    _expect_failed(cb, timeout_s=0.3)
    assert time.monotonic() - start < 3.0


def test_inherited_sigterm_ignore_reset_in_child():
    old = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        start = time.monotonic()
        _expect_failed(_sleeper, timeout_s=0.2)
        elapsed = time.monotonic() - start
    finally:
        signal.signal(signal.SIGTERM, old)
    assert elapsed < 0.9, \
        f"inherited SIGTERM ignore delayed cut to {elapsed:.2f}s"


def test_child_self_kill_and_exit_are_failures():
    _expect_failed(lambda: os.kill(os.getpid(), signal.SIGKILL),
                   timeout_s=1.0)
    _expect_failed(lambda: os._exit(3), timeout_s=1.0)
    exc = _expect_failed(lambda: (_ for _ in ()).throw(SystemExit(2)),
                         timeout_s=1.0)
    assert "SystemExit" in str(exc)


def test_callback_exec_sleep_cut():
    start = time.monotonic()
    _expect_failed(lambda: os.execv("/bin/sleep", ["sleep", "30"]),
                   timeout_s=0.3)
    assert time.monotonic() - start < 3.0


def test_callback_closing_all_fds_fails_not_hangs():
    def cb():
        for name in os.listdir("/proc/self/fd"):
            fd = int(name)
            if fd > 2:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return "ok"
    start = time.monotonic()
    _expect_failed(cb, timeout_s=2.0)
    assert time.monotonic() - start < 3.0


def test_half_open_single_trial_under_concurrency():
    now = [1000.0]
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=30.0,
                             clock=lambda: now[0])
    breaker.record_failure()
    now[0] += 31.0
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(breaker.allow()))
        for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1, f"{results.count(True)} trials allowed"


if __name__ == "__main__":
    if sys.platform == "win32":
        print("isolated_callback holes: win32 refusal covered elsewhere")
        raise SystemExit(0)
    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith("test_") and callable(obj)]
    failures = []
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except BaseException as exc:  # noqa: BLE001 - report every hole
            failures.append(name)
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"isolated_callback holes {len(tests) - len(failures)}/{len(tests)}")
    raise SystemExit(1 if failures else 0)
