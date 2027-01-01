"""Tests for isolated_callback: blocking neighbour cannot stall caller."""
import os
import sys
import time

from isolated_callback import (CallbackFailed, CircuitBreaker, CircuitOpen,
                               run_isolated)


def fast(x):
    return x * 2


def blocker():
    time.sleep(30)
    return "never"


def thrower():
    raise ValueError("boom")


def touch(path):
    with open(path, "w") as fh:
        fh.write("ran")
    return True


def test_fast_returns_value():
    breaker = CircuitBreaker()
    assert run_isolated(fast, (21,), timeout_s=2.0, breaker=breaker) == 42
    assert breaker.state == "closed" and breaker.failures == 0


def test_blocking_is_cut_and_caller_continues():
    breaker = CircuitBreaker(failure_threshold=3)
    start = time.monotonic()
    try:
        run_isolated(blocker, timeout_s=0.3, breaker=breaker)
        raise AssertionError("blocking callback was not cut")
    except CallbackFailed:
        pass
    elapsed = time.monotonic() - start
    assert elapsed < 3.0, f"caller stalled {elapsed:.1f}s"
    assert breaker.failures == 1 and breaker.state == "closed"


def test_throwing_is_recorded_failure_not_crash():
    breaker = CircuitBreaker()
    try:
        run_isolated(thrower, timeout_s=2.0, breaker=breaker)
        raise AssertionError("throwing callback did not fail")
    except CallbackFailed as exc:
        assert "boom" in str(exc)
    assert breaker.failures == 1


def test_breaker_opens_and_refuses_without_running(tmp_path=None):
    import tempfile
    breaker = CircuitBreaker(failure_threshold=2)
    for _ in range(2):
        try:
            run_isolated(thrower, timeout_s=2.0, breaker=breaker)
        except CallbackFailed:
            pass
    assert breaker.state == "open"
    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "ran")
        try:
            run_isolated(touch, (marker,), timeout_s=2.0, breaker=breaker)
            raise AssertionError("open circuit ran the callback")
        except CircuitOpen:
            pass
        assert not os.path.exists(marker), "refused callback still ran"


def test_half_open_trial_success_closes():
    now = [1000.0]
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=30.0,
                             clock=lambda: now[0])
    try:
        run_isolated(thrower, timeout_s=2.0, breaker=breaker)
    except CallbackFailed:
        pass
    assert breaker.state == "open"
    try:
        run_isolated(fast, (1,), timeout_s=2.0, breaker=breaker)
        raise AssertionError("open circuit allowed a call early")
    except CircuitOpen:
        pass
    now[0] += 31.0
    assert run_isolated(fast, (3,), timeout_s=2.0, breaker=breaker) == 6
    assert breaker.state == "closed" and breaker.failures == 0


def test_half_open_trial_failure_reopens():
    now = [1000.0]
    breaker = CircuitBreaker(failure_threshold=1, reset_after_s=30.0,
                             clock=lambda: now[0])
    for _ in range(2):
        try:
            run_isolated(thrower, timeout_s=2.0, breaker=breaker)
        except CallbackFailed:
            pass
        now[0] += 31.0
    assert breaker.state == "open"


if __name__ == "__main__":
    if sys.platform == "win32":
        # Fork warden refuses zero-effect on Windows; every call
        # below would be that same refusal, so prove it once here
        # (job-object isolation is covered by the windows tests).
        ran = []
        try:
            run_isolated(lambda: ran.append(1), timeout_s=1.0)
            raise AssertionError("win32 warden ran the callback")
        except CallbackFailed:
            pass
        assert ran == []
        print("isolated_callback win32 refusal 1/1")
        raise SystemExit(0)
    test_fast_returns_value()
    test_blocking_is_cut_and_caller_continues()
    test_throwing_is_recorded_failure_not_crash()
    test_breaker_opens_and_refuses_without_running()
    test_half_open_trial_success_closes()
    test_half_open_trial_failure_reopens()
    print("isolated_callback 6/6")
