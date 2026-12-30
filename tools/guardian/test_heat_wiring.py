"""Acceptance: heat source freshness wired into the one path.

Stale, future-dated, raising, or ambiguous heat input refuses before
any ledger intent (zero effect). A fresh reading under the limit runs.
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger
from one_path import HeatGateRefused, run_one_path

PY = sys.executable
OK = [PY, "-c", "pass"]


def ledger_records(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    return DurableLedger.read(path)


def refuses(source, **kw):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        try:
            run_one_path(path, "t", OK, 5, heat_source=source, **kw)
        except HeatGateRefused:
            assert ledger_records(path) == [], "refusal wrote intent"
            return
        raise AssertionError("expected HeatGateRefused")


def test_stale_source_refuses_zero_effect():
    refuses(lambda: (50.0, time.monotonic() - 60))


def test_future_source_refuses_zero_effect():
    refuses(lambda: (50.0, time.monotonic() + 60))


def test_raising_source_refuses_zero_effect():
    def boom():
        raise RuntimeError("sensor gone")
    refuses(boom)


def test_fresh_over_limit_refuses_zero_effect():
    refuses(lambda: (95.0, time.monotonic()))


def test_both_value_and_source_refuses():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        try:
            run_one_path(path, "t", OK, 5, heat_c=50.0,
                         heat_source=lambda: (50.0, time.monotonic()))
        except HeatGateRefused:
            assert ledger_records(path) == []
            return
        raise AssertionError("expected HeatGateRefused")


def test_fresh_under_limit_runs():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        result, feed = run_one_path(
            path, "t", OK, 5,
            heat_source=lambda: (50.0, time.monotonic()))
        assert result.status == "ok", result
        events = [r["event"] for r in ledger_records(path)]
        assert events[0] == "intent" and events[-1] == "end", events


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_")]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)}/{len(tests)}")
