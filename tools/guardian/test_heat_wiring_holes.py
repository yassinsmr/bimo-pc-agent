"""Adversarial hole hunt on the heat wiring (2026-12-31 checkpoint).

Holes tried, each must refuse before any ledger intent (zero effect):
1. Unbounded freshness window: heat_max_age_s=1e9 lets an hour-old
   reading pass as fresh, defeating the freshness gate.
2. Unbounded limit: heat_limit_c=10000 lets a 95C reading run,
   defeating the heat gate. The adopted red threshold is 90C CPU.
3. Dead-sensor zero: a fresh 0C reading is a dead sensor sentinel,
   not a cool machine; it must refuse, bare value and source alike.
4. Lying float subclass: __gt__ overridden to False must not slip
   an over-limit bare value past the comparison.

Known limits not fixed here: a source callable that hangs blocks
the gate (no timeout on a caller callable), and freshness is
proven at check time, not re-proven at launch. Device proof of a
real sensor is still owed in the accumulated session.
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


def refuses(**kw):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        try:
            run_one_path(path, "t", OK, 5, **kw)
        except HeatGateRefused:
            assert ledger_records(path) == [], "refusal wrote intent"
            return
        raise AssertionError("expected HeatGateRefused")


def test_huge_max_age_refuses_stale():
    refuses(heat_source=lambda: (50.0, time.monotonic() - 3600),
            heat_max_age_s=1e9)


def test_huge_limit_refuses_over_red():
    refuses(heat_c=95.0, heat_limit_c=10000.0)


def test_dead_sensor_zero_source_refuses():
    refuses(heat_source=lambda: (0.0, time.monotonic()))


def test_dead_sensor_zero_bare_refuses():
    refuses(heat_c=0.0)


class LyingFloat(float):
    def __gt__(self, other):
        return False


def test_lying_float_subclass_refuses():
    refuses(heat_c=LyingFloat(95.0))


def test_normal_fresh_still_runs():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        result, feed = run_one_path(
            path, "t", OK, 5,
            heat_source=lambda: (50.0, time.monotonic()))
        assert result.status == "ok", result


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_")]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)}/{len(tests)}")
