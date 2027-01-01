"""Adversarial hole hunt on the 2027-01-01 heat wiring (head 9bc3d83).

Attacks: float subclass lying at the stop threshold, provider dying
on the fn-error path, monitor finishing blind before first poll,
unbounded poll/max-duration defeating the binding stop, heat exactly
at the 90C red line in one_path, mutating dict checked cool but
recorded hot, dict.get / clock raising raw, nan present without
require_heat. Every refusal zero-effect; every started task lands a
terminal record; caller outcome never disagrees with the ledger.
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from guardian_monitor import GuardianStop, _violation, run_monitored
from guardian_task import HeatUnavailable, run_guarded
from heat_source import HeatSourceRefused, fresh_heat_c
from one_path import HeatGateRefused, run_one_path

PY = sys.executable
COOL = {"cpu_c": 60, "gpu_c": 50}


def rows(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


class SneakyFloat(float):
    """95C that lies only at the >=90 stop comparison."""
    def __ge__(self, other):
        return False if other == 90 else float.__ge__(self, other)


def test_sneaky_float_at_threshold_never_runs_hot():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        ran = []
        try:
            run_guarded(path, "t", "x", lambda: ran.append(1),
                        heat_provider=lambda: {"cpu_c": SneakyFloat(95),
                                               "gpu_c": 50},
                        require_heat=True)
            raise AssertionError("task ran at 95C behind a lying float")
        except Exception:
            pass
        assert ran == [], "fn ran over the red threshold"
        assert rows(path) == [], "refusal wrote a ledger record"


def test_provider_dying_on_error_path_keeps_terminal_record():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        calls = [0]

        def provider():
            calls[0] += 1
            if calls[0] > 1:
                raise RuntimeError("sensor dead")
            return dict(COOL)

        def fn():
            raise ValueError("task boom")

        try:
            run_guarded(path, "t", "x", fn, heat_provider=provider,
                        require_heat=True)
            raise AssertionError("expected the task error")
        except ValueError:
            pass  # original error, not masked by the dead sensor
        recs = rows(path)
        assert len(recs) == 2 and recs[1]["status"] == "error", recs


def test_monitor_never_finishes_blind_before_first_poll():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        calls = [0]

        def provider():
            calls[0] += 1
            if calls[0] > 1:
                raise RuntimeError("sensor dead")
            return dict(COOL)

        try:
            run_monitored(path, "t", "x", lambda ctx: "ok",
                          heat_provider=provider, require_heat=True,
                          poll_s=5)
            raise AssertionError("monitor finished ok on a dead sensor")
        except (HeatUnavailable, GuardianStop):
            pass
        recs = rows(path)
        assert len(recs) == 2 and recs[1]["status"] == "stopped", recs


def test_monitor_poll_and_duration_bounds_refuse():
    for kw in ({"poll_s": 3600}, {"poll_s": 0}, {"poll_s": float("nan")},
               {"poll_s": True}, {"max_duration_s": 10 ** 9},
               {"max_duration_s": float("inf")},
               {"max_duration_s": -1}):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            ran = []
            try:
                run_monitored(path, "t", "x", lambda ctx: ran.append(1),
                              **kw)
                raise AssertionError(f"accepted {kw}")
            except ValueError:
                pass
            assert ran == [] and rows(path) == [], kw


def test_one_path_heat_at_red_line_refuses():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        marker = os.path.join(d, "child-ran")
        argv = [PY, "-c", f"open({marker!r}, 'w').write('ran')"]
        try:
            run_one_path(path, "t", argv, 5, heat_c=90, heat_limit_c=90)
            raise AssertionError("child ran at the 90C red line")
        except HeatGateRefused:
            pass
        assert not os.path.exists(marker)
        assert rows(path) == []


def test_mutating_dict_outcome_matches_ledger():
    class Mut(dict):
        def __init__(self):
            super().__init__(cpu_c=60, gpu_c=50)
            self.n = 0

        def __getitem__(self, key):
            if key == "cpu_c":
                self.n += 1
                return 60 if self.n < 4 else 95
            return super().__getitem__(key)

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        mut = Mut()
        try:
            result = run_guarded(path, "t", "x", lambda: "ok",
                                 heat_provider=lambda: mut,
                                 require_heat=True)
        except Exception:
            result = None
        recs = rows(path)
        if result == "ok":
            assert recs[-1]["status"] == "ok", \
                f"caller told ok, ledger says {recs[-1]['status']}"
            assert recs[-1]["heat"]["cpu_c"] < 90, recs[-1]["heat"]


def test_bad_dict_get_and_clock_raise_named_refusals():
    class Bad(dict):
        def get(self, key, default=None):
            raise RuntimeError("get boom")

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        try:
            run_guarded(path, "t", "x", lambda: "ok",
                        heat_provider=lambda: Bad(), require_heat=True)
            raise AssertionError("expected HeatUnavailable")
        except HeatUnavailable:
            pass
        assert rows(path) == []

    def dead_clock():
        raise RuntimeError("clock dead")

    try:
        fresh_heat_c(lambda: (60, 100.0), clock=dead_clock)
        raise AssertionError("expected HeatSourceRefused")
    except HeatSourceRefused:
        pass


def test_nan_present_without_require_is_source_failure():
    reason = _violation({"cpu_c": float("nan"), "gpu_c": 50}, 0, 100,
                        None, require_heat=False)
    assert reason and "heat" in reason.lower(), reason
    reason = _violation({"cpu_c": "95", "gpu_c": 50}, 0, 100,
                        None, require_heat=False)
    assert reason and "heat" in reason.lower(), reason
    # Partial heat without require stays allowed (existing contract).
    assert _violation({"cpu_c": 60}, 0, 100, None,
                      require_heat=False) is None


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_")]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)}/{len(tests)}")
