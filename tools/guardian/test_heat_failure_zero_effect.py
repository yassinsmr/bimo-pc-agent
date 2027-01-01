"""Heat-source failure proof prep (device facts 2027-01-01).

On Yassin's ASUS the CPU reading was live (87C) while the GPU fields
were blank at idle. Blank is Fault/Unknown, never good. Every
missing/blank/stale/implausible heat reading must refuse with zero
effect: no child/fn started, no half-open ledger generation; a
mid-task source failure stops and lands a terminal record naming it.
"""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger
from guardian_monitor import GuardianStop, run_monitored
from guardian_task import HeatUnavailable, run_guarded
from one_path import HeatGateRefused, run_one_path

PY = sys.executable


def rows(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def one_path_refuses(marker_argv, **kw):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        marker = os.path.join(d, "child-ran")
        argv = [PY, "-c",
                f"open({marker!r}, 'w').write('ran')"]
        try:
            run_one_path(path, "t", argv, 5, **kw)
        except HeatGateRefused as exc:
            assert not os.path.exists(marker), "child started on refusal"
            assert not os.path.exists(path) or \
                DurableLedger.read(path) == [], "refusal wrote intent"
            return str(exc)
        raise AssertionError("expected HeatGateRefused")


def test_blank_source_value_refuses_zero_effect():
    for blank in (None, "", "   "):
        msg = one_path_refuses(
            None, heat_source=lambda b=blank: (b, time.monotonic()))
        assert "heat" in msg.lower(), msg


def test_implausible_low_refuses_zero_effect():
    # A running machine never reads 5C; that is a dead/blank sensor
    # dressed as a cool reading, source and bare value alike.
    one_path_refuses(None, heat_source=lambda: (5.0, time.monotonic()))
    one_path_refuses(None, heat_c=5.0)


def test_implausible_high_named_not_just_over_limit():
    msg = one_path_refuses(
        None, heat_source=lambda: (250.0, time.monotonic()))
    assert "implausible" in msg.lower(), msg


def test_source_raising_named_zero_effect():
    def boom():
        raise OSError("nvidia app gone")
    msg = one_path_refuses(None, heat_source=boom)
    assert "heat source failed" in msg, msg


def guarded_refuses(provider):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        ran = []
        try:
            run_guarded(path, "t", "x", lambda: ran.append(1),
                        heat_provider=provider, require_heat=True)
        except HeatUnavailable as exc:
            assert ran == [], "fn ran on heat refusal"
            assert rows(path) == [], "refusal wrote a start record"
            return str(exc)
        raise AssertionError("expected HeatUnavailable")


def test_blank_gpu_refuses_measurement_named():
    # The exact device shape: CPU live, GPU blank at idle.
    msg = guarded_refuses(lambda: {"cpu_c": 87, "gpu_c": None})
    assert "gpu" in msg.lower(), msg


def test_implausible_cpu_refuses_measurement():
    for bad in (0, 5, -10, 250, float("nan"), "87", True):
        guarded_refuses(lambda b=bad: {"cpu_c": b, "gpu_c": 43})


def test_provider_raising_or_nondict_refuses_named():
    def boom():
        raise OSError("sensor gone")
    assert "heat source" in guarded_refuses(boom).lower()
    guarded_refuses(lambda: None)
    guarded_refuses(lambda: "87C")


def test_monitor_mid_task_blank_stops_with_terminal_record():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        calls = [0]

        def heat():
            calls[0] += 1
            if calls[0] <= 2:
                return {"cpu_c": 62, "gpu_c": 43}
            return {"cpu_c": 62, "gpu_c": None}  # GPU goes blank

        def fn(ctx):
            for _ in range(1000):
                ctx.checkpoint()
                time.sleep(0.01)
            raise AssertionError("task ran blind to the end")

        try:
            run_monitored(path, "t", "x", fn, heat_provider=heat,
                          require_heat=True, poll_s=0.02)
            raise AssertionError("expected GuardianStop")
        except GuardianStop as exc:
            assert "heat source" in exc.reason.lower(), exc.reason
            assert "gpu" in exc.reason.lower(), exc.reason
        recs = rows(path)
        assert [r["event"] for r in recs] == ["start", "end"], recs
        assert recs[1]["status"] == "stopped", recs[1]
        assert "gpu" in recs[1]["stopped"].lower(), recs[1]


def test_monitor_mid_task_nan_stops_not_silent_pass():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "ledger.jsonl")
        calls = [0]

        def heat():
            calls[0] += 1
            if calls[0] <= 2:
                return {"cpu_c": 62, "gpu_c": 43}
            return {"cpu_c": float("nan"), "gpu_c": 43}

        def fn(ctx):
            for _ in range(1000):
                ctx.checkpoint()
                time.sleep(0.01)
            raise AssertionError("task ran blind to the end")

        try:
            run_monitored(path, "t", "x", fn, heat_provider=heat,
                          require_heat=True, poll_s=0.02)
            raise AssertionError("expected GuardianStop")
        except GuardianStop as exc:
            assert "heat source" in exc.reason.lower(), exc.reason
        assert rows(path)[1]["status"] == "stopped"


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_")]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)}/{len(tests)}")
