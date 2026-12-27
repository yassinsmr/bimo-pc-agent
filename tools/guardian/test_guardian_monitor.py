import json, os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger
from guardian_monitor import run_monitored, GuardianStop

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")
def rows(p): return [json.loads(l) for l in open(p)]

def test_normal_task_completes():
    p = tmp(); steps = []
    def fn(ctx):
        for i in range(5):
            ctx.checkpoint(); steps.append(i); time.sleep(0.01)
        return {"steps": len(steps)}
    out = run_monitored(p, "t", "x", fn,
                        heat_provider=lambda: {"cpu_c": 62, "gpu_c": 43},
                        require_heat=True, poll_s=0.02)
    assert out == {"steps": 5}
    assert rows(p)[1]["status"] == "ok"
    assert GuardianLedger.verify(p)[0]

def test_heat_stops_mid_task_and_chain_stays_valid():
    p = tmp(); calls = [0]; reached_end = []
    def heat():
        calls[0] += 1
        return {"cpu_c": 70 if calls[0] <= 2 else 95, "gpu_c": 43}
    def fn(ctx):
        for _ in range(1000):
            ctx.checkpoint(); time.sleep(0.01)
        reached_end.append(1)
    try:
        run_monitored(p, "t", "x", fn, heat_provider=heat, poll_s=0.02)
        assert False
    except GuardianStop as e:
        assert e.reason.startswith("heat: CPU 95")
    assert reached_end == []  # stopped mid-flight, never finished the loop
    end = rows(p)[1]
    assert end["status"] == "stopped" and "heat" in end["stopped"]
    assert GuardianLedger.verify(p)[0]

def test_timeout_stops_mid_task():
    p = tmp()
    def fn(ctx):
        while True:
            ctx.checkpoint(); time.sleep(0.01)
    t0 = time.monotonic()
    try:
        run_monitored(p, "t", "x", fn, poll_s=0.02, max_duration_s=0.15)
        assert False
    except GuardianStop as e:
        assert e.reason.startswith("timeout")
    assert time.monotonic() - t0 < 2  # stopped promptly, not after 20 min
    assert rows(p)[1]["status"] == "stopped"
    assert GuardianLedger.verify(p)[0]

def test_scope_violation_stops_mid_task():
    p = tmp(); checks = [0]
    def scope():
        checks[0] += 1
        return True if checks[0] <= 2 else "unexpected window"
    def fn(ctx):
        for _ in range(1000):
            ctx.checkpoint(); time.sleep(0.01)
    try:
        run_monitored(p, "t", "x", fn, poll_s=0.02, scope_check=scope)
        assert False
    except GuardianStop as e:
        assert e.reason == "scope: unexpected window"
    assert rows(p)[1]["status"] == "stopped"
    assert GuardianLedger.verify(p)[0]

def test_broken_heat_provider_fails_closed():
    p = tmp(); calls = [0]
    def heat():
        calls[0] += 1
        if calls[0] == 1: return {"cpu_c": 62}
        raise RuntimeError("sensor gone")
    def fn(ctx):
        for _ in range(1000):
            ctx.checkpoint(); time.sleep(0.01)
    try:
        run_monitored(p, "t", "x", fn, heat_provider=heat, poll_s=0.02)
        assert False
    except GuardianStop as e:
        assert e.reason.startswith("monitor error")
    assert rows(p)[1]["status"] == "stopped"
    assert GuardianLedger.verify(p)[0]

def test_task_error_recorded_and_reraised():
    p = tmp()
    try:
        run_monitored(p, "t", "x", lambda ctx: 1 / 0, poll_s=0.02)
        assert False
    except ZeroDivisionError:
        assert rows(p)[1]["status"] == "error"
    assert GuardianLedger.verify(p)[0]

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
