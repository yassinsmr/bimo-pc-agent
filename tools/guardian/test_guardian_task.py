import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger, HeatStop, ScopeError
from guardian_task import run_guarded, HeatUnavailable

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")
def rows(p): return [json.loads(l) for l in open(p)]

def test_wrap_ok_records_duration_and_heat_source():
    p = tmp()
    out = run_guarded(p, "verify-reasonlabs", "bimo-app-hand",
                      lambda: {"present": False},
                      heat_provider=lambda: {"cpu_c": 62, "gpu_c": 43, "source": "g-helper-ui"},
                      require_heat=True)
    assert out == {"present": False}
    r = rows(p)
    assert r[1]["status"] == "ok" and r[1]["duration_ms"] is not None
    assert r[0]["heat"]["source"] == "g-helper-ui"
    assert GuardianLedger.verify(p)[0]

def test_missing_cpu_heat_refuses_measurement():
    p = tmp(); ran = []
    try:
        run_guarded(p, "t", "x", lambda: ran.append(1),
                    heat_provider=lambda: {"cpu_c": None, "gpu_c": 42},
                    require_heat=True)
        assert False
    except HeatUnavailable:
        assert ran == [] and not os.path.exists(p)

def test_exception_recorded_and_reraised():
    p = tmp()
    try:
        run_guarded(p, "t", "x", lambda: 1/0)
        assert False
    except ZeroDivisionError:
        assert rows(p)[1]["status"] == "error"

def test_heat_crossing_during_task_stops():
    p = tmp(); heats = iter([{"cpu_c": 70}, {"cpu_c": 95}])
    try:
        run_guarded(p, "t", "x", lambda: "done",
                    heat_provider=lambda: next(heats))
        assert False
    except HeatStop:
        assert rows(p)[1]["status"] == "stopped"

def test_finish_without_start_refused():
    try:
        GuardianLedger(tmp()).finish("ok"); assert False
    except ScopeError: pass

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
