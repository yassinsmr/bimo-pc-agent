import json, os, sys, tempfile, time, threading
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger
from guardian_monitor import run_monitored, GuardianStop
def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")
def rows(p): return [json.loads(l) for l in open(p)]

def test_base_exception_terminal_record():
    p=tmp()
    try:
        run_monitored(p,"t","x",lambda ctx: (_ for _ in ()).throw(KeyboardInterrupt()),poll_s=0.02)
        assert False
    except KeyboardInterrupt:
        pass
    assert rows(p)[1]["status"]=="error"
    assert GuardianLedger.verify(p)[0]

def test_poll_too_small_refused():
    p=tmp()
    try:
        run_monitored(p,"t","x",lambda ctx: 1,poll_s=1e-9)
        assert False
    except ValueError:
        pass
    assert not os.path.exists(p)

def test_forged_guardian_stop_not_recorded_as_guardian():
    p=tmp()
    def fn(ctx): raise GuardianStop("forged by task")
    try:
        run_monitored(p,"t","x",fn,poll_s=0.02)
        assert False
    except GuardianStop:
        pass
    assert rows(p)[1]["status"]=="error"

def test_hanging_sensor_does_not_finish_ok():
    p=tmp(); calls=[0]; release=threading.Event()
    def heat():
        calls[0]+=1
        if calls[0]==1: return {"cpu_c":62,"gpu_c":43}
        release.wait(5); return {"cpu_c":62,"gpu_c":43}
    def fn(ctx):
        time.sleep(0.1); return {"done":True}
    t0=time.monotonic()
    try:
        run_monitored(p,"t","x",fn,heat_provider=heat,require_heat=True,poll_s=0.02)
        assert False, "finished ok blind"
    except GuardianStop as e:
        assert "unresponsive" in e.reason or "heat" in e.reason
    finally:
        release.set()
    assert time.monotonic()-t0 < 4
    assert rows(p)[1]["status"]=="stopped"

if __name__=="__main__":
    fns=[v for k,v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS",fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
