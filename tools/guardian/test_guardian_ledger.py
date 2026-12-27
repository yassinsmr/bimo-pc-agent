import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger, ScopeError, HeatStop

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def test_happy_path():
    p = tmp(); g = GuardianLedger(p)
    g.start("verify-reasonlabs", actor="bimo-app-hand", heat={"cpu_c":62,"gpu_c":43})
    g.finish({"reasonlabs_present": False}, heat={"cpu_c":64,"gpu_c":43})
    lines = [json.loads(l) for l in open(p)]
    assert [l["event"] for l in lines] == ["start","end"]
    assert lines[0]["scope"] == "read-only" and lines[1]["status"] == "ok"
    assert GuardianLedger.verify(p)[0]

def test_write_scope_refused():
    g = GuardianLedger(tmp())
    try: g.start("delete-file", actor="x", scope="write"); assert False
    except ScopeError: pass

def test_heat_stop():
    g = GuardianLedger(tmp())
    try: g.start("t", actor="x", heat={"cpu_c":95}); assert False
    except HeatStop: pass

def test_error_and_stop_recorded():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x")
    g.finish(None, error="window mismatch")
    g.start("t2", actor="x"); g.finish(None, stopped="heat")
    sts = [json.loads(l)["status"] for l in open(p) if '"end"' in l]
    assert sts == ["error","stopped"]

def test_tamper_detected():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x"); g.finish("ok")
    data = open(p).read().replace('"ok"', '"forged"'); open(p,"w").write(data)
    assert not GuardianLedger.verify(p)[0]

def test_append_only_across_instances():
    p = tmp(); GuardianLedger(p).start("a", actor="x")
    g = GuardianLedger(p); g.start("b", actor="x"); g.finish("ok")
    assert GuardianLedger.verify(p)[0]
    assert len(open(p).readlines()) == 3

if __name__ == "__main__":
    fns = [v for k,v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
