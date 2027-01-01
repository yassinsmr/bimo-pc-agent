import hashlib, json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger, ScopeError, HeatStop

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def refused(fn):
    try: fn()
    except (ScopeError, HeatStop): return True
    return False

def test_malformed_heat_never_starts():
    for heat in ({"cpu_c": float("nan")}, {"cpu_c": float("inf")},
                 {"gpu_c": "95"}, {"cpu_c": True}, {"cpu_c": -999},
                 {"cpu_c": 9999}, [95], "hot"):
        p = tmp()
        assert refused(lambda: GuardianLedger(p).start("t", actor="x", heat=heat)), heat
        assert not os.path.exists(p) or open(p).read() == ""  # zero effect

def test_finish_over_heat_threshold_not_ok():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x")
    rec = g.finish("ok", heat={"cpu_c": 95})
    assert rec["status"] == "stopped" and rec["stopped"]
    assert GuardianLedger.verify(p)[0]

def test_double_start_refused_no_orphan():
    p = tmp(); g = GuardianLedger(p); g.start("a", actor="x")
    assert refused(lambda: g.start("b", actor="x"))
    g.finish("ok")
    assert [json.loads(l)["event"] for l in open(p)] == ["start", "end"]
    assert GuardianLedger.verify(p)[0]

def test_interleaved_instances_keep_one_chain():
    p = tmp(); g1, g2 = GuardianLedger(p), GuardianLedger(p)
    g1.start("a", actor="x"); g2.start("b", actor="x")
    g1.finish("ok"); g2.finish("ok")
    assert GuardianLedger.verify(p)[0]

def test_corrupt_existing_ledger_refused_not_crash():
    for content in ('{"event":"start","hash":"abc"}\n{"event":"en',
                    '{"event":"start"}\n', 'not json\n'):
        p = tmp(); open(p, "w").write(content)
        assert refused(lambda: GuardianLedger(p)), content

def test_append_onto_tampered_chain_refused():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x"); g.finish("ok")
    data = open(p).read().replace('"ok"', '"forged"'); open(p, "w").write(data)
    assert refused(lambda: GuardianLedger(p).start("t2", actor="x"))
    assert len(open(p).readlines()) == 2  # nothing appended

def test_verify_never_crashes_and_rejects_forgery():
    assert not GuardianLedger.verify("/nonexistent/x.jsonl")[0]
    p = tmp(); open(p, "w").write('{"event":"start"}\n')
    assert not GuardianLedger.verify(p)[0]
    # correct hash chain but end without start + write scope + ok status
    p = tmp(); rec = {"event": "end", "task_id": "x", "status": "ok",
                      "scope": "write", "prev": "GENESIS"}
    rec["hash"] = hashlib.sha256(
        ("GENESIS" + json.dumps(rec, sort_keys=True)).encode()).hexdigest()
    open(p, "w").write(json.dumps(rec) + "\n")
    assert not GuardianLedger.verify(p)[0]
    # duplicate keys hiding a forged status
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x"); g.finish("ok")
    lines = open(p).readlines()
    lines[1] = lines[1].replace('"status": "ok"', '"status": "error", "status": "ok"')
    open(p, "w").writelines(lines)
    assert not GuardianLedger.verify(p)[0]

def test_blank_identity_and_bad_duration_refused():
    p = tmp(); g = GuardianLedger(p)
    assert refused(lambda: g.start("", actor="x"))
    assert refused(lambda: g.start("t", actor="  "))
    assert refused(lambda: g.start(None, actor="x"))
    g.start("t", actor="x")
    assert refused(lambda: g.finish("ok", duration_ms=-5))
    assert refused(lambda: g.finish("ok", duration_ms=float("nan")))
    g.finish("ok", duration_ms=5)  # still finishable after refusals
    assert GuardianLedger.verify(p)[0]

def test_values_must_round_trip_exactly():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x")
    assert refused(lambda: g.finish((1, 2)))          # tuple reloads as list
    assert refused(lambda: g.finish({1: "a"}))        # int key reloads as str
    assert refused(lambda: g.finish({"v": float("nan")}))
    g.finish({"v": [1, 2]})
    assert GuardianLedger.verify(p)[0]

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
