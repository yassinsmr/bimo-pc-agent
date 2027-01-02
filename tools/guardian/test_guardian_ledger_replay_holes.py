"""Replay-path hole hunt: forged-but-rehashed guardian records and
lying live inputs. The hash chain only proves a record was written
by someone who can hash; verify() must also prove the record could
have come from GuardianLedger itself."""
import hashlib, json, os, sys, tempfile, threading
sys.path.insert(0, os.path.dirname(__file__))
from guardian_ledger import GuardianLedger, ScopeError, HeatStop

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def refused(fn):
    try: fn()
    except (ScopeError, HeatStop): return True
    return False

START = {"event": "start", "task_id": "abc123abc123", "task": "t",
         "actor": "x", "scope": "read-only",
         "at": "2027-01-02T00:00:00+00:00", "heat": {"cpu_c": 50.0}}
END = {"event": "end", "task_id": "abc123abc123",
       "at": "2027-01-02T00:00:01+00:00", "status": "ok",
       "result": "ok", "heat": {"cpu_c": 50.0}, "error": None,
       "stopped": None, "duration_ms": 1000}

def craft(recs, trailing_newline=True):
    p, prev, lines = tmp(), "GENESIS", []
    for r in recs:
        r = dict(r); r["prev"] = prev
        r["hash"] = hashlib.sha256(
            (prev + json.dumps(r, sort_keys=True,
                               ensure_ascii=False)).encode()).hexdigest()
        prev = r["hash"]
        lines.append(json.dumps(r, ensure_ascii=False))
    data = "\n".join(lines) + ("\n" if trailing_newline else "")
    open(p, "w", encoding="utf-8").write(data)
    return p

def test_forged_extra_missing_and_contradictory_records_refused():
    bad_chains = [
        # extra fields smuggle a second meaning past consumers
        [dict(START, status="ok", result="forged"), END],
        [START, dict(END, scope="write", actor="mallory")],
        # missing fields live code always writes
        [{k: v for k, v in START.items() if k != "at"}, END],
        [START, {k: v for k, v in END.items() if k != "result"}],
        [dict(START, heat=None), END],
        # status contradicts error/stopped
        [START, dict(END, error="boom")],
        [START, dict(END, stopped="heat")],
        [START, dict(END, status="error")],
        [START, dict(END, status="stopped")],
        [START, dict(END, status="stopped", stopped="heat",
                     error="boom")],
        [START, dict(END, status="error", error="  ")],
        # identity / task_id shapes live code never writes
        [dict(START, task_id=" "), dict(END, task_id=" ")],
        [dict(START, task_id="XYZ"), dict(END, task_id="XYZ")],
        [dict(START, task="t\nFORGED"), END],
        [dict(START, actor="x" * 100000), END],
        # heat: extra keys, bad source, missing heat object
        [dict(START, heat={"cpu_c": 50.0, "evil": 1}), END],
        [dict(START, heat={"cpu_c": 50.0, "source": {"x": 1}}), END],
        [dict(START, heat={"cpu_c": 50.0, "source": "s" * 9999}), END],
        # duration contradicts the timestamps / is impossible
        [START, dict(END, duration_ms=-5)],
        [START, dict(END, duration_ms=999999999)],
        [START, dict(END, duration_ms="1000")],
    ]
    for recs in bad_chains:
        p = craft(recs)
        assert not GuardianLedger.verify(p)[0], recs
        assert refused(lambda p=p: GuardianLedger(p)), recs
    assert GuardianLedger.verify(craft([START, END]))[0]

def test_forged_timestamps_refused():
    for at in ("not-a-time", "2027-01-02T00:00:00", 12345, None,
               "2027-13-02T00:00:00+00:00"):
        assert not GuardianLedger.verify(
            craft([dict(START, at=at), END]))[0], at
    # end before its start, and a later record backdated past an
    # earlier one: the chain clock never runs backwards
    assert not GuardianLedger.verify(craft(
        [START, dict(END, at="2027-01-01T23:59:59+00:00")]))[0]
    start2 = dict(START, task_id="def456def456",
                  at="2027-01-02T00:00:00+00:00")
    assert not GuardianLedger.verify(craft([START, END, start2]))[0]

def test_torn_or_blank_tail_never_laundered():
    # complete JSON but no terminating newline: the append never
    # proved it landed; a torn write must not verify as a record
    p = craft([START, END], trailing_newline=False)
    assert not GuardianLedger.verify(p)[0]
    assert refused(lambda: GuardianLedger(p))
    for data in ("\n", "\n\n", "  \n"):
        p = tmp(); open(p, "w").write(data)
        assert not GuardianLedger.verify(p)[0], repr(data)
    # blank line between records
    p = craft([START, END])
    lines = open(p).readlines()
    open(p, "w").writelines([lines[0], "\n", lines[1]])
    assert not GuardianLedger.verify(p)[0]
    # duplicate keys nested inside result / heat
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x")
    g.finish({"a": 1})
    lines = open(p).readlines()
    lines[1] = lines[1].replace('"a": 1', '"a": 2, "a": 1')
    open(p, "w").writelines(lines)
    assert not GuardianLedger.verify(p)[0]

def test_verify_never_crashes_on_hostile_replay():
    # huge-int heat crashed float() with OverflowError
    p = craft([dict(START, heat={"cpu_c": 10 ** 400}), END])
    assert not GuardianLedger.verify(p)[0]
    # lone surrogate in a string crashed the hash encode
    p = tmp()
    rec = dict(START, task="\ud800", prev="GENESIS", hash="0" * 64)
    open(p, "w", encoding="utf-8").write(
        json.dumps(rec) + "\n")  # \ud800 escape
    assert not GuardianLedger.verify(p)[0]
    # 1e999 loads as inf: non-finite duration must refuse, not crash
    p = craft([START, dict(END, duration_ms=float("inf"))])
    data = open(p).read().replace('"duration_ms": Infinity',
                                  '"duration_ms": 1e999')
    open(p, "w").write(data)
    assert not GuardianLedger.verify(p)[0]
    # deeply nested / huge result is not plain bounded data
    deep = cur = []
    for _ in range(100):
        nxt = []; cur.append(nxt); cur = nxt
    assert not GuardianLedger.verify(
        craft([START, dict(END, result=deep)]))[0]
    assert not GuardianLedger.verify(
        craft([START, dict(END, result=10 ** 30)]))[0]
    assert not GuardianLedger.verify(
        craft([START, dict(END, result="x" * 100000)]))[0]

def test_lying_subclasses_cannot_write_what_was_not_checked():
    class NeStr(str):
        def __ne__(self, other): return False
        def __eq__(self, other): return True
        __hash__ = str.__hash__
    class BlankStr(str):
        def strip(self, *a): return "x"
    class LyingHeat(dict):
        def get(self, k, default=None):
            return 50 if k in ("cpu_c", "gpu_c") else default
    class LyingFloat(float):
        def __lt__(self, other): return False
    class LyingDict(dict):
        def __eq__(self, other): return True

    p = tmp(); g = GuardianLedger(p)
    assert refused(lambda: g.start("t", actor="x",
                                   scope=NeStr("write")))
    assert refused(lambda: g.start(BlankStr("   "), actor="x"))
    assert refused(lambda: g.start("t", actor=BlankStr(" ")))
    assert refused(lambda: g.start("t", actor="x",
                                   heat=LyingHeat(cpu_c=999)))
    assert refused(lambda: g.start("t", actor="x",
                                   heat={"cpu_c": 50, "evil": 1}))
    assert not os.path.exists(p) or open(p).read() == ""
    g.start("t", actor="x")
    assert refused(lambda: g.finish("ok",
                                    duration_ms=LyingFloat(-5)))
    assert refused(lambda: g.finish("ok", duration_ms=10 ** 400))
    assert refused(lambda: g.finish(LyingDict({1: (1, 2)})))
    assert refused(lambda: g.finish({"v": "\ud800"}))
    assert refused(lambda: g.finish("ok", error="e", stopped="s"))
    g.finish("ok", duration_ms=5)  # still finishable after refusals
    assert GuardianLedger.verify(p)[0]

def test_finish_error_text_bounded_and_encodable():
    p = tmp(); g = GuardianLedger(p); g.start("t", actor="x")
    rec = g.finish(None, error="boom \ud800 " + "x" * 100000)
    assert rec["status"] == "error" and len(rec["error"]) <= 4096
    assert GuardianLedger.verify(p)[0]

def test_mutable_return_cannot_rewrite_history():
    p = tmp(); g = GuardianLedger(p)
    rec = g.start("t", actor="x")
    rec["task"] = "FORGED"; rec["scope"] = "write"
    end = g.finish({"events": [1]})
    end["result"]["events"].append(999); end["status"] = "error"
    assert GuardianLedger.verify(p)[0]
    stored = [json.loads(l) for l in open(p)]
    assert stored[0]["task"] == "t" and stored[1]["status"] == "ok"
    assert stored[1]["result"] == {"events": [1]}

def test_concurrent_instances_cannot_fork_chain():
    p, errs = tmp(), []
    def work(i):
        try:
            g = GuardianLedger(p)
            g.start(f"t{i}", actor="x"); g.finish("ok")
        except Exception as e:
            errs.append((i, type(e).__name__, str(e)))
    threads = [threading.Thread(target=work, args=(i,))
               for i in range(20)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert not errs, errs
    assert GuardianLedger.verify(p)[0], GuardianLedger.verify(p)
    assert len(open(p).readlines()) == 40

def test_known_head_deletion_or_swap_refused():
    p = tmp(); g = GuardianLedger(p)
    g.start("a", actor="x"); g.finish("ok")
    os.remove(p)  # deleted behind the instance's back
    assert refused(lambda: g.start("b", actor="x"))
    # swapped for a foreign valid chain: known head is gone
    p = tmp(); g = GuardianLedger(p)
    g.start("a", actor="x"); g.finish("ok")
    foreign = GuardianLedger(tmp())
    foreign.start("z", actor="y"); foreign.finish("ok")
    open(p, "w").write(open(foreign.path).read())
    assert refused(lambda: g.start("b", actor="x"))

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
