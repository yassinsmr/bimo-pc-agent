import os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import DurableLedger, LedgerLocked, LedgerCorrupt

def tmp():
    return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def test_append_verify_and_restart():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
        led.append({"event": "end", "task": "a", "status": "ok"})
    assert DurableLedger.verify(p) == (True, "ok", 2)
    with DurableLedger(p) as led:  # survives reopen, chain continues
        rec = led.append({"event": "intent", "task": "b"})
        assert rec["seq"] == 3
    assert DurableLedger.verify(p)[0]

def test_second_writer_refused():
    p = tmp()
    with DurableLedger(p):
        try:
            DurableLedger(p); assert False
        except LedgerLocked:
            pass

def test_reserved_keys_refused():
    with DurableLedger(tmp()) as led:
        for bad in ({"seq": 9}, {"prev": "x"}, {"hash": "y"}, {}):
            try:
                led.append(bad); assert False, bad
            except ValueError:
                pass

def test_tamper_and_deletion_detected():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
        led.append({"event": "end", "task": "a", "status": "ok"})
    raw = open(p, "rb").read().replace(b'"ok"', b'"forged"')
    open(p, "wb").write(raw)
    assert not DurableLedger.verify(p)[0]
    # deletion of the first record breaks seq/prev of the second
    lines = open(p, "rb").readlines()
    open(p, "wb").writelines(lines[1:])
    assert not DurableLedger.verify(p)[0]

def test_torn_tail_isolated_and_recovery_logged():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
        led.append({"event": "end", "task": "a", "status": "ok"})
    with open(p, "ab") as f:  # crash mid-append
        f.write(b'{"event":"intent","task":"b","se')
    ok, msg, n = DurableLedger.verify(p)
    assert not ok and "torn tail" in msg and n == 2
    with DurableLedger(p) as led:
        assert led.tail_corrupt
        try:
            led.append({"event": "intent", "task": "b"}); assert False
        except LedgerCorrupt:
            pass
        q = led.recover_tail()
        assert open(q, "rb").read().endswith(b'"se')
        led.append({"event": "intent", "task": "b"})
    events = [r["event"] for r in DurableLedger.read(p)]
    assert events == ["intent", "end", "ledger_recovery", "intent"]

def test_middle_corruption_never_recovered():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
        led.append({"event": "end", "task": "a", "status": "ok"})
        led.append({"event": "intent", "task": "b"})
    lines = open(p, "rb").readlines()
    lines[1] = lines[1].replace(b'"ok"', b'"forged"')
    open(p, "wb").writelines(lines)
    try:
        DurableLedger(p); assert False
    except LedgerCorrupt:
        pass
    assert not DurableLedger.verify(p)[0]

def test_dead_writer_lock_taken_over_and_logged():
    import subprocess
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()  # a pid that is provably dead now
    open(p + ".lock", "w").write(str(dead.pid))  # crash without close
    with DurableLedger(p) as led:  # must not brick
        led.append({"event": "end", "task": "a", "status": "ok"})
    events = [r["event"] for r in DurableLedger.read(p)]
    assert events == ["intent", "stale_lock_recovered", "end"], events

def test_live_writer_lock_still_refused():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    open(p + ".lock", "w").write(str(os.getpid()))  # we are alive
    try:
        DurableLedger(p); assert False
    except LedgerLocked:
        pass
    os.unlink(p + ".lock")

def test_quarantine_never_overwrites_earlier_evidence():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    sentinel = f"{p}.quarantine-2-{os.getpid()}-0"
    open(sentinel, "wb").write(b"earlier evidence")
    with open(p, "ab") as f:
        f.write(b'{"event":"intent","se')
    with DurableLedger(p) as led:
        q = led.recover_tail()
    assert q != sentinel
    assert open(sentinel, "rb").read() == b"earlier evidence"
    assert open(q, "rb").read().endswith(b'"se')

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
