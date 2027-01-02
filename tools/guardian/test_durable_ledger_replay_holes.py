"""Replay-path hole hunt: forged-but-rehashed durable records,
generation replay after restart, lock stealing, torn-tail
laundering, lying subclasses and mutable returns. The hash chain
proves linkage; verify/read/open must also prove the records could
have come from DurableLedger itself."""
import hashlib, json, os, sys, tempfile, threading
sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import (DurableLedger, GenerationClosed,
                            LedgerCorrupt, LedgerLocked)

def tmp(): return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def refused(fn, kinds=(ValueError, GenerationClosed, LedgerCorrupt)):
    try: fn()
    except kinds: return True
    return False

def craft(recs):
    p, prev, lines = tmp(), "GENESIS", []
    for i, r in enumerate(recs, 1):
        r = dict(r); r["seq"] = i; r["prev"] = prev
        canonical = json.dumps(r, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")).encode()
        r["hash"] = hashlib.sha256(
            prev.encode() + b"\n" + canonical).hexdigest()
        prev = r["hash"]
        lines.append(json.dumps(r, sort_keys=True,
                                ensure_ascii=False,
                                separators=(",", ":")))
    open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return p

INTENT = {"event": "intent", "task": "a"}
END_OK = {"event": "end", "gen": 1, "task": "a", "status": "ok"}

def test_forged_generation_replay_refused_everywhere():
    bad_chains = [
        [INTENT, END_OK,
         {"event": "end", "gen": 1, "status": "error"}],  # 2nd terminal
        [INTENT, END_OK, {"event": "note", "gen": 1}],    # after close
        [{"event": "note", "gen": 999}],                  # unknown gen
        [INTENT, {"event": "end", "gen": True, "status": "ok"}],
        [INTENT, {"event": "end", "gen": "1", "status": "ok"}],
        [INTENT, {"event": "end", "gen": 1.0, "status": "ok"}],
        [{"event": "intent", "gen": 1, "task": "a"}],    # intent+gen
        [INTENT, {"event": "intent", "gen": 1, "task": "b"}],
    ]
    for recs in bad_chains:
        p = craft(recs)
        assert not DurableLedger.verify(p)[0], recs
        assert refused(lambda p=p: DurableLedger.read(p)), recs
        assert refused(lambda p=p: DurableLedger(p)), recs
    assert DurableLedger.verify(craft([INTENT, END_OK]))[0]

def test_forged_status_and_internal_records_refused():
    bad_chains = [
        [INTENT, dict(END_OK, error="boom")],        # ok + error
        [INTENT, dict(END_OK, status="done")],       # bad status
        [INTENT, dict(END_OK, returncode=3)],        # ok + rc!=0
        [INTENT, dict(END_OK, status="error", returncode=0)],
        [INTENT, dict(END_OK, duration_ms=-1)],
        [INTENT, dict(END_OK, duration_ms="5")],
        [{"foo": 1}],                                # no event
        [{"event": 123}],
        [{"event": "  "}],
        [{"event": "ledger_recovery", "torn_bytes": -5,
          "quarantine": "../../etc", "recovered_to_seq": 999}],
        [{"event": "ledger_recovery", "torn_bytes": 5,
          "quarantine": "x.quarantine-9-1-0",
          "recovered_to_seq": 8}],                   # seq mismatch
        [{"event": "stale_lock_recovered", "dead_pid": "x"}],
        [{"event": "stale_lock_recovered", "dead_pid": 5,
          "extra": 1}],
    ]
    for recs in bad_chains:
        p = craft(recs)
        assert not DurableLedger.verify(p)[0], recs
    # internal events cannot be forged through the live API either
    with DurableLedger(tmp()) as led:
        for ev in ({"event": "ledger_recovery", "torn_bytes": 1,
                    "quarantine": "q", "recovered_to_seq": 0},
                   {"event": "stale_lock_recovered", "dead_pid": 1},
                   {"foo": 1}, {"event": ""}, {"event": 7}):
            assert refused(lambda ev=ev: led.append(ev)), ev
        assert led.count == 0

def test_timestamps_stamped_and_never_run_backwards():
    p = tmp()
    with DurableLedger(p) as led:
        rec = led.append({"event": "intent", "task": "a"})
        assert isinstance(rec.get("at"), str) and rec["at"]
    assert DurableLedger.verify(p)[0]
    # forged: garbage at, backdated at, at dropped after it appeared
    assert not DurableLedger.verify(craft(
        [dict(INTENT, at="not-a-time")]))[0]
    assert not DurableLedger.verify(craft([
        dict(INTENT, at="2027-01-02T00:00:01+00:00"),
        dict(END_OK, at="2027-01-02T00:00:00+00:00")]))[0]
    assert not DurableLedger.verify(craft([
        dict(INTENT, at="2027-01-02T00:00:00+00:00"), END_OK]))[0]
    # caller cannot supply its own at
    with DurableLedger(tmp()) as led:
        assert refused(lambda: led.append(
            {"event": "intent", "at": "2020-01-01T00:00:00+00:00"}))

def test_lying_subclasses_and_unbounded_values_refused():
    class SneakyKey(str):
        def __hash__(self): return 12345
        def __eq__(self, other): return False
    class SubDict(dict): pass
    class SubList(list): pass
    class SubStr(str): pass
    class SubInt(int): pass
    class SubFloat(float): pass
    deep = cur = []
    for _ in range(200):
        nxt = []; cur.append(nxt); cur = nxt
    p = tmp()
    with DurableLedger(p) as led:
        bad = [
            {SneakyKey("seq"): 9, "event": "intent"},   # dup seq key
            {SneakyKey("gen"): 1, "event": "note"},     # forged gen
            {SneakyKey("at"): "x", "event": "note"},
            SubDict(event="intent"),
            {"event": SubStr("intent")},
            {"event": "x", "v": SubList([1])},
            {"event": "x", "v": SubInt(5)},
            {"event": "x", "v": SubFloat(1.5)},
            {"event": "x", "v": {"nested": SubStr("y")}},
            {"event": "x", "v": deep},
            {"event": "x", "v": 10 ** 5000},
            {"event": "x", "v": "\ud800"},
            {"event": "x", "v": "a" * 100000},
            {"event": "x", "k" * 1000: 1},
        ]
        for ev in bad:
            assert refused(lambda ev=ev: led.append(ev)), ev
        assert led.count == 0
        led.append({"event": "intent", "task": "a"})
    assert DurableLedger.verify(p)[0]
    assert len(open(p).readlines()) == 1

def test_mutable_return_cannot_rewrite_internal_state():
    p = tmp()
    with DurableLedger(p) as led:
        rec = led.append({"event": "intent", "meta": {"task": "a"}})
        rec["event"] = "end"; rec["seq"] = 999
        rec["meta"]["task"] = "FORGED"
        assert led.count == 1
        assert led._records[0]["event"] == "intent"
        assert led._records[0]["meta"]["task"] == "a"
        gen = DurableLedger.read(p)[0]["seq"]
        end = led.append_generation(
            gen, {"event": "end", "status": "ok"}, terminal=True)
        end["status"] = "error"
    stored = DurableLedger.read(p)
    assert stored[0]["event"] == "intent"
    assert stored[0]["meta"]["task"] == "a"
    assert stored[1]["status"] == "ok"

def test_external_change_while_open_refused_not_forked():
    # another writer bypassing the lock appends a valid chained
    # record; our next append must refuse, not fork the chain
    p = tmp(); led = DurableLedger(p)
    led.append({"event": "intent", "task": "a"})
    rec = {"event": "note", "seq": 2, "prev": led.last_hash}
    canonical = json.dumps(rec, sort_keys=True,
                           separators=(",", ":")).encode()
    rec["hash"] = hashlib.sha256(
        led.last_hash.encode() + b"\n" + canonical).hexdigest()
    with open(p, "a") as f:
        f.write(json.dumps(rec, sort_keys=True,
                           separators=(",", ":")) + "\n")
    before = open(p, "rb").read()
    assert refused(lambda: led.append({"event": "note2"}))
    assert open(p, "rb").read() == before
    led.close()
    # clean truncation of the terminal record while open (rollback)
    p = tmp(); led = DurableLedger(p)
    gen = led.append({"event": "intent"})["seq"]
    led.append_generation(gen, {"event": "end", "status": "ok"},
                          terminal=True)
    lines = open(p, "rb").readlines()
    open(p, "wb").writelines(lines[:1])
    assert refused(lambda: led.append({"event": "note"}))
    led.close()

def test_recover_tail_refuses_if_file_changed_since_open():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    with open(p, "ab") as f:
        f.write(b'{"torn"')
    led = DurableLedger(p)
    assert led.tail_corrupt
    # the torn bytes are replaced by a complete valid record
    # behind our back: recovery must not truncate it away
    rec = {"event": "note", "seq": 2, "prev": led.last_hash}
    canonical = json.dumps(rec, sort_keys=True,
                           separators=(",", ":")).encode()
    rec["hash"] = hashlib.sha256(
        led.last_hash.encode() + b"\n" + canonical).hexdigest()
    lines = open(p, "rb").readlines()
    open(p, "wb").write(lines[0] + (
        json.dumps(rec, sort_keys=True,
                   separators=(",", ":")) + "\n").encode())
    before = open(p, "rb").read()
    assert refused(lambda: led.recover_tail())
    assert open(p, "rb").read() == before
    led.close()

def test_overlong_tail_is_corruption_not_recoverable_torn_write():
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    with open(p, "ab") as f:
        f.write(b"x" * (2 * 1024 * 1024))  # no newline, huge
    assert not DurableLedger.verify(p)[0]
    # a legit torn record is bounded by the record size cap; this
    # must refuse at open, never be quarantined into a "recovery"
    assert refused(lambda: DurableLedger(p))

def test_live_lock_holder_cannot_be_stolen_by_dead_pid_claim():
    # lock file says a dead pid, but a live holder actually holds
    # the lock: stealing on the pid text alone forks the writers
    try:
        import fcntl
    except ImportError:
        return  # POSIX flock probe; Windows path uses msvcrt
    import subprocess
    p = tmp()
    with DurableLedger(p) as led:
        led.append({"event": "intent", "task": "a"})
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    lock_fd = os.open(p + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.ftruncate(lock_fd, 0)
        os.write(lock_fd, str(dead.pid).encode())
        os.fsync(lock_fd)
        try:
            DurableLedger(p)
            raise AssertionError("stole a live holder's lock")
        except LedgerLocked:
            pass
    finally:
        os.close(lock_fd)
    # once the holder really releases, dead-pid takeover still works
    with DurableLedger(p) as led:
        led.append({"event": "note"})
    events = [r["event"] for r in DurableLedger.read(p)]
    assert "stale_lock_recovered" in events, events

def test_concurrent_appends_one_instance_stay_one_chain():
    p, errs = tmp(), []
    led = DurableLedger(p)
    def work(i):
        try: led.append({"event": "note", "i": i})
        except Exception as e: errs.append((i, type(e).__name__))
    threads = [threading.Thread(target=work, args=(i,))
               for i in range(20)]
    for t in threads: t.start()
    for t in threads: t.join()
    led.close()
    assert not errs, errs
    assert DurableLedger.verify(p) == (True, "ok", 20)

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
