import os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import DurableLedger, GenerationClosed, LedgerLocked

def tmp():
    return os.path.join(tempfile.mkdtemp(), "ledger.jsonl")

def refused(fn):
    try:
        fn()
    except (ValueError, GenerationClosed):
        return
    raise AssertionError("was not refused")

def test_terminal_must_be_end_and_fence_survives_reopen():
    p = tmp()
    with DurableLedger(p) as led:
        gen = led.append({"event": "intent"})["seq"]
        # a terminal under another name closed in memory but reopened
        # on restart, allowing a second terminal
        refused(lambda: led.append_generation(
            gen, {"event": "done"}, terminal=True))
        # non-terminal end/intent confuse the rebuilt fence too
        refused(lambda: led.append_generation(gen, {"event": "end"}))
        refused(lambda: led.append_generation(gen, {"event": "intent"}))
        led.append_generation(gen, {"event": "end"}, terminal=True)
    with DurableLedger(p) as led:
        refused(lambda: led.append_generation(
            gen, {"event": "end"}, terminal=True))

def test_append_after_close_never_interleaves():
    p = tmp()
    first = DurableLedger(p)
    first.append({"event": "intent"})
    first.close()
    first.close()  # idempotent
    with DurableLedger(p) as second:
        second.append({"event": "intent"})
        refused(lambda: first.append({"event": "intent"}))
        refused(lambda: first.append_generation(1, {"event": "note"}))
        refused(lambda: first.recover_tail())
    assert DurableLedger.verify(p) == (True, "ok", 2)

def test_generation_id_must_be_plain_int():
    with DurableLedger(tmp()) as led:
        led.append({"event": "intent"})
        for bad in (True, 1.0, "1", None):
            refused(lambda bad=bad: led.append_generation(
                bad, {"event": "note"}))

def test_event_values_must_round_trip_exactly():
    bad_events = [
        {"event": "x", "v": float("nan")},
        {"event": "x", "v": float("inf")},
        {"event": "x", "v": (1, 2)},          # tuple silently -> list
        {"event": "x", "v": {1: "a"}},        # int key silently -> "1"
        {"event": "x", 1: "a"},               # crashed sort_keys
        {"event": "x", "v": b"bytes"},
        {"event": "x", "v": {1, 2}},
        "not-a-dict", None, {},
    ]
    with DurableLedger(tmp()) as led:
        for bad in bad_events:
            refused(lambda bad=bad: led.append(bad))
        assert led.count == 0

def test_generation_event_validated_like_append():
    with DurableLedger(tmp()) as led:
        gen = led.append({"event": "intent"})["seq"]
        for bad in ({}, "note", None, {"event": "x", "v": float("nan")}):
            refused(lambda bad=bad: led.append_generation(gen, bad))

def test_caller_mutation_cannot_rewrite_record():
    p = tmp()
    ev = {"event": "intent", "meta": {"task": "a"}}
    with DurableLedger(p) as led:
        rec = led.append(ev)
        ev["meta"]["task"] = "FORGED"
        assert rec["meta"]["task"] == "a"
    assert DurableLedger.read(p)[0]["meta"]["task"] == "a"

def test_implausible_lock_pid_never_crashes_or_bricks():
    for raw in ("999999999999", "0"):
        p = tmp()
        with DurableLedger(p) as led:
            led.append({"event": "intent"})
        open(p + ".lock", "w").write(raw)
        old = os.stat(p + ".lock").st_mtime - 60
        os.utime(p + ".lock", (old, old))
        with DurableLedger(p) as led:  # unreadable-old: taken over
            led.append({"event": "note"})
        assert DurableLedger.verify(p)[0]

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
