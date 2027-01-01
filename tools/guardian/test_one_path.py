import hashlib, json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import DurableLedger, LedgerCorrupt
from one_path import HeatGateRefused, replay, run_one_path

PY = sys.executable


def setup():
    d = tempfile.mkdtemp()
    return os.path.join(d, "ledger.jsonl")


def events(p):
    return [(r["event"], r.get("status")) for r in DurableLedger.read(p)]


def test_clean_run_one_path_and_replay_matches():
    p = setup()
    result, feed = run_one_path(p, "quick", [PY, "-c", "pass"],
                                timeout_s=10, heat_c=60)
    assert result.status == "ok"
    assert events(p) == [("intent", None), ("started", None), ("end", "ok")]
    assert feed.view()["state"] == "done"
    assert DurableLedger.verify(p)[0]
    # Restart: island rebuilt from ledger alone shows the same state.
    assert replay(p).view()["state"] == "done"


def test_timeout_stop_one_path():
    p = setup()
    result, feed = run_one_path(
        p, "slow", [PY, "-c", "import time; time.sleep(30)"],
        timeout_s=0.5, heat_c=60)
    assert result.status == "stopped"
    ev = events(p)
    assert ev == [("intent", None), ("started", None),
                  ("stop_requested", None), ("end", "stopped")]
    assert feed.view()["state"] == "stopped"
    assert replay(p).view()["state"] == "stopped"
    ends = [r for r in DurableLedger.read(p) if r["event"] == "end"]
    assert len(ends) == 1  # exactly one terminal


def test_missing_heat_refuses_before_intent():
    p = setup()
    try:
        run_one_path(p, "quick", [PY, "-c", "pass"], timeout_s=10)
        raise AssertionError("should have refused")
    except HeatGateRefused:
        pass
    assert not os.path.exists(p) or DurableLedger.read(p) == []


def test_overheat_refuses_before_intent():
    p = setup()
    try:
        run_one_path(p, "quick", [PY, "-c", "pass"], timeout_s=10,
                     heat_c=95, heat_limit_c=85)
        raise AssertionError("should have refused")
    except HeatGateRefused:
        pass
    assert not os.path.exists(p) or DurableLedger.read(p) == []


def test_failed_task_shows_failed():
    p = setup()
    result, feed = run_one_path(p, "bad", [PY, "-c", "raise SystemExit(3)"],
                                timeout_s=10, heat_c=60)
    assert result.status == "error" and result.returncode == 3
    assert feed.view()["state"] == "failed"
    assert replay(p).view()["state"] == "failed"


def craft(path, bodies):
    """Write a hash-valid ledger with arbitrary generation semantics,
    so replay's semantic proof is tested, not the hash chain."""
    prev = "GENESIS"
    lines = []
    for i, body in enumerate(bodies, start=1):
        rec = dict(body, seq=i, prev=prev)
        canonical = json.dumps(rec, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")).encode()
        rec["hash"] = hashlib.sha256(
            prev.encode() + b"\n" + canonical).hexdigest()
        prev = rec["hash"]
        lines.append(json.dumps(rec, sort_keys=True,
                                ensure_ascii=False,
                                separators=(",", ":")))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def test_open_generation_replays_unknown_not_running():
    p = setup()
    craft(p, [{"event": "intent", "task": "crashed"},
              {"event": "started", "task": "crashed", "gen": 1}])
    view = replay(p).view()
    assert view["state"] == "unknown" and view["task"] == "crashed"


def test_end_before_intent_is_corrupt():
    p = setup()
    craft(p, [{"event": "end", "task": "ghost", "gen": 1,
               "status": "ok"}])
    try:
        replay(p)
        raise AssertionError("should have raised LedgerCorrupt")
    except LedgerCorrupt:
        pass


def test_second_terminal_is_corrupt():
    p = setup()
    craft(p, [{"event": "intent", "task": "once"},
              {"event": "end", "task": "once", "gen": 1, "status": "ok"},
              {"event": "end", "task": "once", "gen": 1,
               "status": "error"}])
    try:
        replay(p)
        raise AssertionError("should have raised LedgerCorrupt")
    except LedgerCorrupt:
        pass


def test_stale_generation_end_does_not_repaint_island():
    p = setup()
    craft(p, [{"event": "intent", "task": "old"},
              {"event": "started", "task": "old", "gen": 1},
              {"event": "intent", "task": "new"},
              {"event": "started", "task": "new", "gen": 3},
              {"event": "end", "task": "new", "gen": 3, "status": "ok"},
              {"event": "end", "task": "old", "gen": 1,
               "status": "error"}])
    view = replay(p).view()
    assert view["state"] == "done" and view["task"] == "new"


def test_older_open_generation_still_unknown_after_newer_done():
    p = setup()
    craft(p, [{"event": "intent", "task": "lost"},
              {"event": "started", "task": "lost", "gen": 1},
              {"event": "intent", "task": "new"},
              {"event": "started", "task": "new", "gen": 3},
              {"event": "end", "task": "new", "gen": 3, "status": "ok"}])
    view = replay(p).view()
    assert view["state"] == "unknown" and view["task"] == "lost"
