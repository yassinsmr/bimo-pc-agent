"""Adversarial hole hunt on rebuild-from-ledger (head 790db5f).

Attacks: truncated last line (ledger + journal, incl. clean tail
rollback), reordered records, duplicate generation, forged hash
chain with recomputed hashes, card journal vs ledger mismatch,
open generation faking done, island replay going stale/fresh.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger, LedgerCorrupt
from island_feed import IslandFeed
from one_path import rebuild_state, replay, run_one_path
from part_card import CardRefused, PinnedRun, fingerprint

PY = sys.executable
CARD = {"part": "rebuild", "scope": ["run-child"],
        "steps": {"child": {"requires": "ready"}}}
EVIDENCE = {"ready": {"at": 1000.0}}


def craft_ledger(path, bodies):
    """Hash-valid ledger with arbitrary semantics (forged chain)."""
    prev, lines = "GENESIS", []
    for i, body in enumerate(bodies, 1):
        rec = dict(body, seq=i, prev=prev)
        canonical = json.dumps(rec, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")).encode()
        rec["hash"] = hashlib.sha256(
            prev.encode() + b"\n" + canonical).hexdigest()
        prev = rec["hash"]
        lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False,
                                separators=(",", ":")))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def craft_journal(path, events):
    """Hash-valid card journal with arbitrary events (forged chain)."""
    prev, lines = "GENESIS", []
    for i, event in enumerate(events, 1):
        rec = {"seq": i, "prev": prev, **event}
        canonical = json.dumps(rec, sort_keys=True, ensure_ascii=False)
        rec["hash"] = hashlib.sha256(
            (prev + canonical).encode()).hexdigest()
        prev = rec["hash"]
        lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


class RebuildHoles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")
        self.journal = os.path.join(self.tmp.name, "card.journal")

    def tearDown(self):
        self.tmp.cleanup()

    def live_run(self):
        run = PinnedRun(dict(CARD), journal_path=self.journal)
        result, _feed = run_one_path(
            self.ledger, "rebuild", [PY, "-c", "pass"], 10,
            heat_c=60.0, feed=IslandFeed(clock=lambda: 1000.0),
            card_run=run, card_action="run-child", card_step="child",
            card_evidence=dict(EVIDENCE), card_now=1000.0)
        self.assertEqual(result.status, "ok")
        return run

    # -- forged chain semantics --------------------------------------
    def test_end_ok_without_started_is_fake_done(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "ghost"},
            {"event": "end", "task": "ghost", "gen": 1, "status": "ok"}])
        feed = IslandFeed(clock=lambda: 1000.0)
        before = feed.view()
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger, feed=feed)
        self.assertEqual(feed.view(), before)

    def test_end_stopped_without_started_is_corrupt(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "ghost"},
            {"event": "stop_requested", "task": "ghost", "gen": 1},
            {"event": "end", "task": "ghost", "gen": 1,
             "status": "stopped"}])
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)

    def test_duplicate_started_is_corrupt(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "dup"},
            {"event": "started", "task": "dup", "gen": 1},
            {"event": "started", "task": "dup", "gen": 1},
            {"event": "end", "task": "dup", "gen": 1, "status": "ok"}])
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)

    def test_gen_bool_true_is_not_generation_one(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "boolgen"},
            {"event": "started", "task": "boolgen", "gen": True},
            {"event": "end", "task": "boolgen", "gen": True,
             "status": "ok"}])
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)

    def test_task_mismatch_and_nameless_intent_corrupt(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "real"},
            {"event": "started", "task": "other", "gen": 1},
            {"event": "end", "task": "real", "gen": 1, "status": "ok"}])
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)
        craft_ledger(self.ledger, [
            {"event": "intent"},
            {"event": "started", "gen": 1},
            {"event": "end", "gen": 1, "status": "ok"}])
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)

    def test_reordered_records_refuse(self):
        self.live_run()
        lines = open(self.ledger, encoding="utf-8").readlines()
        lines[1], lines[2] = lines[2], lines[1]
        with open(self.ledger, "w", encoding="utf-8") as f:
            f.writelines(lines)
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger)

    def test_older_open_generation_named_not_hidden(self):
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "lost"},
            {"event": "started", "task": "lost", "gen": 1},
            {"event": "intent", "task": "new"},
            {"event": "started", "task": "new", "gen": 3},
            {"event": "end", "task": "new", "gen": 3, "status": "ok"}])
        state = rebuild_state(
            self.ledger, feed=IslandFeed(clock=lambda: 1000.0))
        self.assertEqual(state["task_status"], "ok")
        self.assertEqual(state["unresolved_generations"], [1])
        view = state["feed"].view()
        self.assertEqual(view["state"], "unknown")
        self.assertEqual(view["task"], "lost")

    # -- journal attacks ----------------------------------------------
    def test_journal_torn_last_line_refuses(self):
        self.live_run()
        raw = open(self.journal, "rb").read()
        with open(self.journal, "wb") as f:
            f.write(raw[:-5])  # torn final record, no newline
        with self.assertRaises(CardRefused):
            PinnedRun.restore(dict(CARD), self.journal)

    def test_journal_duplicate_keys_and_nan_refuse_named(self):
        pin = fingerprint(CARD)
        craft_journal(self.journal, [
            {"event": "pinned", "pin": pin, "card": CARD}])
        raw = open(self.journal, encoding="utf-8").read()
        dup = raw.replace('"event": "pinned"',
                          '"event": "pinned", "event": "pinned"', 1)
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write(dup)
        with self.assertRaises(CardRefused):
            PinnedRun.restore(dict(CARD), self.journal)
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write('{"seq": 1, "prev": "GENESIS", "event": "pinned",'
                    ' "pin": NaN, "hash": "x"}\n')
        with self.assertRaises(CardRefused):
            PinnedRun.restore(dict(CARD), self.journal)

    def test_journal_second_verified_refuses(self):
        pin = fingerprint(CARD)
        craft_journal(self.journal, [
            {"event": "pinned", "pin": pin, "card": CARD},
            {"event": "verified", "verifier": "ganter"},
            {"event": "verified", "verifier": "mallory"}])
        with self.assertRaises(CardRefused):
            PinnedRun.restore(dict(CARD), self.journal)

    # -- journal vs ledger binding -------------------------------------
    def test_swapped_journal_refuses(self):
        # Ledger from a card run; journal pinned for a different run
        # of the same card with no step started: clean tail rollback
        # of the step record must not resurrect the step.
        self.live_run()
        lines = open(self.journal, encoding="utf-8").readlines()
        kept = [l for l in lines if '"step_started"' not in l]
        self.assertLess(len(kept), len(lines))
        with open(self.journal, "w", encoding="utf-8") as f:
            f.writelines(kept)
        with self.assertRaises((LedgerCorrupt, CardRefused)):
            rebuild_state(self.ledger, card=dict(CARD),
                          journal_path=self.journal)

    def test_journal_without_bound_ledger_generation_refuses(self):
        run = PinnedRun(dict(CARD), journal_path=self.journal)
        run.start_step("child", dict(EVIDENCE), now=1000.0)
        craft_ledger(self.ledger, [
            {"event": "intent", "task": "rebuild"},
            {"event": "started", "task": "rebuild", "gen": 1},
            {"event": "end", "task": "rebuild", "gen": 1,
             "status": "ok"}])
        with self.assertRaises((LedgerCorrupt, CardRefused)):
            rebuild_state(self.ledger, card=dict(CARD),
                          journal_path=self.journal)

    # -- island replay --------------------------------------------------
    def test_replay_into_live_feed_refuses_untouched(self):
        self.live_run()
        feed = IslandFeed(clock=lambda: 1000.0)
        feed.task_started("live-now")
        before = feed.view()
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger, feed=feed)
        self.assertEqual(feed.view(), before)

    def test_replayed_done_is_stale_not_fresh(self):
        self.live_run()
        feed = replay(self.ledger,
                      feed=IslandFeed(clock=lambda: 1000.0))
        view = feed.view()
        self.assertEqual(view["state"], "done")
        self.assertEqual(view["freshness"], "stale")


if __name__ == "__main__":
    unittest.main()
