"""Rebuild-from-ledger-alone after simulated restart (Sunday item 5).

Task status, part-card pin, conflict evidence and island projection
must rebuild from durable records alone once every in-memory object
is dropped. A tampered or truncated ledger/journal refuses named
and projects nothing: never a partial-good state.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger, LedgerCorrupt
from island_feed import IslandFeed
from one_path import rebuild_state, replay, run_one_path
from part_card import CardRefused, PinnedRun

PY = sys.executable
CARD = {"part": "rebuild", "scope": ["run-child"],
        "steps": {"child": {"requires": "ready"}}}
EVIDENCE = {"ready": {"at": 1000.0}}


class RebuildFromLedger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")
        self.journal = os.path.join(self.tmp.name, "card.journal")
        self.marker = os.path.join(self.tmp.name, "marker.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def live_run(self):
        run = PinnedRun(dict(CARD), journal_path=self.journal)
        with self.assertRaises(CardRefused):
            run.check_scope("delete-everything")
        result, feed = run_one_path(
            self.ledger, "rebuild",
            [PY, "-c", f"open({self.marker!r}, 'w').write('ran')"], 10,
            heat_c=60.0, feed=IslandFeed(clock=lambda: 1000.0),
            card_run=run, card_action="run-child", card_step="child",
            card_evidence=dict(EVIDENCE), card_now=1000.0)
        self.assertEqual(result.status, "ok")
        return run, feed

    def test_restart_rebuilds_status_pin_conflicts_island(self):
        run, _feed = self.live_run()
        pin, conflicts = run.pin, run.conflicts
        del run, _feed  # simulated restart: memory gone
        state = rebuild_state(self.ledger, card=dict(CARD),
                              journal_path=self.journal,
                              feed=IslandFeed(clock=lambda: 1000.0))
        self.assertEqual(state["task"], "rebuild")
        self.assertEqual(state["task_status"], "ok")
        self.assertEqual(state["feed"].view()["state"], "done")
        restored = state["card_run"]
        self.assertEqual(restored.pin, pin)
        self.assertEqual(restored.started_steps, ["child"])
        self.assertEqual(restored.conflicts, conflicts)
        # Restored run still refuses the duplicate step and drift.
        with self.assertRaises(CardRefused):
            restored.start_step("child", dict(EVIDENCE), now=1000.0)
        with self.assertRaises(CardRefused):
            restored.resume(dict(CARD, scope=["run-child", "x"]))

    def test_tampered_ledger_refuses_named_feed_untouched(self):
        self.live_run()
        with open(self.ledger, "rb") as f:
            raw = bytearray(f.read())
        raw[len(raw) // 2] ^= 0x01
        with open(self.ledger, "wb") as f:
            f.write(raw)
        feed = IslandFeed(clock=lambda: 1000.0)
        before = feed.view()
        with self.assertRaises(LedgerCorrupt):
            rebuild_state(self.ledger, card=dict(CARD),
                          journal_path=self.journal, feed=feed)
        self.assertEqual(feed.view(), before, "partial projection leaked")

    def test_truncated_ledger_refuses_named_feed_untouched(self):
        self.live_run()
        with open(self.ledger, "rb") as f:
            raw = f.read()
        with open(self.ledger, "wb") as f:
            f.write(raw[:-10])  # torn final record
        feed = IslandFeed(clock=lambda: 1000.0)
        before = feed.view()
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger, feed=feed)
        self.assertEqual(feed.view(), before, "partial projection leaked")

    def test_semantic_corruption_projects_nothing(self):
        # Valid hash chain, broken meaning: end with no open intent.
        with DurableLedger(self.ledger) as ledger:
            ledger.append({"event": "intent", "task": "rebuild"})
            ledger.append({"event": "end", "task": "rebuild",
                           "status": "ok"})
        feed = IslandFeed(clock=lambda: 1000.0)
        before = feed.view()
        with self.assertRaises(LedgerCorrupt):
            replay(self.ledger, feed=feed)
        self.assertEqual(feed.view(), before,
                         "intent projected before corruption found")

    def test_tampered_journal_refuses_named(self):
        self.live_run()
        with open(self.journal, "rb") as f:
            raw = bytearray(f.read())
        raw[len(raw) // 2] ^= 0x01
        with open(self.journal, "wb") as f:
            f.write(raw)
        with self.assertRaises((LedgerCorrupt, CardRefused)):
            rebuild_state(self.ledger, card=dict(CARD),
                          journal_path=self.journal)

    def test_journal_pin_mismatch_refuses(self):
        self.live_run()
        with self.assertRaises(CardRefused):
            rebuild_state(self.ledger,
                          card=dict(CARD, scope=["run-child", "x"]),
                          journal_path=self.journal)

    def test_open_generation_rebuilds_unknown_not_running(self):
        with DurableLedger(self.ledger) as ledger:
            gen = ledger.append({"event": "intent", "task": "rebuild"})
            ledger.append_generation(
                gen["seq"], {"event": "started", "task": "rebuild",
                             "pid": 4242})
        state = rebuild_state(
            self.ledger, feed=IslandFeed(clock=lambda: 1000.0))
        self.assertEqual(state["task_status"], "unknown")
        self.assertEqual(state["feed"].view()["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
