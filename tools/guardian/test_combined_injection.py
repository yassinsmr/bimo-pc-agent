"""Combined injection: fake hand on one-path with pinned part card.

Pinned card + heat gate + job containment (simulated off-device) +
island feed + durable ledger in ONE run. The fake hand attempts scope
drift, duplicate step, fingerprint conflict, and heat failure; every
attempt must refuse zero-effect (no child, no ledger intent) with the
island never claiming running/done. The happy path and the timeout
stop must land terminal ledger records projected honestly.
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger
from island_feed import IslandFeed
from one_path import HeatGateRefused, run_one_path
from part_card import CardRefused, PinnedRun

PY = sys.executable
CARD = {"part": "combined", "scope": ["run-child"],
        "steps": {"child": {"requires": "ready"}}}
EVIDENCE = {"ready": {"at": 1000.0}}


class FakeJob:
    """Simulated job object: records the containment call sequence."""

    def __init__(self):
        self.calls = []

    def assign_pid(self, pid):
        self.calls.append(("assign_pid", pid))

    def terminate(self):
        self.calls.append(("terminate",))

    def close(self):
        self.calls.append(("close",))


def marker_argv(path):
    return [PY, "-c", f"open({path!r}, 'w').write('ran')"]


class CombinedInjection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")
        self.marker = os.path.join(self.tmp.name, "marker.txt")
        self.run = PinnedRun(dict(CARD, scope=list(CARD["scope"]),
                                  steps=dict(CARD["steps"])))
        self.feed = IslandFeed(clock=lambda: 1000.0)

    def tearDown(self):
        self.tmp.cleanup()

    def records(self):
        if not os.path.exists(self.ledger):
            return []
        return DurableLedger.read(self.ledger)

    def attempt(self, **kw):
        kw.setdefault("card_run", self.run)
        kw.setdefault("card_action", "run-child")
        kw.setdefault("card_step", "child")
        kw.setdefault("card_evidence", dict(EVIDENCE))
        kw.setdefault("card_now", 1000.0)
        kw.setdefault("heat_c", 60.0)
        kw.setdefault("feed", self.feed)
        return run_one_path(self.ledger, "combined",
                            marker_argv(self.marker), 10, **kw)

    def assert_zero_effect(self):
        self.assertFalse(os.path.exists(self.marker), "child ran")
        self.assertEqual(self.records(), [], "ledger gained records")
        view = self.feed.view()
        self.assertNotIn(view["state"], ("running", "done"),
                         f"island claims {view['state']} after refusal")

    def test_happy_path_all_parts_together(self):
        job = FakeJob()
        result, feed = self.attempt(
            windows_job_factory=lambda: job)
        self.assertTrue(os.path.exists(self.marker))
        self.assertEqual(result.status, "ok")
        events = [r["event"] for r in self.records()]
        self.assertIn("intent", events)
        self.assertEqual(events[-1], "end")
        self.assertEqual(self.records()[-1]["status"], "ok")
        self.assertEqual(feed.view()["state"], "done")
        self.assertIn("assign_pid", [c[0] for c in job.calls])
        self.assertIn("close", [c[0] for c in job.calls])

    def test_scope_drift_refuses_zero_effect(self):
        with self.assertRaises(CardRefused):
            self.attempt(card_action="delete-everything")
        self.assert_zero_effect()
        self.assertTrue(self.run.conflicts, "drift not preserved")

    def test_duplicate_step_refuses_second_run(self):
        self.attempt()
        os.remove(self.marker)
        before = self.records()
        with self.assertRaises(CardRefused):
            self.attempt()
        self.assertFalse(os.path.exists(self.marker), "child ran twice")
        self.assertEqual(self.records(), before,
                         "duplicate gained ledger records")

    def test_fingerprint_conflict_refuses_zero_effect(self):
        edited = dict(CARD, scope=["run-child", "delete-everything"])
        with self.assertRaises(CardRefused):
            self.run.resume(edited)
        self.assert_zero_effect()
        self.assertTrue(self.run.conflicts, "conflict not preserved")

    def test_heat_failure_refuses_zero_effect_island_honest(self):
        with self.assertRaises(HeatGateRefused):
            self.attempt(heat_c=None,
                         heat_source=lambda: (_ for _ in ()).throw(
                             RuntimeError("sensor dead")))
        self.assert_zero_effect()

    def test_timeout_stop_terminal_record_island_stopped(self):
        job = FakeJob()
        result, feed = run_one_path(
            self.ledger, "combined",
            [PY, "-c", "import time; time.sleep(60)"], 0.5,
            heat_c=60.0, feed=self.feed, card_run=self.run,
            card_action="run-child", card_step="child",
            card_evidence=dict(EVIDENCE), card_now=1000.0,
            windows_job_factory=lambda: job)
        self.assertEqual(result.status, "stopped")
        self.assertEqual(self.records()[-1]["event"], "end")
        self.assertEqual(self.records()[-1]["status"], "stopped")
        self.assertEqual(feed.view()["state"], "stopped")


if __name__ == "__main__":
    unittest.main()
