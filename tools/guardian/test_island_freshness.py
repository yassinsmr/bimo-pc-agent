"""Explicit freshness in island feed (Jake verification gap).

State and freshness are separate: view carries last_update (clock
domain of the last accepted data update) and freshness derived from
its age. Silence never manufactures success or failure: a live claim
expires to unknown, a terminal conclusion stays a conclusion but is
labelled stale once old. No percentage without real measurement:
progress_percent is explicitly None, never invented from age/steps.
Duplicate/older events must not refresh last_update (stale replay
faking fresh), and an invalid/backwards clock reads freshness
unknown, never fresh.
"""
import math, unittest
from island_feed import IslandFeed
from island_state import IslandState


class FakeClock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


class TestIslandFreshness(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.feed = IslandFeed(stale_after_s=30.0, clock=self.clock)

    def test_never_updated_is_none_not_fresh(self):
        v = self.feed.view()
        self.assertEqual(v["state"], "idle")
        self.assertIsNone(v["last_update"])
        self.assertIsNone(v["age_s"])
        self.assertEqual(v["freshness"], "none")
        self.assertIsNone(v["progress_percent"])

    def test_update_stamps_last_update_and_fresh(self):
        self.feed.task_started("t1")
        v = self.feed.view()
        self.assertEqual(v["last_update"], 1000.0)
        self.assertEqual(v["age_s"], 0.0)
        self.assertEqual(v["freshness"], "fresh")
        self.clock.t += 10.0
        self.feed.step("reading")
        v = self.feed.view()
        self.assertEqual(v["last_update"], 1010.0)
        self.assertEqual(v["freshness"], "fresh")

    def test_silence_expires_live_claim_never_done_or_failed(self):
        self.feed.task_started("t1")
        self.clock.t += 31.0
        v = self.feed.view()
        self.assertEqual(v["state"], "unknown")  # not running/done/failed
        self.assertEqual(v["freshness"], "stale")
        self.assertEqual(v["last_update"], 1000.0)
        self.assertEqual(v["age_s"], 31.0)
        self.assertIsNone(v["progress_percent"])
        # A real heartbeat makes it fresh and running again.
        self.feed.heartbeat()
        v = self.feed.view()
        self.assertEqual((v["state"], v["freshness"]), ("running", "fresh"))
        self.assertEqual(v["last_update"], 1031.0)

    def test_terminal_conclusion_ages_to_stale_not_rewritten(self):
        self.feed.task_started("t1")
        self.feed.task_finished("ok")
        v = self.feed.view()
        self.assertEqual((v["state"], v["freshness"]), ("done", "fresh"))
        self.clock.t += 3600.0
        v = self.feed.view()
        # Conclusion separate from freshness: old done is stale data,
        # silence neither un-does it nor repaints it failed/running.
        self.assertEqual(v["state"], "done")
        self.assertEqual(v["freshness"], "stale")
        self.assertEqual(v["age_s"], 3600.0)

    def test_no_percentage_invented_from_age_or_steps(self):
        self.feed.task_started("t1")
        for i in range(5):
            self.clock.t += 5.0
            self.feed.step(f"s{i}")
            self.assertIsNone(self.feed.view()["progress_percent"])

    def test_duplicate_event_does_not_refresh(self):
        isl = IslandState(stale_after_s=30, clock=self.clock)
        isl.apply({"seq": 5, "kind": "start", "task": "a"})
        self.clock.t += 20.0
        self.assertFalse(isl.apply({"seq": 5, "kind": "heartbeat"}))
        self.assertFalse(isl.apply({"seq": 3, "kind": "heartbeat"}))
        v = isl.view()
        self.assertEqual(v["last_update"], 1000.0)
        self.assertEqual(v["age_s"], 20.0)

    def test_invalid_or_backwards_clock_never_fresh(self):
        self.feed.task_started("t1")
        for bad in (999.0, math.nan, math.inf):
            self.clock.t = bad
            v = self.feed.view()
            self.assertEqual(v["freshness"], "unknown", bad)
            self.assertIsNone(v["age_s"], bad)
            self.assertNotEqual(v["state"], "running", bad)

    def test_unknown_projection_is_an_update(self):
        self.feed.task_started("t1")
        self.clock.t += 100.0
        self.feed.unknown("t1")
        v = self.feed.view()
        self.assertEqual(v["state"], "unknown")
        self.assertEqual(v["last_update"], 1100.0)
        self.assertEqual(v["freshness"], "fresh")


if __name__ == "__main__":
    unittest.main(verbosity=1)
