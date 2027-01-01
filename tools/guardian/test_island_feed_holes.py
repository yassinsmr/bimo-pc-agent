"""Adversarial holes in island feed: malformed Eye batches must not
crash the feed, a nameless start must not fake running, confirmation
text is untrusted display text, ttl/stale bounds must be finite."""
import math, unittest
from island_feed import IslandFeed


class TestIslandFeedHoles(unittest.TestCase):
    def test_malformed_eye_batch_never_crashes(self):
        feed = IslandFeed(); feed.task_started("t")
        for bad in (None, "Code", 42, [None], ["x"], [{"to": 123}],
                    [{"to": None}], [{}]):
            self.assertEqual(feed.eye_events(bad), 0, bad)
        self.assertEqual(feed.view()["state"], "running")
        self.assertEqual(feed.eye_events([None, {"to": "Code"}]), 1)

    def test_nameless_start_fakes_no_running(self):
        feed = IslandFeed()
        for bad in ("", "  \n\t", None, 42):
            self.assertFalse(feed.task_started(bad), bad)
            self.assertEqual(feed.view()["state"], "idle")

    def test_confirmation_text_sanitized_and_ttl_bounded(self):
        feed = IslandFeed(); feed.task_started("t")
        c = feed.propose_confirmation(
            "c1", "del\nsafe: keep\x1b[31m" + "x" * 200, "gone\r\nnow")
        self.assertNotIn("\n", c["action"]); self.assertNotIn("\x1b", c["action"])
        self.assertNotIn("\n", c["consequence"])
        self.assertLessEqual(len(c["action"]), 120)
        feed.press("c1", "safe")
        for bad_ttl in (math.inf, math.nan, 0, -5, 10 ** 9, "60", True):
            with self.assertRaises(ValueError, msg=repr(bad_ttl)):
                feed.propose_confirmation("c2", "del", "gone", ttl_s=bad_ttl)
            self.assertIsNone(feed.view()["confirmation"])

    def test_heartbeat_only_for_live_task(self):
        feed = IslandFeed()
        self.assertFalse(feed.heartbeat())
        feed.task_started("t"); self.assertTrue(feed.heartbeat())
        feed.task_finished("ok"); self.assertFalse(feed.heartbeat())

    def test_stale_bound_finite(self):
        for bad in (math.inf, math.nan, 0, -1, "30", True):
            with self.assertRaises(ValueError, msg=repr(bad)):
                IslandFeed(stale_after_s=bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
