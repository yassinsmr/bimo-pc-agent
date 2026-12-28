"""Journey tests: guardian + Eye -> island feed -> island state."""
import os, tempfile, unittest
from eye_observer import EyeObserver
from guardian_task import run_guarded
from island_feed import IslandFeed
from island_state import IslandState


class FakeClock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


class TestIslandFeed(unittest.TestCase):
    def test_guardian_journey_replays_to_done(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.jsonl")
            run_guarded(path, "read-check", "bimo", lambda: {"ok": 1})
            island = IslandState()
            self.assertEqual(island.replay_ledger(path), "done")
            self.assertEqual(island.view()["task"], "read-check")

    def test_feed_lifecycle_sequence(self):
        feed = IslandFeed()
        feed.task_started("t1")
        feed.step("reading")
        self.assertEqual(feed.view()["state"], "running")
        self.assertEqual(feed.view()["step"], "reading")
        feed.task_finished("ok")
        self.assertEqual(feed.view()["state"], "done")

    def test_eye_events_hide_titles(self):
        with tempfile.TemporaryDirectory() as d:
            eye = EyeObserver(os.path.join(d, "ledger.jsonl"))
            events = eye.observe(lambda: {"program": "Code",
                                          "window_title": "secret.txt",
                                          "focused": True})
            feed = IslandFeed()
            feed.task_started("watch")
            self.assertEqual(feed.eye_events(events), 1)
            view = feed.view()
            self.assertEqual(view["step"], "eye:Code")
            self.assertNotIn("secret", str(view))

    def test_stale_heartbeat_cut_test(self):
        clock = FakeClock()
        feed = IslandFeed(stale_after_s=30.0, clock=clock)
        feed.task_started("t1")
        clock.t += 31.0
        self.assertEqual(feed.view()["state"], "unknown")
        feed.heartbeat()
        self.assertEqual(feed.view()["state"], "running")

    def test_confirmation_press_executes_nothing(self):
        feed = IslandFeed()
        feed.task_started("t1")
        feed.propose_confirmation("c1", "delete file", "file is removed")
        self.assertEqual(feed.view()["state"], "waiting_confirmation")
        decision = feed.press("c1", "safe")
        self.assertFalse(decision["approved"])
        self.assertEqual(feed.view()["state"], "running")

    def test_step_outside_running_task_changes_nothing(self):
        feed = IslandFeed()
        self.assertFalse(feed.step("ghost"))
        self.assertEqual(feed.view()["state"], "idle")
        feed.task_started("t1"); feed.task_finished("ok")
        self.assertFalse(feed.step("late"))
        self.assertEqual(feed.view()["state"], "done")
        self.assertIsNone(feed.view()["step"])

    def test_eye_and_step_do_not_move_confirmation_line(self):
        feed = IslandFeed()
        feed.task_started("t1"); feed.step("reading")
        feed.propose_confirmation("c1", "delete file", "file is removed")
        self.assertEqual(feed.eye_events([{"to": "Code"}]), 0)
        self.assertFalse(feed.step("other"))
        view = feed.view()
        self.assertEqual(view["state"], "waiting_confirmation")
        self.assertEqual(view["step"], "reading")
        self.assertEqual(view["confirmation"]["id"], "c1")

    def test_eye_program_name_sanitized_and_waiting_needs_shown(self):
        feed = IslandFeed()
        self.assertFalse(feed.waiting())
        self.assertEqual(feed.view()["state"], "idle")
        feed.task_started("t1")
        shown = feed.eye_events([{"to": "Co\nde\x07" + "x" * 60}])
        self.assertEqual(shown, 1)
        step = feed.view()["step"]
        self.assertNotIn("\n", step)
        self.assertLessEqual(len(step), len("eye:") + 40)

    def test_confirmation_and_finish_need_live_task(self):
        feed = IslandFeed()
        with self.assertRaises(ValueError):
            feed.propose_confirmation("c1", "delete file", "gone")
        self.assertEqual(feed.view()["state"], "idle")
        self.assertIsNone(feed.view()["confirmation"])
        self.assertFalse(feed.task_finished("ok"))
        self.assertFalse(feed.stopping())
        self.assertEqual(feed.view()["state"], "idle")
        feed.task_started("t1"); feed.task_finished("ok")
        with self.assertRaises(ValueError):
            feed.propose_confirmation("c2", "delete file", "gone")
        self.assertFalse(feed.task_finished("error"))
        self.assertEqual(feed.view()["state"], "done")

    def test_failed_and_stopped_map(self):
        feed = IslandFeed()
        feed.task_started("t1"); feed.task_finished("error")
        self.assertEqual(feed.view()["state"], "failed")
        feed.task_started("t2"); feed.task_finished("stopped")
        self.assertEqual(feed.view()["state"], "stopped")


if __name__ == "__main__":
    unittest.main(verbosity=1)
