import os, tempfile, unittest
from guardian_ledger import GuardianLedger
from island_state import IslandState, IslandError


class FakeClock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


class IslandStateTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.isl = IslandState(stale_after_s=30, clock=self.clock)

    def test_start_step_done(self):
        self.assertTrue(self.isl.apply({"seq": 1, "kind": "start", "task": "read"}))
        self.assertTrue(self.isl.apply({"seq": 2, "kind": "step", "step": "scan"}))
        v = self.isl.view()
        self.assertEqual((v["state"], v["task"], v["step"]), ("running", "read", "scan"))
        self.isl.apply({"seq": 3, "kind": "done"})
        self.assertEqual(self.isl.view()["state"], "done")

    def test_duplicate_and_older_change_nothing(self):
        self.isl.apply({"seq": 5, "kind": "start", "task": "a"})
        self.assertFalse(self.isl.apply({"seq": 5, "kind": "done"}))
        self.assertFalse(self.isl.apply({"seq": 3, "kind": "failed"}))
        self.assertEqual(self.isl.view()["state"], "running")

    def test_malformed_rejected(self):
        for bad in ({"seq": True, "kind": "start"}, {"seq": 0, "kind": "start"},
                    {"seq": 1, "kind": "explode"}, "nope"):
            with self.assertRaises(IslandError):
                self.isl.apply(bad)

    def test_stale_heartbeat_unknown_then_recovers(self):
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})
        self.clock.t += 31
        self.assertEqual(self.isl.view()["state"], "unknown")
        self.isl.apply({"seq": 2, "kind": "heartbeat"})
        self.assertEqual(self.isl.view()["state"], "running")

    def test_confirmation_confirm_consumed_once(self):
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})
        c = self.isl.propose_confirmation("c1", "delete file", "file is gone")
        self.assertNotEqual(c["safe_label"], c["action"])
        d = self.isl.press("c1", "confirm")
        self.assertTrue(d["approved"])
        self.assertIsNone(self.isl.press("c1", "confirm"))

    def test_confirmation_safe_and_wrong_press(self):
        self.isl.propose_confirmation("c1", "delete file", "file is gone")
        self.assertIsNone(self.isl.press("c1", "maybe"))  # stays alive
        d = self.isl.press("c1", "safe")
        self.assertFalse(d["approved"])

    def test_confirmation_expiry_never_approval(self):
        self.isl.propose_confirmation("c1", "delete file", "gone", ttl_s=10)
        self.clock.t += 11
        self.assertIsNone(self.isl.press("c1", "confirm"))
        self.assertIsNone(self.isl.view()["confirmation"])

    def test_duplicate_confirmation_id_refused(self):
        self.isl.propose_confirmation("c1", "a", "b")
        with self.assertRaises(IslandError):
            self.isl.propose_confirmation("c1", "x", "y")

    def test_newer_terminal_event_cancels_confirmation(self):
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})
        self.isl.propose_confirmation("c1", "delete", "gone")
        self.isl.apply({"seq": 2, "kind": "stopped"})
        self.assertIsNone(self.isl.press("c1", "confirm"))
        self.assertEqual(self.isl.view()["state"], "stopped")

    def test_live_confirmation_never_silently_replaced(self):
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})
        self.isl.propose_confirmation("c1", "delete file", "gone")
        with self.assertRaises(IslandError):
            self.isl.propose_confirmation("c2", "send message", "sent")
        # The originally shown confirmation is still the live one.
        self.assertEqual(self.isl.view()["confirmation"]["id"], "c1")
        self.assertIsNone(self.isl.press("c2", "confirm"))
        self.assertTrue(self.isl.press("c1", "confirm")["approved"])

    def test_expired_confirmation_frees_slot_and_state(self):
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})
        self.isl.propose_confirmation("c1", "delete", "gone", ttl_s=10)
        self.clock.t += 11
        v = self.isl.view()
        self.assertIsNone(v["confirmation"])
        self.assertEqual(v["state"], "running")  # not stuck waiting
        self.isl.propose_confirmation("c2", "send", "sent")
        self.assertEqual(self.isl.view()["confirmation"]["id"], "c2")

    def test_ledger_replay(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.jsonl")
            led = GuardianLedger(path)
            led.start("read-only scan", actor="bimo")
            led.finish("ok")
            self.assertEqual(self.isl.replay_ledger(path), "done")
            self.assertEqual(self.isl.view()["task"], "read-only scan")


if __name__ == "__main__":
    unittest.main()
