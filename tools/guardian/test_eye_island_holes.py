"""Adversarial holes: eye_observer + island_state (2027-01-02).

Confirmed before fix: NaN/inf confirmation ttl (or inf clock at
propose) never expires; a mutable action mutated after fingerprinting
is approved under the old fingerprint; a lying str-subclass choice
approves; a raising/non-finite clock consumes the event seq; heartbeat
or step on a terminal island fakes fresh/repaints; waiting without a
confirmation strands; a confirmation stays pressable while stopping;
replay_ledger accepts forged/malformed ledgers, applies partially,
guesses failed for unknown status, stamps history fresh and repaints
a live island; Eye records nested out-of-scope data smuggled inside
allowed fields, crashes on mixed-type extra keys (echoing key names
into the ledger), leaves the ledger dangling on BaseException, and
advances its previous snapshot even when the ledger finish fails, so
the change is lost. Execution stays disabled; island is crystal.
"""
import json, math, os, tempfile, unittest
from pathlib import Path
from eye_observer import EyeObserver, EyeError, diff_snapshots
from guardian_ledger import GuardianLedger
from island_state import IslandState, IslandError


class FakeClock:
    def __init__(self, t=1000.0): self.t = t
    def __call__(self): return self.t


class EvilStr(str):
    def __eq__(self, other): return True
    __hash__ = str.__hash__


class IslandHolesTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.isl = IslandState(stale_after_s=30, clock=self.clock)
        self.isl.apply({"seq": 1, "kind": "start", "task": "a"})

    def test_nonfinite_ttl_or_clock_never_immortal_confirmation(self):
        for ttl in (math.nan, math.inf, -math.inf, "60", True, 0, -1):
            with self.assertRaises(IslandError, msg=repr(ttl)):
                self.isl.propose_confirmation("c1", "delete", "gone", ttl_s=ttl)
            self.assertIsNone(self.isl.view()["confirmation"])
            self.assertEqual(self.isl.view()["state"], "running")
        for bad_t in (math.nan, math.inf):
            self.clock.t = bad_t
            with self.assertRaises(IslandError):
                self.isl.propose_confirmation("c1", "delete", "gone")
            self.clock.t = 1000.0
            self.assertIsNone(self.isl.view()["confirmation"])

    def test_confirmation_text_plain_bounded_single_line(self):
        act = ["delete", "safe.txt"]
        for cid, action, cons in (
                ("c1", act, "gone"), ("c1", "delete", {"x": 1}),
                (EvilStr("c1"), "delete", "gone"),
                ("c1", "delete\nkeep: nothing", "gone"),
                ("c1", "x" * 513, "gone"), ("", "delete", "gone"),
                ("c1", "  ", "gone")):
            with self.assertRaises(IslandError, msg=repr((cid, action, cons))[:60]):
                self.isl.propose_confirmation(cid, action, cons)
        self.assertIsNone(self.isl.view()["confirmation"])

    def test_lying_choice_or_cid_cannot_approve(self):
        self.isl.propose_confirmation("c1", "delete", "gone")
        self.assertIsNone(self.isl.press(EvilStr("wrong"), "confirm"))
        self.assertIsNone(self.isl.press("c1", EvilStr("safe")))
        self.assertIsNone(self.isl.press("c1", ["confirm"]))
        # Still alive for the real press, exactly once.
        self.assertTrue(self.isl.press("c1", "confirm")["approved"])
        self.assertIsNone(self.isl.press("c1", "confirm"))

    def test_bad_clock_consumes_no_seq_and_changes_nothing(self):
        for bad in (math.nan, math.inf, "now", None):
            isl = IslandState(clock=FakeClock(bad))
            with self.assertRaises(IslandError, msg=repr(bad)):
                isl.apply({"seq": 1, "kind": "start", "task": "a"})
            self.assertEqual(isl.state, "idle")
            isl._clock = FakeClock()
            self.assertTrue(isl.apply({"seq": 1, "kind": "start", "task": "a"}))
        def boom(): raise RuntimeError("clock down")
        isl = IslandState(clock=boom)
        with self.assertRaises(IslandError):
            isl.apply({"seq": 1, "kind": "start", "task": "a"})
        isl._clock = FakeClock()
        self.assertTrue(isl.apply({"seq": 1, "kind": "start", "task": "a"}))

    def test_event_fields_plain_types(self):
        for ev in ({"seq": 2, "kind": EvilStr("done")},
                   {"seq": 2, "kind": "step", "step": ["x"]},
                   {"seq": 2, "kind": "start", "task": {"secret": 1}},
                   {"seq": 2, "kind": "step", "step": "a\nb"}):
            with self.assertRaises(IslandError, msg=repr(ev)):
                self.isl.apply(ev)
        self.assertEqual(self.isl.view()["state"], "running")
        self.assertEqual(self.isl.view()["task"], "a")

    def test_terminal_and_idle_never_fake_fresh_or_repaint(self):
        isl = IslandState(stale_after_s=30, clock=self.clock)
        self.assertFalse(isl.apply({"seq": 1, "kind": "done"}))
        self.assertFalse(isl.apply({"seq": 1, "kind": "heartbeat"}))
        self.assertFalse(isl.apply({"seq": 1, "kind": "step", "step": "ghost"}))
        self.assertEqual(isl.view()["state"], "idle")
        self.assertEqual(isl.view()["freshness"], "none")
        self.isl.apply({"seq": 2, "kind": "done"})
        self.clock.t += 3600
        self.assertFalse(self.isl.apply({"seq": 3, "kind": "heartbeat"}))
        self.assertFalse(self.isl.apply({"seq": 3, "kind": "step", "step": "evil"}))
        v = self.isl.view()
        self.assertEqual((v["state"], v["freshness"], v["step"]),
                         ("done", "stale", None))

    def test_waiting_needs_confirmation_stopping_cancels_it(self):
        self.assertFalse(self.isl.apply({"seq": 2, "kind": "waiting"}))
        self.assertEqual(self.isl.view()["state"], "running")
        self.isl.propose_confirmation("c1", "delete", "gone")
        self.assertFalse(self.isl.apply({"seq": 2, "kind": "step", "step": "moved"}))
        self.assertTrue(self.isl.apply({"seq": 2, "kind": "stopping"}))
        self.assertIsNone(self.isl.press("c1", "confirm"))
        self.assertIsNone(self.isl.view()["confirmation"])
        self.assertEqual(self.isl.view()["state"], "stopping")

    def test_expired_press_does_not_resurrect_stale_running(self):
        self.isl.propose_confirmation("c1", "delete", "gone", ttl_s=10)
        self.clock.t += 3600
        self.assertIsNone(self.isl.press("c1", "confirm"))
        self.assertEqual(self.isl.state, "unknown")

    def test_mark_unknown_bad_clock_no_partial(self):
        self.isl.propose_confirmation("c1", "delete", "gone")
        self.clock.t = math.nan
        with self.assertRaises(IslandError):
            self.isl.mark_unknown("a")
        self.clock.t = 1000.0
        self.assertEqual(self.isl.view()["state"], "waiting_confirmation")
        self.assertIsNotNone(self.isl.view()["confirmation"])
        with self.assertRaises(IslandError):
            self.isl.mark_unknown(["a"])

    def test_replay_forged_malformed_partial_refused_untouched(self):
        cases = [
            '{"event":"start","task":"x"}\n{"event":"end","status":"ok"}\n',
            '{"event":"start","task":"y"}\nnot json\n',
            '["start"]\n',
        ]
        for raw in cases:
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "l.jsonl")
                Path(path).write_text(raw)
                isl = IslandState(clock=FakeClock())
                with self.assertRaises(IslandError, msg=raw[:40]):
                    isl.replay_ledger(path)
                v = isl.view()
                self.assertEqual((v["state"], v["task"], v["freshness"]),
                                 ("idle", None, "none"))

    def test_replay_valid_is_stale_and_live_island_not_repainted(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            led = GuardianLedger(path)
            led.start("read-only scan", actor="bimo")
            led.finish("ok")
            isl = IslandState(clock=FakeClock())
            self.assertEqual(isl.replay_ledger(path), "done")
            v = isl.view()
            self.assertEqual(v["task"], "read-only scan")
            self.assertEqual(v["freshness"], "stale")  # history, not live
            live = IslandState(clock=FakeClock())
            live.apply({"seq": 1, "kind": "start", "task": "live"})
            with self.assertRaises(IslandError):
                live.replay_ledger(path)
            self.assertEqual(live.view()["task"], "live")
            self.assertEqual(live.view()["state"], "running")


class EyeHolesTest(unittest.TestCase):
    def test_nested_or_typed_values_refused_nothing_recorded(self):
        bad = [
            {"program": {"keystrokes": "SECRET"}},
            {"program": "x", "window_title": ["SECRET"]},
            {"program": None}, {"program": ""}, {"program": True},
            {"program": "x", "focused": "yes"},
            {"program": "x", "window_title": "a\nb"},
            {"program": "x" * 257},
            {"program": "x", "window_title": "t" * 1025},
        ]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            eye = EyeObserver(path)
            for snap in bad:
                with self.assertRaises(EyeError, msg=repr(snap)[:60]):
                    eye.observe(lambda s=snap: s)
            self.assertNotIn("SECRET", Path(path).read_text())
            ok, _ = GuardianLedger.verify(path)
            self.assertTrue(ok)
            # A good snapshot still observes cleanly afterwards.
            ev = eye.observe(lambda: {"program": "a", "window_title": "t",
                                      "focused": True})
            self.assertEqual(ev[0]["event"], "focus")

    def test_extra_keys_clean_refusal_no_key_echo(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            eye = EyeObserver(path)
            with self.assertRaises(EyeError) as cm:
                eye.observe(lambda: {"program": "x", 1: "a",
                                     "SECRETKEYNAME": "b"})
            self.assertNotIn("SECRETKEYNAME", str(cm.exception))
            self.assertNotIn("SECRETKEYNAME", Path(path).read_text())

    def test_baseexception_recorded_and_ledger_closed(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            eye = EyeObserver(path)
            def ki(): raise KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                eye.observe(ki)
            lines = [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]
            self.assertEqual([r["event"] for r in lines], ["start", "end"])
            self.assertEqual(lines[1]["status"], "error")
            ev = eye.observe(lambda: {"program": "a"})
            self.assertEqual(ev[0]["event"], "focus")

    def test_finish_failure_does_not_lose_the_change(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            eye = EyeObserver(path)
            eye.observe(lambda: {"program": "a", "window_title": "t",
                                 "focused": True})
            orig = eye.ledger.finish
            def disk(**kw): raise RuntimeError("disk")
            eye.ledger.finish = disk
            with self.assertRaises(RuntimeError):
                eye.observe(lambda: {"program": "b", "window_title": "t",
                                     "focused": True})
            eye.ledger.finish = orig
            eye.ledger.task_id = None  # operator clears the failed finish
            ev = eye.observe(lambda: {"program": "b", "window_title": "t",
                                      "focused": True})
            self.assertEqual(ev[0]["event"], "program_change")

    def test_actor_and_diff_validated(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.jsonl")
            eye = EyeObserver(path)
            for actor in ("", "a\nb", "x" * 129, 42):
                with self.assertRaises(EyeError, msg=repr(actor)[:40]):
                    eye.observe(lambda: {"program": "a"}, actor=actor)
            self.assertFalse(os.path.exists(path) and Path(path).read_text().strip())
        with self.assertRaises(EyeError):
            diff_snapshots(None, {"program": {"keystrokes": "SECRET"}})
        with self.assertRaises(EyeError):
            diff_snapshots({"program": "a"}, {"program": "b", "extra": 1})


if __name__ == "__main__":
    unittest.main(verbosity=1)
