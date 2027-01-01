"""Adversarial holes in the part card: an unknown step must not start,
a string scope must not substring-match, nan/malformed evidence
timestamps must not bypass freshness, a duplicated step must not run
twice, fingerprint key collisions must not fake a resume match, and
malformed cards refuse with zero effect instead of crashing."""
import unittest

from part_card import CardRefused, PinnedRun, fingerprint

CARD = {
    "part": "guardian",
    "scope": ["read", "test"],
    "steps": {"build": {"requires": "predecessors_report"}},
}


class TestPartCardHoles(unittest.TestCase):
    def test_unknown_step_refused(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.start_step("delete_everything", None)
        self.assertEqual(run.started_steps, [])

    def test_duplicate_step_refused(self):
        run = PinnedRun(CARD)
        run.start_step("build", {"predecessors_report": "filed"})
        with self.assertRaises(CardRefused):
            run.start_step("build", {"predecessors_report": "filed"})
        self.assertEqual(run.started_steps, ["build"])

    def test_string_scope_no_substring_match(self):
        with self.assertRaises(CardRefused):
            PinnedRun({"scope": "read", "steps": {}})

    def test_malformed_cards_refuse_not_crash(self):
        for bad in (["x"], "card", None, 42,
                    {"steps": ["build"]},
                    {"steps": {"build": "x"}},
                    {"steps": {"build": {"requires": ""}}},
                    {"steps": {"build": {"requires": ["rep"]}}},
                    {"scope": ["read", 42]},
                    {"part": {"nested": {1: "a"}}}):
            with self.assertRaises(CardRefused, msg=repr(bad)):
                PinnedRun(bad)

    def test_fingerprint_key_collision_no_fake_resume(self):
        with self.assertRaises(CardRefused):
            fingerprint({True: 1})
        with self.assertRaises(CardRefused):
            fingerprint({1: "a"})
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.resume(dict(CARD, part=float("nan")))

    def test_bad_evidence_timestamp_refused_not_crash(self):
        for at in (float("nan"), float("inf"), "99999", True, None):
            run = PinnedRun(CARD)
            with self.assertRaises(CardRefused, msg=repr(at)):
                run.start_step(
                    "build", {"predecessors_report": {"at": at}}, now=100000)
            self.assertEqual(run.started_steps, [])

    def test_untimestamped_evidence_refused_when_now_given(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.start_step("build", {"predecessors_report": "filed"},
                           now=100000)
        with self.assertRaises(CardRefused):
            run.start_step("build", {"predecessors_report": {"v": 1}},
                           now=100000)

    def test_evidence_deep_copied(self):
        run = PinnedRun(CARD)
        ev = {"predecessors_report": {"at": 99900, "v": 1}}
        run.start_step("build", ev, now=100000)
        ev["predecessors_report"]["at"] = 0
        self.assertEqual(run.evidence["predecessors_report"]["at"], 99900)

    def test_verify_identity_normalised_and_nonempty(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.verify(verifier=" BIMO ", builder="bimo", evidence="tests")
        with self.assertRaises(CardRefused):
            run.verify(verifier="", builder="bimo", evidence="tests")
        with self.assertRaises(CardRefused):
            run.verify(verifier="ganter", builder="bimo", evidence="  ")
        self.assertIsNone(run.verified_by)


if __name__ == "__main__":
    unittest.main()
