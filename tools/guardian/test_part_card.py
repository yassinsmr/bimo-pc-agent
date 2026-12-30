"""Paper-adversarial cases from Ganter pulse 858, run literally."""
import unittest

from part_card import CardRefused, PinnedRun

CARD = {
    "part": "guardian",
    "scope": ["read", "test"],
    "steps": {"build": {"requires": "predecessors_report"}},
}


class Adversarial(unittest.TestCase):
    def test_edit_after_start_does_not_change_run(self):
        card = dict(CARD, scope=["read", "test"])
        run = PinnedRun(card)
        card["scope"].append("delete")  # edit after pin
        with self.assertRaises(CardRefused):
            run.check_scope("delete")

    def test_resume_conflicting_pin_refused_zero_effect(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.resume(dict(CARD, part="other"))
        self.assertEqual(run.started_steps, [])

    def test_resume_same_pin_ok(self):
        run = PinnedRun(CARD)
        run.resume(dict(CARD))

    def test_step_without_evidence_refused(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.start_step("build", None)
        self.assertEqual(run.started_steps, [])

    def test_step_with_evidence_starts(self):
        run = PinnedRun(CARD)
        run.start_step("build", {"predecessors_report": "filed"})
        self.assertEqual(run.started_steps, ["build"])

    def test_builder_cannot_verify_own_work(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.verify(verifier="bimo", builder="bimo", evidence="tests green")
        with self.assertRaises(CardRefused):
            run.verify(verifier="ganter", builder="bimo")  # bare stamp refused
        run.verify(verifier="ganter", builder="bimo", evidence="tests 9/9")

    def test_document_cannot_grant_permission(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.accept_permission("retrieved_document")
        run.accept_permission("owner")

    def test_stale_evidence_refused(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.start_step("build", {"predecessors_report": {"at": 0}}, now=100000)
        run.start_step("build", {"predecessors_report": {"at": 99900}}, now=100000)

    def test_scope_drift_refused(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.check_scope("send_email")


if __name__ == "__main__":
    unittest.main()
