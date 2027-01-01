"""Conflicting part card kept as evidence (Finn verification gap,
2027-01-01): a fingerprint conflict, duplicate step, or scope drift
refuses with zero execution effect, but the conflicting attempt is
preserved as an immutable evidence record -- never silently dropped,
never mutable or forgeable into a fake resume."""
import unittest

from part_card import CardRefused, PinnedRun, fingerprint

CARD = {
    "part": "guardian",
    "scope": ["read", "test"],
    "steps": {"build": {"requires": "predecessors_report"}},
}


class ConflictEvidence(unittest.TestCase):
    def test_fingerprint_conflict_preserved_zero_effect(self):
        run = PinnedRun(CARD)
        bad = dict(CARD, part="other", scope=["read", "delete"])
        with self.assertRaises(CardRefused):
            run.resume(bad)
        self.assertEqual(run.started_steps, [])
        self.assertEqual(run.evidence, {})
        self.assertIsNone(run.verified_by)
        self.assertEqual(len(run.conflicts), 1)
        rec = run.conflicts[0]
        self.assertEqual(rec["kind"], "fingerprint_conflict")
        self.assertEqual(rec["pin"], run.pin)
        self.assertEqual(rec["card"], bad)
        self.assertEqual(rec["conflicting_fingerprint"], fingerprint(bad))

    def test_preserved_card_immune_to_caller_and_accessor_mutation(self):
        run = PinnedRun(CARD)
        bad = dict(CARD, part="other")
        with self.assertRaises(CardRefused):
            run.resume(bad)
        bad["part"] = "guardian"  # caller rewrites history afterwards
        rec = run.conflicts[0]
        rec["card"]["part"] = "guardian"  # accessor copy mutated
        rec["conflicting_fingerprint"] = run.pin  # forged to look matching
        fresh = run.conflicts[0]
        self.assertEqual(fresh["card"]["part"], "other")
        self.assertNotEqual(fresh["conflicting_fingerprint"], run.pin)
        # Evidence never grants resume: the real pin still refuses it.
        with self.assertRaises(CardRefused):
            run.resume(fresh["card"])
        run.resume(dict(CARD))  # same pin still resumes

    def test_malformed_resume_card_preserved_not_crash(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.resume(dict(CARD, part=float("nan")))
        self.assertEqual(len(run.conflicts), 1)
        self.assertEqual(run.conflicts[0]["kind"], "fingerprint_conflict")
        self.assertIsNone(run.conflicts[0]["conflicting_fingerprint"])

    def test_duplicate_step_conflict_preserved(self):
        run = PinnedRun(CARD)
        run.start_step("build", {"predecessors_report": "filed"})
        with self.assertRaises(CardRefused):
            run.start_step("build", {"predecessors_report": "filed"})
        self.assertEqual(run.started_steps, ["build"])
        self.assertEqual(len(run.conflicts), 1)
        rec = run.conflicts[0]
        self.assertEqual(rec["kind"], "duplicate_step")
        self.assertEqual(rec["step"], "build")
        self.assertEqual(rec["card"], CARD)

    def test_scope_conflict_preserved(self):
        run = PinnedRun(CARD)
        with self.assertRaises(CardRefused):
            run.check_scope("delete")
        self.assertEqual(len(run.conflicts), 1)
        rec = run.conflicts[0]
        self.assertEqual(rec["kind"], "scope_conflict")
        self.assertEqual(rec["action"], "delete")
        self.assertEqual(rec["card"], CARD)
        run.check_scope("read")  # in-scope still passes, no record added
        self.assertEqual(len(run.conflicts), 1)

    def test_conflict_records_hash_chained(self):
        run = PinnedRun(CARD)
        for bad in (dict(CARD, part="a"), dict(CARD, part="b")):
            with self.assertRaises(CardRefused):
                run.resume(bad)
        first, second = run.conflicts
        self.assertTrue(first["record_hash"])
        self.assertEqual(second["prev_hash"], first["record_hash"])
        self.assertNotEqual(first["record_hash"], second["record_hash"])


if __name__ == "__main__":
    unittest.main()
