"""One-path entry point: execution disabled by default.

Predecessor pattern (CLI runners): safe default, explicit opt-in
flag for the mutating path (--apply/--shadow), strict input,
documented named exit codes, results on stdout, refusals on stderr.
Here the default refuses named EXECUTION_DISABLED with zero effect;
only --shadow runs one-path, writing ledger + island projection.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from durable_ledger import DurableLedger
import one_path_runner as runner

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.marker = os.path.join(d, "marker.txt")
        self.ledger = os.path.join(d, "ledger.jsonl")
        self.island = os.path.join(d, "island.json")
        self.journal = os.path.join(d, "journal.jsonl")
        self.card_file = os.path.join(d, "card.json")
        self.heat_file = os.path.join(d, "heat.json")
        self.write_card()
        self.write_heat({"heat_c": 60.0})

    def tearDown(self):
        self.tmp.cleanup()

    def write_card(self, **over):
        spec = {
            "task": "runner-task",
            "argv": [PY, "-c",
                     f"open({self.marker!r}, 'w').write('ran')"],
            "timeout_s": 10,
            "action": "run-child",
            "step": "child",
            "evidence": {"ready": {"at": 1000.0}},
            "now": 1000.0,
            "card": {"part": "runner", "scope": ["run-child"],
                     "steps": {"child": {"requires": "ready"}}},
        }
        spec.update(over)
        with open(self.card_file, "w", encoding="utf-8") as f:
            json.dump(spec, f)

    def write_heat(self, obj):
        with open(self.heat_file, "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def argv(self, *extra):
        return ["--card", self.card_file, "--heat", self.heat_file,
                "--ledger", self.ledger, "--island", self.island,
                "--journal", self.journal, *extra]

    def test_default_refuses_execution_disabled_zero_effect(self):
        code = runner.main(self.argv())
        self.assertEqual(code, runner.EXIT_EXECUTION_DISABLED)
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(self.ledger))
        self.assertFalse(os.path.exists(self.island))
        self.assertFalse(os.path.exists(self.journal))

    def test_shadow_runs_writes_ledger_and_island(self):
        code = runner.main(self.argv("--shadow"))
        self.assertEqual(code, runner.EXIT_OK)
        self.assertTrue(os.path.exists(self.marker))
        records = DurableLedger.read(self.ledger)
        self.assertEqual(records[-1]["event"], "end")
        self.assertEqual(records[-1]["status"], "ok")
        with open(self.island, encoding="utf-8") as f:
            view = json.load(f)
        self.assertEqual(view["state"], "done")
        self.assertIn("freshness", view)

    def test_shadow_heat_failure_refuses_named_zero_child(self):
        self.write_heat({"heat_c": 95.0})
        code = runner.main(self.argv("--shadow"))
        self.assertEqual(code, runner.EXIT_GATE_REFUSED)
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(self.ledger))

    def test_shadow_scope_drift_refuses(self):
        self.write_card(action="outside-scope")
        code = runner.main(self.argv("--shadow"))
        self.assertEqual(code, runner.EXIT_GATE_REFUSED)
        self.assertFalse(os.path.exists(self.marker))

    def test_bad_card_file_usage_exit(self):
        with open(self.card_file, "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertEqual(runner.main(self.argv("--shadow")),
                         runner.EXIT_USAGE)
        self.assertFalse(os.path.exists(self.marker))

    def test_missing_heat_value_usage_exit(self):
        self.write_heat({})
        self.assertEqual(runner.main(self.argv("--shadow")),
                         runner.EXIT_USAGE)

    def test_child_error_exit_named(self):
        self.write_card(argv=[PY, "-c", "raise SystemExit(3)"])
        code = runner.main(self.argv("--shadow"))
        self.assertEqual(code, runner.EXIT_CHILD_ERROR)
        records = DurableLedger.read(self.ledger)
        self.assertEqual(records[-1]["status"], "error")

    def test_cli_subprocess_default_refuses(self):
        proc = subprocess.run(
            [PY, os.path.join(HERE, "one_path_runner.py"),
             *self.argv()], capture_output=True, text=True)
        self.assertEqual(proc.returncode,
                         runner.EXIT_EXECUTION_DISABLED)
        self.assertIn("EXECUTION_DISABLED", proc.stderr)
        self.assertFalse(os.path.exists(self.marker))


if __name__ == "__main__":
    unittest.main()
