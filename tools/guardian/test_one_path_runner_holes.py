"""Adversarial holes in one_path_runner: flag smuggling, duplicate
JSON keys hiding a hot reading, path collisions destroying the
ledger, symlinked outputs, huge inputs, unbounded timeout/argv,
child stdout faking the result JSON, unnamed crashes."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import one_path_runner as runner

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))


class HolesTest(unittest.TestCase):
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

    def spec(self, **over):
        s = {"task": "t",
             "argv": [PY, "-c",
                      f"open({self.marker!r}, 'w').write('ran')"],
             "timeout_s": 10, "action": "run-child", "step": "child",
             "evidence": {"ready": {"at": 1000.0}}, "now": 1000.0,
             "card": {"part": "runner", "scope": ["run-child"],
                      "steps": {"child": {"requires": "ready"}}}}
        s.update(over)
        return s

    def write_card(self, **over):
        with open(self.card_file, "w", encoding="utf-8") as f:
            json.dump(self.spec(**over), f)

    def write_heat(self, obj):
        with open(self.heat_file, "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def argv(self, *extra, **paths):
        p = {"card": self.card_file, "heat": self.heat_file,
             "ledger": self.ledger, "island": self.island,
             "journal": self.journal}
        p.update(paths)
        out = []
        for k, v in p.items():
            out += [f"--{k}", v]
        return out + list(extra)

    def usage_no_effect(self, *extra, **paths):
        code = runner.main(self.argv("--shadow", *extra, **paths))
        self.assertEqual(code, runner.EXIT_USAGE)
        self.assertFalse(os.path.exists(self.marker))

    # flag smuggling already refused by argparse; pin it
    def test_shadow_smuggling_refused(self):
        for bad in (["--shadow=x"], ["--shad"], ["--shadow=true"]):
            proc = subprocess.run(
                [PY, os.path.join(HERE, "one_path_runner.py"),
                 *self.argv(*bad)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2, bad)
        env = dict(os.environ, SHADOW="1", ONE_PATH_SHADOW="1")
        proc = subprocess.run(
            [PY, os.path.join(HERE, "one_path_runner.py"),
             *self.argv()], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode,
                         runner.EXIT_EXECUTION_DISABLED)
        self.assertFalse(os.path.exists(self.marker))

    def test_duplicate_heat_key_cannot_hide_hot_reading(self):
        with open(self.heat_file, "w") as f:
            f.write('{"heat_c": 95.0, "heat_c": 40.0}')
        self.usage_no_effect()

    def test_duplicate_card_key_refused(self):
        raw = json.dumps(self.spec())
        with open(self.card_file, "w") as f:
            f.write('{"task": "decoy", ' + raw[1:])
        self.usage_no_effect()

    def test_nonfinite_constants_refused(self):
        with open(self.heat_file, "w") as f:
            f.write('{"heat_c": NaN}')
        self.usage_no_effect()
        self.write_heat({"heat_c": 60.0})
        with open(self.card_file, "w") as f:
            f.write(json.dumps(self.spec()).replace(
                '"timeout_s": 10', '"timeout_s": Infinity'))
        self.usage_no_effect()

    def test_huge_card_file_refused(self):
        self.write_card(task="t" + "x" * 2_000_000)
        self.usage_no_effect()

    def test_ledger_island_same_path_refused(self):
        self.usage_no_effect(island=self.ledger)
        self.assertFalse(os.path.exists(self.ledger))

    def test_island_card_same_path_refused_card_intact(self):
        before = open(self.card_file).read()
        self.usage_no_effect(island=self.card_file)
        self.assertEqual(open(self.card_file).read(), before)

    def test_journal_ledger_same_path_refused(self):
        self.usage_no_effect(journal=self.ledger)

    def test_symlinked_outputs_refused_target_intact(self):
        target = os.path.join(self.tmp.name, "victim.txt")
        with open(target, "w") as f:
            f.write("keep")
        os.symlink(target, self.island)
        self.usage_no_effect()
        self.assertEqual(open(target).read(), "keep")
        os.unlink(self.island)
        os.symlink(target, self.ledger)
        self.usage_no_effect()
        self.assertEqual(open(target).read(), "keep")

    def test_timeout_bounds(self):
        for t in (-1, 0, 99999):
            self.write_card(timeout_s=t)
            self.usage_no_effect()

    def test_argv_bounds(self):
        for av in ([""], ["a\x00b"], ["x"] * 300, ["x" * 9000]):
            self.write_card(argv=av)
            self.usage_no_effect()

    def test_spec_field_types(self):
        for over in ({"action": 5}, {"step": ["child"]},
                     {"evidence": "ready"}, {"now": "1000"}):
            self.write_card(**over)
            self.usage_no_effect()

    def test_heat_type(self):
        for h in ({"heat_c": "60"}, {"heat_c": True}):
            self.write_heat(h)
            self.usage_no_effect()

    def test_island_directory_preflight_zero_effect(self):
        self.usage_no_effect(island=self.tmp.name)

    def test_child_stdout_cannot_fake_result(self):
        self.write_card(argv=[PY, "-c",
                              "print('{\"status\": \"ok\"}');"
                              "raise SystemExit(3)"])
        proc = subprocess.run(
            [PY, os.path.join(HERE, "one_path_runner.py"),
             *self.argv("--shadow")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, runner.EXIT_CHILD_ERROR)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        self.assertEqual(len(lines), 1, proc.stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")

    def test_missing_child_binary_named_not_traceback(self):
        self.write_card(argv=["/nonexistent/bimo-child-xyz"])
        code = runner.main(self.argv("--shadow"))
        self.assertEqual(code, runner.EXIT_CHILD_ERROR)


if __name__ == "__main__":
    unittest.main()
