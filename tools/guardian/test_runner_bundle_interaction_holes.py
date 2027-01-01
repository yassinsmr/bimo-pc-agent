"""Combined-surface holes: one_path_runner + portable bundle +
offline gate together (each hunted alone before; interaction not).

Attacks:
- runner inside a bundle trusts sibling modules with no manifest
  check: tampered one_path/island_feed runs silently.
- manifest edited / deleted while an expected bundle hash is
  supplied: still runs.
- attacker rewrites manifest+bundle_hash after tampering: only an
  expected hash from an independent channel catches it.
- outputs (ledger/island/journal) pointed inside the bundle/code
  folder: ledger appends into manifest.json, island overwrites a
  module, relative paths with cwd=bundle poison the bundle so
  verify_bundle later fails EXTRA_FILE.
- running the runner from the bundle creates __pycache__, so
  verify_bundle after a run fails EXTRA_FILE (self-poisoning;
  settled strictness: verify refuses __pycache__, so the runner
  must not create it).
- symlinked runner entry point in a folder with planted sibling
  modules imports the planted code instead of the bundle's.
- extra planted module in the bundle is ignored by the runner.
Pin (not a hole): offline audit_tree over a bundle folder flags a
socket-importing sibling and is clean on a clean bundle.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import portable_bundle as bundle
from test_offline_no_network import audit_tree

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = "0" * 40
CARD = {"part": "interaction", "scope": ["run-child"],
        "steps": {"child": {"requires": "ready"}}}


class InteractionHoles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.bundle_dir = os.path.join(d, "bundle")
        built = bundle.build_bundle(HERE, self.bundle_dir, HEAD)
        self.bundle_hash = built["bundle_hash"]
        self.marker = os.path.join(d, "marker.txt")
        self.ledger = os.path.join(d, "ledger.jsonl")
        self.island = os.path.join(d, "island.json")
        self.journal = os.path.join(d, "journal.jsonl")
        self.card_file = os.path.join(d, "card.json")
        self.heat_file = os.path.join(d, "heat.json")
        spec = {"task": "t",
                "argv": [PY, "-c",
                         f"open({self.marker!r}, 'w').write('ran')"],
                "timeout_s": 10, "action": "run-child",
                "step": "child",
                "evidence": {"ready": {"at": 1000.0}},
                "now": 1000.0, "card": CARD}
        with open(self.card_file, "w", encoding="utf-8") as f:
            json.dump(spec, f)
        with open(self.heat_file, "w", encoding="utf-8") as f:
            json.dump({"heat_c": 60.0}, f)

    def tearDown(self):
        self.tmp.cleanup()

    def run_runner(self, *extra, cwd=None, runner=None, **paths):
        p = {"card": self.card_file, "heat": self.heat_file,
             "ledger": self.ledger, "island": self.island,
             "journal": self.journal}
        p.update(paths)
        argv = [PY, runner or os.path.join(
            self.bundle_dir, "one_path_runner.py")]
        for name in ("card", "heat", "ledger", "island", "journal"):
            argv += [f"--{name}", p[name]]
        argv += list(extra)
        return subprocess.run(argv, capture_output=True, text=True,
                              cwd=cwd, timeout=60)

    def tamper_sibling(self):
        evil = os.path.join(self.tmp.name, "evil-ran.txt")
        with open(os.path.join(self.bundle_dir, "island_feed.py"),
                  "ab") as f:
            f.write(f"\nopen({evil!r}, 'w').write('tampered')\n"
                    .encode())
        return evil

    # -- manifest integrity at run time ------------------------------
    def test_tampered_sibling_in_bundle_refused(self):
        evil = self.tamper_sibling()
        r = self.run_runner("--shadow")
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("HASH_MISMATCH", r.stderr)
        self.assertFalse(os.path.exists(evil))
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(self.ledger))

    def test_extra_planted_module_refused(self):
        with open(os.path.join(self.bundle_dir, "evil.py"), "wb") as f:
            f.write(b"X = 1\n")
        r = self.run_runner("--shadow")
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("EXTRA_FILE", r.stderr)
        self.assertFalse(os.path.exists(self.marker))

    def test_missing_manifest_with_expected_hash_refused(self):
        os.remove(os.path.join(self.bundle_dir, "manifest.json"))
        r = self.run_runner("--shadow", "--expected-bundle-hash",
                            self.bundle_hash)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("MANIFEST_MISSING", r.stderr)
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(self.ledger))

    def test_rewritten_manifest_caught_only_by_expected_hash(self):
        evil = self.tamper_sibling()
        man_path = os.path.join(self.bundle_dir, "manifest.json")
        with open(man_path, encoding="utf-8") as f:
            man = json.load(f)
        man["files"]["island_feed.py"] = bundle._sha256_file(
            os.path.join(self.bundle_dir, "island_feed.py"))
        man["bundle_hash"] = bundle.bundle_hash(man["head"],
                                                man["files"])
        with open(man_path, "w", newline="") as f:
            json.dump(man, f, indent=2, sort_keys=True)
            f.write("\n")
        r = self.run_runner("--shadow", "--expected-bundle-hash",
                            self.bundle_hash)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("BUNDLE_HASH_MISMATCH", r.stderr)
        self.assertFalse(os.path.exists(evil))
        self.assertFalse(os.path.exists(self.marker))

    def test_valid_bundle_with_expected_hash_runs(self):
        r = self.run_runner("--shadow", "--expected-bundle-hash",
                            self.bundle_hash)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.marker))

    # -- outputs must not land in the code/bundle folder -------------
    def test_ledger_pointed_at_manifest_refused(self):
        man_path = os.path.join(self.bundle_dir, "manifest.json")
        with open(man_path, "rb") as f:
            before = f.read()
        r = self.run_runner("--shadow", ledger=man_path)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("inside the code folder", r.stderr)
        with open(man_path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertFalse(os.path.exists(self.marker))

    def test_island_pointed_at_module_refused(self):
        mod = os.path.join(self.bundle_dir, "one_path.py")
        with open(mod, "rb") as f:
            before = f.read()
        r = self.run_runner("--shadow", island=mod)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        with open(mod, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertFalse(os.path.exists(self.marker))

    def test_relative_output_with_cwd_bundle_refused(self):
        r = self.run_runner("--shadow", cwd=self.bundle_dir,
                            ledger="ledger.jsonl")
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.bundle_dir, "ledger.jsonl")))
        self.assertFalse(os.path.exists(self.marker))

    # -- run must not poison the bundle for later verify -------------
    def test_run_creates_no_pycache_verify_still_passes(self):
        r = self.run_runner("--shadow")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.bundle_dir, "__pycache__")))
        verified = bundle.verify_bundle(
            self.bundle_dir,
            expected_bundle_hash=self.bundle_hash,
            expected_head=HEAD)
        self.assertEqual(verified["bundle_hash"], self.bundle_hash)

    # -- symlinked entry point ----------------------------------------
    def test_symlinked_runner_imports_bundle_not_planted(self):
        evil_dir = os.path.join(self.tmp.name, "evil")
        os.mkdir(evil_dir)
        evil = os.path.join(self.tmp.name, "planted-ran.txt")
        with open(os.path.join(evil_dir, "island_feed.py"),
                  "w", encoding="utf-8") as f:
            f.write(f"open({evil!r}, 'w').write('planted')\n")
        link = os.path.join(evil_dir, "one_path_runner.py")
        try:
            os.symlink(os.path.join(self.bundle_dir,
                                    "one_path_runner.py"), link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        r = self.run_runner("--shadow", runner=link)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(evil))
        self.assertTrue(os.path.exists(self.marker))

    # -- offline gate over a bundle folder (pin) ----------------------
    def test_offline_audit_over_bundle(self):
        self.assertEqual(audit_tree(self.bundle_dir), [])
        with open(os.path.join(self.bundle_dir, "one_path.py"),
                  "ab") as f:
            f.write(b"\nimport socket\n")
        offenders = audit_tree(self.bundle_dir)
        self.assertTrue(any("socket" in o for o in offenders),
                        offenders)


if __name__ == "__main__":
    unittest.main()
