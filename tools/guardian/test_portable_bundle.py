"""Portable bundle builder + verifier (Sunday sheet item 6).

Predecessor pattern: per-file sha256 manifest (Python wheel RECORD,
Debian checksums), one bundle hash as the reference sent through an
independent channel, manifest itself excluded from its own hashes,
strict verify -- mismatch, extra, or missing file refuses named.
No installer, no download: a plain folder of visible files.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import portable_bundle as bundle

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = "24df09c" + "0" * 33


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.src = os.path.join(d, "guardian")
        os.makedirs(self.src)
        # Bytes, not text: Windows text mode translates \n to \r\n,
        # which would change the sha256 the manifest must record.
        for name, body in (("one_path.py", b"X = 1\n"),
                           ("one_path_runner.py", b"Y = 2\n"),
                           ("test_one_path.py", b"Z = 3\n"),
                           ("notes.md", b"not code\n")):
            with open(os.path.join(self.src, name), "wb") as fh:
                fh.write(body)
        os.makedirs(os.path.join(self.src, "__pycache__"))
        with open(os.path.join(self.src, "__pycache__", "x.pyc"),
                  "wb") as fh:
            fh.write(b"\x00")
        self.dest = os.path.join(d, "portable")

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, head=HEAD):
        return bundle.build_bundle(self.src, self.dest, head)

    def manifest(self):
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME)) as fh:
            return json.load(fh)

    def test_build_copies_py_only_with_manifest(self):
        result = self.build()
        self.assertEqual(sorted(os.listdir(self.dest)),
                         ["manifest.json", "one_path.py",
                          "one_path_runner.py", "test_one_path.py"])
        man = self.manifest()
        self.assertEqual(man["head"], HEAD)
        self.assertEqual(
            man["files"]["one_path.py"],
            hashlib.sha256(b"X = 1\n").hexdigest())
        self.assertEqual(result["bundle_hash"], man["bundle_hash"])
        self.assertEqual(result["files"], 3)

    def test_verify_clean_bundle(self):
        self.build()
        result = bundle.verify_bundle(self.dest)
        self.assertEqual(result["head"], HEAD)
        self.assertEqual(result["files"], 3)

    def test_verify_expected_hash_and_head(self):
        built = self.build()
        bundle.verify_bundle(
            self.dest, expected_bundle_hash=built["bundle_hash"],
            expected_head=HEAD)
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest,
                                 expected_bundle_hash="0" * 64)
        self.assertIn("BUNDLE_HASH_MISMATCH", str(ctx.exception))
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest, expected_head="a" * 40)
        self.assertIn("HEAD_MISMATCH", str(ctx.exception))

    def test_tampered_file_refused_named(self):
        self.build()
        with open(os.path.join(self.dest, "one_path.py"), "ab") as fh:
            fh.write(b"evil = True\n")
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest)
        self.assertIn("HASH_MISMATCH", str(ctx.exception))
        self.assertIn("one_path.py", str(ctx.exception))

    def test_extra_file_refused_named(self):
        self.build()
        with open(os.path.join(self.dest, "planted.py"), "wb") as fh:
            fh.write(b"evil = True\n")
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest)
        self.assertIn("EXTRA_FILE", str(ctx.exception))
        self.assertIn("planted.py", str(ctx.exception))

    def test_missing_file_refused_named(self):
        self.build()
        os.remove(os.path.join(self.dest, "one_path_runner.py"))
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest)
        self.assertIn("MISSING_FILE", str(ctx.exception))

    def test_tampered_manifest_refused(self):
        self.build()
        man = self.manifest()
        man["files"]["one_path.py"] = hashlib.sha256(
            b"X = 1\nevil = True\n").hexdigest()
        with open(os.path.join(self.dest, "one_path.py"), "ab") as fh:
            fh.write(b"evil = True\n")
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME),
                  "w", newline="") as fh:
            json.dump(man, fh)
        # bundle_hash no longer matches the edited manifest body
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest)
        self.assertIn("BUNDLE_HASH_MISMATCH", str(ctx.exception))

    def test_build_refuses_bad_head_zero_effect(self):
        with self.assertRaises(bundle.BundleRefused):
            self.build(head="not-a-head")
        self.assertFalse(os.path.exists(self.dest))

    def test_build_refuses_nonempty_dest(self):
        os.makedirs(self.dest)
        with open(os.path.join(self.dest, "old.py"), "wb") as fh:
            fh.write(b"old\n")
        with self.assertRaises(bundle.BundleRefused) as ctx:
            self.build()
        self.assertIn("DEST_NOT_EMPTY", str(ctx.exception))
        self.assertEqual(os.listdir(self.dest), ["old.py"])

    def test_build_refuses_dest_inside_src(self):
        with self.assertRaises(bundle.BundleRefused):
            bundle.build_bundle(
                self.src, os.path.join(self.src, "portable"), HEAD)

    def test_symlink_in_src_refused(self):
        if not hasattr(os, "symlink"):
            self.skipTest("no symlink")
        try:
            os.symlink(os.path.join(self.src, "one_path.py"),
                       os.path.join(self.src, "link.py"))
        except OSError:
            self.skipTest("symlink not permitted")
        with self.assertRaises(bundle.BundleRefused) as ctx:
            self.build()
        self.assertIn("SYMLINK", str(ctx.exception))
        self.assertFalse(os.path.exists(self.dest))

    def test_manifest_path_escape_refused(self):
        self.build()
        man = self.manifest()
        man["files"]["../escape.py"] = "0" * 64
        man["bundle_hash"] = bundle.bundle_hash(man["head"],
                                                man["files"])
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME),
                  "w", newline="") as fh:
            json.dump(man, fh)
        with self.assertRaises(bundle.BundleRefused) as ctx:
            bundle.verify_bundle(self.dest)
        self.assertIn("PATH_ESCAPE", str(ctx.exception))

    def test_cli_build_verify_roundtrip(self):
        script = os.path.join(HERE, "portable_bundle.py")
        proc = subprocess.run(
            [PY, script, "build", "--src", self.src,
             "--dest", self.dest, "--head", HEAD],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        built = json.loads(proc.stdout)
        proc = subprocess.run(
            [PY, script, "verify", "--folder", self.dest,
             "--expected-bundle-hash", built["bundle_hash"],
             "--expected-head", HEAD],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(self.dest, "one_path.py"), "ab") as fh:
            fh.write(b"evil\n")
        proc = subprocess.run(
            [PY, script, "verify", "--folder", self.dest],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, bundle.EXIT_REFUSED)
        self.assertIn("HASH_MISMATCH", proc.stderr)


if __name__ == "__main__":
    unittest.main()
