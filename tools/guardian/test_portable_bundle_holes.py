"""Adversarial holes: portable_bundle.

Attacks: manifest path escapes (drive/colon/ADS/newline names),
case-collision filenames, extra hidden files and directories,
manifest self-reference/extra keys, head/hash format tricks
(trailing newline past $), bundle-hash forgery with edited
manifest+files, symlink swap, huge manifest.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import portable_bundle as bundle

HEAD = "ddfc6f4" + "0" * 33


class BundleHolesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.src = os.path.join(d, "guardian")
        os.makedirs(self.src)
        for name, body in (("one_path.py", b"X = 1\n"),
                           ("runner.py", b"Y = 2\n")):
            with open(os.path.join(self.src, name), "wb") as fh:
                fh.write(body)
        self.dest = os.path.join(d, "portable")
        self.built = bundle.build_bundle(self.src, self.dest, HEAD)

    def tearDown(self):
        self.tmp.cleanup()

    def manifest(self):
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME)) as fh:
            return json.load(fh)

    def write_manifest(self, man, recompute=True):
        if recompute:
            man["bundle_hash"] = bundle.bundle_hash(man["head"],
                                                    man["files"])
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME),
                  "w", newline="") as fh:
            json.dump(man, fh)

    def refused(self, needle, fn, *args, **kw):
        with self.assertRaises(bundle.BundleRefused) as ctx:
            fn(*args, **kw)
        self.assertIn(needle, str(ctx.exception))

    # -- format tricks -------------------------------------------------
    def test_head_trailing_newline_refused(self):
        dest2 = os.path.join(self.tmp.name, "p2")
        self.refused("BAD_HEAD", bundle.build_bundle,
                     self.src, dest2, HEAD + "\n")
        self.assertFalse(os.path.exists(dest2))

    def test_hash_trailing_newline_refused(self):
        man = self.manifest()
        man["files"]["one_path.py"] += "\n"
        self.write_manifest(man)
        self.refused("MANIFEST_MALFORMED", bundle.verify_bundle,
                     self.dest)

    # -- manifest path escapes -----------------------------------------
    def test_manifest_evil_names_refused(self):
        for evil in ("C:evil.py", "a:b.py", "one_path.py::$DATA.py",
                     ".hidden.py", "CON.py", "nul.py", "a b.py",
                     "a\nb.py", ".py", "trailing.py ", "..py"):
            man = self.manifest()
            man["files"] = {evil: "0" * 64}
            self.write_manifest(man)
            with self.subTest(evil=evil):
                self.refused("PATH_ESCAPE", bundle.verify_bundle,
                             self.dest)

    def test_bundle_hash_newline_name_collision_forgery(self):
        # One file whose name embeds "name:hash\nname" must not be
        # able to forge the bundle hash of the two-file set.
        h1 = hashlib.sha256(b"X = 1\n").hexdigest()
        h2 = hashlib.sha256(b"Y = 2\n").hexdigest()
        forged_name = f"one_path.py:{h1}\nrunner.py"
        self.assertEqual(
            bundle.bundle_hash(HEAD, {"one_path.py": h1,
                                      "runner.py": h2}),
            bundle.bundle_hash(HEAD, {forged_name: h2}))
        man = self.manifest()
        man["files"] = {forged_name: h2}
        self.write_manifest(man)
        self.refused("PATH_ESCAPE", bundle.verify_bundle, self.dest)

    # -- case collisions ------------------------------------------------
    def test_manifest_case_collision_refused(self):
        man = self.manifest()
        man["files"]["ONE_PATH.py"] = man["files"]["one_path.py"]
        self.write_manifest(man)
        self.refused("CASE_COLLISION", bundle.verify_bundle, self.dest)

    def test_build_case_collision_refused(self):
        try:
            with open(os.path.join(self.src, "ONE_PATH.py"), "wb") as fh:
                fh.write(b"X = 1\n")
        except OSError:
            self.skipTest("case-insensitive fs")
        if len([n for n in os.listdir(self.src)
                if n.casefold() == "one_path.py"]) < 2:
            self.skipTest("case-insensitive fs")
        dest2 = os.path.join(self.tmp.name, "p2")
        self.refused("CASE_COLLISION", bundle.build_bundle,
                     self.src, dest2, HEAD)
        self.assertFalse(os.path.exists(dest2))

    def test_build_evil_src_names_refused_zero_effect(self):
        for evil in (".hidden.py", "CON.py"):
            with open(os.path.join(self.src, evil), "wb") as fh:
                fh.write(b"evil\n")
            dest2 = os.path.join(self.tmp.name, "p2")
            with self.subTest(evil=evil):
                self.refused("PATH_ESCAPE", bundle.build_bundle,
                             self.src, dest2, HEAD)
                self.assertFalse(os.path.exists(dest2))
            os.remove(os.path.join(self.src, evil))

    # -- extra / hidden / directories -----------------------------------
    def test_extra_hidden_file_refused(self):
        with open(os.path.join(self.dest, ".planted.py"), "wb") as fh:
            fh.write(b"evil\n")
        self.refused("EXTRA_FILE", bundle.verify_bundle, self.dest)

    def test_extra_subdir_refused(self):
        os.makedirs(os.path.join(self.dest, "__pycache__"))
        with open(os.path.join(self.dest, "__pycache__", "x.pyc"),
                  "wb") as fh:
            fh.write(b"\x00")
        self.refused("EXTRA_FILE", bundle.verify_bundle, self.dest)

    def test_manifest_file_replaced_by_dir_named_refusal(self):
        os.remove(os.path.join(self.dest, "one_path.py"))
        os.makedirs(os.path.join(self.dest, "one_path.py"))
        self.refused("NOT_REGULAR", bundle.verify_bundle, self.dest)

    def test_dir_open_permission_error_named_refusal(self):
        # Windows: os.open on a directory raises PermissionError
        # instead of returning an fd fstat can reject (device
        # 2027-01-01: 164 run, this 1 error unnamed).
        from unittest import mock
        os.remove(os.path.join(self.dest, "one_path.py"))
        os.makedirs(os.path.join(self.dest, "one_path.py"))
        real_open = os.open

        def windows_open(path, flags, *a, **kw):
            if os.path.isdir(path):
                raise PermissionError(13, "Permission denied", path)
            return real_open(path, flags, *a, **kw)

        with mock.patch.object(bundle.os, "open", windows_open):
            self.refused("NOT_REGULAR", bundle.verify_bundle,
                         self.dest)

    # -- manifest shape / self-reference --------------------------------
    def test_manifest_extra_key_refused(self):
        man = self.manifest()
        man["evil"] = {"anything": True}
        self.write_manifest(man)
        self.refused("MANIFEST_MALFORMED", bundle.verify_bundle,
                     self.dest)

    def test_huge_manifest_refused(self):
        man = self.manifest()
        with open(os.path.join(self.dest, bundle.MANIFEST_NAME),
                  "w", newline="") as fh:
            fh.write(json.dumps(man) + " " * (2 * 1024 * 1024))
        self.refused("MANIFEST_TOO_LARGE", bundle.verify_bundle,
                     self.dest)

    # -- forgery with recomputed hash: reference channel decides -------
    def test_forged_bundle_refused_only_by_reference_hash(self):
        with open(os.path.join(self.dest, "one_path.py"), "ab") as fh:
            fh.write(b"evil = True\n")
        man = self.manifest()
        with open(os.path.join(self.dest, "one_path.py"), "rb") as fh:
            man["files"]["one_path.py"] = hashlib.sha256(
                fh.read()).hexdigest()
        self.write_manifest(man)  # attacker recomputes bundle_hash
        # Self-consistent forgery passes alone -- by design the
        # reference hash from the independent channel is the proof.
        bundle.verify_bundle(self.dest)
        self.refused("BUNDLE_HASH_MISMATCH", bundle.verify_bundle,
                     self.dest,
                     expected_bundle_hash=self.built["bundle_hash"])

    # -- symlink swap ----------------------------------------------------
    def test_file_swapped_for_symlink_refused(self):
        target = os.path.join(self.tmp.name, "outside.py")
        with open(target, "wb") as fh:
            fh.write(b"X = 1\n")  # same bytes, wrong place
        os.remove(os.path.join(self.dest, "one_path.py"))
        try:
            os.symlink(target, os.path.join(self.dest, "one_path.py"))
        except OSError:
            self.skipTest("symlink not permitted")
        self.refused("SYMLINK", bundle.verify_bundle, self.dest)

    def test_bundle_folder_symlink_refused(self):
        link = os.path.join(self.tmp.name, "link-bundle")
        try:
            os.symlink(self.dest, link)
        except OSError:
            self.skipTest("symlink not permitted")
        self.refused("SYMLINK", bundle.verify_bundle, link)


if __name__ == "__main__":
    unittest.main()
