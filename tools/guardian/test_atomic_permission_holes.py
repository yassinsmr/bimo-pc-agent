"""Adversarial holes: atomic_permission (never hole-hunted before).

Attacks:
- group/other-writable permit directory silently accepted: anyone
  with directory write can delete the consumed marker, re-issue,
  and get a second effect (reuse). Must refuse at init.
- issue() failing after creating the issued marker (dir fsync
  error) still leaves a consumable token: caller was told issue
  failed, yet consume runs the effect.
- consume() failing at dir fsync raises a raw OSError, unnamed;
  effect must not run and the token stays burned (at-most-once).
- token_id with lone surrogates crashes with UnicodeEncodeError
  instead of a named PermissionRefused.
- planted dangling symlink at the issued path: consume reports
  "never issued" and rolls back, issue then refuses forever --
  tamper evidence must burn the token, not leave it reusable
  once the symlink is removed.
- directory path swapped for a symlink after init redirects
  markers into the attacker's folder (POSIX: pin the directory
  inode, do not re-resolve the path on every operation).
- directory path is an existing regular file: raw FileExistsError
  instead of a named refusal.
Pins (already safe, must stay safe):
- effect raising burns the token: retry refused, one attempt.
- reentrant consume/issue inside the effect refused.
- bytes/None/empty token refused named.
- consume of never-issued rolls back: issue+consume after works.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

import atomic_permission
from atomic_permission import AtomicPermission, PermissionRefused

POSIX = sys.platform != "win32"


class Holes(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    @unittest.skipUnless(POSIX, "POSIX mode bits")
    def test_group_or_other_writable_dir_refused(self):
        for mode in (0o777, 0o775, 0o757):
            sub = os.path.join(self.dir, "d%o" % mode)
            os.makedirs(sub)
            os.chmod(sub, mode)
            with self.assertRaises(PermissionRefused, msg=oct(mode)):
                AtomicPermission(sub)

    @unittest.skipUnless(POSIX, "POSIX mode bits")
    def test_private_and_readonly_for_others_dir_accepted(self):
        for mode in (0o700, 0o755):
            sub = os.path.join(self.dir, "ok%o" % mode)
            os.makedirs(sub)
            os.chmod(sub, mode)
            p = AtomicPermission(sub)
            p.issue("t")
            self.assertTrue(p.consume("t"))

    def test_failed_issue_leaves_no_consumable_token(self):
        p = AtomicPermission(self.dir)
        with mock.patch.object(atomic_permission, "_fsync_dir",
                               side_effect=OSError("disk")):
            with self.assertRaises(PermissionRefused):
                p.issue("tok")
        effects = []
        with self.assertRaises(PermissionRefused):
            p.consume("tok", lambda: effects.append(1))
        self.assertEqual(effects, [])

    def test_failed_consume_named_and_burned(self):
        p = AtomicPermission(self.dir)
        p.issue("tok")
        effects = []
        with mock.patch.object(atomic_permission, "_fsync_dir",
                               side_effect=OSError("disk")):
            with self.assertRaises(PermissionRefused):
                p.consume("tok", lambda: effects.append(1))
        self.assertEqual(effects, [])
        with self.assertRaises(PermissionRefused):
            p.consume("tok", lambda: effects.append(1))
        self.assertEqual(effects, [])

    def test_surrogate_token_refused_named(self):
        p = AtomicPermission(self.dir)
        with self.assertRaises(PermissionRefused):
            p.issue("tok\ud800")
        with self.assertRaises(PermissionRefused):
            p.consume("tok\ud800")

    @unittest.skipUnless(POSIX, "symlinks")
    def test_planted_issued_symlink_burns_token(self):
        import hashlib
        p = AtomicPermission(self.dir)
        name = hashlib.sha256(b"tok").hexdigest()
        link = os.path.join(self.dir, name + ".issued")
        os.symlink(os.path.join(self.dir, "nowhere"), link)
        effects = []
        with self.assertRaises(PermissionRefused):
            p.consume("tok", lambda: effects.append(1))
        self.assertEqual(effects, [])
        os.unlink(link)  # tamper removed: token must stay burned
        with self.assertRaises(PermissionRefused):
            p.issue("tok")
        with self.assertRaises(PermissionRefused):
            p.consume("tok", lambda: effects.append(1))
        self.assertEqual(effects, [])

    @unittest.skipUnless(POSIX, "symlinks")
    def test_dir_symlink_swap_after_init_does_not_redirect(self):
        real = os.path.join(self.dir, "real")
        os.makedirs(real)
        os.chmod(real, 0o700)
        p = AtomicPermission(real)
        moved = os.path.join(self.dir, "moved")
        os.rename(real, moved)
        attacker = os.path.join(self.dir, "attacker")
        os.makedirs(attacker)
        os.symlink(attacker, real)
        p.issue("tok")
        self.assertTrue(p.consume("tok"))
        self.assertEqual(os.listdir(attacker), [])
        self.assertTrue(any(n.endswith(".consumed")
                            for n in os.listdir(moved)))

    def test_dir_path_is_file_refused_named(self):
        f = os.path.join(self.dir, "afile")
        with open(f, "w") as fh:
            fh.write("x")
        with self.assertRaises(PermissionRefused):
            AtomicPermission(f)


class Pins(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.p = AtomicPermission(self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def test_effect_raising_burns_token(self):
        self.p.issue("tok")
        attempts = []

        def boom():
            attempts.append(1)
            raise RuntimeError("effect failed")

        with self.assertRaises(RuntimeError):
            self.p.consume("tok", boom)
        with self.assertRaises(PermissionRefused):
            self.p.consume("tok", boom)
        self.assertEqual(len(attempts), 1)

    def test_reentrant_consume_and_issue_refused(self):
        self.p.issue("tok")
        seen = []

        def effect():
            for fn in (lambda: self.p.consume("tok"),
                       lambda: self.p.issue("tok")):
                try:
                    fn()
                    seen.append("allowed")
                except PermissionRefused:
                    seen.append("refused")
            return "done"

        self.assertEqual(self.p.consume("tok", effect), "done")
        self.assertEqual(seen, ["refused", "refused"])

    def test_bad_token_types_refused_named(self):
        for bad in (b"tok", None, "", 123, True):
            with self.assertRaises(PermissionRefused, msg=repr(bad)):
                self.p.issue(bad)
            with self.assertRaises(PermissionRefused, msg=repr(bad)):
                self.p.consume(bad)

    def test_never_issued_rollback_allows_later_issue(self):
        with self.assertRaises(PermissionRefused):
            self.p.consume("tok")
        self.p.issue("tok")
        self.assertTrue(self.p.consume("tok"))


if __name__ == "__main__":
    unittest.main()
