"""Device-evidence fixes (ASUS Windows 11, Python 3.13, 2027-01-01).

On device: 55 run, 45 pass, 1 failure, 9 errors. Root causes pinned
here by simulating win32 on any host:
- _fsync_dir os.open(dir, O_RDONLY) -> PermissionError on Windows
  (durable_ledger, atomic_permission).
- contained_run os.fork absent on Windows -> must refuse cleanly
  zero-effect, pointing at windows_containment.
- test_eye_observer sys.exit at import breaks unittest discovery.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _win32():
    return mock.patch.object(sys, "platform", "win32")


def _dir_open_denied(real_open):
    def fake(path, flags, *a, **kw):
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied", path)
        return real_open(path, flags, *a, **kw)
    return fake


class FsyncDirWindows(unittest.TestCase):
    def test_atomic_permission_issue_consume_on_win32(self):
        import atomic_permission
        with tempfile.TemporaryDirectory() as d, _win32(), \
                mock.patch.object(os, "open",
                                  _dir_open_denied(os.open)):
            p = atomic_permission.AtomicPermission(d)
            p.issue("tok")
            self.assertTrue(p.consume("tok"))
            with self.assertRaises(atomic_permission.PermissionRefused):
                p.consume("tok")

    def test_durable_ledger_create_append_on_win32(self):
        import durable_ledger
        with tempfile.TemporaryDirectory() as d, _win32(), \
                mock.patch.object(os, "open",
                                  _dir_open_denied(os.open)):
            path = os.path.join(d, "ledger.jsonl")
            with durable_ledger.DurableLedger(path) as led:
                led.append({"event": "x"})
            with durable_ledger.DurableLedger(path) as led:
                self.assertEqual(led.count, 1)


class ContainedRunWindows(unittest.TestCase):
    def test_refuses_cleanly_on_win32_zero_effect(self):
        import contained_run
        with _win32():
            with self.assertRaises(Exception) as cm:
                contained_run.run_contained(
                    [sys.executable, "-c", "pass"], timeout_s=5)
        self.assertIn("windows_containment", str(cm.exception))
        self.assertNotIsInstance(cm.exception, AttributeError)


class EyeObserverDiscovery(unittest.TestCase):
    def test_import_does_not_exit_and_main_passes(self):
        import importlib
        mod = importlib.import_module("test_eye_observer")
        self.assertTrue(hasattr(mod, "main"))
        self.assertEqual(mod.main(), 0)


if __name__ == "__main__":
    unittest.main()
