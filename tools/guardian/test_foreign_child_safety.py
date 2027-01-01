"""Acceptance: containment never signals a foreign process (2026-12-30).

Ganter pulse 839 holes, made testable: a host child spawned after the
pre-run snapshot is not an adopted orphan and must survive both the
clean-exit sweep and the timeout stop; a pid whose start time does not
match the captured identity (reuse) must never be signalled; the
subreaper mark is restored after the run.
"""
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from one_path import run_one_path
import stop_supervisor as sup

PY = sys.executable


def alive(pid, proc=None):
    if proc is not None:
        return proc.poll() is None
    if sys.platform == "win32":
        # No /proc on Windows: poll through our own wait handle.
        from windows_containment import ProcessWaiter
        try:
            waiter = ProcessWaiter(pid)
        except Exception:
            return False
        try:
            return waiter.poll() is None
        finally:
            waiter.close()
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


class ForeignChildSafetyTest(unittest.TestCase):
    def _run_with_foreign(self, task_code, timeout_s):
        foreign = {}

        def spawn_foreign():
            time.sleep(0.3)
            foreign["proc"] = subprocess.Popen(
                [PY, "-c", "import time;time.sleep(60)"])

        prior = sup._get_subreaper()
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "ledger.jsonl")
            t = threading.Thread(target=spawn_foreign)
            t.start()
            result, _feed = run_one_path(
                ledger, "task", [PY, "-c", task_code],
                timeout_s=timeout_s, heat_c=60)
            t.join()
        proc = foreign["proc"]
        try:
            self.assertTrue(
                alive(proc.pid, proc),
                "foreign host child was signalled by containment")
            self.assertEqual(sup._get_subreaper(), prior,
                             "subreaper mark not restored")
            return result
        finally:
            proc.kill()
            proc.wait()

    def test_foreign_child_survives_clean_exit_sweep(self):
        result = self._run_with_foreign("import time;time.sleep(1.0)", 10)
        self.assertEqual(result.status, "ok")
        # Windows: adopted sweep cannot enumerate -> survivors
        # unknown (None), never a claimed []; job close is the sweep.
        self.assertEqual(result.survivors,
                         None if sys.platform == "win32" else [])

    def test_foreign_child_survives_timeout_stop(self):
        result = self._run_with_foreign("import time;time.sleep(60)", 1.5)
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.survivors,
                         None if sys.platform == "win32" else [])

    def test_identity_mismatch_never_signalled(self):
        proc = subprocess.Popen([PY, "-c", "import time;time.sleep(60)"])
        try:
            if sys.platform == "win32":
                # No /proc identity and no SIGKILL on Windows: a
                # bare-pid signal must refuse for every start time,
                # and the foreign child stays untouched.
                self.assertIsNone(sup._proc_start_time(proc.pid))
                self.assertFalse(sup._signal_verified(
                    proc.pid, 12345, signal.SIGTERM))
                self.assertFalse(sup._signal_verified(
                    proc.pid, None, signal.SIGTERM))
                self.assertTrue(alive(proc.pid, proc))
                return
            start = sup._proc_start_time(proc.pid)
            self.assertIsNotNone(start)
            self.assertFalse(
                sup._signal_verified(proc.pid, start + 1, signal.SIGKILL))
            self.assertTrue(alive(proc.pid, proc))
            self.assertTrue(
                sup._signal_verified(proc.pid, start, signal.SIGKILL))
            proc.wait(timeout=5)
            self.assertFalse(alive(proc.pid, proc))
        finally:
            if alive(proc.pid, proc):
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main(verbosity=2)
