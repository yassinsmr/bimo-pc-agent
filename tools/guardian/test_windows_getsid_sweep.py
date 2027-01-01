"""Windows sweep crash (device retest 2027-01-01 05:18 ASUS:
64 run, 50 pass, 5 skipped, 1 failure, 8 errors).

Wait-handle fix proven on device (clean exit + timeout both reached
the sweep); new root: _adopted() called os.getsid(0), POSIX-only,
crashing the Windows job path AFTER completion, eating the terminal
record. Foreign-child tests hit the same call. On Windows there is
no /proc enumeration and no subreaper adoption: the adopted-orphan
sweep IS the job object's KILL_ON_JOB_CLOSE, so survivors are
unknown (None), never a claimed [], and never a crash.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from durable_ledger import DurableLedger
import stop_supervisor
from stop_supervisor import run_supervised

PY = sys.executable


class NoGetsidSweep(unittest.TestCase):
    def _ledger(self):
        d = tempfile.mkdtemp()
        self._path = os.path.join(d, "ledger.jsonl")
        return DurableLedger(self._path)

    def test_adopted_no_getsid_returns_empty_not_crash(self):
        with mock.patch.object(os, "getsid", None, create=True):
            self.assertEqual(stop_supervisor._adopted(set(), 999999), [])

    def test_sweep_no_getsid_survivors_unknown_none(self):
        with mock.patch.object(os, "getsid", None, create=True):
            self.assertIsNone(
                stop_supervisor._sweep_adopted(set(), 999999, 0.1))

    def test_reap_no_wnohang_never_crashes(self):
        with mock.patch.object(os, "WNOHANG", None, create=True):
            stop_supervisor._reap(999999)  # must not raise

    def test_clean_exit_no_getsid_terminal_record_lands(self):
        ledger = self._ledger()
        with mock.patch.object(os, "getsid", None, create=True):
            result = run_supervised(
                ledger, "t", [PY, "-c", "pass"], timeout_s=10)
        self.assertEqual(result.status, "ok")
        self.assertIsNone(result.survivors)  # unknown, never claimed []
        events = [r["event"] for r in DurableLedger.read(self._path)]
        self.assertEqual(events[-1], "end")

    def test_timeout_no_getsid_terminal_record_lands(self):
        ledger = self._ledger()
        with mock.patch.object(os, "getsid", None, create=True):
            result = run_supervised(
                ledger, "t",
                [PY, "-c", "import time; time.sleep(30)"],
                timeout_s=0.3, grace_s=0.5)
        self.assertEqual(result.status, "stopped")
        self.assertIsNone(result.survivors)
        events = [r["event"] for r in DurableLedger.read(self._path)]
        self.assertEqual(events[-1], "end")


class IsolatedCallbackWindowsGate(unittest.TestCase):
    def test_run_isolated_refuses_zero_effect_on_win32(self):
        import isolated_callback
        ran = []
        with mock.patch.object(sys, "platform", "win32"):
            with self.assertRaises(isolated_callback.CallbackFailed):
                isolated_callback.run_isolated(
                    lambda: ran.append(1), timeout_s=1.0)
        self.assertEqual(ran, [])


if __name__ == "__main__":
    unittest.main()
