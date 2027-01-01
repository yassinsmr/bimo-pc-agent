"""WinError 6 at proc.wait after assign+resume (device 2027-01-01).

Root cause: test_windows_wiring patched subprocess.Popen globally at
import; its subclass replaced self._handle with an int, freeing the
real _winapi.Handle, which closes the actual process handle. Every
later Popen in the discovery process then raised WinError 6 at wait.
CPython tracker: that error means some other code closed _handle.

Robustness regardless: on the Windows job path the supervisor opens
its OWN wait handle (SYNCHRONIZE|QUERY_LIMITED|TERMINATE) while the
child is still suspended, and waits/polls/kills through it, so a
clobbered Popen handle can never eat the terminal record or the real
exit code. Simulated here: wait+poll raise OSError(6) always, the
waiter reaps via waitpid and must deliver the real rc.
"""
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from durable_ledger import DurableLedger
import stop_supervisor
from stop_supervisor import run_supervised
from test_windows_containment import FakeK32
from windows_containment import ProcessWaiter, WindowsJob

PY = sys.executable
_real_popen = subprocess.Popen


class _ClobberedHandlePopen(_real_popen):
    """Popen whose handle was closed by other code: wait/poll raise
    WinError 6 exactly as on device. Never clobbers _handle itself."""

    def wait(self, timeout=None):
        raise OSError(6, "The handle is invalid")

    def poll(self):
        raise OSError(6, "The handle is invalid")


class _WaitpidWaiter:
    """Stand-in for ProcessWaiter on POSIX: same contract, real rc."""

    def __init__(self, pid):
        self.pid = pid
        self._rc = None

    def _reap(self):
        if self._rc is not None:
            return self._rc
        try:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            return self._rc
        if pid == self.pid:
            self._rc = os.waitstatus_to_exitcode(status)
        return self._rc

    def wait(self, timeout_s=None):
        deadline = None if timeout_s is None \
            else time.monotonic() + timeout_s
        while True:
            rc = self._reap()
            if rc is not None:
                return rc
            if deadline is not None and time.monotonic() >= deadline:
                return None
            time.sleep(0.01)

    def poll(self):
        return self._reap()

    def terminate(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def close(self):
        pass


# POSIX: waitpid stand-in waiter. Windows: the real ProcessWaiter
# (os.waitpid exists there but WNOHANG/SIGKILL do not, so the
# stand-in itself was the device failure; fake job + suspended
# child + real resume/waiter is the Windows equivalent proof).
class ClobberedWaitTest(unittest.TestCase):
    def setUp(self):
        subprocess.Popen = _ClobberedHandlePopen
        stop_supervisor.subprocess.Popen = _ClobberedHandlePopen

    def tearDown(self):
        subprocess.Popen = _real_popen
        stop_supervisor.subprocess.Popen = _real_popen

    def _run(self, argv, timeout_s, **kw):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.jsonl")
            fake = FakeK32()
            with DurableLedger(path) as ledger:
                result = run_supervised(
                    ledger, "t", argv, timeout_s,
                    windows_job_factory=lambda: WindowsJob(k32=fake),
                    windows_waiter_factory=(
                        None if sys.platform == "win32"
                        else _WaitpidWaiter), **kw)
            return result, DurableLedger.read(path)

    def test_real_exit_code_despite_winerror6_wait(self):
        result, records = self._run(
            [PY, "-c", "raise SystemExit(3)"], 5)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(records[-1]["event"], "end")
        self.assertEqual(records[-1]["returncode"], 3)

    def test_timeout_stop_despite_winerror6_wait(self):
        result, records = self._run(
            [PY, "-c", "import time; time.sleep(30)"], 0.3,
            grace_s=0.3)
        self.assertEqual(result.status, "stopped")
        self.assertEqual(records[-1]["event"], "end")
        self.assertEqual(records[-1]["status"], "stopped")
        self.assertIsNotNone(records[-1]["returncode"])


class ProcessWaiterFakeK32Test(unittest.TestCase):
    def test_open_wait_exitcode_close_sequence(self):
        class WaitK32(FakeK32):
            def WaitForSingleObject(self, handle, ms):
                self.calls.append(("wait", handle, ms))
                return 0  # WAIT_OBJECT_0

            def GetExitCodeProcess(self, handle, code_ptr):
                self.calls.append(("exitcode", handle))
                code_ptr._obj.value = 7
                return 1

            def TerminateProcess(self, handle, code):
                self.calls.append(("terminateproc", handle, code))
                return 1

        fake = WaitK32()
        waiter = ProcessWaiter(4242, k32=fake)
        self.assertEqual(waiter.wait(2.5), 7)
        waiter.close()
        waiter.close()
        kinds = [c[0] for c in fake.calls]
        self.assertEqual(kinds, ["open", "wait", "exitcode", "close"])
        # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | TERMINATE
        self.assertEqual(fake.calls[0][2], 0x00100000 | 0x1000 | 0x0001)
        self.assertEqual(fake.calls[1][2], 2500)  # ms, not seconds

    def test_wait_timeout_returns_none(self):
        class TimeoutK32(FakeK32):
            def WaitForSingleObject(self, handle, ms):
                return 0x102  # WAIT_TIMEOUT

        waiter = ProcessWaiter(4242, k32=TimeoutK32())
        self.assertIsNone(waiter.wait(0.1))
        self.assertIsNone(waiter.poll())
        waiter.close()


if __name__ == "__main__":
    unittest.main()
