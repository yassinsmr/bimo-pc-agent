"""Assign-failure cleanup (device 2027-01-01: assign failed, then
proc.wait raised WinError 6 invalid handle, no end record).
Simulated: assign fails AND wait raises OSError once. Supervisor
must still kill the child, write the terminal end record, and raise
ContainmentUnavailable -- never the invalid-handle crash, never an
orphan. Also: suspended-start kwargs and resume via snapshot."""
import os
import subprocess
import sys
import tempfile
import time

from durable_ledger import DurableLedger
import stop_supervisor
from stop_supervisor import run_supervised, _popen_kwargs
from test_windows_containment import FakeK32
from windows_containment import (
    ContainmentUnavailable, WindowsJob, resume_process)

PY = sys.executable
_real_popen = subprocess.Popen


class _BadWaitPopen(_real_popen):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        # Never replace _handle on real Windows: freeing the
        # _winapi.Handle closes the actual process handle (the
        # WinError 6 root cause on device 2027-01-01).
        if sys.platform != "win32":
            self._handle = 100000 + self.pid
        self._wait_calls = 0

    def wait(self, timeout=None):
        self._wait_calls += 1
        if self._wait_calls == 1:
            raise OSError(6, "The handle is invalid")
        return super().wait(timeout=timeout)


def main():
    n = 0
    # 1. Assign failure + invalid-handle wait: clean refusal.
    subprocess.Popen = _BadWaitPopen
    stop_supervisor.subprocess.Popen = _BadWaitPopen
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            fake = FakeK32(assign=0)
            try:
                with DurableLedger(path) as ledger:
                    run_supervised(
                        ledger, "t",
                        [PY, "-c", "import time; time.sleep(30)"], 5,
                        windows_job_factory=lambda: WindowsJob(k32=fake))
                raise AssertionError("should have raised")
            except ContainmentUnavailable:
                pass
            records = DurableLedger.read(path)
            assert records[-1]["event"] == "end", records
            assert records[-1]["status"] == "error"
            assert "assign failed" in records[-1]["error"]
    finally:
        subprocess.Popen = _real_popen
        stop_supervisor.subprocess.Popen = _real_popen
    n += 1
    # 2. Windows + job: child created suspended; without job / off
    #    Windows: no creationflags leaking into POSIX Popen.
    kw = _popen_kwargs("win32", suspended=True)
    assert kw.get("creationflags", 0) & 0x00000004, kw  # CREATE_SUSPENDED
    assert "creationflags" not in _popen_kwargs("win32")
    assert "creationflags" not in _popen_kwargs("linux", suspended=True)
    n += 1
    # 3. assign_pid opens its own handle (SET_QUOTA|TERMINATE),
    #    assigns that, closes it -- Popen._handle never trusted.
    fake = FakeK32()
    job = WindowsJob(k32=fake)
    job.assign_pid(4242)
    kinds = [c[0] for c in fake.calls]
    assert kinds == ["create", "setinfo", "open", "assign", "close"], kinds
    assert fake.calls[2][1] == 4242
    assert fake.calls[2][2] == (0x0100 | 0x0001)  # SET_QUOTA|TERMINATE
    n += 1
    # 4. Resume finds the child's thread in the snapshot and resumes
    #    exactly it; missing thread refuses loud.
    class ResumeK32(FakeK32):
        def CreateToolhelp32Snapshot(self, flags, pid):
            self.calls.append(("snapshot", flags, pid))
            return 0x55
        def Thread32First(self, snap, entry):
            e = entry._obj
            e.th32ThreadID = 777
            e.th32OwnerProcessID = 4242
            return 1
        def Thread32Next(self, snap, entry):
            return 0
        def OpenThread(self, access, inherit, tid):
            self.calls.append(("openthread", access, tid))
            return 0x66
        def ResumeThread(self, handle):
            self.calls.append(("resume", handle))
            return 1
    fake = ResumeK32()
    resume_process(4242, k32=fake)
    kinds = [c[0] for c in fake.calls]
    assert kinds == ["snapshot", "openthread", "resume",
                     "close", "close"], kinds
    assert fake.calls[1][2] == 777
    n += 1
    print(f"windows_assign_failure {n}/{n}")


if __name__ == "__main__":
    main()
