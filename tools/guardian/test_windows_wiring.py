"""Acceptance tests for Windows containment wiring into the one stop
path (local only). Fake kernel32 proves the call sequence on
simulated Windows; off Windows a required containment refuses with
zero effect. Paper/local evidence only; device proof still owed.
"""
import os
import subprocess
import sys
import tempfile

from durable_ledger import DurableLedger
from stop_supervisor import run_supervised
from test_windows_containment import FakeK32
from windows_containment import ContainmentUnavailable, WindowsJob

PY = sys.executable


class _HandlePopen(subprocess.Popen):
    """Simulated Windows child: carries a process HANDLE like the
    real Windows Popen. Without it assign must refuse (pid is not a
    handle); see test_windows_wiring_holes.

    NEVER replace _handle on real Windows: freeing the _winapi.Handle
    closes the actual process handle, and every later proc.wait in
    the process raises WinError 6 (device 2027-01-01 root cause).
    NEVER patch subprocess.Popen at import either: discovery imports
    this module before running other tests in the same process."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        if sys.platform != "win32":
            self._handle = 100000 + self.pid


def run(tmp, argv, timeout_s, **kw):
    path = os.path.join(tmp, "ledger.jsonl")
    with DurableLedger(path) as ledger:
        result = run_supervised(ledger, "t", argv, timeout_s, **kw)
    return result, DurableLedger.read(path), path


def main():
    real_popen = subprocess.Popen
    subprocess.Popen = _HandlePopen
    try:
        return _main()
    finally:
        subprocess.Popen = real_popen


def _main():
    n = 0
    # 1. Required containment off Windows: refusal, zero effect
    #    (no ledger file content, no child).
    if sys.platform != "win32":
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            try:
                with DurableLedger(path) as ledger:
                    run_supervised(ledger, "t", [PY, "-c", "pass"], 5,
                                   require_windows_containment=True)
                raise AssertionError("should have refused")
            except ContainmentUnavailable:
                pass
            assert not os.path.exists(path) or \
                os.path.getsize(path) == 0
        n += 1
    # 2. Simulated Windows, clean exit: create->setinfo->assign->close,
    #    no terminate, containment named windows-job in the end record.
    with tempfile.TemporaryDirectory() as tmp:
        fake = FakeK32()
        result, records, _ = run(
            tmp, [PY, "-c", "pass"], 5,
            windows_job_factory=lambda: WindowsJob(k32=fake))
        assert result.status == "ok" and result.containment == "windows-job"
        kinds = [c[0] for c in fake.calls]
        assert kinds == ["create", "setinfo", "open", "assign", "close", "close"], kinds
        assert records[-1]["containment"] == "windows-job"
    n += 1
    # 3. Simulated Windows, timeout stop: terminate called once, after
    #    assign; end record stopped with job_error None. The fake does
    #    not kill the real child, so the SIGKILL escalation finishes it.
    with tempfile.TemporaryDirectory() as tmp:
        fake = FakeK32()
        result, records, _ = run(
            tmp, [PY, "-c", "import time; time.sleep(30)"], 0.3,
            grace_s=0.3,
            windows_job_factory=lambda: WindowsJob(k32=fake))
        assert result.status == "stopped"
        kinds = [c[0] for c in fake.calls]
        assert kinds == ["create", "setinfo", "open", "assign", "close",
                         "terminate", "close"], kinds
        assert records[-1]["job_error"] is None
    n += 1
    # 4. Job terminate failure is recorded, never hidden, and the
    #    signal-tree fallback still stops the child.
    with tempfile.TemporaryDirectory() as tmp:
        fake = FakeK32(terminate=0)
        result, records, _ = run(
            tmp, [PY, "-c", "import time; time.sleep(30)"], 0.3,
            grace_s=0.3,
            windows_job_factory=lambda: WindowsJob(k32=fake))
        assert result.status == "stopped"
        assert records[-1]["job_error"] and \
            "TerminateJobObject" in records[-1]["job_error"]
    n += 1
    # 5. Assign failure: child killed, error end record, loud raise;
    #    nothing runs uncontained.
    with tempfile.TemporaryDirectory() as tmp:
        fake = FakeK32(assign=0)
        path = os.path.join(tmp, "ledger.jsonl")
        try:
            with DurableLedger(path) as ledger:
                run_supervised(
                    ledger, "t", [PY, "-c", "import time; time.sleep(30)"],
                    5, windows_job_factory=lambda: WindowsJob(k32=fake))
            raise AssertionError("should have raised")
        except ContainmentUnavailable:
            pass
        records = DurableLedger.read(path)
        assert records[-1]["event"] == "end"
        assert records[-1]["status"] == "error"
        assert "assign failed" in records[-1]["error"]
    n += 1
    # 6. No factory: platform path unchanged -- subreaper/unavailable
    #    on Linux, the real windows-job on Windows; clean run ok.
    with tempfile.TemporaryDirectory() as tmp:
        result, records, _ = run(tmp, [PY, "-c", "pass"], 5)
        assert result.status == "ok"
        if sys.platform == "win32":
            assert result.containment == "windows-job", result
        else:
            assert result.containment in ("subreaper", "unavailable")
    n += 1
    print(f"windows_wiring {n}/{n}")


if __name__ == "__main__":
    main()
