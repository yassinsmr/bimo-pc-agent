"""Acceptance tests for windows_containment holes (local only).

Fake kernel32 proves the call sequence and fail-loud behaviour off
device. This is paper/local evidence; device proof (zero survivors,
zero foreign strikes) is still owed in the accumulated PC session.
"""
import ctypes
import sys

from windows_containment import (
    ContainmentUnavailable, WindowsJob, _ExtendedLimit, available)


class FakeK32:
    def __init__(self, create=0x1234, setinfo=1, assign=1, terminate=1):
        self.calls = []
        self._create, self._setinfo = create, setinfo
        self._assign, self._terminate = assign, terminate

    def CreateJobObjectW(self, attrs, name):
        self.calls.append(("create", attrs, name))
        return self._create

    def SetInformationJobObject(self, handle, cls, info, size):
        # Read LimitFlags back out of the struct we were handed.
        struct = ctypes.cast(info, ctypes.POINTER(_ExtendedLimit)).contents
        self.calls.append(("setinfo", handle, cls,
                           struct.BasicLimitInformation.LimitFlags, size))
        return self._setinfo

    def AssignProcessToJobObject(self, job, proc):
        self.calls.append(("assign", job, proc))
        return self._assign

    def TerminateJobObject(self, job, code):
        self.calls.append(("terminate", job, code))
        return self._terminate

    def OpenProcess(self, access, inherit, pid):
        self.calls.append(("open", pid, access))
        return 0x99

    def CloseHandle(self, handle):
        self.calls.append(("close", handle))
        return 1


def raises(fn):
    try:
        fn()
    except ContainmentUnavailable:
        return True
    return False


def main():
    n = 0
    # 1. Off Windows with no injection: clean refusal, no pretending.
    if sys.platform != "win32":
        assert available() is False
        assert raises(lambda: WindowsJob())
        n += 1
    # 2. Create + setinfo carries KILL_ON_JOB_CLOSE, class 9, full size.
    fake = FakeK32()
    job = WindowsJob(k32=fake)
    assert fake.calls[0][0] == "create"
    _, handle, cls, flags, size = fake.calls[1]
    assert handle == 0x1234 and cls == 9 and flags == 0x2000
    assert size == ctypes.sizeof(_ExtendedLimit)
    n += 1
    # 3. SetInformation failure closes the handle and raises.
    fake = FakeK32(setinfo=0)
    assert raises(lambda: WindowsJob(k32=fake))
    assert ("close", 0x1234) in fake.calls
    n += 1
    # 4. Create failure raises and closes nothing.
    fake = FakeK32(create=0)
    assert raises(lambda: WindowsJob(k32=fake))
    assert not any(c[0] == "close" for c in fake.calls)
    n += 1
    # 5. Assign success records the pair; assign failure raises loud.
    fake = FakeK32()
    job = WindowsJob(k32=fake)
    job.assign(0x99)
    assert ("assign", 0x1234, 0x99) in fake.calls
    fake = FakeK32(assign=0)
    bad = WindowsJob(k32=fake)
    assert raises(lambda: bad.assign(0x99))
    n += 1
    # 6. Falsy process handle never reaches the OS call.
    fake = FakeK32()
    job = WindowsJob(k32=fake)
    assert raises(lambda: job.assign(0))
    assert not any(c[0] == "assign" for c in fake.calls)
    n += 1
    # 7. Terminate failure is loud, never a pretend stop.
    fake = FakeK32(terminate=0)
    job = WindowsJob(k32=fake)
    assert raises(job.terminate)
    n += 1
    # 8. After terminate: no late assign, no double terminate.
    fake = FakeK32()
    job = WindowsJob(k32=fake)
    job.terminate()
    assert raises(lambda: job.assign(0x99))
    assert raises(job.terminate)
    n += 1
    # 9. After close: assign/terminate refuse; close itself idempotent.
    job.close()
    job.close()
    assert raises(lambda: job.assign(0x99))
    assert raises(job.terminate)
    assert [c for c in fake.calls if c[0] == "close"] == [("close", 0x1234)]
    n += 1
    # 10. Context manager closes exactly once on exit.
    fake = FakeK32()
    with WindowsJob(k32=fake) as job:
        job.assign(0x77)
    assert [c for c in fake.calls if c[0] == "close"] == [("close", 0x1234)]
    n += 1
    print(f"windows_containment {n}/{n}")


if __name__ == "__main__":
    main()
