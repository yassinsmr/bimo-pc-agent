"""Windows process containment via Job Objects (local build, not deployed).

Predecessors pattern: create job with KILL_ON_JOB_CLOSE, assign the
child before it can spawn, terminate the whole job to stop the tree.
Foreign processes are never assigned, so they can never be struck.
On non-Windows this module refuses cleanly instead of pretending.

Checkpoint 2026-12-31 holes closed locally (device proof still owed
in the accumulated session, zero survivors / zero foreign strikes):
- HANDLE restype/argtypes set, so 64-bit handles are never truncated
  by the ctypes default int return.
- terminate() fails loud on a falsy return instead of pretending the
  tree stopped; terminate after close and double terminate refuse.
- assign() refuses a falsy handle, and refuses after terminate/close,
  so a late child can never join a dead job and escape the stop.
- close() is idempotent cleanup; the job is a context manager.
- kernel32 is injectable so the call sequence is testable off-device;
  that is paper/local evidence only, never device proof.
"""
import ctypes
import sys
from ctypes import wintypes


class ContainmentUnavailable(Exception):
    pass


def available() -> bool:
    return sys.platform == "win32"


class _BasicLimit(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimit),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_KILL_ON_JOB_CLOSE = 0x2000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


def _type_kernel32(k32) -> None:
    """Pin HANDLE signatures; a no-op for injected test doubles."""
    specs = (
        ("CreateJobObjectW", wintypes.HANDLE,
         [wintypes.LPVOID, wintypes.LPCWSTR]),
        ("SetInformationJobObject", wintypes.BOOL,
         [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]),
        ("AssignProcessToJobObject", wintypes.BOOL,
         [wintypes.HANDLE, wintypes.HANDLE]),
        ("TerminateJobObject", wintypes.BOOL,
         [wintypes.HANDLE, wintypes.UINT]),
        ("CloseHandle", wintypes.BOOL, [wintypes.HANDLE]),
    )
    for name, restype, argtypes in specs:
        try:
            fn = getattr(k32, name)
            fn.restype = restype
            fn.argtypes = argtypes
        except (AttributeError, TypeError):
            pass  # injected fake: call sequence is what tests check


class WindowsJob:
    def __init__(self, k32=None):
        if k32 is None:
            if not available():
                raise ContainmentUnavailable("job objects exist only on Windows")
            k32 = ctypes.windll.kernel32
        _type_kernel32(k32)
        self._k32 = k32
        self._terminated = False
        self._handle = k32.CreateJobObjectW(None, None)
        if not self._handle:
            raise ContainmentUnavailable("CreateJobObjectW failed")
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(
                self._handle, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info)):
            k32.CloseHandle(self._handle)
            self._handle = None
            raise ContainmentUnavailable("SetInformationJobObject failed")

    def assign(self, process_handle) -> None:
        if not self._handle:
            raise ContainmentUnavailable("assign on a closed job")
        if self._terminated:
            raise ContainmentUnavailable("assign after terminate")
        if not process_handle:
            raise ContainmentUnavailable("assign of a falsy process handle")
        if not self._k32.AssignProcessToJobObject(self._handle, process_handle):
            raise ContainmentUnavailable("AssignProcessToJobObject failed")

    def terminate(self) -> None:
        if not self._handle:
            raise ContainmentUnavailable("terminate on a closed job")
        if self._terminated:
            raise ContainmentUnavailable("job already terminated")
        if not self._k32.TerminateJobObject(self._handle, 1):
            raise ContainmentUnavailable("TerminateJobObject failed")
        self._terminated = True

    def close(self) -> None:
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
