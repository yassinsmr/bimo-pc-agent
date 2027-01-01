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
- ProcessWaiter: the supervisor's own wait handle, opened while the
  child is still suspended. Device 2027-01-01 proc.wait raised
  WinError 6 because other code had closed Popen._handle's value
  (a test double replaced it, freeing the real _winapi.Handle);
  waiting through our own handle makes the exit code and the
  terminal record independent of Popen's private handle state.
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
CREATE_SUSPENDED = 0x00000004
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_SYNCHRONIZE = 0x00100000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102
_WAIT_FAILED = 0xFFFFFFFF
_INFINITE = 0xFFFFFFFF
_THREAD_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x00000004
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _ThreadEntry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ThreadID", wintypes.DWORD),
                ("th32OwnerProcessID", wintypes.DWORD),
                ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", wintypes.DWORD)]


def _last_error():
    try:
        return ctypes.get_last_error()
    except Exception:
        return 0


def resume_process(pid, k32=None):
    """Resume a CREATE_SUSPENDED child's primary thread. Popen closes
    the thread handle before returning, so find the child's thread(s)
    via a Toolhelp snapshot (predecessor pattern), OpenThread with
    SUSPEND_RESUME, ResumeThread, close every handle. No thread or a
    failed resume refuses loud: a suspended uncontained child must be
    killed by the caller, never left frozen or freed."""
    if k32 is None:
        if not available():
            raise ContainmentUnavailable("resume exists only on Windows")
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _type_kernel32(k32)
    snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if not snap or snap == _INVALID_HANDLE:
        raise ContainmentUnavailable(
            f"CreateToolhelp32Snapshot failed (error {_last_error()})")
    resumed = 0
    try:
        entry = _ThreadEntry()
        entry.dwSize = ctypes.sizeof(entry)
        ok = k32.Thread32First(snap, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == pid:
                thread = k32.OpenThread(
                    _THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                if not thread:
                    raise ContainmentUnavailable(
                        f"OpenThread failed (error {_last_error()})")
                try:
                    if k32.ResumeThread(thread) == 0xFFFFFFFF:
                        raise ContainmentUnavailable(
                            f"ResumeThread failed (error {_last_error()})")
                    resumed += 1
                finally:
                    k32.CloseHandle(thread)
            entry.dwSize = ctypes.sizeof(entry)
            ok = k32.Thread32Next(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    if not resumed:
        raise ContainmentUnavailable(f"no thread found for pid {pid}")
    return resumed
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
        ("OpenProcess", wintypes.HANDLE,
         [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
        ("CreateToolhelp32Snapshot", wintypes.HANDLE,
         [wintypes.DWORD, wintypes.DWORD]),
        ("Thread32First", wintypes.BOOL,
         [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry)]),
        ("Thread32Next", wintypes.BOOL,
         [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry)]),
        ("OpenThread", wintypes.HANDLE,
         [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
        ("ResumeThread", wintypes.DWORD, [wintypes.HANDLE]),
        ("WaitForSingleObject", wintypes.DWORD,
         [wintypes.HANDLE, wintypes.DWORD]),
        ("GetExitCodeProcess", wintypes.BOOL,
         [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]),
        ("TerminateProcess", wintypes.BOOL,
         [wintypes.HANDLE, wintypes.UINT]),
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
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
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
            raise ContainmentUnavailable(
                f"AssignProcessToJobObject failed (error {_last_error()})")

    def assign_pid(self, pid) -> None:
        """Assign by pid through a fresh OpenProcess handle with
        exactly PROCESS_SET_QUOTA|PROCESS_TERMINATE (the documented
        access AssignProcessToJobObject needs), closed afterwards.
        Popen._handle is private and its state after a fast-exiting
        child caused WinError 6 on device; never trust it."""
        if not pid or isinstance(pid, bool) or not isinstance(pid, int):
            raise ContainmentUnavailable("assign_pid needs a real pid")
        handle = self._k32.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
        if not handle:
            raise ContainmentUnavailable(
                f"OpenProcess failed (error {_last_error()})")
        try:
            self.assign(handle)
        finally:
            self._k32.CloseHandle(handle)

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


class ProcessWaiter:
    """Own process handle for wait/poll/terminate, by pid.

    Opened right after Popen (child still CREATE_SUSPENDED, so the
    process object certainly exists) with exactly SYNCHRONIZE |
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE. wait()
    returns the real exit code, or None on timeout; poll() is
    wait(0). A failed wait/exit-code query raises loud instead of
    inventing a code. close() is idempotent."""

    def __init__(self, pid, k32=None):
        if not pid or isinstance(pid, bool) or not isinstance(pid, int):
            raise ContainmentUnavailable("ProcessWaiter needs a real pid")
        if k32 is None:
            if not available():
                raise ContainmentUnavailable(
                    "ProcessWaiter exists only on Windows")
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _type_kernel32(k32)
        self._k32 = k32
        self.pid = pid
        self._handle = k32.OpenProcess(
            _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION
            | _PROCESS_TERMINATE, False, pid)
        if not self._handle:
            raise ContainmentUnavailable(
                f"OpenProcess(wait) failed (error {_last_error()})")

    def wait(self, timeout_s=None):
        if not self._handle:
            raise ContainmentUnavailable("wait on a closed ProcessWaiter")
        ms = _INFINITE if timeout_s is None \
            else max(0, int(round(timeout_s * 1000)))
        result = self._k32.WaitForSingleObject(self._handle, ms)
        if result == _WAIT_TIMEOUT:
            return None
        if result != _WAIT_OBJECT_0:
            raise ContainmentUnavailable(
                f"WaitForSingleObject failed (result {result!r}, "
                f"error {_last_error()})")
        code = wintypes.DWORD()
        if not self._k32.GetExitCodeProcess(
                self._handle, ctypes.byref(code)):
            raise ContainmentUnavailable(
                f"GetExitCodeProcess failed (error {_last_error()})")
        return code.value

    def poll(self):
        return self.wait(0)

    def terminate(self):
        if self._handle:
            self._k32.TerminateProcess(self._handle, 1)

    def close(self):
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
