"""Windows process containment via Job Objects (local build, not deployed).

Predecessors pattern: create job with KILL_ON_JOB_CLOSE, assign the
child before it can spawn, terminate the whole job to stop the tree.
Foreign processes are never assigned, so they can never be struck.
On non-Windows this module refuses cleanly instead of pretending.
"""
import sys


class ContainmentUnavailable(Exception):
    pass


def available() -> bool:
    return sys.platform == "win32"


class WindowsJob:
    def __init__(self):
        if not available():
            raise ContainmentUnavailable("job objects exist only on Windows")
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        k32 = ctypes.windll.kernel32
        self._k32 = k32
        self._handle = k32.CreateJobObjectW(None, None)
        if not self._handle:
            raise ContainmentUnavailable("CreateJobObjectW failed")
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION with KILL_ON_JOB_CLOSE (0x2000)
        class BasicLimit(ctypes.Structure):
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

        class IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class ExtendedLimit(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimit),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
        # JobObjectExtendedLimitInformation = 9
        if not k32.SetInformationJobObject(
                self._handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            k32.CloseHandle(self._handle)
            self._handle = None
            raise ContainmentUnavailable("SetInformationJobObject failed")

    def assign(self, process_handle) -> None:
        if not self._k32.AssignProcessToJobObject(self._handle, process_handle):
            raise ContainmentUnavailable("AssignProcessToJobObject failed")

    def terminate(self) -> None:
        if self._handle:
            self._k32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None
