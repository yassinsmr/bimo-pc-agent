"""Adversarial hole hunt on the Windows wiring (2026-12-31 checkpoint).

Holes targeted, failing first:
1. assign fallback passed proc.pid as if it were a HANDLE; a pid is
   not a handle, so AssignProcessToJobObject could strike a foreign
   process whose handle value equals the pid. Zero foreign strikes
   forbids the fallback: no real handle, no assign, refuse loud.
2. Linux-only helpers crash on Windows: _my_children lists /proc,
   os.killpg does not exist, signal.SIGKILL does not exist, and
   Popen preexec_fn/start_new_session are POSIX-only. The wired
   Windows path must not die on its own helpers.
Paper/local evidence only; device proof still owed.
"""
import os
import signal

import stop_supervisor as ss
from windows_containment import ContainmentUnavailable


class FakeProc:
    def __init__(self, pid=999999, handle=None):
        self.pid = pid
        if handle is not None:
            self._handle = handle
        self.sent = []

    def send_signal(self, sig):
        self.sent.append(sig)


def main():
    n = 0
    # 1. No real handle -> refuse, never fall back to pid-as-handle.
    try:
        ss._job_assign_target(FakeProc(pid=4242))
        raise AssertionError("pid fallback must refuse")
    except ContainmentUnavailable:
        pass
    try:
        ss._job_assign_target(FakeProc(pid=4242, handle=0))
        raise AssertionError("zero handle must refuse")
    except ContainmentUnavailable:
        pass
    assert ss._job_assign_target(FakeProc(pid=4242, handle=777)) == 777
    n += 1
    # 2. _my_children without /proc (Windows) returns [], never crashes.
    real_listdir = os.listdir
    os.listdir = lambda p: (_ for _ in ()).throw(FileNotFoundError(p))
    try:
        assert ss._my_children() == []
        assert ss._descendants(1) == []
    finally:
        os.listdir = real_listdir
    n += 1
    # 3. No killpg (Windows): signal tree falls back, group check
    #    reports unknown (None), neither crashes.
    killpg = getattr(os, "killpg", None)
    if killpg is not None:
        del os.killpg
    try:
        proc = FakeProc()
        ss._signal_tree(proc, signal.SIGTERM)
        assert proc.sent == [signal.SIGTERM], proc.sent
        assert ss._group_survivors(proc, 0.01) is None
    finally:
        if killpg is not None:
            os.killpg = killpg
    n += 1
    # 4. Popen kwargs are platform-gated: POSIX gets session+preexec,
    #    Windows gets neither.
    assert ss._popen_kwargs("win32") == {}
    posix = ss._popen_kwargs("linux")
    assert posix.get("start_new_session") is True
    assert callable(posix.get("preexec_fn"))
    n += 1
    # 5. Kill escalation signal exists on every platform.
    sigkill = getattr(signal, "SIGKILL", None)
    if sigkill is not None:
        del signal.SIGKILL
    try:
        assert ss._kill_signal() == signal.SIGTERM
    finally:
        if sigkill is not None:
            signal.SIGKILL = sigkill
    n += 1
    print(f"windows_wiring_holes {n}/{n}")


if __name__ == "__main__":
    main()
