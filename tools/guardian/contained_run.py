"""Escaped-grandchild containment (local slice, no PC entry).

The stop supervisor catches a setsid grandchild still linked under the
child, but a grandchild that double-forks and orphans itself before the
stop loses its parent link and escapes. This module closes that hole
with a warden process: the warden marks itself a child subreaper
(PR_SET_CHILD_SUBREAPER), so orphaned descendants reparent to the
warden instead of init and stay enumerable. On stop the warden signals
the whole tree plus every adopted orphan, escalates TERM -> KILL,
reaps, and reports survivors honestly (empty only when verified).

Honest limits: Linux only (Windows needs a job object with
kill-on-close, not built yet); a descendant that is reparented to a
different subreaper ancestor above the warden is out of scope; the
warden itself dying mid-stop leaves the task's PDEATHSIG as backstop.
"""
import ctypes
import json
import os
import signal
import subprocess
import sys
import time

_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36


def _prctl(option, arg):
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True).prctl(option, arg) == 0
    except Exception:
        return False


def _children_map():
    children = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                ppid = int(f.read().rsplit(b")", 1)[1].split()[1])
        except Exception:
            continue
        children.setdefault(ppid, []).append(int(name))
    return children


def _descendants(root_pid, children=None):
    children = children if children is not None else _children_map()
    found, stack = [], list(children.get(root_pid, []))
    while stack:
        pid = stack.pop()
        found.append(pid)
        stack.extend(children.get(pid, []))
    return found


def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            state = f.read().rsplit(b")", 1)[1].split()[0]
        return state != b"Z"
    except Exception:
        return False


def _warden(argv, timeout_s, grace_s, write_fd):
    """Runs in the forked warden. Reports one JSON line, then exits."""
    _prctl(_PR_SET_CHILD_SUBREAPER, 1)
    _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)

    def die_with_parent():
        _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)

    proc = subprocess.Popen(argv, start_new_session=True,
                            preexec_fn=die_with_parent,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    status = "ok"
    try:
        rc = proc.wait(timeout=timeout_s)
        status = "ok" if rc == 0 else "error"
    except subprocess.TimeoutExpired:
        rc = proc.poll()
        if rc is None:
            status = "stopped"
            for sig in (signal.SIGTERM, signal.SIGKILL):
                # Tree under the child + orphans adopted by the warden.
                targets = set(_descendants(proc.pid))
                targets.update(_children_map().get(os.getpid(), []))
                targets.discard(proc.pid)
                for pid in targets:
                    try:
                        os.kill(pid, sig)
                    except (ProcessLookupError, PermissionError):
                        pass
                try:
                    os.killpg(proc.pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
                deadline = time.monotonic() + grace_s
                while time.monotonic() < deadline:
                    if proc.poll() is not None and not any(
                            _alive(p) for p in targets):
                        break
                    time.sleep(0.02)
                if proc.poll() is not None and not any(
                        _alive(p) for p in targets):
                    break
            rc = proc.wait()
    # Final sweep: nothing adopted may outlive the run, even on ok exit.
    leftovers = [p for p in _children_map().get(os.getpid(), [])
                 if p != proc.pid and _alive(p)]
    for pid in leftovers:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    deadline = time.monotonic() + grace_s
    while leftovers and time.monotonic() < deadline:
        leftovers = [p for p in leftovers if _alive(p)]
        time.sleep(0.02)
    # Reap adopted zombies so survivors means truly alive, not undead.
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid <= 0:
            break
    survivors = [p for p in _children_map().get(os.getpid(), [])
                 if _alive(p)]
    os.write(write_fd, (json.dumps(
        {"status": status, "returncode": rc,
         "survivors": survivors}) + "\n").encode())
    os._exit(0)


class ContainmentRefused(Exception):
    pass


def run_contained(argv, timeout_s, grace_s=1.0):
    if not argv:
        raise ValueError("argv must be non-empty")
    if sys.platform == "win32" or not hasattr(os, "fork"):
        # Zero effect: nothing started. Windows containment is the
        # job-object route in windows_containment, not this warden.
        raise ContainmentRefused(
            "contained_run is Linux-only (os.fork/subreaper); "
            "on Windows use windows_containment job objects")
    read_fd, write_fd = os.pipe()
    warden_pid = os.fork()
    if warden_pid == 0:  # warden
        os.close(read_fd)
        try:
            _warden(argv, timeout_s, grace_s, write_fd)
        except Exception as e:  # never leave the parent guessing
            try:
                os.write(write_fd, (json.dumps(
                    {"status": "error", "returncode": None,
                     "survivors": [], "error": str(e)}) + "\n").encode())
            except Exception:
                pass
            os._exit(1)
    os.close(write_fd)
    data = b""
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        data += chunk
    os.close(read_fd)
    os.waitpid(warden_pid, 0)
    return json.loads(data.decode().strip().splitlines()[-1])
