"""Escaped-grandchild containment (local slice, no PC entry).

The stop supervisor catches a setsid grandchild still linked under the
child, but a grandchild that double-forks and orphans itself before the
stop loses its parent link and escapes. This module closes that hole
with a warden process: the warden marks itself a child subreaper
(PR_SET_CHILD_SUBREAPER), so orphaned descendants reparent to the
warden instead of init and stay enumerable. On stop the warden signals
the whole tree plus every adopted orphan, escalates TERM -> KILL,
reaps, and reports survivors honestly (empty only when verified,
None when unknown).

Input fences (2027-01-01 holes): argv/env/cwd/timeout/grace are
validated before fork, zero effect on refusal; a bare-string argv,
nan/inf/unbounded timeout or grace, or malformed env/cwd never
launches. The child gets stdin/stdout/stderr on DEVNULL, a scrubbed
environment by default (allowlist only; an explicit env is the
caller's choice), and resource limits (no core dumps, finite CPU
hard cap, bounded fds). Subreaper failure refuses before launch
instead of claiming containment that does not exist. The final sweep
re-enumerates under SIGSTOP so a daemon forking during the sweep
cannot orphan sleepers past it. Signals to enumerated pids are
start-time verified, so a recycled pid is never struck. A SIGTERM to
the warden stops the whole tree before it exits; a killed/stopped
warden or a parent interrupt never leaves the caller crashing,
hanging, or holding a false survivors=[].

Honest limits: Linux only (Windows needs a job object with
kill-on-close, not built yet); same uid, so this is process
containment, not a filesystem/network sandbox — the child can read
what the uid can read and signal what the uid can signal; a
descendant reparented to a different subreaper ancestor above the
warden is out of scope; a warden SIGKILLed mid-stop leaves the
child's PDEATHSIG as backstop and grandchildren may escape, which
the parent reports as survivors=None (unknown), never [].
"""
import ctypes
import json
import math
import os
import select
import signal
import subprocess
import sys
import time

_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37

_MAX_ARGV_ITEMS = 256
_MAX_ARG_CHARS = 8192
_MAX_TIMEOUT_S = 1200.0
_MAX_GRACE_S = 60.0
_MAX_ENV_ITEMS = 128
_MAX_ENV_CHARS = 8192
_REPORT_CAP = 65536
_PARENT_SLACK_S = 3.0
_ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE",
                  "TMPDIR", "TZ")


def _prctl(option, arg):
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True).prctl(option, arg) == 0
    except Exception:
        return False


def _get_subreaper():
    try:
        value = ctypes.c_int(0)
        rc = ctypes.CDLL("libc.so.6", use_errno=True).prctl(
            _PR_GET_CHILD_SUBREAPER, ctypes.byref(value))
        return value.value if rc == 0 else None
    except Exception:
        return None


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


def _snapshot():
    """pid -> (ppid, start_time, state) for every process in /proc."""
    snap = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                fields = f.read().rsplit(b")", 1)[1].split()
            snap[int(name)] = (int(fields[1]), int(fields[19]), fields[0])
        except Exception:
            continue
    return snap


def _start_time(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[19])
    except Exception:
        return None


def _kill_verified(pid, start_time, sig):
    """Signal pid only if it is still the same process (start time
    matches); a recycled pid is a foreign process, never struck."""
    if not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return False
    if start_time is not None and _start_time(pid) != start_time:
        return False
    try:
        os.kill(pid, sig)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def _validate(argv, timeout_s, grace_s, env, cwd):
    """Refuse malformed inputs before fork (zero effect). Exact types
    only: a lying str/float subclass must not pass the fences."""
    if isinstance(argv, (str, bytes)) \
            or not isinstance(argv, (list, tuple)) or not argv \
            or len(argv) > _MAX_ARGV_ITEMS \
            or not all(type(a) is str for a in argv) \
            or not argv[0] \
            or any("\x00" in a or len(a) > _MAX_ARG_CHARS for a in argv):
        raise ValueError(
            "argv must be a non-empty list/tuple of plain strings, "
            f"argv0 non-empty, no NUL, <={_MAX_ARGV_ITEMS} items, "
            f"each <={_MAX_ARG_CHARS} chars")
    for name, value, cap in (("timeout_s", timeout_s, _MAX_TIMEOUT_S),
                             ("grace_s", grace_s, _MAX_GRACE_S)):
        if type(value) not in (int, float) \
                or not math.isfinite(float(value)) \
                or float(value) < 0 or float(value) > cap:
            raise ValueError(
                f"{name} must be a finite plain number 0..{cap:g}, "
                f"got {value!r}")
    if env is None:
        clean_env = {k: os.environ[k] for k in _ENV_ALLOWLIST
                     if k in os.environ}
    elif type(env) is dict and len(env) <= _MAX_ENV_ITEMS and all(
            type(k) is str and type(v) is str and k and "=" not in k
            and "\x00" not in k and "\x00" not in v
            and len(k) <= _MAX_ENV_CHARS and len(v) <= _MAX_ENV_CHARS
            for k, v in env.items()):
        clean_env = dict(env)
    else:
        raise ValueError(
            "env must be None or a dict of plain str->str, keys "
            f"non-empty without '=', no NUL, <={_MAX_ENV_ITEMS} items")
    if cwd is None:
        clean_cwd = None
    elif type(cwd) is str and cwd and "\x00" not in cwd \
            and os.path.isdir(cwd):
        clean_cwd = os.path.realpath(cwd)
    else:
        raise ValueError("cwd must be None or an existing directory")
    return list(argv), float(timeout_s), float(grace_s), clean_env, clean_cwd


class _WardenStop(Exception):
    pass


def _report(write_fd, payload):
    try:
        os.write(write_fd, (json.dumps(payload) + "\n").encode())
    except Exception:
        pass  # parent gone or pipe broken; cleanup already done


def _targets(proc_pid):
    """Alive descendants of the child + orphans adopted by the warden,
    as pid -> start_time. The child itself is excluded; callers
    signal it through its own identity."""
    snap = _snapshot()
    children = {}
    for pid, (ppid, _start, _state) in snap.items():
        children.setdefault(ppid, []).append(pid)
    found = set()
    if proc_pid is not None:
        found.update(_descendants(proc_pid, children))
    found.update(children.get(os.getpid(), []))
    found.discard(proc_pid)
    found.discard(os.getpid())
    return {pid: snap[pid][1] for pid in found
            if pid in snap and snap[pid][2] != b"Z"}


def _reap_adopted_zombies(proc_pid):
    """Reap adopted zombies by pid; never waitpid(-1), which could
    reap the main child behind Popen's back and mask its exit code."""
    for pid, (ppid, _start, state) in _snapshot().items():
        if ppid == os.getpid() and state == b"Z" and pid != proc_pid:
            try:
                os.waitpid(pid, os.WNOHANG)
            except (ChildProcessError, OSError):
                pass


def _signal_all(targets, sig):
    for pid, start in targets.items():
        _kill_verified(pid, start, sig)


def _wait_gone(proc, proc_pid, grace_s, sig=None, signalled=None):
    """Wait until the child and every target are dead or grace ends.
    New forks appearing during the wait get the same signal."""
    deadline = time.monotonic() + grace_s
    while True:
        targets = _targets(proc_pid)
        child_alive = proc is not None and proc.poll() is None
        if not targets and not child_alive:
            return True
        if sig is not None:
            for pid, start in targets.items():
                if signalled is None or pid not in signalled:
                    _kill_verified(pid, start, sig)
                    if signalled is not None:
                        signalled.add(pid)
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _stop_tree(proc, grace_s):
    """TERM the tree + adopted orphans, escalate to STOP+KILL.
    Returns the child's returncode or None if still alive."""
    proc_pid = proc.pid if proc is not None else None
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if sig == signal.SIGKILL:
            # Freeze first so nothing forks past the enumeration.
            _signal_all(_targets(proc_pid), signal.SIGSTOP)
        targets = _targets(proc_pid)
        _signal_all(targets, sig)
        if proc is not None and proc.poll() is None:
            # Leader alive => its pgid is certainly its own group.
            try:
                os.killpg(proc_pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            _kill_verified(proc_pid, _start_time(proc_pid), sig)
        if _wait_gone(proc, proc_pid, grace_s, sig=sig,
                      signalled=set(targets)):
            break
    if proc is None:
        return None
    try:
        return proc.wait(timeout=grace_s)
    except Exception:
        try:
            return proc.poll()
        except Exception:
            return None


def _sweep(proc, grace_s):
    """Final sweep: nothing adopted may outlive the run, even on ok
    exit. Re-enumerates under SIGSTOP until empty or grace ends, so
    a daemon forking during the sweep cannot orphan sleepers past
    it. Returns verified survivors (possibly empty)."""
    proc_pid = proc.pid if proc is not None else None
    deadline = time.monotonic() + grace_s
    while True:
        targets = _targets(proc_pid)
        child_alive = proc is not None and proc.poll() is None
        if child_alive:
            targets[proc_pid] = _start_time(proc_pid)
        if not targets:
            break
        _signal_all(targets, signal.SIGSTOP)
        # Catch anything forked between enumeration and the stop.
        targets.update(_targets(proc_pid))
        if child_alive:
            targets[proc_pid] = _start_time(proc_pid)
        _signal_all(targets, signal.SIGKILL)
        _reap_adopted_zombies(proc_pid)
        if time.monotonic() >= deadline:
            # One last verified look after the kill round.
            _wait_gone(proc, proc_pid, 0.2)
            break
        _wait_gone(proc, proc_pid,
                   min(0.2, max(0.0, deadline - time.monotonic())))
    _reap_adopted_zombies(proc_pid)
    survivors = sorted(_targets(proc_pid))
    if proc is not None and proc.poll() is None \
            and proc_pid not in survivors:
        survivors.append(proc_pid)
    return survivors


def _close_inherited_fds(keep_fd):
    """The warden must not hold the parent's fds (locks, sockets,
    ledger files) for the whole run."""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        top = min(soft if soft > 0 else 65536, 1 << 20)
    except Exception:
        top = 65536
    try:
        os.closerange(3, keep_fd)
        os.closerange(keep_fd + 1, top)
    except Exception:
        pass


def _warden(argv, timeout_s, grace_s, env, cwd, parent_pid, write_fd):
    """Runs in the forked warden. Reports one JSON line, then exits."""
    _close_inherited_fds(write_fd)

    def on_stop(signum, frame):
        raise _WardenStop(f"warden received signal {signum}")

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)
    try:
        if not _prctl(_PR_SET_CHILD_SUBREAPER, 1) \
                or _get_subreaper() != 1:
            _report(write_fd, {
                "status": "error", "returncode": None, "survivors": [],
                "error": "child subreaper unavailable; refusing to "
                         "launch without containment"})
            return
        _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != parent_pid:
            _report(write_fd, {
                "status": "error", "returncode": None, "survivors": [],
                "error": "parent died before launch; nothing started"})
            return
    except _WardenStop as e:
        _report(write_fd, {"status": "stopped", "returncode": None,
                           "survivors": [], "error": str(e)})
        return

    warden_pid = os.getpid()
    cpu_cap = int(timeout_s + 2 * grace_s) + 3

    def die_with_parent():
        _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != warden_pid:
            # Warden already dead; PDEATHSIG set too late to fire.
            os.kill(os.getpid(), signal.SIGTERM)
            os._exit(127)
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_cap, cpu_cap))
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            bounded = min(4096, hard) if hard > 0 else 4096
            resource.setrlimit(resource.RLIMIT_NOFILE, (bounded, bounded))
        except Exception:
            pass

    proc = None
    status, rc, error = "error", None, None
    try:
        try:
            proc = subprocess.Popen(
                argv, start_new_session=True, preexec_fn=die_with_parent,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env=env, cwd=cwd,
                close_fds=True)
        except _WardenStop:
            raise
        except Exception as e:
            _report(write_fd, {
                "status": "error", "returncode": None, "survivors": [],
                "error": f"launch failed: {type(e).__name__}: {e}"})
            return
        try:
            rc = proc.wait(timeout=timeout_s)
            status = "ok" if rc == 0 else "error"
        except subprocess.TimeoutExpired:
            rc = proc.poll()
            if rc is not None:
                # Exited at the boundary; its real code decides.
                status = "ok" if rc == 0 else "error"
            else:
                status = "stopped"
                rc = _stop_tree(proc, grace_s)
    except _WardenStop as e:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        status, error = "stopped", str(e)
        try:
            rc = _stop_tree(proc, grace_s)
        except Exception:
            pass
    except Exception as e:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        status, error = "error", f"{type(e).__name__}: {e}"
        try:
            rc = _stop_tree(proc, grace_s)
        except Exception:
            pass
    try:
        survivors = _sweep(proc, grace_s)
    except Exception as e:
        survivors = None
        if status == "ok":
            status = "error"
        error = error or f"sweep failed: {type(e).__name__}: {e}"
    if survivors and status == "ok":
        status = "error"
        error = error or f"survivors left alive: {survivors}"
    payload = {"status": status, "returncode": rc, "survivors": survivors}
    if error:
        payload["error"] = error
    _report(write_fd, payload)


class ContainmentRefused(Exception):
    pass


def _parse_report(data):
    """A malformed or missing report is unknown, never a clear."""
    try:
        payload = json.loads(data.decode().strip().splitlines()[0])
        if not isinstance(payload, dict) \
                or payload.get("status") not in ("ok", "error", "stopped") \
                or not (payload.get("returncode") is None
                        or type(payload.get("returncode")) is int) \
                or not (payload.get("survivors") is None
                        or (isinstance(payload.get("survivors"), list)
                            and all(type(p) is int
                                    for p in payload["survivors"]))):
            raise ValueError("malformed report")
        return payload
    except Exception:
        return None


def _reap_warden(warden_pid, timeout_s=0.0):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            pid, status = os.waitpid(warden_pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            return None
        if pid == warden_pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def run_contained(argv, timeout_s, grace_s=1.0, env=None, cwd=None):
    argv, timeout_s, grace_s, env, cwd = _validate(
        argv, timeout_s, grace_s, env, cwd)
    if sys.platform == "win32" or not hasattr(os, "fork"):
        # Zero effect: nothing started. Windows containment is the
        # job-object route in windows_containment, not this warden.
        raise ContainmentRefused(
            "contained_run is Linux-only (os.fork/subreaper); "
            "on Windows use windows_containment job objects")
    read_fd, write_fd = os.pipe()
    parent_pid = os.getpid()  # captured pre-fork; getppid in the
    # warden would name init if the parent died in between
    try:
        warden_pid = os.fork()
    except BaseException:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if warden_pid == 0:  # warden
        os.close(read_fd)
        try:
            _warden(argv, timeout_s, grace_s, env, cwd,
                    parent_pid, write_fd)
        except BaseException as e:  # never leave the parent guessing
            _report(write_fd, {
                "status": "error", "returncode": None, "survivors": None,
                "error": f"warden failed: {type(e).__name__}: {e}"})
            os._exit(1)
        os._exit(0)
    os.close(write_fd)
    # The warden's own bound: timeout + TERM grace + KILL grace +
    # sweep grace. Past that it is stuck (stopped, D-state child);
    # the parent must not hang or guess a clear.
    deadline = time.monotonic() + timeout_s + 3 * grace_s + _PARENT_SLACK_S
    data = b""
    try:
        while b"\n" not in data and len(data) <= _REPORT_CAP:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([read_fd], [], [], remaining)
            if not ready:
                break
            chunk = os.read(read_fd, 4096)
            if not chunk:
                break
            data += chunk
    except BaseException:
        # Parent interrupted: stop the warden (it stops the tree),
        # escalate, reap, then let the interrupt propagate.
        os.close(read_fd)
        try:
            os.kill(warden_pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        if _reap_warden(warden_pid, grace_s + 2.0) is None:
            try:
                os.kill(warden_pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            _reap_warden(warden_pid, 2.0)
        raise
    os.close(read_fd)
    payload = _parse_report(data) if len(data) <= _REPORT_CAP else None
    if payload is not None:
        _reap_warden(warden_pid, grace_s + 2.0)
        return payload
    # No valid report: warden died, was stopped, or overran its
    # bound. Kill it if it still exists; survivors are unknown.
    try:
        os.kill(warden_pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    warden_rc = _reap_warden(warden_pid, 2.0)
    return {"status": "error", "returncode": None, "survivors": None,
            "error": "warden produced no valid report "
                     f"(warden exit {warden_rc}); survivors unknown"}
