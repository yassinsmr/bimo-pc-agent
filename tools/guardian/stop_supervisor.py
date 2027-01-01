"""Stop supervisor (local slice, no PC entry).

The in-thread guardian monitor cannot preempt one long blocking call.
This supervisor runs the task as a child process instead, so a stop is
real: on timeout it records the stop in the durable ledger BEFORE
signalling, terminates the whole process group, escalates to kill after
a grace period, and only then records the end. A killed task therefore
cannot produce a second effect after the stop, and the ledger shows
intent -> stop_requested -> end, in that order, even if this process
dies between signalling and the end record (the chain then honestly
shows a stop with no end, which recovery must reconcile, never assume).

Windows wiring (2026-12-31): behind a platform gate, the same stop
path creates a WindowsJob before launch, assigns the child right
after Popen, terminates the job on stop (signal tree stays as the
fail-loud fallback), and closes the job at the end so
KILL_ON_JOB_CLOSE sweeps leftovers. require_windows_containment
refuses before any intent off Windows (zero effect). Assignment race closed
2027-01-01 after device retest (assign failed, then WinError 6):
child is CREATE_SUSPENDED, assigned via a fresh OpenProcess handle
(assign_pid), then resumed via Toolhelp snapshot; assign/resume
failure kills it still-suspended and always lands the end record.
Wait path (2027-01-01 retest, assign ok but proc.wait WinError 6):
root cause was a test double replacing Popen._handle globally,
freeing/closing the real handle for every later Popen; regardless,
the supervisor now opens its own ProcessWaiter handle while the
child is suspended and waits/polls/kills through it, so the real
exit code and terminal record never depend on Popen._handle.
Input fences (2026-12-31 holes): argv must be a non-empty list/tuple
of strings, timeout a finite non-negative number, grace finite and
at most 60s; anything else refuses before intent (zero effect) --
nan/inf timeout silently disabled the stop, an unbounded grace hung
the sweep, a bare-string argv recorded a false intent. A failing
on_record callback never abandons a live child: on intent it aborts
before launch with a terminal record; after launch its error is
collected, supervision runs to the terminal record, then it raises.
Honest limits: local processes only;
no heat source wired in (caller passes timeout; heat stop is the same
path via request_stop), child output is inherited, not captured.
Containment is merged into this one stop path (2026-12-30): before
launch the supervisor marks itself a child subreaper
(PR_SET_CHILD_SUBREAPER), so a grandchild that double-forks and
orphans itself reparents here instead of init and stays enumerable;
on stop it is signalled with the tree, on clean exit any adopted
leftover is swept, and survivors are named in the end record. Only
children adopted during the run are touched (pre-existing children of
the host process are snapshotted and excluded, and anything in the
supervisor's own session is excluded too, so a concurrent host child
spawned after the snapshot is never signalled; every signal is also
verified against the pid's captured start time, so a reused pid is
never killed in an orphan's place), and the subreaper
mark is restored afterwards. Linux only: where prctl is unavailable
the end record says containment "unavailable", never claims it.
If the supervisor itself
dies, the child gets SIGTERM via PR_SET_PDEATHSIG instead of orphaning.
Generation fence: every record after intent carries the intent's seq as
its generation and goes through the ledger fence, so the task gets
exactly one terminal record and no stale writer can append after it.
Identity binding: the started record carries the child pid plus its
/proc start time; before signalling, the pair is re-checked, so a
reused pid is never signalled in the dead child's place.
"""
import ctypes
import math
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass

from windows_containment import (
    CREATE_SUSPENDED, ContainmentUnavailable, ProcessWaiter, WindowsJob,
    resume_process)

_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37


def _prctl(option, arg=0):
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True).prctl(
            option, arg) == 0
    except Exception:
        return False


def _get_subreaper():
    try:
        value = ctypes.c_int(0)
        ok = ctypes.CDLL("libc.so.6", use_errno=True).prctl(
            _PR_GET_CHILD_SUBREAPER, ctypes.byref(value)) == 0
        return value.value if ok else None
    except Exception:
        return None


def _proc_pids():
    """Numeric /proc entries, or [] where /proc does not exist
    (Windows): Linux-only enumeration must never crash the wired
    Windows path."""
    try:
        return [n for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return []


def _my_children():
    me = os.getpid()
    found = []
    for name in _proc_pids():
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                ppid = int(f.read().rsplit(b")", 1)[1].split()[1])
        except Exception:
            continue
        if ppid == me:
            found.append(int(name))
    return found


def _pid_alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


def _reap(pid):
    # WNOHANG does not exist on Windows (waitpid there is a different
    # contract): no flag, no reap attempt, never a crash.
    wnohang = getattr(os, "WNOHANG", None)
    if wnohang is None:
        return
    try:
        os.waitpid(pid, wnohang)
    except (ChildProcessError, OSError):
        pass


def _job_assign_target(proc):
    """The real process HANDLE for job assignment, or refuse loud.
    A pid is not a handle: passing it to AssignProcessToJobObject
    could assign a foreign process whose handle value equals the
    pid, breaking zero foreign strikes. No handle, no assign."""
    handle = getattr(proc, "_handle", None)
    if not handle:
        raise ContainmentUnavailable(
            "child has no process handle; refusing pid-as-handle "
            "assign (foreign-strike risk)")
    return handle


def _popen_kwargs(platform, suspended=False):
    """POSIX-only Popen options, gated: preexec_fn and
    start_new_session do not exist on Windows. On Windows with a
    job, CREATE_SUSPENDED: the child runs no instruction before
    assignment (predecessor pattern), then resume_process frees it;
    assign failure kills it still-suspended, zero effect."""
    if platform == "win32":
        return {"creationflags": CREATE_SUSPENDED} if suspended else {}
    return {"start_new_session": True, "preexec_fn": _die_with_parent}


def _reap_child(proc, waiter=None):
    """Kill + wait that can never crash the refusal path: on device
    proc.wait() raised WinError 6 (invalid handle) after a failed
    assign and ate the terminal record. Prefer our own waiter handle
    (kill + wait through it); poll first, swallow OSError from
    kill/wait, fall back to poll; return rc or None."""
    if waiter is not None:
        try:
            if waiter.poll() is None:
                waiter.terminate()
            return waiter.wait(5)
        except Exception:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass
    try:
        return proc.wait(timeout=5)
    except Exception:
        try:
            return proc.poll()
        except Exception:
            return None


def _kill_signal():
    """SIGKILL where it exists, SIGTERM where it does not (Windows;
    there the job terminate is the real stop)."""
    return getattr(signal, "SIGKILL", signal.SIGTERM)


def _die_with_parent():
    try:
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(
            _PR_SET_PDEATHSIG, signal.SIGTERM)
    except Exception:
        pass


def _proc_start_time(pid):
    """Kernel start time of pid (field 22 of /proc/<pid>/stat) or None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[19])
    except Exception:
        return None


def _identity_matches(pid, start_time):
    if start_time is None:
        return False
    return _proc_start_time(pid) == start_time


def _proc_session(pid):
    """Session id of pid (field 6 of /proc/<pid>/stat) or None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[3])
    except Exception:
        return None


def _signal_verified(pid, start_time, sig):
    """Signal pid only if it is still the captured process identity.
    A reused pid (start time mismatch) is never signalled."""
    if not _identity_matches(pid, start_time):
        return False
    try:
        os.kill(pid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _descendants(root_pid):
    """All pids under root_pid via /proc parent links (best effort)."""
    children = {}
    for name in _proc_pids():
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                ppid = int(f.read().rsplit(b")", 1)[1].split()[1])
        except Exception:
            continue
        children.setdefault(ppid, []).append(int(name))
    found, stack = [], list(children.get(root_pid, []))
    while stack:
        pid = stack.pop()
        found.append(pid)
        stack.extend(children.get(pid, []))
    return found


@dataclass
class SupervisedResult:
    status: str            # "ok" | "error" | "stopped"
    returncode: int | None
    reason: str | None
    duration_ms: int
    survivors: list = None        # adopted pids still alive at end
    containment: str = "unavailable"  # "subreaper" | "unavailable"


def _validate_inputs(argv, timeout_s, grace_s):
    """Refuse malformed inputs before any intent or child (zero
    effect). Plain floats only: a lying float subclass must not pass
    the bound comparisons."""
    if isinstance(argv, (str, bytes)) \
            or not isinstance(argv, (list, tuple)) or not argv \
            or not all(isinstance(a, str) for a in argv):
        raise ValueError("argv must be a non-empty list/tuple of strings")
    for name, value, cap in (("timeout_s", timeout_s, None),
                             ("grace_s", grace_s, 60.0)):
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(float(value)) \
                or float(value) < 0 \
                or (cap is not None and float(value) > cap):
            raise ValueError(
                f"{name} must be a finite number >= 0"
                + (f" and <= {cap:g}" if cap is not None else "")
                + f", got {value!r}")
    return list(argv), float(timeout_s), float(grace_s)


def run_supervised(ledger, task, argv, timeout_s, grace_s=2.0, on_record=None,
                   windows_job_factory=None,
                   require_windows_containment=False,
                   windows_waiter_factory=None, intent_fields=None):
    argv, timeout_s, grace_s = _validate_inputs(argv, timeout_s, grace_s)
    if intent_fields is not None:
        # Extra intent fields (e.g. card pin binding) must be plain
        # strings and never shadow the supervisor's own intent keys.
        if not isinstance(intent_fields, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in intent_fields.items()) \
                or {"event", "task", "argv0", "timeout_s"} \
                & intent_fields.keys():
            raise ValueError(
                "intent_fields must be str->str, no supervisor keys")
    # Platform gate first, before any intent or child: a required
    # Windows containment off Windows refuses with zero effect.
    job = None
    if windows_job_factory is not None:
        job = windows_job_factory()
    elif sys.platform == "win32":
        job = WindowsJob()
    elif require_windows_containment:
        raise ContainmentUnavailable(
            "windows containment required but platform is "
            f"{sys.platform}; refusing with zero effect")
    pre_children = set(_my_children())
    prior_subreaper = _get_subreaper()
    containment = "unavailable"
    if prior_subreaper is not None and _prctl(_PR_SET_CHILD_SUBREAPER, 1):
        containment = "subreaper"
    if job is not None:
        containment = "windows-job"
    waiter_holder = {}
    try:
        return _run_supervised(ledger, task, argv, timeout_s, grace_s,
                               on_record, pre_children, containment, job,
                               windows_waiter_factory, waiter_holder,
                               intent_fields)
    finally:
        waiter = waiter_holder.get("waiter")
        if waiter is not None:
            waiter.close()
        if job is not None:
            job.close()  # KILL_ON_JOB_CLOSE sweeps any leftover
        if containment == "subreaper" and prior_subreaper == 0:
            _prctl(_PR_SET_CHILD_SUBREAPER, 0)


def _adopted(pre_children, proc_pid):
    """Children adopted during this run, as (pid, start_time) identities:
    orphans that reparented to us. Pre-existing host children, the task
    child itself, and anything in our own session are excluded: the task
    runs in its own session and its escapees keep that session or take
    their own, so a process in our session is a concurrent host child,
    never an adopted orphan, and must never be signalled."""
    getsid = getattr(os, "getsid", None)  # POSIX only; absent Windows
    if getsid is None:
        # No sessions, no /proc, no subreaper adoption on Windows:
        # the job object's KILL_ON_JOB_CLOSE is the orphan sweep.
        return []
    own_session = getsid(0)
    found = []
    for p in _my_children():
        if p in pre_children or p == proc_pid:
            continue
        if _proc_session(p) == own_session:
            continue
        found.append((p, _proc_start_time(p)))
    return found


def _sweep_adopted(pre_children, proc_pid, grace_s):
    """Kill adopted leftovers, reap them, return pids still alive.
    Every signal is identity-verified: a reused pid is never killed.
    None where enumeration cannot run (Windows: no getsid//proc;
    device retest 2027-01-01 crashed here after completion and ate
    the terminal record): survivors unknown, the job object's
    KILL_ON_JOB_CLOSE is the sweep, never a claimed []."""
    if getattr(os, "getsid", None) is None:
        return None
    leftovers = [(p, s) for p, s in _adopted(pre_children, proc_pid)
                 if _pid_alive(p)]
    for pid, start in leftovers:
        _signal_verified(pid, start, _kill_signal())
    deadline = time.monotonic() + grace_s
    while leftovers and time.monotonic() < deadline:
        for pid, _start in leftovers:
            _reap(pid)
        leftovers = [(p, s) for p, s in leftovers if _pid_alive(p)]
        if leftovers:
            time.sleep(0.02)
    for pid, _start in _adopted(pre_children, proc_pid):
        _reap(pid)
    return [p for p, _s in _adopted(pre_children, proc_pid)
            if _pid_alive(p)]


def _run_supervised(ledger, task, argv, timeout_s, grace_s, on_record,
                    pre_children, containment, job=None,
                    waiter_factory=None, waiter_holder=None,
                    intent_fields=None):
    intent = ledger.append({"event": "intent", "task": task,
                            "argv0": os.path.basename(str(argv[0])),
                            "timeout_s": timeout_s,
                            **(intent_fields or {})})
    gen = intent["seq"]
    if on_record:
        try:
            on_record(intent)
        except Exception as e:
            # No child yet: abort before launch, but the generation
            # still reaches a terminal record, never a dangling intent.
            try:
                ledger.append_generation(
                    gen, {"event": "end", "task": task, "status": "error",
                          "error": f"on_record failed on intent: {e}"},
                    terminal=True)
            except Exception:
                pass
            raise
    callback_errors = []
    def emit(event, terminal=False):
        # After launch, a failing projection callback (or a failing
        # non-terminal append) must never abandon a live child: the
        # error is collected, supervision runs to the terminal
        # record, and only then does it raise.
        try:
            rec = ledger.append_generation(gen, event, terminal=terminal)
        except Exception as e:
            callback_errors.append(e)
            return None
        if on_record:
            try:
                on_record(rec)
            except Exception as e:
                callback_errors.append(e)
        return rec
    def raise_callback_errors():
        if callback_errors:
            raise callback_errors[0]
    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv, **_popen_kwargs(sys.platform, suspended=job is not None))
    except Exception as e:
        emit({"event": "end", "task": task, "status": "error",
                  "error": f"{type(e).__name__}: {e}"}, terminal=True)
        raise
    waiter = None
    if job is not None and (sys.platform == "win32"
                            or waiter_factory is not None):
        # Own wait handle, opened while the child is still suspended
        # (process object certainly exists): wait/poll/kill never
        # depend on Popen._handle, whose value other code closed on
        # device (WinError 6 at proc.wait, terminal record eaten).
        try:
            waiter = (waiter_factory or ProcessWaiter)(proc.pid)
        except Exception as e:
            _reap_child(proc)
            emit({"event": "end", "task": task, "status": "error",
                  "error": f"wait handle failed: {e}",
                  "containment": containment}, terminal=True)
            raise
        if waiter_holder is not None:
            waiter_holder["waiter"] = waiter

    def wait_child(timeout):
        """Real exit code, or None on timeout. Through our waiter
        when present; if proc.wait raises OSError (clobbered handle)
        on Windows, open a waiter on the fly and retry once."""
        nonlocal waiter
        if waiter is not None:
            rc = waiter.wait(timeout)
        else:
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                return None
            except OSError:
                if sys.platform != "win32":
                    raise
                waiter = ProcessWaiter(proc.pid)
                if waiter_holder is not None:
                    waiter_holder["waiter"] = waiter
                rc = waiter.wait(timeout)
        if rc is not None:
            try:
                proc.returncode = rc
            except Exception:
                pass
        return rc

    def poll_child():
        if waiter is not None:
            return waiter.poll()
        try:
            return proc.poll()
        except OSError:
            return wait_child(0)

    if job is not None:
        try:
            job.assign_pid(proc.pid)
            if sys.platform == "win32":
                resume_process(proc.pid)
        except Exception as e:
            # Uncontained (still suspended on Windows) child must not
            # run on: kill it cleanly, record, raise. _reap_child
            # never raises, so the terminal record always lands.
            _reap_child(proc, waiter)
            emit({"event": "end", "task": task, "status": "error",
                  "error": f"containment assign failed: {e}",
                  "containment": containment}, terminal=True)
            raise
    child_start = _proc_start_time(proc.pid)
    emit({"event": "started", "task": task, "pid": proc.pid,
              "pid_start_time": child_start})

    def elapsed_ms():
        return round((time.monotonic() - t0) * 1000)

    rc = wait_child(timeout_s)
    if rc is None:
        rc = poll_child()  # finished in the same instant: not a stop
        if rc is None:
            reason = f"timeout: exceeded {timeout_s}s limit"
            # Recorded before any signal: the stop is durable even if we
            # die next.
            emit({"event": "stop_requested", "task": task,
                      "reason": reason})
            identity_ok = _identity_matches(proc.pid, child_start)
            job_error = None
            if job is not None:
                try:
                    job.terminate()
                except Exception as e:
                    job_error = f"{type(e).__name__}: {e}"
            if identity_ok and (job is None or job_error):
                _signal_tree(proc, signal.SIGTERM,
                             _adopted(pre_children, proc.pid),
                             child_start=child_start)
            rc = wait_child(grace_s)
            if rc is None:
                if _identity_matches(proc.pid, child_start) \
                        or child_start is None:
                    # child_start None = no /proc identity (Windows):
                    # waiter.terminate goes through our own handle
                    # for exactly this pid, never a bare-pid signal.
                    if waiter is not None:
                        waiter.terminate()
                    _signal_tree(proc, _kill_signal(),
                                 _adopted(pre_children, proc.pid),
                                 child_start=child_start)
                rc = wait_child(None)
            group_survivors = _group_survivors(proc, grace_s)
            adopted_survivors = _sweep_adopted(
                pre_children, proc.pid, grace_s)
            emit({"event": "end", "task": task,
                      "status": "stopped", "reason": reason,
                      "returncode": rc, "duration_ms": elapsed_ms(),
                      "group_survivors": group_survivors,
                      "adopted_survivors": adopted_survivors,
                      "containment": containment,
                      "job_error": job_error,
                      "identity_verified": identity_ok}, terminal=True)
            result = SupervisedResult("stopped", rc, reason, elapsed_ms(),
                                      adopted_survivors, containment)
            raise_callback_errors()
            return result

    adopted_survivors = _sweep_adopted(pre_children, proc.pid, grace_s)
    status = "ok" if rc == 0 else "error"
    emit({"event": "end", "task": task, "status": status,
              "returncode": rc, "duration_ms": elapsed_ms(),
              "adopted_survivors": adopted_survivors,
              "containment": containment},
        terminal=True)
    result = SupervisedResult(status, rc, None, elapsed_ms(),
                              adopted_survivors, containment)
    raise_callback_errors()
    return result


def _signal_tree(proc, sig, extra_identities=(), child_start=None):
    # Descendants first (catches a setsid grandchild still linked under
    # the child), adopted orphans next (double-fork escapees that
    # reparented to the supervisor), then the whole group. Every pid is
    # signalled only under its captured start-time identity.
    identities = [(p, _proc_start_time(p))
                  for p in _descendants(proc.pid)]
    for pid, start in identities + list(extra_identities):
        _signal_verified(pid, start, sig)
    killpg = getattr(os, "killpg", None)  # absent on Windows
    try:
        if killpg is None:
            raise ProcessLookupError
        killpg(proc.pid, sig)  # new session: pgid == child pid
    except (ProcessLookupError, PermissionError):
        # Fallback signals the child alone, only under its captured
        # identity where one exists: a reused pid is never signalled
        # in its place. Where no /proc identity exists (Windows),
        # proc.send_signal goes through the process handle, not a
        # bare pid, so it cannot strike a foreign process either.
        if child_start is None \
                or _identity_matches(proc.pid, child_start):
            try:
                proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                # OSError = WinError 6 clobbered Popen handle on
                # Windows; the job/waiter terminate is the real stop.
                pass


def _group_survivors(proc, grace_s):
    """True if anything still lives in the child's group after the
    stop; None where the check cannot run (no killpg on Windows:
    unknown, never claimed as zero survivors)."""
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return None
    deadline = time.monotonic() + grace_s
    while True:
        try:
            killpg(proc.pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True  # group exists, not ours: never a false clear
        if time.monotonic() >= deadline:
            return True
        time.sleep(0.05)
