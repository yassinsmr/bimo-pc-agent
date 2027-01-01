"""Blocking-callback isolation (local only, not deployed, no PC entry).

Predecessors card (Ganter pulse 809): a callback that can block is
isolated in a separate process with a timeout and a circuit breaker,
so a hung or throwing neighbour (island projection, feed, notifier)
can never stall the audited run. The ledger stays source of truth;
a dropped callback is recorded as a failure, never silently retried
into a second effect.

Acceptance: fast callback returns its value; blocking callback is
cut at the timeout and the caller continues; throwing callback is a
recorded failure, not a crash; after the failure threshold the
breaker opens and further callbacks are refused without running;
after the reset interval one trial runs (half-open) and success
closes the breaker again.
"""
import multiprocessing as mp
import os
import pickle
import select
import signal
import sys
import time

from contained_run import _alive, _children_map, _descendants, _prctl

_PR_SET_CHILD_SUBREAPER = 36


class CircuitOpen(Exception):
    pass


class CallbackFailed(Exception):
    pass


class CircuitBreaker:
    """Failure counter with open / half-open / closed states.

    clock is injectable so the reset interval is testable without
    sleeping. State transitions are explicit and inspectable.
    """

    def __init__(self, failure_threshold=3, reset_after_s=30.0,
                 clock=time.monotonic):
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        self.failure_threshold = failure_threshold
        self.reset_after_s = reset_after_s
        self.clock = clock
        self.failures = 0
        self.state = "closed"          # closed | open | half_open
        self.opened_at = None

    def allow(self):
        """True if a call may run now; moves open -> half_open once
        the reset interval has passed (exactly one trial)."""
        if self.state == "closed":
            return True
        if self.state == "half_open":
            return False               # trial already in flight
        if self.clock() - self.opened_at >= self.reset_after_s:
            self.state = "half_open"
            return True
        return False

    def record_success(self):
        self.failures = 0
        self.state = "closed"
        self.opened_at = None

    def record_failure(self):
        self.failures += 1
        if (self.state == "half_open"
                or self.failures >= self.failure_threshold):
            self.state = "open"
            self.opened_at = self.clock()


def _sweep(keep_pid=None, grace_s=0.5):
    """Kill every descendant/adopted orphan of this warden.

    The warden is a child subreaper, so a grandchild that orphans
    itself (double-fork, own session) reparents here and stays
    enumerable instead of escaping to init (Ganter pulse 847
    hole 3). Returns pids still alive after TERM -> KILL.
    """
    me = os.getpid()
    for sig in (signal.SIGTERM, signal.SIGKILL):
        targets = set(_descendants(me))
        targets.update(_children_map().get(me, []))
        targets.discard(me)
        if keep_pid is not None:
            targets.discard(keep_pid)
        targets = {p for p in targets if _alive(p)}
        if not targets:
            return []
        for pid in targets:
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
        deadline = time.monotonic() + grace_s
        while time.monotonic() < deadline:
            if not any(_alive(p) for p in targets):
                break
            time.sleep(0.02)
    leftovers = [p for p in _descendants(me) if _alive(p)]
    while True:  # reap adopted zombies; survivors means truly alive
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid <= 0:
            break
    return [p for p in leftovers if _alive(p)]


def _warden(conn, fn, args, kwargs, timeout_s):
    """Runs in the forked warden; forwards one result, then exits.

    The callback runs in its own child so the warden can enforce
    the timeout and sweep grandchildren both when the callback
    returns and when it is cut. Linux only (subreaper); on Windows
    this needs the job-object containment, not built yet.
    """
    try:
        os.setsid()
    except OSError:
        pass
    _prctl(_PR_SET_CHILD_SUBREAPER, 1)
    read_fd, write_fd = os.pipe()
    child_pid = os.fork()
    if child_pid == 0:  # callback child
        os.close(read_fd)
        try:
            os.setsid()
        except OSError:
            pass
        try:
            result = ("ok", fn(*args, **kwargs))
        except BaseException as exc:  # report, never die silently
            result = ("error", f"{type(exc).__name__}: {exc}")
        try:
            os.write(write_fd, pickle.dumps(result))
        except Exception:
            pass
        os._exit(0)
    os.close(write_fd)
    result = None
    deadline = time.monotonic() + timeout_s
    buf = b""
    while time.monotonic() < deadline:
        ready, _, _ = select.select([read_fd], [], [], 0.02)
        if ready:
            chunk = os.read(read_fd, 65536)
            if not chunk:
                break
            buf += chunk
            try:
                result = pickle.loads(buf)
                break
            except Exception:
                continue  # partial pickle; keep reading
        done, _ = os.waitpid(child_pid, os.WNOHANG)
        if done and not buf:
            break
    os.close(read_fd)
    if result is None and buf:
        try:
            result = pickle.loads(buf)
        except Exception:
            result = None
    timed_out = result is None and time.monotonic() >= deadline
    survivors = _sweep()
    try:
        os.waitpid(child_pid, 0)
    except ChildProcessError:
        pass
    if survivors:
        result = ("error",
                  f"callback left surviving processes {survivors}")
    elif timed_out:
        result = ("error",
                  f"callback blocked over {timeout_s}s; isolated and cut")
    elif result is None:
        result = ("error", "child died without a result")
    try:
        conn.send(result)
    except Exception:
        pass
    conn.close()
    os._exit(0)


def run_isolated(fn, args=(), kwargs=None, timeout_s=1.0, breaker=None):
    """Run fn under a warden, cut it at timeout_s, return its value.

    Raises CircuitOpen without running fn when the breaker is open,
    CallbackFailed on timeout, child error, child death, or any
    grandchild the sweep could not kill. No descendant of the
    callback outlives the call.
    """
    kwargs = kwargs or {}
    if sys.platform == "win32" or not hasattr(os, "fork"):
        # Zero effect: fn never runs. Warden is fork/subreaper/
        # setsid/killpg (all POSIX-only); Windows isolation is the
        # job-object route, not this warden. Same gate as
        # contained_run; ungated it crashed mid-call on device.
        raise CallbackFailed(
            "isolated_callback is Linux-only (os.fork/subreaper); "
            "on Windows use windows_containment job objects")
    if breaker is not None and not breaker.allow():
        raise CircuitOpen("circuit open; callback not run")
    ctx = mp.get_context("fork")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_warden,
                       args=(child_conn, fn, args, kwargs, timeout_s))
    proc.daemon = True
    proc.start()
    child_conn.close()
    try:
        # Warden enforces timeout_s itself; parent grace covers its
        # sweep. A warden that misses even that is killed by group.
        if parent_conn.poll(timeout_s + 3.0):
            try:
                status, value = parent_conn.recv()
            except EOFError:
                status, value = "error", "warden died without a result"
        else:
            status, value = "error", (
                f"callback blocked over {timeout_s}s; isolated and cut")
        proc.join(timeout=1.0)
        if proc.is_alive():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.join(timeout=1.0)
        if status == "ok":
            if breaker is not None:
                breaker.record_success()
            return value
        if breaker is not None:
            breaker.record_failure()
        raise CallbackFailed(value)
    finally:
        parent_conn.close()
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=1.0)
