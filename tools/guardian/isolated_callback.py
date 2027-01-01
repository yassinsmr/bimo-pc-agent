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

Hole hunt 2027-01-01 (failing-first, test_isolated_callback_holes):
malformed timeout/call/breaker inputs are refused before fork,
zero effect, and never consume a half-open trial; subreaper failure
refuses before the callback runs instead of a false clear; results
are plain data only (exact types, depth/node/size capped) carried
as length-framed JSON, so a returned object's __reduce__ never
executes in warden or caller and a huge/garbage result cannot
balloon either; error messages are truncated; the callback child
gets DEVNULL stdio, a scrubbed env allowlist, rlimits (core 0,
finite CPU cap, bounded fds), no inherited fds, and default signal
dispositions; the callback dies with its warden (PDEATHSIG) and
the warden dies with its parent, so killing/stopping the warden or
interrupting the parent leaves no callback survivor; a fork failure
or parent interrupt records a breaker failure instead of wedging
the half-open trial. The sweep reuses contained_run's verified,
SIGSTOP-re-enumerating stop/sweep.

Honest limits: Linux only (Windows needs job objects); same uid,
not a filesystem/network sandbox — the callback can read/signal
what the uid can, including killing the warden, in which case a
grandchild forked before the kill may survive and the caller is
told survivors are unknown, never a false clear. Plain-data-only
results and the env/fd scrub are deliberate isolation tradeoffs:
a callback needing a secret, an open fd, or a custom return object
must pass plain data / open what it needs itself.
"""
import base64
import json
import math
import os
import select
import signal
import sys
import threading
import time

from contained_run import (_get_subreaper, _kill_verified, _prctl,
                           _start_time)
from contained_run import _stop_tree as _contained_stop_tree
from contained_run import _sweep as _contained_sweep

_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36

_MAX_TIMEOUT_S = 1200.0
_MAX_ARGS = 64
_MAX_RESULT_BYTES = 1 << 20
_MAX_DEPTH = 64
_MAX_NODES = 20000
_MAX_INT_BITS = 65536
_MAX_ERROR_CHARS = 2000
_PARENT_SLACK_S = 3.0
_ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE",
                  "TMPDIR", "TZ")


class CircuitOpen(Exception):
    pass


class CallbackFailed(Exception):
    pass


class CircuitBreaker:
    """Failure counter with open / half-open / closed states.

    clock is injectable so the reset interval is testable without
    sleeping. State transitions are explicit and inspectable. A
    clock returning a non-finite/non-number falls back to monotonic
    instead of wedging the breaker open or half-open forever.
    """

    def __init__(self, failure_threshold=3, reset_after_s=30.0,
                 clock=time.monotonic):
        if type(failure_threshold) is not int or failure_threshold < 1:
            raise ValueError("failure_threshold must be a plain int >= 1")
        if type(reset_after_s) not in (int, float) \
                or not math.isfinite(float(reset_after_s)) \
                or float(reset_after_s) < 0:
            raise ValueError("reset_after_s must be a finite number >= 0")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.failure_threshold = failure_threshold
        self.reset_after_s = float(reset_after_s)
        self.clock = clock
        self.failures = 0
        self.state = "closed"          # closed | open | half_open
        self.opened_at = None
        self._lock = threading.Lock()

    def _now(self):
        try:
            value = self.clock()
        except Exception:
            return time.monotonic()
        if type(value) in (int, float) and math.isfinite(float(value)):
            return float(value)
        return time.monotonic()

    def allow(self):
        """True if a call may run now; moves open -> half_open once
        the reset interval has passed (exactly one trial)."""
        with self._lock:
            if self.state == "closed":
                return True
            if self.state == "half_open":
                return False           # trial already in flight
            if self._now() - self.opened_at >= self.reset_after_s:
                self.state = "half_open"
                return True
            return False

    def record_success(self):
        with self._lock:
            self.failures = 0
            self.state = "closed"
            self.opened_at = None

    def record_failure(self):
        with self._lock:
            self.failures += 1
            if (self.state == "half_open"
                    or self.failures >= self.failure_threshold):
                self.state = "open"
                self.opened_at = self._now()


def _validate_call(fn, args, kwargs, timeout_s, breaker):
    """Refuse malformed inputs before fork (zero effect) and before
    the breaker is touched, so a malformed call never consumes a
    half-open trial or counts as a callback failure."""
    if not callable(fn):
        raise ValueError("fn must be callable")
    if type(args) is not tuple or len(args) > _MAX_ARGS:
        raise ValueError(f"args must be a tuple of <={_MAX_ARGS} items")
    if type(kwargs) is not dict or len(kwargs) > _MAX_ARGS or not all(
            type(k) is str and k for k in kwargs):
        raise ValueError(
            f"kwargs must be a dict of <={_MAX_ARGS} non-empty str keys")
    if type(timeout_s) not in (int, float) \
            or not math.isfinite(float(timeout_s)) \
            or not 0 < float(timeout_s) <= _MAX_TIMEOUT_S:
        raise ValueError(
            f"timeout_s must be a finite plain number "
            f"0<timeout_s<={_MAX_TIMEOUT_S:g}, got {timeout_s!r}")
    if breaker is not None and not isinstance(breaker, CircuitBreaker):
        raise ValueError("breaker must be a CircuitBreaker or None")
    return float(timeout_s)


def _validate_env(env):
    """None = scrubbed allowlist; an explicit dict is the caller's
    choice (contained_run precedent), validated plain str->str."""
    if env is None:
        return None
    if type(env) is not dict or len(env) > 128 or not all(
            type(k) is str and type(v) is str and k and "=" not in k
            and "\x00" not in k and "\x00" not in v
            and len(k) <= 8192 and len(v) <= 8192
            for k, v in env.items()):
        raise ValueError(
            "env must be None or a dict of plain str->str, keys "
            "non-empty without '=', no NUL, <=128 items")
    return dict(env)


# --- plain-data result encoding (no pickle anywhere) ------------------

def _encode(value, depth=0, counter=None):
    """Exact plain types only, tagged for JSON. A subclass or custom
    object is refused here in the callback child, so its methods /
    __reduce__ never run in the warden or the caller."""
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > _MAX_NODES:
        raise ValueError("result is not plain data: too many nodes")
    if depth > _MAX_DEPTH:
        raise ValueError("result is not plain data: nested too deep")
    kind = type(value)
    if value is None:
        return [0]
    if kind is bool:
        return [1, value]
    if kind is int:
        if value.bit_length() > _MAX_INT_BITS:
            raise ValueError("result is not plain data: int too large")
        return [2, value]
    if kind is float:
        return [3, repr(value)]
    if kind is str:
        return [4, value]
    if kind is bytes:
        return [5, base64.b64encode(value).decode("ascii")]
    if kind in (list, tuple, set, frozenset):
        tag = {list: 6, tuple: 7, set: 8, frozenset: 9}[kind]
        return [tag, [_encode(v, depth + 1, counter) for v in value]]
    if kind is dict:
        return [10, [[_encode(k, depth + 1, counter),
                      _encode(v, depth + 1, counter)]
                     for k, v in value.items()]]
    raise ValueError(
        f"result is not plain data: {kind.__name__} not allowed")


def _decode(node, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > _MAX_NODES or depth > _MAX_DEPTH \
            or type(node) is not list or not node \
            or type(node[0]) is not int:
        raise ValueError("malformed plain-data result")
    tag, rest = node[0], node[1:]
    if tag == 0 and not rest:
        return None
    if tag == 1 and len(rest) == 1 and type(rest[0]) is bool:
        return rest[0]
    if tag == 2 and len(rest) == 1 and type(rest[0]) is int \
            and rest[0].bit_length() <= _MAX_INT_BITS:
        return rest[0]
    if tag == 3 and len(rest) == 1 and type(rest[0]) is str:
        return float(rest[0])
    if tag == 4 and len(rest) == 1 and type(rest[0]) is str:
        return rest[0]
    if tag == 5 and len(rest) == 1 and type(rest[0]) is str:
        return base64.b64decode(rest[0].encode("ascii"), validate=True)
    if tag in (6, 7, 8, 9) and len(rest) == 1 \
            and type(rest[0]) is list:
        items = [_decode(v, depth + 1, counter) for v in rest[0]]
        return {6: list, 7: tuple, 8: set, 9: frozenset}[tag](items)
    if tag == 10 and len(rest) == 1 and type(rest[0]) is list:
        out = {}
        for pair in rest[0]:
            if type(pair) is not list or len(pair) != 2:
                raise ValueError("malformed plain-data result")
            out[_decode(pair[0], depth + 1, counter)] = \
                _decode(pair[1], depth + 1, counter)
        return out
    raise ValueError("malformed plain-data result")


def _frame(payload):
    return len(payload).to_bytes(8, "big") + payload


def _send_frame(fd, obj):
    data = _frame(json.dumps(obj).encode())
    if len(data) > _MAX_RESULT_BYTES + 8:
        raise ValueError("result too large")
    while data:
        written = os.write(fd, data)
        data = data[written:]


def _read_frame(fd, deadline, child_pid=None):
    """One length-framed JSON object before deadline. Returns
    (obj, state): state ok | timeout | eof | too_large | malformed.
    A grandchild holding the pipe open cannot stall the read past
    the deadline, and an oversized/garbage frame is refused from
    its header without buffering the flood."""
    buf = b""
    child_done_at = None
    while True:
        if len(buf) >= 8:
            length = int.from_bytes(buf[:8], "big")
            if length > _MAX_RESULT_BYTES:
                return None, "too_large"
            if len(buf) >= 8 + length:
                try:
                    return json.loads(buf[8:8 + length].decode()), "ok"
                except Exception:
                    return None, "malformed"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, "timeout"
        if child_pid is not None and child_done_at is None:
            done, _ = os.waitpid(child_pid, os.WNOHANG)
            if done:
                child_done_at = time.monotonic()
        if child_done_at is not None \
                and time.monotonic() - child_done_at > 0.2:
            return None, "eof"        # child gone, no complete frame
        ready, _, _ = select.select([fd], [], [], min(0.02, remaining))
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                return None, "eof"
            buf += chunk
            if len(buf) > _MAX_RESULT_BYTES + 8:
                return None, "too_large"


def _close_fds_except(keep):
    keep = sorted(set(keep))
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        top = min(soft if soft > 0 else 65536, 1 << 20)
    except Exception:
        top = 65536
    start = 3
    for fd in keep:
        if fd > start:
            try:
                os.closerange(start, fd)
            except Exception:
                pass
        start = max(start, fd + 1)
    try:
        os.closerange(start, top)
    except Exception:
        pass


class _WardenStop(Exception):
    pass


def _callback_child(write_fd, fn, args, kwargs, timeout_s,
                    warden_pid, env):
    """Runs fn; never returns. Plain-data result or truncated error
    goes back as one frame; anything else is a failure the warden
    reports, never a crash of the caller."""
    try:
        os.setsid()
    except OSError:
        pass
    _prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != warden_pid:
        os._exit(127)                  # warden already dead
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGPIPE,
                signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1,
                signal.SIGUSR2, signal.SIGALRM, signal.SIGCHLD):
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
    try:
        import resource
        cpu_cap = int(timeout_s) + 3
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_cap, cpu_cap))
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        bounded = min(4096, hard) if hard > 0 else 4096
        resource.setrlimit(resource.RLIMIT_NOFILE, (bounded, bounded))
    except Exception:
        pass
    clean_env = env if env is not None else {
        k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    os.environ.clear()
    os.environ.update(clean_env)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    if devnull > 2:
        os.close(devnull)
    _close_fds_except({write_fd})
    try:
        result = {"status": "ok", "value": _encode(fn(*args, **kwargs))}
    except BaseException as exc:       # report, never die silently
        try:
            message = f"{type(exc).__name__}: {exc}"
        except Exception:
            message = type(exc).__name__
        result = {"status": "error",
                  "error": message[:_MAX_ERROR_CHARS]}
    try:
        _send_frame(write_fd, result)
    except ValueError:
        try:
            _send_frame(write_fd, {
                "status": "error",
                "error": "result too large or not plain data"})
        except Exception:
            pass
    except Exception:
        pass
    os._exit(0)


def _warden(report_fd, fn, args, kwargs, timeout_s, parent_pid,
            env):
    """Forked warden: enforces the timeout, sweeps grandchildren on
    return and on cut, reports one frame, then exits. Linux only
    (subreaper); Windows needs job-object containment."""
    def report(obj):
        try:
            _send_frame(report_fd, obj)
        except Exception:
            pass

    def on_stop(signum, frame):
        raise _WardenStop(f"warden received signal {signum}")

    result = None
    try:
        try:
            os.setsid()
        except OSError:
            pass
        signal.signal(signal.SIGTERM, on_stop)
        signal.signal(signal.SIGINT, on_stop)
        if not _prctl(_PR_SET_CHILD_SUBREAPER, 1) \
                or _get_subreaper() != 1:
            report({"status": "error",
                    "error": "child subreaper unavailable; refusing "
                             "to run callback without containment"})
            return
        _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != parent_pid:
            report({"status": "error",
                    "error": "parent died before launch; nothing ran"})
            return
        read_fd, write_fd = os.pipe()
        _close_fds_except({report_fd, read_fd, write_fd})
        child_pid = os.fork()
        if child_pid == 0:
            os.close(read_fd)
            os.close(report_fd)
            _callback_child(write_fd, fn, args, kwargs, timeout_s,
                            os.getppid(), env)
            os._exit(127)              # unreachable
        os.close(write_fd)
        try:
            payload, state = _read_frame(
                read_fd, time.monotonic() + timeout_s, child_pid)
        finally:
            os.close(read_fd)
        if state == "ok" and type(payload) is dict \
                and payload.get("status") in ("ok", "error"):
            result = payload
        elif state == "timeout":
            result = {"status": "error",
                      "error": f"callback blocked over {timeout_s:g}s; "
                               "isolated and cut"}
        elif state == "too_large":
            result = {"status": "error",
                      "error": "result too large; isolated and cut"}
        else:
            result = {"status": "error",
                      "error": "child died without a result"}
    except _WardenStop as exc:
        result = {"status": "error", "error": str(exc)}
    except BaseException as exc:
        result = {"status": "error",
                  "error": f"warden failed: {type(exc).__name__}: {exc}"}
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        _contained_stop_tree(None, 0.3)
        survivors = _contained_sweep(None, 0.5)
    except Exception as exc:
        survivors = None
        result = {"status": "error",
                  "error": f"sweep failed: {type(exc).__name__}: {exc}; "
                           "survivors unknown"}
    if survivors:
        result = {"status": "error",
                  "error": f"callback left surviving processes "
                           f"{survivors}"}
    report(result)


def _reap(pid, timeout_s=0.0):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            done, status = os.waitpid(pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            return None
        if done == pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def run_isolated(fn, args=(), kwargs=None, timeout_s=1.0,
                 breaker=None, env=None):
    """Run fn under a warden, cut it at timeout_s, return its plain
    -data value. Raises ValueError on malformed inputs (zero
    effect, breaker untouched), CircuitOpen without running fn when
    the breaker is open, CallbackFailed on timeout, child error,
    child death, non-plain/oversized result, or any grandchild the
    sweep could not kill. No descendant of the callback outlives
    the call unless the warden itself was killed, which is reported
    as survivors unknown, never a clear."""
    kwargs = {} if kwargs is None else kwargs
    timeout_s = _validate_call(fn, args, kwargs, timeout_s, breaker)
    env = _validate_env(env)
    if sys.platform == "win32" or not hasattr(os, "fork"):
        # Zero effect: fn never runs. Warden is fork/subreaper/
        # setsid (all POSIX-only); Windows isolation is the
        # job-object route, not this warden.
        raise CallbackFailed(
            "isolated_callback is Linux-only (os.fork/subreaper); "
            "on Windows use windows_containment job objects")
    if breaker is not None and not breaker.allow():
        raise CircuitOpen("circuit open; callback not run")

    recorded = False

    def record(ok):
        nonlocal recorded
        if breaker is not None and not recorded:
            recorded = True
            if ok:
                breaker.record_success()
            else:
                breaker.record_failure()

    read_fd, write_fd = os.pipe()
    parent_pid = os.getpid()
    try:
        warden_pid = os.fork()
    except BaseException as exc:
        os.close(read_fd)
        os.close(write_fd)
        record(False)
        raise CallbackFailed(
            f"warden fork failed: {type(exc).__name__}: {exc}") from exc
    if warden_pid == 0:                # warden
        os.close(read_fd)
        try:
            _warden(write_fd, fn, args, kwargs, timeout_s, parent_pid,
                    env)
        except BaseException:
            pass
        os._exit(0)
    os.close(write_fd)
    warden_start = _start_time(warden_pid)
    try:
        payload, state = _read_frame(
            read_fd, time.monotonic() + timeout_s + _PARENT_SLACK_S)
    except BaseException:
        # Parent interrupted: stop the warden (it sweeps the tree;
        # the callback also dies with the warden), reap, record the
        # failure so a half-open trial is not wedged, then reraise.
        os.close(read_fd)
        _kill_verified(warden_pid, warden_start, signal.SIGTERM)
        if _reap(warden_pid, 1.5) is None:
            _kill_verified(warden_pid, warden_start, signal.SIGKILL)
            _reap(warden_pid, 1.0)
        record(False)
        raise
    os.close(read_fd)
    if state != "ok" or type(payload) is not dict \
            or payload.get("status") not in ("ok", "error"):
        # Warden died, was stopped, or overran: kill it if it still
        # exists (callback dies with it); survivors unknown.
        _kill_verified(warden_pid, warden_start, signal.SIGKILL)
        _reap(warden_pid, 1.0)
        record(False)
        raise CallbackFailed(
            "warden died or overran without a result; "
            "survivors unknown")
    if _reap(warden_pid, 1.0) is None:
        _kill_verified(warden_pid, warden_start, signal.SIGKILL)
        _reap(warden_pid, 1.0)
    if payload["status"] == "error":
        record(False)
        raise CallbackFailed(
            str(payload.get("error", "callback failed"))
            [:_MAX_ERROR_CHARS])
    try:
        value = _decode(payload.get("value"))
    except Exception:
        record(False)
        raise CallbackFailed("malformed plain-data result from warden")
    record(True)
    return value
