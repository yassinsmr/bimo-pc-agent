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
import time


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


def _child(conn, fn, args, kwargs):
    try:
        conn.send(("ok", fn(*args, **kwargs)))
    except BaseException as exc:       # report, never die silently
        try:
            conn.send(("error", f"{type(exc).__name__}: {exc}"))
        except Exception:
            pass
    finally:
        conn.close()


def run_isolated(fn, args=(), kwargs=None, timeout_s=1.0, breaker=None):
    """Run fn in a forked child, cut it at timeout_s, return its value.

    Raises CircuitOpen without running fn when the breaker is open,
    CallbackFailed on timeout, child error, or child death. The
    child is always reaped: terminated, then killed if it ignores
    termination, so no zombie or runaway neighbour survives.
    """
    kwargs = kwargs or {}
    if breaker is not None and not breaker.allow():
        raise CircuitOpen("circuit open; callback not run")
    ctx = mp.get_context("fork")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child, args=(child_conn, fn, args, kwargs))
    proc.daemon = True
    proc.start()
    child_conn.close()
    try:
        if parent_conn.poll(timeout_s):
            try:
                status, value = parent_conn.recv()
            except EOFError:
                status, value = "error", "child died without a result"
            proc.join(timeout=1.0)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=1.0)
            if status == "ok":
                if breaker is not None:
                    breaker.record_success()
                return value
            if breaker is not None:
                breaker.record_failure()
            raise CallbackFailed(value)
        # Timeout: the callback is blocking. Cut it, record, move on.
        proc.terminate()
        proc.join(timeout=1.0)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=1.0)
        if breaker is not None:
            breaker.record_failure()
        raise CallbackFailed(
            f"callback blocked over {timeout_s}s; isolated and cut")
    finally:
        parent_conn.close()
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=1.0)
