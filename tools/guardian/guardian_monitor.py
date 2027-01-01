"""Branch B guardian: mid-task monitoring loop (local slice, no PC entry).

Wraps one cooperative read-only task. A monitor thread polls heat, elapsed
time and an optional scope check while the task runs; on violation it sets a
stop reason and the task's next ctx.checkpoint() raises GuardianStop, so the
task stops mid-flight and the ledger records status=stopped with the reason.

Honest limit: Python cannot safely kill a thread. A task that never calls
ctx.checkpoint() (one long blocking call) cannot be preempted by this loop;
it is only caught when it returns or checkpoints. Tasks must checkpoint
between steps. Heat still comes from a caller-supplied provider.
"""
import math, threading, time
from guardian_ledger import GuardianLedger, HeatStop, CPU_STOP, GPU_STOP
from guardian_task import (HeatUnavailable, _plausible, clean_heat,
                           heat_problem, snapshot_heat)

MAX_DURATION_S = 20 * 60  # Branch B binding stop condition

class GuardianStop(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason

class MonitorContext:
    def __init__(self, stop_event, reason_box, t0, max_duration_s):
        self._stop = stop_event
        self._reason = reason_box
        self._t0 = t0
        self._max = max_duration_s

    def checkpoint(self):
        if self._stop.is_set():
            raise GuardianStop(self._reason[0])
        if time.monotonic() - self._t0 > self._max:
            raise GuardianStop(f"timeout: exceeded {self._max}s limit")

    @property
    def stop_requested(self):
        return self._stop.is_set()

def _violation(heat, elapsed, max_duration_s, scope_check,
               require_heat=False):
    if require_heat:
        # Blank/implausible mid-task is a dead source, not a cool
        # machine: stop and name it (GPU blank at idle, 2027-01-01).
        problem = heat_problem(heat)
        if problem:
            return f"heat source failure: {problem}"
    if not isinstance(heat, dict):
        heat = {}
    try:
        heat = snapshot_heat(heat)
    except Exception as e:
        return f"heat source failure: reading unreadable: {e}"
    cpu, gpu = heat.get("cpu_c"), heat.get("gpu_c")
    # Present-but-garbage is a dead source even without require_heat;
    # absent stays allowed (partial-heat contract).
    for v, label in ((cpu, "CPU"), (gpu, "GPU")):
        if v is not None and not _plausible(v):
            return f"heat source failure: {label} reading {v!r} implausible"
    if cpu is not None and cpu >= CPU_STOP:
        return f"heat: CPU {cpu}C >= {CPU_STOP}C"
    if gpu is not None and gpu >= GPU_STOP:
        return f"heat: GPU {gpu}C >= {GPU_STOP}C"
    if elapsed > max_duration_s:
        return f"timeout: exceeded {max_duration_s}s limit"
    if scope_check is not None:
        verdict = scope_check()
        if verdict is not True:
            return f"scope: {verdict if isinstance(verdict, str) else 'out of scope'}"
    return None

def run_monitored(ledger_path, task, actor, fn, heat_provider=None,
                  require_heat=False, poll_s=1.0,
                  max_duration_s=MAX_DURATION_S, scope_check=None):
    # Binding bounds: an unbounded poll or duration silently
    # disables the stop this loop exists to enforce.
    for name, v, cap in (("poll_s", poll_s, 5.0),
                         ("max_duration_s", max_duration_s,
                          MAX_DURATION_S)):
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v) or v <= 0 or v > cap:
            raise ValueError(
                f"{name} {v!r} refused: must be finite, > 0, <= {cap}")
    ledger = GuardianLedger(ledger_path)
    def heat():
        return heat_provider() if heat_provider else {}
    if require_heat:
        try:
            h0 = heat()
        except Exception as e:
            raise HeatUnavailable(
                f"heat source failure: provider raised "
                f"{type(e).__name__}: {e}; measurement refused") from e
        problem = heat_problem(h0)
        if problem:
            raise HeatUnavailable(
                f"heat source failure: {problem}; measurement refused")
        h0 = snapshot_heat(h0)
    else:
        try:
            h0 = snapshot_heat(heat())
        except Exception:
            h0 = {}
    ledger.start(task, actor=actor, scope="read-only", heat=clean_heat(h0))
    t0 = time.monotonic()
    stop_event = threading.Event()
    reason_box = [None]
    done = threading.Event()
    last_heat = [h0]

    def monitor():
        while not done.wait(poll_s):
            try:
                h = snapshot_heat(heat())
                last_heat[0] = h
                reason = _violation(h, time.monotonic() - t0,
                                    max_duration_s, scope_check,
                                    require_heat=require_heat)
            except Exception as e:  # fail closed: broken sensor stops task
                reason = f"monitor error: {type(e).__name__}: {e}"
            if reason:
                reason_box[0] = reason
                stop_event.set()
                return

    thread = threading.Thread(target=monitor, daemon=True,
                              name="guardian-monitor")
    thread.start()
    ctx = MonitorContext(stop_event, reason_box, t0, max_duration_s)
    def finish(**kw):
        done.set(); thread.join(timeout=poll_s + 1)
        kw.setdefault("heat", clean_heat(last_heat[0]))
        kw.setdefault("duration_ms", round((time.monotonic() - t0) * 1000))
        return ledger.finish(**kw)
    try:
        result = fn(ctx)
    except GuardianStop as e:
        finish(result=None, stopped=e.reason)
        raise
    except HeatStop as e:
        finish(result=None, stopped=str(e))
        raise
    except Exception as e:
        finish(result=None, error=f"{type(e).__name__}: {e}")
        raise
    if stop_event.is_set():  # violation landed just as task returned
        finish(result=result, stopped=reason_box[0])
        raise GuardianStop(reason_box[0])
    if require_heat:
        # Source may have died after the last poll (or before the
        # first): never finish ok blind.
        try:
            h1 = snapshot_heat(heat())
            problem = heat_problem(h1)
        except Exception as e:
            h1, problem = {}, f"provider raised {type(e).__name__}: {e}"
        if problem:
            reason = f"heat source failure: {problem}"
            finish(result=result, heat=clean_heat(h1), stopped=reason)
            raise HeatUnavailable(reason)
        last_heat[0] = h1
        over = _violation(h1, 0, max_duration_s, None,
                          require_heat=True)
        if over:
            finish(result=result, stopped=over)
            raise GuardianStop(over)
    finish(result=result)
    return result
