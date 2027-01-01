"""Branch B integration: wrap one real read-only task in the guardian ledger.

Heat comes from a caller-supplied provider callable returning
{"cpu_c": float|None, "gpu_c": float|None, "source": str}. With
require_heat=True (measurement tasks) a missing, blank, or
implausible CPU *or GPU* reading refuses the start instead of
recording None — on Yassin's ASUS (2027-01-01) the GPU fields were
blank at idle while CPU read 87C live; blank is Fault/Unknown, never
good. A provider that raises or returns a non-dict is a named heat
source failure, refused before the fn runs (zero effect).
No PC entry/execution here: the wrapped callable is the caller's."""
import math
import time
from guardian_ledger import GuardianLedger, HeatStop

class HeatUnavailable(Exception): pass

def _plausible(v):
    return not isinstance(v, bool) and isinstance(v, (int, float)) \
        and math.isfinite(v) and 10 <= v <= 150

def snapshot_heat(heat):
    """One plain-dict snapshot, each key read exactly once.

    A mutating dict must not be checked cool and recorded hot, and a
    float subclass must not lie at a threshold comparison: plausible
    readings are stored as plain floats. Raises on a hostile .get;
    callers name that as a heat source failure."""
    if not isinstance(heat, dict):
        return heat
    out = {}
    for key in ("cpu_c", "gpu_c"):
        v = heat.get(key)
        out[key] = float(v) if _plausible(v) else v
    source = heat.get("source")
    if isinstance(source, str) and len(source) <= 128:
        out["source"] = source
    return out

def heat_problem(heat):
    """Name the first missing/blank/implausible reading, or None."""
    if not isinstance(heat, dict):
        return f"heat provider returned {heat!r}, not a reading dict"
    try:
        heat = snapshot_heat(heat)
    except Exception as e:
        return f"heat reading unreadable: {type(e).__name__}: {e}"
    for key, label in (("cpu_c", "CPU"), ("gpu_c", "GPU")):
        v = heat.get(key)
        if v is None or (isinstance(v, str) and not v.strip()):
            return f"{label} heat reading blank/missing"
        if not _plausible(v):
            return f"{label} heat reading {v!r} implausible"
    return None

def clean_heat(heat):
    """Only plausible readings reach the ledger; a blank/nan sensor
    value must not crash finish() and mask the terminal record."""
    try:
        heat = snapshot_heat(heat)
    except Exception:
        return {}
    if not isinstance(heat, dict):
        return {}
    return {k: v for k, v in heat.items()
            if k == "source" or _plausible(v)}

def run_guarded(ledger_path, task, actor, fn, heat_provider=None, require_heat=False):
    ledger = GuardianLedger(ledger_path)
    def heat():
        return heat_provider() if heat_provider else {}
    def required_heat():
        try:
            h = heat()
        except Exception as e:
            raise HeatUnavailable(
                f"heat source failure: provider raised "
                f"{type(e).__name__}: {e}; measurement refused") from e
        problem = heat_problem(h)
        if problem:
            raise HeatUnavailable(
                f"heat source failure: {problem}; measurement refused")
        return snapshot_heat(h)
    def finish_heat():
        # A sensor dying on the error path must not mask the task
        # error or eat the terminal record.
        try:
            return clean_heat(heat())
        except Exception:
            return {}
    h0 = required_heat() if require_heat else heat()
    ledger.start(task, actor=actor, scope="read-only", heat=clean_heat(h0))
    t0 = time.monotonic()
    try:
        result = fn()
    except HeatStop as e:
        ledger.finish(None, heat=finish_heat(), stopped=str(e),
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise
    except Exception as e:
        ledger.finish(None, heat=finish_heat(), error=f"{type(e).__name__}: {e}",
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise
    if require_heat:
        try:
            h1 = required_heat()
        except HeatUnavailable as e:
            # Source died mid-task: terminal record names it, the
            # result is never recorded ok on a blind sensor.
            ledger.finish(result, heat={}, stopped=str(e),
                          duration_ms=round((time.monotonic()-t0)*1000))
            raise
    else:
        try:
            h1 = snapshot_heat(heat())
        except Exception:
            h1 = {}
    if isinstance(h1, dict) and (
            h1.get("cpu_c") is not None and _plausible(h1["cpu_c"]) and h1["cpu_c"] >= 90 or
            h1.get("gpu_c") is not None and _plausible(h1["gpu_c"]) and h1["gpu_c"] >= 83):
        ledger.finish(result, heat=clean_heat(h1), stopped="heat threshold crossed during task",
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise HeatStop("heat threshold crossed during task")
    ledger.finish(result, heat=clean_heat(h1),
                  duration_ms=round((time.monotonic()-t0)*1000))
    return result
