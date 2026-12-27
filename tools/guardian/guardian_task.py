"""Branch B integration: wrap one real read-only task in the guardian ledger.

Heat comes from a caller-supplied provider callable returning
{"cpu_c": float|None, "gpu_c": float|None, "source": str}. With
require_heat=True (measurement tasks) a missing CPU reading refuses the
start instead of recording None — the 2026-12-25 gate defect.
No PC entry/execution here: the wrapped callable is the caller's."""
import time
from guardian_ledger import GuardianLedger, HeatStop

class HeatUnavailable(Exception): pass

def run_guarded(ledger_path, task, actor, fn, heat_provider=None, require_heat=False):
    ledger = GuardianLedger(ledger_path)
    def heat():
        return heat_provider() if heat_provider else {}
    h0 = heat()
    if require_heat and h0.get("cpu_c") is None:
        raise HeatUnavailable("no CPU heat reading: measurement refused")
    ledger.start(task, actor=actor, scope="read-only", heat=h0)
    t0 = time.monotonic()
    try:
        result = fn()
    except HeatStop as e:
        ledger.finish(None, heat=heat(), stopped=str(e),
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise
    except Exception as e:
        ledger.finish(None, heat=heat(), error=f"{type(e).__name__}: {e}",
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise
    h1 = heat()
    if h1.get("cpu_c") is not None and h1["cpu_c"] >= 90 or \
       h1.get("gpu_c") is not None and h1["gpu_c"] >= 83:
        ledger.finish(result, heat=h1, stopped="heat threshold crossed during task",
                      duration_ms=round((time.monotonic()-t0)*1000))
        raise HeatStop("heat threshold crossed during task")
    ledger.finish(result, heat=h1,
                  duration_ms=round((time.monotonic()-t0)*1000))
    return result
