"""Island run — BIMO integration piece (Branch B, local only).

One audited path joining the parts built so far: a cooperative
read-only task runs under the guardian monitor (ledger + heat/time/
scope stops) while the island feed shows its lifecycle. The task
context exposes step/eye/heartbeat to the island and checkpoint to
the guardian; a confirmation press still executes nothing here.

Honest states: a start refused for missing heat leaves the island
idle (nothing ran); a heat/scope/time stop shows stopped; any other
error shows failed; only a clean return shows done. No PC entry.
"""
from guardian_ledger import GuardianLedger, HeatStop
from guardian_monitor import GuardianStop, run_monitored
from guardian_task import HeatUnavailable
from island_feed import IslandFeed


class IslandContext:
    """Task-facing context: guardian checkpoint + island projection."""

    def __init__(self, ctx, feed):
        self._ctx = ctx
        self._feed = feed

    def checkpoint(self):
        self._feed.heartbeat()
        return self._ctx.checkpoint()

    @property
    def stop_requested(self):
        return self._ctx.stop_requested

    def step(self, name):
        shown = self._feed.step(name)
        self._ctx.checkpoint()
        return shown

    def eye_events(self, events):
        shown = self._feed.eye_events(events)
        self._ctx.checkpoint()
        return shown

    def propose_confirmation(self, cid, action, consequence, ttl_s=60.0):
        shown = self._feed.propose_confirmation(
            cid, action, consequence, ttl_s=ttl_s)
        self._feed.waiting()
        return shown

    def press(self, cid, choice):
        return self._feed.press(cid, choice)


def run_island_task(ledger_path, task, actor, fn, feed=None,
                    heat_provider=None, require_heat=False,
                    poll_s=1.0, max_duration_s=None, scope_check=None):
    """Run fn(ctx) guarded and projected. Returns (result, feed).

    Raises whatever the guardian/task raised, after projecting the
    honest terminal state onto the island.
    """
    feed = feed if feed is not None else IslandFeed()
    kwargs = {}
    if max_duration_s is not None:
        kwargs["max_duration_s"] = max_duration_s
    started = False

    def wrapped(ctx):
        nonlocal started
        started = True
        feed.task_started(task)
        return fn(IslandContext(ctx, feed))

    try:
        result = run_monitored(
            ledger_path, task, actor, wrapped,
            heat_provider=heat_provider, require_heat=require_heat,
            poll_s=poll_s, scope_check=scope_check, **kwargs)
    except HeatUnavailable:
        # Refused before anything ran: island stays as it was.
        raise
    except (GuardianStop, HeatStop):
        if started:
            feed.task_finished("stopped")
        raise
    except Exception:
        if started:
            feed.task_finished("error")
        raise
    feed.task_finished("ok")
    return result, feed


def ledger_ok(ledger_path):
    """Verify the audit chain the run wrote; (bool, message)."""
    return GuardianLedger.verify(ledger_path)
