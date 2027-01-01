"""Island feed — BIMO integration piece (Branch B, local only).

Connects the existing parts to the island state projection:
guardian task lifecycle and Eye change events become sequenced island
events through one feed, so sequence numbers have a single owner.
Eye window titles are hidden by default (predecessors rule,
2026-12-27): only the program name reaches the island step line.
Read-only: the feed executes nothing and writes nothing; a
confirmation press still only returns a decision record for the
guardian. No PC entry, no UI.
"""
import math

from island_state import IslandState


def _bounded_seconds(value, ceiling, name):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or not 0 < value <= ceiling):
        raise ValueError(f"{name} must be finite seconds in (0, {ceiling}]")
    return float(value)


def _display(text, limit=80):
    """Untrusted display text: one short printable line, or None."""
    if not isinstance(text, str):
        return None
    cleaned = "".join(ch for ch in text if ch.isprintable()).strip()
    return cleaned[:limit] or None


class IslandFeed:
    def __init__(self, stale_after_s=30.0, clock=None):
        kwargs = {"stale_after_s": _bounded_seconds(stale_after_s, 3600.0,
                                                    "stale_after_s")}
        if clock is not None:
            kwargs["clock"] = clock
        self.island = IslandState(**kwargs)
        self._seq = 0

    def _emit(self, kind, **fields):
        self._seq += 1
        return self.island.apply({"seq": self._seq, "kind": kind, **fields})

    # -- guardian lifecycle ------------------------------------------
    def task_started(self, task):
        task = _display(task)
        if not task:
            return False  # nameless start would fake "running"
        return self._emit("start", task=task)

    def step(self, name):
        # A step only means something inside a running task: before a
        # start it would fake "running" with no task, after done/failed
        # it would repaint a finished island, and while a confirmation
        # is shown it must not move the line under the user's press.
        if self.island.state != "running":
            return False
        name = _display(name)
        if not name:
            return False
        return self._emit("step", step=name)

    def heartbeat(self):
        if self.island.state not in ("running", "waiting_confirmation",
                                     "stopping", "unknown"):
            return False  # no live task: a beat would fake liveness
        return self._emit("heartbeat")

    def waiting(self):
        # Waiting with nothing shown would strand the island in
        # waiting_confirmation with no press possible.
        if not self.island.view()["confirmation"]:
            return False
        return self._emit("waiting")

    def unknown(self, task=None):
        # Replay found a generation with no terminal record: the task
        # may have died with its supervisor, so "running" would be a
        # claim the ledger cannot prove. Show unknown, name the task,
        # and drop any confirmation that belonged to the lost run.
        self._seq += 1
        self.island.state = "unknown"
        if task is not None:
            self.island.task = _display(task)
        self.island.step = None
        self.island._confirmation = None
        return True

    def stopping(self):
        if self.island.state not in ("running", "waiting_confirmation"):
            return False
        return self._emit("stopping")

    def task_finished(self, status):
        # A finish with no live task would fake done/failed/stopped.
        if self.island.state not in ("running", "waiting_confirmation",
                                     "stopping", "unknown"):
            return False
        kind = {"ok": "done", "stopped": "stopped",
                "error": "failed"}.get(status, "failed")
        return self._emit(kind)

    # -- Eye events ----------------------------------------------------
    def eye_events(self, events):
        """Project Eye change events as island steps, titles hidden."""
        shown = 0
        if not isinstance(events, (list, tuple)):
            return 0  # malformed batch changes nothing, never crashes
        for ev in events[:100]:
            if not isinstance(ev, dict):
                continue
            program = ev.get("to") or ev.get("program")
            if not program or not isinstance(program, str):
                continue
            # Program name is untrusted display text: one short line,
            # no control characters smuggled into the island step line.
            program = _display(program, limit=40)
            if not program:
                continue
            if self.step(f"eye:{program}"):
                shown += 1
        return shown

    # -- confirmation passthrough --------------------------------------
    def propose_confirmation(self, cid, action, consequence, ttl_s=60.0):
        # A confirmation belongs to a running task: proposing one while
        # idle/done would let a press approve an action no task asked for.
        if self.island.state != "running":
            raise ValueError("confirmation needs a running task")
        # Confirmation text is untrusted display text: a forged line
        # could spoof the safe label under the user's press.
        action = _display(action, limit=120)
        consequence = _display(consequence, limit=200)
        if not action or not consequence:
            raise ValueError("confirmation needs action and consequence")
        ttl_s = _bounded_seconds(ttl_s, 300.0, "ttl_s")
        return self.island.propose_confirmation(cid, action, consequence,
                                                ttl_s=ttl_s)

    def press(self, cid, choice):
        return self.island.press(cid, choice)

    def view(self):
        return self.island.view()
