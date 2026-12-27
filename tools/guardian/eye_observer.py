"""Eye slice — read-only event observer core (Branch B, local only).

Records structured program/window-focus events from caller-supplied
snapshots, diffs consecutive snapshots, and emits only changes.
Every observation session is written through the guardian audit ledger
(start/finish). Out-of-scope or write actions are refused.

Honest limit: the snapshot source is caller-supplied. There is no live
Windows capture here; that arrives only in a PC session. This core only
proves the diff/event/ledger contract.
"""
from guardian_ledger import GuardianLedger, ScopeError

ALLOWED_FIELDS = {"program", "window_title", "focused"}
FORBIDDEN_ACTIONS = {"click", "type", "close", "kill", "write", "delete", "launch"}


class EyeError(Exception):
    pass


def _validate_snapshot(snap):
    if not isinstance(snap, dict):
        raise EyeError("snapshot must be a dict")
    extra = set(snap) - ALLOWED_FIELDS
    if extra:
        raise EyeError(f"out-of-scope snapshot fields refused: {sorted(extra)}")
    if "program" not in snap:
        raise EyeError("snapshot missing 'program'")
    return {k: snap.get(k) for k in ALLOWED_FIELDS}


def diff_snapshots(prev, cur):
    """Return list of change events between two validated snapshots."""
    if prev is None:
        return [{"event": "focus", "program": cur["program"],
                 "window_title": cur["window_title"]}]
    events = []
    if prev["program"] != cur["program"]:
        events.append({"event": "program_change",
                       "from": prev["program"], "to": cur["program"],
                       "window_title": cur["window_title"]})
    elif prev["window_title"] != cur["window_title"]:
        events.append({"event": "window_change", "program": cur["program"],
                       "from": prev["window_title"], "to": cur["window_title"]})
    if prev["focused"] != cur["focused"]:
        events.append({"event": "focus_change", "program": cur["program"],
                       "focused": cur["focused"]})
    return events


class EyeObserver:
    def __init__(self, ledger_path):
        self.ledger = GuardianLedger(ledger_path)
        self._prev = None

    def act(self, action, *args, **kwargs):
        raise ScopeError(f"action {action!r} refused: Eye is read-only")

    def observe(self, snapshot_source, actor="eye"):
        """snapshot_source: callable returning one snapshot dict.
        Returns emitted change events (empty when nothing changed).
        Source failure is recorded in the ledger and re-raised."""
        self.ledger.start(task="eye-observe", actor=actor, scope="read-only")
        try:
            cur = _validate_snapshot(snapshot_source())
        except Exception as e:
            self.ledger.finish(result=None, error=f"snapshot-source: {e}")
            raise
        events = diff_snapshots(self._prev, cur)
        self._prev = cur
        self.ledger.finish(result={"events": events})
        return events
