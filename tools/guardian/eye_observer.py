"""Eye slice — read-only event observer core (Branch B, local only).

Records structured program/window-focus events from caller-supplied
snapshots, diffs consecutive snapshots, and emits only changes.
Every observation session is written through the guardian audit ledger
(start/finish). Out-of-scope or write actions are refused.

Snapshot values are plain bounded single-line strings (focused a
plain bool): nested data smuggled inside an allowed field, lying
subclasses and control characters are refused, and refused field
names are never echoed into the error or the ledger. A source
failure — including BaseException — is recorded and re-raised, and
the previous snapshot advances only after the ledger finish lands,
so a failed finish never loses a change.

Honest limit: the snapshot source is caller-supplied. There is no live
Windows capture here; that arrives only in a PC session. This core only
proves the diff/event/ledger contract.
"""
from guardian_ledger import GuardianLedger, ScopeError

ALLOWED_FIELDS = {"program", "window_title", "focused"}
FORBIDDEN_ACTIONS = {"click", "type", "close", "kill", "write", "delete", "launch"}
_MAX = {"program": 256, "window_title": 1024}


class EyeError(Exception):
    pass


def _plain_text(value, field, required):
    if value is None and not required:
        return None
    if type(value) is not str or not value.strip() \
            or len(value) > _MAX[field] \
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise EyeError(f"snapshot {field} refused: not plain bounded text")
    return value


def _validate_snapshot(snap):
    if type(snap) is not dict:
        raise EyeError("snapshot must be a plain dict")
    if set(snap) - ALLOWED_FIELDS:
        # Never echo refused field names: a name itself may be secret,
        # and mixed-type keys must not crash the refusal.
        raise EyeError("out-of-scope snapshot fields refused")
    if "program" not in snap:
        raise EyeError("snapshot missing 'program'")
    focused = snap.get("focused")
    if focused is not None and type(focused) is not bool:
        raise EyeError("snapshot focused refused: not a plain bool")
    return {"program": _plain_text(snap.get("program"), "program", True),
            "window_title": _plain_text(snap.get("window_title"),
                                        "window_title", False),
            "focused": focused}


def diff_snapshots(prev, cur):
    """Return list of change events between two snapshots (validated)."""
    cur = _validate_snapshot(cur)
    if prev is None:
        return [{"event": "focus", "program": cur["program"],
                 "window_title": cur["window_title"]}]
    prev = _validate_snapshot(prev)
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
        # No repr of the refused action: it may lie, raise or be huge.
        raise ScopeError("action refused: Eye is read-only")

    def observe(self, snapshot_source, actor="eye"):
        """snapshot_source: callable returning one snapshot dict.
        Returns emitted change events (empty when nothing changed).
        Source failure is recorded in the ledger and re-raised."""
        if type(actor) is not str or not actor.strip() or len(actor) > 128 \
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in actor):
            raise EyeError("actor refused: not plain bounded text")
        self.ledger.start(task="eye-observe", actor=actor, scope="read-only")
        try:
            cur = _validate_snapshot(snapshot_source())
            events = diff_snapshots(self._prev, cur)
        except BaseException as e:
            # Terminal record even for KeyboardInterrupt/SystemExit:
            # a dangling start would block every later observation.
            try:
                detail = f"snapshot-source: {type(e).__name__}: {e}"[:256]
            except Exception:
                detail = f"snapshot-source: {type(e).__name__}"
            self.ledger.finish(result=None, error=detail)
            raise
        self.ledger.finish(result={"events": events})
        # Advance only once the record landed: if finish failed, the
        # change is still unrecorded and a retry must re-emit it.
        self._prev = cur
        return events
