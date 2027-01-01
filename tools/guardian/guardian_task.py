"""Branch B integration: wrap one real read-only task in the guardian ledger.

Heat comes from a caller-supplied provider callable returning
{"cpu_c": float|None, "gpu_c": float|None, "source": str}. With
require_heat=True (measurement tasks) a missing, blank, or
implausible CPU *or GPU* reading refuses the start instead of
recording None — on Yassin's ASUS (2027-01-01) the GPU fields were
blank at idle while CPU read 87C live; blank is Fault/Unknown, never
good. A provider that raises or returns a non-dict is a named heat
source failure, refused before the fn runs (zero effect). Without
require_heat, absent/None readings stay partial-allowed, but a
present-but-garbage reading or a dying provider is still a dead
source, never silently ok (same contract as guardian_monitor).

Hole-hunt invariants (test_guardian_task_holes): malformed params
refuse before the provider or fn is touched; one heat snapshot is
checked and recorded (a mutating dict get cannot be checked cool and
recorded blank/hot); every started task lands exactly one terminal
record — including KeyboardInterrupt/SystemExit, unrecordable
results, and hostile __str__/__repr__/surrogate text, none of which
may mask the real outcome or bloat the ledger; if the ledger is
deleted/truncated/swapped mid-task the caller gets a named
ScopeError, never an ok on a broken chain and never an orphan end
record; racing threads on one ledger are serialised around the
ledger appends so the chain cannot fork in-process.

Known limits: a hanging provider/fn has no timeout here (the
monitor bounds cooperative tasks); cross-process append races and
hardlink aliases of the ledger path are outside the in-process
per-path lock; a real interrupt inside ledger.finish itself can
still lose the terminal record.
No PC entry/execution here: the wrapped callable is the caller's."""
import json
import math
import os
import threading
import time

from guardian_ledger import GuardianLedger, HeatStop, ScopeError

MAX_IDENTITY_CHARS = 256
MAX_ERROR_CHARS = 512
MAX_RESULT_DEPTH = 32
MAX_RESULT_NODES = 10_000
MAX_RESULT_STRING_CHARS = 16_384
MAX_RESULT_TOTAL_CHARS = 262_144


class HeatUnavailable(Exception):
    pass


class ResultUnrecordable(Exception):
    """fn returned a value the ledger cannot record as plain data.

    The terminal record lands as status=error with result=None and
    this is raised instead of returning a result the ledger never
    proved."""


def _safe_text(value, cap=MAX_ERROR_CHARS):
    """Bounded, encodable text from a hostile object: __str__ may
    raise, return megabytes, or carry lone surrogates that would
    crash the ledger write and mask the real error."""
    try:
        text = str(value)
    except Exception:
        return "<unprintable>"
    text = text.encode("utf-8", "replace").decode("utf-8")
    if len(text) > cap:
        text = text[:cap] + "...[truncated]"
    return text


def _safe_repr(value, cap=128):
    try:
        text = repr(value)
    except Exception:
        return f"<{type(value).__name__} with unprintable repr>"
    return _safe_text(text, cap)


def _error_text(exc):
    return f"{type(exc).__name__}: {_safe_text(exc)}"


def _plausible(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        f = float(v)  # plain float; huge ints / lying subclasses refuse
    except (OverflowError, ValueError, TypeError):
        return False
    return math.isfinite(f) and 10 <= f <= 150


def snapshot_heat(heat):
    """One plain-dict snapshot, each key read exactly once.

    A mutating dict must not be checked cool and recorded hot, and a
    float subclass must not lie at a threshold comparison: plausible
    readings are stored as plain floats, the source as a plain
    bounded encodable string (a str subclass may lie about len, and
    surrogates would crash the ledger write). Raises on a hostile
    .get; callers name that as a heat source failure."""
    if not isinstance(heat, dict):
        return heat
    out = {}
    for key in ("cpu_c", "gpu_c"):
        v = heat.get(key)
        out[key] = float(v) if _plausible(v) else v
    source = heat.get("source")
    if isinstance(source, str):
        source = str(source)
        if len(source) <= 128:
            try:
                source.encode("utf-8")
            except UnicodeEncodeError:
                pass  # unencodable source is dropped, never recorded
            else:
                out["source"] = source
    return out


def heat_problem(heat):
    """Name the first missing/blank/implausible reading, or None."""
    if not isinstance(heat, dict):
        return f"heat provider returned {_safe_repr(heat)}, " \
               f"not a reading dict"
    try:
        heat = snapshot_heat(heat)
    except Exception as e:
        return f"heat reading unreadable: {_error_text(e)}"
    for key, label in (("cpu_c", "CPU"), ("gpu_c", "GPU")):
        v = heat.get(key)
        if v is None or (isinstance(v, str) and not v.strip()):
            return f"{label} heat reading blank/missing"
        if not _plausible(v):
            return f"{label} heat reading {_safe_repr(v)} implausible"
    return None


def _present_problem(heat):
    """Without require_heat: absent/None is partial-allowed, but a
    present-but-garbage reading (or a non-dict) is a dead source."""
    if not isinstance(heat, dict):
        return f"heat provider returned {_safe_repr(heat)}, " \
               f"not a reading dict"
    for key, label in (("cpu_c", "CPU"), ("gpu_c", "GPU")):
        v = heat.get(key)
        if v is not None and not _plausible(v):
            return f"{label} heat reading {_safe_repr(v)} implausible"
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


def _plain_result(result):
    """Plain-data copy of fn's result, bounded, or ResultUnrecordable.

    Exact dict/list containers; scalar subclasses are converted to
    plain values. Sets/tuples/bytes/objects/nan/huge-or-deep values
    refuse here so the terminal error record can still land, instead
    of crashing inside ledger.finish with no terminal record."""
    nodes = [0]
    chars = [0]

    def convert(value, depth):
        nodes[0] += 1
        if nodes[0] > MAX_RESULT_NODES or depth > MAX_RESULT_DEPTH:
            raise ResultUnrecordable(
                "result refused: exceeds plain-data node/depth caps "
                f"({MAX_RESULT_NODES} nodes, depth {MAX_RESULT_DEPTH})")
        if value is None or type(value) is bool:
            return value
        if isinstance(value, int):
            try:
                plain = int(value)
            except Exception:
                raise ResultUnrecordable(
                    "result refused: int value unreadable") from None
            if abs(plain) >= 10 ** 19:
                raise ResultUnrecordable(
                    "result refused: int magnitude beyond ledger bound")
            return plain
        if isinstance(value, float):
            try:
                plain = float(value)
            except Exception:
                raise ResultUnrecordable(
                    "result refused: float value unreadable") from None
            if not math.isfinite(plain):
                raise ResultUnrecordable(
                    "result refused: non-finite float is not plain data")
            return plain
        if isinstance(value, str):
            plain = str(value)
            chars[0] += len(plain)
            if len(plain) > MAX_RESULT_STRING_CHARS \
                    or chars[0] > MAX_RESULT_TOTAL_CHARS:
                raise ResultUnrecordable(
                    "result refused: string size beyond ledger bound")
            try:
                plain.encode("utf-8")
            except UnicodeEncodeError:
                raise ResultUnrecordable(
                    "result refused: string is not utf-8 encodable") \
                    from None
            return plain
        if type(value) is list:
            return [convert(item, depth + 1) for item in value]
        if type(value) is dict:
            out = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ResultUnrecordable(
                        "result refused: dict keys must be strings")
                plain_key = convert(key, depth + 1)
                if len(plain_key) > MAX_IDENTITY_CHARS:
                    raise ResultUnrecordable(
                        "result refused: dict key beyond ledger bound")
                out[plain_key] = convert(item, depth + 1)
            return out
        raise ResultUnrecordable(
            f"result refused: {type(value).__name__} is not plain data")

    return convert(result, 0)


# One RLock per ledger path (realpath), held only around ledger
# construction/start/finish appends — never while fn runs, so nested
# run_guarded on the same ledger and fn-spawned threads still work,
# while racing threads cannot fork the hash chain in-process.
_LOCKS_GUARD = threading.Lock()
_LOCKS = {}


def _path_lock(path):
    key = os.path.realpath(path)
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = _LOCKS[key] = threading.RLock()
        return lock


def _open_task_provable(path, task_id):
    """The ledger on disk verifies and still holds our open start.

    Catches deletion/truncation/swap/tamper between start and finish:
    appending an end onto a broken or foreign chain would launder it
    and return ok on a ledger that does not verify."""
    ok, _msg = GuardianLedger.verify(path)
    if not ok or task_id is None:
        return False
    open_ids = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("event") == "start":
                    open_ids.add(rec.get("task_id"))
                elif rec.get("event") == "end":
                    open_ids.discard(rec.get("task_id"))
    except (OSError, ValueError):
        return False
    return task_id in open_ids


def _preflight(ledger_path, task, actor, fn, heat_provider, require_heat):
    """Malformed params refuse before the provider or fn is touched
    and before any ledger record exists."""
    if isinstance(ledger_path, os.PathLike):
        ledger_path = os.fspath(ledger_path)
    if not isinstance(ledger_path, str) or not ledger_path \
            or "\x00" in ledger_path:
        raise ValueError(
            f"ledger_path {_safe_repr(ledger_path)} refused: "
            f"must be a non-empty path string")
    plain = {}
    for name, value in (("task", task), ("actor", actor)):
        if not isinstance(value, str):
            raise ValueError(f"{name} {_safe_repr(value)} refused: "
                             f"blank identity")
        value = str(value)
        if not value.strip() or len(value) > MAX_IDENTITY_CHARS:
            raise ValueError(f"{name} refused: blank or over "
                             f"{MAX_IDENTITY_CHARS} chars")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(f"{name} refused: not utf-8 encodable") \
                from None
        plain[name] = value
    if not callable(fn):
        raise ValueError(f"fn {_safe_repr(fn)} refused: not callable")
    if heat_provider is not None and not callable(heat_provider):
        raise ValueError(f"heat_provider {_safe_repr(heat_provider)} "
                         f"refused: not callable")
    if type(require_heat) is not bool:
        raise ValueError(f"require_heat {_safe_repr(require_heat)} "
                         f"refused: must be True or False")
    return ledger_path, plain["task"], plain["actor"]


def run_guarded(ledger_path, task, actor, fn, heat_provider=None,
                require_heat=False):
    ledger_path, task, actor = _preflight(
        ledger_path, task, actor, fn, heat_provider, require_heat)
    lock = _path_lock(ledger_path)
    with lock:
        ledger = GuardianLedger(ledger_path)

    def read_heat():
        """One provider call, one snapshot. The snapshot returned is
        the exact object checked and later recorded."""
        if heat_provider is None:
            return {}
        try:
            raw = heat_provider()
        except Exception as e:
            raise HeatUnavailable(
                f"heat source failure: provider raised "
                f"{_error_text(e)}; measurement refused") from e
        try:
            return snapshot_heat(raw)
        except Exception as e:
            raise HeatUnavailable(
                f"heat source failure: heat reading unreadable: "
                f"{_error_text(e)}; measurement refused") from e

    def checked_heat():
        heat = read_heat()
        problem = heat_problem(heat) if require_heat \
            else _present_problem(heat)
        if problem:
            raise HeatUnavailable(
                f"heat source failure: {problem}; measurement refused")
        return heat

    def finish_heat():
        # A sensor dying on the error path must not mask the task
        # error or eat the terminal record. An interrupt from the
        # provider is remembered and re-raised after the terminal
        # record lands, never swallowed.
        try:
            return clean_heat(read_heat()), None
        except HeatUnavailable:
            return {}, None
        except BaseException as e:  # interrupt during the read
            return {}, e

    def duration_ms(t0):
        try:
            ms = round((time.monotonic() - t0) * 1000)
        except Exception:
            return None
        if isinstance(ms, bool) or not isinstance(ms, (int, float)) \
                or not math.isfinite(ms) or ms < 0:
            return None
        return ms

    def finish(t0, result, heat, error=None, stopped=None, cause=None):
        """Land the terminal record or raise a named ScopeError —
        never append an orphan end, never claim recorded when not."""
        with lock:
            if not _open_task_provable(ledger_path, ledger.task_id):
                raise ScopeError(
                    "ledger no longer proves the open start "
                    "(deleted, truncated, swapped, or tampered "
                    "mid-task); terminal record refused, outcome "
                    "not recorded as proven") from cause
            try:
                return ledger.finish(result, heat=heat, error=error,
                                     stopped=stopped,
                                     duration_ms=duration_ms(t0))
            except Exception as e:
                raise ScopeError(
                    f"terminal record failed: {_error_text(e)}") \
                    from (cause or e)

    h0 = checked_heat()
    with lock:
        ledger.start(task, actor=actor, scope="read-only",
                     heat=clean_heat(h0))
        if not _open_task_provable(ledger_path, ledger.task_id):
            raise ScopeError(
                "ledger start not provably recorded on the verified "
                "chain (ledger deleted/swapped before start); "
                "task refused with zero effect")
    t0 = time.monotonic()
    try:
        result = fn()
    except HeatStop as e:
        heat, interrupt = finish_heat()
        finish(t0, None, heat,
               stopped=_safe_text(e).strip() or "heat stop", cause=e)
        if interrupt is not None:
            raise interrupt from e
        raise
    except BaseException as e:
        heat, interrupt = finish_heat()
        if isinstance(e, Exception):
            finish(t0, None, heat, error=_error_text(e), cause=e)
        else:  # KeyboardInterrupt / SystemExit: stopped, not silent
            finish(t0, None, heat,
                   stopped=f"interrupted: {_error_text(e)}", cause=e)
        if interrupt is not None:
            raise interrupt from e
        raise
    try:
        recorded = _plain_result(result)
    except ResultUnrecordable as e:
        heat, interrupt = finish_heat()
        finish(t0, None, heat, error=_error_text(e), cause=e)
        if interrupt is not None:
            raise interrupt from e
        raise
    try:
        h1 = checked_heat()
    except HeatUnavailable as e:
        # Source died or turned garbage mid-task: terminal record
        # names it, the result is never recorded ok on a blind
        # or garbage sensor.
        finish(t0, recorded, {}, stopped=_safe_text(e), cause=e)
        raise
    except BaseException as e:  # interrupt during the post-task read
        finish(t0, recorded, {},
               stopped=f"interrupted: {_error_text(e)}", cause=e)
        raise
    if (h1.get("cpu_c") is not None and h1["cpu_c"] >= 90) or \
            (h1.get("gpu_c") is not None and h1["gpu_c"] >= 83):
        finish(t0, recorded, clean_heat(h1),
               stopped="heat threshold crossed during task")
        raise HeatStop("heat threshold crossed during task")
    finish(t0, recorded, clean_heat(h1))
    return result
