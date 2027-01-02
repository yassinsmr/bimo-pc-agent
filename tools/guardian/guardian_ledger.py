"""Branch B guardian/audit ledger — smallest slice. Append-only JSONL hash chain.
Records one read-only task: identity, scope, start/end, heat, stop/error, result.
No PC entry, no execution: this only writes its own ledger file.

Replay contract: the hash chain proves linkage only. verify() also
proves every record could have come from this module -- exact field
sets, plain bounded values, read-only scope, named identity, a
12-hex task_id used once, end only for an open start, status
consistent with error/stopped, heat plausible and under threshold on
start / never ok over threshold on end, timestamps parseable UTC
and never running backwards, duration consistent with the
timestamps, every line newline-terminated (a torn final write never
verifies as a record). An unclosed start is allowed (a crash leaves
one); it is not proof of completion. A clean rollback to an earlier
valid prefix (or an empty file) is indistinguishable from a shorter
history without an external head pin -- callers that must catch
mid-task deletion check their task_id is still present, as
guardian_task does.

Live inputs are plain types only: a lying subclass (scope, identity,
heat dict, duration, result container) must not be checked as one
value and recorded as another. Appends hold an OS file lock across
verify+write so concurrent instances/processes cannot fork the
chain; the lock is released by the OS if a writer dies."""
import copy, hashlib, json, math, os, re, sys, threading, uuid
from datetime import datetime, timezone

CPU_STOP, GPU_STOP = 90, 83  # Yassin-approved thresholds 2026-12-25

MAX_IDENTITY_CHARS = 256
MAX_REASON_CHARS = 4096
MAX_RESULT_DEPTH = 32
MAX_RESULT_NODES = 10_000
MAX_RESULT_STRING_CHARS = 16_384
MAX_RESULT_TOTAL_CHARS = 262_144
MAX_LINE_BYTES = 2 * 1024 * 1024
_TASK_ID_RE = re.compile(r"[0-9a-f]{12}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_START_KEYS = {"event", "task_id", "task", "actor", "scope", "at",
               "heat", "prev", "hash"}
_END_KEYS = {"event", "task_id", "at", "status", "result", "heat",
             "error", "stopped", "duration_ms", "prev", "hash"}

class ScopeError(Exception): pass
class HeatStop(Exception): pass

def _now_dt(): return datetime.now(timezone.utc)
def _now(): return _now_dt().isoformat()

def _encodable(text):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

def _plain_text(v, cap, newline=False):
    """Exact str, bounded, encodable, no control spoofing."""
    if type(v) is not str or len(v) > cap or not _encodable(v):
        return False
    for ch in v:
        o = ord(ch)
        if o == 127 or (o < 32 and not (newline and ch in "\n\t")):
            return False
    return True

def _identity(name, v):
    if not _plain_text(v, MAX_IDENTITY_CHARS) or not v.strip():
        raise ScopeError(f"{name} refused: not plain bounded identity")
    return v

def _reason(v):
    """Error/stopped text: plain str in, bounded encodable text out.

    Sanitised instead of refused so a hostile exception message can
    never eat the terminal record."""
    if type(v) is not str or not v.strip():
        raise ScopeError("reason refused: blank or not plain text")
    text = v.encode("utf-8", "replace").decode("utf-8")
    text = "".join(ch if ch in "\n\t" or 32 <= ord(ch) != 127
                   else "?" for ch in text)
    if len(text) > MAX_REASON_CHARS:
        text = text[:MAX_REASON_CHARS - 16] + "...[truncated]"
    return text

def _heat_ok(heat, replay=False):
    """Plain dict, only cpu_c/gpu_c/source, readings finite plausible.

    Live: None means no reading; an invalid source is dropped, never
    recorded. Replay: heat must be present and exactly shaped, so a
    forged record cannot smuggle extra heat keys past verify."""
    if heat is None and not replay: return {}
    if type(heat) is not dict:
        raise ScopeError("heat refused: not a plain dict")
    if not set(heat) <= {"cpu_c", "gpu_c", "source"}:
        raise ScopeError("heat refused: unknown keys")
    out = {}
    for k in ("cpu_c", "gpu_c"):
        v = heat.get(k)
        if v is None: continue
        if type(v) not in (int, float) or not -40 <= v <= 200 \
                or not math.isfinite(v):
            raise ScopeError(f"heat {k} refused: not a plausible reading")
        out[k] = float(v)
    if "source" in heat:
        src = heat["source"]
        if _plain_text(src, 128) and src.strip():
            out["source"] = src
        elif replay:
            raise ScopeError("heat source refused: not plain bounded text")
    return out

def _over_heat(heat):
    cpu, gpu = heat.get("cpu_c"), heat.get("gpu_c")
    if cpu is not None and cpu >= CPU_STOP: return f"CPU {cpu}C >= {CPU_STOP}C"
    if gpu is not None and gpu >= GPU_STOP: return f"GPU {gpu}C >= {GPU_STOP}C"
    return None

def _plain_value(v, depth=0, budget=None):
    """Plain bounded JSON copy or ScopeError. Exact container/scalar
    types only, so nothing checked differs from what is recorded."""
    if budget is None: budget = [0, 0]  # nodes, total string chars
    budget[0] += 1
    if budget[0] > MAX_RESULT_NODES or depth > MAX_RESULT_DEPTH:
        raise ScopeError("result refused: exceeds plain-data caps")
    if v is None or type(v) is bool: return v
    if type(v) is int:
        if abs(v) >= 10 ** 19:
            raise ScopeError("result refused: int beyond ledger bound")
        return v
    if type(v) is float:
        if not math.isfinite(v):
            raise ScopeError("result refused: non-finite float")
        return v
    if type(v) is str:
        budget[1] += len(v)
        if len(v) > MAX_RESULT_STRING_CHARS \
                or budget[1] > MAX_RESULT_TOTAL_CHARS \
                or not _encodable(v):
            raise ScopeError("result refused: string beyond ledger bound")
        return v
    if type(v) is list:
        return [_plain_value(x, depth + 1, budget) for x in v]
    if type(v) is dict:
        out = {}
        for k, x in v.items():
            if type(k) is not str or len(k) > MAX_IDENTITY_CHARS \
                    or not _encodable(k):
                raise ScopeError("result refused: key not plain bounded text")
            out[k] = _plain_value(x, depth + 1, budget)
        return out
    raise ScopeError(
        f"result refused: {type(v).__name__} is not plain data")

def _parse_at(v):
    """Aware UTC datetime from a live-format timestamp, or None."""
    if type(v) is not str or len(v) > 64 or not v.endswith("+00:00"):
        return None
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None \
            or dt.utcoffset().total_seconds() != 0:
        return None
    return dt

def _strict_loads(line):
    def no_dup(pairs):
        d = {}
        for k, v in pairs:
            if k in d: raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    def no_const(c): raise ValueError(f"non-JSON constant {c}")
    return json.loads(line, object_pairs_hook=no_dup,
                      parse_constant=no_const)

def _lock(f):
    if sys.platform == "win32":
        try:
            import msvcrt
        except ImportError:
            return  # simulated win32 off Windows: no OS lock
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

def _unlock(f):
    try:
        if sys.platform == "win32":
            try:
                import msvcrt
            except ImportError:
                return
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass

class GuardianLedger:
    def __init__(self, path):
        self.path = path
        self.task_id = None
        self._start_at = None
        self._mutex = threading.RLock()
        if os.path.exists(path) and os.path.getsize(path) > 0:
            ok, msg, last, _at, _hashes = self._scan(path)
            if not ok:
                raise ScopeError(
                    f"existing ledger refused, not appended onto: {msg}")
            self._prev = last
        else:
            self._prev = "GENESIS"

    def _append(self, rec):
        # Refuse unrecordable values before touching the file.
        json.dumps(rec, ensure_ascii=False, allow_nan=False).encode()
        with open(self.path, "a+b") as f:
            _lock(f)
            try:
                size = os.fstat(f.fileno()).st_size
                last_at = None
                if size > 0:
                    ok, msg, tail, last_at, hashes = \
                        self._scan(self.path)
                    if not ok:
                        raise ScopeError(f"ledger tail refused: {msg}")
                    if self._prev != "GENESIS" \
                            and self._prev not in hashes:
                        raise ScopeError(
                            "ledger tail refused: known head gone "
                            "(deleted, truncated or swapped)")
                    self._prev = tail
                elif self._prev != "GENESIS":
                    raise ScopeError(
                        "ledger tail refused: ledger deleted or "
                        "truncated to empty")
                rec = copy.deepcopy(rec)
                # A wall clock that stepped backwards must not write
                # a backdated record verify() would reject; clamp to
                # the chain's last timestamp.
                at = _parse_at(rec["at"])
                if last_at is not None and at is not None \
                        and at < last_at:
                    rec["at"] = last_at.isoformat()
                rec["prev"] = self._prev
                body = json.dumps(rec, sort_keys=True,
                                  ensure_ascii=False, allow_nan=False)
                rec["hash"] = hashlib.sha256(
                    (self._prev + body).encode()).hexdigest()
                line = (json.dumps(rec, ensure_ascii=False,
                                   allow_nan=False) + "\n").encode()
                if len(line) > MAX_LINE_BYTES:
                    raise ScopeError("record refused: beyond size bound")
                f.seek(0, os.SEEK_END)
                f.write(line)
                f.flush(); os.fsync(f.fileno())
                if size == 0 and sys.platform != "win32":
                    d = os.open(os.path.dirname(
                        os.path.abspath(self.path)), os.O_RDONLY)
                    try: os.fsync(d)
                    finally: os.close(d)
            finally:
                _unlock(f)
        self._prev = rec["hash"]
        return rec

    def start(self, task, actor, scope="read-only", heat=None):
        with self._mutex:
            if type(scope) is not str or scope != "read-only":
                raise ScopeError(
                    "scope refused: this slice is read-only only")
            if self.task_id is not None:
                raise ScopeError(
                    "start while a task is open refused: finish it first")
            task = _identity("task", task)
            actor = _identity("actor", actor)
            heat = _heat_ok(heat)
            over = _over_heat(heat)
            if over: raise HeatStop(over)
            task_id = uuid.uuid4().hex[:12]
            rec = self._append({"event": "start", "task_id": task_id,
                "task": task, "actor": actor, "scope": scope,
                "at": _now(), "heat": heat})
            self.task_id = task_id
            self._start_at = _parse_at(rec["at"])
            return copy.deepcopy(rec)

    def finish(self, result, heat=None, error=None, stopped=None,
               duration_ms=None):
        with self._mutex:
            if self.task_id is None:
                raise ScopeError("finish without start refused")
            heat = _heat_ok(heat)
            if error is not None and stopped is not None:
                raise ScopeError(
                    "error and stopped together refused: one outcome")
            error = _reason(error) if error is not None else None
            stopped = _reason(stopped) if stopped is not None else None
            if duration_ms is not None:
                if type(duration_ms) not in (int, float) \
                        or not 0 <= duration_ms <= 315_576_000_000 \
                        or not math.isfinite(duration_ms):
                    raise ScopeError("duration_ms refused")
                if self._start_at is not None:
                    elapsed = (_now_dt() - self._start_at) \
                        .total_seconds() * 1000
                    if duration_ms > max(elapsed, 0) + 5000:
                        raise ScopeError(
                            "duration_ms refused: exceeds elapsed time")
            result = _plain_value(result)
            over = _over_heat(heat)
            if over and not stopped and not error:
                stopped = f"heat threshold at finish: {over}"
            status = "stopped" if stopped else \
                ("error" if error else "ok")
            rec = self._append({"event": "end",
                "task_id": self.task_id, "at": _now(),
                "status": status, "result": result, "heat": heat,
                "error": error, "stopped": stopped,
                "duration_ms": duration_ms})
            self.task_id = None
            self._start_at = None
            return copy.deepcopy(rec)

    @staticmethod
    def _scan(path):
        """(ok, message, last_hash, last_at, hashes); never raises."""
        if not os.path.exists(path):
            return False, "missing ledger", "GENESIS", None, set()
        prev, open_ids, seen_ids, last_at = "GENESIS", {}, set(), None
        hashes = set()
        try:
            f = open(path, "rb")
        except OSError as e:
            return False, f"unreadable: {e}", "GENESIS", None, hashes
        with f:
            i = 0
            while True:
                try:
                    raw = f.readline(MAX_LINE_BYTES + 2)
                except OSError as e:
                    return False, f"unreadable: {e}", prev, last_at, hashes
                if not raw: break
                i += 1
                if len(raw) > MAX_LINE_BYTES + 1 \
                        or not raw.endswith(b"\n"):
                    return False, f"line {i}: torn or overlong record", \
                        prev, last_at, hashes
                try:
                    rec = _strict_loads(raw.decode("utf-8"))
                    if type(rec) is not dict:
                        raise ValueError("not an object")
                    ev = rec.get("event")
                    keys = _START_KEYS if ev == "start" else \
                        _END_KEYS if ev == "end" else None
                    if keys is None:
                        raise ValueError(f"unknown event {ev!r}")
                    if set(rec) != keys:
                        raise ValueError("field set not exact")
                    h, p = rec["hash"], rec["prev"]
                    if type(h) is not str or not _HASH_RE.match(h) \
                            or p != prev:
                        raise ValueError("broken chain")
                    body = {k: v for k, v in rec.items()
                            if k != "hash"}
                    calc = hashlib.sha256(
                        (prev + json.dumps(
                            body, sort_keys=True, ensure_ascii=False,
                            allow_nan=False)).encode()).hexdigest()
                    if calc != h: raise ValueError("tampered")
                    at = _parse_at(rec["at"])
                    if at is None: raise ValueError("bad timestamp")
                    if last_at is not None and at < last_at:
                        raise ValueError("timestamp runs backwards")
                    tid = rec["task_id"]
                    if type(tid) is not str \
                            or not _TASK_ID_RE.match(tid):
                        raise ValueError("bad task_id")
                    heat = _heat_ok(rec["heat"], replay=True)
                    if ev == "start":
                        if rec["scope"] != "read-only":
                            raise ValueError("scope not read-only")
                        if tid in seen_ids:
                            raise ValueError("reused task_id")
                        _identity("task", rec["task"])
                        _identity("actor", rec["actor"])
                        if _over_heat(heat):
                            raise ValueError(
                                "start over heat threshold")
                        seen_ids.add(tid); open_ids[tid] = at
                    else:
                        if tid not in open_ids:
                            raise ValueError("end without open start")
                        status = rec["status"]
                        if status not in ("ok", "error", "stopped"):
                            raise ValueError("bad status")
                        for name in ("error", "stopped"):
                            v = rec[name]
                            if v is not None and (
                                    not _plain_text(
                                        v, MAX_REASON_CHARS,
                                        newline=True)
                                    or not v.strip()):
                                raise ValueError(f"bad {name}")
                        if status == "ok" and (rec["error"]
                                               or rec["stopped"]):
                            raise ValueError("ok with error/stopped")
                        if status == "error" and (
                                not rec["error"] or rec["stopped"]):
                            raise ValueError(
                                "error status without sole error")
                        if status == "stopped" and (
                                not rec["stopped"] or rec["error"]):
                            raise ValueError(
                                "stopped status without sole reason")
                        if status == "ok" and _over_heat(heat):
                            raise ValueError(
                                "ok over heat threshold")
                        dur = rec["duration_ms"]
                        if dur is not None:
                            elapsed = (at - open_ids[tid]) \
                                .total_seconds() * 1000
                            if type(dur) not in (int, float) \
                                    or not 0 <= dur <= 315_576_000_000 \
                                    or not math.isfinite(dur) \
                                    or dur > elapsed + 5000:
                                raise ValueError(
                                    "duration_ms inconsistent")
                        _plain_value(rec["result"])
                        del open_ids[tid]
                except Exception as e:
                    return False, f"line {i}: {e}", prev, last_at, hashes
                prev, last_at = h, at
                hashes.add(h)
        return True, "ok", prev, last_at, hashes

    @staticmethod
    def verify(path):
        ok, msg, _last, _at, _hashes = GuardianLedger._scan(path)
        return ok, msg
