"""Branch B guardian/audit ledger — smallest slice. Append-only JSONL hash chain.
Records one read-only task: identity, scope, start/end, heat, stop/error, result.
No PC entry, no execution: this only writes its own ledger file."""
import copy, hashlib, json, math, os, uuid
from datetime import datetime, timezone

CPU_STOP, GPU_STOP = 90, 83  # Yassin-approved thresholds 2026-12-25

class ScopeError(Exception): pass
class HeatStop(Exception): pass

def _now(): return datetime.now(timezone.utc).isoformat()

def _heat_ok(heat):
    """None or a dict whose cpu_c/gpu_c are None or finite plausible numbers.
    nan/inf/string/bool readings are malformed, never treated as cool."""
    if heat is None: return {}
    if not isinstance(heat, dict): raise ScopeError(f"heat {heat!r} refused: not a dict")
    out = {}
    for k in ("cpu_c", "gpu_c"):
        v = heat.get(k)
        if v is None: continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(float(v)) \
                or not -40 <= float(v) <= 200:
            raise ScopeError(f"heat {k}={v!r} refused: not a plausible reading")
        # Plain float: a subclass must not lie at the threshold
        # comparison or record a value different from the checked one.
        out[k] = float(v)
    if isinstance(heat.get("source"), str):
        out["source"] = heat["source"][:128]
    return out

def _over_heat(heat):
    cpu, gpu = heat.get("cpu_c"), heat.get("gpu_c")
    if cpu is not None and float(cpu) >= CPU_STOP: return f"CPU {cpu}C >= {CPU_STOP}C"
    if gpu is not None and float(gpu) >= GPU_STOP: return f"GPU {gpu}C >= {GPU_STOP}C"
    return None

def _round_trips(rec):
    """Record must reload from JSON exactly as written (no nan tokens,
    tuple->list, int-key->string silent changes)."""
    try:
        return json.loads(json.dumps(rec, ensure_ascii=False, allow_nan=False)) == rec
    except (TypeError, ValueError):
        return False

def _strict_loads(line):
    def no_dup(pairs):
        d = {}
        for k, v in pairs:
            if k in d: raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    def no_const(c): raise ValueError(f"non-JSON constant {c}")
    return json.loads(line, object_pairs_hook=no_dup, parse_constant=no_const)

class GuardianLedger:
    def __init__(self, path):
        self.path = path
        self.task_id = None
        if os.path.exists(path) and os.path.getsize(path) > 0:
            ok, msg = self.verify(path)
            if not ok:
                raise ScopeError(f"existing ledger refused, not appended onto: {msg}")
        self._prev = self._last_hash()

    def _last_hash(self):
        if not os.path.exists(self.path): return "GENESIS"
        last = "GENESIS"
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip(): last = _strict_loads(line)["hash"]
        return last

    def _append(self, rec):
        if not _round_trips(rec):
            raise ScopeError("record refused: values do not round-trip through JSON")
        # Another instance may have appended since we opened; chain onto
        # the real tail instead of forking. Refuse a tail that no longer
        # verifies rather than laundering it.
        if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
            ok, msg = self.verify(self.path)
            if not ok: raise ScopeError(f"ledger tail refused: {msg}")
            self._prev = self._last_hash()
        rec = copy.deepcopy(rec)
        rec["prev"] = self._prev
        rec["hash"] = hashlib.sha256(
            (self._prev + json.dumps(rec, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush(); os.fsync(f.fileno())
        self._prev = rec["hash"]
        return rec

    def start(self, task, actor, scope="read-only", heat=None):
        if scope != "read-only":
            raise ScopeError(f"scope {scope!r} refused: this slice is read-only only")
        if self.task_id is not None:
            raise ScopeError("start while a task is open refused: finish it first")
        for name, v in (("task", task), ("actor", actor)):
            if not isinstance(v, str) or not v.strip():
                raise ScopeError(f"{name} {v!r} refused: blank identity")
        heat = _heat_ok(heat)
        over = _over_heat(heat)
        if over: raise HeatStop(over)
        task_id = uuid.uuid4().hex[:12]
        rec = self._append({"event":"start","task_id":task_id,"task":task,
            "actor":actor,"scope":scope,"at":_now(),"heat":heat})
        self.task_id = task_id
        return rec

    def finish(self, result, heat=None, error=None, stopped=None, duration_ms=None):
        if self.task_id is None:
            raise ScopeError("finish without start refused")
        heat = _heat_ok(heat)
        for name, v in (("error", error), ("stopped", stopped)):
            if v is not None and (not isinstance(v, str) or not v.strip()):
                raise ScopeError(f"{name} {v!r} refused: blank reason")
        if duration_ms is not None and (isinstance(duration_ms, bool)
                or not isinstance(duration_ms, (int, float))
                or not math.isfinite(duration_ms) or duration_ms < 0):
            raise ScopeError(f"duration_ms {duration_ms!r} refused")
        over = _over_heat(heat)
        if over and not stopped and not error:
            stopped = f"heat threshold at finish: {over}"
        status = "stopped" if stopped else ("error" if error else "ok")
        rec = self._append({"event":"end","task_id":self.task_id,
            "at":_now(),"status":status,"result":result,"heat":heat,
            "error":error,"stopped":stopped,"duration_ms":duration_ms})
        self.task_id = None
        return rec

    @staticmethod
    def verify(path):
        """(ok, message); never raises on a malformed ledger. Checks the
        hash chain and the semantics a forged-but-rehashed record could
        fake: read-only scope, named identity, end only for an open
        start, status enum, heat readings plausible and under threshold
        on start / not ok over threshold on end. An unclosed start is
        allowed (a crash leaves one); it is not proof of completion."""
        if not os.path.exists(path): return False, "missing ledger"
        prev, open_ids, seen_ids = "GENESIS", set(), set()
        try:
            with open(path, encoding="utf-8") as f:
                lines = list(f)
        except OSError as e:
            return False, f"unreadable: {e}"
        for i, line in enumerate(lines, 1):
            if not line.strip(): continue
            try:
                rec = _strict_loads(line)
                if not isinstance(rec, dict): raise ValueError("not an object")
                h = rec.pop("hash"); p = rec["prev"]
            except Exception as e:
                return False, f"line {i}: malformed ({e})"
            if p != prev: return False, f"line {i}: broken chain"
            calc = hashlib.sha256((prev + json.dumps(rec, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
            if calc != h: return False, f"line {i}: tampered"
            ev, tid = rec.get("event"), rec.get("task_id")
            try: heat = _heat_ok(rec.get("heat"))
            except ScopeError as e: return False, f"line {i}: {e}"
            if ev == "start":
                if rec.get("scope") != "read-only":
                    return False, f"line {i}: scope not read-only"
                if not isinstance(tid, str) or not tid or tid in seen_ids:
                    return False, f"line {i}: bad or reused task_id"
                for k in ("task", "actor"):
                    if not isinstance(rec.get(k), str) or not rec[k].strip():
                        return False, f"line {i}: blank {k}"
                if _over_heat(heat):
                    return False, f"line {i}: start over heat threshold"
                seen_ids.add(tid); open_ids.add(tid)
            elif ev == "end":
                if tid not in open_ids:
                    return False, f"line {i}: end without open start"
                if rec.get("status") not in ("ok", "error", "stopped"):
                    return False, f"line {i}: bad status"
                if rec["status"] == "ok" and _over_heat(heat):
                    return False, f"line {i}: ok over heat threshold"
                open_ids.discard(tid)
            else:
                return False, f"line {i}: unknown event {ev!r}"
            prev = h
        return True, "ok"
