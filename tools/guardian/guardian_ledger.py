"""Branch B guardian/audit ledger — smallest slice. Append-only JSONL hash chain.
Records one read-only task: identity, scope, start/end, heat, stop/error, result.
No PC entry, no execution: this only writes its own ledger file."""
import hashlib, json, os, uuid
from datetime import datetime, timezone

CPU_STOP, GPU_STOP = 90, 83  # Yassin-approved thresholds 2026-12-25

class ScopeError(Exception): pass
class HeatStop(Exception): pass

def _now(): return datetime.now(timezone.utc).isoformat()

class GuardianLedger:
    def __init__(self, path):
        self.path = path
        self._prev = self._last_hash()

    def _last_hash(self):
        if not os.path.exists(self.path): return "GENESIS"
        last = "GENESIS"
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip(): last = json.loads(line)["hash"]
        return last

    def _append(self, rec):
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
        heat = heat or {}
        self._check_heat(heat)
        self.task_id = uuid.uuid4().hex[:12]
        return self._append({"event":"start","task_id":self.task_id,"task":task,
            "actor":actor,"scope":scope,"at":_now(),"heat":heat})

    def _check_heat(self, heat):
        cpu, gpu = heat.get("cpu_c"), heat.get("gpu_c")
        if cpu is not None and cpu >= CPU_STOP: raise HeatStop(f"CPU {cpu}C >= {CPU_STOP}C")
        if gpu is not None and gpu >= GPU_STOP: raise HeatStop(f"GPU {gpu}C >= {GPU_STOP}C")

    def finish(self, result, heat=None, error=None, stopped=None, duration_ms=None):
        if getattr(self, "task_id", None) is None:
            raise ScopeError("finish without start refused")
        heat = heat or {}
        status = "stopped" if stopped else ("error" if error else "ok")
        rec = self._append({"event":"end","task_id":self.task_id,
            "at":_now(),"status":status,"result":result,"heat":heat,
            "error":error,"stopped":stopped,"duration_ms":duration_ms})
        self.task_id = None
        return rec

    @staticmethod
    def verify(path):
        prev = "GENESIS"
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                if not line.strip(): continue
                rec = json.loads(line); h = rec.pop("hash")
                if rec["prev"] != prev: return False, f"line {i}: broken chain"
                calc = hashlib.sha256((prev + json.dumps(rec, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
                if calc != h: return False, f"line {i}: tampered"
                prev = h
        return True, "ok"
