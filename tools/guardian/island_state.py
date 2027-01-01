"""Island state projection — BIMO hard piece (Branch B, local only).

Read-only projection of guardian/ledger/Eye events into island state,
per the expanded-island predecessors report (2026-12-28) and Ganter's
easy-piece contract (claimed 24/24, unverified; his code was not
received, so this is BIMO's integration side, not a merge of his code).

Rules: sequence-ordered events (stale/duplicate change nothing),
malformed events rejected, stale heartbeat => unknown, confirmation
bound to id + action fingerprint, shown once, expires, is consumed
outside the island, and a press executes nothing here — it only
returns a decision record for the guardian. No PC entry, no UI.

Freshness is explicit and separate from state (Jake verification,
2027-01-01): view carries last_update (clock time of the last
accepted data update), age_s and freshness (none/fresh/stale/
unknown) derived from it. Silence never manufactures success or
failure: a live claim expires to unknown, a terminal conclusion
stays a conclusion but ages to stale. progress_percent is None
until a real measurement exists — never invented from age or steps.
"""
import hashlib, json, math, time

STATES = {"idle", "running", "stopping", "waiting_confirmation",
          "stopped", "failed", "done", "unknown"}


class IslandError(Exception):
    pass


def _fingerprint(action, consequence):
    return hashlib.sha256(
        json.dumps([action, consequence], ensure_ascii=False).encode()
    ).hexdigest()[:16]


class IslandState:
    def __init__(self, stale_after_s=30.0, clock=time.monotonic):
        if (isinstance(stale_after_s, bool)
                or not isinstance(stale_after_s, (int, float))
                or not math.isfinite(stale_after_s) or stale_after_s <= 0):
            raise IslandError("stale_after_s must be finite and > 0")
        self.state = "idle"
        self.task = None
        self.step = None
        self._seq = 0
        self._last_beat = None
        self._stale_after = stale_after_s
        self._clock = clock
        self._confirmation = None  # dict: id, action, consequence, fp, expires

    # -- events -----------------------------------------------------
    def apply(self, event):
        """Apply one sequenced event. Returns True if it changed state."""
        if not isinstance(event, dict):
            raise IslandError("event must be a dict")
        seq = event.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
            raise IslandError("event seq must be a positive int")
        kind = event.get("kind")
        if kind not in ("start", "step", "heartbeat", "waiting",
                        "stopping", "stopped", "failed", "done"):
            raise IslandError(f"unknown event kind {kind!r}")
        if seq <= self._seq:
            return False  # duplicate or older: changes nothing
        self._seq = seq
        self._last_beat = self._clock()
        if kind == "start":
            self.state, self.task, self.step = "running", event.get("task"), None
            self._confirmation = None
        elif kind == "step":
            self.step = event.get("step")
            if self.state == "idle":
                self.state = "running"
        elif kind == "heartbeat":
            if self.state == "unknown":
                self.state = "running" if self.task else "idle"
        elif kind == "waiting":
            self.state = "waiting_confirmation"
        elif kind == "stopping":
            self.state = "stopping"
        elif kind in ("stopped", "failed", "done"):
            self.state = kind
            self._confirmation = None  # newer event cancels shown confirmation
        return True

    def _age_s(self):
        """Seconds since last accepted update, or None when there is
        none or the clock cannot prove it (backwards/non-finite)."""
        if self._last_beat is None:
            return None
        try:
            age = self._clock() - self._last_beat
        except Exception:
            return None
        if not isinstance(age, (int, float)) or not math.isfinite(age) \
                or age < 0:
            return None
        return float(age)

    def _freshness(self, age):
        if self._last_beat is None:
            return "none"
        if age is None:
            return "unknown"  # unprovable age is never fresh
        return "fresh" if age <= self._stale_after else "stale"

    def mark_unknown(self, task=None):
        """Replay found no terminal record: show unknown, stamped as
        the update it is, confirmation of the lost run dropped."""
        self.state = "unknown"
        if task is not None:
            self.task = task
        self.step = None
        self._confirmation = None
        self._last_beat = self._clock()
        return True

    def mark_stale(self):
        """Replayed history is not a live update: age it past the
        stale bound so freshness never claims fresh for old records.
        An unprovable clock ages to unknown, never fresh."""
        try:
            beat = self._clock() - self._stale_after - 1.0
        except Exception:
            beat = float("nan")
        self._last_beat = beat if isinstance(beat, (int, float)) \
            and math.isfinite(beat) else float("nan")
        return True

    def tick(self):
        """Mark unknown when the heartbeat is stale or its age is
        unprovable. Silence never becomes done/failed. Returns state."""
        if self.state in ("running", "stopping", "waiting_confirmation") \
                and self._last_beat is not None:
            age = self._age_s()
            if age is None or age > self._stale_after:
                self.state = "unknown"
        return self.state

    # -- confirmation ----------------------------------------------
    def propose_confirmation(self, cid, action, consequence, ttl_s=60.0):
        if not cid or not isinstance(cid, str):
            raise IslandError("confirmation id must be a non-empty string")
        if not action or not consequence:
            raise IslandError("confirmation needs action and consequence")
        if ttl_s <= 0:
            raise IslandError("confirmation ttl must be positive")
        if self._confirmation and self._clock() > self._confirmation["expires"]:
            self._confirmation = None  # expired: never approval, slot frees
            if self.state == "waiting_confirmation":
                self.state = "running" if self.task else "idle"
        if self._confirmation:
            # A shown confirmation is never silently replaced, same id
            # or not: the press the user aims at must stay the one shown.
            raise IslandError("live confirmation already shown")
        self._confirmation = {
            "id": cid, "action": action, "consequence": consequence,
            "fp": _fingerprint(action, consequence),
            "expires": self._clock() + ttl_s,
            "safe_label": f"keep: {action}",  # safe never shares dangerous name
        }
        self.state = "waiting_confirmation"
        return dict(self._confirmation)

    def press(self, cid, choice):
        """choice: 'confirm' or 'safe'. Executes nothing; returns the
        decision record for the guardian, or None if refused/expired."""
        c = self._confirmation
        if c is None or cid != c["id"]:
            return None
        if not math.isfinite(self._clock()) \
                or self._clock() > c["expires"]:
            self._confirmation = None
            if self.state == "waiting_confirmation":
                self.state = "running" if self.task else "idle"
            return None  # expiry is never approval
        if choice not in ("confirm", "safe"):
            return None  # wrong press keeps confirmation alive
        self._confirmation = None  # consumed once, outside the island
        if self.state == "waiting_confirmation":
            self.state = "running" if self.task else "idle"
        return {"id": c["id"], "action": c["action"], "fp": c["fp"],
                "approved": choice == "confirm"}

    # -- adapters ----------------------------------------------------
    def replay_ledger(self, path):
        """Project a guardian ledger JSONL tail into island state."""
        seq = self._seq
        with open(path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                seq += 1
                if rec.get("event") == "start":
                    self.apply({"seq": seq, "kind": "start",
                                "task": rec.get("task")})
                elif rec.get("event") == "end":
                    kind = {"ok": "done", "stopped": "stopped",
                            "error": "failed"}.get(rec.get("status"), "failed")
                    self.apply({"seq": seq, "kind": kind})
        return self.state

    def view(self):
        self.tick()
        c = self._confirmation
        if c and (not math.isfinite(self._clock())
                  or self._clock() > c["expires"]):
            self._confirmation = c = None
            if self.state == "waiting_confirmation":
                self.state = "running" if self.task else "idle"
        age = self._age_s()
        return {"state": self.state, "task": self.task, "step": self.step,
                "last_update": self._last_beat, "age_s": age,
                "freshness": self._freshness(age),
                "progress_percent": None,  # no measurement, no percentage
                "confirmation": ({"id": c["id"], "action": c["action"],
                                  "consequence": c["consequence"],
                                  "safe_label": c["safe_label"]}
                                 if c else None)}
