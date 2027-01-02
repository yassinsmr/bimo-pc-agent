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

Hardened 2027-01-02: plain bounded single-line text only (a mutable
or lying-subclass action can never be approved under a fingerprint
taken of something else); ttl and clock must be finite or the
confirmation/event is refused with nothing consumed; transitions
that would fake liveness or a conclusion (heartbeat/step/terminal
on idle or terminal, waiting with nothing shown, step under a shown
confirmation) change nothing and refresh nothing; stopping cancels
a shown confirmation; ledger replay verifies the hash chain first,
refuses a live island, applies all-or-nothing and ages history
stale instead of stamping it fresh.
"""
import hashlib, json, math, threading, time

STATES = {"idle", "running", "stopping", "waiting_confirmation",
          "stopped", "failed", "done", "unknown"}
_LIVE = ("running", "waiting_confirmation", "stopping", "unknown")
_MAX = {"task": 256, "step": 256, "cid": 128,
        "action": 512, "consequence": 1024}


class IslandError(Exception):
    pass


def _fingerprint(action, consequence):
    return hashlib.sha256(
        json.dumps([action, consequence], ensure_ascii=False).encode()
    ).hexdigest()[:16]


def _plain_text(value, field, required=True):
    if value is None and not required:
        return None
    if type(value) is not str or not value.strip() \
            or len(value) > _MAX[field] \
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise IslandError(f"{field} refused: not plain bounded text")
    return value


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
        self._stale_after = float(stale_after_s)
        self._clock = clock
        self._confirmation = None  # dict: id, action, consequence, fp, expires
        self._lock = threading.RLock()

    def _now(self):
        """Finite clock reading as float, or None when unprovable."""
        try:
            now = self._clock()
        except Exception:
            return None
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or not math.isfinite(now):
            return None
        return float(now)

    def _require_now(self):
        now = self._now()
        if now is None:
            raise IslandError("clock refused: not a finite reading")
        return now

    # -- events -----------------------------------------------------
    def apply(self, event):
        """Apply one sequenced event. Returns True if it changed state."""
        with self._lock:
            if type(event) is not dict:
                raise IslandError("event must be a plain dict")
            seq = event.get("seq")
            if type(seq) is not int or seq <= 0:
                raise IslandError("event seq must be a positive int")
            kind = event.get("kind")
            if type(kind) is not str or kind not in (
                    "start", "step", "heartbeat", "waiting",
                    "stopping", "stopped", "failed", "done"):
                raise IslandError("unknown event kind")
            task = _plain_text(event.get("task"), "task", required=False) \
                if kind == "start" else None
            step = _plain_text(event.get("step"), "step", required=False) \
                if kind == "step" else None
            if seq <= self._seq:
                return False  # duplicate or older: changes nothing
            if not self._transition_allowed(kind):
                # Would fake liveness/a conclusion or strand the
                # island: changes nothing, refreshes nothing, and
                # consumes no seq.
                return False
            now = self._require_now()  # before consuming seq/state
            self._seq = seq
            self._last_beat = now
            if kind == "start":
                self.state, self.task, self.step = "running", task, None
                self._confirmation = None
            elif kind == "step":
                self.step = step
            elif kind == "heartbeat":
                if self.state == "unknown":
                    self.state = "running" if self.task else "idle"
            elif kind == "waiting":
                self.state = "waiting_confirmation"
            elif kind == "stopping":
                self.state = "stopping"
                self._confirmation = None  # no press after stop begins
            elif kind in ("stopped", "failed", "done"):
                self.state = kind
                self._confirmation = None  # newer event cancels shown confirmation
            return True

    def _transition_allowed(self, kind):
        if kind == "start":
            return True
        if kind == "step":
            return self.state == "running"
        if kind == "heartbeat":
            return self.state in _LIVE
        if kind == "waiting":
            return self._confirmation is not None
        if kind == "stopping":
            return self.state in ("running", "waiting_confirmation")
        return self.state in _LIVE  # stopped/failed/done

    def _age_s(self, now=None):
        """Seconds since last accepted update, or None when there is
        none or the clock cannot prove it (backwards/non-finite)."""
        if self._last_beat is None:
            return None
        if now is None:
            now = self._now()
        if now is None or not math.isfinite(self._last_beat):
            return None
        age = now - self._last_beat
        if not math.isfinite(age) or age < 0:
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
        with self._lock:
            task = _plain_text(task, "task", required=False)
            now = self._require_now()  # before any partial change
            self.state = "unknown"
            if task is not None:
                self.task = task
            self.step = None
            self._confirmation = None
            self._last_beat = now
            return True

    def mark_stale(self):
        """Replayed history is not a live update: age it past the
        stale bound so freshness never claims fresh for old records.
        An unprovable clock ages to unknown, never fresh."""
        with self._lock:
            now = self._now()
            self._last_beat = now - self._stale_after - 1.0 \
                if now is not None else float("nan")
            return True

    def tick(self):
        """Mark unknown when the heartbeat is stale or its age is
        unprovable. Silence never becomes done/failed. Returns state."""
        with self._lock:
            if self.state in ("running", "stopping", "waiting_confirmation") \
                    and self._last_beat is not None:
                age = self._age_s()
                if age is None or age > self._stale_after:
                    self.state = "unknown"
            return self.state

    def _after_confirmation(self, now):
        """State once a shown confirmation leaves: a stale or
        unprovable heartbeat reads unknown, never resurrected running."""
        if self.state != "waiting_confirmation":
            return
        age = self._age_s(now)
        if self._last_beat is not None and (age is None
                                            or age > self._stale_after):
            self.state = "unknown"
        else:
            self.state = "running" if self.task else "idle"

    # -- confirmation ----------------------------------------------
    def propose_confirmation(self, cid, action, consequence, ttl_s=60.0):
        with self._lock:
            cid = _plain_text(cid, "cid")
            action = _plain_text(action, "action")
            consequence = _plain_text(consequence, "consequence")
            if isinstance(ttl_s, bool) \
                    or not isinstance(ttl_s, (int, float)) \
                    or not math.isfinite(ttl_s) or ttl_s <= 0:
                raise IslandError("confirmation ttl must be finite and positive")
            now = self._require_now()
            if self._confirmation and now > self._confirmation["expires"]:
                self._confirmation = None  # expired: never approval, slot frees
                self._after_confirmation(now)
            if self._confirmation:
                # A shown confirmation is never silently replaced, same id
                # or not: the press the user aims at must stay the one shown.
                raise IslandError("live confirmation already shown")
            expires = now + float(ttl_s)
            if not math.isfinite(expires):
                raise IslandError("confirmation expiry must be finite")
            self._confirmation = {
                "id": cid, "action": action, "consequence": consequence,
                "fp": _fingerprint(action, consequence),
                "expires": expires,
                "safe_label": f"keep: {action}",  # safe never shares dangerous name
            }
            self.state = "waiting_confirmation"
            return dict(self._confirmation)

    def press(self, cid, choice):
        """choice: 'confirm' or 'safe'. Executes nothing; returns the
        decision record for the guardian, or None if refused/expired."""
        with self._lock:
            c = self._confirmation
            if c is None or type(cid) is not str or cid != c["id"]:
                return None
            now = self._now()
            if now is None or now > c["expires"]:
                self._confirmation = None
                self._after_confirmation(now)
                return None  # expiry is never approval
            if type(choice) is not str or choice not in ("confirm", "safe"):
                return None  # wrong press keeps confirmation alive
            self._confirmation = None  # consumed once, outside the island
            self._after_confirmation(now)
            return {"id": c["id"], "action": c["action"], "fp": c["fp"],
                    "approved": choice == "confirm"}

    # -- adapters ----------------------------------------------------
    def replay_ledger(self, path):
        """Project a guardian ledger JSONL into island state.

        The hash chain is verified before anything is projected, a
        live island is never repainted with history, a malformed or
        forged ledger changes nothing, and replayed history ages
        stale — it is not a live update."""
        with self._lock:
            if self.state != "idle" or self._seq != 0 \
                    or self._confirmation is not None or self.task is not None:
                raise IslandError("replay into a live island refused")
            from guardian_ledger import GuardianLedger
            ok, _msg = GuardianLedger.verify(path)
            if not ok:
                raise IslandError("ledger replay refused: chain not verified")
            self._require_now()  # no partial replay on a bad clock
            records = []
            try:
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        if line.strip():
                            records.append(json.loads(line))
            except (OSError, ValueError) as e:
                raise IslandError("ledger replay refused: unreadable") from e
            projections = []
            for rec in records:
                if type(rec) is not dict:
                    raise IslandError("ledger replay refused: bad record")
                if rec.get("event") == "start":
                    projections.append({"kind": "start",
                                        "task": _plain_text(rec.get("task"),
                                                            "task")})
                elif rec.get("event") == "end":
                    kind = {"ok": "done", "stopped": "stopped",
                            "error": "failed"}.get(rec.get("status"))
                    if kind is None:  # corruption, never a guessed failure
                        raise IslandError("ledger replay refused: bad status")
                    projections.append({"kind": kind})
                else:
                    raise IslandError("ledger replay refused: bad event")
            seq = self._seq
            for proj in projections:
                seq += 1
                self.apply({"seq": seq, **proj})
            if projections:
                self.mark_stale()
            return self.state

    def view(self):
        with self._lock:
            self.tick()
            now = self._now()
            c = self._confirmation
            if c and (now is None or now > c["expires"]):
                self._confirmation = c = None
                self._after_confirmation(now)
            age = self._age_s(now)
            return {"state": self.state, "task": self.task, "step": self.step,
                    "last_update": self._last_beat, "age_s": age,
                    "freshness": self._freshness(age),
                    "progress_percent": None,  # no measurement, no percentage
                    "confirmation": ({"id": c["id"], "action": c["action"],
                                      "consequence": c["consequence"],
                                      "safe_label": c["safe_label"]}
                                     if c else None)}
