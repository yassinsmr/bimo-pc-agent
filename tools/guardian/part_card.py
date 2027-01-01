"""Fingerprint-pinned part card (Decepticon architecture, rebuilt light in-house).

Rules from the 2026-12-30 council:
- A card is pinned by fingerprint at start; editing the card afterwards
  must not change the running execution.
- Resume only on the same pin; a fingerprint conflict refuses with zero effect.
- No step starts before evidence of its condition exists.
- The builder does not verify their own work alone.
- No retrieved document grants permission; approval stays outside the executor.

Hole-hunt hardening (2027-01-01): malformed cards/evidence refuse with
zero effect instead of crashing or slipping through -- unknown or
duplicated steps never start, a string scope never substring-matches,
non-string dict keys never collide in the fingerprint, and a nan or
untimestamped evidence item never bypasses the freshness guard.

Conflict evidence (2027-01-01, Finn verification gap): a fingerprint
conflict, duplicate step, or scope drift is preserved as a hash-chained
evidence record, never silently dropped. Records are stored as canonical
JSON strings and handed out as fresh copies, so neither the caller's
later edits nor a mutated accessor copy can rewrite history, and the
evidence is never consulted by resume -- it cannot fake a pin match.
"""
import hashlib
import json
import math
import os


class CardRefused(Exception):
    """Refusal with zero effect: nothing was started or changed."""


def _validate_json(value, path="card"):
    """Only plain JSON values with string keys may be pinned.

    Anything else (int/bool keys, tuples, sets, nan/inf) either crashes
    later or collides in canonical JSON -- {True: 1} and {"true": 1}
    fingerprint identically, faking a resume match.
    """
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CardRefused(f"{path}: non-finite number cannot be pinned")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _validate_json(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CardRefused(f"{path}: non-string key {key!r} refused")
            _validate_json(item, f"{path}.{key}")
        return
    raise CardRefused(f"{path}: {type(value).__name__} cannot be pinned")


def _validate_card(card):
    if not isinstance(card, dict):
        raise CardRefused("card must be a dict")
    _validate_json(card)
    scope = card.get("scope", [])
    if not isinstance(scope, list) or not all(
            isinstance(a, str) and a for a in scope):
        raise CardRefused("card scope must be a list of action names")
    steps = card.get("steps", {})
    if not isinstance(steps, dict):
        raise CardRefused("card steps must be a dict")
    for name, spec in steps.items():
        if not isinstance(spec, dict):
            raise CardRefused(f"step {name}: spec must be a dict")
        required = spec.get("requires")
        if required is not None and not (isinstance(required, str)
                                         and required.strip()):
            raise CardRefused(f"step {name}: requires must name evidence")


def fingerprint(card: dict) -> str:
    if not isinstance(card, dict):
        raise CardRefused("card must be a dict")
    _validate_json(card)
    canonical = json.dumps(card, sort_keys=True, ensure_ascii=False,
                           allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _finite_number(value) -> bool:
    return (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value))


class PinnedRun:
    def __init__(self, card: dict, journal_path: str | None = None):
        _validate_card(card)
        # Deep-copy at pin time so later edits to the caller's dict
        # cannot reach into the running execution.
        self._card = json.loads(json.dumps(card, ensure_ascii=False))
        self.pin = fingerprint(self._card)
        self.started_steps = []
        self.evidence = {}
        self.verified_by = None
        # Conflict evidence, canonical JSON strings, hash-chained.
        self._conflicts = []
        # Durable journal (rebuild slice): pin, started steps,
        # conflicts and verification append to a hash-chained file
        # so state rebuilds from records alone after a restart.
        # Refusals stay zero-effect on the task ledger; the journal
        # is the card's own evidence chain, never execution.
        self._journal_path = journal_path
        self._journal_seq = 0
        self._journal_prev = "GENESIS"
        if journal_path is not None:
            if os.path.exists(journal_path) \
                    and os.path.getsize(journal_path) > 0:
                raise CardRefused(
                    "card journal already exists; restore from it "
                    "instead of pinning over it")
            self._journal({"event": "pinned", "pin": self.pin,
                           "card": self._card})

    def _journal(self, event: dict) -> None:
        if self._journal_path is None:
            return
        self._journal_seq += 1
        record = {"seq": self._journal_seq, "prev": self._journal_prev,
                  **event}
        canonical = json.dumps(record, sort_keys=True,
                               ensure_ascii=False, allow_nan=False)
        record["hash"] = hashlib.sha256(
            (self._journal_prev + canonical).encode("utf-8")).hexdigest()
        with open(self._journal_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True,
                               ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self._journal_prev = record["hash"]

    @classmethod
    def restore(cls, card: dict, journal_path: str) -> "PinnedRun":
        """Rebuild a pinned run from its journal alone.

        Every line's seq/prev/hash, the pinned card fingerprint,
        step membership/no-duplicates and the conflict hash chain
        are re-proven; any break refuses named and nothing partial
        is returned.
        """
        def corrupt(msg):
            return CardRefused(f"card journal corrupt: {msg}")
        if not os.path.exists(journal_path):
            raise corrupt("journal missing")
        with open(journal_path, "rb") as f:
            raw = f.read()
        if not raw:
            raise corrupt("journal empty")
        if not raw.endswith(b"\n"):
            raise corrupt("torn final record (no newline)")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise corrupt("journal not utf-8") from exc
        lines = text.split("\n")[:-1]
        if any(not line.strip() for line in lines):
            raise corrupt("blank line in journal")
        records, prev = [], "GENESIS"
        for i, line in enumerate(lines, 1):
            def _no_dupes(pairs):
                keys = [k for k, _v in pairs]
                if len(set(keys)) != len(keys):
                    raise ValueError("duplicate keys")
                return dict(pairs)
            def _reject_constant(name):
                raise ValueError(f"non-JSON constant {name}")
            try:
                rec = json.loads(line, object_pairs_hook=_no_dupes,
                                 parse_constant=_reject_constant)
            except ValueError as exc:
                raise corrupt(f"line {i} malformed") from exc
            if not isinstance(rec, dict) \
                    or type(rec.get("seq")) is not int \
                    or rec.get("seq") != i \
                    or rec.get("prev") != prev \
                    or not isinstance(rec.get("hash"), str):
                raise corrupt(f"line {i} chain broken")
            body = {k: v for k, v in rec.items() if k != "hash"}
            try:
                canonical = json.dumps(body, sort_keys=True,
                                       ensure_ascii=False,
                                       allow_nan=False)
            except (TypeError, ValueError) as exc:
                raise corrupt(f"line {i} unhashable") from exc
            if hashlib.sha256(
                    (prev + canonical).encode("utf-8")).hexdigest() \
                    != rec["hash"]:
                raise corrupt(f"line {i} tampered")
            records.append(rec)
            prev = rec["hash"]
        head = records[0]
        if head.get("event") != "pinned":
            raise corrupt("first record is not the pin")
        run = cls.__new__(cls)
        _validate_card(card)
        run._card = json.loads(json.dumps(card, ensure_ascii=False))
        run.pin = fingerprint(run._card)
        if head.get("pin") != run.pin \
                or fingerprint(head.get("card") or {}) != run.pin:
            raise CardRefused(
                "card journal pin does not match presented card; "
                "restore refused, zero effect")
        run.started_steps = []
        run.evidence = {}
        run.verified_by = None
        run._conflicts = []
        run._journal_path = journal_path
        run._journal_seq = len(records)
        run._journal_prev = prev
        steps = run._card.get("steps", {})
        for rec in records[1:]:
            event = rec.get("event")
            if event == "step_started":
                step = rec.get("step")
                if step not in steps or step in run.started_steps:
                    raise corrupt(f"step {step!r} not startable once")
                if "evidence" in rec \
                        and not isinstance(rec["evidence"], dict):
                    raise corrupt("step evidence not a dict")
                run.started_steps.append(step)
                if isinstance(rec.get("evidence"), dict):
                    run.evidence.update(rec["evidence"])
            elif event == "conflict":
                record = rec.get("record")
                if not isinstance(record, dict) \
                        or record.get("pin") != run.pin:
                    raise corrupt("conflict record pin mismatch")
                expect_prev = (json.loads(run._conflicts[-1])["record_hash"]
                               if run._conflicts else None)
                if record.get("prev_hash") != expect_prev:
                    raise corrupt("conflict chain broken")
                body = {k: v for k, v in record.items()
                        if k != "record_hash"}
                try:
                    canonical = json.dumps(body, sort_keys=True,
                                           ensure_ascii=False,
                                           allow_nan=False, default=str)
                    stored = json.dumps(record, sort_keys=True,
                                        ensure_ascii=False,
                                        allow_nan=False)
                except (TypeError, ValueError) as exc:
                    raise corrupt("conflict record unhashable") from exc
                if hashlib.sha256(
                        canonical.encode("utf-8")).hexdigest() \
                        != record.get("record_hash"):
                    raise corrupt("conflict record tampered")
                run._conflicts.append(stored)
            elif event == "verified":
                if run.verified_by is not None:
                    raise corrupt("second verified record")
                if not isinstance(rec.get("verifier"), str) \
                        or not rec["verifier"].strip():
                    raise corrupt("verified without verifier")
                run.verified_by = rec["verifier"]
            else:
                raise corrupt(f"unknown journal event {event!r}")
        return run

    @property
    def card(self) -> dict:
        return json.loads(json.dumps(self._card, ensure_ascii=False))

    @property
    def conflicts(self) -> list:
        # Fresh copies: mutating a handed-out record rewrites nothing.
        return [json.loads(record) for record in self._conflicts]

    def _record_conflict(self, kind: str, **detail) -> None:
        record = {"kind": kind, "pin": self.pin,
                  "prev_hash": (json.loads(self._conflicts[-1])["record_hash"]
                                if self._conflicts else None),
                  **detail}
        canonical = json.dumps(record, sort_keys=True, ensure_ascii=False,
                               allow_nan=False, default=str)
        record["record_hash"] = hashlib.sha256(
            canonical.encode("utf-8")).hexdigest()
        self._conflicts.append(json.dumps(
            record, sort_keys=True, ensure_ascii=False, allow_nan=False))
        self._journal({"event": "conflict", "record": record})

    def resume(self, card: dict) -> None:
        try:
            conflicting = fingerprint(card)
        except CardRefused as exc:
            # Malformed card cannot be pinned or stored as JSON; keep a
            # bounded repr as evidence, refusal unchanged.
            self._record_conflict(
                "fingerprint_conflict", card=None,
                card_repr=repr(card)[:500], reason=str(exc),
                conflicting_fingerprint=None)
            raise
        if conflicting != self.pin:
            self._record_conflict(
                "fingerprint_conflict",
                card=json.loads(json.dumps(card, ensure_ascii=False)),
                conflicting_fingerprint=conflicting)
            raise CardRefused("fingerprint conflict: resume refused, zero effect")

    def start_step(self, step: str, evidence: dict | None, now: float | None = None) -> None:
        steps = self._card.get("steps", {})
        if step not in steps:
            raise CardRefused(f"step {step} refused: not on the pinned card")
        if step in self.started_steps:
            self._record_conflict("duplicate_step", step=step,
                                  card=self.card)
            raise CardRefused(f"step {step} refused: already started")
        if evidence is not None and not isinstance(evidence, dict):
            raise CardRefused(f"step {step} refused: evidence must be a dict")
        required = steps[step].get("requires")
        if required:
            item = (evidence or {}).get(required)
            if not item:
                raise CardRefused(f"step {step} refused: no evidence of {required}")
            # Paper-trust guard: when the caller supplies `now`, evidence
            # must carry a fresh, finite timestamp. A nan `at` made both
            # stale comparisons false and slipped through; an
            # untimestamped item is freshness-unknown, so it refuses too.
            if now is not None:
                if not _finite_number(now):
                    raise CardRefused(f"step {step} refused: bad clock")
                at = item.get("at") if isinstance(item, dict) else None
                if not _finite_number(at) or at > now or now - at > 3600:
                    raise CardRefused(
                        f"step {step} refused: stale evidence of {required}")
        self.started_steps.append(step)
        self._journal({"event": "step_started", "step": step,
                       "evidence": evidence or {}})
        if evidence:
            # Deep-copy: later caller edits must not rewrite the record.
            self.evidence.update(
                json.loads(json.dumps(evidence, ensure_ascii=False,
                                      default=str)))

    def verify(self, verifier: str, builder: str, evidence: str | None = None) -> None:
        if not (isinstance(verifier, str) and verifier.strip()):
            raise CardRefused("verification refused: no verifier named")
        if not (isinstance(builder, str) and builder.strip()):
            raise CardRefused("verification refused: no builder named")
        # " BIMO " is still bimo: identity compares stripped, case-folded.
        if verifier.strip().casefold() == builder.strip().casefold():
            raise CardRefused("builder cannot verify own work alone")
        # Habitual-collusion guard: verification must cite checkable evidence,
        # not a bare stamp.
        if not (isinstance(evidence, str) and evidence.strip()):
            raise CardRefused("verification refused: no evidence cited")
        self.verified_by = verifier.strip()
        self._journal({"event": "verified",
                       "verifier": self.verified_by})

    def accept_permission(self, source: str) -> None:
        # Permission only ever comes from the owner, never from a document.
        if source != "owner":
            raise CardRefused("retrieved document cannot grant permission")

    def check_scope(self, action: str) -> None:
        if action not in self._card.get("scope", []):
            self._record_conflict(
                "scope_conflict",
                action=action if isinstance(action, str) else repr(action),
                card=self.card)
            raise CardRefused(f"scope drift refused: {action} outside pinned scope")
