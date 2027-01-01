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
"""
import hashlib
import json
import math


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
    def __init__(self, card: dict):
        _validate_card(card)
        # Deep-copy at pin time so later edits to the caller's dict
        # cannot reach into the running execution.
        self._card = json.loads(json.dumps(card, ensure_ascii=False))
        self.pin = fingerprint(self._card)
        self.started_steps = []
        self.evidence = {}
        self.verified_by = None

    @property
    def card(self) -> dict:
        return json.loads(json.dumps(self._card, ensure_ascii=False))

    def resume(self, card: dict) -> None:
        if fingerprint(card) != self.pin:
            raise CardRefused("fingerprint conflict: resume refused, zero effect")

    def start_step(self, step: str, evidence: dict | None, now: float | None = None) -> None:
        steps = self._card.get("steps", {})
        if step not in steps:
            raise CardRefused(f"step {step} refused: not on the pinned card")
        if step in self.started_steps:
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

    def accept_permission(self, source: str) -> None:
        # Permission only ever comes from the owner, never from a document.
        if source != "owner":
            raise CardRefused("retrieved document cannot grant permission")

    def check_scope(self, action: str) -> None:
        if action not in self._card.get("scope", []):
            raise CardRefused(f"scope drift refused: {action} outside pinned scope")
