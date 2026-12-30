"""Fingerprint-pinned part card (Decepticon architecture, rebuilt light in-house).

Rules from the 2026-12-30 council:
- A card is pinned by fingerprint at start; editing the card afterwards
  must not change the running execution.
- Resume only on the same pin; a fingerprint conflict refuses with zero effect.
- No step starts before evidence of its condition exists.
- The builder does not verify their own work alone.
- No retrieved document grants permission; approval stays outside the executor.
"""
import hashlib
import json


class CardRefused(Exception):
    """Refusal with zero effect: nothing was started or changed."""


def fingerprint(card: dict) -> str:
    canonical = json.dumps(card, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PinnedRun:
    def __init__(self, card: dict):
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
        required = self._card.get("steps", {}).get(step, {}).get("requires")
        if required:
            item = (evidence or {}).get(required)
            if not item:
                raise CardRefused(f"step {step} refused: no evidence of {required}")
            # Paper-trust guard: evidence must carry a fresh timestamp.
            if isinstance(item, dict) and "at" in item and now is not None:
                if item["at"] > now or now - item["at"] > 3600:
                    raise CardRefused(f"step {step} refused: stale evidence of {required}")
        self.started_steps.append(step)
        if evidence:
            self.evidence.update(evidence)

    def verify(self, verifier: str, builder: str, evidence: str | None = None) -> None:
        if verifier == builder:
            raise CardRefused("builder cannot verify own work alone")
        # Habitual-collusion guard: verification must cite checkable evidence,
        # not a bare stamp.
        if not evidence:
            raise CardRefused("verification refused: no evidence cited")
        self.verified_by = verifier

    def accept_permission(self, source: str) -> None:
        # Permission only ever comes from the owner, never from a document.
        if source != "owner":
            raise CardRefused("retrieved document cannot grant permission")

    def check_scope(self, action: str) -> None:
        if action not in self._card.get("scope", []):
            raise CardRefused(f"scope drift refused: {action} outside pinned scope")
