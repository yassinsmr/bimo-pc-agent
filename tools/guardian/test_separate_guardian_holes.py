"""Hole hunt 2027-01-02: separate guardian authority.

Confirmed failing-first against the pre-fix code:
- NaN/inf ttl or NaN now made an acceptance never expire; text
  ttl/now crashed with TypeError instead of a clean refusal.
- An empty or 1-byte key file (truncated/planted) was accepted,
  so anyone could re-sign a token for a wider scope.
- Lying str/int/float subclasses in the payload passed the
  scope, generation and expiry checks while serialising as the
  original signed values (scope widening, old generation and
  expired acceptance all executed).
- Non-ASCII signature and circular payload/action crashed with
  TypeError/ValueError instead of refusing.
- Fingerprint collisions: tuple vs list and int key vs text key
  hashed identically; NaN actions fingerprinted at all.
"""
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile

from separate_guardian import GuardianRefused, SeparateGuardian, fingerprint

ACTION = {"op": "read", "path": "x"}


def expect_refused(fn):
    try:
        fn()
    except GuardianRefused:
        return
    raise AssertionError("expected GuardianRefused")


class EvilStr(str):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


class EvilInt(int):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = int.__hash__


class EvilFloat(float):
    def __lt__(self, other):
        return False

    def __gt__(self, other):
        return False


def main():
    effects = []
    with tempfile.TemporaryDirectory() as d:
        g = SeparateGuardian(d)
        # 1 non-finite / non-positive / oversized ttl refused at issue,
        #   with no generation recorded as a side effect
        for bad_ttl in (float("nan"), float("inf"), -1.0, 0.0, 3601.0,
                        "60", True, EvilFloat(60.0)):
            expect_refused(lambda t=bad_ttl: g.issue(
                ACTION, 1, ttl_s=t, now=1000.0))
        assert not os.path.exists(os.path.join(d, "guardian.generation"))
        # 2 bad now refused cleanly at issue and at authorize
        for bad_now in (float("nan"), float("inf"), -1.0, "x", True,
                        EvilFloat(1001.0)):
            expect_refused(lambda n=bad_now: g.issue(ACTION, 1, now=n))
        tok = g.issue(ACTION, 1, ttl_s=10.0, now=1000.0)
        for bad_now in (float("nan"), float("inf"), "x", EvilFloat(1001.0)):
            expect_refused(lambda n=bad_now: g.authorize(
                tok, ACTION, 1, effect=lambda: effects.append("now"),
                now=n))
        assert effects == []
        # 3 clock rollback cannot stretch an acceptance past max ttl
        expect_refused(lambda: g.authorize(
            tok, ACTION, 1, effect=lambda: effects.append("rollback"),
            now=0.0))
        assert effects == []
        # valid token still works after all those refusals
        g.authorize(tok, ACTION, 1, effect=lambda: effects.append(1),
                    now=1005.0)
        assert effects == [1]
        # 4 lying payload subclasses: scope, generation, expiry
        tok = g.issue(ACTION, 1, now=1000.0)
        tok["payload"]["fp"] = EvilStr(tok["payload"]["fp"])
        expect_refused(lambda: g.authorize(
            tok, {"op": "delete", "path": "x"}, 1,
            effect=lambda: effects.append("evil-fp"), now=1001.0))
        tok = g.issue(ACTION, 1, now=1000.0)
        g.issue(ACTION, 5, now=1000.0)
        tok["payload"]["gen"] = EvilInt(1)
        expect_refused(lambda: g.authorize(
            tok, ACTION, 5, effect=lambda: effects.append("evil-gen"),
            now=1001.0))
        tok = g.issue(ACTION, 5, ttl_s=10.0, now=1000.0)
        tok["payload"]["exp"] = EvilFloat(tok["payload"]["exp"])
        expect_refused(lambda: g.authorize(
            tok, ACTION, 5, effect=lambda: effects.append("evil-exp"),
            now=10 ** 9))
        assert effects == [1], effects
        # 5 malformed tokens refuse cleanly, never crash
        expect_refused(lambda: g.authorize(
            {"payload": {"fp": "x", "gen": 5, "exp": 9e9, "nonce": "n"},
             "sig": "é" * 64}, ACTION, 5, now=1001.0))
        circular = {}
        circular["self"] = circular
        expect_refused(lambda: g.authorize(
            {"payload": circular, "sig": "0" * 64}, ACTION, 5, now=1001.0))
        expect_refused(lambda: g.authorize(
            {"payload": {"fp": "x"}, "sig": "0" * 64}, ACTION, 5,
            now=1001.0))
        expect_refused(lambda: g.authorize(
            {"payload": [], "sig": "0" * 64}, ACTION, 5, now=1001.0))
        expect_refused(lambda: g.authorize("nope", ACTION, 5, now=1001.0))
        # 6 fingerprint: strict plain JSON only, no collisions
        expect_refused(lambda: fingerprint({"a": (1, 2)}))
        expect_refused(lambda: fingerprint({1: "a"}))
        expect_refused(lambda: fingerprint({"a": float("nan")}))
        expect_refused(lambda: fingerprint({"a": float("inf")}))
        expect_refused(lambda: fingerprint(circular))
        expect_refused(lambda: fingerprint({"a": b"bytes"}))
        expect_refused(lambda: g.issue({"a": (1, 2)}, 5, now=1000.0))
        assert fingerprint(ACTION) == fingerprint(dict(ACTION))
        assert fingerprint({"a": 1}) != fingerprint({"a": True})
    # 7 empty / short / exposed key file refused at startup
    for key_bytes in (b"", b"k", b"x" * 31):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "guardian.key"), "wb") as fh:
                fh.write(key_bytes)
            expect_refused(lambda: SeparateGuardian(d))
    if sys.platform != "win32":
        with tempfile.TemporaryDirectory() as d:
            key_path = os.path.join(d, "guardian.key")
            with open(key_path, "wb") as fh:
                fh.write(b"x" * 32)
            os.chmod(key_path, 0o644)
            expect_refused(lambda: SeparateGuardian(d))
        # group/other-writable guardian directory: key/generation
        # files could be swapped, refuse like the permit directory
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o777)
            try:
                expect_refused(lambda: SeparateGuardian(d))
            finally:
                os.chmod(d, 0o700)
    # 8 a forged wider scope with a guessed empty key never runs
    with tempfile.TemporaryDirectory() as d:
        g = SeparateGuardian(d)
        tok = g.issue(ACTION, 1, now=1000.0)
        payload = dict(tok["payload"])
        payload["fp"] = fingerprint({"op": "delete", "path": "x"})
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        forged = {"payload": payload,
                  "sig": hmac.new(b"", body.encode(),
                                  hashlib.sha256).hexdigest()}
        expect_refused(lambda: g.authorize(
            forged, {"op": "delete", "path": "x"}, 1,
            effect=lambda: effects.append("forged"), now=1001.0))
        assert effects == [1]
    print("separate_guardian_holes 8/8")


if __name__ == "__main__":
    main()
