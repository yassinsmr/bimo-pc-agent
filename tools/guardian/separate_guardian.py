"""Separate guardian authority (local only, not deployed, no PC entry).

Predecessors card (Ganter pulse 822): forged acceptance rejected,
zero second effect. The guardian is the only holder of the signing
key; the executor never sees it. It issues a signed acceptance bound
to the exact action fingerprint, generation, expiry and a one-time
nonce. Authorizing re-checks signature, exact scope (any widening
changes the fingerprint), expiry and generation monotonicity, then
atomically consumes the nonce BEFORE the effect runs, so a replay,
a forgery, an expired or old-generation acceptance never executes.
"""
import hashlib
import hmac
import json
import os
import secrets
import time

from atomic_permission import AtomicPermission, PermissionRefused


class GuardianRefused(Exception):
    pass


def fingerprint(action):
    return hashlib.sha256(
        json.dumps(action, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class SeparateGuardian:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self._key_path = os.path.join(directory, "guardian.key")
        self._gen_path = os.path.join(directory, "guardian.generation")
        if os.path.exists(self._key_path):
            with open(self._key_path, "rb") as fh:
                self._key = fh.read()
        else:
            self._key = secrets.token_bytes(32)
            fd = os.open(self._key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, self._key)
            os.fsync(fd)
            os.close(fd)
        self._permits = AtomicPermission(os.path.join(directory, "permits"))

    def _highest_generation(self):
        # Missing file = nothing issued yet (-1). A file that exists
        # but does not parse is corrupt state: fail closed, never
        # reset to -1, or an old generation becomes issuable again
        # (Ganter pulse 847 hole 1).
        try:
            with open(self._gen_path) as fh:
                raw = fh.read().strip()
        except FileNotFoundError:
            return -1
        try:
            value = int(raw)
        except ValueError:
            raise GuardianRefused("corrupt generation state; refusing")
        if value < 0 or str(value) != raw:
            raise GuardianRefused("corrupt generation state; refusing")
        return value

    @staticmethod
    def _check_generation(generation):
        if isinstance(generation, bool) or not isinstance(generation, int) \
                or generation < 0:
            raise GuardianRefused("invalid generation; refusing")

    def _record_generation(self, generation):
        tmp = self._gen_path + ".tmp"
        with open(tmp, "w") as fh:
            fh.write(str(generation))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._gen_path)

    def _sign(self, body):
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def issue(self, action, generation, ttl_s=60.0, now=None):
        now = time.time() if now is None else now
        self._check_generation(generation)
        if generation < self._highest_generation():
            raise GuardianRefused("old generation")
        nonce = secrets.token_hex(16)
        payload = {
            "fp": fingerprint(action),
            "gen": generation,
            "exp": now + ttl_s,
            "nonce": nonce,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        self._permits.issue(nonce)
        self._record_generation(max(generation, self._highest_generation()))
        return {"payload": payload, "sig": self._sign(body)}

    def authorize(self, token, action, generation, effect=None, now=None):
        """Verify + atomically consume before effect; refuse everything else."""
        now = time.time() if now is None else now
        self._check_generation(generation)
        try:
            payload, sig = token["payload"], token["sig"]
            body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        except (KeyError, TypeError):
            raise GuardianRefused("malformed acceptance")
        if not isinstance(sig, str) or not isinstance(payload, dict):
            raise GuardianRefused("malformed acceptance")
        if not hmac.compare_digest(sig, self._sign(body)):
            raise GuardianRefused("forged acceptance")
        if payload["fp"] != fingerprint(action):
            raise GuardianRefused("scope mismatch")
        if payload["gen"] != generation or generation < self._highest_generation():
            raise GuardianRefused("old generation")
        if now > payload["exp"]:
            raise GuardianRefused("expired acceptance")
        try:
            return self._permits.consume(payload["nonce"], effect=effect)
        except PermissionRefused as exc:
            raise GuardianRefused(str(exc))
