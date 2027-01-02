"""Separate guardian authority (local only, not deployed, no PC entry).

Predecessors card (Ganter pulse 822): forged acceptance rejected,
zero second effect. The guardian is the only holder of the signing
key; the executor never sees it. It issues a signed acceptance bound
to the exact action fingerprint, generation, expiry and a one-time
nonce. Authorizing re-checks signature, exact scope (any widening
changes the fingerprint), expiry and generation monotonicity, then
atomically consumes the nonce BEFORE the effect runs, so a replay,
a forgery, an expired or old-generation acceptance never executes.

Hole hunt 2027-01-02 (test_separate_guardian_holes.py): NaN/inf ttl
or now made an acceptance never expire; an empty/short/exposed key
file was accepted and forgeable; lying str/int/float subclasses in
the payload passed scope/generation/expiry while serialising as the
signed values, so checks now run on the JSON re-parse (plain types
only); fingerprint collisions (tuple/list, int/text key, NaN) are
refused by strict plain-JSON validation; malformed tokens refuse
cleanly instead of crashing. Issue/authorize generation checks are
serialised with an exclusive lock file so a concurrent issue cannot
regress the recorded generation or slip an old generation past the
check; a stale lock fails closed with a named refusal. The effect
runs after the lock is released and the nonce is already burned.
"""
import hashlib
import hmac
import json
import math
import os
import secrets
import stat
import sys
import tempfile
import time

from atomic_permission import AtomicPermission, PermissionRefused

MAX_TTL_S = 3600.0
_LOCK_TIMEOUT_S = 5.0


class GuardianRefused(Exception):
    pass


def _plain_json(value, depth=0):
    """Exact plain-JSON types only: no subclasses, tuples, int keys,
    non-finite floats or circular structures (those collided or
    crashed the fingerprint before)."""
    if depth > 32:
        raise GuardianRefused("action too deep; refusing")
    t = type(value)
    if t is dict:
        for k, v in value.items():
            if type(k) is not str:
                raise GuardianRefused("action key not text; refusing")
            _plain_json(v, depth + 1)
    elif t is list:
        for v in value:
            _plain_json(v, depth + 1)
    elif t is str or t is bool or value is None:
        pass
    elif t is int:
        if value.bit_length() > 256:
            raise GuardianRefused("action integer too large; refusing")
    elif t is float:
        if not math.isfinite(value):
            raise GuardianRefused("action number not finite; refusing")
    else:
        raise GuardianRefused("action not plain JSON; refusing")


def fingerprint(action):
    _plain_json(action)
    try:
        body = json.dumps(action, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode()
    except (TypeError, ValueError):
        raise GuardianRefused("action not plain JSON; refusing")
    if len(body) > 65536:
        raise GuardianRefused("action too large; refusing")
    return hashlib.sha256(body).hexdigest()


def _check_time(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) \
            or value < 0:
        raise GuardianRefused("invalid %s; refusing" % name)
    return float(value)


class SeparateGuardian:
    def __init__(self, directory):
        self.dir = directory
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise GuardianRefused("bad guardian directory: %s" % exc)
        if sys.platform != "win32":
            # The directory holds the key and generation files: if
            # others can write it they can swap both (same boundary
            # as the permit directory). Windows ACLs not checked,
            # named boundary.
            try:
                st = os.stat(directory)
            except OSError as exc:
                raise GuardianRefused("bad guardian directory: %s" % exc)
            if not stat.S_ISDIR(st.st_mode):
                raise GuardianRefused("bad guardian directory: not a directory")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise GuardianRefused("bad guardian directory: foreign owner")
            if st.st_mode & 0o022:
                raise GuardianRefused(
                    "bad guardian directory: group/other-writable, "
                    "key and generation could be swapped")
        self._key_path = os.path.join(directory, "guardian.key")
        self._gen_path = os.path.join(directory, "guardian.generation")
        self._lock_path = os.path.join(directory, "guardian.lock")
        self._key = self._load_or_create_key()
        self._permits = AtomicPermission(os.path.join(directory, "permits"))

    def _load_or_create_key(self):
        try:
            st = os.lstat(self._key_path)
        except FileNotFoundError:
            st = None
        if st is not None:
            # Existing key must be a regular file, long enough, and
            # not exposed; a truncated/planted empty key made every
            # acceptance forgeable (hole hunt 2027-01-02).
            if not stat.S_ISREG(st.st_mode):
                raise GuardianRefused("corrupt key state; refusing")
            if sys.platform != "win32" and st.st_mode & 0o077:
                raise GuardianRefused("exposed key file; refusing")
            with open(self._key_path, "rb") as fh:
                key = fh.read()
            if len(key) < 32:
                raise GuardianRefused("corrupt key state; refusing")
            return key
        key = secrets.token_bytes(32)
        try:
            fd = os.open(self._key_path,
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            # Lost a creation race: the other file may still be
            # half-written; fail closed, caller retries.
            raise GuardianRefused("key creation raced; refusing")
        try:
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        return key

    def _locked(self):
        """Exclusive lock file serialising generation check/record
        and generation check/consume across processes. A stale lock
        (crash) fails closed after the timeout, named."""
        deadline = time.monotonic() + _LOCK_TIMEOUT_S
        while True:
            try:
                fd = os.open(self._lock_path,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                break
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise GuardianRefused(
                        "guardian lock held; refusing (stale lock?)")
                time.sleep(0.01)
        try:
            os.write(fd, str(os.getpid()).encode())
        finally:
            os.close(fd)
        return _Lock(self._lock_path)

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
        if type(generation) is not int or generation < 0:
            raise GuardianRefused("invalid generation; refusing")

    def _record_generation(self, generation):
        # Unique tmp name: a fixed name let concurrent writers
        # clobber each other and a planted symlink redirect the write.
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".generation-")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(str(generation))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._gen_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _sign(self, body):
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def issue(self, action, generation, ttl_s=60.0, now=None):
        now = time.time() if now is None else _check_time(now, "now")
        ttl = _check_time(ttl_s, "ttl")
        if ttl <= 0 or ttl > MAX_TTL_S:
            raise GuardianRefused("invalid ttl; refusing")
        self._check_generation(generation)
        fp = fingerprint(action)
        with self._locked():
            highest = self._highest_generation()
            if generation < highest:
                raise GuardianRefused("old generation")
            nonce = secrets.token_hex(16)
            payload = {
                "fp": fp,
                "gen": generation,
                "iat": now,
                "exp": now + ttl,
                "nonce": nonce,
            }
            body = json.dumps(payload, sort_keys=True,
                              separators=(",", ":"))
            # Record generation before issuing the permit: a failure
            # after this point only invalidates older acceptances
            # (safe direction), never leaves a consumable orphan.
            self._record_generation(max(generation, highest))
            try:
                self._permits.issue(nonce)
            except PermissionRefused as exc:
                raise GuardianRefused(str(exc))
            return {"payload": payload, "sig": self._sign(body)}

    def authorize(self, token, action, generation, effect=None, now=None):
        """Verify + atomically consume before effect; refuse everything else."""
        now = time.time() if now is None else _check_time(now, "now")
        self._check_generation(generation)
        if type(token) is not dict or set(token) != {"payload", "sig"}:
            raise GuardianRefused("malformed acceptance")
        sig = token["sig"]
        if type(sig) is not str:
            raise GuardianRefused("malformed acceptance")
        try:
            sig.encode("ascii")
        except UnicodeEncodeError:
            raise GuardianRefused("malformed acceptance")
        try:
            body = json.dumps(token["payload"], sort_keys=True,
                              separators=(",", ":"), allow_nan=False)
            # Checks run on the re-parse: plain types only, so a
            # lying subclass cannot pass scope/generation/expiry
            # while serialising as the signed values.
            payload = json.loads(body)
        except (TypeError, ValueError):
            raise GuardianRefused("malformed acceptance")
        if type(payload) is not dict or set(payload) != \
                {"fp", "gen", "iat", "exp", "nonce"}:
            raise GuardianRefused("malformed acceptance")
        if type(payload["fp"]) is not str or \
                type(payload["nonce"]) is not str or \
                type(payload["gen"]) is not int or \
                type(payload["exp"]) not in (int, float) or \
                not math.isfinite(payload["exp"]) or \
                type(payload["iat"]) not in (int, float) or \
                not math.isfinite(payload["iat"]):
            raise GuardianRefused("malformed acceptance")
        if not hmac.compare_digest(sig, self._sign(body)):
            raise GuardianRefused("forged acceptance")
        if payload["fp"] != fingerprint(action):
            raise GuardianRefused("scope mismatch")
        if payload["gen"] != generation:
            raise GuardianRefused("old generation")
        if now > payload["exp"]:
            raise GuardianRefused("expired acceptance")
        if payload["iat"] > now or payload["exp"] <= payload["iat"] or \
                payload["exp"] - payload["iat"] > MAX_TTL_S:
            # Issued in the future, clock rolled back before issue,
            # or a window longer than the max ttl: refuse.
            raise GuardianRefused("acceptance window invalid; refusing")
        with self._locked():
            if generation < self._highest_generation():
                raise GuardianRefused("old generation")
            try:
                self._permits.consume(payload["nonce"])
            except PermissionRefused as exc:
                raise GuardianRefused(str(exc))
        # Nonce already burned; effect runs outside the lock so it
        # may itself ask the guardian without deadlocking.
        if effect is not None:
            return effect()
        return True


class _Lock:
    def __init__(self, path):
        self._path = path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            os.unlink(self._path)
        except OSError:
            pass
        return False
