"""Atomic one-time permission (local only, not deployed, no PC entry).

Predecessors card (Ganter pulse 809): one-time permission is consumed
by an atomic conditional operation BEFORE the effect, acceptance =
zero second effect. Issue creates an exclusive marker file; consume
atomically renames issued -> consumed, so exactly one racer wins,
reuse after restart is rejected because the consumed marker persists,
and the effect callback runs only after a successful consume.
"""
import hashlib
import os
import sys


class PermissionRefused(Exception):
    pass


def _fsync_dir(path):
    if sys.platform == "win32":
        # Windows refuses os.open(dir, O_RDONLY) (PermissionError,
        # device evidence 2027-01-01) and has no directory fsync;
        # NTFS journals the metadata change, and the marker file
        # itself is fsynced before close by the caller.
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AtomicPermission:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)

    def _paths(self, token_id):
        if not token_id or not isinstance(token_id, str):
            raise PermissionRefused("bad token")
        name = hashlib.sha256(token_id.encode()).hexdigest()
        return (os.path.join(self.dir, name + ".issued"),
                os.path.join(self.dir, name + ".consumed"))

    def issue(self, token_id):
        issued, consumed = self._paths(token_id)
        if os.path.exists(consumed):
            raise PermissionRefused("already consumed")
        try:
            fd = os.open(issued, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise PermissionRefused("already issued")
        os.fsync(fd)
        os.close(fd)
        _fsync_dir(self.dir)

    def consume(self, token_id, effect=None):
        """Atomically consume; run effect only for the single winner."""
        issued, consumed = self._paths(token_id)
        # Claim by exclusive creation of the consumed marker first:
        # exactly one racer can create it. Then remove issued.
        try:
            fd = os.open(consumed, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise PermissionRefused("already consumed")
        if not os.path.exists(issued):
            os.close(fd)
            os.unlink(consumed)
            raise PermissionRefused("never issued")
        os.fsync(fd)
        os.close(fd)
        try:
            os.unlink(issued)
        except FileNotFoundError:
            pass
        _fsync_dir(self.dir)
        if effect is not None:
            return effect()
        return True
