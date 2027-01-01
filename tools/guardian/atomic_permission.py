"""Atomic one-time permission (local only, not deployed, no PC entry).

Predecessors card (Ganter pulse 809): one-time permission is consumed
by an atomic conditional operation BEFORE the effect, acceptance =
zero second effect. Issue creates an exclusive marker file; consume
atomically claims the consumed marker, so exactly one racer wins,
reuse after restart is rejected because the consumed marker persists,
and the effect callback runs only after a successful consume.

Hole hunt 2027-01-01 (test_atomic_permission_holes.py): the permit
directory is part of the security boundary -- anyone who can write
it can delete the consumed marker and reuse a token -- so init
refuses a group/other-writable or foreign-owned directory (POSIX;
Windows ACLs are not checked, named boundary) and pins the
directory inode with a dir fd so a later symlink swap of the path
cannot redirect markers. A failed issue rolls its marker back (a
token the caller was told failed must not be consumable); a failed
consume after the claim burns the token (at-most-once: the effect
may never run, it never runs twice). A planted non-regular issued
marker (symlink etc.) is tamper evidence and burns the token.
"""
import hashlib
import os
import stat
import sys


class PermissionRefused(Exception):
    pass


def _fsync_dir(dir_fd):
    if sys.platform == "win32" or dir_fd is None:
        # Windows refuses os.open(dir, O_RDONLY) (PermissionError,
        # device evidence 2027-01-01) and has no directory fsync;
        # NTFS journals the metadata change, and the marker file
        # itself is fsynced before close by the caller.
        return
    os.fsync(dir_fd)


class AtomicPermission:
    def __init__(self, directory):
        self.dir = directory
        self._dir_fd = None
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise PermissionRefused("bad permit directory: %s" % exc)
        if sys.platform == "win32":
            if not os.path.isdir(directory):
                raise PermissionRefused("bad permit directory: not a directory")
            return
        # Pin the inode: every marker operation goes through this fd,
        # so swapping the path for a symlink later cannot redirect.
        try:
            fd = os.open(directory, os.O_RDONLY)
        except OSError as exc:
            raise PermissionRefused("bad permit directory: %s" % exc)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionRefused(
                    "bad permit directory: not a directory")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise PermissionRefused(
                    "bad permit directory: foreign owner")
            if st.st_mode & 0o022:
                raise PermissionRefused(
                    "bad permit directory: group/other-writable, "
                    "consumed markers could be deleted and reused")
        except BaseException:
            os.close(fd)
            raise
        self._dir_fd = fd

    def close(self):
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None

    def _names(self, token_id):
        if type(token_id) is not str or not token_id:
            raise PermissionRefused("bad token")
        try:
            raw = token_id.encode()
        except UnicodeEncodeError:
            raise PermissionRefused("bad token")
        name = hashlib.sha256(raw).hexdigest()
        return name + ".issued", name + ".consumed"

    def _open(self, name, flags):
        if self._dir_fd is not None:
            return os.open(name, flags, 0o600, dir_fd=self._dir_fd)
        return os.open(os.path.join(self.dir, name), flags, 0o600)

    def _unlink(self, name):
        if self._dir_fd is not None:
            os.unlink(name, dir_fd=self._dir_fd)
        else:
            os.unlink(os.path.join(self.dir, name))

    def _lstat(self, name):
        """lstat of a marker, or None if absent."""
        try:
            if self._dir_fd is not None:
                return os.stat(name, dir_fd=self._dir_fd,
                               follow_symlinks=False)
            return os.lstat(os.path.join(self.dir, name))
        except FileNotFoundError:
            return None

    def issue(self, token_id):
        issued, consumed = self._names(token_id)
        if self._lstat(consumed) is not None:
            raise PermissionRefused("already consumed")
        try:
            fd = self._open(issued, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise PermissionRefused("already issued")
        except OSError as exc:
            raise PermissionRefused("issue failed: %s" % exc)
        try:
            os.fsync(fd)
            os.close(fd)
            fd = None
            _fsync_dir(self._dir_fd)
        except OSError as exc:
            # Caller is told issue failed: the token must not be
            # consumable behind their back. Roll the marker back.
            if fd is not None:
                os.close(fd)
            try:
                self._unlink(issued)
            except OSError:
                pass
            raise PermissionRefused("issue failed: %s" % exc)

    def consume(self, token_id, effect=None):
        """Atomically consume; run effect only for the single winner."""
        issued, consumed = self._names(token_id)
        # Claim by exclusive creation of the consumed marker first:
        # exactly one racer can create it. Then remove issued.
        try:
            fd = self._open(consumed, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise PermissionRefused("already consumed")
        except OSError as exc:
            raise PermissionRefused("consume failed: %s" % exc)
        st = self._lstat(issued)
        if st is None:
            os.close(fd)
            try:
                self._unlink(consumed)
            except OSError:
                pass
            raise PermissionRefused("never issued")
        if not stat.S_ISREG(st.st_mode):
            # Planted symlink/device/etc. where our marker belongs:
            # tamper evidence. Keep the consumed marker (burn the
            # token) rather than rolling back to reusable.
            os.close(fd)
            raise PermissionRefused("issued marker tampered; token burned")
        try:
            os.fsync(fd)
            os.close(fd)
            fd = None
            try:
                self._unlink(issued)
            except FileNotFoundError:
                pass
            _fsync_dir(self._dir_fd)
        except OSError as exc:
            # Claim already made: token stays burned, effect never
            # runs. At-most-once holds; failure is named.
            if fd is not None:
                os.close(fd)
            raise PermissionRefused("consume failed: %s" % exc)
        if effect is not None:
            return effect()
        return True
