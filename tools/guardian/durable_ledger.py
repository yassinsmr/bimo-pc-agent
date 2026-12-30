"""Durable append-only ledger (local slice, no PC entry, no execution).

Next hard piece from next-part-card-2026-12-28, after Ganter's predecessors
report (append-only framing, previous-hash linkage, sync before effect,
isolation of an incomplete tail).

Guarantees, each covered by test_durable_ledger.py:
- One writer only: an exclusive lock file refuses a second writer instead
  of interleaving records.
- Every record carries a sequence number and the previous record's hash;
  any edit, deletion or reordering breaks verification.
- Append fsyncs the file (and the directory on creation) before returning,
  so a returned record survives a crash of this process.
- A torn final write (crash mid-append) is detected on open, appends are
  refused while it stands, and recover_tail() quarantines exactly those
  bytes, truncates to the last good record and logs the recovery.
  Corruption anywhere else is never auto-repaired: verification fails and
  recovery refuses, so tampering cannot be laundered into a "recovery".
- A lock left by a dead writer (crash without close) does not brick the
  ledger: the lock carries the writer pid, a provably dead pid's lock is
  renamed aside (only one taker wins the rename) and the takeover is
  logged in the chain. A live or unreadable-fresh lock still refuses.
  Pid reuse errs toward refusing, never toward stealing a live lock.
- Quarantine files are created O_EXCL with a unique name, so a recovery
  can never overwrite quarantined evidence from an earlier crash.
- Generation fence (Ganter re-review, pulse 701): an intent record opens
  a generation (its own seq); append_generation() only accepts records
  for an open generation, a terminal record closes it, and any later
  record for that generation -- including a second terminal -- is
  refused. The fence is rebuilt from the chain on open, so it survives
  a restart. "gen" is a reserved key: plain append() cannot forge it.
"""
import hashlib
import json
import os
import time

GENESIS = "GENESIS"
_RESERVED = {"seq", "prev", "hash", "gen"}


class GenerationClosed(Exception):
    pass


class LedgerLocked(Exception):
    pass


class LedgerCorrupt(Exception):
    pass


def _canonical(rec):
    return json.dumps(rec, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def _digest(prev, rec_without_hash):
    return hashlib.sha256(prev.encode("utf-8") + b"\n"
                          + _canonical(rec_without_hash)).hexdigest()


def _scan(path):
    """Return (records, good_bytes, tail_bytes, middle_error).

    good_bytes: offset just past the last valid record line.
    tail_bytes: raw bytes after good_bytes when only the final chunk is
    invalid (torn write); empty when the file is clean.
    middle_error: message when an invalid record is followed by more data,
    or a valid-looking record breaks seq/prev/hash mid-file.
    """
    if not os.path.exists(path):
        return [], 0, b"", None
    with open(path, "rb") as f:
        raw = f.read()
    records, prev, offset = [], GENESIS, 0
    while offset < len(raw):
        nl = raw.find(b"\n", offset)
        end = len(raw) if nl == -1 else nl + 1
        chunk = raw[offset:end]
        is_last = end == len(raw)
        try:
            rec = json.loads(chunk.decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("record is not an object")
            h = rec["hash"]
            body = {k: v for k, v in rec.items() if k != "hash"}
            if rec["seq"] != len(records) + 1:
                raise ValueError(f"seq {rec['seq']} != {len(records) + 1}")
            if rec["prev"] != prev:
                raise ValueError("prev does not match previous hash")
            if _digest(prev, body) != h:
                raise ValueError("hash mismatch")
            if nl == -1:
                raise ValueError("record missing terminating newline")
        except Exception as e:
            if is_last:
                return records, offset, raw[offset:], None
            return records, offset, b"", f"record {len(records) + 1}: {e}"
        records.append(rec)
        prev = h
        offset = end
    return records, offset, b"", None


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class DurableLedger:
    def __init__(self, path):
        self.path = path
        self._lock_path = path + ".lock"
        self._stale_pid = self._acquire_lock()
        try:
            records, good, tail, middle = _scan(path)
            if middle:
                raise LedgerCorrupt(middle)
            self._records = records
            self._open_gens = set()
            for r in records:
                if r.get("event") == "intent":
                    self._open_gens.add(r["seq"])
                elif r.get("event") == "end" and "gen" in r:
                    self._open_gens.discard(r["gen"])
            self._good_bytes = good
            self._tail = tail
            self._prev = records[-1]["hash"] if records else GENESIS
            if not os.path.exists(path):
                open(path, "ab").close()
                self._fsync_dir()
            if self._stale_pid is not None and not self._tail:
                self.append({"event": "stale_lock_recovered",
                             "dead_pid": self._stale_pid})
        except Exception:
            self._release_lock()
            raise

    def _acquire_lock(self):
        """Create the lock file; return the dead pid taken over, or None.

        Raises LedgerLocked when a live writer holds it, or when the lock
        is unreadable but fresh (a writer may be mid-creation).
        """
        for _attempt in range(2):
            try:
                fd = os.open(self._lock_path,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "w") as f:
                    f.write(str(os.getpid()))
                    f.flush()
                    os.fsync(f.fileno())
                return getattr(self, "_taken_over_pid", None)
            # Lock exists: steal only from a provably dead writer.
            try:
                raw = open(self._lock_path).read().strip()
                age = time.time() - os.stat(self._lock_path).st_mtime
            except FileNotFoundError:
                continue  # released between checks; retry creation
            pid = int(raw) if raw.isdigit() else None
            if pid is not None and _pid_alive(pid):
                raise LedgerLocked(
                    f"writer pid {pid} holds {self._lock_path}; refusing")
            if pid is None and age < 5:
                raise LedgerLocked(
                    f"unreadable fresh lock {self._lock_path}; refusing")
            aside = f"{self._lock_path}.stale-{pid}-{os.getpid()}"
            try:
                os.rename(self._lock_path, aside)  # only one taker wins
            except FileNotFoundError:
                continue
            self._taken_over_pid = pid if pid is not None else -1
        raise LedgerLocked(f"could not acquire {self._lock_path}; refusing")

    # -- lifecycle -----------------------------------------------------
    def _release_lock(self):
        try:
            os.unlink(self._lock_path)
        except FileNotFoundError:
            pass

    def close(self):
        self._release_lock()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _fsync_dir(self):
        d = os.path.dirname(os.path.abspath(self.path))
        fd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- state ---------------------------------------------------------
    @property
    def tail_corrupt(self):
        return bool(self._tail)

    @property
    def count(self):
        return len(self._records)

    @property
    def last_hash(self):
        return self._prev

    # -- writing -------------------------------------------------------
    def append(self, event):
        if self._tail:
            raise LedgerCorrupt(
                "torn tail present; call recover_tail() before appending")
        if not isinstance(event, dict) or not event:
            raise ValueError("event must be a non-empty dict")
        clash = _RESERVED & event.keys()
        if clash:
            raise ValueError(f"reserved keys in event: {sorted(clash)}")
        rec = dict(event)
        rec["seq"] = len(self._records) + 1
        rec["prev"] = self._prev
        rec["hash"] = _digest(self._prev, rec)
        line = _canonical(rec) + b"\n"
        with open(self.path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._records.append(rec)
        self._prev = rec["hash"]
        self._good_bytes += len(line)
        if rec.get("event") == "intent":
            self._open_gens.add(rec["seq"])
        return rec

    def append_generation(self, gen, event, terminal=False):
        """Append a record fenced to an open generation.

        Refuses unknown or closed generations, so a stale supervisor
        from an earlier run cannot write into a finished task, and a
        task gets exactly one terminal ("end") record.
        """
        if gen not in self._open_gens:
            raise GenerationClosed(
                f"generation {gen} is not open; refusing append")
        rec_event = dict(event)
        rec_event["gen"] = gen
        # append() would reject the reserved key; write via the same
        # path with the fence key already vetted here.
        clash = (_RESERVED - {"gen"}) & rec_event.keys()
        if clash:
            raise ValueError(f"reserved keys in event: {sorted(clash)}")
        if self._tail:
            raise LedgerCorrupt(
                "torn tail present; call recover_tail() before appending")
        rec = dict(rec_event)
        rec["seq"] = len(self._records) + 1
        rec["prev"] = self._prev
        rec["hash"] = _digest(self._prev, rec)
        line = _canonical(rec) + b"\n"
        with open(self.path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._records.append(rec)
        self._prev = rec["hash"]
        self._good_bytes += len(line)
        if terminal:
            self._open_gens.discard(gen)
        return rec

    def recover_tail(self):
        """Quarantine a torn final write; refuse anything else.

        Returns the quarantine path. The recovery itself is appended as a
        normal record, so the repair is part of the chain, not silent.
        """
        if not self._tail:
            raise LedgerCorrupt("no torn tail to recover")
        quarantine = None
        for n in range(100):
            candidate = (f"{self.path}.quarantine-{len(self._records) + 1}"
                         f"-{os.getpid()}-{n}")
            try:
                fd = os.open(candidate,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                continue
            quarantine = candidate
            break
        if quarantine is None:
            raise LedgerCorrupt("no free quarantine name; refusing")
        with os.fdopen(fd, "wb") as f:
            f.write(self._tail)
            f.flush()
            os.fsync(f.fileno())
        self._fsync_dir()  # the quarantine entry itself must survive
        with open(self.path, "r+b") as f:
            f.truncate(self._good_bytes)
            f.flush()
            os.fsync(f.fileno())
        torn = len(self._tail)
        self._tail = b""
        rec = {"event": "ledger_recovery", "torn_bytes": torn,
               "quarantine": os.path.basename(quarantine),
               "recovered_to_seq": len(self._records)}
        if self._stale_pid is not None:
            rec["stale_lock_dead_pid"] = self._stale_pid
        self.append(rec)
        return quarantine

    # -- reading -------------------------------------------------------
    @staticmethod
    def verify(path):
        records, _good, tail, middle = _scan(path)
        if middle:
            return False, middle, len(records)
        if tail:
            return False, f"torn tail: {len(tail)} bytes after seq {len(records)}", len(records)
        return True, "ok", len(records)

    @staticmethod
    def read(path):
        ok, msg, _n = DurableLedger.verify(path)
        if not ok:
            raise LedgerCorrupt(msg)
        records, _g, _t, _m = _scan(path)
        return records
