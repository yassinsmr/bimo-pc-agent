"""Durable append-only ledger (local slice, no PC entry, no execution).

Next hard piece from next-part-card-2026-12-28, after Ganter's predecessors
report (append-only framing, previous-hash linkage, sync before effect,
isolation of an incomplete tail).

Guarantees, each covered by tests:
- One writer only: the writer lock is an OS file lock (flock /
  msvcrt) held for the ledger's lifetime, so a live holder can never
  be stolen from on the strength of the pid text in the lock file,
  and the OS releases it if the writer dies. A lock file left by a
  dead writer (pid provably dead, or unreadable and old) is taken
  over and the takeover is logged in the chain; a live or
  unreadable-fresh lock still refuses. Pid reuse errs toward
  refusing, never toward stealing a live lock.
- Every record carries a sequence number, the previous record's
  hash and a UTC timestamp; any edit, deletion or reordering breaks
  verification, timestamps never run backwards, and a record after
  the first stamped one cannot drop its stamp. (Chains written
  before stamps existed still verify until their first stamped
  record.)
- Replay proves semantics, not just linkage: a forged-but-rehashed
  record cannot reopen a closed generation, write a second
  terminal, name an unknown generation, contradict its own
  status/error/returncode, or fake an internal recovery record.
  Internal events (ledger_recovery, stale_lock_recovered) are
  reserved: the live API cannot append them, and replay checks
  their exact shape.
- Live events are plain bounded data only (exact types, depth/node/
  string/int caps): a lying subclass key cannot smuggle a duplicate
  seq/gen/at past the reserved-key check, and what is checked is
  exactly what is recorded. Returned records are copies; mutating
  one cannot rewrite internal state.
- Append fsyncs the file (and the directory on creation) before
  returning, so a returned record survives a crash of this process.
  Before writing, append re-proves the file on disk still matches
  this instance's state under the ledger file lock: an external
  append/truncation while open refuses instead of forking or
  laundering the chain.
- A torn final write (crash mid-append) is detected on open, appends
  are refused while it stands, and recover_tail() quarantines
  exactly those bytes, truncates to the last good record and logs
  the recovery. Corruption anywhere else -- including a hash-valid
  but semantically impossible final record, or an overlong tail no
  legit record could have torn from -- is never auto-repaired:
  verification fails and recovery refuses, so tampering cannot be
  laundered into a "recovery". Recovery also refuses if the file
  changed since open, so it can never truncate a valid record that
  replaced the torn bytes behind its back.
- Quarantine files are created O_EXCL with a unique name, so a recovery
  can never overwrite quarantined evidence from an earlier crash.
- Generation fence (Ganter re-review, pulse 701): an intent record opens
  a generation (its own seq); append_generation() only accepts records
  for an open generation, a terminal record closes it, and any later
  record for that generation -- including a second terminal -- is
  refused. The fence is rebuilt from the chain on open, so it survives
  a restart. "gen" is a reserved key: plain append() cannot forge it.
  A clean rollback that deletes the terminal record is
  indistinguishable from a shorter history without an external head
  pin; while this instance is open such a change is refused, but a
  rollback completed before reopen cannot be detected by the chain
  alone."""
import copy
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone

GENESIS = "GENESIS"
_RESERVED = {"seq", "prev", "hash", "gen", "at"}
_INTERNAL_EVENTS = {"ledger_recovery", "stale_lock_recovered"}
MAX_DEPTH = 32
MAX_NODES = 10_000
MAX_STRING_CHARS = 16_384
MAX_TOTAL_CHARS = 262_144
MAX_KEY_CHARS = 256
MAX_REASON_CHARS = 4096
MAX_RECORD_BYTES = 2 * 1024 * 1024
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


class GenerationClosed(Exception):
    pass


class LedgerLocked(Exception):
    pass


class LedgerCorrupt(Exception):
    pass


def _canonical(rec):
    return json.dumps(rec, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(prev, rec_without_hash):
    return hashlib.sha256(prev.encode("utf-8") + b"\n"
                          + _canonical(rec_without_hash)).hexdigest()


def _encodable(text):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _plain_text(v, cap, newline=False):
    if type(v) is not str or len(v) > cap or not _encodable(v):
        return False
    for ch in v:
        o = ord(ch)
        if o == 127 or (o < 32 and not (newline and ch in "\n\t")):
            return False
    return True


def _sanitize_reason(v):
    text = v.encode("utf-8", "replace").decode("utf-8")
    text = "".join(ch if ch in "\n\t" or 32 <= ord(ch) != 127
                   else "?" for ch in text)
    if len(text) > MAX_REASON_CHARS:
        text = text[:MAX_REASON_CHARS - 16] + "...[truncated]"
    return text


def _plain_copy(v, depth=0, budget=None):
    """Exact-type bounded JSON copy or ValueError."""
    if budget is None:
        budget = [0, 0]  # nodes, total string chars
    budget[0] += 1
    if budget[0] > MAX_NODES or depth > MAX_DEPTH:
        raise ValueError("event exceeds plain-data caps")
    if v is None or type(v) is bool:
        return v
    if type(v) is int:
        if abs(v) >= 10 ** 19:
            raise ValueError("event int beyond ledger bound")
        return v
    if type(v) is float:
        if not math.isfinite(v):
            raise ValueError("non-finite float in event")
        return v
    if type(v) is str:
        budget[1] += len(v)
        if len(v) > MAX_STRING_CHARS or budget[1] > MAX_TOTAL_CHARS \
                or not _encodable(v):
            raise ValueError("event string beyond ledger bound")
        return v
    if type(v) is list:
        return [_plain_copy(x, depth + 1, budget) for x in v]
    if type(v) is dict:
        out = {}
        for k, x in v.items():
            if type(k) is not str or len(k) > MAX_KEY_CHARS \
                    or not _encodable(k):
                raise ValueError("event keys must be plain bounded text")
            out[k] = _plain_copy(x, depth + 1, budget)
        return out
    raise ValueError(f"event value of type {type(v).__name__} "
                     "is not plain data")


def _check_known_fields(rec):
    """Known keys only where live code writes them, never
    self-contradictory. Raises ValueError."""
    ev = rec.get("event")
    if not _plain_text(ev, 64) or not ev.strip():
        raise ValueError("event must be plain bounded text")
    only = {"status": {"end"}, "returncode": {"end"},
            "duration_ms": {"end"}, "error": {"end"},
            "job_error": {"end"}, "timeout_s": {"intent"},
            "argv0": {"intent"}, "card_pin": {"intent"},
            "card_step": {"intent"}, "pid": {"started"},
            "pid_start_time": {"started"},
            "reason": {"stop_requested", "end"}}
    for key, events in only.items():
        if key in rec and ev not in events:
            raise ValueError(f"{key} not allowed on {ev} record")
    if "task" in rec and (not _plain_text(rec["task"], 256)
                          or not rec["task"].strip()):
        raise ValueError("task must be plain bounded text")
    for key in ("error", "reason", "job_error"):
        if key in rec and rec[key] is not None and (
                not _plain_text(rec[key], MAX_REASON_CHARS,
                                newline=True)
                or not rec[key].strip()):
            raise ValueError(f"{key} must be plain bounded text")
    if ev == "end" and "status" in rec:
        status = rec["status"]
        if status not in ("ok", "stopped", "error"):
            raise ValueError("end status not a terminal status")
        if status == "ok" and rec.get("error"):
            raise ValueError("ok end carries an error")
        if status == "stopped" and (rec.get("error")
                                    or not rec.get("reason")):
            raise ValueError("stopped end without sole reason")
        rc = rec.get("returncode")
        if status == "ok" and rc not in (None, 0):
            raise ValueError("ok end with nonzero returncode")
        if status == "error" and rc == 0:
            raise ValueError("error end with zero returncode")
    if "returncode" in rec and rec["returncode"] is not None and (
            type(rec["returncode"]) is not int
            or abs(rec["returncode"]) >= 100_000):
        raise ValueError("returncode implausible")
    if "duration_ms" in rec and rec["duration_ms"] is not None:
        d = rec["duration_ms"]
        if type(d) not in (int, float) \
                or not 0 <= d <= 315_576_000_000 \
                or not math.isfinite(d):
            raise ValueError("duration_ms implausible")
    if "timeout_s" in rec:
        t = rec["timeout_s"]
        if type(t) not in (int, float) or not 0 <= t <= 31_536_000 \
                or not math.isfinite(t):
            raise ValueError("timeout_s implausible")
    if "pid" in rec and (type(rec["pid"]) is not int
                         or not 1 <= rec["pid"] <= 4194304):
        raise ValueError("pid implausible")
    if "pid_start_time" in rec and rec["pid_start_time"] is not None \
            and (type(rec["pid_start_time"]) is not int
                 or rec["pid_start_time"] < 0):
        raise ValueError("pid_start_time implausible")
    if "argv0" in rec and not _plain_text(rec["argv0"], 256):
        raise ValueError("argv0 must be plain bounded text")
    if "card_pin" in rec and (type(rec["card_pin"]) is not str
                              or not _HASH_RE.match(rec["card_pin"])):
        raise ValueError("card_pin must be a hash")
    if "card_step" in rec and not _plain_text(rec["card_step"], 256):
        raise ValueError("card_step must be plain bounded text")
    if "containment" in rec and not _plain_text(
            rec["containment"], 64):
        raise ValueError("containment must be plain bounded text")
    if "identity_verified" in rec \
            and type(rec["identity_verified"]) is not bool:
        raise ValueError("identity_verified must be a bool")
    if "group_survivors" in rec and rec["group_survivors"] is not None \
            and type(rec["group_survivors"]) is not bool:
        raise ValueError("group_survivors must be a bool or None")
    if "adopted_survivors" in rec \
            and rec["adopted_survivors"] is not None and (
                type(rec["adopted_survivors"]) is not list
                or any(type(p) is not int or not 1 <= p <= 4194304
                       for p in rec["adopted_survivors"])):
        raise ValueError("adopted_survivors must be a pid list or None")


def _validate_event(event, internal=False):
    """Plain bounded event copy, or ValueError. Exact types only:
    a subclass key must not slip a duplicate reserved key past the
    clash check, and tuples/nan/int-keys must not reload as
    something else while the hash still verifies."""
    if type(event) is not dict or not event:
        raise ValueError("event must be a non-empty plain dict")
    clash = _RESERVED & set(event)
    if clash:
        raise ValueError(f"reserved keys in event: {sorted(clash)}")
    # Error/reason text is sanitised+bounded instead of refused so a
    # hostile exception message can never eat a terminal record.
    event = dict(event)
    for key in ("error", "reason", "job_error"):
        if type(event.get(key)) is str:
            event[key] = _sanitize_reason(event[key])
    plain = _plain_copy(event)
    if plain.get("event") in _INTERNAL_EVENTS and not internal:
        raise ValueError(
            f"event {plain['event']!r} is internal to the ledger")
    _check_known_fields(plain)
    return plain


def _reject_constant(name):
    raise ValueError(f"non-JSON constant {name} in record")


def _parse_at(v):
    if type(v) is not str or len(v) > 64 \
            or not v.endswith("+00:00"):
        return None
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None \
            or dt.utcoffset().total_seconds() != 0:
        return None
    return dt


def _check_semantics(rec, path, open_gens, seen_at, last_at):
    """Raise ValueError if a hash-valid record could not have come
    from this module. Returns (seen_at, last_at)."""
    ev = rec.get("event")
    _check_known_fields(rec)
    # Whole-record plain bounds (replay values are JSON types, but
    # depth/size/int magnitude still need caps).
    _plain_copy({k: v for k, v in rec.items()
                 if k not in ("seq", "prev", "hash")})
    if "at" in rec:
        at = _parse_at(rec["at"])
        if at is None:
            raise ValueError("bad timestamp")
        if last_at is not None and at < last_at:
            raise ValueError("timestamp runs backwards")
        seen_at, last_at = True, at
    elif seen_at:
        raise ValueError("timestamp dropped after it appeared")
    if ev in _INTERNAL_EVENTS:
        if "gen" in rec:
            raise ValueError("internal record carries a gen")
        keys = set(rec) - {"seq", "prev", "hash", "at"}
        if ev == "stale_lock_recovered":
            if keys != {"event", "dead_pid"}:
                raise ValueError("stale_lock_recovered shape")
            pid = rec["dead_pid"]
            if type(pid) is not int \
                    or not (pid == -1 or 1 <= pid <= 4194304):
                raise ValueError("dead_pid implausible")
        else:
            if keys not in ({"event", "torn_bytes", "quarantine",
                             "recovered_to_seq"},
                            {"event", "torn_bytes", "quarantine",
                             "recovered_to_seq",
                             "stale_lock_dead_pid"}):
                raise ValueError("ledger_recovery shape")
            if type(rec["torn_bytes"]) is not int \
                    or not 1 <= rec["torn_bytes"] <= MAX_RECORD_BYTES:
                raise ValueError("torn_bytes implausible")
            if rec["recovered_to_seq"] != rec["seq"] - 1:
                raise ValueError("recovered_to_seq mismatch")
            pattern = re.escape(os.path.basename(path)) + \
                r"\.quarantine-" + str(rec["seq"]) + r"-\d+-\d+\Z"
            if type(rec["quarantine"]) is not str \
                    or not re.match(pattern, rec["quarantine"]):
                raise ValueError("quarantine name mismatch")
            pid = rec.get("stale_lock_dead_pid")
            if pid is not None and (type(pid) is not int
                                    or not (pid == -1
                                            or 1 <= pid <= 4194304)):
                raise ValueError("stale_lock_dead_pid implausible")
        return seen_at, last_at
    if ev == "intent":
        if "gen" in rec:
            raise ValueError("intent carries a gen")
        open_gens.add(rec["seq"])
    elif "gen" in rec:
        gen = rec["gen"]
        if type(gen) is not int or gen not in open_gens:
            raise ValueError(f"generation {gen!r} is not open")
        if ev == "end":
            open_gens.discard(gen)
    return seen_at, last_at


def _scan(path):
    """Return (records, good_bytes, tail_bytes, middle_error).

    good_bytes: offset just past the last valid record line.
    tail_bytes: raw bytes after good_bytes when only the final chunk
    is an incomplete write (torn tail); empty when the file is clean.
    middle_error: message when corruption cannot be a torn write --
    an invalid record followed by more data, a hash-valid record
    that breaks semantics, or an overlong chunk.
    """
    if not os.path.exists(path):
        return [], 0, b"", None
    size = os.path.getsize(path)
    records, prev, offset = [], GENESIS, 0
    open_gens, seen_at, last_at = set(), False, None
    with open(path, "rb") as f:
        while offset < size:
            chunk = f.readline(MAX_RECORD_BYTES + 2)
            if not chunk:
                break
            end = offset + len(chunk)
            is_last = end >= size
            if len(chunk) > MAX_RECORD_BYTES or (
                    len(chunk) == MAX_RECORD_BYTES
                    and not chunk.endswith(b"\n")):
                return records, offset, b"", \
                    f"record {len(records) + 1}: overlong record"
            if not chunk.endswith(b"\n"):
                # Final partial chunk: a torn write, however
                # complete the JSON looks -- it never proved it
                # landed (no terminating newline, no fsync return).
                return records, offset, chunk, None
            try:
                def _no_dupes(pairs):
                    keys = [k for k, _v in pairs]
                    if len(set(keys)) != len(keys):
                        raise ValueError("duplicate keys in record")
                    return dict(pairs)
                rec = json.loads(chunk.decode("utf-8"),
                                 object_pairs_hook=_no_dupes,
                                 parse_constant=_reject_constant)
                if type(rec) is not dict:
                    raise ValueError("record is not an object")
                h = rec["hash"]
                body = {k: v for k, v in rec.items() if k != "hash"}
                if type(rec["seq"]) is not int \
                        or rec["seq"] != len(records) + 1:
                    raise ValueError(
                        f"seq {rec['seq']} != {len(records) + 1}")
                if type(rec["prev"]) is not str \
                        or rec["prev"] != prev:
                    raise ValueError("prev does not match previous hash")
                if type(h) is not str or not _HASH_RE.match(h) \
                        or _digest(prev, body) != h:
                    raise ValueError("hash mismatch")
            except Exception as e:
                if is_last:
                    return records, offset, chunk, None
                return records, offset, b"", \
                    f"record {len(records) + 1}: {e}"
            # Hash-valid from here: semantic failure is forgery or
            # corruption, never a torn write, so it is not
            # recoverable even as the final record.
            try:
                seen_at, last_at = _check_semantics(
                    rec, path, open_gens, seen_at, last_at)
            except Exception as e:
                return records, offset, b"", \
                    f"record {len(records) + 1}: {e}"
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
    except OSError:
        return True
    return True


def _try_lock_fd(fd):
    """Non-blocking exclusive OS lock; True if acquired."""
    if sys.platform == "win32":
        try:
            import msvcrt
        except ImportError:
            return True  # simulated win32 off Windows: no OS lock
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    import fcntl
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _lock_fd_blocking(fd):
    if sys.platform == "win32":
        try:
            import msvcrt
        except ImportError:
            return  # simulated win32 off Windows: no OS lock
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_fd(fd):
    try:
        if sys.platform == "win32":
            try:
                import msvcrt
            except ImportError:
                return
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


class DurableLedger:
    def __init__(self, path):
        self._closed = False
        self._mutex = threading.RLock()
        self._lock_fd = None
        self.path = path
        self._lock_path = path + ".lock"
        self._stale_pid = self._acquire_lock()
        try:
            records, good, tail, middle = _scan(path)
            if middle:
                raise LedgerCorrupt(middle)
            self._records = records
            self._open_gens = set()
            self._last_at = None
            for r in records:
                if r.get("event") == "intent":
                    self._open_gens.add(r["seq"])
                elif r.get("event") == "end" and "gen" in r:
                    self._open_gens.discard(r["gen"])
                if "at" in r:
                    self._last_at = _parse_at(r["at"])
            self._good_bytes = good
            self._tail = tail
            self._prev = records[-1]["hash"] if records else GENESIS
            if not os.path.exists(path):
                open(path, "ab").close()
                self._fsync_dir()
            if self._stale_pid is not None and not self._tail:
                stale, self._stale_pid = self._stale_pid, None
                self._append_validated(_validate_event(
                    {"event": "stale_lock_recovered",
                     "dead_pid": stale}, internal=True))
        except Exception:
            self._release_lock()
            raise

    def _acquire_lock(self):
        """Hold the OS lock on the lock file; return the dead pid
        taken over, or None. Raises LedgerLocked when a live writer
        holds it, the pid text names a live process, or the lock is
        unreadable but fresh (a writer may be mid-creation)."""
        existed = os.path.exists(self._lock_path)
        fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        if not _try_lock_fd(fd):
            os.close(fd)
            raise LedgerLocked(
                f"a live writer holds {self._lock_path}; refusing")
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            raw = os.read(fd, 128).decode(
                "utf-8", "replace").strip()
            age = time.time() - os.fstat(fd).st_mtime
        except OSError:
            raw, age = "", 0
        stale = None
        if raw == "released" or (raw == "" and not existed):
            stale = None
        elif raw.isdigit() and 1 <= int(raw) <= 4194304:
            pid = int(raw)
            if _pid_alive(pid):
                _unlock_fd(fd); os.close(fd)
                raise LedgerLocked(
                    f"writer pid {pid} holds {self._lock_path}; "
                    "refusing")
            stale = pid
        elif age < 5:
            _unlock_fd(fd); os.close(fd)
            raise LedgerLocked(
                f"unreadable fresh lock {self._lock_path}; refusing")
        else:
            stale = -1
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, str(os.getpid()).encode())
        os.fsync(fd)
        self._lock_fd = fd
        return stale

    # -- lifecycle -----------------------------------------------------
    def _release_lock(self):
        fd, self._lock_fd = self._lock_fd, None
        if fd is None:
            return
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"released\n")
            os.fsync(fd)
        except OSError:
            pass
        _unlock_fd(fd)
        os.close(fd)

    def close(self):
        with self._mutex:
            self._closed = True
            self._release_lock()

    def _require_open(self):
        if self._closed:
            raise ValueError(
                "ledger is closed; refusing write that could "
                "interleave with the next writer")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _fsync_dir(self):
        if sys.platform == "win32":
            # Windows refuses os.open(dir, O_RDONLY) (PermissionError,
            # device evidence 2027-01-01) and has no directory fsync;
            # NTFS journals the metadata change and every record file
            # write is fsynced before append returns.
            return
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
    def _check_disk_matches(self):
        records, good, tail, middle = _scan(self.path)
        if middle:
            raise LedgerCorrupt(middle)
        last = records[-1]["hash"] if records else GENESIS
        if len(records) != len(self._records) or last != self._prev \
                or good != self._good_bytes or tail != self._tail:
            raise LedgerCorrupt(
                "ledger changed on disk since open; refusing to "
                "fork or launder the chain")

    def _write_locked(self, f, plain_event, gen=None):
        """Stamp, write and fsync one record. Caller holds the
        ledger file lock and has proved disk matches memory."""
        rec = dict(plain_event)
        if gen is not None:
            rec["gen"] = gen
        now = datetime.now(timezone.utc)
        if self._last_at is not None and now < self._last_at:
            now = self._last_at  # clock stepped back; never backdate
        rec["at"] = now.isoformat()
        rec["seq"] = len(self._records) + 1
        rec["prev"] = self._prev
        rec["hash"] = _digest(self._prev, rec)
        line = _canonical(rec) + b"\n"
        if len(line) > MAX_RECORD_BYTES:
            raise ValueError("record beyond size bound")
        created = self._good_bytes == 0 and not self._records
        f.seek(0, os.SEEK_END)
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
        if created:
            self._fsync_dir()
        self._records.append(rec)
        self._prev = rec["hash"]
        self._good_bytes += len(line)
        self._last_at = now
        if rec.get("event") == "intent":
            self._open_gens.add(rec["seq"])
        elif rec.get("event") == "end" and gen is not None:
            self._open_gens.discard(gen)
        return copy.deepcopy(rec)

    def _append_validated(self, plain_event, gen=None):
        with open(self.path, "a+b") as f:
            _lock_fd_blocking(f.fileno())
            try:
                self._check_disk_matches()
                if self._tail:
                    raise LedgerCorrupt(
                        "torn tail present; call recover_tail() "
                        "before appending")
                return self._write_locked(f, plain_event, gen)
            finally:
                _unlock_fd(f.fileno())

    def append(self, event):
        with self._mutex:
            self._require_open()
            if self._tail:
                raise LedgerCorrupt(
                    "torn tail present; call recover_tail() "
                    "before appending")
            return self._append_validated(_validate_event(event))

    def append_generation(self, gen, event, terminal=False):
        """Append a record fenced to an open generation.

        Refuses unknown or closed generations, so a stale supervisor
        from an earlier run cannot write into a finished task, and a
        task gets exactly one terminal ("end") record.
        """
        with self._mutex:
            self._require_open()
            if type(gen) is not int or gen not in self._open_gens:
                raise GenerationClosed(
                    f"generation {gen!r} is not open; refusing append")
            if type(terminal) is not bool:
                raise ValueError("terminal must be a bool")
            plain = _validate_event(event)
            name = plain.get("event")
            if terminal and name != "end":
                # The rebuilt fence only closes on "end"; a terminal
                # under another name reopened after restart (second
                # terminal).
                raise ValueError("terminal record must be event 'end'")
            if not terminal and name in ("end", "intent"):
                raise ValueError(
                    f"non-terminal generation record cannot be "
                    f"{name!r}")
            if self._tail:
                raise LedgerCorrupt(
                    "torn tail present; call recover_tail() "
                    "before appending")
            return self._append_validated(plain, gen=gen)

    def recover_tail(self):
        """Quarantine a torn final write; refuse anything else.

        Returns the quarantine path. The recovery itself is appended as a
        normal record, so the repair is part of the chain, not silent.
        """
        with self._mutex:
            self._require_open()
            if not self._tail:
                raise LedgerCorrupt("no torn tail to recover")
            with open(self.path, "r+b") as f:
                _lock_fd_blocking(f.fileno())
                try:
                    # Prove the torn bytes are still exactly the
                    # tail we saw at open before truncating
                    # anything: a valid record that replaced them
                    # behind our back must survive.
                    self._check_disk_matches()
                    quarantine = None
                    for n in range(100):
                        candidate = (
                            f"{self.path}.quarantine-"
                            f"{len(self._records) + 1}-"
                            f"{os.getpid()}-{n}")
                        try:
                            qfd = os.open(
                                candidate,
                                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                                0o600)
                        except FileExistsError:
                            continue
                        quarantine = candidate
                        break
                    if quarantine is None:
                        raise LedgerCorrupt(
                            "no free quarantine name; refusing")
                    with os.fdopen(qfd, "wb") as q:
                        q.write(self._tail)
                        q.flush()
                        os.fsync(q.fileno())
                    self._fsync_dir()  # quarantine entry must survive
                    f.truncate(self._good_bytes)
                    f.flush()
                    os.fsync(f.fileno())
                    torn = len(self._tail)
                    self._tail = b""
                    rec = {"event": "ledger_recovery",
                           "torn_bytes": torn,
                           "quarantine":
                               os.path.basename(quarantine),
                           "recovered_to_seq": len(self._records)}
                    if self._stale_pid is not None:
                        rec["stale_lock_dead_pid"] = self._stale_pid
                        self._stale_pid = None
                    self._write_locked(
                        f, _validate_event(rec, internal=True))
                    return quarantine
                finally:
                    _unlock_fd(f.fileno())

    # -- reading -------------------------------------------------------
    @staticmethod
    def verify(path):
        try:
            records, _good, tail, middle = _scan(path)
        except Exception as e:
            return False, f"unreadable: {e}", 0
        if middle:
            return False, middle, len(records)
        if tail:
            return False, f"torn tail: {len(tail)} bytes after " \
                          f"seq {len(records)}", len(records)
        return True, "ok", len(records)

    @staticmethod
    def read(path):
        ok, msg, _n = DurableLedger.verify(path)
        if not ok:
            raise LedgerCorrupt(msg)
        records, _g, _t, _m = _scan(path)
        return records
