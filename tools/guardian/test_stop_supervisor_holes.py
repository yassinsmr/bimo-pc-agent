"""Adversarial holes in stop_supervisor (2026-12-31 checkpoint).

Failing-first cases, each proven by probe before the fix:
- timeout nan/inf/string/bool: nan and inf silently disable the stop
  (a sleeping child is never stopped), a string crashes AFTER intent
  and started with no terminal record.
- grace inf/nan/negative/huge: an unbounded grace hangs the sweep
  forever over a survivor instead of naming it.
- argv as a bare string: intent recorded with argv0 '' then a spawn
  error, instead of refusing before any record (zero effect).
- on_record raising on 'started': the child kept running unsupervised
  with intent+started and no end record. A projection callback must
  never abandon a live child.
- on_record raising on 'intent': no child may launch, and the ledger
  must still reach a terminal record.
- _group_survivors on PermissionError returned False (a false clear:
  the group exists, it is just not ours to signal).
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import DurableLedger
from stop_supervisor import run_supervised, _group_survivors

PY = sys.executable


def setup():
    d = tempfile.mkdtemp()
    return d, os.path.join(d, "ledger.jsonl")


def events(p):
    if not os.path.exists(p):
        return []
    return [r["event"] for r in DurableLedger.read(p)]


def _alive(pid):
    if sys.platform == "win32":
        from windows_containment import ProcessWaiter
        try:
            waiter = ProcessWaiter(pid)
        except Exception:
            return False
        try:
            return waiter.poll() is None
        finally:
            waiter.close()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True



def test_bad_timeout_refused_zero_effect():
    for bad in (float("nan"), float("inf"), -1, True, "5", None):
        _d, p = setup()
        with DurableLedger(p) as led:
            try:
                run_supervised(led, "t", [PY, "-c", "pass"],
                               timeout_s=bad)
                assert False, f"timeout {bad!r} accepted"
            except (ValueError, TypeError):
                pass
        assert events(p) == [], f"timeout {bad!r} left records"


def test_bad_grace_refused_zero_effect():
    for bad in (float("nan"), float("inf"), -1, True, "2", 3600):
        _d, p = setup()
        with DurableLedger(p) as led:
            try:
                run_supervised(led, "t", [PY, "-c", "pass"],
                               timeout_s=5, grace_s=bad)
                assert False, f"grace {bad!r} accepted"
            except (ValueError, TypeError):
                pass
        assert events(p) == [], f"grace {bad!r} left records"


def test_argv_string_refused_zero_effect():
    for bad in (PY + " -c pass", [], [PY, 42], None):
        _d, p = setup()
        with DurableLedger(p) as led:
            try:
                run_supervised(led, "t", bad, timeout_s=5)
                assert False, f"argv {bad!r} accepted"
            except (ValueError, TypeError):
                pass
        assert events(p) == [], f"argv {bad!r} left records"


def test_callback_failure_on_started_never_abandons_child():
    d, p = setup()
    pidfile = os.path.join(d, "child.pid")
    code = (f"import os, time; "
            f"open({pidfile!r}, 'w').write(str(os.getpid())); "
            "time.sleep(30)")

    def cb(rec):
        if rec["event"] == "started":
            raise RuntimeError("feed died")

    with DurableLedger(p) as led:
        try:
            run_supervised(led, "t", [PY, "-c", code], timeout_s=0.5,
                           grace_s=0.5, on_record=cb)
            assert False, "callback error swallowed"
        except RuntimeError:
            pass
    # supervision completed to a terminal record despite the callback
    assert events(p) == ["intent", "started", "stop_requested", "end"]
    cpid = int(open(pidfile).read())
    for _ in range(40):
        if not _alive(cpid):
            break
        time.sleep(0.1)
    assert not _alive(cpid), "child abandoned unsupervised"


def test_callback_failure_on_intent_launches_nothing():
    d, p = setup()
    effect = os.path.join(d, "effect.txt")
    code = f"open({effect!r}, 'w').write('ran')"

    def cb(rec):
        if rec["event"] == "intent":
            raise RuntimeError("feed died")

    with DurableLedger(p) as led:
        try:
            run_supervised(led, "t", [PY, "-c", code], timeout_s=5,
                           on_record=cb)
            assert False, "callback error swallowed"
        except RuntimeError:
            pass
    assert events(p) == ["intent", "end"]
    assert not os.path.exists(effect), "child launched after intent failure"


def test_group_survivors_permission_error_is_not_clear():
    class FakeProc:
        pid = 999999

    orig = getattr(os, "killpg", None)  # absent on Windows

    def deny(pid, sig):
        raise PermissionError("group exists, not ours")

    os.killpg = deny
    try:
        assert _group_survivors(FakeProc(), 0.1) is True
    finally:
        if orig is None:
            del os.killpg
        else:
            os.killpg = orig


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
