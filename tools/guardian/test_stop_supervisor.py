import os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(__file__))
from durable_ledger import DurableLedger, GenerationClosed
from stop_supervisor import run_supervised, _identity_matches, _proc_start_time

PY = sys.executable

def setup():
    d = tempfile.mkdtemp()
    return d, os.path.join(d, "ledger.jsonl")

def events(p):
    return [(r["event"], r.get("status")) for r in DurableLedger.read(p)]

def test_clean_run_recorded():
    _d, p = setup()
    with DurableLedger(p) as led:
        r = run_supervised(led, "quick", [PY, "-c", "pass"], timeout_s=10)
    assert r.status == "ok" and r.returncode == 0
    assert events(p) == [("intent", None), ("started", None), ("end", "ok")]

def test_failure_recorded_no_stop():
    _d, p = setup()
    with DurableLedger(p) as led:
        r = run_supervised(led, "boom",
                           [PY, "-c", "raise SystemExit(3)"], timeout_s=10)
    assert r.status == "error" and r.returncode == 3
    assert events(p) == [("intent", None), ("started", None), ("end", "error")]

def test_long_blocking_task_stopped_no_second_effect():
    d, p = setup()
    effect = os.path.join(d, "effect.txt")
    code = (f"import time; time.sleep(30); "
            f"open({effect!r}, 'w').write('late')")
    with DurableLedger(p) as led:
        r = run_supervised(led, "stuck", [PY, "-c", code],
                           timeout_s=0.5, grace_s=2)
    assert r.status == "stopped" and "timeout" in r.reason
    assert r.duration_ms < 10000  # stopped, did not wait out the sleep
    assert events(p) == [("intent", None), ("started", None),
                         ("stop_requested", None), ("end", "stopped")]
    time.sleep(0.3)
    assert not os.path.exists(effect)  # no effect after the stop

def test_sigterm_ignoring_task_killed():
    d, p = setup()
    effect = os.path.join(d, "effect.txt")
    code = ("import signal, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"time.sleep(30); open({effect!r}, 'w').write('late')")
    with DurableLedger(p) as led:
        r = run_supervised(led, "stubborn", [PY, "-c", code],
                           timeout_s=0.5, grace_s=0.5)
    assert r.status == "stopped"
    # POSIX escalation is SIGKILL (-9); Windows job terminate
    # reports its exit code (1), never a signal number.
    assert r.returncode == (1 if sys.platform == "win32" else -9)
    assert not os.path.exists(effect)

def test_spawn_failure_recorded():
    _d, p = setup()
    with DurableLedger(p) as led:
        try:
            run_supervised(led, "missing", ["/nonexistent/binary-xyz"],
                           timeout_s=5)
            assert False
        except FileNotFoundError:
            pass
    assert events(p) == [("intent", None), ("end", "error")]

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


def test_setsid_grandchild_stopped_too():
    d, p = setup()
    pidfile = os.path.join(d, "grandchild.pid")
    # POSIX escape is setsid; on Windows the grandchild simply
    # spawns inside the job and TerminateJobObject must sweep it.
    escape = "" if sys.platform == "win32" else "os.setsid(); "
    grandchild = ("import os, time; " + escape +
                  f"open({pidfile!r}, 'w').write(str(os.getpid())); "
                  "time.sleep(30)")
    code = (f"import subprocess, sys, time; "
            f"subprocess.Popen([sys.executable, '-c', {grandchild!r}]); "
            "time.sleep(30)")
    with DurableLedger(p) as led:
        r = run_supervised(led, "escape", [PY, "-c", code],
                           timeout_s=1.0, grace_s=1)
    assert r.status == "stopped"
    gpid = int(open(pidfile).read())
    for _ in range(40):
        if not _alive(gpid):
            break
        time.sleep(0.1)
    assert not _alive(gpid), "setsid grandchild survived the stop"
    end = DurableLedger.read(p)[-1]
    # No process groups on Windows: unknown (None), never False.
    assert end["group_survivors"] is (
        None if sys.platform == "win32" else False)

def test_supervisor_death_kills_child():
    import signal, subprocess
    d, p = setup()
    pidfile = os.path.join(d, "child.pid")
    child = (f"import os, time; "
             f"open({pidfile!r}, 'w').write(str(os.getpid())); "
             "time.sleep(30)")
    helper = os.path.join(d, "helper.py")
    here = os.path.dirname(os.path.abspath(__file__))
    open(helper, "w").write(
        f"import sys; sys.path.insert(0, {here!r})\n"
        "from durable_ledger import DurableLedger\n"
        "from stop_supervisor import run_supervised\n"
        f"with DurableLedger({p!r}) as led:\n"
        f"    run_supervised(led, 'orphan', [sys.executable, '-c', "
        f"{child!r}], timeout_s=60)\n")
    sup = subprocess.Popen([PY, helper])
    try:
        for _ in range(50):
            if os.path.exists(pidfile):
                break
            time.sleep(0.1)
        cpid = int(open(pidfile).read())
        assert _alive(cpid)
        # Supervisor dies hard: SIGKILL on POSIX (PDEATHSIG kills
        # the child), TerminateProcess on Windows (job handle
        # closes with the process, KILL_ON_JOB_CLOSE sweeps).
        if sys.platform == "win32":
            sup.kill()
        else:
            sup.send_signal(signal.SIGKILL)
        sup.wait()
        for _ in range(50):
            if not _alive(cpid):
                break
            time.sleep(0.1)
        assert not _alive(cpid), "child orphaned after supervisor death"
    finally:
        if sup.poll() is None:
            sup.kill(); sup.wait()

def test_generation_fence_single_terminal():
    _d, p = setup()
    with DurableLedger(p) as led:
        run_supervised(led, "quick", [PY, "-c", "pass"], timeout_s=10)
        gen = DurableLedger.read(p)[0]["seq"]
        for terminal in (False, True):
            try:
                led.append_generation(gen, {"event": "end"}, terminal=terminal)
                assert False, "append after terminal accepted"
            except GenerationClosed:
                pass
        try:
            led.append_generation(9999, {"event": "end"}, terminal=True)
            assert False, "unknown generation accepted"
        except GenerationClosed:
            pass
        try:
            led.append({"event": "end", "gen": gen})
            assert False, "plain append forged gen"
        except ValueError:
            pass
    # fence rebuilt from chain after reopen: still closed
    with DurableLedger(p) as led:
        try:
            led.append_generation(gen, {"event": "end"}, terminal=True)
            assert False, "closed generation reopened after restart"
        except GenerationClosed:
            pass

def test_started_record_binds_pid_identity():
    _d, p = setup()
    with DurableLedger(p) as led:
        run_supervised(led, "quick", [PY, "-c", "pass"], timeout_s=10)
    recs = DurableLedger.read(p)
    started = [r for r in recs if r["event"] == "started"][0]
    assert started["gen"] == recs[0]["seq"]
    assert isinstance(started["pid"], int)
    if sys.platform == "win32":
        # No /proc identity on Windows: recorded honestly as None,
        # and identity matching never claims a bare pid.
        assert started["pid_start_time"] is None
        assert _proc_start_time(os.getpid()) is None
        assert not _identity_matches(os.getpid(), 12345)
        assert not _identity_matches(os.getpid(), None)
        return
    assert isinstance(started["pid_start_time"], int)
    # identity check: own pid matches its real start time, not a fake one
    assert _identity_matches(os.getpid(), _proc_start_time(os.getpid()))
    assert not _identity_matches(os.getpid(), _proc_start_time(os.getpid()) + 1)
    assert not _identity_matches(os.getpid(), None)

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed")
