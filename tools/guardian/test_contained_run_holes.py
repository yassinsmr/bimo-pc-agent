"""Adversarial holes in contained_run (failing-first, 2027-01-01).

Holes hunted: malformed argv/timeout/grace/env/cwd accepted or
crashing after fork; subreaper failure ignored (orphans escape under
a false clear); stdin + parent env + inherited fds leaking to the
child; daemon forking during the final sweep escaping alive;
nonzero exit at the timeout boundary masked as ok; exception after
launch abandoning a live child under survivors=[]; warden killed or
stopped leaving the parent crashing or hanging forever; warden
SIGTERM letting a setsid grandchild escape; parent interrupt
abandoning warden+child; fork failure leaking pipe fds; pid-reuse
foreign kill; no resource limits on the child.
"""
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contained_run
from contained_run import run_contained

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))


def pid_alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


def wait_dead(pid, timeout=3.0):
    deadline = time.time() + timeout
    while pid_alive(pid) and time.time() < deadline:
        time.sleep(0.05)
    return not pid_alive(pid)


def kill_quiet(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except Exception:
        pass


@unittest.skipUnless(hasattr(os, "fork"), "Linux warden only")
class ValidationHoles(unittest.TestCase):
    def test_malformed_inputs_refused_before_fork_zero_effect(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "ran")
            good = [PY, "-c", f"open({marker!r},'w').write('x')"]
            bad_calls = [
                ("/bin/true", 5, 1.0),                    # bare string
                (b"/bin/true", 5, 1.0),                   # bare bytes
                ([PY, 3], 5, 1.0),                        # non-str item
                ([PY, "a\x00b"], 5, 1.0),                 # NUL in argv
                ([""], 5, 1.0),                           # empty argv0
                ([PY] * 300, 5, 1.0),                     # argv too long
                (good, math.nan, 1.0),                    # nan timeout
                (good, math.inf, 1.0),                    # inf timeout
                (good, -1, 1.0),                          # negative
                (good, True, 1.0),                        # bool timeout
                (good, "5", 1.0),                         # string timeout
                (good, 99999, 1.0),                       # unbounded timeout
                (good, 5, math.nan),                      # nan grace
                (good, 5, math.inf),                      # inf grace
                (good, 5, -0.5),                          # negative grace
                (good, 5, 3600),                          # unbounded grace
                (good, 5, "1"),                           # string grace
            ]
            for argv, timeout_s, grace_s in bad_calls:
                with self.assertRaises(ValueError, msg=f"{argv!r} {timeout_s!r} {grace_s!r}"):
                    run_contained(argv, timeout_s=timeout_s, grace_s=grace_s)
            self.assertFalse(os.path.exists(marker),
                             "malformed call still launched the child")

    def test_malformed_env_and_cwd_refused_zero_effect(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "ran")
            good = [PY, "-c", f"open({marker!r},'w').write('x')"]
            for kwargs in ({"env": {"A": 3}},
                           {"env": {"A=B": "x"}},
                           {"env": {"A": "x\x00y"}},
                           {"env": ["A=x"]},
                           {"cwd": os.path.join(d, "missing")},
                           {"cwd": marker},          # a file, not a dir
                           {"cwd": 3}):
                with self.assertRaises(ValueError, msg=repr(kwargs)):
                    run_contained(good, timeout_s=5, **kwargs)
            self.assertFalse(os.path.exists(marker))

    def test_fork_failure_leaks_no_pipe_fds(self):
        before = len(os.listdir("/proc/self/fd"))
        with mock.patch.object(os, "fork", side_effect=OSError("no fork")):
            with self.assertRaises(OSError):
                run_contained([PY, "-c", "pass"], timeout_s=5)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


@unittest.skipUnless(hasattr(os, "fork"), "Linux warden only")
class LeakHoles(unittest.TestCase):
    def test_child_stdin_is_devnull_not_parents(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "stdin.txt")
            read_fd, write_fd = os.pipe()
            os.write(write_fd, b"parent-secret-input")
            os.close(write_fd)
            saved = os.dup(0)
            try:
                os.dup2(read_fd, 0)
                r = run_contained(
                    [PY, "-c",
                     f"import sys;open({out!r},'w').write(sys.stdin.read())"],
                    timeout_s=5)
            finally:
                os.dup2(saved, 0)
                os.close(saved)
                os.close(read_fd)
            self.assertEqual(r["status"], "ok")
            self.assertEqual(open(out).read(), "",
                             "child read the parent's stdin")

    def test_parent_env_secret_not_leaked_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "env.txt")
            code = (f"import os;open({out!r},'w').write("
                    "os.environ.get('BIMO_HOLE_SECRET','absent'))")
            with mock.patch.dict(os.environ,
                                 {"BIMO_HOLE_SECRET": "s3cr3t-value"}):
                r = run_contained([PY, "-c", code], timeout_s=5)
            self.assertEqual(r["status"], "ok")
            self.assertEqual(open(out).read(), "absent",
                             "child inherited the parent's full env")
            # Explicit env is the caller's choice and passes through.
            r = run_contained([PY, "-c", code], timeout_s=5,
                              env={"BIMO_HOLE_SECRET": "chosen",
                                   "PATH": os.environ.get("PATH", "")})
            self.assertEqual(open(out).read(), "chosen")

    def test_warden_does_not_hold_parents_extra_fds(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "fds.txt")
            extra = os.open(os.path.join(d, "held"), os.O_CREAT | os.O_RDWR)
            try:
                code = (f"import os;open({out!r},'w').write("
                        "','.join(sorted(os.listdir("
                        "f'/proc/{os.getppid()}/fd'))))")
                r = run_contained([PY, "-c", code], timeout_s=5)
            finally:
                os.close(extra)
            self.assertEqual(r["status"], "ok")
            self.assertNotIn(str(extra), open(out).read().split(","),
                             "warden held a parent fd for the whole run")

    def test_child_resource_limits_set(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "limits.txt")
            code = (f"import resource,json;open({out!r},'w').write(json.dumps({{"
                    "'core': resource.getrlimit(resource.RLIMIT_CORE),"
                    "'cpu': resource.getrlimit(resource.RLIMIT_CPU),"
                    "'nofile': resource.getrlimit(resource.RLIMIT_NOFILE)}))")
            r = run_contained([PY, "-c", code], timeout_s=5, grace_s=1.0)
            self.assertEqual(r["status"], "ok")
            limits = json.loads(open(out).read())
            self.assertEqual(limits["core"][0], 0)
            self.assertGreater(limits["cpu"][1], 0,
                               "CPU hard limit must be finite")
            self.assertLessEqual(limits["cpu"][1], 30)
            self.assertLessEqual(limits["nofile"][1], 4096)

    def test_cwd_pinned_when_given(self):
        with tempfile.TemporaryDirectory() as d:
            r = run_contained(
                [PY, "-c", "open('relative-marker','w').write('x')"],
                timeout_s=5, cwd=d)
            self.assertEqual(r["status"], "ok")
            self.assertTrue(os.path.exists(os.path.join(d, "relative-marker")))


@unittest.skipUnless(hasattr(os, "fork"), "Linux warden only")
class EscapeHoles(unittest.TestCase):
    def test_subreaper_failure_refuses_before_launch(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "ran")
            real_prctl = contained_run._prctl

            def lying_prctl(option, arg):
                if option == contained_run._PR_SET_CHILD_SUBREAPER:
                    return False
                return real_prctl(option, arg)

            with mock.patch.object(contained_run, "_prctl", lying_prctl):
                r = run_contained(
                    [PY, "-c", f"open({marker!r},'w').write('x')"],
                    timeout_s=5)
            self.assertEqual(r["status"], "error")
            self.assertIn("subreaper", r.get("error", ""))
            self.assertFalse(os.path.exists(marker),
                             "child launched without subreaper containment")

    def test_daemon_forking_during_sweep_does_not_escape(self):
        # Main child exits ok leaving a daemon that keeps forking
        # sleepers. Killing only the daemon (the one direct adopted
        # child at sweep start) orphans its sleepers to init, alive.
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "sleepers")
            daemon = (
                "import os,time\n"
                "for _ in range(40):\n"
                "    pid=os.fork()\n"
                "    if pid==0:\n"
                f"        open({pidfile!r},'a').write(str(os.getpid())+'\\n')\n"
                "        time.sleep(60); os._exit(0)\n"
                "    time.sleep(0.05)\n"
                "time.sleep(60)\n")
            wrapper = (
                "import os,sys,time\n"
                "pid=os.fork()\n"
                "if pid: os._exit(0)\n"
                "os.setsid()\n"
                f"exec({daemon!r})\n")
            r = run_contained([PY, "-c", wrapper], timeout_s=5, grace_s=2.0)
            sleepers = []
            if os.path.exists(pidfile):
                sleepers = [int(x) for x in open(pidfile).read().split()]
            try:
                self.assertEqual(r["survivors"], [],
                                 f"survivors reported: {r}")
                for pid in sleepers:
                    self.assertTrue(wait_dead(pid),
                                    f"sleeper {pid} escaped alive")
            finally:
                for pid in sleepers:
                    kill_quiet(pid)

    def test_daemon_left_on_ok_exit_is_swept(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "daemon.pid")
            code = (
                "import os,time\n"
                "pid=os.fork()\n"
                "if pid: os._exit(0)\n"
                "os.setsid()\n"
                f"open({pidfile!r},'w').write(str(os.getpid()))\n"
                "time.sleep(60)\n")
            r = run_contained([PY, "-c", code], timeout_s=5)
            daemon = int(open(pidfile).read())
            try:
                self.assertEqual(r["status"], "ok")
                self.assertEqual(r["survivors"], [])
                self.assertTrue(wait_dead(daemon), "daemon survived ok exit")
            finally:
                kill_quiet(daemon)

    def test_warden_sigterm_kills_setsid_grandchild(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "pids")
            code = (
                "import os,subprocess,sys,time\n"
                "p=subprocess.Popen([sys.executable,'-c',"
                "'import time;time.sleep(60)'],start_new_session=True)\n"
                f"open({pidfile!r},'w').write("
                "f'{os.getppid()} {os.getpid()} {p.pid}')\n"
                "time.sleep(60)\n")
            result = {}
            t = threading.Thread(
                target=lambda: result.update(
                    run_contained([PY, "-c", code], timeout_s=30)),
                daemon=True)
            t.start()
            deadline = time.time() + 5
            while not os.path.exists(pidfile) and time.time() < deadline:
                time.sleep(0.05)
            warden, child, grandchild = (
                int(x) for x in open(pidfile).read().split())
            try:
                os.kill(warden, signal.SIGTERM)
                t.join(10)
                self.assertFalse(t.is_alive(), "run_contained hung")
                self.assertTrue(wait_dead(grandchild),
                                "setsid grandchild escaped warden SIGTERM")
                self.assertTrue(wait_dead(child))
                self.assertEqual(result.get("survivors"), [])
                self.assertIn(result.get("status"), ("stopped", "error"))
            finally:
                kill_quiet(grandchild)
                kill_quiet(child)
                kill_quiet(warden)

    def test_kill_verified_refuses_pid_reuse_identity_mismatch(self):
        sleeper = subprocess.Popen([PY, "-c", "import time;time.sleep(60)"])
        try:
            start = contained_run._start_time(sleeper.pid)
            self.assertIsNotNone(start)
            self.assertFalse(contained_run._kill_verified(
                sleeper.pid, start + 1, signal.SIGKILL),
                "signalled a pid whose start time did not match")
            self.assertTrue(pid_alive(sleeper.pid))
            self.assertTrue(contained_run._kill_verified(
                sleeper.pid, start, signal.SIGKILL))
            sleeper.wait(timeout=5)
        finally:
            kill_quiet(sleeper.pid)


@unittest.skipUnless(hasattr(os, "fork"), "Linux warden only")
class TerminalStateHoles(unittest.TestCase):
    def test_nonzero_exit_at_timeout_boundary_not_masked_ok(self):
        class FakeProc:
            pid = 999999  # not a real child; sweep must find nothing

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("fake", timeout)

            def poll(self):
                return 3

        with mock.patch.object(contained_run.subprocess, "Popen",
                               return_value=FakeProc()):
            r = run_contained([PY, "-c", "pass"], timeout_s=0.1)
        self.assertEqual(r["returncode"], 3)
        self.assertEqual(r["status"], "error",
                         "nonzero exit at timeout boundary masked as ok")

    def test_exception_after_launch_kills_child_not_false_clear(self):
        sleeper = subprocess.Popen([PY, "-c", "import time;time.sleep(60)"])

        class FakeProc:
            pid = sleeper.pid

            def wait(self, timeout=None):
                raise RuntimeError("wait exploded")

            def poll(self):
                # Not sleeper.poll(): the warden is not its parent, so
                # Popen.poll there would lie (ChildProcessError -> 0).
                return None if pid_alive(sleeper.pid) else -15

        try:
            with mock.patch.object(contained_run.subprocess, "Popen",
                                   return_value=FakeProc()):
                r = run_contained([PY, "-c", "pass"], timeout_s=5,
                                  grace_s=0.5)
            self.assertEqual(r["status"], "error")
            self.assertIn("wait exploded", r.get("error", ""))
            self.assertTrue(wait_dead(sleeper.pid),
                            "live child abandoned under survivors claim")
            self.assertEqual(r["survivors"], [])
        finally:
            kill_quiet(sleeper.pid)
            sleeper.wait(timeout=5)

    def test_warden_killed_parent_reports_error_not_crash(self):
        code = ("import os,signal,time;"
                "os.kill(os.getppid(), signal.SIGKILL);time.sleep(60)")
        r = run_contained([PY, "-c", code], timeout_s=10)
        self.assertEqual(r["status"], "error")
        self.assertIsNone(r["returncode"])
        self.assertIsNone(r["survivors"],
                          "survivors unknown after warden death, not []")

    def test_warden_stopped_parent_deadline_not_hang(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "pids")
            code = (
                "import os,signal,time\n"
                f"open({pidfile!r},'w').write("
                "f'{os.getppid()} {os.getpid()}')\n"
                "os.kill(os.getppid(), signal.SIGSTOP)\n"
                "time.sleep(60)\n")
            result = {}
            t = threading.Thread(
                target=lambda: result.update(run_contained(
                    [PY, "-c", code], timeout_s=0.5, grace_s=0.2)),
                daemon=True)
            t.start()
            t.join(12)
            warden = child = None
            if os.path.exists(pidfile):
                warden, child = (int(x) for x in open(pidfile).read().split())
            try:
                self.assertFalse(t.is_alive(),
                                 "parent hung forever on a stopped warden")
                self.assertEqual(result.get("status"), "error")
                self.assertIsNone(result.get("survivors"))
                if child:
                    self.assertTrue(wait_dead(child),
                                    "child left alive after parent deadline")
            finally:
                for pid in (warden, child):
                    if pid:
                        kill_quiet(pid)

    def test_parent_interrupt_cleans_up_warden_and_child(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "pids")
            code = (
                "import os,time\n"
                f"open({pidfile!r},'w').write("
                "f'{os.getppid()} {os.getpid()}')\n"
                "time.sleep(60)\n")

            def interrupting_select(*args, **kwargs):
                deadline = time.time() + 5
                while not os.path.exists(pidfile) and time.time() < deadline:
                    time.sleep(0.05)
                raise KeyboardInterrupt

            warden = child = None
            try:
                with mock.patch.object(contained_run.select, "select",
                                       interrupting_select):
                    with self.assertRaises(KeyboardInterrupt):
                        run_contained([PY, "-c", code], timeout_s=30)
                warden, child = (int(x) for x in open(pidfile).read().split())
                self.assertTrue(wait_dead(warden),
                                "warden abandoned after parent interrupt")
                self.assertTrue(wait_dead(child),
                                "child abandoned after parent interrupt")
            finally:
                for pid in (warden, child):
                    if pid:
                        kill_quiet(pid)

    def test_launch_failure_is_error_with_verified_no_survivors(self):
        r = run_contained(["/nonexistent/bimo-no-such-program"],
                          timeout_s=5)
        self.assertEqual(r["status"], "error")
        self.assertIsNone(r["returncode"])
        self.assertEqual(r["survivors"], [])
        self.assertTrue(r.get("error"))

    def test_stdout_stderr_flood_discarded(self):
        code = ("import sys;"
                "sys.stdout.write('x'*5000000);sys.stdout.flush();"
                "sys.stderr.write('y'*5000000);sys.stderr.flush()")
        started = time.time()
        r = run_contained([PY, "-c", code], timeout_s=10)
        self.assertEqual(r["status"], "ok")
        self.assertLess(time.time() - started, 8)

    def test_term_ignoring_child_escalates_to_kill(self):
        code = ("import signal,time;"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN);"
                "time.sleep(60)")
        r = run_contained([PY, "-c", code], timeout_s=0.5, grace_s=0.5)
        self.assertEqual(r["status"], "stopped")
        self.assertEqual(r["returncode"], -signal.SIGKILL)
        self.assertEqual(r["survivors"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
