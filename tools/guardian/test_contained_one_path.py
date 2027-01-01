"""Acceptance for the merged stop path (2026-12-30 checkpoint).

Containment must live inside the one supervised path, not beside it:
a double-fork orphan is killed by the timeout stop, the ledger shows
intent -> started -> stop_requested -> end(stopped) with containment
and zero adopted survivors, and a clean exit that leaves an orphan
behind sweeps it too. Island replay from the ledger agrees.
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from durable_ledger import DurableLedger
from one_path import replay, run_one_path

PY = sys.executable


def pid_alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


def orphan_code(pidfile):
    return (
        "import os,time;"
        "pid=os.fork();"
        "os._exit(0) if pid else None;"
        "os.setsid();"
        "pid2=os.fork();"
        "os._exit(0) if pid2 else None;"
        f"open({pidfile!r},'w').write(str(os.getpid()));"
        "time.sleep(60)")


@unittest.skipUnless(hasattr(os, "fork"),
                     "double-fork orphan proof is Linux-only; "
                     "Windows containment is the job-object path below")
class ContainedOnePathTest(unittest.TestCase):
    def test_double_fork_orphan_killed_by_timeout_stop(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "orphan.pid")
            ledger = os.path.join(d, "ledger.jsonl")
            wrapper = (
                "import subprocess,sys,time;"
                f"subprocess.Popen([sys.executable,'-c',"
                f"{orphan_code(pidfile)!r}]);"
                "time.sleep(60)")
            result, feed = run_one_path(
                ledger, "escaper", [PY, "-c", wrapper],
                timeout_s=2.0, heat_c=60)
            self.assertEqual(result.status, "stopped")
            self.assertEqual(result.containment, "subreaper")
            self.assertEqual(result.survivors, [])
            records = DurableLedger.read(ledger)
            self.assertEqual(
                [(r["event"], r.get("status")) for r in records],
                [("intent", None), ("started", None),
                 ("stop_requested", None), ("end", "stopped")])
            end = records[-1]
            self.assertEqual(end["containment"], "subreaper")
            self.assertEqual(end["adopted_survivors"], [])
            self.assertEqual(feed.view()["state"], "stopped")
            self.assertEqual(replay(ledger).view()["state"], "stopped")
            with open(pidfile) as f:
                orphan = int(f.read())
            deadline = time.time() + 2
            while pid_alive(orphan) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(pid_alive(orphan),
                             "double-fork orphan survived the stop")

    def test_clean_exit_sweeps_leftover_orphan(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "orphan.pid")
            ledger = os.path.join(d, "ledger.jsonl")
            wrapper = (
                "import subprocess,sys,time;"
                f"subprocess.Popen([sys.executable,'-c',"
                f"{orphan_code(pidfile)!r}]);"
                "time.sleep(1.0)")
            result, feed = run_one_path(
                ledger, "leaver", [PY, "-c", wrapper],
                timeout_s=10, heat_c=60)
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.survivors, [])
            with open(pidfile) as f:
                orphan = int(f.read())
            deadline = time.time() + 2
            while pid_alive(orphan) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(pid_alive(orphan),
                             "leftover orphan survived clean exit")


@unittest.skipUnless(sys.platform == "win32",
                     "Windows job-object one-path proof")
class WindowsOnePathTest(unittest.TestCase):
    """On device: clean exit and timeout stop through the real job,
    suspended assign + resume + own wait handle, terminal records."""

    def test_clean_exit_windows_job(self):
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "ledger.jsonl")
            result, feed = run_one_path(
                ledger, "win-ok", [PY, "-c", "pass"],
                timeout_s=10, heat_c=60)
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.containment, "windows-job")
            records = DurableLedger.read(ledger)
            self.assertEqual(records[-1]["event"], "end")
            self.assertEqual(records[-1]["status"], "ok")

    def test_timeout_stop_windows_job(self):
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "ledger.jsonl")
            result, feed = run_one_path(
                ledger, "win-stop",
                [PY, "-c", "import time; time.sleep(60)"],
                timeout_s=1.0, heat_c=60)
            self.assertEqual(result.status, "stopped")
            self.assertEqual(result.containment, "windows-job")
            records = DurableLedger.read(ledger)
            self.assertEqual(
                [(r["event"], r.get("status")) for r in records],
                [("intent", None), ("started", None),
                 ("stop_requested", None), ("end", "stopped")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
