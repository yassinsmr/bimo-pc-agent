"""Acceptance: escape attempt fails, zero leftovers (Ganter pulse 830)."""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contained_run import ContainmentRefused, run_contained

PY = sys.executable


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


@unittest.skipUnless(hasattr(os, "fork"),
                     "contained_run warden is Linux-only; Windows "
                     "uses windows_containment job objects")
class ContainedRunTest(unittest.TestCase):
    def test_normal_exit(self):
        r = run_contained([PY, "-c", "pass"], timeout_s=5)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["survivors"], [])

    def test_setsid_grandchild_killed_on_stop(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "gc.pid")
            code = (
                "import os,time,subprocess,sys;"
                f"p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True);"
                f"open({pidfile!r},'w').write(str(p.pid));"
                "time.sleep(60)")
            r = run_contained([PY, "-c", code], timeout_s=1.5)
            self.assertEqual(r["status"], "stopped")
            self.assertEqual(r["survivors"], [])
            gc = int(open(pidfile).read())
            deadline = time.time() + 2
            while pid_alive(gc) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(pid_alive(gc), "setsid grandchild survived")

    def test_double_fork_orphan_killed_on_stop(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "orphan.pid")
            code = (
                "import os,time;"
                "pid=os.fork();"
                "os._exit(0) if pid else None;"
                "os.setsid();"
                "pid2=os.fork();"
                "os._exit(0) if pid2 else None;"
                f"open({pidfile!r},'w').write(str(os.getpid()));"
                "time.sleep(60)")
            # parent must stay alive so the stop path is what kills it
            wrapper = (
                "import subprocess,sys,time;"
                f"subprocess.Popen([sys.executable,'-c',{code!r}]);"
                "time.sleep(60)")
            r = run_contained([PY, "-c", wrapper], timeout_s=2.0)
            self.assertEqual(r["status"], "stopped")
            self.assertEqual(r["survivors"], [])
            orphan = int(open(pidfile).read())
            deadline = time.time() + 2
            while pid_alive(orphan) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(pid_alive(orphan), "double-fork orphan survived")


@unittest.skipUnless(sys.platform == "win32", "Windows refusal path")
class ContainedRunWindowsRefusalTest(unittest.TestCase):
    def test_refuses_cleanly_zero_effect_on_windows(self):
        with self.assertRaises(ContainmentRefused) as cm:
            run_contained([PY, "-c", "pass"], timeout_s=5)
        self.assertIn("windows_containment", str(cm.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)


