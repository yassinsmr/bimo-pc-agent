"""Adversarial holes in the offline gate (2027-01-01).

Probe against head 5fcdd2c: every evasion below passed the gate's
static import audit (banned-root list only, top-level scan), and
_socket.socket / getnameinfo / getservbyname bypassed the dynamic
block. Child processes do not inherit the patches at all (loopback
connect from a shadow-style child succeeded under the block) --
that boundary is pinned here so the gate never claims it: the
gate covers guardian's own code, not the operator task child,
which stays execution-disabled by default.
"""
import _socket
import os
import socket
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_offline_no_network import (
    HERE, audit_source, audit_tree, network_blocked)


def flagged(source):
    return audit_source("sample.py", source)


class StaticEvasionsFlagged(unittest.TestCase):
    def assertFlagged(self, source):
        self.assertNotEqual(flagged(source), [], source)

    def test_dynamic_imports(self):
        self.assertFlagged("x = __import__('socket')")
        self.assertFlagged(
            "import importlib\n"
            "x = importlib.import_module('urllib.request')")
        self.assertFlagged("import runpy")
        self.assertFlagged("eval(\"__import__('socket')\")")
        self.assertFlagged("exec('import socket')")

    def test_private_and_other_network_modules(self):
        for src in ("import _socket", "import _ssl",
                    "import asyncio", "import xmlrpc.client",
                    "import socketserver", "import webbrowser",
                    "import urllib3", "import wsgiref.simple_server",
                    "from multiprocessing.connection import Client",
                    "from multiprocessing import connection",
                    "from . import socket"):
            self.assertFlagged(src)

    def test_subprocess_network_tools_and_shell(self):
        self.assertFlagged(
            "import subprocess\n"
            "subprocess.run(['curl', 'https://example.invalid'])")
        self.assertFlagged(
            "import subprocess\n"
            "subprocess.run(['powershell', '-c',"
            " 'Invoke-WebRequest https://example.invalid'])")
        self.assertFlagged(
            "import os\nos.system('wget https://example.invalid')")
        self.assertFlagged("import os\nos.popen('ping example.invalid')")

    def test_ctypes_network_libraries(self):
        self.assertFlagged("import ctypes\nctypes.WinDLL('ws2_32')")
        self.assertFlagged("import ctypes\nctypes.CDLL('libcurl.so.4')")
        self.assertFlagged(
            "import ctypes\nctypes.windll.wininet.InternetOpenW(0,0,0,0,0)")
        self.assertFlagged("import ctypes\nctypes.CDLL(name)")

    def test_test_module_laundering(self):
        self.assertFlagged("import test_offline_no_network")

    def test_subdirectory_modules_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "sub"))
            with open(os.path.join(d, "sub", "evil.py"), "w") as f:
                f.write("import socket\n")
            self.assertNotEqual(audit_tree(d), [])

    def test_legit_guardian_shapes_pass(self):
        for src in (
                "import subprocess\nsubprocess.Popen(argv)",
                "import ctypes\nctypes.WinDLL('kernel32')",
                "import ctypes\nctypes.CDLL('libc.so.6')",
                "import multiprocessing as mp\n"
                "ctx = mp.get_context('fork')\na, b = ctx.Pipe()",
                "import re\nre.compile('x')",
                "from . import one_path"):
            self.assertEqual(flagged(src), [], src)

    def test_real_guardian_tree_clean(self):
        self.assertEqual(audit_tree(HERE), [])


class DynamicBlockHoles(unittest.TestCase):
    def test_private_socket_and_resolvers_blocked(self):
        with network_blocked():
            with self.assertRaises(AssertionError):
                _socket.socket()
            with self.assertRaises(AssertionError):
                socket.getnameinfo(("127.0.0.1", 80), 0)
            with self.assertRaises(AssertionError):
                socket.getservbyname("http")
            with self.assertRaises(AssertionError):
                socket.create_server(("127.0.0.1", 0))

    def test_child_does_not_inherit_block_boundary(self):
        # Pins the honest scope: patches are in-process only. The
        # task child is operator argv, execution-disabled by
        # default; the gate must never claim child offline proof.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            with network_blocked():
                r = subprocess.run(
                    [sys.executable, "-c",
                     "import socket;"
                     f"socket.create_connection(('127.0.0.1',{port}),2)"],
                    capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
