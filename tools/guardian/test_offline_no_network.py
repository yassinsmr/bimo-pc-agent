"""Offline gate: guardian works with network APIs blocked.

Audit (2027-01-01): no guardian module imports socket/urllib/
requests/http/ssl or any network client; no URLs, no curl/wget,
no proxy env use. Durations/freshness/heat use time.monotonic;
wall clock only stamps ledger records, expiry dates and lock age,
so no NTP/time-sync dependency for correctness of a run.

This test proves it dynamically: socket creation, DNS and HTTP
entry points raise, proxy env vars are removed, and still the
runner (default refusal + shadow run), portable bundle
build+verify, and rebuild-from-ledger all succeed. A static AST
audit pins the import surface so a future network import fails
here first, not on the device with Wi-Fi off.

Scope, named honestly (hole hunt 2027-01-01): the patches are
in-process only and do NOT inherit into the shadow task child;
that child is operator argv, execution-disabled by default, and
this gate claims guardian's own code is offline, never that the
task child is. The static audit therefore also bans the routes
around the import list: dynamic import, private network modules,
subprocess network tools, shell-out, and ctypes network DLLs.
"""
import _socket
import ast
import contextlib
import http.client
import json
import os
import re
import socket
import sys
import tempfile
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import one_path_runner as runner
import portable_bundle as bundle
from island_feed import IslandFeed
from one_path import rebuild_state

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = "0" * 40
CARD = {"part": "offline", "scope": ["run-child"],
        "steps": {"child": {"requires": "ready"}}}

BANNED_IMPORT_ROOTS = {
    "socket", "urllib", "requests", "http", "ssl", "ftplib",
    "smtplib", "telnetlib", "poplib", "imaplib", "nntplib",
    "websocket", "websockets", "aiohttp", "httpx",
    # Private twins and other network-capable stdlib/clients.
    "_socket", "_ssl", "asyncio", "xmlrpc", "socketserver",
    "webbrowser", "wsgiref", "urllib3", "dns", "paramiko",
    "grpc", "pycurl", "curl_cffi", "socketio", "paho",
    "redis", "boto3", "openai", "anthropic", "ntplib",
    # Dynamic-import machinery: no legitimate guardian use.
    "importlib", "runpy", "pkgutil",
}
# Dotted paths banned under an otherwise allowed root:
# multiprocessing Pipe (local fd) is used, its TCP-capable
# connection submodule is not.
BANNED_DOTTED_IMPORTS = {"multiprocessing.connection"}
# Native libraries guardian legitimately loads; anything else
# (ws2_32, wininet, libcurl, a computed name) fails the gate.
ALLOWED_NATIVE_LIBS = {"libc.so.6", "kernel32"}
NETWORK_TOOLS = {
    "curl", "wget", "powershell", "pwsh", "certutil",
    "bitsadmin", "nslookup", "ping", "ftp", "telnet", "ssh",
    "scp", "sftp", "nc", "ncat", "netcat", "aria2c",
}
NETWORK_CMDLETS = ("invoke-webrequest", "invoke-restmethod",
                   "start-bitstransfer")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://")
_BANNED_CALLS = {"__import__", "eval", "exec", "compile"}
_CTYPES_LOADERS = {"CDLL", "WinDLL", "PyDLL", "OleDLL"}
_CTYPES_SHORTCUTS = {"windll", "cdll", "pydll", "oledll"}


def _check_dotted(name, dotted, offenders):
    root = dotted.split(".")[0]
    if root in BANNED_IMPORT_ROOTS:
        offenders.append(f"{name}: imports {dotted}")
    elif any(dotted == b or dotted.startswith(b + ".")
             for b in BANNED_DOTTED_IMPORTS):
        offenders.append(f"{name}: imports {dotted}")
    elif root.startswith("test_"):
        # Test files may import socket; guardian code importing
        # one would launder that surface into the runtime.
        offenders.append(f"{name}: imports test module {dotted}")


def audit_source(name, source):
    """Static offline audit of one guardian module's source."""
    offenders = []
    tree = ast.parse(source, filename=name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _check_dotted(name, alias.name, offenders)
        elif isinstance(node, ast.ImportFrom):
            if node.level and not node.module:
                for alias in node.names:
                    _check_dotted(name, alias.name, offenders)
            elif node.module:
                _check_dotted(name, node.module, offenders)
                for alias in node.names:
                    _check_dotted(
                        name, f"{node.module}.{alias.name}",
                        offenders)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) \
                    and func.id in _BANNED_CALLS:
                offenders.append(f"{name}: calls {func.id}")
            elif isinstance(func, ast.Attribute):
                if func.attr in ("system", "popen") and isinstance(
                        func.value, ast.Name) \
                        and func.value.id == "os":
                    offenders.append(f"{name}: calls os.{func.attr}")
                elif func.attr in _CTYPES_LOADERS:
                    arg = node.args[0] if node.args else None
                    lib = arg.value if isinstance(
                        arg, ast.Constant) else None
                    if lib not in ALLOWED_NATIVE_LIBS:
                        offenders.append(
                            f"{name}: loads native lib {lib!r}")
        elif isinstance(node, ast.Attribute) \
                and node.attr in _CTYPES_SHORTCUTS:
            offenders.append(f"{name}: uses ctypes.{node.attr}")
        elif isinstance(node, ast.Constant) \
                and isinstance(node.value, str):
            text = node.value.strip()
            low = text.lower()
            first = low.split()[0] if low.split() else ""
            tool = os.path.basename(first).removesuffix(".exe")
            if _URL_RE.search(text):
                offenders.append(f"{name}: URL literal {text[:40]!r}")
            elif tool in NETWORK_TOOLS:
                offenders.append(
                    f"{name}: network tool literal {text[:40]!r}")
            elif any(c in low for c in NETWORK_CMDLETS):
                offenders.append(
                    f"{name}: network cmdlet literal {text[:40]!r}")
    return offenders


def audit_tree(root):
    """Audit every non-test .py under root, subdirectories too."""
    offenders = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for filename in sorted(filenames):
            if not filename.endswith(".py") \
                    or filename.startswith("test_"):
                continue
            path = os.path.join(dirpath, filename)
            with open(path, encoding="utf-8") as f:
                offenders += audit_source(
                    os.path.relpath(path, root), f.read())
    return offenders


def _blocked(name):
    def raiser(*args, **kwargs):
        raise AssertionError(f"network API used offline: {name}")
    return raiser


@contextlib.contextmanager
def network_blocked():
    patches = [
        mock.patch.object(socket, "socket", _blocked("socket.socket")),
        mock.patch.object(_socket, "socket",
                          _blocked("_socket.socket")),
        mock.patch.object(socket, "create_connection",
                          _blocked("socket.create_connection")),
        mock.patch.object(socket, "create_server",
                          _blocked("socket.create_server")),
        mock.patch.object(socket, "socketpair",
                          _blocked("socket.socketpair")),
        mock.patch.object(socket, "fromfd",
                          _blocked("socket.fromfd")),
        mock.patch.object(socket, "getaddrinfo",
                          _blocked("socket.getaddrinfo")),
        mock.patch.object(socket, "gethostbyname",
                          _blocked("socket.gethostbyname")),
        mock.patch.object(socket, "gethostbyaddr",
                          _blocked("socket.gethostbyaddr")),
        mock.patch.object(socket, "getnameinfo",
                          _blocked("socket.getnameinfo")),
        mock.patch.object(socket, "getservbyname",
                          _blocked("socket.getservbyname")),
        mock.patch.object(urllib.request, "urlopen",
                          _blocked("urllib.request.urlopen")),
        mock.patch.object(urllib.request, "build_opener",
                          _blocked("urllib.request.build_opener")),
        mock.patch.object(urllib.request, "URLopener",
                          _blocked("urllib.request.URLopener")),
        mock.patch.object(http.client, "HTTPConnection",
                          _blocked("http.client.HTTPConnection")),
        mock.patch.object(http.client, "HTTPSConnection",
                          _blocked("http.client.HTTPSConnection")),
        mock.patch.dict(os.environ, {}, clear=False),
    ]
    for patch in patches:
        patch.start()
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY",
                "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        os.environ.pop(var, None)
    try:
        yield
    finally:
        for patch in reversed(patches):
            patch.stop()


class OfflineNoNetwork(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.marker = os.path.join(d, "marker.txt")
        self.ledger = os.path.join(d, "ledger.jsonl")
        self.island = os.path.join(d, "island.json")
        self.journal = os.path.join(d, "journal.jsonl")
        self.card_file = os.path.join(d, "card.json")
        self.heat_file = os.path.join(d, "heat.json")
        spec = {
            "task": "offline-task",
            "argv": [PY, "-c",
                     f"open({self.marker!r}, 'w').write('ran')"],
            "timeout_s": 10,
            "action": "run-child",
            "step": "child",
            "evidence": {"ready": {"at": 1000.0}},
            "now": 1000.0,
            "card": CARD,
        }
        with open(self.card_file, "w", encoding="utf-8") as f:
            json.dump(spec, f)
        with open(self.heat_file, "w", encoding="utf-8") as f:
            json.dump({"heat_c": 60.0}, f)

    def tearDown(self):
        self.tmp.cleanup()

    def argv(self, *extra):
        return ["--card", self.card_file, "--heat", self.heat_file,
                "--ledger", self.ledger, "--island", self.island,
                "--journal", self.journal, *extra]

    def test_blocker_itself_bites(self):
        with network_blocked():
            with self.assertRaises(AssertionError):
                socket.getaddrinfo("example.invalid", 80)
            with self.assertRaises(AssertionError):
                urllib.request.urlopen("http://example.invalid")

    def test_no_network_imports_in_guardian_code(self):
        self.assertEqual(audit_tree(HERE), [])

    def test_runner_bundle_rebuild_all_offline(self):
        with network_blocked():
            # Default refusal: zero effect, no network.
            code = runner.main(self.argv())
            self.assertEqual(code, runner.EXIT_EXECUTION_DISABLED)
            self.assertFalse(os.path.exists(self.marker))
            self.assertFalse(os.path.exists(self.ledger))

            # Shadow run through the full one-path.
            code = runner.main(self.argv("--shadow"))
            self.assertEqual(code, runner.EXIT_OK)
            self.assertTrue(os.path.exists(self.marker))
            with open(self.island, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["state"], "done")

            # Rebuild from ledger+journal alone (restart shape).
            state = rebuild_state(
                self.ledger, card=dict(CARD),
                journal_path=self.journal,
                feed=IslandFeed(clock=lambda: 1000.0))
            self.assertEqual(state["task"], "offline-task")
            self.assertEqual(state["task_status"], "ok")
            self.assertEqual(state["card_run"].started_steps,
                             ["child"])

            # Portable bundle build + strict verify.
            src = os.path.join(self.tmp.name, "src")
            dest = os.path.join(self.tmp.name, "bundle")
            os.mkdir(src)
            with open(os.path.join(src, "one_path.py"), "wb") as f:
                f.write(b"X = 1\n")
            built = bundle.build_bundle(src, dest, HEAD)
            verified = bundle.verify_bundle(
                dest, expected_bundle_hash=built["bundle_hash"],
                expected_head=HEAD)
            self.assertEqual(verified["bundle_hash"],
                             built["bundle_hash"])


if __name__ == "__main__":
    unittest.main()
