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
"""
import ast
import contextlib
import http.client
import json
import os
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
}


def _blocked(name):
    def raiser(*args, **kwargs):
        raise AssertionError(f"network API used offline: {name}")
    return raiser


@contextlib.contextmanager
def network_blocked():
    patches = [
        mock.patch.object(socket, "socket", _blocked("socket.socket")),
        mock.patch.object(socket, "create_connection",
                          _blocked("socket.create_connection")),
        mock.patch.object(socket, "getaddrinfo",
                          _blocked("socket.getaddrinfo")),
        mock.patch.object(socket, "gethostbyname",
                          _blocked("socket.gethostbyname")),
        mock.patch.object(socket, "gethostbyaddr",
                          _blocked("socket.gethostbyaddr")),
        mock.patch.object(urllib.request, "urlopen",
                          _blocked("urllib.request.urlopen")),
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
        offenders = []
        for name in sorted(os.listdir(HERE)):
            if not name.endswith(".py") or name.startswith("test_"):
                continue
            with open(os.path.join(HERE, name),
                      encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=name)
            for node in ast.walk(tree):
                roots = []
                if isinstance(node, ast.Import):
                    roots = [a.name.split(".")[0]
                             for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots = [node.module.split(".")[0]]
                for root in roots:
                    if root in BANNED_IMPORT_ROOTS:
                        offenders.append(f"{name}: imports {root}")
        self.assertEqual(offenders, [])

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
