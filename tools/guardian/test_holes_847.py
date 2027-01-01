"""Acceptance tests for Ganter pulse 847 holes (local only).

1. Corrupt generation file must fail closed, never reset to -1.
2. Invalid heat (NaN/inf/bool/negative/text) must refuse before intent.
3. Callback grandchild must not survive, on return or on timeout cut.
Plus: non-text signature is a clean refusal, not a TypeError.
"""
import math
import os
import subprocess
import sys
import tempfile
import time

from isolated_callback import CallbackFailed, run_isolated
from one_path import HeatGateRefused, run_one_path
from separate_guardian import GuardianRefused, SeparateGuardian


def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except Exception:
        return False


def _wait_dead(pid, timeout_s=2.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.02)
    return not _alive(pid)


def spawn_grandchild_and_return():
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    return proc.pid


def spawn_grandchild_and_block():
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    with open(os.environ["GRANDCHILD_PID_FILE"], "w") as fh:
        fh.write(str(proc.pid))
    time.sleep(30)
    return "never"


def test_corrupt_generation_fails_closed():
    with tempfile.TemporaryDirectory() as tmp:
        guardian = SeparateGuardian(tmp)
        token = guardian.issue({"read": "x"}, generation=5)
        with open(os.path.join(tmp, "guardian.generation"), "w") as fh:
            fh.write("junk")
        try:
            guardian.issue({"read": "x"}, generation=1)
            raise AssertionError("corrupt generation allowed old issue")
        except GuardianRefused:
            pass
        ran = []
        try:
            guardian.authorize(token, {"read": "x"}, generation=5,
                               effect=lambda: ran.append(1))
            raise AssertionError("corrupt generation allowed authorize")
        except GuardianRefused:
            pass
        assert ran == [], "effect ran under corrupt generation state"


def test_non_text_signature_clean_refusal():
    with tempfile.TemporaryDirectory() as tmp:
        guardian = SeparateGuardian(tmp)
        token = guardian.issue({"read": "x"}, generation=1)
        token["sig"] = 12345
        try:
            guardian.authorize(token, {"read": "x"}, generation=1)
            raise AssertionError("non-text signature accepted")
        except GuardianRefused:
            pass


def test_invalid_heat_refuses_before_intent():
    for bad in (math.nan, math.inf, -math.inf, -5.0, True, "60"):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "ledger.jsonl")
            try:
                run_one_path(ledger, "t",
                             [sys.executable, "-c", "pass"],
                             timeout_s=5, heat_c=bad)
                raise AssertionError(f"heat {bad!r} started a run")
            except HeatGateRefused:
                pass
            assert not os.path.exists(ledger), \
                f"heat {bad!r} left a ledger intent"


def test_callback_grandchild_swept_on_return():
    if sys.platform == "win32":
        # Windows equivalent: the fork warden refuses zero-effect
        # (job objects are the Windows route), callback never runs.
        ran = []
        try:
            run_isolated(lambda: ran.append(1), timeout_s=5.0)
            raise AssertionError("win32 warden ran the callback")
        except CallbackFailed:
            pass
        assert ran == []
        return
    pid = run_isolated(spawn_grandchild_and_return, timeout_s=5.0)
    assert _wait_dead(pid), f"grandchild {pid} survived callback return"


def test_callback_grandchild_swept_on_timeout():
    if sys.platform == "win32":
        ran = []
        try:
            run_isolated(lambda: ran.append(1), timeout_s=0.5)
            raise AssertionError("win32 warden ran the callback")
        except CallbackFailed:
            pass
        assert ran == []
        return
    with tempfile.TemporaryDirectory() as tmp:
        pid_file = os.path.join(tmp, "pid")
        try:
            # env is scrubbed by default (2027-01-01 hole hunt);
            # pass what the callback needs explicitly.
            run_isolated(spawn_grandchild_and_block, timeout_s=0.5,
                         env={"GRANDCHILD_PID_FILE": pid_file,
                              "PATH": os.environ.get("PATH", "")})
            raise AssertionError("blocking callback was not cut")
        except CallbackFailed:
            pass
        with open(pid_file) as fh:
            pid = int(fh.read())
        assert _wait_dead(pid), f"grandchild {pid} survived timeout cut"


if __name__ == "__main__":
    test_corrupt_generation_fails_closed()
    test_non_text_signature_clean_refusal()
    test_invalid_heat_refuses_before_intent()
    test_callback_grandchild_swept_on_return()
    test_callback_grandchild_swept_on_timeout()
    print("holes_847 5/5")
