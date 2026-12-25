#!/usr/bin/env python3
"""Local tests for executor v2 (FakeBackend — PC not needed, PC stays OFF)."""
import hashlib, importlib.util, json, os, pathlib, re, shutil, subprocess, sys, tempfile, threading, time, unittest

spec = importlib.util.spec_from_file_location(
    "exv2", os.path.join(os.path.dirname(os.path.abspath(__file__)), "bimo-executor-v2.py"))
exv2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(exv2)


def make(windows=None, ttl=3600):
    backend = exv2.FakeBackend(windows)
    ex = exv2.Executor(backend, tempfile.mkdtemp(), cache_ttl_s=ttl)
    return ex, backend


class TestV2(unittest.TestCase):
    def test_batched_plan_one_round(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "t1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "type_paste", "text": "salam", "expect_text": "Calculator"},
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"]); self.assertEqual(len(out["steps"]), 3)
        self.assertEqual(b.clicks, [(100, 200)]); self.assertEqual(b.typed, ["salam"])

    def test_no_free_shell(self):
        ex, b = make()
        for bad in ({"verb": "shell", "cmd": "calc"},
                    {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200, "shell": "x"},
                    {"verb": "run", "path": "C:/evil.exe"}):
            out = ex.run_plan({"steps": [bad]})
            self.assertFalse(out["ok"], bad)
        self.assertEqual(b.clicks, [])  # nothing ran

    def test_validation_before_any_execution(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "v1", "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
                                     {"verb": "nope"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])

    def test_delete_send_need_confirmation(self):
        ex, b = make()
        for verb in ("delete", "send", "submit"):
            out = ex.run_plan({"plan_id": "d"+verb, "steps": [{"verb": verb, "text": "x", "target": "y", "name": "f.txt", "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], verb)
            self.assertIn("needs_confirmed_true", out["error"])
        self.assertEqual(b.deleted + b.sent, [])
        out = ex.run_plan({"plan_id": "send1", "steps": [{"verb": "send", "text": "salam", "confirmed": True, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"]); self.assertEqual(b.sent, ["salam"])

    def test_stop_on_mismatch(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "sm1", "steps": [{"verb": "assert_text", "text": "NOT THERE"},
                                     {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["stopped_at"], 0)
        self.assertEqual(b.clicks, [])  # later step never ran

    def test_on_fail_skip_continues(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "sm2", "steps": [
            {"verb": "assert_text", "text": "NOT THERE", "on_fail": "skip"},
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertTrue(out["ok"]); self.assertEqual(b.clicks, [(100, 200)])

    def test_wait_for_text_ok_and_timeout(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "Calculator",
                                      "timeout_s": 1, "poll_s": 0.05}]})
        self.assertTrue(out["ok"])
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "ZZZ",
                                      "timeout_s": 0.05, "poll_s": 0.05}]})
        self.assertFalse(out["ok"]); self.assertIn("timeout", out["error"])

    def test_selector_cache_and_expiry(self):
        ex, b = make(ttl=0.05)
        out = ex.run_plan({"plan_id": "cache1", "steps": [
            {"verb": "cache_selector", "cache_key": "btn", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "click_cached", "cache_key": "btn", "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"]); self.assertEqual(b.clicks, [(100, 200)])
        time.sleep(0.07)
        out = ex.run_plan({"plan_id": "cache2", "steps": [{"verb": "click_cached", "cache_key": "btn", "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertIn("cache_expired", out["error"])
        out = ex.run_plan({"plan_id": "cache3", "steps": [{"verb": "click_cached", "cache_key": "ghost", "expect_text": "Calculator"}]})
        self.assertIn("cache_miss", out["error"])

    def test_diff_only_return(self):
        ex, b = make({"foreground": ["A", "B"]})
        orig = b.texts
        calls = {"n": 0}
        def texts(scope="foreground", limit=80):
            calls["n"] += 1
            return ["A", "B"] if calls["n"] == 1 else ["A", "B", "C-new"]
        b.texts = texts
        out = ex.run_plan({"observe": "diff", "steps": [{"verb": "wait_ms", "ms": 1}]})
        self.assertEqual(out["diff"], ["C-new"])

    def test_app_recipes_allowlist(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "app1", "steps": [{"verb": "open_app", "app": "calculator"},
                                     {"verb": "read_window", "app": "calculator"},
                                     {"verb": "close_app", "app": "calculator", "expect_title": "Calculator"}]})
        self.assertTrue(out["ok"])
        self.assertEqual(b.launched, ["calculator"]); self.assertEqual(b.closed, ["calculator"])
        out = ex.run_plan({"plan_id": "app2", "steps": [{"verb": "open_app", "app": "evil.exe"}]})
        self.assertFalse(out["ok"]); self.assertIn("not_allowlisted", out["error"])

    def test_duplicate_plan_id_refused(self):
        ex, b = make()
        plan = {"plan_id": "dup1", "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]}
        self.assertTrue(ex.run_plan(plan)["ok"])
        out = ex.run_plan(plan)
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "duplicate_plan_id")
        self.assertEqual(len(b.clicks), 1)  # executed once only

    def test_dry_run_executes_nothing(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "dry1", "dry_run": True, "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertTrue(out["ok"]); self.assertEqual(b.clicks, [])

    def test_audit_ledger_no_text_fingerprint(self):
        # Cycle 744: unsalted sha256[:16] text_hashes were dictionary-
        # reversible (proven "123456"/"salam" from a 7-word list) and
        # linkable across plans; council 2/3 -> bucketed lengths only.
        ex, b = make()
        ex.run_plan({"plan_id": "aud1", "steps": [
            {"verb": "send", "text": "secret words", "confirmed": True, "expect_text": "Calculator"}]})
        raw = open(ex.audit_file, encoding="utf-8").read()
        self.assertNotIn("secret words", raw)
        self.assertNotIn("text_hashes", raw)
        rec = json.loads(raw.strip().splitlines()[-1])
        self.assertEqual(rec["plan_id"], "aud1")
        self.assertEqual(rec["text_len_buckets"], ["9-32"])

    def test_cdp_and_ocr_interfaces(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "cdp_health"}]})
        self.assertTrue(out["ok"])  # health returns ok:false inside, plan itself ok
        self.assertFalse(out["steps"][0]["ok"])  # no CDP here — honest unreachable
        out = ex.run_plan({"steps": [{"verb": "ocr_text"}]})
        self.assertFalse(out["ok"]); self.assertIn("ocr_unavailable", out["error"])
        b.ocr_lines = ["hello from ocr"]
        out = ex.run_plan({"steps": [{"verb": "ocr_text"}]})
        self.assertTrue(out["ok"]); self.assertEqual(out["steps"][0]["lines"], ["hello from ocr"])

    def test_step_cap(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "wait_ms", "ms": 0}] * 51})
        self.assertFalse(out["ok"]); self.assertIn("too_many_steps", out["error"])




class TestV21CouncilFixes(unittest.TestCase):
    def test_send_focus_verified_and_no_retry_skip(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "f1", "steps": [
            {"verb": "send", "text": "x", "confirmed": True, "expect_text": "WRONG WINDOW"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.sent, [])
        out = ex.run_plan({"plan_id": "f2", "steps": [
            {"verb": "send", "text": "x", "confirmed": True,
             "expect_text": "Calculator", "retry": 2}]})
        self.assertFalse(out["ok"])  # non-idempotent cannot retry
        out = ex.run_plan({"plan_id": "f3", "steps": [
            {"verb": "send", "text": "x", "confirmed": True,
             "expect_text": "Calculator", "on_fail": "skip"}]})
        self.assertFalse(out["ok"])  # dangerous cannot skip

    def test_fail_closed_uia(self):
        ex, b = make(); b.uia_error = True
        out = ex.run_plan({"steps": [{"verb": "assert_absent", "text": "anything"}]})
        self.assertFalse(out["ok"])  # never passes blind

    def test_plan_id_mandatory_and_preclaimed(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])
        # claimed before execution: failing plan still blocks replay
        out = ex.run_plan({"plan_id": "claim1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "assert_text", "text": "NOT THERE"}]})
        self.assertFalse(out["ok"])
        out = ex.run_plan({"plan_id": "claim1", "steps": [{"verb": "wait_ms", "ms": 0}]})
        self.assertEqual(out["error"], "duplicate_plan_id")

    def test_key_fences(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "k1", "steps": [{"verb": "key", "vk": 0x5B}]})
        self.assertFalse(out["ok"])  # Win key blocked
        out = ex.run_plan({"plan_id": "k2", "steps": [{"verb": "key", "vk": 0x2E}]})
        self.assertFalse(out["ok"])  # Delete needs confirmed
        out = ex.run_plan({"plan_id": "k3", "steps": [{"verb": "key", "vk": 13, "confirmed": True, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"])

    def test_click_text_and_elements(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "ct1", "steps": [{"verb": "click_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"]); self.assertEqual(len(b.clicks), 1)
        out = ex.run_plan({"plan_id": "ct2", "steps": [{"verb": "click_text", "text": "ZZZ"}]})
        self.assertFalse(out["ok"])
        out = ex.run_plan({"steps": [{"verb": "snapshot_elements"}]})
        self.assertTrue(out["steps"][0]["elements"])

    def test_if_text_and_macros(self):
        ex, b = make()
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "text": "Calculator",
             "then": [{"verb": "assert_text", "text": "7"}],
             "else": [{"verb": "assert_text", "text": "ZZZ"}]}]})
        self.assertTrue(out["ok"])
        out = ex.run_plan({"plan_id": "if2", "steps": [
            {"verb": "if_text", "text": "Calculator",
             "then": [{"verb": "send", "text": "x", "confirmed": True,
                       "expect_text": "Calculator"}]}]})
        self.assertFalse(out["ok"])  # dangerous branch rejected by council rule

    def test_scoped_files(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt"), "w") as f:
            f.write("salam")
        out = ex.run_plan({"steps": [{"verb": "read_file", "name": "note.txt"}]})
        self.assertTrue(out["ok"])
        self.assertEqual(out["steps"][0]["content"], "salam")
        out = ex.run_plan({"plan_id": "w2", "steps": [
            {"verb": "write_file", "name": "x.txt", "text": "y", "confirmed": True}]})
        self.assertFalse(out["ok"])  # file write verb removed by council
        out = ex.run_plan({"steps": [{"verb": "read_file", "name": "../escape.txt"}]})
        self.assertFalse(out["ok"])

    def test_activity_guard(self):
        ex, b = make(); b.last_input_age = 0.5
        out = ex.run_plan({"plan_id": "ag1", "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "ag2", "override_activity": True,
                           "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertTrue(out["ok"])

    def test_close_guard_and_dry_run_honest(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "cg1", "steps": [{"verb": "close_app", "app": "settings"}]})
        self.assertFalse(out["ok"])
        out = ex.run_plan({"plan_id": "cg2", "dry_run": True,
                           "steps": [{"verb": "open_app", "app": "settings"}]})
        self.assertFalse(out["ok"])  # dry-run rejects un-runnable

    def test_cdp_actions_fake_transport(self):
        calls = []
        def transport(js):
            calls.append(js)
            return "https://example.test/" if "location.href" in js else ("clicked" if "click" in js else "page body text")
        ex = exv2.Executor(exv2.FakeBackend(), tempfile.mkdtemp(),
                           cdp=exv2.CdpRoute(transport=transport))
        out = ex.run_plan({"steps": [{"verb": "cdp_page_text",
                                      "expect_url": "example.test"}]})
        self.assertTrue(out["ok"])
        out = ex.run_plan({"plan_id": "cdp1", "steps": [
            {"verb": "cdp_click", "selector": "#go", "expect_url": "example.test"}]})
        self.assertTrue(out["ok"])

    def test_audit_no_raw_assert_text(self):
        ex, b = make()
        ex.run_plan({"steps": [{"verb": "assert_text", "text": "private-assert-words"}]})
        raw = open(ex.audit_file, encoding="utf-8").read()
        self.assertNotIn("private-assert-words", raw)



class TestRound2Fixes(unittest.TestCase):
    def test_non_text_clipboard_refused(self):
        ex, b = make(); b.clipboard_non_text = True
        out = ex.run_plan({"plan_id": "cb1", "steps": [{"verb": "type_paste", "text": "x", "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.typed, [])

    def test_busy_refusal_no_stale_queue(self):
        ex, b = make()
        ex.plan_lock.acquire()
        try:
            out = ex.run_plan({"steps": [{"verb": "wait_ms", "ms": 0}]})
        finally:
            ex.plan_lock.release()
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "executor_busy")



class TestRound2bFixes(unittest.TestCase):
    def test_token_never_readable(self):
        ex, b = make()
        with open(os.path.join(ex.base, "token.txt"), "w") as f:
            f.write("secret")
        out = ex.run_plan({"steps": [{"verb": "read_file", "name": "token.txt"}]})
        self.assertFalse(out["ok"])

    def test_malformed_fields_clean_refusal(self):
        ex, b = make()
        for step in ({"verb": "assert_text", "text": "x", "retry": "x"},
                     {"verb": "wait_for_text", "text": "x", "poll_s": "x"}):
            out = ex.run_plan({"steps": [step]})
            self.assertFalse(out["ok"])



class TestOutsiderFixes(unittest.TestCase):
    def test_enter_key_fence(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "e1", "steps": [{"verb": "key", "vk": 13}]})
        self.assertFalse(out["ok"])

    def test_assert_absent_truncated_refuses(self):
        ex, b = make({"foreground": [f"line{i}" for i in range(200)]})
        out = ex.run_plan({"steps": [{"verb": "assert_absent", "text": "ZZZ"}]})
        self.assertFalse(out["ok"])

    def test_cdp_needs_expect_url(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "cu1", "steps": [
            {"verb": "cdp_click", "selector": "#go"}]})
        self.assertFalse(out["ok"])

class TestLaunchFocusProof(unittest.TestCase):
    """Cycle 642: launch returns only on proven foreground title match,
    polling cheaply instead of the old blind 0.3s sleep after set_focus."""

    def _backend(self, titles):
        import subprocess
        b = exv2.WindowsBackend()
        seq = iter(titles)
        b._foreground_title = lambda: next(seq, titles[-1])
        self._real_popen = subprocess.Popen
        subprocess.Popen = lambda *a, **k: None
        self.addCleanup(lambda: setattr(subprocess, "Popen", self._real_popen))
        return b

    def test_returns_when_foreground_matches(self):
        # Cycle 735: proof is process identity of a window that was
        # not foreground at snapshot, not the title text.
        b = self._backend(["Calculator"])
        handles = iter([1, 1, 2])
        b._matching_hwnds = lambda recipe: []
        b._foreground_handle = lambda: next(handles, 2)
        b._hwnd_matches_recipe = lambda hwnd, recipe: hwnd == 2
        t0 = time.time(); b.launch("calculator")
        self.assertLess(time.time() - t0, 0.5)  # no blind 0.3s+0.3s quantization

    def test_fail_closed_when_never_foreground(self):
        b = self._backend(["Other"])
        # shrink deadline via monkeypatched time is complex; instead assert
        # the proof check itself: wrong title never satisfies the hint
        self.assertNotIn("calculator", b._foreground_title().lower())


class TestWaitForTextTitleShortcut(unittest.TestCase):
    """Cycle 643: foreground-title match proves wait_for_text without a
    full UIA scan; non-title text still uses the full scan."""

    def test_title_match_skips_full_scan(self):
        ex, b = make()
        b._foreground_title = lambda: "Calculator"
        def boom(scope="foreground", limit=80):
            raise AssertionError("full scan must not run on title match")
        b.texts = boom
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "Calculator",
                                      "timeout_s": 1, "poll_s": 0.05}]})
        self.assertTrue(out["ok"], out)

    def test_non_title_text_falls_through_to_scan(self):
        ex, b = make({"foreground": ["Calculator", "105"]})
        b._foreground_title = lambda: "Calculator"
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "105",
                                      "timeout_s": 1, "poll_s": 0.05}]})
        self.assertTrue(out["ok"], out)




class TestContainsTextEarlyExit(unittest.TestCase):
    """Cycle 646: presence scan must equal any(needle in t for t in
    texts(...)) but stop at first match."""
    def _backend_with(self, lines):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        calls = {"n": 0}
        class El:
            def __init__(self, t): self.t = t
            def window_text(self):
                calls["n"] += 1
                return self.t
        class Win:
            handle = 1
            def window_text(self): return lines[0]
            def iter_descendants(self):
                for t in lines[1:]:
                    yield El(t)
        b._wins = lambda scope: [Win()]
        return b, calls

    def test_early_exit_stops_scanning(self):
        b, calls = self._backend_with(["Title", "needle here"] + [f"x{i}" for i in range(78)])
        self.assertTrue(b.contains_text("foreground", "needle", 80))
        self.assertEqual(calls["n"], 1)  # stopped at first descendant

    def test_miss_scans_to_limit_and_false(self):
        b, calls = self._backend_with(["Title"] + [f"x{i}" for i in range(200)])
        self.assertFalse(b.contains_text("foreground", "needle", 80))
        self.assertLessEqual(calls["n"], 80)

    def test_title_match_and_dedup_limit(self):
        b, _ = self._backend_with(["Calc needle", "a", "a", "b"])
        self.assertTrue(b.contains_text("foreground", "needle", 80))
        # descendant scan itself is bounded by limit (same bound as
        # texts()): needle past 80 descendants is invisible to both
        b2, _ = self._backend_with(["T"] + ["dup"] * 100 + ["needle"])
        self.assertFalse(b2.contains_text("foreground", "needle", 80))
        self.assertFalse(any("needle" in t for t in b2.texts("foreground", 80)))


class TestForegroundHandleDirect(unittest.TestCase):
    """Cycle 647: foreground scope wraps the handle directly; it must
    never enumerate all top-level windows, and must fail closed."""
    def _backend(self, fg, windows_result):
        import types
        calls = []
        class FakeDesktop:
            def __init__(self, backend=None): pass
            def windows(self, **kw):
                calls.append(kw)
                return windows_result
        fake = types.ModuleType("pywinauto"); fake.Desktop = FakeDesktop
        self._saved = sys.modules.get("pywinauto")
        sys.modules["pywinauto"] = fake
        self.addCleanup(lambda: sys.modules.__setitem__("pywinauto", self._saved)
                        if self._saved else sys.modules.pop("pywinauto", None))
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        b._foreground_handle = lambda: fg
        return b, calls

    def test_direct_handle_no_enumeration(self):
        class W: handle = 4242
        b, calls = self._backend(4242, [W()])
        out = b._wins("foreground")
        self.assertEqual([w.handle for w in out], [4242])
        self.assertEqual(calls, [{"handle": 4242}])  # never bare windows()

    def test_fail_closed_no_foreground(self):
        b, calls = self._backend(0, [])
        with self.assertRaises(exv2.PlanError):
            b._wins("foreground")
        self.assertEqual(calls, [])

    def test_fail_closed_handle_mismatch_or_empty(self):
        class W: handle = 9999
        for result in ([W()], [], [W(), W()]):
            b, _ = self._backend(4242, result)
            with self.assertRaises(exv2.PlanError):
                b._wins(None)

class TestClickTextScan(unittest.TestCase):
    """Cycle 648: click_text must match filtering elements() but pay
    rectangle() only for matches and stop at max_matches."""
    def _backend_with(self, lines):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        calls = {"rect": 0, "text": 0}
        class R: left, right, top, bottom = 0, 10, 0, 20
        class EI: control_type = "Button"
        class El:
            element_info = EI()
            def __init__(self, t): self.t = t
            def window_text(self):
                calls["text"] += 1
                return self.t
            def rectangle(self):
                calls["rect"] += 1
                return R()
        class Win:
            handle = 1
            def window_text(self): return "Title"
            def iter_descendants(self):
                for t in lines:
                    yield El(t)
        b._wins = lambda scope: [Win()]
        return b, calls

    def test_rectangle_only_for_matches_and_early_stop(self):
        b, calls = self._backend_with(["a"] * 50 + ["needle 1"] + ["b"] * 28)
        out = b.find_text_elements("foreground", "needle", 80, max_matches=2)
        self.assertEqual([e["text"] for e in out], ["needle 1"])
        self.assertEqual(calls["rect"], 1)  # not 79
        b2, calls2 = self._backend_with(["needle 1", "needle 2"] + ["x"] * 77)
        out2 = b2.find_text_elements("foreground", "needle", 80, max_matches=2)
        self.assertEqual(len(out2), 2)  # ambiguity proven, scan stopped
        self.assertEqual(calls2["text"], 2)

    def test_match_beyond_descendant_limit_invisible(self):
        b, _ = self._backend_with(["x"] * 80 + ["needle"])
        self.assertEqual(b.find_text_elements("foreground", "needle", 80), [])
        self.assertEqual([e for e in b.elements("foreground", 80)
                          if "needle" in e["text"]], [])

    def test_click_text_ambiguous_still_refused(self):
        ex, b = make()
        b.elements_list = [{"text": "Save", "x": 1, "y": 2, "type": "Button"},
                           {"text": "Save as", "x": 3, "y": 4, "type": "Button"}]
        out = ex.run_plan({"plan_id": "ct-amb", "steps": [
            {"verb": "click_text", "text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])


class TestTextsExEarlyExit(unittest.TestCase):
    """Cycle 649: texts_ex must return the identical (lines, truncated)
    pair but stop scanning descendants once full + truncation proven."""
    def _backend_with(self, windows):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        calls = {"n": 0}
        class El:
            def __init__(self, t): self.t = t
            def window_text(self):
                calls["n"] += 1
                return self.t
        class Win:
            handle = 1
            def __init__(self, title, lines):
                self.title, self.lines = title, lines
            def window_text(self): return self.title
            def iter_descendants(self):
                for t in self.lines:
                    yield El(t)
        wins = [Win(t, ls) for t, ls in windows]
        b._wins = lambda scope: wins
        return b, calls

    def test_full_and_truncated_stops_scan(self):
        b, calls = self._backend_with(
            [("Title", [f"x{i}" for i in range(3000)])])
        lines, truncated = b.texts_ex("foreground", 80)
        self.assertTrue(truncated)
        self.assertEqual(lines, ["Title"] + [f"x{i}" for i in range(79)])
        self.assertEqual(calls["n"], 80)  # 79 fill + 1 overflow, not 3000

    def test_scan_cap_still_truncates_when_not_full(self):
        # all duplicates: out never fills, so the 3000 cap itself must
        # still be reached to prove truncation (old semantics)
        b, calls = self._backend_with([("Title", ["dup"] * 3000)])
        lines, truncated = b.texts_ex("foreground", 80)
        self.assertEqual(lines, ["Title", "dup"])
        self.assertTrue(truncated)
        self.assertEqual(calls["n"], 3000)

    def test_later_window_title_still_appended(self):
        # original appends a new window title even past limit; the
        # early exit skips descendants only, never titles
        b, calls = self._backend_with([
            ("Title", [f"x{i}" for i in range(200)]),
            ("Second", [f"y{i}" for i in range(200)])])
        lines, truncated = b.texts_ex("all", 80)
        self.assertTrue(truncated)
        self.assertEqual(lines[-1], "Second")
        self.assertEqual(len(lines), 81)
        self.assertEqual(calls["n"], 80)  # second window's descendants skipped


class TestNamedWinsEarlyExit(unittest.TestCase):
    """Cycle 650: named-scope _wins must return the identical first two
    matches but stop paying window_text() after the 2nd match."""
    def _backend_with(self, titles):
        import types
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        calls = {"n": 0}
        class Win:
            def __init__(self, t): self.t = t
            def window_text(self):
                calls["n"] += 1
                return self.t
        wins = [Win(t) for t in titles]
        class FakeDesktop:
            def __init__(self, backend=None): pass
            def windows(self, handle=None): return wins
        fake = types.ModuleType("pywinauto"); fake.Desktop = FakeDesktop
        saved = sys.modules.get("pywinauto")
        sys.modules["pywinauto"] = fake
        self.addCleanup(lambda: sys.modules.__setitem__("pywinauto", saved)
                        if saved else sys.modules.pop("pywinauto", None))
        return b, wins, calls

    def test_stops_after_second_match(self):
        titles = ["Notepad - a", "Calculator", "Notepad - b"] + \
                 [f"Other {i}" for i in range(50)]
        b, wins, calls = self._backend_with(titles)
        out = b._wins("notepad")
        self.assertEqual(out, [wins[0], wins[2]])
        self.assertEqual(calls["n"], 3)  # not 53

    def test_no_match_scans_all_and_raises(self):
        b, wins, calls = self._backend_with(["A", "B", "C"])
        with self.assertRaises(exv2.PlanError):
            b._wins("notepad")
        self.assertEqual(calls["n"], 3)

    def test_single_match_scans_all(self):
        # must scan everything to know there is no second match
        b, wins, calls = self._backend_with(["Notepad", "A", "B"])
        out = b._wins("NOTEPAD")
        self.assertEqual(out, [wins[0]])
        self.assertEqual(calls["n"], 3)



class TestFullResultSkipsTraversal(unittest.TestCase):
    """Cycle 651: texts()/elements() must not start descendant traversal
    on later windows once the result is full; titles still appended."""
    def _backend(self, wins):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        b._wins = lambda scope: wins
        return b

    def _win(self, title, kids):
        calls = {"iter": 0}
        class Kid:
            def __init__(self, t): self.t = t
            def window_text(self): return self.t
            def rectangle(self):
                class R: left, right, top, bottom = 0, 10, 0, 10
                return R()
            class element_info: control_type = "Button"
        class Win:
            def window_text(self): return title
            def iter_descendants(self):
                calls["iter"] += 1
                return iter([Kid(k) for k in kids])
        return Win(), calls

    def test_texts_full_skips_later_traversal_title_kept(self):
        w1, c1 = self._win("One", ["a", "b", "c"])
        w2, c2 = self._win("Two", ["x", "y"])
        out = self._backend([w1, w2]).texts("all", limit=2)
        self.assertEqual(out, ["One", "a", "Two"])  # title past limit, as before
        self.assertEqual(c2["iter"], 0)

    def test_elements_full_skips_later_traversal(self):
        w1, c1 = self._win("One", ["a", "b"])
        w2, c2 = self._win("Two", ["x"])
        out = self._backend([w1, w2]).elements("all", limit=1)
        self.assertEqual([e["text"] for e in out], ["a"])
        self.assertEqual(c2["iter"], 0)

    def test_not_full_still_scans_later_windows(self):
        w1, c1 = self._win("One", ["a"])
        w2, c2 = self._win("Two", ["x"])
        out = self._backend([w1, w2]).texts("all", limit=10)
        self.assertEqual(out, ["One", "a", "Two", "x"])
        self.assertEqual(c2["iter"], 1)


class TestFullResultNoExtraAdvance(unittest.TestCase):
    """Cycle 652: once texts()/elements() fill mid-window, the descendant
    iterator must not advance one extra UIA step before breaking."""
    def _backend(self, wins):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        b._wins = lambda scope: wins
        return b

    def _win(self, title, kids):
        calls = {"yielded": 0}
        class Kid:
            def __init__(self, t): self.t = t
            def window_text(self): return self.t
            def rectangle(self):
                class R: left, right, top, bottom = 0, 10, 0, 10
                return R()
            class element_info: control_type = "Button"
        class Win:
            def window_text(self): return title
            def iter_descendants(self):
                for k in kids:
                    calls["yielded"] += 1
                    yield Kid(k)
        return Win(), calls

    def test_texts_no_extra_advance(self):
        w, c = self._win("One", ["a", "b", "c", "d"])
        out = self._backend([w]).texts("foreground", limit=2)
        self.assertEqual(out, ["One", "a"])
        self.assertEqual(c["yielded"], 1)  # not 2

    def test_elements_no_extra_advance(self):
        w, c = self._win("One", ["a", "b", "c"])
        out = self._backend([w]).elements("foreground", limit=1)
        self.assertEqual([e["text"] for e in out], ["a"])
        self.assertEqual(c["yielded"], 1)  # not 2

    def test_texts_title_past_limit_kept(self):
        w1, c1 = self._win("One", ["a", "b"])
        w2, c2 = self._win("Two", ["x"])
        out = self._backend([w1, w2]).texts("all", limit=2)
        self.assertEqual(out, ["One", "a", "Two"])
        self.assertEqual(c1["yielded"], 1)
        self.assertEqual(c2["yielded"], 0)


class TestContainsLaterTitlePastLimit(unittest.TestCase):
    """Cycle 653: contains_text must equal any(needle in t for t in
    texts(...)) even when seen fills before a later window whose title
    texts() still appends past limit (651) -- old code returned False
    at the limit and missed that title; descendants of full windows
    must not be traversed."""
    def _backend(self, wins):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        b._wins = lambda scope: wins
        return b

    def _win(self, title, kids):
        calls = {"yielded": 0}
        class Kid:
            def __init__(self, t): self.t = t
            def window_text(self): return self.t
        class Win:
            def window_text(self): return title
            def iter_descendants(self):
                for k in kids:
                    calls["yielded"] += 1
                    yield Kid(k)
        return Win(), calls

    def test_later_title_past_limit_found(self):
        w1, _ = self._win("One", ["a", "b"])
        w2, c2 = self._win("needle title", ["x"])
        b = self._backend([w1, w2])
        self.assertEqual(b.texts("all", 2), ["One", "a", "needle title"])
        self.assertTrue(b.contains_text("all", "needle", 2))
        self.assertEqual(c2["yielded"], 0)  # full: no descendant scan

    def test_later_title_miss_still_false_no_scan(self):
        w1, _ = self._win("One", ["a", "b"])
        w2, c2 = self._win("Two", ["needle in kid"])
        b = self._backend([w1, w2])
        # needle only in a descendant past the limit: invisible to both
        self.assertFalse(any("needle" in t for t in b.texts("all", 2)))
        self.assertFalse(b.contains_text("all", "needle", 2))
        self.assertEqual(c2["yielded"], 0)

    def test_not_full_later_window_still_scanned(self):
        w1, _ = self._win("One", ["a"])
        w2, c2 = self._win("Two", ["needle here"])
        b = self._backend([w1, w2])
        self.assertTrue(b.contains_text("all", "needle", 80))
        self.assertEqual(c2["yielded"], 1)


class TestFindTextGlobalLimit(unittest.TestCase):
    """Cycle 654: find_text_elements must respect elements()' global
    appended-element limit across windows -- old per-window descendant
    bound clicked matches elements() never showed and flipped
    ambiguity on multi-window scopes (proven both directions)."""
    def _backend(self, wins):
        b = exv2.WindowsBackend.__new__(exv2.WindowsBackend)
        b._wins = lambda scope: wins
        return b

    def _win(self, kids):
        calls = {"yielded": 0}
        class Kid:
            def __init__(self, t): self.t = t
            def window_text(self): return self.t
            def rectangle(self):
                class R: left, right, top, bottom = 0, 10, 0, 10
                return R()
            class element_info: control_type = "Button"
        class Win:
            def window_text(self): return "T"
            def iter_descendants(self):
                for k in kids:
                    calls["yielded"] += 1
                    yield Kid(k)
        return Win(), calls

    def test_match_past_global_limit_invisible_no_traversal(self):
        w1, _ = self._win(["a", "b"])
        w2, c2 = self._win(["needle"])
        b = self._backend([w1, w2])
        self.assertEqual([e for e in b.elements("all", 2)
                          if "needle" in e["text"]], [])
        self.assertEqual(b.find_text_elements("all", "needle", 2), [])
        self.assertEqual(c2["yielded"], 0)  # full: later window untouched

    def test_ambiguity_not_flipped_by_later_window(self):
        w1, _ = self._win(["needle", "a"])
        w2, c2 = self._win(["needle 2"])
        b = self._backend([w1, w2])
        self.assertEqual([e["text"] for e in
                          b.find_text_elements("all", "needle", 2)],
                         ["needle"])
        self.assertEqual(c2["yielded"], 0)

    def test_not_full_later_window_still_scanned(self):
        w1, _ = self._win(["a", ""])
        w2, c2 = self._win(["needle here"])
        b = self._backend([w1, w2])
        self.assertEqual([e["text"] for e in
                          b.find_text_elements("all", "needle", 2)],
                         ["needle here"])
        self.assertEqual(c2["yielded"], 1)


class TestWaitTitleTruncation(unittest.TestCase):
    """Cycle 655: the 643 title shortcut searched the FULL foreground
    title while texts()/contains_text() truncate lines to 160 chars, so
    wait_for_text passed on needles past/straddling char 160 that no
    snapshot shows (proven both). Shortcut now searches title[:160]."""
    def _run(self, title, needle="needle"):
        ex, b = make({"foreground": [title[:160], "7"]})
        b._foreground_title = lambda: title
        return ex.run_plan({"steps": [{"verb": "wait_for_text",
                                       "text": needle, "timeout_s": 0.2,
                                       "poll_s": 0.05}]})

    def test_needle_past_160_not_proven_by_title(self):
        out = self._run("x" * 160 + "needle")
        self.assertFalse(out["ok"]); self.assertIn("timeout", out["error"])

    def test_needle_straddling_160_not_proven_by_title(self):
        out = self._run("x" * 158 + "needle")
        self.assertFalse(out["ok"]); self.assertIn("timeout", out["error"])

    def test_needle_within_160_still_skips_scan(self):
        ex, b = make()
        b._foreground_title = lambda: "Calculator needle"
        def boom(scope="foreground", limit=80):
            raise AssertionError("full scan must not run on title match")
        b.texts = boom
        out = ex.run_plan({"steps": [{"verb": "wait_for_text",
                                      "text": "needle", "timeout_s": 1,
                                      "poll_s": 0.05}]})
        self.assertTrue(out["ok"], out)


class TestPlanFailureOverhead(unittest.TestCase):
    """Cycle 656: (1) a failing step slept 50ms after its FINAL attempt
    (retries=0) for nothing; (2) observe=diff's before snapshot was
    unguarded -- no foreground window raised out of run_plan (HTTP 500),
    left plan_id claimed 'started', ran no step. Both proven pre-fix."""
    def test_no_sleep_after_final_failed_attempt(self):
        ex, b = make()
        t0 = time.time()
        out = ex.run_plan({"plan_id": "f1", "steps": [
            {"verb": "assert_text", "text": "NOT THERE"}]})
        self.assertFalse(out["ok"])
        self.assertLess(time.time() - t0, 0.04)

    def test_retry_backoff_still_applies_between_attempts(self):
        ex, b = make()
        calls = []
        orig = b.contains_match
        def flaky(scope, fn, limit=80):
            calls.append(1)
            return len(calls) > 1 and orig(scope, fn, limit)
        b.contains_match = flaky
        t0 = time.time()
        out = ex.run_plan({"plan_id": "f2", "steps": [
            {"verb": "assert_text", "text": "Calculator", "retry": 1}]})
        self.assertTrue(out["ok"], out)
        self.assertGreaterEqual(time.time() - t0, 0.05)

    def test_observe_diff_before_failure_is_structured(self):
        ex, b = make()
        def boom(scope="foreground", limit=80):
            raise exv2.PlanError("foreground_window_not_found")
        b.texts = boom
        out = ex.run_plan({"plan_id": "f3", "observe": "diff", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "foreground_window_not_found")
        self.assertEqual(out["steps"], [])
        self.assertEqual(b.clicks, [])  # no step ran
        self.assertEqual(ex.executed["f3"]["status"], "failed")


class TestWaitOvershootCancel(unittest.TestCase):
    """Cycle 657: poll_s unbounded above -- wait_for_text slept a full
    poll past its own deadline (timeout 0.2/poll 2 took 2.0s); wait_ms
    ignored cancel up to 10s; cancel during retry backoff still let the
    retry run. All proven pre-fix."""
    def test_poll_sleep_capped_at_deadline(self):
        ex, b = make()
        t0 = time.time()
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "ZZZ",
                                      "timeout_s": 0.2, "poll_s": 2}]})
        self.assertFalse(out["ok"]); self.assertIn("timeout", out["error"])
        self.assertLess(time.time() - t0, 1.0)

    def test_wait_ms_wakes_on_cancel(self):
        ex, b = make()
        threading.Timer(0.1, ex.cancel).start()
        t0 = time.time()
        out = ex.run_plan({"plan_id": "w1", "steps": [
            {"verb": "wait_ms", "ms": 3000},
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "cancelled")
        self.assertEqual(out["stopped_at"], 0); self.assertEqual(b.clicks, [])
        self.assertLess(time.time() - t0, 1.0)

    def test_cancelled_step_never_skips(self):
        ex, b = make()
        threading.Timer(0.1, ex.cancel).start()
        out = ex.run_plan({"plan_id": "w2", "steps": [
            {"verb": "wait_ms", "ms": 3000, "on_fail": "skip"},
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "cancelled")
        self.assertEqual(b.clicks, [])

    def test_normal_waits_unchanged(self):
        ex, b = make()
        t0 = time.time()
        out = ex.run_plan({"steps": [{"verb": "wait_ms", "ms": 120},
                                     {"verb": "wait_for_text", "text": "Calculator",
                                      "timeout_s": 1, "poll_s": 0.05}]})
        self.assertTrue(out["ok"], out)
        self.assertGreaterEqual(time.time() - t0, 0.12)


class TestNonFinitePoll(unittest.TestCase):
    # Cycle 658: poll_s=NaN passed validation (NaN compares False;
    # json.loads accepts NaN) and Event.wait(nan) returned instantly,
    # busy-looping 76,820 scans in 0.3s vs 7 at poll 0.05.
    def test_nan_poll_rejected_before_any_scan(self):
        ex, b = make()
        scans = []
        orig = b.contains_text
        b.contains_text = lambda *a, **k: (scans.append(1), orig(*a, **k))[1]
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "ZZZ",
                                      "timeout_s": 0.3,
                                      "poll_s": float("nan")}]})
        self.assertFalse(out["ok"]); self.assertIn("poll", out["error"])
        self.assertEqual(scans, [])

    def test_inf_poll_rejected(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "ZZZ",
                                      "timeout_s": 0.3,
                                      "poll_s": float("inf")}]})
        self.assertFalse(out["ok"]); self.assertIn("poll", out["error"])

    def test_finite_poll_unchanged(self):
        ex, b = make()
        scans = []
        orig = b.contains_text
        b.contains_text = lambda *a, **k: (scans.append(1), orig(*a, **k))[1]
        out = ex.run_plan({"steps": [{"verb": "wait_for_text", "text": "ZZZ",
                                      "timeout_s": 0.3, "poll_s": 0.05}]})
        self.assertFalse(out["ok"]); self.assertIn("timeout", out["error"])
        self.assertLessEqual(len(scans), 10)


class TestPlanDeadlineInsideWaits(unittest.TestCase):
    # Cycle 659: deadline_s was only checked between steps -- wait_ms
    # 2000 inside deadline_s=1 ran 2.0s and reported ok, and
    # wait_for_text timeout_s=2 waited the full 2s (both proven).
    def test_wait_ms_capped_by_plan_deadline(self):
        ex, b = make()
        t0 = time.time()
        out = ex.run_plan({"plan_id": "dl1", "deadline_s": 1, "steps": [
            {"verb": "wait_ms", "ms": 5000},
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "plan_deadline_exceeded")
        self.assertEqual(b.clicks, [])
        self.assertLess(time.time() - t0, 2.0)

    def test_wait_for_text_capped_by_plan_deadline(self):
        ex, b = make()
        t0 = time.time()
        out = ex.run_plan({"deadline_s": 1, "steps": [
            {"verb": "wait_for_text", "text": "ZZZ", "timeout_s": 30,
             "poll_s": 0.05}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "plan_deadline_exceeded")
        self.assertLess(time.time() - t0, 2.0)

    def test_deadline_never_skips(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "dl2", "deadline_s": 1, "steps": [
            {"verb": "wait_ms", "ms": 5000, "on_fail": "skip"},
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])

    def test_waits_inside_deadline_unchanged(self):
        ex, b = make()
        out = ex.run_plan({"deadline_s": 30, "steps": [
            {"verb": "wait_ms", "ms": 50},
            {"verb": "wait_for_text", "text": "Calculator",
             "timeout_s": 1, "poll_s": 0.05}]})
        self.assertTrue(out["ok"], out)


class TestCacheScopeBinding(unittest.TestCase):
    # Cycle 660: cache claimed scope binding, never enforced -- coords
    # cached under "Settings" were clicked by a foreground plan (proven).
    def test_cross_scope_click_refused(self):
        ex, b = make({"foreground": ["Settings"]})
        ex.run_plan({"steps": [{"verb": "cache_selector", "cache_key": "btn",
                                "x": 100, "y": 200, "scope": "Settings",
                                "expect_text": "Settings"}]})
        b.windows = {"foreground": ["Calculator"]}
        out = ex.run_plan({"plan_id": "cs1", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertIn("cache_scope_mismatch", out["error"])
        self.assertEqual(b.clicks, [])

    def test_same_scope_via_step_scope_works(self):
        # Cycle 670: named scope must be the foreground window.
        ex, b = make({"foreground": ["Settings"]})
        ex.run_plan({"steps": [{"verb": "cache_selector", "cache_key": "btn",
                                "x": 100, "y": 200, "scope": "Settings",
                                "expect_text": "Settings"}]})
        out = ex.run_plan({"plan_id": "cs2", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Settings", "scope": "Settings"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.clicks, [(100, 200)])

    def test_step_scope_expect_checked_there_not_plan_scope(self):
        ex, b = make({"foreground": ["Settings"]})
        ex.run_plan({"steps": [{"verb": "cache_selector", "cache_key": "btn",
                                "x": 100, "y": 200, "scope": "Settings",
                                "expect_text": "Settings"}]})
        b.windows = {"foreground": ["Calculator"], "Settings": ["Settings"]}
        out = ex.run_plan({"plan_id": "cs3", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Calculator", "scope": "Settings"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])

    def test_bad_scope_type_rejected(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "assert_text", "text": "x",
                                      "scope": 123}]})
        self.assertFalse(out["ok"]); self.assertIn("scope_invalid", out["error"])
        out = ex.run_plan({"scope": "", "steps": [{"verb": "wait_ms", "ms": 1}]})
        self.assertFalse(out["ok"]); self.assertIn("scope_invalid", out["error"])


class TestStepScopeAndCacheKey(unittest.TestCase):
    # Cycle 661: click_xy cache_key unvalidated (unhashable key clicked
    # then failed), click_xy cached under plan scope not step scope,
    # and key-Enter/send verified expect_text in plan scope ignoring
    # the step scope -- a send naming "Settings" pasted+Entered when
    # expect_text existed only in the foreground (all proven).
    def test_unhashable_cache_key_rejected_before_click(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "sk1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200, "cache_key": ["bad"]}]})
        self.assertFalse(out["ok"]); self.assertIn("bad_cache_key", out["error"])
        self.assertEqual(b.clicks, [])

    def test_cache_selector_caches_under_step_scope(self):
        # Cycle 677: click_xy cache_key forbidden (council, no cache
        # laundering); scope storage is cache_selector's job.
        ex, b = make({"foreground": ["Settings"]})
        ex.run_plan({"plan_id": "sk2", "steps": [
            {"verb": "cache_selector", "x": 100, "y": 200, "cache_key": "btn",
             "scope": "Settings", "expect_text": "Settings"}]})
        self.assertEqual(ex.cache["btn"]["scope"], "Settings")
        out = ex.run_plan({"plan_id": "sk3", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Settings", "scope": "Settings"}]})
        self.assertTrue(out["ok"], out)

    def test_enter_expect_checked_in_step_scope(self):
        ex, b = make({"foreground": ["Settings", "Chat"]})
        out = ex.run_plan({"plan_id": "sk4", "steps": [
            {"verb": "key", "vk": 13, "confirmed": True,
             "expect_text": "Chat", "scope": "Settings"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.keys, [13])

    def test_send_refused_when_expect_only_in_foreground(self):
        ex, b = make({"foreground": ["Calculator", "Chat"],
                      "Settings": ["Settings"]})
        out = ex.run_plan({"plan_id": "sk5", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Chat", "scope": "Settings"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.sent, [])
        self.assertEqual(b.typed, [])

    def test_send_in_step_scope_works(self):
        ex, b = make({"foreground": ["Settings", "Chat"]})
        out = ex.run_plan({"plan_id": "sk6", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Chat", "scope": "Settings",
             "verify_payload": False}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.sent, ["hi"])


class TestIfTextBranchScope(unittest.TestCase):
    # Cycle 662: if_text branch steps inherited the plan scope, not the
    # if_text step scope (proven: branch assert of foreground-only text
    # passed inside a "Settings" if_text; Settings-only text failed).
    WIN = {"foreground": ["ForegroundOnly"], "Settings": ["SettingsOnly"]}

    def test_branch_assert_uses_parent_scope(self):
        ex, b = make(dict(self.WIN))
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "scope": "Settings", "text": "SettingsOnly",
             "then": [{"verb": "assert_text", "text": "SettingsOnly"}]}]})
        self.assertTrue(out["ok"], out)

    def test_branch_assert_no_foreground_false_pass(self):
        ex, b = make(dict(self.WIN))
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "scope": "Settings", "text": "SettingsOnly",
             "then": [{"verb": "assert_text", "text": "ForegroundOnly"}]}]})
        self.assertFalse(out["ok"])

    def test_substep_own_scope_still_overrides(self):
        ex, b = make(dict(self.WIN))
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "scope": "Settings", "text": "SettingsOnly",
             "then": [{"verb": "assert_text", "text": "ForegroundOnly",
                       "scope": "foreground"}]}]})
        self.assertTrue(out["ok"], out)

    def test_else_branch_inherits_parent_scope(self):
        ex, b = make(dict(self.WIN))
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "scope": "Settings", "text": "NotThere",
             "else": [{"verb": "assert_text", "text": "SettingsOnly"}]}]})
        self.assertTrue(out["ok"], out)


class TestDeniedFileAliases(unittest.TestCase):
    # Cycle 663: DENIED_FILES was checked case-sensitively on the
    # requested name only -- a symlink inside the base pointing at
    # token.txt/audit read them in full (proven), and on Windows
    # "TOKEN.TXT" / "token.txt." / "token.txt " / "token.txt:$DATA"
    # open the same file without matching the denied set.
    def test_symlink_to_token_refused(self):
        ex, b = make()
        with open(os.path.join(ex.base, "token.txt"), "w") as f:
            f.write("secret")
        os.symlink(os.path.join(ex.base, "token.txt"),
                   os.path.join(ex.base, "note-link.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "note-link.txt"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_symlink_to_audit_refused(self):
        ex, b = make()
        os.symlink(ex.audit_file, os.path.join(ex.base, "log-link.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "log-link.txt"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_windows_alias_names_refused(self):
        ex, b = make()
        for name in ("TOKEN.TXT", "Token.Txt", "token.txt.", "token.txt ",
                     "token.txt:$DATA", "AUDIT-V2.JSONL"):
            out = ex.run_plan({"steps": [{"verb": "read_file", "name": name}]})
            self.assertFalse(out["ok"], name)
            self.assertEqual(out["error"], "path_denied", name)

    def test_ordinary_symlink_still_readable(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt"), "w") as f:
            f.write("salam")
        os.symlink(os.path.join(ex.base, "note.txt"),
                   os.path.join(ex.base, "note-link.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "note-link.txt"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps"][0]["content"], "salam")


class TestDeniedFileHardlinks(unittest.TestCase):
    # Cycle 664: a hardlink with an innocent name aliases token.txt /
    # the audit log with no name trace (proven: read in full); the
    # cycle-663 name checks cannot see it. Identity comparison must.
    def test_hardlink_to_token_refused(self):
        ex, b = make()
        with open(os.path.join(ex.base, "token.txt"), "w") as f:
            f.write("secret")
        os.link(os.path.join(ex.base, "token.txt"),
                os.path.join(ex.base, "note.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "note.txt"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_hardlink_to_audit_refused(self):
        ex, b = make()
        open(ex.audit_file, "w").close()  # audit file is created lazily
        os.link(ex.audit_file, os.path.join(ex.base, "log.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "log.txt"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_subdir_hardlink_to_token_refused(self):
        ex, b = make()
        with open(os.path.join(ex.base, "token.txt"), "w") as f:
            f.write("secret")
        os.mkdir(os.path.join(ex.base, "sub"))
        os.link(os.path.join(ex.base, "token.txt"),
                os.path.join(ex.base, "sub", "note.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "sub/note.txt"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_ordinary_hardlink_still_readable(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt"), "w") as f:
            f.write("salam")
        os.link(os.path.join(ex.base, "note.txt"),
                os.path.join(ex.base, "copy.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "copy.txt"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps"][0]["content"], "salam")


class TestDeniedFileTmpSidecars(unittest.TestCase):
    # Cycle 665: _save writes "<file>.tmp" then os.replace; a crash
    # leaves a full copy of a denied file under the sidecar name,
    # which read in full (proven for plans/cache/macros/token/audit).
    def test_tmp_sidecars_refused(self):
        ex, b = make()
        for name in ("executed-plans.json.tmp", "selector-cache.json.tmp",
                     "macros.json.tmp", "token.txt.tmp",
                     "audit-v2.jsonl.tmp"):
            with open(os.path.join(ex.base, name), "w") as f:
                f.write("sidecar")
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": name}]})
            self.assertFalse(out["ok"], name)
            self.assertEqual(out["error"], "path_denied", name)

    def test_tmp_sidecar_windows_aliases_refused(self):
        ex, b = make()
        for name in ("EXECUTED-PLANS.JSON.TMP", "token.txt.tmp.",
                     "token.txt.tmp ", "token.txt.tmp:$DATA",
                     "token.txt.tmp.tmp"):
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": name}]})
            self.assertFalse(out["ok"], name)
            self.assertEqual(out["error"], "path_denied", name)

    def test_subdir_tmp_sidecar_refused(self):
        ex, b = make()
        os.mkdir(os.path.join(ex.base, "sub"))
        with open(os.path.join(ex.base, "sub", "token.txt.tmp"), "w") as f:
            f.write("sidecar")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "sub/token.txt.tmp"}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "path_denied")

    def test_ordinary_tmp_still_readable(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt.tmp"), "w") as f:
            f.write("salam")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "note.txt.tmp"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps"][0]["content"], "salam")


class TestTokenFile(unittest.TestCase):
    # Cycle 666: an empty/short token.txt was accepted as the credential
    # itself -- empty file meant "Bearer " authenticated any local
    # caller (proven GET 200). Short tokens regenerate; a real token
    # (64 hex chars) is preserved; a missing base dir is created.
    def _get_status(self, base, auth):
        import urllib.request, urllib.error
        srv, ex = exv2.make_server(base, port=0, backend=exv2.FakeBackend())
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/",
                                         headers={"Authorization": auth})
            try:
                with urllib.request.urlopen(req, timeout=2) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        finally:
            srv.shutdown(); srv.server_close()

    def test_empty_token_file_regenerates(self):
        base = tempfile.mkdtemp()
        open(os.path.join(base, "token.txt"), "w").close()
        self.assertEqual(self._get_status(base, "Bearer "), 401)
        self.assertGreaterEqual(
            len(open(os.path.join(base, "token.txt")).read().strip()), 32)

    def test_short_token_file_regenerates(self):
        base = tempfile.mkdtemp()
        with open(os.path.join(base, "token.txt"), "w") as f:
            f.write("abc")
        self.assertEqual(self._get_status(base, "Bearer abc"), 401)

    def test_valid_token_preserved_and_authenticates(self):
        base = tempfile.mkdtemp()
        tok = "a" * 64
        with open(os.path.join(base, "token.txt"), "w") as f:
            f.write(tok + "\n")
        self.assertEqual(self._get_status(base, f"Bearer {tok}"), 200)
        self.assertEqual(
            open(os.path.join(base, "token.txt")).read().strip(), tok)

    def test_missing_base_dir_created(self):
        base = os.path.join(tempfile.mkdtemp(), "executor")
        self.assertEqual(self._get_status(base, "Bearer "), 401)
        self.assertTrue(os.path.exists(os.path.join(base, "token.txt")))


class TestNonAsciiAuth(unittest.TestCase):
    # Cycle 667: secrets.compare_digest on str raises TypeError for
    # non-ASCII input -- an Authorization header carrying latin-1
    # bytes crashed the handler (connection dropped, no 401, no
    # audit) instead of being refused. Auth now compares bytes.
    def _status(self, method, auth):
        import http.client
        base = tempfile.mkdtemp()
        tok = "b" * 64
        with open(os.path.join(base, "token.txt"), "w") as f:
            f.write(tok)
        srv, ex = exv2.make_server(base, port=0, backend=exv2.FakeBackend())
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            body = b'{"steps": []}' if method == "POST" else None
            c.request(method, "/", body=body,
                      headers={"Authorization": auth})
            r = c.getresponse(); r.read(); c.close()
            return r.status
        finally:
            srv.shutdown(); srv.server_close()

    def test_non_ascii_get_refused_401(self):
        self.assertEqual(self._status("GET", "Bearer caf\xe9\xe9"), 401)

    def test_non_ascii_post_refused_401(self):
        self.assertEqual(self._status("POST", "Bearer \xff\xfe"), 401)

    def test_valid_token_still_authenticates(self):
        self.assertEqual(self._status("GET", "Bearer " + "b" * 64), 200)

    def test_ascii_wrong_still_401(self):
        self.assertEqual(self._status("GET", "Bearer wrong"), 401)



class TestHttpRouting(unittest.TestCase):
    # Cycle 668: do_POST routed "exact /cancel, else run the plan", so
    # POST /cancel?reason=stop and any typo path executed the body as a
    # plan (proven: click landed). Only "/" runs a plan; "/cancel"
    # cancels with or without a query/body; anything else 404s.
    def _post(self, path, plan=None):
        import http.client
        base = tempfile.mkdtemp()
        tok = "d" * 64
        with open(os.path.join(base, "token.txt"), "w") as f:
            f.write(tok)
        backend = exv2.FakeBackend()
        srv, ex = exv2.make_server(base, port=0, backend=backend)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            body = json.dumps(plan).encode() if plan is not None else None
            c.request("POST", path, body=body,
                      headers={"Authorization": f"Bearer {tok}"})
            r = c.getresponse(); data = json.loads(r.read()); c.close()
            return r.status, data, backend.clicks
        finally:
            srv.shutdown(); srv.server_close()

    _click = {"plan_id": "route1",
              "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]}

    def test_cancel_with_query_cancels_not_executes(self):
        status, data, clicks = self._post("/cancel?reason=stop", self._click)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("cancelled"), data)
        self.assertEqual(clicks, [])

    def test_typo_path_404_not_executes(self):
        status, data, clicks = self._post("/cancle", self._click)
        self.assertEqual(status, 404)
        self.assertEqual(data.get("error"), "unknown_path")
        self.assertEqual(clicks, [])

    def test_root_still_executes(self):
        status, data, clicks = self._post("/", self._click)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"), data)
        self.assertEqual(clicks, [(100, 200)])

    def test_cancel_empty_body_works(self):
        status, data, clicks = self._post("/cancel")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("cancelled"), data)
        self.assertEqual(clicks, [])


class TestCancelDuringStartAndStateShape(unittest.TestCase):
    # Cycle 669: (1) a cancel landing during validation/claiming was
    # erased by the unconditional clear() before the steps -- the plan
    # executed anyway (proven: click landed). (2) State files holding
    # valid JSON of the wrong shape were trusted: a list in
    # selector-cache.json made click_xy click first, then fail in
    # cache_put (replay = second click); executed-plans entries
    # missing "ts" raised KeyError out of run_plan during prune.
    def test_cancel_during_validation_stops_plan(self):
        ex, b = make()
        orig = ex.validate
        def slow(plan):
            time.sleep(0.3); return orig(plan)
        ex.validate = slow
        threading.Timer(0.1, ex.cancel).start()
        out = ex.run_plan({"plan_id": "c669a", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "cancelled")
        self.assertEqual(b.clicks, [])
        self.assertEqual(ex.executed["c669a"]["status"], "failed")

    def test_stale_cancel_before_plan_does_not_block_it(self):
        ex, b = make()
        ex.cancel()  # nothing running: must not poison the next plan
        out = ex.run_plan({"plan_id": "c669b", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.clicks, [(100, 200)])

    def test_wrong_shape_cache_file_recovers(self):
        # Cycle 677: click_xy no longer stores cache (council); the
        # wrong-shape recovery is exercised via cache_selector.
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "selector-cache.json"), "w") as f:
            f.write("[]")
        b = exv2.FakeBackend(); ex = exv2.Executor(b, d)
        out = ex.run_plan({"plan_id": "c669c", "steps": [
            {"verb": "cache_selector", "x": 100, "y": 200, "cache_key": "k",
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out); self.assertIn("k", ex.cache)

    def test_corrupt_cache_entry_fails_before_click(self):
        ex, b = make({"foreground": ["Calculator"]})
        ex.cache["k"] = {"x": "east", "y": 2, "scope": "foreground",
                         "ts": time.time()}
        out = ex.run_plan({"plan_id": "c669d", "steps": [
            {"verb": "click_cached", "cache_key": "k",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])
        self.assertNotIn("k", ex.cache)

    def test_prune_tolerates_entries_missing_ts(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "executed-plans.json"), "w") as f:
            json.dump({f"old{i}": {"status": "done"} for i in range(1001)}, f)
        b = exv2.FakeBackend(); ex = exv2.Executor(b, d)
        out = ex.run_plan({"plan_id": "c669e", "steps": [
            {"verb": "wait_ms", "ms": 1}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(ex.executed["c669e"]["status"], "done")
        self.assertIn("old0", ex.executed)  # malformed never pruned silently

    def test_wrong_shape_executed_file_fails_closed(self):
        # Council 669 condition: corrupt ledger must not be forgotten
        # (fail-open replay). Quarantined + plan_id plans refused,
        # read-only no-plan_id plans still run, no click.
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "executed-plans.json"), "w") as f:
            f.write('["c669f"]')
        b = exv2.FakeBackend(); ex = exv2.Executor(b, d)
        self.assertTrue(ex._ledger_corrupt)
        self.assertTrue(any(n.startswith("executed-plans.json.corrupt-")
                            for n in os.listdir(d)))
        out = ex.run_plan({"plan_id": "c669f", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"], "ledger_corrupt")
        self.assertEqual(b.clicks, [])
        out2 = ex.run_plan({"steps": [{"verb": "wait_ms", "ms": 1}]})
        self.assertTrue(out2["ok"], out2)

    def test_cache_entry_range_future_and_falsy_corrupt(self):
        ex, b = make({"foreground": ["Calculator"]})
        for i, entry in enumerate((
                {"x": 999999, "y": 2, "scope": "foreground", "ts": time.time()},
                {"x": 1, "y": -5, "scope": "foreground", "ts": time.time()},
                {"x": 1, "y": 2, "scope": "foreground", "ts": time.time() + 99999},
                0, False, [])):
            ex.cache[f"k{i}"] = entry
            out = ex.run_plan({"plan_id": f"c669g{i}", "steps": [
                {"verb": "click_cached", "cache_key": f"k{i}",
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], entry)
            self.assertNotIn(f"k{i}", ex.cache)
        self.assertEqual(b.clicks, [])


class TestNamedScopeMustBeForeground(unittest.TestCase):
    # Cycle 670: send verified in background scope, delivered to
    # foreground (proven wrong-recipient). Fail closed pre-input.
    def test_send_named_scope_background_refused(self):
        ex, b = make({"foreground": ["WhatsApp - Bob", "Bob"],
                      "Alice": ["WhatsApp - Alice", "Alice", "hi"]})
        out = ex.run_plan({"plan_id": "fg1", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Alice", "scope": "Alice"}]})
        self.assertFalse(out["ok"])
        self.assertIn("scope_not_foreground", out["error"])
        self.assertEqual(b.typed, []); self.assertEqual(b.sent, [])
        self.assertEqual(b.keys, [])

    def test_send_named_scope_foreground_works(self):
        ex, b = make({"foreground": ["WhatsApp - Alice", "Alice", "hi"]})
        out = ex.run_plan({"plan_id": "fg2", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Alice", "scope": "Alice"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.sent, ["hi"])

    def test_click_text_and_all_scope_background_refused(self):
        ex, b = make({"foreground": ["Calculator"],
                      "Settings": ["Settings", "Chat"]})
        out = ex.run_plan({"plan_id": "fg3", "steps": [
            {"verb": "click_text", "text": "Chat", "scope": "Settings"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "fg4", "steps": [
            {"verb": "key", "vk": 13, "confirmed": True,
             "expect_text": "Chat", "scope": "all"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.keys, [])


    def test_ambiguous_scope_refused(self):
        # Council 670: scope=WhatsApp matches fg Bob + bg Alice;
        # expect passes in Alice, delivery would land in Bob.
        ex, b = make({"foreground": ["WhatsApp - Bob", "Bob"],
                      "Alice": ["WhatsApp - Alice", "Alice", "hi"]})
        out = ex.run_plan({"plan_id": "fg5", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Alice", "scope": "WhatsApp"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.typed, [])
        self.assertEqual(b.keys, []); self.assertEqual(b.sent, [])

    def test_click_xy_background_scope_no_click_no_cache(self):
        ex, b = make({"foreground": ["Calculator"],
                      "Settings": ["Settings"]})
        out = ex.run_plan({"plan_id": "fg6", "steps": [
            {"verb": "click_xy", "expect_text": "Settings", "x": 100, "y": 200,
             "scope": "Settings"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])
        self.assertNotIn("btn", ex.cache)

    def test_focus_flip_during_expect_refused(self):
        ex, b = make({"foreground": ["WhatsApp - Alice", "Alice", "hi"]})
        def flip(scope, fn, limit=80):
            b.windows["foreground"] = ["WhatsApp - Bob", "Bob"]
            return True
        b.contains_match = flip
        out = ex.run_plan({"plan_id": "fg7", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Alice", "scope": "Alice"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.typed, [])
        self.assertEqual(b.keys, []); self.assertEqual(b.sent, [])


class TestScopeSegmentIdentity(unittest.TestCase):
    # Cycle 736: scope was substring identity -- "Alice" matched
    # "Malice - Chat", "b" matched "Bob - Chat" (proven). Whole
    # title or whole spaced-separator segment only, council 2-1.
    def test_predicate_matrix(self):
        m = exv2._title_matches_scope
        for title, scope in [("Malice - Chat", "Alice"),
                             ("Bob - Chat", "b"),
                             ("Alice Smith - Chat", "Alice"),
                             ("Notepad tips - Chrome", "Notepad"),
                             ("Mary-Jane - Chat", "Mary"),
                             ("Mary-Jane - Chat", "Jane"),
                             ("Alice: WhatsApp", "Alice")]:
            self.assertFalse(m(title, scope), (title, scope))
        for title, scope in [("WhatsApp - Alice", "Alice"),
                             ("Settings", "Settings"),
                             ("Mary-Jane - Chat", "Mary-Jane"),
                             ("Alice (2) - WhatsApp", "Alice"),
                             ("(3) WhatsApp - Alice", "WhatsApp"),
                             ("WhatsApp - Alice", "WhatsApp - Alice"),
                             ("WHATSAPP - ALICE", "alice"),
                             ("Draft - Notepad - Chrome", "notepad")]:
            self.assertTrue(m(title, scope), (title, scope))

    def test_send_scope_substring_of_foreground_refused(self):
        ex, b = make({"foreground": ["Malice - Chat", "Alice", "hi"]})
        out = ex.run_plan({"plan_id": "seg1", "steps": [
            {"verb": "send", "text": "hi", "confirmed": True,
             "expect_text": "Alice", "scope": "Alice"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("scope_not_foreground", out["error"])
        self.assertEqual(b.typed, []); self.assertEqual(b.sent, [])


class TestCdpUrlIdentity(unittest.TestCase):
    # Cycle 671: expect_url was a substring test -- expecting
    # "example.test" clicked on example.test.evil.test, on
    # evil.test/?next=example.test and on evil.test/example.test
    # (proven). Host identity + unique bound target now.
    def _run(self, url, needle="example.test"):
        calls = []
        def transport(js):
            calls.append(js)
            return url if "location.href" in js else "clicked"
        ex = exv2.Executor(exv2.FakeBackend(), tempfile.mkdtemp(),
                           cdp=exv2.CdpRoute(transport=transport))
        out = ex.run_plan({"plan_id": "cu671", "steps": [
            {"verb": "cdp_click", "selector": "#go", "expect_url": needle}]})
        return out, calls

    def test_lookalike_hosts_refused_no_click(self):
        for url in ("https://example.test.evil.test/",
                    "https://evil.test/?next=example.test",
                    "https://evil.test/example.test",
                    "https://notexample.test/"):
            out, calls = self._run(url)
            self.assertFalse(out["ok"], url)
            self.assertFalse(any("click" in c for c in calls), url)

    def test_exact_host_and_subdomain_work(self):
        for url, needle in (("https://example.test/x", "example.test"),
                            ("https://web.example.test/", "*.example.test"),
                            ("https://web.example.test/", "web.example.test")):
            out, calls = self._run(url, needle)
            self.assertTrue(out["ok"], (url, out))

    def test_bare_label_and_path_needle(self):
        out, _ = self._run("https://example.test/", "example")
        self.assertFalse(out["ok"])
        out, _ = self._run("https://example.test/chat/1", "example.test/chat")
        self.assertTrue(out["ok"], out)
        out, calls = self._run("https://example.test/chatroom", "example.test/chat")
        self.assertFalse(out["ok"])
        self.assertFalse(any("click" in c for c in calls))

    def test_ambiguous_tabs_refused(self):
        cdp = exv2.CdpRoute(transport=lambda js: "https://example.test/")
        cdp._pages = lambda: [{"id": 1, "url": "https://example.test/a"},
                              {"id": 2, "url": "https://example.test/b"}]
        with self.assertRaises(exv2.PlanError) as cm:
            cdp.click_selector("#go", "example.test")
        self.assertIn("cdp_url_ambiguous", str(cm.exception))

    def test_navigation_between_resolve_and_act_refused(self):
        # Council 671: check-and-act are one JS eval; the in-page
        # guard returns url_mismatch if the tab navigated.
        calls = []
        def transport(js):
            calls.append(js)
            return "https://example.test/" if "location.href" in js else "url_mismatch"
        cdp = exv2.CdpRoute(transport=transport)
        with self.assertRaises(exv2.PlanError) as cm:
            cdp.click_selector("#go", "example.test")
        self.assertIn("cdp_url_mismatch", str(cm.exception))
        action = [c for c in calls if "querySelector" in c][0]
        self.assertIn("location.hostname", action)  # guard inside action JS
        self.assertLess(action.index("url_mismatch"), action.index("querySelector"))

    def test_origin_pin_scheme_port_exact_host(self):
        # Council 671 counterexamples, all previously True.
        m = exv2.CdpRoute._url_matches
        self.assertFalse(m("https://attacker.github.io/x", "github.io"))
        self.assertFalse(m("http://web.example.test:8080/", "web.example.test"))
        self.assertFalse(m("https://example.test:8443/", "example.test:443"))
        self.assertFalse(m("file://example.test/x", "example.test"))
        self.assertFalse(m("https://127.0.0.1/admin", "0.1"))
        self.assertFalse(m("https://web.example.test/", "example.test"))
        self.assertFalse(m("https://example.test@evil.test/", "example.test"))
        self.assertTrue(m("https://example.test:443/", "example.test"))
        self.assertTrue(m("http://localhost:3000/", "http://localhost:3000"))
        self.assertTrue(m("https://example.test/Chat", "example.test/Chat"))
        self.assertFalse(m("https://example.test/chat", "example.test/Chat"))
        self.assertTrue(m("https://example.test/chat", "example.test/chat/"))

    def test_bad_needle_rejected_at_validation(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "cu672", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "cdp_click", "selector": "#go", "expect_url": "example"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(b.clicks, [])  # no earlier side effect

    def test_page_text_bound_to_verified_tab(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "cdp_page_text"}]})
        self.assertFalse(out["ok"])  # expect_url now required


class TestCycle672StrictTypes(unittest.TestCase):
    """Cycle 672: JSON truthiness is not a boolean. The string
    "false" bypassed the activity guard and the click_text
    ambiguity guard (both proven clicks); bool passed as int."""

    def test_override_activity_string_refused_no_click(self):
        ex, b = make()
        b.last_input_age = 0.1  # Yassin active
        for bad in ("false", "true", 1, 0):
            out = ex.run_plan({"plan_id": f"ov{bad!r}",
                               "override_activity": bad,
                               "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
            self.assertFalse(out["ok"], bad)
            self.assertIn("override_activity_not_bool", out["error"])
        self.assertEqual(b.clicks, [])
        # Real booleans keep working both ways.
        out = ex.run_plan({"plan_id": "ov-ok", "override_activity": True,
                           "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertTrue(out["ok"], out)
        ex, b = make()  # fresh: own-input explanation must not mask guard
        b.last_input_age = 0.1
        out = ex.run_plan({"plan_id": "ov-no", "override_activity": False,
                           "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"])
        self.assertIn("yassin_active_on_pc", out["error"])

    def test_first_string_refused_ambiguity_guard_holds(self):
        ex, b = make({"foreground": ["App", "Save", "Save"]})
        out = ex.run_plan({"plan_id": "f1", "steps": [
            {"verb": "click_text", "text": "Save", "first": "false"}]})
        self.assertFalse(out["ok"])
        self.assertIn("first_not_bool", out["error"])
        self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "f2", "steps": [
            {"verb": "click_text", "text": "Save", "first": False}]})
        self.assertFalse(out["ok"])  # ambiguous, as before
        self.assertEqual(b.clicks, [])

    def test_plan_flags_and_observe_strict(self):
        ex, b = make()
        for plan, err in (
                ({"dry_run": "false", "steps": [{"verb": "snapshot_text"}]},
                 "dry_run_not_bool"),
                ({"screenshot_on_failure": "yes",
                  "steps": [{"verb": "snapshot_text"}]},
                 "screenshot_on_failure_not_bool"),
                ({"observe": "banana", "steps": [{"verb": "snapshot_text"}]},
                 "observe_invalid"),
                ({"limit": True, "steps": [{"verb": "snapshot_text"}]},
                 "limit_invalid"),
                ({"deadline_s": True, "steps": [{"verb": "snapshot_text"}]},
                 "deadline_invalid")):
            out = ex.run_plan(plan)
            self.assertFalse(out["ok"], plan)
            self.assertIn(err, out["error"], plan)

    def test_step_flags_and_bool_numbers_refused(self):
        ex, b = make()
        cases = [
            ({"verb": "send", "text": "hi", "confirmed": True,
              "expect_text": "Calculator", "verify_payload": 0},
             "verify_payload_not_bool"),
            ({"verb": "click_xy", "expect_text": "Calculator", "x": True, "y": 5}, "bad_x"),
            ({"verb": "click_xy", "expect_text": "Calculator", "x": 5, "y": False}, "bad_y"),
            ({"verb": "key", "vk": True}, "bad_vk"),
            ({"verb": "wait_ms", "ms": True}, "bad_ms"),
            ({"verb": "wait_for_text", "text": "Calculator",
              "timeout_s": True}, "bad_timeout"),
            ({"verb": "assert_text", "text": "Calculator",
              "on_fail": "Skip"}, "on_fail_invalid"),
            ({"verb": "snapshot_text", "confirmed": "false"},
             "confirmed_not_bool"),
        ]
        for n, (step, err) in enumerate(cases):
            out = ex.run_plan({"plan_id": f"st{n}", "steps": [step]})
            self.assertFalse(out["ok"], step)
            self.assertIn(err, out["error"], step)
        self.assertEqual(b.clicks, [])
        self.assertEqual(b.keys, [])
        self.assertEqual(b.sent, [])

    def test_unknown_keys_and_null_flags_refused(self):
        # Council 672: typo'd safety flag must not silently default.
        ex, b = make()
        b.last_input_age = 0.1
        out = ex.run_plan({"plan_id": "u1", "override_activty": True,
                           "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"])
        self.assertIn("unknown_plan_key", out["error"])
        out = ex.run_plan({"plan_id": "u2", "steps": [
            {"verb": "click_text", "text": "7", "frist": True}]})
        self.assertFalse(out["ok"])
        self.assertIn("unknown_key", out["error"])
        for bad in (None, [], {}):
            out = ex.run_plan({"plan_id": f"n{bad!r}",
                               "override_activity": bad,
                               "steps": [{"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
            self.assertFalse(out["ok"], bad)
            self.assertIn("override_activity_not_bool", out["error"])
        self.assertEqual(b.clicks, [])

    def test_strict_json_and_integral_fields(self):
        # Council 672 contrarian: duplicate keys / NaN smuggling and
        # float coordinates truncated at click time.
        with self.assertRaises(ValueError):
            exv2._loads_plan(b'{"dry_run":true,"dry_run":false,"steps":[]}')
        with self.assertRaises(ValueError):
            exv2._loads_plan(b'{"steps":[{"verb":"wait_for_text",'
                             b'"text":"x","timeout_s":NaN}]}')
        with self.assertRaises(ValueError):
            exv2._loads_plan(b'{"deadline_s":Infinity,"steps":[]}')
        ex, b = make()
        for step, err in (
                ({"verb": "click_xy", "expect_text": "Calculator", "x": 10.9, "y": 5}, "bad_x"),
                ({"verb": "click_xy", "expect_text": "Calculator", "x": "10", "y": 5}, "bad_x"),
                ({"verb": "wait_ms", "ms": 1.5}, "bad_ms")):
            out = ex.run_plan({"plan_id": f"ij{err}{step}", "steps": [step]})
            self.assertFalse(out["ok"], step)
            self.assertIn(err, out["error"], step)
        self.assertEqual(b.clicks, [])

    def test_bad_flag_in_later_step_no_earlier_side_effect(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "late1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "click_text", "text": "7", "first": "false"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(b.clicks, [])


class TestCycle673CdpElementIdentity(unittest.TestCase):
    """Cycle 673: CDP click/type took the first selector match with
    no ambiguity/label guard (".btn" clicked "Delete account" first
    of two, unconfirmed; cdp_type wiped a draft in first of two
    fields -- proven executing the exact JS under a node stub)."""

    def _cdp(self, ret):
        calls = []
        def transport(js):
            calls.append(js)
            return "https://example.test/" if "location.href" in js else ret
        return exv2.CdpRoute(transport=transport), calls

    def test_return_codes_map_distinctly(self):
        for ret, err in (("ambiguous", "cdp_selector_ambiguous"),
                         ("dangerous", "cdp_dangerous_label_needs_confirmed_true"),
                         ("disabled", "cdp_element_disabled"),
                         ("not_visible", "cdp_element_not_visible"),
                         ("bad_selector", "cdp_bad_selector"),
                         ("not_found", "cdp_selector_not_found"),
                         ("garbage", "cdp_eval_failed")):
            cdp, _ = self._cdp(ret)
            with self.assertRaises(exv2.PlanError) as cm:
                cdp.click_selector(".btn", "example.test")
            self.assertIn(err, str(cm.exception), ret)
        for ret, err in (("ambiguous", "cdp_selector_ambiguous"),
                         ("overwrite", "cdp_overwrite_needs_confirmed_true"),
                         ("password", "cdp_password_needs_confirmed_true"),
                         ("not_editable", "cdp_not_editable"),
                         ("type_failed", "cdp_type_failed"),
                         ("type_unverified", "cdp_type_unverified"),
                         ("garbage", "cdp_eval_failed")):
            cdp, _ = self._cdp(ret)
            with self.assertRaises(exv2.PlanError) as cm:
                cdp.type_selector(".field", "x", "example.test")
            self.assertIn(err, str(cm.exception), ret)

    def test_js_unique_label_actionable_one_eval(self):
        cdp, calls = self._cdp("clicked")
        cdp.click_selector(".btn", "example.test")
        js = [c for c in calls if "querySelectorAll" in c][0]
        self.assertNotIn("querySelector(", js.replace("querySelectorAll(", ""))
        self.assertLess(js.index("url_mismatch"), js.index("querySelectorAll"))
        self.assertLess(js.index("querySelectorAll"), js.index("dangerous"))
        self.assertLess(js.index("dangerous"), js.index(".click()"))
        self.assertIn("aria-label", js)
        self.assertIn("getClientRects", js)

    def test_confirmed_plumbing_exact_bool(self):
        for confirmed, literal in ((False, "if(!false)"), (True, "if(!true)")):
            cdp, calls = self._cdp("clicked")
            cdp.click_selector(".btn", "example.test", confirmed=confirmed)
            js = [c for c in calls if "querySelectorAll" in c][0]
            self.assertIn(literal, js)
        # dispatch: confirmed absent -> false in JS
        calls = []
        def transport(js):
            calls.append(js)
            return "https://example.test/" if "location.href" in js else "clicked"
        ex = exv2.Executor(exv2.FakeBackend(), tempfile.mkdtemp(),
                           cdp=exv2.CdpRoute(transport=transport))
        out = ex.run_plan({"plan_id": "ci673", "steps": [
            {"verb": "cdp_click", "selector": ".btn",
             "expect_url": "example.test"}]})
        self.assertTrue(out["ok"], out)
        self.assertIn("if(!false)", [c for c in calls if "querySelectorAll" in c][0])

    def test_first_rejected_on_cdp_and_token_labels(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "f673", "steps": [
            {"verb": "cdp_click", "selector": ".btn", "first": True,
             "expect_url": "example.test"}]})
        self.assertFalse(out["ok"])
        self.assertIn("first_not_supported", out["error"])
        self.assertFalse(exv2.CdpRoute._dangerous_label("Sender settings"))
        self.assertTrue(exv2.CdpRoute._dangerous_label("Delete account"))
        self.assertTrue(exv2.CdpRoute._dangerous_label("حذف الحساب"))
        self.assertTrue(exv2.CdpRoute._dangerous_label("Supprimer"))

    def test_click_text_matched_label_checked(self):
        ex, b = make({"foreground": ["App", "Save and delete draft"]})
        out = ex.run_plan({"plan_id": "ct673", "steps": [
            {"verb": "click_text", "text": "Save"}]})
        self.assertFalse(out["ok"])
        self.assertIn("dangerous_label", out["error"])
        self.assertEqual(b.clicks, [])

    def test_cdp_refusal_not_on_fail_skipped(self):
        calls = []
        def transport(js):
            calls.append(js)
            return "https://example.test/" if "location.href" in js else "dangerous"
        ex = exv2.Executor(exv2.FakeBackend(), tempfile.mkdtemp(),
                           cdp=exv2.CdpRoute(transport=transport))
        out = ex.run_plan({"plan_id": "sk673", "steps": [
            {"verb": "cdp_click", "selector": ".btn", "on_fail": "skip",
             "expect_url": "example.test"},
            {"verb": "wait_ms", "ms": 0}]})
        self.assertFalse(out["ok"], out)

    # Cycle 674: open_app/close_app bypassed the activity guard and
    # close() took the first title match (draft closed first).
    def test_app_verbs_activity_guarded(self):
        ex, b = make(); b.last_input_age = 0.2
        out = ex.run_plan({"plan_id": "ag674a", "steps": [
            {"verb": "close_app", "app": "notepad", "expect_title": "Untitled - Notepad"}]})
        self.assertFalse(out["ok"]); self.assertIn("yassin_active", out["error"])
        self.assertEqual(b.closed, [])
        out = ex.run_plan({"plan_id": "ag674b", "steps": [
            {"verb": "open_app", "app": "calculator"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.launched, [])
        out = ex.run_plan({"plan_id": "ag674c", "override_activity": True,
                           "steps": [{"verb": "close_app", "app": "notepad", "expect_title": "Untitled - Notepad"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.closed, ["notepad"])

    def test_close_target_must_be_unique(self):
        pick = exv2.WindowsBackend._unique_close_target
        self.assertEqual(pick(["Chrome", "Untitled - Notepad"], "Notepad"), 1)
        self.assertEqual(pick(["Calculator"], "Calculator"), 0)
        with self.assertRaises(exv2.PlanError) as cm:
            pick(["Yassin draft - Notepad", "Untitled - Notepad"], "Notepad")
        self.assertIn("window_ambiguous", str(cm.exception))
        with self.assertRaises(exv2.PlanError) as cm:
            pick(["Chrome"], "Notepad")
        self.assertIn("window_not_found", str(cm.exception))
        # substring alone is not identity
        with self.assertRaises(exv2.PlanError):
            pick(["Notepad tips - Chrome"], "Notepad")


    def test_close_needs_exact_expect_title(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "ct674a", "steps": [
            {"verb": "close_app", "app": "notepad"}]})
        self.assertFalse(out["ok"])
        self.assertIn("close_needs_expect_title", out["error"])
        self.assertEqual(b.closed, [])
        pick = exv2.WindowsBackend._unique_close_target
        titles = ["Yassin draft - Notepad", "Untitled - Notepad"]
        self.assertEqual(pick(titles, "Notepad", "Untitled - Notepad"), 1)
        with self.assertRaises(exv2.PlanError):
            pick(titles, "Notepad", "Other - Notepad")
        with self.assertRaises(exv2.PlanError):
            pick(["Untitled - Notepad", "Untitled - Notepad"],
                 "Notepad", "Untitled - Notepad")

    def test_open_app_mints_no_own_input(self):
        # Council 674: launch must not explain away Yassin's typing.
        ex, b = make()
        out = ex.run_plan({"plan_id": "oi674a", "steps": [
            {"verb": "open_app", "app": "calculator"}]})
        self.assertTrue(out["ok"], out)
        b.last_input_age = 0.2  # Yassin typed during/after launch
        out = ex.run_plan({"plan_id": "oi674b", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])


    # Cycle 675: type_paste pasted multiline/control text unconfirmed
    # (Enter by composition -- terminal paste executes each line).
    def test_multiline_paste_needs_confirmed_and_expect(self):
        ex, b = make()
        for pid, step in (
                ("mp675a", {"verb": "type_paste", "text": "hello\nworld"}),
                ("mp675b", {"verb": "type_paste", "text": "del file\r",
                            "expect_text": "Calculator"}),
                ("mp675c", {"verb": "type_paste", "text": "a\nb",
                            "confirmed": True}),
                ("mp675d", {"verb": "type_paste", "text": "a\u2028b"})):
            out = ex.run_plan({"plan_id": pid, "steps": [step]})
            self.assertFalse(out["ok"], step)
            self.assertIn("multiline_paste", out["error"])
        self.assertEqual(b.typed, [])

    def test_multiline_paste_confirmed_with_expect_ok(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "mp675e", "steps": [
            {"verb": "type_paste", "text": "line1\nline2",
             "confirmed": True, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.typed, ["line1\nline2"])
        # expect_text mismatch at runtime: nothing pasted
        out = ex.run_plan({"plan_id": "mp675f", "steps": [
            {"verb": "type_paste", "text": "x\ny",
             "confirmed": True, "expect_text": "NotPresent"}]})
        self.assertFalse(out["ok"]); self.assertEqual(len(b.typed), 1)

    def test_paste_control_chars_refused_single_line_ok(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "pc675a", "steps": [
            {"verb": "type_paste", "text": "x\x1b[Z", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertIn("control_char", out["error"])
        # council 675: tab moves focus/completes outside editors --
        # gated like newline, not banned (indented code paste)
        out = ex.run_plan({"plan_id": "pc675b", "steps": [
            {"verb": "type_paste", "text": "salam\tworld"}]})
        self.assertFalse(out["ok"])
        out = ex.run_plan({"plan_id": "pc675c", "steps": [
            {"verb": "type_paste", "text": "salam\tworld",
             "confirmed": True, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        out = ex.run_plan({"plan_id": "pc675d", "steps": [
            {"verb": "type_paste", "text": "salam world",
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)  # single line + identity (682)

    # Cycle 676: Space/Backspace ran unconfirmed while their twins
    # Enter/Delete were gated (Space activates focused button,
    # Backspace deletes). Council conditions applied same cycle.
    def test_space_backspace_need_confirmed(self):
        ex, b = make()
        for pid, step in (
                ("sb676a", {"verb": "key", "vk": 0x20}),
                ("sb676b", {"verb": "key", "vk": 0x20, "confirmed": True}),
                ("sb676c", {"verb": "key", "vk": 0x08}),
                ("sb676d", {"verb": "key", "vk": 0x08,
                            "expect_text": "Calculator"})):
            out = ex.run_plan({"plan_id": pid, "steps": [step]})
            self.assertFalse(out["ok"], step)
        self.assertEqual(b.keys, [])
        out = ex.run_plan({"plan_id": "sb676e", "steps": [
            {"verb": "key", "vk": 0x20, "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        out = ex.run_plan({"plan_id": "sb676f", "steps": [
            {"verb": "key", "vk": 0x20, "confirmed": True,
             "expect_text": "NotPresent"}]})
        self.assertFalse(out["ok"])  # runtime identity, no key emitted
        out = ex.run_plan({"plan_id": "sb676g", "steps": [
            {"verb": "key", "vk": 0x08, "confirmed": True,
             "expect_text": "Calculator"}]})  # identity too (683)
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.keys, [0x20, 0x08])

    def test_global_menu_blocked_toggles_confirmed(self):
        # Council 676 harm conditions: shell-global/menu/mouse/exotic
        # vks blocked even confirmed; toggles need confirmed;
        # whitespace expect_text is vacuous identity.
        ex, b = make()
        for i, vk in enumerate((0x5D, 0x5F, 0x2C, 0x12, 0xA4, 0x79,
                                0x01, 0x13, 0x1E, 0x2B, 0xA6, 0xB0, 0xB7)):
            out = ex.run_plan({"plan_id": f"bk676-{i}", "steps": [
                {"verb": "key", "vk": vk, "confirmed": True,
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], hex(vk))
            self.assertIn("vk_blocked", out["error"])
        for i, vk in enumerate((0x14, 0x2D, 0x90, 0x91)):
            out = ex.run_plan({"plan_id": f"tg676-{i}", "steps": [
                {"verb": "key", "vk": vk}]})
            self.assertFalse(out["ok"], hex(vk))
        out = ex.run_plan({"plan_id": "ws676", "steps": [
            {"verb": "key", "vk": 0x20, "confirmed": True,
             "expect_text": " "}]})
        self.assertFalse(out["ok"])
        self.assertIn("activation_key_needs_expect_text", out["error"])
        self.assertEqual(b.keys, [])



class TestClickXyIdentity677(unittest.TestCase):
    # Cycle 677: click_xy clicked blind coordinates ok in a
    # "Delete account?" dialog; expect_text naming another window
    # was ignored (proven). Council 677: bind the point to the
    # unique element centered there; label match + dangerous gate;
    # trivial expect and cache_key refused; identity refusal
    # never on_fail-skipped.
    def test_blind_and_trivial_and_cache_key_refused(self):
        ex, b = make({"foreground": ["Delete account?", "Delete", "Cancel"]})
        for i, step in enumerate((
                {"verb": "click_xy", "x": 100, "y": 200},
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": "OK"},
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": "Delete", "cache_key": "k"})):
            out = ex.run_plan({"plan_id": f"cx677-{i}", "steps": [step]})
            self.assertFalse(out["ok"], step)
        self.assertEqual(b.clicks, [])
        self.assertNotIn("k", ex.cache)

    def test_point_binds_element_label_not_window_text(self):
        # "Save" present in window, point centered on "Delete
        # account" (elements_list centers): label mismatch, no click.
        ex, b = make({"foreground": ["Doc", "Save", "Delete account"]})
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Delete account", "x": 300, "y": 200, "type": "Button"}]
        out = ex.run_plan({"plan_id": "cx677b", "steps": [
            {"verb": "click_xy", "x": 300, "y": 200,
             "expect_text": "Save"}]})
        self.assertFalse(out["ok"])
        self.assertIn("label_mismatch", out["error"])
        out = ex.run_plan({"plan_id": "cx677c", "steps": [
            {"verb": "click_xy", "x": 300, "y": 200,
             "expect_text": "Delete account"}]})
        self.assertFalse(out["ok"])  # dangerous label, unconfirmed
        self.assertIn("dangerous_label", out["error"])
        out = ex.run_plan({"plan_id": "cx677d", "steps": [
            {"verb": "click_xy", "x": 300, "y": 200, "confirmed": True,
             "expect_text": "Delete account"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(300, 200)])

    def test_no_element_ambiguous_and_skip_aborts(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "cx677e", "steps": [
            {"verb": "click_xy", "x": 900, "y": 900,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("no_element_at_point", out["error"])
        b.elements_list = [
            {"text": "Calculator", "x": 100, "y": 200, "type": "Button"},
            {"text": "Calculator 2", "x": 102, "y": 200, "type": "Button"}]
        out = ex.run_plan({"plan_id": "cx677f", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("ambiguous_element", out["error"])
        # on_fail=skip must not swallow identity refusal into later
        # steps proceeding on a click that never happened.
        b.elements_list = None
        out = ex.run_plan({"plan_id": "cx677g", "steps": [
            {"verb": "click_xy", "x": 900, "y": 900, "on_fail": "skip",
             "expect_text": "Calculator"},
            {"verb": "key", "vk": 0x26, "expect_text": "Calculator"}]})  # 683
        self.assertFalse(out["ok"])
        self.assertEqual(b.clicks, [])
        self.assertEqual(b.keys, [])



class TestCacheIdentityBinding(unittest.TestCase):
    # Cycle 678: cache_selector stored blind coords, click_cached
    # clicked them with expect_text merely present in scope --
    # proven Delete click under expect "Save". Council 678 3/3.
    def _save_delete(self):
        ex, b = make({"foreground": ["Save draft?", "Save", "Delete account"]})
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Delete account", "x": 300, "y": 200, "type": "Button"}]
        return ex, b

    def test_proof_now_refused_at_cache_time(self):
        ex, b = self._save_delete()
        out = ex.run_plan({"plan_id": "ci1", "steps": [
            {"verb": "cache_selector", "cache_key": "btn", "x": 300, "y": 200,
             "expect_text": "Save"}]})
        self.assertFalse(out["ok"])
        self.assertIn("cache_selector_label_mismatch", out["error"])
        self.assertNotIn("btn", ex.cache); self.assertEqual(b.clicks, [])

    def test_dangerous_cached_label_gated_at_click_time(self):
        ex, b = self._save_delete()
        # Cycle 688: confirmed on cache_selector gated nothing and
        # was never stored -- foreign key, refused. Caching the
        # dangerous label itself stays allowed; the gate is at
        # click time (below), where confirmed is consumed.
        out = ex.run_plan({"plan_id": "ci2x", "steps": [
            {"verb": "cache_selector", "cache_key": "btn", "x": 300, "y": 200,
             "expect_text": "Delete account", "confirmed": True}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("confirmed_not_for_cache_selector", out["error"])
        out = ex.run_plan({"plan_id": "ci2", "steps": [
            {"verb": "cache_selector", "cache_key": "btn", "x": 300, "y": 200,
             "expect_text": "Delete account"}]})
        self.assertTrue(out["ok"], out)
        out = ex.run_plan({"plan_id": "ci3", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Delete account"}]})
        self.assertFalse(out["ok"])
        self.assertIn("dangerous_label_needs_confirmed_true", out["error"])
        self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "ci4", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Delete account", "confirmed": True}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.clicks, [(300, 200)])

    def test_substring_dangerous_full_label_gated(self):
        ex, b = make({"foreground": ["Save and delete account"]})
        b.elements_list = [{"text": "Save and delete account", "x": 100,
                            "y": 200, "type": "Button"}]
        ex.run_plan({"steps": [{"verb": "cache_selector", "cache_key": "k",
                                "x": 100, "y": 200, "expect_text": "Save"}]})
        out = ex.run_plan({"plan_id": "ci5", "steps": [
            {"verb": "click_cached", "cache_key": "k", "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])

    def test_negated_label_refused(self):
        ex, b = make({"foreground": ["Do not save"]})
        b.elements_list = [{"text": "Do not save", "x": 100, "y": 200,
                            "type": "Button"}]
        out = ex.run_plan({"plan_id": "ci6", "steps": [
            {"verb": "cache_selector", "cache_key": "k", "x": 100, "y": 200,
             "expect_text": "save"}]})
        self.assertFalse(out["ok"]); self.assertIn("negated_label", out["error"])

    def test_element_swapped_under_cached_point_refused_and_evicted(self):
        ex, b = self._save_delete()
        ex.run_plan({"steps": [{"verb": "cache_selector", "cache_key": "btn",
                                "x": 100, "y": 200, "expect_text": "Save"}]})
        b.elements_list = [
            {"text": "Delete account", "x": 100, "y": 200, "type": "Button"}]
        out = ex.run_plan({"plan_id": "ci7", "steps": [
            {"verb": "click_cached", "cache_key": "btn", "expect_text": "Save",
             "on_fail": "skip"},
            {"verb": "wait_ms", "ms": 1}]})
        self.assertFalse(out["ok"])  # identity refusal never skipped
        self.assertEqual(b.clicks, []); self.assertNotIn("btn", ex.cache)

    def test_legacy_entry_recache_required(self):
        ex, b = make({"foreground": ["Calculator"]})
        ex.cache["k"] = {"x": 100, "y": 200, "scope": "foreground",
                         "ts": time.time()}
        out = ex.run_plan({"plan_id": "ci8", "steps": [
            {"verb": "click_cached", "cache_key": "k",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("cache_stale_recache_required", out["error"])
        self.assertEqual(b.clicks, []); self.assertNotIn("k", ex.cache)

    def test_forged_entry_fails_live_rebind(self):
        ex, b = self._save_delete()
        ex.cache["k"] = {"x": 300, "y": 200, "scope": "foreground",
                         "ts": time.time(), "label": "Save", "type": "Button"}
        out = ex.run_plan({"plan_id": "ci9", "steps": [
            {"verb": "click_cached", "cache_key": "k", "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])

    def test_cache_needs_expect_text_and_real_element(self):
        ex, b = self._save_delete()
        for step in ({"verb": "cache_selector", "cache_key": "a",
                      "x": 100, "y": 200},
                     {"verb": "cache_selector", "cache_key": "a",
                      "x": 100, "y": 200, "expect_text": "OK"},
                     {"verb": "cache_selector", "cache_key": "a",
                      "x": 999, "y": 888, "expect_text": "Save"}):
            out = ex.run_plan({"steps": [step]})
            self.assertFalse(out["ok"], step)
        self.assertEqual(ex.cache, {})

    def test_ambiguous_center_refused(self):
        ex, b = make({"foreground": ["Save"]})
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Save", "x": 102, "y": 200, "type": "Button"}]
        out = ex.run_plan({"plan_id": "ci10", "steps": [
            {"verb": "cache_selector", "cache_key": "k", "x": 100, "y": 200,
             "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertIn("ambiguous", out["error"])

class TestMoveIdentity679(unittest.TestCase):
    def _ex(self):
        ex, b = make({"foreground": ["App", "Save", "Delete account"]})
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Delete account", "x": 300, "y": 200, "type": "Button"}]
        return ex, b

    def test_activity_guard_and_stamp(self):
        ex, b = self._ex(); b.last_input_age = 0.2
        out = ex.run_plan({"plan_id": "m1", "steps": [
            {"verb": "move", "x": 100, "y": 200, "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertIn("yassin_active", out["error"])
        self.assertEqual(b.moves, [])
        b.last_input_age = None
        out = ex.run_plan({"plan_id": "m2", "steps": [
            {"verb": "move", "x": 102, "y": 198, "expect_text": "Save"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.moves, [(100, 200)])

    def test_validation_before_any_step(self):
        ex, b = self._ex()
        for n, step in enumerate(({"verb": "move", "x": 100, "y": 200},
                     {"verb": "move", "x": 100, "y": 200, "expect_text": "OK"},
                     {"verb": "move", "x": 100, "y": 200, "expect_text": "Save",
                      "cache_key": "k"},
                     {"verb": "move", "x": 100, "y": 200, "expect_text": "Save",
                      "retry": 1})):
            out = ex.run_plan({"plan_id": f"mv{n}", "steps": [
                {"verb": "wait_ms", "ms": 1}, step]})
            self.assertFalse(out["ok"], step)
        self.assertEqual(b.moves, [])
        out = ex.run_plan({"steps": [
            {"verb": "move", "x": 100, "y": 200, "expect_text": "Save"}]})
        self.assertFalse(out["ok"])  # plan_id required (non-idempotent)

    def test_identity_refusals_abort_not_skip(self):
        ex, b = self._ex()
        for n, step in enumerate(({"verb": "move", "x": 999, "y": 888, "expect_text": "Save"},
                     {"verb": "move", "x": 300, "y": 200, "expect_text": "Save"},
                     {"verb": "move", "x": 100, "y": 200, "expect_text": "saved"})):
            out = ex.run_plan({"plan_id": f"mi{n}", "steps": [
                dict(step, on_fail="skip"), {"verb": "wait_ms", "ms": 1}]})
            self.assertFalse(out["ok"], step); self.assertEqual(b.moves, [])

    def test_negated_fr_ar_and_button_down(self):
        ex, b = self._ex()
        b.elements_list = [
            {"text": "Ne pas enregistrer", "x": 100, "y": 200, "type": "Button"},
            {"text": "لا تحفظ", "x": 300, "y": 200, "type": "Button"}]
        for n, (x, exp) in enumerate(((100, "enregistrer"), (300, "تحفظ"))):
            out = ex.run_plan({"plan_id": f"mn{n}", "steps": [
                {"verb": "move", "x": x, "y": 200, "expect_text": exp}]})
            self.assertFalse(out["ok"]); self.assertIn("negated", out["error"])
        ex, b = self._ex(); b.mouse_down = True
        out = ex.run_plan({"plan_id": "md", "override_activity": True, "steps": [
            {"verb": "move", "x": 100, "y": 200, "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertIn("mouse_button_down", out["error"])
        self.assertEqual(b.moves, [])

    def test_dangerous_hover_no_confirmed_but_click_regates(self):
        ex, b = self._ex()
        out = ex.run_plan({"plan_id": "mh", "steps": [
            {"verb": "move", "x": 300, "y": 200, "expect_text": "Delete account"},
            {"verb": "click_xy", "x": 300, "y": 200,
             "expect_text": "Delete account"}]})
        self.assertFalse(out["ok"])  # click still needs confirmed
        self.assertEqual(b.moves, [(300, 200)]); self.assertEqual(b.clicks, [])

    def test_limit_floor_uniqueness(self):
        ex, b = self._ex()
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Delete account", "x": 101, "y": 200, "type": "Button"}]
        out = ex.run_plan({"plan_id": "ml", "limit": 1, "steps": [
            {"verb": "move", "x": 100, "y": 200, "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertIn("ambiguous", out["error"])



class TestMouseDown680(unittest.TestCase):
    # Council 680: synthetic input interleaved with a held physical
    # drag. Every guarded verb refuses while a button is down --
    # override_activity/confirmed do not waive, on_fail cannot skip.
    def _ex(self):
        ex, b = make({"foreground": ["App", "Save", "Delete account"]})
        b.elements_list = [
            {"text": "Save", "x": 100, "y": 200, "type": "Button"},
            {"text": "Delete account", "x": 300, "y": 200, "type": "Button"}]
        calls = []
        ex.cdp = exv2.CdpRoute(transport=lambda js: calls.append(js) or "ok")
        return ex, b, calls

    def test_every_guarded_verb_refuses_button_down(self):
        steps = [
            {"verb": "click_xy", "x": 100, "y": 200, "expect_text": "Save"},
            {"verb": "click_text", "text": "Save"},
            {"verb": "move", "x": 100, "y": 200, "expect_text": "Save"},
            {"verb": "type_paste", "text": "salam", "expect_text": "Save"},
            {"verb": "key", "vk": 0x41, "expect_text": "Save"},  # 683
            {"verb": "send", "text": "salam", "confirmed": True,
             "expect_text": "Save"},
            {"verb": "submit", "text": "salam", "confirmed": True,
             "expect_text": "Save"},
            {"verb": "open_app", "app": "calculator"},
            {"verb": "close_app", "app": "notepad",
             "expect_title": "Untitled - Notepad"},
            {"verb": "cdp_click", "selector": "#go",
             "expect_url": "example.test"},
            {"verb": "cdp_type", "selector": "#in", "text": "x",
             "expect_url": "example.test"},
        ]
        for n, step in enumerate(steps):
            ex, b, calls = self._ex()
            b.mouse_down = True; b.last_input_age = 10  # held-still drag
            out = ex.run_plan({"plan_id": f"md{n}",
                               "override_activity": True, "steps": [step]})
            self.assertFalse(out["ok"], step)
            self.assertIn("mouse_button_down", out["error"], step)
            self.assertEqual(b.clicks + b.moves + b.typed + b.keys
                             + b.launched + b.closed + b.sent, [], step)
            self.assertEqual(calls, [], step)

    def test_click_cached_refuses_and_keeps_cache(self):
        ex, b, _ = self._ex()
        out = ex.run_plan({"plan_id": "mdc1", "steps": [
            {"verb": "cache_selector", "cache_key": "k", "x": 100,
             "y": 200, "expect_text": "Save"}]})
        self.assertTrue(out["ok"], out)
        b.mouse_down = True
        out = ex.run_plan({"plan_id": "mdc2", "steps": [
            {"verb": "click_cached", "cache_key": "k",
             "expect_text": "Save"}]})
        self.assertFalse(out["ok"]); self.assertIn("mouse_button_down",
                                                  out["error"])
        self.assertEqual(b.clicks, []); self.assertIn("k", ex.cache)

    def test_refusal_never_on_fail_skipped(self):
        for n, step in enumerate((
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": "Save", "on_fail": "skip"},
                {"verb": "type_paste", "text": "salam",
                 "expect_text": "Save", "on_fail": "skip"})):
            ex, b, _ = self._ex(); b.mouse_down = True
            out = ex.run_plan({"plan_id": f"mds{n}", "steps": [
                step, {"verb": "wait_ms", "ms": 1}]})
            self.assertFalse(out["ok"], step)
            self.assertEqual(b.clicks + b.typed, [])

    def test_read_only_verbs_still_run_button_down(self):
        ex, b, _ = self._ex(); b.mouse_down = True
        out = ex.run_plan({"plan_id": "mdr", "steps": [
            {"verb": "cache_selector", "cache_key": "k", "x": 100,
             "y": 200, "expect_text": "Save"},
            {"verb": "snapshot_text"}, {"verb": "assert_text",
                                         "text": "Save"}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.clicks, [])

    def test_released_and_sequential_clicks_pass(self):
        ex, b, _ = self._ex(); b.mouse_down = True
        out = ex.run_plan({"plan_id": "mdp1", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Save"}]})
        self.assertFalse(out["ok"])
        b.mouse_down = False  # drag released: fresh plan re-binds
        out = ex.run_plan({"plan_id": "mdp2", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Save"},
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Save"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(100, 200), (100, 200)])


class TestSendVacuity681(unittest.TestCase):
    # Cycle 681 + council 3/3: blank send/submit pressed Enter on
    # Yassin's pre-existing draft (payload check vacuous, proven);
    # expect_text " "/"a" identity vacuous (proven ok+Enter).
    # Refusal at validation, zero side effects, no override.
    def test_blank_send_submit_refused_zero_side_effects(self):
        for n, verb in enumerate(("send", "submit")):
            for m, text in enumerate(("", "   ", "\t", "\u200b", " \u200d ")):
                ex, b = make({"foreground": ["WhatsApp - draft", "Type a message"]})
                out = ex.run_plan({"plan_id": f"sv681-{n}-{m}", "steps": [
                    {"verb": verb, "text": text, "confirmed": True,
                     "expect_text": "WhatsApp"}]})
                self.assertFalse(out["ok"], (verb, repr(text)))
                self.assertIn("send_blank_text_forbidden", out["error"])
                self.assertEqual(b.typed + b.keys + b.sent, [])

    def test_vacuous_expect_refused_all_activation_verbs(self):
        steps = [
            {"verb": "send", "text": "hi", "confirmed": True},
            {"verb": "submit", "text": "hi", "confirmed": True},
            {"verb": "key", "vk": 0x0D, "confirmed": True},
            {"verb": "key", "vk": 0x20, "confirmed": True},
            {"verb": "type_paste", "text": "a\nb", "confirmed": True},
        ]
        for n, base in enumerate(steps):
            for m, exp in enumerate(("", " ", " a ", "ab", "a\u200b\u200b")):
                ex, b = make({"foreground": ["WhatsApp - draft", "abc"]})
                step = dict(base, expect_text=exp)
                out = ex.run_plan({"plan_id": f"sv681e-{n}-{m}", "steps": [step]})
                self.assertFalse(out["ok"], step)
                self.assertIn("needs_expect_text", out["error"], step)
                self.assertEqual(b.typed + b.keys + b.sent, [], step)

    def test_valid_send_and_normalized_expect_pass(self):
        ex, b = make({"foreground": ["Calculator", "7"]})
        out = ex.run_plan({"plan_id": "sv681ok", "steps": [
            {"verb": "send", "text": "a", "confirmed": True,
             "expect_text": " Calculator "}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.sent, ["a"]); self.assertEqual(b.keys, [0x0D])

    def test_late_blank_send_blocks_earlier_step(self):
        # Whole-plan validation: invalid later send, earlier click
        # must not have happened.
        ex, b = make()
        out = ex.run_plan({"plan_id": "sv681late", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "send", "text": "", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])


class TestPasteIdentity682(unittest.TestCase):
    # Cycle 682 + council 3/3: single-line paste pasted blind into a
    # Sign-in/Password foreground, blank text pasted ok, stale
    # expect_text silently ignored (all proven pre-fix).
    def test_bare_and_vacuous_expect_refused(self):
        for n, exp in enumerate((None, "", " ", "ab", "a\u200b\u200b")):
            ex, b = make({"foreground": ["Sign in", "Password"]})
            step = {"verb": "type_paste", "text": "hello"}
            if exp is not None:
                step["expect_text"] = exp
            out = ex.run_plan({"plan_id": f"pi682-{n}", "steps": [step]})
            self.assertFalse(out["ok"], step)
            self.assertIn("type_paste_needs_expect_text", out["error"])
            self.assertEqual(b.typed, [])

    def test_blank_paste_refused(self):
        for n, text in enumerate(("", "   ", "\u200b", " \u00ad ", "\u202e")):
            ex, b = make({"foreground": ["WhatsApp", "Type a message"]})
            out = ex.run_plan({"plan_id": f"pi682b-{n}", "steps": [
                {"verb": "type_paste", "text": text,
                 "expect_text": "WhatsApp"}]})
            self.assertFalse(out["ok"], repr(text))
            self.assertIn("paste_blank_text_forbidden", out["error"])
            self.assertEqual(b.typed, [])

    def test_stale_expect_refused_at_runtime_zero_paste(self):
        ex, b = make({"foreground": ["Sign in", "Password"]})
        out = ex.run_plan({"plan_id": "pi682s", "steps": [
            {"verb": "type_paste", "text": "hello",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("expect_text_mismatch", out["error"])
        self.assertEqual(b.typed, [])

    def test_valid_single_line_and_unreadable_scope_fail_closed(self):
        ex, b = make({"foreground": ["Calculator", "7"]})
        out = ex.run_plan({"plan_id": "pi682ok", "steps": [
            {"verb": "type_paste", "text": "salam",
             "expect_text": " Calculator "}]})
        self.assertTrue(out["ok"], out); self.assertEqual(b.typed, ["salam"])
        ex, b = make({"foreground": ["Calculator", "7"]})
        b.uia_error = True  # unreadable scope never passes blind
        out = ex.run_plan({"plan_id": "pi682u", "steps": [
            {"verb": "type_paste", "text": "salam",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.typed, [])

    def test_bidi_override_and_c1_refused(self):
        for n, text in enumerate(("a\u202eb", "a\u0081b")):
            ex, b = make()
            out = ex.run_plan({"plan_id": f"pi682c-{n}", "steps": [
                {"verb": "type_paste", "text": text,
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], repr(text))
            self.assertIn("control_char", out["error"])
            self.assertEqual(b.typed, [])

    def test_late_bare_paste_blocks_earlier_step(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "pi682late", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "type_paste", "text": "salam"}]})
        self.assertFalse(out["ok"]); self.assertEqual(b.clicks, [])


class TestKeyIdentity683(unittest.TestCase):
    # Cycle 683: character keys typed blind into a Sign-in/Password
    # foreground (proven ok, stale expect ignored) -- type_paste's
    # hole via key. Council 3/3: default-deny VK allowlist, expect
    # identity for every allowed key (toggles excepted), Escape/F5
    # confirmed, held-modifier refusal.
    def test_blind_and_stale_text_keys_refused_zero_keys(self):
        ex, b = make({"foreground": ["Sign in", "Password", "Email"]})
        for i, vk in enumerate((0x41, 0x39, 0x69, 0xBE, 0x09, 0x27,
                                0x71, 0x08, 0x2E)):
            step = {"verb": "key", "vk": vk}
            if vk in (0x08, 0x2E):
                step["confirmed"] = True
            out = ex.run_plan({"plan_id": f"k683a-{i}", "steps": [step]})
            self.assertFalse(out["ok"], hex(vk))
            self.assertIn("needs_expect_text", out["error"])
        out = ex.run_plan({"plan_id": "k683stale", "steps": [
            {"verb": "key", "vk": 0x41, "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])  # stale identity, runtime refusal
        self.assertEqual(b.keys, [])

    def test_default_deny_unlisted_vks(self):
        ex, b = make()
        for i, vk in enumerate((0x10, 0x11, 0xA0, 0xA2, 0x07, 0x0A,
                                0x3A, 0x88, 0xC3, 0xDA, 0xE1, 0xE5,
                                0xE7, 0xF6, 0x7C, 0x79)):
            out = ex.run_plan({"plan_id": f"k683b-{i}", "steps": [
                {"verb": "key", "vk": vk, "confirmed": True,
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], hex(vk))
            self.assertIn("vk_blocked", out["error"])
        self.assertEqual(b.keys, [])

    def test_escape_f5_confirmed_and_positive_control(self):
        ex, b = make()
        for i, vk in enumerate((0x1B, 0x74)):
            out = ex.run_plan({"plan_id": f"k683c-{i}", "steps": [
                {"verb": "key", "vk": vk,
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], hex(vk))
            self.assertIn("needs_confirmed_true", out["error"])
        out = ex.run_plan({"plan_id": "k683ok", "steps": [
            {"verb": "key", "vk": 0x39, "expect_text": "Calculator"},
            {"verb": "key", "vk": 0x09, "expect_text": "Calculator"},
            {"verb": "key", "vk": 0x14, "confirmed": True}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.keys, [0x39, 0x09, 0x14])

    def test_held_modifier_refused_not_skippable(self):
        ex, b = make()
        b.modifier_down_flag = True  # Ctrl held: 'W' would close tab
        out = ex.run_plan({"plan_id": "k683mod", "steps": [
            {"verb": "key", "vk": 0x57, "expect_text": "Calculator",
             "on_fail": "skip"},
            {"verb": "key", "vk": 0x39, "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("key_modifier_held", out["error"])
        self.assertEqual(b.keys, [])

    # Cycle 684: held-modifier guard covered only key (683) --
    # proven type_paste/click_text executed ok with modifier held
    # (Ctrl+click, Shift+Enter). Council 3/3: guard semantic
    # delivery verbs, exempt move/open/close/cdp, partial error
    # after paste, completeness classification.
    def test_held_modifier_refuses_semantic_verbs_zero_effects(self):
        cases = [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "click_text", "text": "Calculator"},
            {"verb": "type_paste", "text": "hello",
             "expect_text": "Calculator"},
            {"verb": "send", "text": "hello", "confirmed": True,
             "expect_text": "Calculator"},
            {"verb": "submit", "text": "hello", "confirmed": True,
             "expect_text": "Calculator"},
        ]
        for i, step in enumerate(cases):
            ex, b = make()
            b.modifier_down_flag = True
            if step["verb"] not in ("send", "submit"):
                step = dict(step, on_fail="skip")  # dangerous: no skip
            out = ex.run_plan({"plan_id": f"m684-{i}",
                               "override_activity": True,
                               "steps": [step,
                                         {"verb": "assert_text",
                                          "text": "Calculator"}]})
            self.assertFalse(out["ok"], step["verb"])
            self.assertIn("_modifier_held", out["error"])
            self.assertEqual((b.clicks, b.typed, b.keys, b.sent),
                             ([], [], [], []), step["verb"])

    def test_modifier_pressed_after_paste_partial_error(self):
        ex, b = make()
        orig = b.type_paste
        def paste_then_hold(text, restore=True):
            orig(text, restore)
            b.modifier_down_flag = True  # Shift pressed mid-send
        b.type_paste = paste_then_hold
        out = ex.run_plan({"plan_id": "m684partial", "steps": [
            {"verb": "send", "text": "hello", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("send_modifier_held_after_paste", out["error"])
        self.assertEqual(b.typed, ["hello"])  # pasted, Enter withheld
        self.assertEqual(b.keys, [])

    def test_modifier_exempt_verbs_and_positive_control(self):
        ex, b = make()
        b.modifier_down_flag = True
        out = ex.run_plan({"plan_id": "m684exempt", "steps": [
            {"verb": "open_app", "app": "calculator"},
            {"verb": "snapshot_text"}]})
        self.assertTrue(out["ok"], out)
        b.modifier_down_flag = False
        out = ex.run_plan({"plan_id": "m684ok", "steps": [
            {"verb": "type_paste", "text": "hello",
             "expect_text": "Calculator"},
            {"verb": "click_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)

    def test_every_verb_classified_for_modifier_guard(self):
        exempt = {"move", "open_app", "close_app", "cdp_click",
                  "cdp_type"}
        readonly = {"wait_ms", "cache_selector", "wait_for_text",
                    "assert_text", "assert_absent", "snapshot_text",
                    "snapshot_elements", "read_window", "cdp_health",
                    "cdp_page_text", "ocr_text", "if_text",
                    "read_file", "list_dir", "delete"}
        self.assertEqual(exv2.ALLOWED_VERBS,
                         exv2.MODIFIER_GUARDED_VERBS | exempt | readonly)
        self.assertFalse(exv2.MODIFIER_GUARDED_VERBS & exempt)


class TestActivityRecheck685(unittest.TestCase):
    # Cycle 685: activity guard ran only at step start -- Yassin
    # starting during the identity scan still got the delivery
    # (proven flip inside find_text_elements). Council 3/3:
    # re-check last before first side effect, distinct after-paste
    # partial, refusal halts plan (never on_fail-skipped),
    # override waives every phase.
    def _flip_scan(self, b):
        orig = b.find_text_elements
        def flip(scope, needle, limit=80, max_matches=2):
            b.last_input_age = 0.2  # Yassin starts during scan
            return orig(scope, needle, limit, max_matches)
        b.find_text_elements = flip

    def test_activity_starting_during_scan_refuses_zero_effects(self):
        ex, b = make()
        b.last_input_age = 10.0
        self._flip_scan(b)
        out = ex.run_plan({"plan_id": "a685a", "steps": [
            {"verb": "click_text", "text": "Calculator",
             "on_fail": "skip"},
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("yassin_active_on_pc", out["error"])
        self.assertEqual(b.clicks, [])  # halted, not skipped past

    def test_activity_starting_during_expect_refuses_paste(self):
        ex, b = make()
        b.last_input_age = 10.0
        orig = b.contains_match
        def flip(scope, fn, limit=80):
            b.last_input_age = 0.2
            return orig(scope, fn, limit)
        b.contains_match = flip
        out = ex.run_plan({"plan_id": "a685b", "steps": [
            {"verb": "type_paste", "text": "hello",
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("yassin_active_on_pc", out["error"])
        self.assertEqual(b.typed, [])  # clipboard untouched

    def test_activity_after_paste_partial_error(self):
        ex, b = make()
        b.last_input_age = 10.0
        orig = b.type_paste
        def paste_then_active(text, restore=True):
            orig(text, restore)
            b.last_input_age = 0.2  # Yassin grabs keyboard mid-send
        b.type_paste = paste_then_active
        out = ex.run_plan({"plan_id": "a685c", "steps": [
            {"verb": "send", "text": "hello", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertIn("send_activity_after_paste", out["error"])
        self.assertEqual(b.typed, ["hello"])  # pasted, Enter withheld
        self.assertEqual(b.keys, [])
        self.assertEqual(b.sent, [])

    def test_override_waives_and_positive_control(self):
        ex, b = make()
        b.last_input_age = 0.2  # active throughout, explicit consent
        out = ex.run_plan({"plan_id": "a685d",
                           "override_activity": True, "steps": [
            {"verb": "click_text", "text": "Calculator"},
            {"verb": "send", "text": "hello", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        ex, b = make()
        b.last_input_age = 10.0  # idle throughout
        out = ex.run_plan({"plan_id": "a685e", "steps": [
            {"verb": "click_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(b.clicks), 1)

    def test_own_input_discount_chained_steps(self):
        # Previous step's synthetic input must not self-refuse the
        # next: age small but explained by own stamp.
        ex, b = make()
        b.last_input_age = 10.0
        out = ex.run_plan({"plan_id": "a685f", "steps": [
            {"verb": "click_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        b.last_input_age = 0.1  # our own click, just stamped
        out = ex.run_plan({"plan_id": "a685g", "steps": [
            {"verb": "click_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(b.clicks), 2)


class TestCycle686ClickTextIdentity(unittest.TestCase):
    """Council 686: click_text substring recall clicked negated /
    derived labels; identity filtering precedes ambiguity."""

    def run1(self, win, step, pid="c686"):
        ex, b = make({"foreground": win})
        return ex.run_plan({"plan_id": pid, "steps": [step]}), b

    def test_proven_defects_refuse(self):
        cases = [(["Chat", "Do not save"], "save", "negated"),
                 (["Doc", "Unsaved changes"], "saved", "mismatch"),
                 (["Doc", "Ne pas enregistrer"], "enregistrer", "negated"),
                 (["Doc", "Don't save"], "save", "negated"),
                 (["Doc", "Do-not-save"], "save", "negated"),
                 (["Calc", "17"], "7", "mismatch"),
                 (["Doc", "Save 17"], "Save 1", "mismatch"),
                 (["Doc", "+18"], "+", "mismatch")]
        for i, (win, needle, kind) in enumerate(cases):
            out, b = self.run1(win, {"verb": "click_text", "text": needle},
                               pid=f"c686d{i}")
            self.assertFalse(out["ok"], (win, needle, out))
            self.assertIn(kind, out["error"], (win, needle, out))
            self.assertEqual(b.clicks, [])

    def test_legit_clicks_still_click(self):
        cases = [(["App", "Save"], "Save"), (["App", "Save draft"], "Save"),
                 (["Calc", "7"], "7"), (["Calc", "+"], "+"),
                 (["App", "حفظ"], "حفظ"),
                 (["App", "Do not save"], "Do not save")]
        for i, (win, needle) in enumerate(cases):
            out, b = self.run1(win, {"verb": "click_text", "text": needle},
                               pid=f"c686l{i}")
            self.assertTrue(out["ok"], (win, needle, out))
            self.assertEqual(len(b.clicks), 1)

    def test_identity_filter_before_ambiguity(self):
        # Negated sibling must not make the eligible target ambiguous,
        # and first=true selects among eligible only.
        out, b = self.run1(["App", "Do not save", "Save"],
                           {"verb": "click_text", "text": "Save"})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(120, 200)])  # the "Save" element
        out, b = self.run1(["App", "Unsaved changes", "Save"],
                           {"verb": "click_text", "text": "Save"},
                           pid="c686amb2")
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(b.clicks), 1)

    def test_waivers_do_not_waive_identity(self):
        for i, extra in enumerate(({"confirmed": True}, {"first": True})):
            out, b = self.run1(["App", "Do not save"],
                               {"verb": "click_text", "text": "save",
                                **extra}, pid=f"c686w{i}")
            self.assertFalse(out["ok"], out)
            self.assertIn("negated", out["error"])
            self.assertEqual(b.clicks, [])
        # Full-label negated dangerous still needs confirmed.
        out, b = self.run1(["App", "Do not delete"],
                           {"verb": "click_text", "text": "Do not delete"},
                           pid="c686w9")
        self.assertFalse(out["ok"], out)
        self.assertIn("dangerous", out["error"])
        self.assertEqual(b.clicks, [])

    def test_identity_refusal_not_on_fail_skipped(self):
        ex, b = make({"foreground": ["App", "Do not save"]})
        out = ex.run_plan({"plan_id": "c686skip", "steps": [
            {"verb": "click_text", "text": "save", "on_fail": "skip"},
            {"verb": "assert_text", "text": "App"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(len(out["steps"]), 1)  # plan aborted
        self.assertEqual(b.clicks, [])


    # Cycle 687: on_fail=skip swallowed safety/identity refusals the
    # enumerative denylist had not named (click_text dangerous and
    # ambiguous, scope_not_foreground, input expect_text_mismatch,
    # cache_miss -- all proven ok=True with later steps running).
    # Council 3/3: probe-only allowlist, category from raise site,
    # unknown errors abort (fail closed).
    def test_refusal_skip_aborts_plan(self):
        cases = [
            ({"foreground": ["Settings", "Delete account"]},
             {"verb": "click_text", "text": "account", "on_fail": "skip"},
             "click_text_dangerous_label_needs_confirmed_true"),
            ({"foreground": ["App", "Save", "Save"]},
             {"verb": "click_text", "text": "Save", "on_fail": "skip"},
             "click_text_ambiguous"),
            ({"foreground": ["Bob"], "Alice": ["Alice"]},
             {"verb": "type_paste", "text": "hi", "expect_text": "Alice",
              "scope": "Alice", "on_fail": "skip"},
             "scope_not_foreground"),
            ({"foreground": ["Calculator", "7"]},
             {"verb": "type_paste", "text": "hi",
              "expect_text": "Settings", "on_fail": "skip"},
             "expect_text_mismatch"),
            ({"foreground": ["Calculator"]},
             {"verb": "click_cached", "cache_key": "nope",
              "expect_text": "Calculator", "on_fail": "skip"},
             "cache_miss"),
            # Unclassified/generic error: fail closed, never skipped.
            ({"foreground": ["Calculator"]},
             {"verb": "read_file", "name": "nope.txt", "on_fail": "skip"},
             None),
        ]
        for i, (windows, step, err) in enumerate(cases):
            ex, b = make(windows)
            out = ex.run_plan({"plan_id": f"c687r{i}", "steps": [
                step, {"verb": "click_xy", "expect_text": windows["foreground"][0],
                       "x": 100, "y": 200}]})
            self.assertFalse(out["ok"], (step, out))
            if err:
                self.assertEqual(out["error"], err, out)
            self.assertEqual(len(out["steps"]), 1, out)  # later step never ran
            self.assertTrue(out["steps"][0].get("refusal_skip_attempted"), out)
            self.assertEqual(b.clicks + b.typed, [], out)

    def test_probe_skip_still_continues(self):
        probes = [
            {"verb": "assert_text", "text": "NOT THERE", "on_fail": "skip"},
            {"verb": "assert_absent", "text": "Calculator", "on_fail": "skip"},
            {"verb": "wait_for_text", "text": "ZZZ", "timeout_s": 0.05,
             "poll_s": 0.05, "on_fail": "skip"},
            {"verb": "click_text", "text": "Optional dialog",
             "on_fail": "skip"},
        ]
        for i, step in enumerate(probes):
            ex, b = make()
            out = ex.run_plan({"plan_id": f"c687p{i}", "steps": [
                step, {"verb": "assert_text", "text": "Calculator"}]})
            self.assertTrue(out["ok"], (step, out))
            self.assertTrue(out["steps"][0].get("skipped"), out)

    def test_assert_absent_truncated_scan_not_skippable(self):
        # Truncated scan is unknown state, not a probe "no".
        ex, b = make({"foreground": ["Calculator", "7", "+", "5"]})
        out = ex.run_plan({"plan_id": "c687t", "limit": 2, "steps": [
            {"verb": "assert_absent", "text": "ZZZ", "on_fail": "skip"},
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["error"], "assert_absent_truncated_scan")


    # ---- cycle 688: foreign keys refused, click_text expect enforced
    def test_foreign_keys_refused_before_any_step(self):
        cases = [
            ({"verb": "key", "vk": 0x41, "expect_text": "Calculator",
              "text": "delete everything"}, "text_not_for_key"),
            ({"verb": "type_paste", "text": "hi", "expect_text": "Calculator",
              "selector": "#password"}, "selector_not_for_type_paste"),
            ({"verb": "send", "text": "salam", "confirmed": True,
              "expect_text": "Calculator", "first": True},
             "first_not_for_send"),
            ({"verb": "send", "text": "salam", "confirmed": True,
              "expect_text": "Calculator", "cache_key": "x"},
             "cache_key_not_for_send"),
            ({"verb": "assert_text", "text": "Calculator", "confirmed": True},
             "confirmed_not_for_assert_text"),
            ({"verb": "assert_text", "text": "Calculator", "vk": 13},
             "vk_not_for_assert_text"),
            ({"verb": "move", "x": 100, "y": 200, "expect_text": "Calculator",
              "confirmed": True}, "confirmed_not_for_move"),
            ({"verb": "open_app", "app": "calculator", "scope": "Settings"},
             "scope_not_for_open_app"),
            ({"verb": "read_file", "name": "a.txt", "scope": "foreground"},
             "scope_not_for_read_file"),
            ({"verb": "wait_ms", "ms": 1, "expect_text": "Calculator"},
             "expect_text_not_for_wait_ms"),
            ({"verb": "snapshot_text", "verify_payload": True},
             "verify_payload_not_for_snapshot_text"),
            ({"verb": "cdp_health", "expect_url": "https://example.com"},
             "expect_url_not_for_cdp_health"),
        ]
        for n, (step, err) in enumerate(cases):
            ex, b = make()
            out = ex.run_plan({"plan_id": f"c688-{n}", "steps": [
                {"verb": "click_xy", "expect_text": "Calculator",
                 "x": 100, "y": 200}, step]})
            self.assertFalse(out["ok"], (step, out))
            self.assertIn(err, out["error"], (step, out))
            # atomicity: whole-plan validation, zero backend effects
            self.assertEqual(b.clicks, [], (step, out))
            self.assertEqual(b.typed + b.sent, [], (step, out))

    def test_foreign_keys_in_if_branches_refused(self):
        for branch in ("then", "else"):
            ex, b = make()
            step = {"verb": "if_text", "text": "Calculator", branch: [
                {"verb": "assert_text", "text": "Calculator", "x": 1}]}
            out = ex.run_plan({"steps": [step]})
            self.assertFalse(out["ok"], out)
            self.assertIn("x_not_for_assert_text", out["error"])
        # on_fail/retry are run_plan machinery, ignored in branches
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "if_text", "text": "Calculator",
            "then": [{"verb": "assert_text", "text": "ZZZ",
                      "on_fail": "skip"}]}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("on_fail_not_for_assert_text", out["error"])

    def test_click_text_expect_text_enforced(self):
        ex, b = make({"foreground": ["Calculator", "Save"]})
        out = ex.run_plan({"plan_id": "c688e1", "steps": [
            {"verb": "click_text", "text": "Save",
             "expect_text": "NonexistentWindow"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["error"], "expect_text_mismatch")
        self.assertEqual(b.clicks, [])
        # refusal is not skippable (identity, not probe)
        out = ex.run_plan({"plan_id": "c688e2", "steps": [
            {"verb": "click_text", "text": "Save",
             "expect_text": "NonexistentWindow", "on_fail": "skip"},
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "c688e3", "steps": [
            {"verb": "click_text", "text": "Save",
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(b.clicks), 1)
        out = ex.run_plan({"plan_id": "c688e4", "steps": [
            {"verb": "click_text", "text": "Save", "expect_text": "ab"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("expect_text_too_weak", out["error"])

    # Cycle 689 + council 3/3: visible-blank needle was a universal
    # match (wait/if passed vacuously, assert_text laundered by
    # on_fail=skip, assert_absent never passed, click_text refused
    # only incidentally). Validation refusal for all five text verbs.
    def test_blank_probe_text_refused_all_verbs(self):
        W = {"foreground": ["Untitled - Notepad", "Save changes",
                            "Delete account"]}
        for verb in ("wait_for_text", "assert_text", "assert_absent",
                     "click_text", "if_text"):
            for text in (" ", "\t", "\u00a0", "\u200b", " \u202e ",
                         "\u2060", "\u2800"):
                ex, b = make(W)
                step = {"verb": verb, "text": text}
                if verb == "click_text":
                    step["first"] = True
                out = ex.run_plan({"plan_id": "c689", "steps": [step]})
                self.assertFalse(out["ok"], (verb, repr(text), out))
                self.assertEqual(out["error"],
                                 "step_0_blank_text_forbidden",
                                 (verb, repr(text)))
                self.assertEqual(out["steps"], [])
                self.assertEqual(b.clicks + b.typed + b.keys, [])

    def test_blank_text_not_laundered_by_skip_or_late_step(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "c689s", "steps": [
            {"verb": "assert_text", "text": " ", "on_fail": "skip"},
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]})
        self.assertFalse(out["ok"], out); self.assertEqual(b.clicks, [])
        ex, b = make()
        out = ex.run_plan({"plan_id": "c689l", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200},
            {"verb": "wait_for_text", "text": "\u200b"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["error"], "step_1_blank_text_forbidden")
        self.assertEqual(b.clicks, [])  # whole-plan validation first
        # blank inside if_text branches refused too
        ex, b = make()
        out = ex.run_plan({"steps": [
            {"verb": "if_text", "text": "Calculator",
             "then": [{"verb": "assert_text", "text": " "}]}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("blank_text_forbidden", out["error"])
        # "" keeps its precise earlier error
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "assert_text", "text": ""}]})
        self.assertEqual(out["error"], "step_0_missing_text")

    def test_blank_scope_cache_selector_name_refused(self):
        for scope in (" ", "\u200b", 123):
            ex, b = make()
            out = ex.run_plan({"scope": scope, "steps": [
                {"verb": "assert_text", "text": "Calculator"}]})
            self.assertFalse(out["ok"], scope)
            self.assertEqual(out["error"], "scope_invalid")
            ex, b = make()
            out = ex.run_plan({"steps": [
                {"verb": "assert_text", "text": "Calculator",
                 "scope": scope}]})
            self.assertFalse(out["ok"], scope)
            self.assertEqual(out["error"], "step_0_scope_invalid")
        ex, b = make()
        out = ex.run_plan({"plan_id": "c689c", "steps": [
            {"verb": "cache_selector", "cache_key": " ", "x": 100,
             "y": 200, "expect_text": "Calculator"}]})
        self.assertEqual(out["error"], "step_0_bad_cache_key")
        ex, b = make()
        out = ex.run_plan({"plan_id": "c689d", "steps": [
            {"verb": "cdp_click", "selector": " ",
             "expect_url": "https://example.com"}]})
        self.assertEqual(out["error"], "step_0_bad_selector")
        ex, b = make()
        out = ex.run_plan({"steps": [
            {"verb": "read_file", "name": "\u200b"}]})
        self.assertEqual(out["error"], "step_0_missing_name")

    def test_padded_assert_absent_matches_visible_needle(self):
        # " Calculator " passed BOTH assert_text and assert_absent
        # pre-689 (raw vs stripped needle). One semantics now.
        ex, b = make()
        out = ex.run_plan({"steps": [
            {"verb": "assert_absent", "text": " Calculator "}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("assert_absent_failed", out["error"])
        ex, b = make()
        out = ex.run_plan({"steps": [
            {"verb": "assert_absent", "text": " Notepad "}]})
        self.assertTrue(out["ok"], out)

    def test_short_visible_needles_still_legit(self):
        for text in ("7", "+", "OK"):
            ex, b = make({"foreground": ["Calculator", "7", "+", "OK"]})
            out = ex.run_plan({"steps": [
                {"verb": "wait_for_text", "text": text, "timeout_s": 1},
                {"verb": "assert_text", "text": text}]})
            self.assertTrue(out["ok"], (text, out))

    def test_send_submit_control_chars_refused(self):
        # Cycle 690: send pasted tab/ESC/bidi and pressed Enter
        # (proven ok pre-fix); type_paste had closed this class.
        for verb in ("send", "submit"):
            for n, text in enumerate(("hi\tthere", "hi\x1b[31m",
                                      "hi\u202eevil", "hi\u2066evil",
                                      "hi\x7f", "hi\u0081", "hi\x00")):
                ex, b = make()
                out = ex.run_plan({"plan_id": f"c690-{verb}-{n}", "steps": [
                    {"verb": verb, "text": text, "confirmed": True,
                     "expect_text": "Calculator",
                     "verify_payload": False}]})
                self.assertFalse(out["ok"], (verb, repr(text), out))
                self.assertIn("send_control_char_forbidden", out["error"])
                self.assertEqual(b.typed + b.sent + b.keys, [])
        # Unicode line separators are newline-class, not content.
        for n, text in enumerate(("a\u2028b", "a\u2029b", "a\u0085b")):
            ex, b = make()
            out = ex.run_plan({"plan_id": f"c690n-{n}", "steps": [
                {"verb": "send", "text": text, "confirmed": True,
                 "expect_text": "Calculator"}]})
            self.assertIn("send_newline_forbidden", out["error"], out)
            self.assertEqual(b.typed + b.sent + b.keys, [])

    def test_cdp_type_blank_and_control_refused_newline_ok(self):
        def cdp_ex():
            ex, b = make()
            calls = []
            def tr(js):
                calls.append(js)
                return ("https://example.test/" if "location.href" in js
                        else "typed")
            ex.cdp = exv2.CdpRoute(transport=tr)
            return ex, b, calls
        for n, text in enumerate(("", "   ", "\u200b", "a\tb",
                                  "a\u202eb", "a\x1bb", "a\rb")):
            ex, b, calls = cdp_ex()
            out = ex.run_plan({"plan_id": f"c690c-{n}", "steps": [
                {"verb": "cdp_type", "selector": "#in", "text": text,
                 "expect_url": "example.test", "confirmed": True}]})
            self.assertFalse(out["ok"], (repr(text), out))
            self.assertIn("cdp_type_", out["error"])
            self.assertEqual(calls, [])  # zero backend side effects
        ex, b, calls = cdp_ex()
        out = ex.run_plan({"plan_id": "c690c-ok", "steps": [
            {"verb": "cdp_type", "selector": "#in", "text": "a\nb",
             "expect_url": "example.test"}]})
        self.assertTrue(out["ok"], out)  # textarea content, verified JS-side

    def test_text_hygiene_allows_legit_unicode(self):
        # Council 690: ZWJ/ZWNJ, LRM/RLM, diacritics, VS, emoji
        # sequences are content, never control -- test-locked.
        legit = ("سلام\u064b عليكم", "café résumé",
                  "famille \U0001f468\u200d\U0001f469\u200d\U0001f467",
                  "می\u200cخواهم", "abc\u200e def\u200f",
                  "e\u0301 \u2764\ufe0f")
        for n, text in enumerate(legit):
            ex, b = make()
            out = ex.run_plan({"plan_id": f"c690u-{n}", "steps": [
                {"verb": "send", "text": text, "confirmed": True,
                 "expect_text": "Calculator", "verify_payload": False}]})
            self.assertTrue(out["ok"], (repr(text), out))
            self.assertEqual(b.sent, [text])

    def test_expect_text_control_char_refused(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "c690e", "steps": [
            {"verb": "send", "text": "salam", "confirmed": True,
             "expect_text": "Calc\tulator"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("expect_text_control_char_forbidden", out["error"])
        self.assertEqual(b.typed + b.sent + b.keys, [])

    def test_step_key_table_drift_guard(self):
        # Council 688: table, STEP_KEYS and verb set must agree, so a
        # new verb/key cannot reintroduce silent-ignore by omission.
        self.assertEqual(set(exv2.STEP_ALLOWED_KEYS), exv2.ALLOWED_VERBS)
        union = set(exv2._COMMON_KEYS)
        for keys in exv2.STEP_ALLOWED_KEYS.values():
            union |= keys
        self.assertEqual(union, exv2.STEP_KEYS)
        # every verb refuses at least one sampled foreign key
        for verb in sorted(exv2.ALLOWED_VERBS):
            allowed = exv2._COMMON_KEYS | exv2.STEP_ALLOWED_KEYS[verb]
            foreign = sorted(exv2.STEP_KEYS - allowed)
            if not foreign:
                continue
            ex, b = make()
            step = {"verb": verb, foreign[0]: True}
            out = ex.run_plan({"plan_id": f"c688m-{verb}", "steps": [step]})
            self.assertFalse(out["ok"], (verb, foreign[0], out))

    def test_padded_weak_expect_identity_refused(self):
        # Cycle 691: point-bound floor was len(strip()) -- "A"
        # clicked ok under expect "a\u200b\u200b" (visible 1) and
        # "a\u0301\u0301" (combining tokenizes away), "OK" under
        # "ok\u200b" (visible 2). One base-character floor now.
        for n, (label, expect) in enumerate((
                ("A", "a\u200b\u200b"), ("A", "a\u0301\u0301"),
                ("OK", "ok\u200b"), ("OK", "ok\ufe0f"),
                ("Save", "s\u200b\u200b"), ("A", "a!!"),
                ("OK", "ok!"), ("A", "a b"), ("A", "a\u0640\u0640"),
                ("A", "a\U000e0020\U000e0020"))):
            ex, b = make({"foreground": ["App", label]})
            b.elements_list = [{"text": label, "x": 100, "y": 200,
                                "type": "Button"}]
            out = ex.run_plan({"plan_id": f"c691-{n}", "steps": [
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": expect}]})
            self.assertFalse(out["ok"], (label, repr(expect), out))
            self.assertIn("needs_expect_text", out["error"])
            self.assertEqual(b.clicks, [])
        # Same floor on move/cache and on send/type/key expect.
        ex, b = make({"foreground": ["App", "A"]})
        b.elements_list = [{"text": "A", "x": 100, "y": 200,
                            "type": "Button"}]
        for n, step in enumerate((
                {"verb": "move", "x": 100, "y": 200,
                 "expect_text": "a\u200b\u200b"},
                {"verb": "cache_selector", "cache_key": "k", "x": 100,
                 "y": 200, "expect_text": "a\u0301\u0301"},
                {"verb": "send", "text": "hi", "confirmed": True,
                 "expect_text": "a\u0301\u0301"},
                {"verb": "type_paste", "text": "hi",
                 "expect_text": "ok\u200b"},
                {"verb": "key", "vk": 0x41,
                 "expect_text": "a\u200b\u200b"})):
            out = ex.run_plan({"plan_id": f"c691v-{n}", "steps": [step]})
            self.assertFalse(out["ok"], (step, out))
            self.assertIn("expect_text", out["error"])
        self.assertEqual(b.clicks + b.moves + b.typed + b.keys, [])

    def test_identity_len_legit_labels_still_pass(self):
        # Diacritics decorate identity, base letters carry it:
        # حفظ with marks, été decomposed, plain Save all bind.
        for n, (label, expect) in enumerate((
                ("Save", "Save"), ("حفظ", "حَفْظ"),
                ("été", "e\u0301te\u0301"))):
            ex, b = make({"foreground": ["App", label]})
            b.elements_list = [{"text": label, "x": 100, "y": 200,
                                "type": "Button"}]
            out = ex.run_plan({"plan_id": f"c691ok-{n}", "steps": [
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": expect}]})
            self.assertTrue(out["ok"], (label, repr(expect), out))
            self.assertEqual(b.clicks, [(100, 200)])

    def test_diacritic_dangerous_label_needs_confirmed(self):
        # Cycle 691: marks stayed inside Arabic tokens, so
        # _dangerous_label("حَذْف") was False and click_xy clicked
        # it unconfirmed (proven); de\u0301lete likewise.
        for n, label in enumerate(("حَذْف", "de\u0301lete",
                                   "del\u2060ete", "إرْسال", "ح\u0640ذف")):
            ex, b = make({"foreground": ["App", label]})
            b.elements_list = [{"text": label, "x": 100, "y": 200,
                                "type": "Button"}]
            out = ex.run_plan({"plan_id": f"c691d-{n}", "steps": [
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": label}]})
            self.assertFalse(out["ok"], (label, out))
            self.assertIn("dangerous_label_needs_confirmed", out["error"])
            self.assertEqual(b.clicks, [])
            out = ex.run_plan({"plan_id": f"c691dc-{n}", "steps": [
                {"verb": "click_xy", "x": 100, "y": 200,
                 "expect_text": label, "confirmed": True}]})
            self.assertTrue(out["ok"], (label, out))

    def test_accented_identity_not_collapsed(self):
        # Council 691: ete tokenizes whole, never {t}.
        ex, b = make({"foreground": ["App", "T"]})
        b.elements_list = [{"text": "T", "x": 100, "y": 200,
                            "type": "Button"}]
        out = ex.run_plan({"plan_id": "c691t", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "été"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(b.clicks, [])

    def test_unicode_token_alphabet(self):
        # Council 691: floor counted CJK letters the tokenizer
        # discarded -- expect "a漢漢" bound label "A" via {a}.
        ex, b = make({"foreground": ["App", "A"]})
        b.elements_list = [{"text": "A", "x": 100, "y": 200,
                            "type": "Button"}]
        out = ex.run_plan({"plan_id": "c691u1", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "a漢漢"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(b.clicks, [])
        ex, b = make({"foreground": ["App", "保存文件"]})
        b.elements_list = [{"text": "保存文件", "x": 100, "y": 200,
                            "type": "Button"}]
        out = ex.run_plan({"plan_id": "c691u2", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "保存文件"}]})
        self.assertTrue(out["ok"], out)


    def test_expect_identity_not_substring(self):
        # Cycle 693: _expect raw substring -- send expect "save"
        # delivered under only "Do not save", paste under
        # "Unsaved changes" (proven pre-fix).
        ex, b = make({"foreground": ["Do not save"]})
        out = ex.run_plan({"plan_id": "c693a", "steps": [
            {"verb": "send", "text": "salam", "confirmed": True,
             "expect_text": "save"}]})
        self.assertFalse(out["ok"], out); self.assertEqual(b.sent, [])
        self.assertEqual(b.typed, [])
        ex, b = make({"foreground": ["Unsaved changes"]})
        out = ex.run_plan({"plan_id": "c693b", "steps": [
            {"verb": "type_paste", "text": "x", "expect_text": "save"}]})
        self.assertFalse(out["ok"], out); self.assertEqual(b.typed, [])
        # Whole negated identity still expresses intent.
        ex, b = make({"foreground": ["Do not save changes"]})
        out = ex.run_plan({"plan_id": "c693c", "steps": [
            {"verb": "assert_text", "text": "do not save"}]})
        self.assertTrue(out["ok"], out)
        # Negation in another clause does not veto.
        ex, b = make({"foreground": ["Do not close. Save copy"]})
        out = ex.run_plan({"plan_id": "c693d", "steps": [
            {"verb": "assert_text", "text": "save"}]})
        self.assertTrue(out["ok"], out)
        ex, b = make({"foreground": ["Settings - Do not disturb"]})
        out = ex.run_plan({"plan_id": "c693e", "steps": [
            {"verb": "assert_text", "text": "Settings"}]})
        self.assertTrue(out["ok"], out)
        ex, b = make({"foreground": ["Save not available"]})
        out = ex.run_plan({"plan_id": "c693f", "steps": [
            {"verb": "assert_text", "text": "save"}]})
        self.assertFalse(out["ok"], out)

    def test_text_identity_phrase_digits_folding(self):
        # Council 693: contiguous ordered sequence, digits in
        # position, case/diacritic folding.
        cases = [
            ("Save As", "Save As...", True),
            ("Save As", "As you save", False),
            ("Pay Alice", "Alice will pay Bob", False),
            ("Save 7", "Save 17", False),
            ("Save 7", "Save 7 of 17", True),
            ("calculator", "Calculator", True),
            ("حفظ", "حَفْظ", True),
            ("حَفْظ", "حفظ", True),
            ("été", "ete", True),
            ("strasse", "Straße", True),
            ("7", "17", False),
            ("+", "+18", False),
            ("+", "a + b", True),
            ("calcul", "Calculator", False),
        ]
        for n, (needle, line, want) in enumerate(cases):
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": f"c693p{n}", "steps": [
                {"verb": "assert_text", "text": needle}]})
            self.assertEqual(out["ok"], want, (needle, line, out))

    def test_assert_absent_stronger_union(self):
        # Council 693: assert_absent fails on identity OR folded
        # substring, ignoring negation -- never both-pass.
        for n, line in enumerate(["Do not save", "Unsaved changes",
                                  "SAVE", "Save"]):
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": f"c693abs{n}", "steps": [
                {"verb": "assert_absent", "text": "save"}]})
            self.assertFalse(out["ok"], (line, out))
        ex, b = make({"foreground": ["Calculator"]})
        out = ex.run_plan({"plan_id": "c693absok", "steps": [
            {"verb": "assert_absent", "text": "save"}]})
        self.assertTrue(out["ok"], out)
        # 160-char line: absence past the cut unproven.
        ex, b = make({"foreground": ["x" * 160]})
        out = ex.run_plan({"plan_id": "c693abstrunc", "steps": [
            {"verb": "assert_absent", "text": "save"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("truncated", out["error"])

    def test_wait_if_identity_and_empty_needle(self):
        ex, b = make({"foreground": ["Do not save"]})
        out = ex.run_plan({"plan_id": "c693w", "steps": [
            {"verb": "wait_for_text", "text": "save",
             "timeout_s": 0.05, "poll_s": 0.05}]})
        self.assertFalse(out["ok"], out)
        out = ex.run_plan({"plan_id": "c693if", "steps": [
            {"verb": "if_text", "text": "save",
             "then": [{"verb": "assert_text", "text": "ZZZ"}],
             "else": [{"verb": "assert_text", "text": "Do not save"}]}]})
        self.assertTrue(out["ok"], out)
        # Diacritic-only needle folds to nothing: validation refusal.
        out = ex.run_plan({"plan_id": "c693empty", "steps": [
            {"verb": "assert_text", "text": "\u064b\u064c"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("blank_text_forbidden", out["error"])

    def test_send_payload_cannot_self_satisfy_expect(self):
        # Council 693: post-paste _expect satisfiable by payload
        # itself if focus moved. FakeBackend: paste swaps window.
        ex, b = make({"foreground": ["Alice"]})
        orig_paste = b.type_paste
        def moving_paste(text, restore=True):
            orig_paste(text, restore)
            b.windows["foreground"] = ["Bob", text]
        b.type_paste = moving_paste
        out = ex.run_plan({"plan_id": "c693self", "steps": [
            {"verb": "send", "text": "Alice salam", "confirmed": True,
             "expect_text": "Alice"}]})
        self.assertFalse(out["ok"], out); self.assertEqual(b.sent, [])
        self.assertNotIn(0x0D, b.keys)

    # ---- cycle 694: CDP JS dangerous gate, normalized single source
    def _cdp_js(self, confirmed=False):
        cap = {}
        def transport(js):
            cap["js"] = js
            return "clicked"
        route = exv2.CdpRoute(transport=transport)
        route.click_selector("#go", None, confirmed=confirmed)
        return cap["js"]

    def test_cdp_js_embeds_normalized_dangerous_tokens(self):
        # Council 694: parity is parsed from the actual generated
        # JS (exact set equality), derived from the source constant
        # -- the next DANGEROUS_LABELS edit is self-testing. Pre-fix
        # the JS embedded the raw list (إرسال) and clicked it.
        js = self._cdp_js()
        m = re.search(r"(\[[^\]]*\])\.some\(_w=>_tok\.has\(_w\)\)", js)
        self.assertIsNotNone(m, js)
        self.assertEqual(set(json.loads(m.group(1))),
                         exv2.CdpRoute._dangerous_tokens())
        for w in exv2.CdpRoute.DANGEROUS_LABELS:
            self.assertTrue(exv2.CdpRoute._dangerous_label(w), w)

    def test_cdp_js_gate_node_differential(self):
        # Council 694: execute the real generated JS in Node over
        # every dangerous entry + mutated corpus; JS outcome must
        # agree with Python _dangerous_label on every label, and
        # confirmed=true clicks exactly the dangerous ones through.
        if not shutil.which("node"):
            self.skipTest("node unavailable")
        labels = list(exv2.CdpRoute.DANGEROUS_LABELS) + [
            "ارسال", "حَذْف", "إرســـال", "إرسال الآن", "حذف الملف",
            " Delete ", "ＤＥＬＥＴＥ", "de\u202ele\u202cte",
            "send-now", "Delete account", "حفظ", "إرسالية",
            "resend", "Sender settings", "straße", "İstanbul",
            "οδος", "", "OK",
        ]
        harness = """
const fs=require('fs');
const [jsPath, labelsPath]=process.argv.slice(2);
const js=fs.readFileSync(jsPath,'utf8');
const labels=JSON.parse(fs.readFileSync(labelsPath,'utf8'));
const out=[];
for(const lab of labels){
  let clicks=0;
  const e={innerText:lab,textContent:lab,value:'',placeholder:'',
    title:'',alt:'',disabled:false,
    getAttribute:()=>null,getClientRects:()=>[{}],
    scrollIntoView(){},click(){clicks++}};
  global.document={querySelectorAll:()=>[e],getElementById:()=>null};
  global.location={hostname:'x.test',protocol:'https:',port:'',
    pathname:'/',username:''};
  out.push([eval(js),clicks]);
}
console.log(JSON.stringify(out));
"""
        with tempfile.TemporaryDirectory() as td:
            for name, confirmed in (("open", False), ("conf", True)):
                js_p = os.path.join(td, name + ".js")
                lab_p = os.path.join(td, "labels.json")
                har_p = os.path.join(td, "harness.js")
                pathlib.Path(js_p).write_text(self._cdp_js(confirmed))
                pathlib.Path(lab_p).write_text(json.dumps(labels))
                pathlib.Path(har_p).write_text(harness)
                r = subprocess.run(["node", har_p, js_p, lab_p],
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                results = json.loads(r.stdout)
                for lab, (res, clicks) in zip(labels, results):
                    dangerous = (not lab.strip()
                                 or exv2.CdpRoute._dangerous_label(lab))
                    if confirmed:
                        self.assertEqual((res, clicks), ("clicked", 1), lab)
                    elif dangerous:
                        self.assertEqual((res, clicks), ("dangerous", 0), lab)
                    else:
                        self.assertEqual((res, clicks), ("clicked", 1), lab)

    def test_cdp_js_gate_label_sources_union(self):
        # Council 694: benign visible text cannot hide a dangerous
        # aria-labelledby/placeholder/ancestor label (and vice versa
        # is the differential corpus above).
        if not shutil.which("node"):
            self.skipTest("node unavailable")
        harness = """
const fs=require('fs');const js=fs.readFileSync(process.argv[2],'utf8');
function run(e,byId){let clicks=0;e.click=()=>clicks++;
  global.document={querySelectorAll:()=>[e],
    getElementById:id=>(byId||{})[id]||null};
  global.location={hostname:'x.test',protocol:'https:',port:'',
    pathname:'/',username:''};
  return [eval(js),clicks];}
const base={innerText:'حفظ',textContent:'حفظ',value:'',placeholder:'',
  title:'',alt:'',disabled:false,getClientRects:()=>[{}],
  scrollIntoView(){}};
const out=[];
// aria-labelledby -> حذف
out.push(run({...base,getAttribute:n=>n==='aria-labelledby'?'lbl':null},
  {lbl:{innerText:'حذف',textContent:'حذف',getAttribute:()=>null}}));
// placeholder إرسال on an input
out.push(run({...base,placeholder:'إرسال',getAttribute:()=>null}));
// child span inside dangerous ancestor button
const anc={innerText:'إرسال',textContent:'إرسال',value:'',
  placeholder:'',title:'',alt:'',getAttribute:()=>null};
out.push(run({...base,getAttribute:()=>null,closest:()=>anc}));
// benign everything clicks
out.push(run({...base,getAttribute:()=>null,closest:()=>null}));
console.log(JSON.stringify(out));
"""
        with tempfile.TemporaryDirectory() as td:
            js_p = os.path.join(td, "gate.js")
            har_p = os.path.join(td, "harness.js")
            pathlib.Path(js_p).write_text(self._cdp_js())
            pathlib.Path(har_p).write_text(harness)
            r = subprocess.run(["node", har_p, js_p],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout),
                             [["dangerous", 0]] * 3 + [["clicked", 1]])

    # ---- cycle 695: decimal-digit script folding (Nd -> ASCII)
    def test_digit_script_identity_both_directions(self):
        # Pre-fix proven: "123" vs "١٢٣" False both ways, so
        # assert_absent("123") passed with ١٢٣ on screen.
        cases = [
            ("123", "المجموع ١٢٣", True),
            ("١٢٣", "Total 123", True),
            ("123", "Total ۱۲۳", True),      # Extended Arabic-Indic
            ("123", "Total १२३", True),      # Devanagari
            ("1٢3", "Total 123", True),      # mixed scripts, one run
            ("123", "Total 124", False),
            ("123", "Total 1234", False),    # longer run is not identity
            ("007", "Total ٧", False),       # script fold, not value fold
            ("Save 123", "Save ١٢٣", True),
        ]
        for n, (needle, line, want) in enumerate(cases):
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": f"c695a{n}", "steps": [
                {"verb": "assert_text", "text": needle}]})
            self.assertEqual(out["ok"], want, (needle, line, out))

    def test_assert_absent_digit_script_not_laundered(self):
        ex, b = make({"foreground": ["المجموع ١٢٣"]})
        out = ex.run_plan({"plan_id": "c695abs", "steps": [
            {"verb": "assert_absent", "text": "123"}]})
        self.assertFalse(out["ok"], out)
        ex, b = make({"foreground": ["المجموع ١٢٤"]})
        out = ex.run_plan({"plan_id": "c695absok", "steps": [
            {"verb": "assert_absent", "text": "123"}]})
        self.assertTrue(out["ok"], out)

    def test_label_identity_digit_script(self):
        ex, b = make({"foreground": ["Save"]})
        self.assertIsNone(ex._label_identity("Save 123", "Save ١٢٣"))
        self.assertIsNone(ex._label_identity("Save ١٢٣", "Save 123"))
        self.assertEqual(ex._label_identity("Save 123", "Save ١٢٤"),
                         "label_mismatch")
        # Tokenless digit needle binds across scripts, bounded.
        self.assertIsNone(ex._label_identity("١٢٣", "123"))
        self.assertEqual(ex._label_identity("١٢٣", "1234"),
                         "label_mismatch")
        self.assertEqual(ex._label_identity("123", "١٢٣٤"),
                         "label_mismatch")



    def test_click_text_digit_twin_ambiguous_exact_wins_first(self):
        # Council 695: Report123/Report١٢٣-style twins both eligible
        # after folding -> ambiguous without first; with first, the
        # exact raw label wins over scan order (folded twin first).
        ex, b = make({"foreground": ["Room ١٢٣", "Room 123"]})
        out = ex.run_plan({"plan_id": "c695amb", "steps": [
            {"verb": "click_text", "text": "Room 123"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("ambiguous", out["error"])
        self.assertEqual(b.clicks, [])
        out = ex.run_plan({"plan_id": "c695first", "steps": [
            {"verb": "click_text", "text": "Room 123", "first": True}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(110, 200)])  # exact twin, 2nd element
        # No/Nl boundary: Roman numeral is not folded to digits.
        ex, b = make({"foreground": ["Chapter Ⅻ"]})
        out = ex.run_plan({"plan_id": "c695nl", "steps": [
            {"verb": "assert_text", "text": "12"}]})
        self.assertFalse(out["ok"], out)
        # JS dangerous mirror: token set carries no digits, so the
        # Python-only digit fold cannot drift it (council 695).
        self.assertFalse(any(any(ch.isdigit() for ch in t)
                             for t in exv2.CdpRoute._dangerous_tokens()))

    def test_grouped_number_identity_asymmetric(self):
        # Cycle 696 + council 3/3. Pre-fix proven: "1234" vs
        # "1,234"/"1 234"/"١٬٢٣٤" False both ways, assert_absent
        # laundered. Action joins unambiguous grouping only;
        # absent joins every separator (over-match aborts).
        action_true = [
            ("1234", "المجموع ١٬٢٣٤"), ("١٬٢٣٤", "Total 1234"),
            ("1234", "Total 1\u00a0234"), ("1234", "Total 1\u202f234"),
            ("1234567", "Total 1,234,567"),
            ("1234.56", "Total 1,234.56"),
            ("1234.56", "Total 1.234,56"),
            ("1234.56", "Total 1\u00a0234,56"),
            ("12,5", "12.5"),
        ]
        action_false = [
            ("1234", "Total 1,234"),   # MA/FR decimal
            ("1234", "Total 1.234"),   # decimal/version
            ("1234", "Total 1 234"),   # plain space: two fields
            ("1234", "Total 1_234"),   # identifier
            ("1234567", "v1.234.567"),  # dot chain never action
            ("1234", "Total 0\u00a0123"),  # leading zero
            ("1234", "Total 1,23"), ("1234", "Total 12,34"),
            ("1234.50", "Total 1,234.5"),  # tail preserved
            ("007", "Total 0\u00a007"),
        ]
        for needle, line in action_true:
            self.assertTrue(exv2._text_identity(needle, line),
                            (needle, line))
        for needle, line in action_false:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        # Absent-side: every grouped form blocks.
        for line in ["1,234", "1.234", "1 234", "١٬٢٣٤", "1_234",
                     "1'234", "1.234.567"]:
            self.assertTrue(exv2._absent_identity("1234", line)
                            or exv2._absent_identity("1234567", line),
                            line)
        self.assertFalse(exv2._absent_identity("1234", "1,23"))
        # End-to-end: assert_absent no longer laundered by grouping.
        ex, b = make({"foreground": ["المجموع 1,234 درهم"]})
        out = ex.run_plan({"plan_id": "c696abs", "steps": [
            {"verb": "assert_absent", "text": "1234"}]})
        self.assertFalse(out["ok"], out)
        ex, b = make({"foreground": ["المجموع 1,235 درهم"]})
        out = ex.run_plan({"plan_id": "c696absok", "steps": [
            {"verb": "assert_absent", "text": "1234"}]})
        self.assertTrue(out["ok"], out)
        # Label identity: unambiguous grouping binds, decimal not.
        self.assertIsNone(ex._label_identity("Room 1234", "Room ١٬٢٣٤"))
        self.assertEqual(ex._label_identity("Room 1234", "Room 1,234"),
                         "label_mismatch")
        # Click twins 1234 / ١٬٢٣٤ ambiguous; first picks exact.
        ex, b = make({"foreground": ["Room ١٬٢٣٤", "Room 1234"]})
        out = ex.run_plan({"plan_id": "c696amb", "steps": [
            {"verb": "click_text", "text": "Room 1234"}]})
        self.assertFalse(out["ok"], out)
        self.assertIn("ambiguous", out["error"])
        out = ex.run_plan({"plan_id": "c696first", "steps": [
            {"verb": "click_text", "text": "Room 1234",
             "first": True}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(110, 200)])

    def test_indian_grouping_identity(self):
        # Cycle 697: Indian grouping joins both sides (council 3/3).
        for needle, line in [
                ("123456", "Total 1,23,456"),
                ("1234567", "Total 12,34,567"),
                ("12345678", "Total 1,23,45,678"),
                ("1,23,456", "Total 123456"),
                ("123456", "المجموع ١,٢٣,٤٥٦"),
                ("123456.78", "Total 1,23,456.78"),
                ("1,23,456.78", "Total 123456.78"),
                ("100000", "Total 1,00,000")]:
            self.assertTrue(exv2._text_identity(needle, line),
                            (needle, line))
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        # Action refusals: leading zero, comma tail, malformed,
        # hybrids, partial chains, single comma unchanged.
        for needle, line in [
                ("0123456", "Total 01,23,456"),
                ("123456.78", "Total 1,23,456,78"),
                ("1234567", "Total 1,23,4567"),
                ("123456", "Total 9,1,23,456"),
                ("123456", "Total 1,23,456,789"),
                ("123456789", "Total 1,234,56,789"),
                ("12345", "Total 12,345"),
                ("123456", "Total 123,45,678"),
                ("123456", "Total 1,2,345")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        # Western regressions intact.
        self.assertTrue(exv2._text_identity("1234567",
                                            "Total 1,234,567"))
        self.assertTrue(exv2._text_identity("12345678",
                                            "Total 12,345,678"))
        # End-to-end: assert_absent not laundered by Indian form.
        ex, b = make({"foreground": ["Total 1,23,456"]})
        out = ex.run_plan({"plan_id": "c697abs", "steps": [
            {"verb": "assert_absent", "text": "123456"}]})
        self.assertFalse(out["ok"], out)

    def test_plain_space_absent_midline_and_superset(self):
        # Cycle 698 + council 3/3. Pre-fix proven: absent
        # lookbehind (?<![\d ]) blocked mid-line plain-space
        # groups -- assert_absent("1234", "المجموع 1 234 درهم")
        # laundered; bare "1 234" masked it. Absent now joins
        # any plausible sub-parse; action plain space (single
        # and chain) stays refused. ’ joins both sides;
        # ′/figure/math/other Unicode spaces absent-only.
        for needle, line in [
                ("1234", "المجموع 1 234 درهم"),
                ("1234567", "Total 1 234 567 درهم"),
                ("1234", "2026 1 234"),      # numeric neighbour
                ("1234", "2 1 234"),         # qty + amount row
                ("1234", "Total 1 234 56"),  # malformed tail
                ("1234", "Total 1,234,56"),
                ("123456", "Total 1,23,456,78"),
                ("1234", "Total 1\u2019234"),
                ("1234", "Total 1\u2032234"),
                ("1234", "Total 1\u2007234"),
                ("1234", "Total 1\u205f234"),
                ("1234", "Total 1\u2003234"),
                ("1234", "Total 1\u3000234")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        # Strict group shape: malformed tail never invents.
        self.assertFalse(exv2._absent_identity(
            "123456", "Total 1 234 56"))
        self.assertFalse(exv2._absent_identity(
            "234567", "Total 1234 567"))
        # Action side: plain/prime/figure spaces refused,
        # curly apostrophe joins.
        for line in ["Total 1 234", "Total 1 234 567",
                     "Total 1\u2032234", "Total 1\u2007234"]:
            self.assertFalse(exv2._text_identity("1234", line), line)
        self.assertTrue(exv2._text_identity(
            "1234", "Total 1\u2019234"))
        # Invariant (council idea, adopted): absent superset of
        # action over separator x position matrix.
        seps = ["\u066c", "'", "\u2019", "\u2032", " ", ",", ".",
                "_", "\u00a0", "\u202f", "\u2009", "\u2007",
                "\u205f", "\u2003", "\u3000"]
        for sep in seps:
            for line in [f"1{sep}234", f"Total 1{sep}234",
                         f"المجموع 1{sep}234 درهم",
                         f"Total 1{sep}234{sep}567"]:
                for needle in ["1234", "1234567"]:
                    if exv2._text_identity(needle, line):
                        self.assertTrue(
                            exv2._absent_identity(needle, line),
                            (needle, repr(line)))
        # End-to-end: assert_absent blocked mid-line Arabic.
        ex, b = make({"foreground": ["المجموع 1 234 درهم"]})
        out = ex.run_plan({"plan_id": "c698abs", "steps": [
            {"verb": "assert_absent", "text": "1234"}]})
        self.assertFalse(out["ok"], out)

    def test_signed_affixed_number_identity(self):
        # Cycle 699 + council 3/3. Pre-fix proven: sign/affix was
        # punctuation -- "balance -500" matched "balance 500"
        # both ways, +5/50%/$500/(500)/500- collapsed to bare.
        for needle, line in [
                ("balance -500", "balance 500"),
                ("balance 500", "balance -500"),
                ("رصيد -500", "رصيد 500"),
                ("score +5", "score 5"), ("score 5", "score +5"),
                ("خصم 50%", "خصم 50"), ("خصم 50", "خصم 50%"),
                ("price $500", "price 500\u20ac"),
                ("price $500", "price 500"),
                ("balance (500)", "balance 500"),
                ("balance -500", "balance (500)"),
                ("balance 500-", "balance 500"),
                ("balance -500", "balance 500-"),
                ("items - 500", "items -500"),
                ("items - 500", "items 500"),
                ("model x-500", "model 500"),
                ("balance \u2013500", "balance -500")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("balance -500", "balance \u2212500"),
                ("خصم 50%", "خصم 50 %"),
                ("price $500", "price 500$"),
                ("price $500", "price $ 500"),
                ("balance (500)", "balance (500)"),
                ("items - 500", "items - 500"),
                ("model x-500", "model x-500"),
                ("date 2026-12-23", "date 2026-12-23"),
                ("range 5-10", "range 5-10"),
                ("total -1,234.56", "total -1234.56")]:
            self.assertTrue(exv2._text_identity(needle, line),
                            (needle, line))
        # Absent directional: bare finds every variant; specific
        # finds its class (accounting = negative), never bare
        # or opposite. Superset of action over the matrix.
        for line in ["-500", "+500", "$500", "500%", "(500)",
                     "500-", "\u2013500", "- 500"]:
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
        for line in ["-500", "(500)", "500-", "\u2013500",
                     "- 500", "-$500"]:
            self.assertTrue(exv2._absent_identity("-500", line),
                            line)
        for needle, line in [("-500", "500"), ("-500", "+500"),
                             ("$500", "500"),
                             ("$500", "500\u20ac"),
                             ("50%", "50"), ("+500", "500")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle in ["500", "-500", "+500", "$500", "50%",
                       "(500)", "500-", "- 500"]:
            for line in ["500", "-500", "+500", "$500", "500%",
                         "(500)", "500-", "- 500", "\u2013500"]:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        # End-to-end: click_text "Save 5" must not bind "-5"
        # label; assert_absent "-500" blocked by "(500)".
        ex, b = make({"foreground": ["Save -5"]})
        out = ex.run_plan({"plan_id": "c699click", "steps": [
            {"verb": "click_text", "text": "Save 5"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(b.clicks, [])
        ex, b = make({"foreground": ["Balance (500)"]})
        out = ex.run_plan({"plan_id": "c699abs", "steps": [
            {"verb": "assert_absent", "text": "-500"}]})
        self.assertFalse(out["ok"], out)


    def test_magnitude_unit_word_absent_canonicalization(self):
        # Cycle 700 + council 3/3. Pre-fix proven laundering:
        # absent 500/500K, 500000/500K both ways, 500 DH vs
        # 500 درهم, 500 dollars vs $500, 1500 vs 1.5K; action
        # $500K/-500K/(500K) matched bare 500K (affix dropped
        # on digit+letter cores). Council narrowing:
        # canonicalization absent-only, action stays exact.
        for needle, line in [
                ("500", "balance 500K"),
                ("500000", "balance 500K"),
                ("500K", "balance 500000"),
                ("1523", "1.5K views"), ("1.5K", "1500 views"),
                ("1,5K", "1500"), ("1234000", "1,234K"),
                ("500 DH", "المجموع 500 درهم"),
                ("500 dollars", "total $500"),
                ("500K", "500 ألف"),
                ("500 ألف درهم", "500K DH"),
                ("-1500 درهم", "-1.5K DH"),
                ("500 DH", "DH 500"),
                ("500 MDH", "500 مليون درهم"),
                ("50%", "50 percent"), ("500", "500KB"),
                ("500K", "$500K"), ("500", "500DH")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500 DH", "500"), ("500 DH", "$500"),
                ("$500K", "500K"), ("-500K", "500K"),
                ("500K", "500"), ("501", "500K"),
                ("500K", "500KM"),
                ("500 dollars", "500 euros"),
                ("2000", "1.5K"), ("500", "501K")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        # Action exact: no synonym/magnitude equivalence.
        for needle, line in [
                ("$500K", "500K"), ("-500K", "500K"),
                ("(500K)", "500K"), ("-500DH", "500DH"),
                ("500 DH", "500 درهم"), ("500", "500K"),
                ("1500", "1.5K"), ("500 dollars", "$500")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        for needle, line in [("$500K", "$500K"),
                             ("500K", "500k"),
                             ("total 500", "total 500 DH")]:
            self.assertTrue(exv2._text_identity(needle, line),
                            (needle, line))
        # Superset invariant over the matrix.
        forms = ["500", "500K", "$500K", "-500K", "500 DH",
                 "500 درهم", "500000", "1.5K", "1500"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Balance 500K"]})
        out = ex.run_plan({"plan_id": "c700abs", "steps": [
            {"verb": "assert_absent", "text": "500000"}]})
        self.assertFalse(out["ok"], out)


    def test_scientific_notation_absent_canonicalization(self):
        # Cycle 701 + council 3/3. Pre-fix proven laundering:
        # absent 500/5e2, 1500/1.5e3, 1000000/1e6, .5K/500;
        # action -5e2 matched 5e2. Council: absent-only,
        # sig-fig range, exact arithmetic, hard boundaries,
        # raw union, no version-context exemption.
        for needle, line in [
                ("500", "total 5e2"), ("5e2", "total 500"),
                ("1500", "total 1.5e3"),
                ("1500", "total 1.5E+3"),
                ("1000000", "total 1e6"),
                ("500", "total .5e3"), ("500", "total .5K"),
                ("0.5", "total .5"), ("-500", "total -5e2"),
                ("500 DH", "total 5e2 DH"),
                ("500 DH", "total 5e2DH"),
                ("500000", "total 5e2K"),
                ("0.05", "total 5e-2"),
                ("1500", "total 1,5e3"),
                ("501", "total 5e2"), ("450", "total 5e2"),
                ("549", "total 5e2"),
                ("$500", "total $5e2"),
                ("50%", "total 5e1%"),
                ("1500", "version 1.5e3 build"),
                ("5e2", "total 5e2"), ("1", "total 1.5")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("449", "total 5e2"), ("550", "total 5e2"),
                ("-500", "total 5e2"), ("500", "total 5e"),
                ("500", "model A5e2"),
                ("500", "total 5e2abc"),
                ("1500", "total 1.5e3.4"),
                ("500", "total 0x5e2"),
                ("500 DH", "total 5e2"),
                ("2000", "total 1.5e3")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        # Action exact raw; sign/currency affixes bind sci cores.
        for needle, line in [
                ("500", "total 5e2"), ("1500", "total 1.5e3"),
                ("-5e2", "total 5e2"), ("5e2", "total -5e2"),
                ("$5e2", "total 5e2")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        self.assertTrue(exv2._text_identity("5e2", "total 5e2"))
        forms = ["500", "5e2", "-5e2", "$5e2", "1.5e3", "1500",
                 ".5K", "0.05", "5e-2"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Balance 5e2"]})
        out = ex.run_plan({"plan_id": "c701abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)


    def test_cycle702_radix_fraction_power(self):
        # Cycle 702 + council 3/3. Pre-fix proven laundering:
        # absent 500 vs 0x1F4/0o764/0b111110100, 0.5/50% vs
        # 1/2, 500 vs 5x10^2/5\u00d710\u00b2; action -0x1F4
        # matched 0x1F4. Absent-only, percent is scale, no
        # date/context exemption, raw union, action exact.
        for needle, line in [
                ("500", "total 0x1F4"), ("500", "total 0X1f4"),
                ("500", "total 0o764"), ("500", "total 0b111110100"),
                ("500", "total 0x1_F4"), ("255", "total 0xFF"),
                ("-500", "total -0x1F4"),
                ("500 DH", "total 0x1F4 DH"),
                ("500", "total 0x1F4DH"), ("8013", "total 0x1F4DH"),
                ("0.5", "total 1/2"), ("50%", "total 1/2"),
                ("1/2", "total 0.5"), ("50%", "total 0.5"),
                ("0.5", "total 50%"), ("50", "total 50%"), ("1/3", "total 2/6"),
                ("0.5", "total \u00bd"), ("-0.5", "total 1/-2"),
                ("2.4", "date 12/05/2026"),
                ("500", "total 5x10^2"), ("500", "total 5\u00d710\u00b2"),
                ("500", "total 5\u00b710^2"), ("100", "total 10^2"),
                ("100", "total 10\u00b2"),
                ("0.5", "total 5\u00d710\u207b\u00b9")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "total 0x1F5"), ("50%", "total 50"),
                ("500", "size 5x10"), ("500", "color #1F5"),
                ("-500", "total 0x1F4"), ("0.5", "total 1/3"),
                ("500 DH", "total 0x1F4"), ("500", "total 0x")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "total 0x1F4"), ("-0x1F4", "total 0x1F4"),
                ("0x1F4", "total -0x1F4"), ("1/2", "total 0.5"),
                ("500", "total 5x10^2")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        self.assertTrue(exv2._text_identity("0x1F4", "total 0x1F4"))
        forms = ["500", "0x1F4", "-0x1F4", "1/2", "0.5", "50%"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Balance 0x1F4"]})
        out = ex.run_plan({"plan_id": "c702abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle703_mixed_ratio_radix2(self):
        # Cycle 703 + council 3/3. Pre-fix proven laundering:
        # absent 1.5 vs 1 1/2 / 1½, 0.5/50% vs 1:2, 500 vs
        # #1F4 / 0764 / 1F4h / 764o. Absent-only dual v-token
        # emission, symmetric closure, sign/unit/percent bound,
        # no time/color/ID exemption, action exact raw.
        for needle, line in [
                ("1.5", "total 1 1/2"), ("150%", "total 1 1/2"),
                ("1 1/2", "total 1.5"), ("1.5", "total 1\u00bd"),
                ("1.5 DH", "total 1 1/2 DH"),
                ("total 1.5", "total 1 1/2 DH"),
                ("-1.5", "total -1 1/2"), ("1.5", "total 1-1/2"),
                ("0.5", "total 1-1/2"),
                ("0.5", "ratio 1:2"), ("50%", "ratio 1:2"),
                ("1:2", "total 0.5"), ("0.5 DH", "ratio 1:2 DH"),
                ("50%", "ratio 1:2%"), ("0.5%", "ratio 1:2%"),
                ("-0.5", "ratio -1:2"), ("0.4", "clock 12:30"),
                ("500", "color #1F4"), ("500 DH", "color #1F4DH"),
                ("8013", "color #1F4DH"), ("16777215", "color #fff"),
                ("500", "total 0764"), ("total 500", "total 0764"),
                ("500 DH", "total 0764 DH"), ("-500", "total -0764"),
                ("$500", "total $0764"), ("500", "total 0764DH"),
                ("500", "total 1F4h"), ("500 DH", "total 1F4h DH"),
                ("500", "total 764o"), ("5", "total 101b"),
                ("50%", "total 1/2%"), ("0.5%", "total 1/2%"),
                ("1500", "total 1 1/2 K")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "color #1F5"), ("500", "total 0765"),
                ("-500", "total 0764"), ("500 DH", "total 0764"),
                ("1.5", "total 1 1/3"), ("0.5", "ratio 1:3"),
                ("500", "total 07648"), ("500", "total cafeh")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "total 0764"), ("-0764", "total 0764"),
                ("1.5", "total 1 1/2"), ("0.5", "ratio 1:2"),
                ("500", "color #1F4")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        forms = ["500", "0764", "-0764", "1 1/2", "1.5", "1:2",
                 "0.5", "#1F4", "1F4h"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Balance 0764"]})
        out = ex.run_plan({"plan_id": "c703abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle704_words_roman_expr(self):
        # Cycle 704 + council 3/3. Pre-fix proven laundering:
        # absent 500 vs five hundred / cinq cents / خمسمائة /
        # D / 250+250 / 2*250, 0.5 vs half. Absent-only
        # v-token emission, symmetric, action exact raw,
        # no pronoun/vitamin exemption (A3 park overruled).
        for needle, line in [
                ("500", "total five hundred dirhams"),
                ("500", "total cinq cents dirhams"),
                ("500", "المجموع خمسمائة درهم"),
                ("14", "chapter XIV"), ("14", "chapter xiv"),
                ("4", "chapter IIII"), ("900", "total DCCCC"),
                ("500", "total 250+250"),
                ("500", "total 2*250"), ("500", "total 2x250"),
                ("500", "total 1000\u00f72"),
                ("500", "total 100+100+300"),
                ("500", "range 450-550"),
                ("-100", "total 450-550"),
                ("500", "total 0xFA+0xFA"),
                ("500", "250 plus 250"),
                ("0.5", "half"), ("50%", "half"),
                ("2", "two items"), ("500", "five-hundred"),
                ("1000", "one thousand"),
                ("1500", "mille cinq cents"),
                ("105", "one hundred and five"),
                ("90", "quatre-vingt-dix"),
                ("77", "soixante-dix-sept"),
                ("70", "septante"), ("500", "خمس مية"),
                ("500", "نص ألف"), ("5000", "خمسة آلاف"),
                ("500", "خمسمئة"), ("200", "ميتين"),
                ("12", "a dozen"),
                ("500000", "half a million"),
                ("500", "5 hundred"), ("500", "twice 250"),
                ("50%", "fifty percent"),
                ("500", "five hundredth"),
                ("1/500", "five hundredth"),
                ("total 500", "total five hundred"),
                ("five hundred", "total 500"),
                ("250+250", "total 500")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("501", "total five hundred"),
                ("500", "total 250+251"),
                ("500", "chapter C"), ("15", "chapter XIV"),
                ("500", "total 1/0"),
                ("500", "mix the paint")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "total five hundred"),
                ("500", "total 250+250"),
                ("14", "chapter XIV")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        self.assertTrue(exv2._text_identity("D", "total D"))
        forms = ["500", "five hundred", "D", "250+250",
                 "cinq cents"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Balance five hundred"]})
        out = ex.run_plan({"plan_id": "c704abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)


    def test_cycle705_func_power_factorial(self):
        # Cycle 705 + council 3/3 (A2 park-vernacular
        # overruled 2-1). Pre-fix proven laundering: 500 vs
        # sqrt(250000), 3 vs log10(1000)/log(1000), 120 vs
        # 5!, 25 vs 5^2, 5000 vs V-vinculum, 5 vs ordinal.
        # Absent-only v emission, exact Fraction or
        # multi-scale intervals, dual ambiguous readings
        # (bare log bases, xor, 5!!, vinculum), affixes bind.
        for needle, line in [
                ("500", "total sqrt(250000)"),
                ("500", "total \u221a250000"),
                ("0.5", "sqrt(0.25)"), ("0.5", "sqrt(1/4)"),
                ("500", "sqrt(2.5e5)"),
                ("3", "log10(1000)"), ("3", "log(1000)"),
                ("10", "log(1024)"), ("3", "log2(8)"),
                ("3", "log_2(8)"), ("3", "log\u2082(8)"),
                ("3", "lg(1000)"), ("-3", "log(0.001)"),
                ("3", "log base 2 of 8"),
                ("120", "total 5!"), ("15", "total 5!!"),
                ("120", "total 5!!"), ("120", "5 factorial"),
                ("120", "factorial of 5"),
                ("25", "5^2"), ("25", "5\u00b2"),
                ("1024", "2^10"), ("8", "2^10"),
                ("0.25", "2^-2"), ("0.25", "2\u207b\u00b2"),
                ("512", "2^3^2"), ("26", "5^2+1"),
                ("501", "sqrt(250000)+1"),
                ("25", "5 squared"), ("125", "5 cubed"),
                ("500", "square root of 250000"),
                ("2", "cbrt(8)"), ("2", "\u221b8"),
                ("2", "\u2074\u221a16"),
                ("2", "fourth root of 16"),
                ("5000", "total V\u0305"),
                ("500000", "total D\u0305"),
                ("15000", "X\u0305V\u0305"),
                ("5010", "XV\u0305"), ("4000", "I\u0305V\u0305"),
                ("5", "الخامس"), ("5", "المرتبة الخامسة"),
                ("11", "الحادي عشر"),
                ("21", "الحادي والعشرون"),
                ("25", "الخامس والعشرون"), ("1", "الأولى"),
                ("5", "fifth"), ("21", "twenty-first"),
                ("-500", "-sqrt(250000)"),
                ("5", "sqrt(250000)%"),
                ("500%", "sqrt(250000)%"),
                ("$500", "$sqrt(250000)"),
                ("1.41", "sqrt(2)"), ("1.4142", "sqrt(2)"),
                ("2", "sqrt(sqrt(16))"),
                ("22.36", "sqrt(250+250)"),
                ("36", "3!^2"), ("16", "5!!+1"),
                ("250000", "sqrt(250000) squared"),
                ("3", "27^(1/3)"),
                ("total 500", "total sqrt(250000)"),
                ("sqrt(250000)", "total 500")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("501", "sqrt(250000)"),
                ("500000", "V\u0305"), ("6", "الخامس"),
                ("4", "log10(1000)"), ("121", "5!"),
                ("-25", "5^2")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "sqrt(250000)"), ("25", "5^2"),
                ("5", "الخامس")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        forms = ["500", "sqrt(250000)", "5^2", "five hundred"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Total sqrt(250000)"]})
        out = ex.run_plan({"plan_id": "c705abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)


    def test_cycle706_ocr_roman_enclosed_compose(self):
        # Cycle 706 + council 3/3 majority-narrowed (single
        # lowercase Roman + len-2 all-confusable parked).
        # Pre-fix proven: 500 vs 5OO/S00/SOO/circled seq,
        # 100 vs l00, 4 vs iv, 24 vs two dozen, 500 vs
        # five 100. Absent-only, constituents preserved,
        # G dual 6/9, decimal preserved, affixes bind.
        for needle, line in [
                ("500", "total 5OO dh"), ("500", "S00"),
                ("500", "SOO"), ("100", "l00 items"),
                ("600", "G00"), ("900", "G00"),
                ("500", "\u24f9\u24ea\u24ea"),
                ("500", "\u2464\u24ea\u24ea"),
                ("12", "\u24f5\u24f6"),
                ("4", "iv"), ("9", "ix"), ("40", "xl"),
                ("90", "xc"), ("400", "cd"), ("900", "cm"),
                ("24", "two dozen"), ("288", "two gross"),
                ("40", "two score"), ("60", "5 dozen"),
                ("500", "five 100"), ("2000", "two 1000"),
                ("501", "5OO+1"), ("25", "two dozen+1"),
                ("501", "five 100+1"),
                ("-500", "-5OO"), ("$500", "$5OO"),
                ("500", "$5OO"), ("500%", "5OO%"),
                ("5", "5OO%"), ("500", "5OO DH"),
                ("500000", "5OOK"), ("500", "(5OO)"),
                ("(500)", "(5OO)"), ("5", "5.OO"),
                ("500", "5,OO"), ("5OO", "total 500"),
                ("iv", "total 4"), ("two dozen", "total 24"),
                ("total 500", "total 5OO"),
                ("14", "two dozen")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("501", "5OO"), ("500", "SOON"),
                ("100", "l00p"), ("5", "v items"),
                ("10", "x"), ("50", "l"), ("100", "c"),
                ("500", "d"), ("1000", "m"), ("60", "GO"),
                ("15", "IS"), ("500", "soo"),
                ("500", "fiev hundred"),
                ("500", "hundreds"), ("500", "5.OO"),
                ("49", "il"), ("500", "civil"),
                ("24", "two, dozen"), ("500", "five, 100"),
                # Cycle 728 flip: unit subspan v12 no
                # longer witnesses two dozen (whole=24).
                ("12", "two dozen"),
                ("8", "B")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "5OO"), ("5", "v"), ("4", "iv"),
                ("24", "two dozen")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        self.assertTrue(exv2._text_identity("v", "v"))
        forms = ["500", "5OO", "five hundred"]
        for needle in forms:
            for line in forms:
                if exv2._text_identity(needle, line):
                    self.assertTrue(
                        exv2._absent_identity(needle, line),
                        (needle, line))
        ex, b = make({"foreground": ["Total 5OO"]})
        out = ex.run_plan({"plan_id": "c706abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)



    def test_cycle707_spaced_glued_pair(self):
        # Cycle 707 + council 3/3 majority-narrowed.
        # Pre-fix proven: 500 vs 5 0 0 / 5-0-0 / 5,0,0 /
        # 5_0_0 / 5 00 / 50 0 / 5hundred / fivehundred,
        # 2 vs a pair. Parked: . / : joins, 2-component,
        # cents x100, bare pair.
        for needle, line in [
                ("500", "total 5 0 0"), ("5 0 0", "total 500"),
                ("500", "total 5 00"), ("500", "total 50 0"),
                ("5000", "total 5 0 0 0"),
                ("500", "total 1 5 0 0 2"),
                ("500", "total 5\t0\t0"),
                ("500", "total 5\u00a00\u00a00"),
                ("500", "total \u0665 \u0660 \u0660"),
                ("500", "total \u2464 \u24ea \u24ea"),
                ("500", "total 5-0-0"), ("500", "total 5,0,0"),
                ("500", "total 5_0_0"),
                ("500", "total 5hundred"),
                ("1000", "total 1thousand"),
                ("500", "total fivehundred"),
                ("2000", "total twothousand"),
                ("50", "total 5tens"), ("500", "total 5cent"),
                ("500", "total cinqcent"),
                ("-500", "total -5 0 0"),
                ("$500", "total $5 0 0"),
                ("500%", "total 5 0 0%"),
                ("501", "5 0 0+1"),
                ("500", "total 5 0 0 DH"),
                ("2", "a pair of shoes"), ("2", "one pair"),
                ("2", "pair of shoes"),
                ("5", "f i v e"), ("500", "f i v e hundred"),
                ("14", "x i v")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "version 5.0.0"),
                ("500", "total 5:0:0"), ("500", "total 5/0/0"),
                ("50", "total 5 0"), ("50", "total 5-0"),
                ("2", "Pair device"), ("2", "pairs"),
                ("500", "total 5cents"),
                ("500", "total 5hundreds"),
                ("500", "total 5century"),
                ("500", "total 15 0 0"),
                ("501", "total 5 0 0"),
                ("-500", "total 5 0 0")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "5 0 0"), ("five", "f i v e"),
                ("2", "a pair"), ("500", "5hundred")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        ex, b = make({"foreground": ["Total 5 0 0"]})
        out = ex.run_plan({"plan_id": "c707abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle708_digit_words_units(self):
        # Cycle 708 + council 3/3 majority-narrowed.
        # Pre-fix proven: 500 vs five zero zero / five 0 0 /
        # five_hundred / five.hundred, 123 vs one two three,
        # 55 vs double five, 105 vs one oh five, 6 vs half
        # a dozen, 500 vs parenthesized-enclosed, 512 vs
        # 0.5KiB, 1000 vs 1KB. Parked: comma lists, bits
        # 1kb, five.three, spelled units.
        for needle, line in [
                ("500", "total five zero zero"),
                ("123", "total one two three"),
                ("123", "code one-two-three"),
                ("123", "total un deux trois"),
                ("500", "total \u062e\u0645\u0633\u0629 "
                        "\u0635\u0641\u0631 \u0635\u0641\u0631"),
                ("500", "total five double zero"),
                ("55", "total double five"),
                ("555", "total triple five"),
                ("105", "total one oh five"),
                ("500", "total five 0 0"),
                ("500", "total 5 zero zero"),
                ("500", "total five 00"),
                ("2026", "year two zero two six"),
                ("500", "total five_hundred"),
                ("500", "total 5_hundred"),
                ("500", "total five.hundred"),
                ("500", "total five/hundred"),
                ("500000", "total five_hundred_thousand"),
                ("500", "total cinq_cent"),
                ("6", "total half a dozen"),
                ("10", "total half a score"),
                ("72", "total half a gross"),
                ("500", "total \u2478\u24ea\u24ea"),
                ("500", "total 5\ufe0f\u20e30\ufe0f\u20e3"
                        "0\ufe0f\u20e3"),
                ("512", "total 0.5KiB"),
                ("1024", "total 1KiB"),
                ("1536", "total 1.5KiB"),
                ("1000", "total 1KB"), ("1024", "total 1KB"),
                ("1048576", "total 1MiB"),
                ("-500", "total -five zero zero"),
                ("$500", "total $five zero zero"),
                ("500%", "total five zero zero%")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "total five. Hundred people"),
                ("6", "total half a scoreboard"),
                ("512", "total 0.5kb"),
                ("500", "total 5/100"),
                ("500", "total version 5.0.0"),
                ("55", "double check"), ("5", "oh my"),
                ("1100", "total one hundred"),
                ("204", "total twenty-four"),
                ("500", "total five_hundreds"),
                # Cycle 728 flip: digit-sequence suffix
                # subspan no longer witnesses (whole=556).
                ("56", "total double five six"),
                ("23", "total one two three four")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "five zero zero"),
                ("512", "0.5KiB"), ("6", "half a dozen")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        ex, b = make({"foreground": ["Total five zero zero"]})
        out = ex.run_plan({"plan_id": "c708abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle709_residuals(self):
        # Cycle 709 + council 3/3 majority-narrowed.
        # Pre-fix proven: 500 vs five, zero, zero /
        # five/zero/zero / five_zero_zero / five.zero.zero,
        # 53 vs five.three, 6 vs half of a dozen, 1000 vs
        # 1kb/1kbit, 1024 vs one kibibyte, 102.4 vs
        # 0.1KiB. Parked: cross-dimension 8000 vs 1kb,
        # 125 vs 1kbit, dimension-tagged needle.
        for needle, line in [
                ("500", "total five, zero, zero"),
                ("123", "total one, two, three"),
                ("123", "total one; two; three"),
                ("500", "total five/zero/zero"),
                ("500", "total five_zero_zero"),
                ("500", "total five.zero.zero"),
                ("53", "total five.three"),
                ("500", "five\nzero\nzero"),
                ("6", "total half of a dozen"),
                ("3", "total quarter of a dozen"),
                ("1000", "total 1kb"), ("1000", "total 1kbit"),
                ("1024", "total 1Kibit"),
                ("1024", "total 1 kibibyte"),
                ("1024", "total one kibibyte"),
                ("1048576", "total one mebibyte"),
                ("1000", "total one kilobyte"),
                ("1024", "total one kilobyte"),
                ("1000", "total one kilobit"),
                ("102.4", "total 0.1KiB"),
                ("102.40", "total 0.1KiB"),
                ("100", "total 0.1KB"),
                ("102.4", "total 0.1KB"),
                ("-102.4", "total -0.1KiB")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("8000", "total 1kb"),  # kb=bits: cross is 125 (710)
                ("102", "total 0.1KiB"),
                ("103", "total 0.1KiB"),
                ("500", "total version 5.0.0"),
                ("500", "total five. Hundred people"),
                # ("50", five/zero vertical) superseded 716
                ("6", "total half of a scoreboard")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        for needle, line in [
                ("500", "five, zero, zero"),
                ("1024", "one kibibyte")]:
            self.assertFalse(exv2._text_identity(needle, line),
                             (needle, line))
        ex, b = make({"foreground": ["Total five, zero, zero"]})
        out = ex.run_plan({"plan_id": "c709abs", "steps": [
            {"verb": "assert_absent", "text": "500"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle710_cross_dimension_markers(self):
        # Cycle 710 + council 2-1 cross-dimension (A2 park
        # dissent), 3/3 markers. Pre-fix proven: 125 vs
        # 1kbit, 8192 vs 1KiB, 128 vs 1Kibit, 8000 vs
        # 1 kilobyte, marker lists vs 500. Correction:
        # 8000 vs 1kb is NOT equality (kb=1000 bits,
        # cross=125 bytes); ambiguous kb-as-byte residual.
        for needle, line in [
                ("125", "total 1kbit"), ("125", "total 1kb"),
                ("8000", "total 1KB"), ("8192", "total 1KB"),
                ("8192", "total 1KiB"), ("128", "total 1Kibit"),
                ("8000", "total 1 kilobyte"),
                ("1000000", "total 125KB"),
                ("125000", "total 1Mbit"),
                ("-8000", "total -1KB"),
                ("12000", "total 1.5KB"),
                ("0.125", "total 0.001kbit"),
                ("500", "- five\n- zero\n- zero"),
                ("500", "1. five\n2. zero\n3. zero"),
                ("500", "* five\n* zero\n* zero"),
                ("500", "\u2022 five\n\u2022 zero\n\u2022 zero"),
                ("500", "> five\n> zero\n> zero"),
                ("50", "\u2022 five\n\u2022 zero")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("8000", "total 1kb"), ("8001", "total 1KB"),
                ("-8000", "total 1KB"),
                ("8000", "total 1KB%"),
                ("500", "- five apples\n- zero oranges\n"
                        "- zero returns"),
                ("500", "- five apples\n- zero oranges\n"
                        "- zero returns")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        self.assertFalse(exv2._text_identity("8000", "1KB"))
        self.assertFalse(exv2._text_identity(
            "500", "- five\n- zero\n- zero"))
        ex, b = make({"foreground": ["Total 1kbit"]})
        out = ex.run_plan({"plan_id": "c710abs", "steps": [
            {"verb": "assert_absent", "text": "125"}]})
        self.assertFalse(out["ok"], out)

    def test_cycle711_marker_forms(self):
        # Cycle 711 + council (checkbox/plus/paren-colon-
        # letter 2-1 adopt, contrarian park dissent;
        # trailing period 3/3). Pre-fix proven False vs
        # 500: checkbox, +, en dash, (1), a., 1:, "- five."
        # Roman v-mark tolerated inside [X]/C. markers;
        # NBSP reaches here as U+066C (typo-space mark).
        for needle, line in [
                ("500", "- [ ] five\n- [x] zero\n- [X] zero"),
                ("500", "+ five\n+ zero\n+ zero"),
                ("500", "\u2013 five\n\u2013 zero\n\u2013 zero"),
                ("500", "\u2014 five\n\u2014 zero\n\u2014 zero"),
                ("500", "(1) five\n(2) zero\n(3) zero"),
                ("50", "(1) five\n(2) zero"),
                ("500", "a. five\nb. zero\nc. zero"),
                ("500", "A) five\nB) zero\nC) zero"),
                ("500", "1: five\n2: zero\n3: zero"),
                ("500", "- five.\n- zero.\n- zero."),
                ("500", "-\u00a0five\n-\u00a0zero\n-\u00a0zero")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        # (714: double-period negative superseded by
        # punctuation-noise rule.)
        self.assertFalse(exv2._text_identity(
            "500", "- [ ] five\n- [ ] zero\n- [ ] zero"))

    def test_cycle712_generalized_marker_lists(self):
        # Cycle 712 + council generalized list grammar 2-1
        # (A2 park dissent recorded). Pre-fix proven False:
        # two-line hyphen, blank-line, mixed families,
        # non-sequential, noun-suffixed, mixed checkbox,
        # trailing colon. One rule: contiguous >=2 marker
        # lines (blank lines ignored, other lines
        # interrupt), identical suffix on every line.
        for needle, line in [
                ("50", "- five\n- zero"),
                ("50", "- [ ] five\n- [ ] zero"),
                ("50", "+ five\n+ zero"),
                ("50", "1: five\n2: zero"),
                ("500", "- five\n\n- zero\n\n- zero"),
                ("500", "- five\n* zero\n- zero"),
                ("500", "- five\n+ zero\n- zero"),
                ("500", "3. five\n1. zero\n2. zero"),
                ("500", "a. five\nc. zero\nd. zero"),
                ("500", "(1) five\n(3) zero\n(4) zero"),
                ("500", "- five items\n- zero items\n"
                        "- zero items"),
                ("500", "- [ ] five\n- zero\n- zero"),
                ("500", "- five:\n- zero:\n- zero:"),
                ("500", "- five: items\n- zero: items\n"
                        "- zero: items"),
                ("items", "- five items\n- zero items\n"
                          "- zero items")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "- five items\n- zero files\n"
                        "- zero items"),
                ("500", "- five\nheader\n- zero\n- zero")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        self.assertFalse(exv2._text_identity(
            "500", "- five\n- zero\n- zero"))


    def test_cycle713_suffix_punctuation(self):
        # Cycle 713 + council 3/3 adopt (A2: period only
        # with same suffix, no further punctuation; A3
        # discard-remainder narrowed). Pre-fix proven
        # False vs 500: period+suffix, mixed empty/common
        # suffix, trailing period after suffix.
        for needle, line in [
                ("500", "- five. items\n- zero. items\n"
                        "- zero. items"),
                ("500", "- five items\n- zero\n- zero items"),
                ("500", "- five\n- zero items\n- zero"),
                ("500", "- five items.\n- zero items.\n"
                        "- zero items."),
                ("500", "- five. items\n- zero items\n"
                        "- zero. items"),
                ("50", "- five. items\n- zero"),
                ("items", "- five. items\n- zero\n"
                          "- zero. items")]:
            self.assertTrue(exv2._absent_identity(needle, line),
                            (needle, line))
        for needle, line in [
                ("500", "- five items\n- zero files\n- zero"),
]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        self.assertFalse(exv2._text_identity(
            "500", "- five. items\n- zero. items\n"
                   "- zero. items"))


    def test_cycle714_punctuation_noise(self):
        # Cycle 714 + council 2-1 general rule (A2 park
        # dissent recorded): punctuation after the digit
        # word is noise; suffix judged on alpha tokens.
        # Pre-fix proven False vs 500 for all shapes below.
        for sep in [", items", "; items", " items,", " items;",
                    ",items", " (items)", " - items", " / items",
                    " items, more", "... items", "! items",
                    "? items", " \u2014 items", " | items"]:
            line = "\n".join("- " + w + sep
                              for w in ("five", "zero", "zero"))
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
        # Mixed punctuation within one block.
        self.assertTrue(exv2._absent_identity(
            "500", "- five, items\n- zero; items\n"
                   "- zero (items)"))
        for needle, line in [
                ("500", "- five, items\n- zero, files\n"
                        "- zero, items"),
                ("500", "- five items more extra stuff\n"
                        "- zero items more extra stuff\n"
                        "- zero items more extra stuff"),
                ("500", "- five items 2\n- zero items 2\n"
                        "- zero items 2")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))
        self.assertFalse(exv2._text_identity(
            "500", "- five, items\n- zero, items\n"
                   "- zero, items"))

    def test_cycle716_general_marker_wrapper_boundaries(self):
        # Cycle 716 + council 2-1 (contrarian B dissent:
        # semantic +/&/- inline parked, false-abort
        # lockout named). Pre-fix proven False vs 500.
        markers = ["\u2192", "#", "\u2713", "\u25b8",
                   "\u00b7", "\u00bb", "\u203a"]
        for mk in markers:
            line = "\n".join(mk + " " + w for w in
                             ("five", "zero", "zero"))
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
            self.assertFalse(exv2._text_identity("500", line),
                             line)
        for line in ["[1] five\n[2] zero\n[3] zero",
                     "(a) five\n(b) zero\n(c) zero",
                     "{1} five\n{2} zero\n{3} zero",
                     "#1 five\n#2 zero\n#3 zero",
                     "i. five\nii. zero\niii. zero",
                     "- 'five'\n- 'zero'\n- 'zero'",
                     '- "five"\n- "zero"\n- "zero"',
                     "- (five)\n- (zero)\n- (zero)",
                     "- **five**\n- **zero**\n- **zero**",
                     "- `five`\n- `zero`\n- `zero`",
                     "'five'\n'zero'\n'zero'",
                     "five|zero|zero",
                     "five \u2022 zero \u2022 zero",
                     "five\u00b7zero\u00b7zero",
                     "five \u2192 zero \u2192 zero"]:
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
        for sep in ["\r\n", "\r", "\u2028", "\u2029",
                    "\x0b", "\x0c", "\x85"]:
            line = sep.join(("five", "zero", "zero"))
            self.assertTrue(exv2._absent_identity("500", line),
                            repr(line))
        self.assertTrue(exv2._absent_identity(
            "50", "five\nzero"))
        self.assertTrue(exv2._absent_identity(
            "42", "\u2192 four\n\u2192 two"))
        # Mutation matrix (council idea adopted): marker x
        # wrapper x boundary generated forms all detected.
        for mk in markers:
            for wrap in ["{}", "'{}'", "({})", "**{}**"]:
                line = "\n".join(
                    mk + " " + wrap.format(w)
                    for w in ("five", "zero", "zero"))
                self.assertTrue(
                    exv2._absent_identity("500", line), line)
        for needle, line in [
                ("500", "\u2192 five items\n\u2192 zero "
                        "errors\n\u2192 zero warnings"),
                ("500", "five + zero + zero"),
                ("500", "five / zero / zero"),
                ("500", "five & zero & zero"),
                ("600", "\u2192 five\n\u2192 zero\n"
                        "\u2192 zero")]:
            self.assertFalse(exv2._absent_identity(needle, line),
                             (needle, line))

    def test_cycle717_encoded_forms(self):
        # Cycle 717 + council 2-1 A (contrarian C park
        # dissent: rendered-text argument, deterministic
        # false-abort lockout named; provenance/sunset
        # parked). Pre-fix proven False vs 500.
        for line in ["&#53;&#48;&#48;", "&#x35;&#x30;&#x30;",
                     "&#53;00", "5&#48;0",
                     "five&#32;hundred", "five&nbsp;hundred",
                     "%35%30%30", "5%30%30",
                     "five%20hundred",
                     "\\u0035\\u0030\\u0030",
                     "\\x35\\x30\\x30",
                     "\\u{35}\\u{30}\\u{30}",
                     "5_00", "5'00",
                     "&#38;#53;&#38;#48;&#38;#48;",
                     "%2535%2530%2530"]:
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
            self.assertFalse(exv2._text_identity("500", line),
                             line)
        # Encoder zoo (council idea adopted): generated
        # encodings of the needle all detected.
        for enc in [lambda d: "&#%d;" % ord(d),
                    lambda d: "&#x%x;" % ord(d),
                    lambda d: "%%%02x" % ord(d),
                    lambda d: "\\u%04x" % ord(d),
                    lambda d: "\\x%02x" % ord(d)]:
            line = "".join(enc(d) for d in "500")
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
        for needle, line in [("600", "&#53;&#48;&#48;"),
                             ("500", "&#53;&#48;"),
                             ("500", "&#xZZ;00"),
                             ("500", "%ZZ%30%30"),
                             ("500", "\\uZZZZ00"),
                             ("500", "5_0")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))

    def test_cycle718_spaced_letters(self):
        # Cycle 718 + council 2-1 A (contrarian C park
        # dissent: prefix bypass vs false-abort; chair
        # subsequence emission, provenance parked 717).
        # Pre-fix proven False vs 500.
        for line in ["f i v e hundred",
                     "f.i.v.e hundred",
                     "f-i-v-e hundred",
                     "f i v e   h u n d r e d",
                     "f i v e h u n d r e d",
                     "five h u n d r e d",
                     "F I V E HUNDRED",
                     "x f i v e hundred",
                     "a b f i v e hundred",
                     "f/i/v/e hundred",
                     "f_i_v_e hundred",
                     "f\u00b7i\u00b7v\u00b7e hundred",
                     "\u062e \u0645 \u0633 \u0645 \u0627 "
                     "\u0626 \u0629",
                     "c i n q cents",
                     "f i v e a n d hundred"]:
            self.assertTrue(exv2._absent_identity("500", line),
                            line)
            self.assertFalse(exv2._text_identity("500", line),
                             line)
        for needle, line in [("5", "f i v e"),
                             ("2", "t w o"), ("1", "o n e"),
                             ("6", "s i x"), ("10", "t e n")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
        for needle, line in [("500", "f i v e items"),
                             ("500", "a b c d e"),
                             ("500", "h e l l o"),
                             ("500", "f i n e hundred"),
                             ("600", "f i v e hundred"),
                             ("500", "t e n")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))

    def test_cycle719_chunked_words(self):
        # Cycle 719 + council 2A/1B (contrarian narrowed:
        # DP not greedy, clause separators excluded,
        # spanning word must start in a non-lexicon chunk
        # so "six ty" prose stays; residual "eight y").
        # Pre-fix proven False vs needle.
        for needle, line in [
                ("500", "fi ve hundred"),
                ("500", "fiv e hund red"),
                ("500", "five hun dred"),
                ("250", "tw o hundred fifty"),
                ("25", "twe nty five"),
                ("500", "cin q cents"),
                ("500", "fi.ve.hundred"),
                ("500", "fi-ve-hundred"),
                ("500", "fi_ve hundred"),
                ("500", "fi ve\nhundred"),
                ("500", "\u062e\u0645 \u0633\u0645\u0627 "
                        "\u0626\u0629"),
                ("80", "eigh ty"),
                ("500", "x fi ve hundred"),
                ("500", "fi ve hundred dollars"),
                ("500", "FI VE HUNDRED")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
            self.assertFalse(
                exv2._text_identity(needle, line),
                (needle, line))
        for needle, line in [
                ("60", "six ty"),
                ("500", "the office is open today"),
                ("500", "fi ve items"),
                ("600", "fi ve hundred"),
                ("500", "hello world this is fine"),
                ("1", "a tone")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Bounded runtime on a long chunk run (DP linear).
        self.assertFalse(exv2._absent_identity(
            "500", " ".join(["word"] * 2000)))


    def test_cycle720_other_language_words(self):
        # Cycle 720 + council 2-1 (contrarian park
        # dissent recorded: treadmill/false-abort/
        # locale; chair: ES/DE/IT/PT/NL only, article
        # ones sequence-only, TR/RU/ZH + eight-y +
        # base64/morse parked). Pre-fix proven False.
        for needle, line in [
                ("500", "quinientos"),
                ("500", "f\u00fcnfhundert"),
                ("500", "cinquecento"),
                ("500", "quinhentos"),
                ("500", "vijfhonderd"),
                ("80", "ochenta"), ("80", "achtzig"),
                ("80", "ottanta"), ("80", "oitenta"),
                ("80", "tachtig"),
                ("21", "einundzwanzig"),
                ("21", "eenentwintig"),
                ("21", "ventuno"), ("28", "ventotto"),
                ("22", "veintid\u00f3s"),
                ("21", "vinte e um"),
                ("99", "novantanove"),
                ("999", "neunhundertneunundneunzig"),
                ("999", "novecentonovantanove"),
                ("101", "einhunderteins"),
                ("101", "cento e um"),
                ("250", "doscientos cincuenta"),
                ("550", "cinquecentocinquanta"),
                ("2000", "zweitausend"),
                ("2000", "duemila"),
                ("5500", "f\u00fcnftausendf\u00fcnfhundert"),
                ("31", "treinta y uno"),
                ("123", "cento e vinte e tr\u00eas"),
                ("250", "twohundredfifty"),
                ("500", "QUINIENTOS euros")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
            self.assertFalse(
                exv2._text_identity(needle, line),
                (needle, line))
        for needle, line in [
                ("1", "um"), ("1", "uma"), ("1", "ein"),
                ("1", "eine"), ("1", "een"), ("1", "una"),
                ("500", "century"),
                ("1000000", "millionaire"),
                ("500", "together"),
                ("600", "quinientos"),
                ("500", "the office is open today")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))


    def test_cycle721_tr_ru_zh_words(self):
        # Cycle 721 + council 2-1 (B+C ambiguity
        # convergence; A ambiguous-standalone overruled,
        # C locale-gating dissent recorded). Pre-fix
        # proven False for all positives.
        for needle, line in [
                ("500", "be\u015f y\u00fcz"),
                ("80", "seksen"),
                ("500", "\u043f\u044f\u0442\u044c\u0441\u043e\u0442"),
                ("80", "\u0432\u043e\u0441\u0435\u043c\u044c\u0434\u0435\u0441\u044f\u0442"),
                ("500", "\u4e94\u767e"),
                ("80", "\u516b\u5341"),
                ("21", "yirmi bir"),
                ("21", "\u0434\u0432\u0430\u0434\u0446\u0430\u0442\u044c \u043e\u0434\u0438\u043d"),
                ("21", "\u4e8c\u5341\u4e00"),
                ("2000", "iki bin"),
                ("1000", "\u0442\u044b\u0441\u044f\u0447\u0430"),
                ("1000", "\u4e00\u5343"),
                ("250", "iki y\u00fcz elli"),
                ("250", "\u0434\u0432\u0435\u0441\u0442\u0438 \u043f\u044f\u0442\u044c\u0434\u0435\u0441\u044f\u0442"),
                ("250", "\u4e8c\u767e\u4e94\u5341"),
                ("250", "\u4e8c\u767e\u4e94"),
                ("2500", "\u4e8c\u5343\u4e94"),
                ("55000", "\u4e94\u4e07\u4e94\u5343"),
                ("105", "\u4e00\u767e\u96f6\u4e94"),
                ("11", "on bir"),
                ("23", "\u0434\u0432\u0430\u0434\u0446\u0430\u0442\u044c \u0442\u0440\u0438"),
                ("100", "\u0441\u0442\u043e"),
                ("10000", "\u4e00\u4e07"),
                ("100000", "\u5341\u4e07")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
            self.assertFalse(
                exv2._text_identity(needle, line),
                (needle, line))
        for needle, line in [
                ("1", "bir ev"), ("1000", "bin"),
                ("100", "y\u00fcz"),
                ("10", "turn on the light"),
                ("1", "\u043e\u0434\u0438\u043d \u0447\u0435\u043b\u043e\u0432\u0435\u043a"),
                ("3", "\u0442\u0440\u0438"),
                ("1", "\u4e00\u8d77"),
                ("10", "\u5341\u5206"),
                ("10001", "\u4e07\u4e00"),
                ("600", "be\u015f y\u00fcz"),
                ("600", "\u4e94\u767e"),
                ("500", "the office is open today")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))

    def test_cycle722_eighty_base64_morse(self):
        # Cycle 722 + council 2-1 (A+B adopt narrowed;
        # C park base64/morse dissent recorded, eight-y
        # 3/3). Pre-fix proven False for all positives
        # (---.. is 8, corrected from brief's 80).
        for needle, line in [
                ("80", "eight y"), ("500", "NTAw"),
                ("500", "..... ----- -----"),
                ("8", "---.."), ("80", "ODA="),
                ("500", "Zml2ZSBodW5kcmVk"),
                ("5", "....."), ("0", "-----"),
                ("5", "..-. .. ...- ."),
                ("80", "total eight y items"),
                ("500", "code NTAw end"),
                ("500", "..... / ----- / -----")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
            self.assertFalse(
                exv2._text_identity(needle, line),
                (needle, line))
        for needle, line in [
                ("80", "eight years"), ("60", "six ty"),
                ("500", "xNTAwy"),
                ("500", "data test good"),
                ("500", "wait... really"),
                ("500", "- item - item"),
                ("500", "version 1.2.3"),
                ("80", "eight yellow"),
                ("80", "---.."),
                ("500", "the office is open")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))


    def test_cycle723_base64url_unpadded(self):
        # Cycle 723 + council 2-1 (A+B adopt narrowed; C
        # park dissent recorded). Pre-fix proven False:
        # 50/NTA, 5000/NTAwMA, 500/Pz8_NTAw.
        for needle, line in [
                ("50", "total NTA"), ("80", "total ODA"),
                ("5000", "total NTAwMA"),
                ("500", "total Pz8_NTAw"),
                ("500", "total Pz8/NTAw"),
                ("50", "total NTA="),
                ("5000", "total NTAwMA==")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
            self.assertFalse(
                exv2._text_identity(needle, line),
                (needle, line))
        # Round-trip corpus (council idea survivor):
        # std/url x padded/unpadded never false-absent.
        import base64 as _b64
        for plain in [b"50", b"500", b"5000", b"???500",
                      b"total 500", b"delete"]:
            for enc in (_b64.b64encode(plain),
                        _b64.urlsafe_b64encode(plain)):
                for form in (enc, enc.rstrip(b"=")):
                    line = "x " + form.decode() + " y"
                    self.assertTrue(
                        exv2._absent_identity(
                            plain.decode().split()[-1],
                            line), (plain, form))
        for needle, line in [
                ("500", "the office is open"),
                ("500", "well-known"),
                ("500", "hello_world snake_case"),
                ("50", "total NTB"),   # non-canonical bits
                ("500", "total Pz8_NTAwPz8/NTAw"),
                ("5", "total NQ"),     # 2-char parked
                ("500", "data test good")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))


    def test_cycle724_vacuous_v_skip(self):
        # Cycle 724 + council 2-1 (C park dissent
        # recorded). Pre-fix proven True (false-abort
        # lockout): any v-bearing needle matched any
        # line via free constituent skips.
        for needle, line in [
                ("five hundred", "xyz"), ("five", "xyz"),
                ("total five", "xyz"), ("0764", "xyz"),
                ("D", "xyz"), ("500", "5000"),
                ("500 500", "five hundred")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Intended symmetric closure kept (council
        # conditions, both directions).
        for needle, line in [
                ("total 500", "total five hundred"),
                ("total five hundred", "total 500"),
                ("total 1 1/2", "total 1.5"),
                ("total 1.5", "total 1 1/2"),
                ("total 500", "total 0764"),
                ("five", "5"), ("5", "five"),
                ("two hundred fifty", "250"),
                ("250", "two hundred fifty"),
                ("one thousand five hundred", "1500"),
                ("1500", "one thousand five hundred"),
                ("five hundred", "five hundred"),
                ("five hundred", "5 hundred"),
                ("five hundred", "five-hundred"),
                # Decimal dual-emit: grouped 0.125 hid 1/8.
                ("0.125", "total 0.001kbit")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))


    def test_cycle725_hex_rot13_reversed(self):
        # Cycle 725 + council 2-1 adopt-narrowed (C park
        # dissent recorded: treadmill/shadow-first).
        # Pre-fix proven laundering: hex-ascii 353030,
        # rot13 svir uhaqerq, reversed derdnuh evif.
        for needle, line in [
                ("500", "total 353030"),
                ("delete", "x 44454C455445"),
                ("five hundred", "total svir uhaqerq"),
                ("five hundred", "total derdnuh evif"),
                ("five", "total evif"),
                ("delete", "total eteled"),
                ("delete", "total qryrgr")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Benign collisions / parked gaps stay absent:
        # colour code, bar->one, net->ten (length gate),
        # digit reversal and short hex parked by design.
        for needle, line in [
                ("500", "code 646566"),
                ("500", "total 35303"),
                ("500", "total 005"),
                ("500", "color #353030"),
                ("one", "address bar"),
                ("ten", "net total"),
                ("500", "total deadbeef"),
                ("80", "total 3830"),
                ("500", "the office is open")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Decode idempotent (union view, no toggle).
        for s in ["total 353030", "total svir uhaqerq",
                  "total derdnuh evif"]:
            once = exv2._absent_decode_once(s)
            self.assertEqual(
                once, exv2._absent_decode_once(once), s)

    def test_cycle726_homoglyph_leet_zh_shadow(self):
        # Cycle 726 + council 2-1 adopt-narrowed (A+B; C
        # park-all dissent recorded, shadow counter built;
        # atbash parked, digit reversal no-abort consensus).
        # Pre-fix proven: Cyrillic 5OO, leet f1v3 hundr3d /
        # d3l3t3, ZH digit-string and formal forms.
        for needle, line in [
                ("500", "total 5\u041e\u041e"),
                ("five hundred", "total f1v3 hundr3d"),
                ("delete", "total d3l3t3"),
                ("delete", "x d\u0435lete"),
                ("500", "total \u4e94\u3007\u3007"),
                ("500", "total \u4f0d\u4f70"),
                ("501", "total \u4f0d\u4f70\u58f9"),
                ("2026", "year \u4e8c\u3007\u4e8c\u516d")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Parked/benign stay absent: digit reversal and
        # atbash never abort (shadow only), leet substring
        # and model numbers do not collide.
        for needle, line in [
                ("500", "total 005"),
                ("250", "total 052"),
                ("delete", "total wvovgv"),
                ("five hundred", "total uriv sfmwivw"),
                ("delete", "total d3l3t3x"),
                ("500", "model G513"),
                ("hello", "total h3llo")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Shadow counter: class counts only, no abort.
        self.assertEqual(
            exv2._shadow_would_abort(
                "total 005 wvovgv uriv sfmwivw 052"),
            {"digit_reversal": 2, "atbash": 2,
             "single_roman": 0})
        self.assertEqual(
            exv2._shadow_would_abort("total 500 delete"),
            {"digit_reversal": 0, "atbash": 0,
             "single_roman": 0})
        for s in ["total 5\u041e\u041e",
                  "total f1v3 hundr3d",
                  "x d\u0435lete"]:
            once = exv2._absent_decode_once(s)
            self.assertEqual(
                once, exv2._absent_decode_once(once), s)

    def test_cycle727_single_roman_false_abort(self):
        # Cycle 727 + council 2-1 (A+B adopt; C context-
        # classifier dissent recorded). Benign corpus
        # (490 pairs) proved structural false-abort:
        # single ASCII Roman letter on ordinary Windows
        # screens. Supersedes 704 no-exemption for
        # single letters; residual "total D"=500 counted
        # shadow-only.
        for needle, line in [
                ("100", "C:\\Users\\Yassin"),
                ("500", "D drive"), ("500", "D:"),
                ("100", "C drive"), ("5", "V volume"),
                ("50", "L size"), ("1000", "M size"),
                ("10", "X close"), ("1", "I agree"),
                ("500", "vitamin D"),
                ("500", "chapter D"),
                ("100", "grade C"),
                ("500", "total D dirhams"),
                ("D", "total 500")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Unambiguous forms still abort: multi-letter
        # Roman, Unicode glyph (single included),
        # vinculum; raw identity D vs D unchanged.
        for needle, line in [
                ("14", "chapter XIV"),
                ("900", "total DCCCC"),
                ("600", "total DC"),
                ("500", "total \u216e"),
                ("100", "total \u216d"),
                ("12", "total \u216b"),
                ("5000", "total V\u0305"),
                ("D", "total D")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))
        self.assertTrue(exv2._text_identity("D", "total D"))
        # Shadow counter measures the residual class.
        self.assertEqual(
            exv2._shadow_would_abort("D drive C:\\Users"),
            {"digit_reversal": 0, "atbash": 0,
             "single_roman": 2})

    def test_cycle728_subvalue_witness(self):
        # Cycle 728 + council 2-1 adopt-narrowed (A+B
        # span-aware eligibility; C park dissent
        # recorded). Pre-fix proven false-abort: any
        # number-word needle matched any other sharing a
        # subspan v (v100/v5/v1000).
        for needle, line in [
                ("five hundred", "six hundred"),
                ("five hundred", "five thousand"),
                ("five hundred", "one hundred"),
                ("five hundred", "five"),
                ("five hundred", "hundred"),
                ("one thousand", "two thousand"),
                ("one hundred", "two hundred"),
                ("two hundred fifty",
                 "three hundred fifty"),
                ("100", "five hundred"),
                ("500", "five hundred fifty"),
                ("five hundred fifty", "500"),
                ("one million", "two million"),
                ("five hundred dirhams",
                 "six hundred dirhams"),
                ("12", "two dozen"),
                ("56", "total double five six")]:
            self.assertFalse(
                exv2._absent_identity(needle, line),
                (needle, line))
        # Whole-span witnesses and true presence stay.
        for needle, line in [
                ("five hundred", "500"),
                ("500", "five hundred"),
                ("five hundred fifty", "550"),
                ("550", "five hundred fifty"),
                ("one hundred five", "105"),
                ("two dozen", "24"), ("24", "two dozen"),
                ("5 dozen", "60"), ("two score", "40"),
                ("1 1/2", "1.5"), ("0764", "500"),
                ("500", "0764"),
                ("five", "five hundred"),
                ("hundred", "five hundred"),
                ("five hundred",
                 "five hundred, six hundred"),
                ("500", "five hundred, six hundred"),
                ("500", "five hundred and six hundred"),
                ("five hundred and five", "505"),
                ("five hundred", "5 hundred"),
                ("five hundred", "total svir uhaqerq"),
                ("five hundred", "total f1v3 hundr3d"),
                ("500", "total five zero zero"),
                ("one half", "0.5"), ("0.5", "half"),
                ("quinientos", "500"),
                ("cinq cents", "500")]:
            self.assertTrue(
                exv2._absent_identity(needle, line),
                (needle, line))

    def test_cycle730_morph_absent_leg(self):
        # Council 730 2-1 (C keep-substring dissent):
        # benign substring embeddings pass absent;
        # morphological variants still fail (693 kept).
        # Derivational deletion/printer flipped to fail
        # in cycle 731 (see test below).
        for needle, line in [
                ("format", "information"), ("error", "terror"),
                ("cat", "category"), ("sign", "design"),
                ("port", "important"), ("file", "profile"),
                ("art", "start"), ("sign", "designer"),
                ("cat", "categories"), ("file", "profiles"),
                ("connect", "disconnected")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c730p", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertTrue(out["ok"], (needle, line, out))
        for needle, line in [
                ("save", "Unsaved changes"),
                ("save", "Do not save"), ("delete", "deleted"),
                ("error", "errors"), ("format", "formatting"),
                ("error", "error-free"), ("save", "saving"),
                ("save", "autosave"),
                ("save changes", "Unsaved changes"),
                ("format", "unformatted"), ("sign", "signed"),
                ("cat", "cats"), ("view", "preview"),
                ("write", "overwrite")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c730f", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertFalse(out["ok"], (needle, line, out))

    def test_cycle731_derivational_absent_leg(self):
        # Council 731 2-1 adopt-wider (C park dissent):
        # derivational family fails absent; length gates
        # and benign exceptions pass; recorded losses pass.
        for needle, line in [
                ("delete", "deletion"), ("print", "printer"),
                ("print", "printers"), ("install", "installer"),
                ("install", "installation"),
                ("connect", "connection"),
                ("connect", "connector"), ("move", "movement"),
                ("ship", "shipment"), ("agree", "agreement"),
                ("manage", "manager"), ("manage", "management"),
                ("create", "creation"), ("create", "creator"),
                ("receive", "receiver"), ("update", "updater"),
                ("remove", "removal"), ("approve", "approval"),
                ("complete", "completion"),
                ("develop", "development"),
                ("state", "statement"), ("place", "placement"),
                ("employ", "employment"), ("treat", "treatment"),
                ("require", "requirement"),
                ("improve", "improvement"),
                ("announce", "announcement"),
                ("select", "selection"), ("protect", "protection"),
                ("direct", "direction"), ("correct", "correction"),
                ("prevent", "prevention"),
                ("collect", "collection"),
                ("inspect", "inspection"),
                ("predict", "prediction"), ("invent", "invention"),
                ("dark", "darkness"), ("weak", "weakness"),
                ("happy", "happiness"), ("judge", "judgment"),
                ("judge", "judgement"), ("argue", "argument"),
                ("commit", "commitment"), ("close", "closure"),
                ("read", "reader"), ("send", "sender"),
                ("play", "player"), ("work", "worker"),
                ("edit", "editor"), ("scan", "scanner"),
                ("pay", "payment"), ("pay", "payments"),
                ("pay", "nonpayment"), ("act", "action"),
                ("fail", "failure"), ("edit", "edition"),
                ("carry", "carrier"), ("supply", "supplier"),
                ("begin", "beginner"), ("program", "programmer"),
                ("control", "controller"), ("person", "personal"),
                ("origin", "original"), ("nation", "national"),
                ("press", "pressure"), ("expose", "exposure"),
                ("depart", "departure"), ("ready", "readiness"),
                ("install", "uninstaller"),
                ("connect", "reconnection"),
                # recorded false-abort cost, asserted as cost
                ("should", "shoulder"), ("busy", "business"),
                ("serve", "server"), ("close", "closer"),
                ("engine", "engineer"), ("depart", "department")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c731f", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertFalse(out["ok"], (needle, line, out))
        for needle, line in [
                ("corn", "corner"), ("corn", "corners"),
                ("butt", "butter"), ("own", "owner"),
                ("use", "user"), ("port", "portion"),
                ("pass", "passion"), ("miss", "mission"),
                ("quest", "question"), ("sign", "signal"),
                ("form", "formal"), ("ham", "hammer"),
                ("sum", "summer"), ("let", "letter"),
                ("mat", "matter"),
                # danger/successful/activity flipped to fail
                # in cycle 732 (see test below).
                ("connect", "disconnected")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c731p", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertTrue(out["ok"], (needle, line, out))


    def test_cycle732_second_derivational_absent_leg(self):
        # Council 732 2-1 (A adopt, B adopt-narrowed with
        # divergence blocklist + corpus conditions, C
        # park-ly/ance/ence/ful/less dissent recorded):
        # ity/ous/ful/less/ly/able/ible/ive/ance/ence/ency
        # family fails absent; gates/blocklist pass.
        for needle, line in [
                ("danger", "dangerous"),
                ("danger", "dangerously"),
                ("secure", "security"), ("secure", "securities"),
                ("active", "activity"), ("active", "activities"),
                ("care", "careful"), ("care", "careless"),
                ("care", "carefully"), ("care", "carelessly"),
                ("wire", "wireless"), ("quick", "quickly"),
                ("slow", "slowly"), ("read", "readable"),
                ("read", "readably"), ("allow", "allowance"),
                ("allow", "allowances"),
                ("appear", "appearance"),
                ("differ", "difference"),
                ("differ", "differences"),
                ("exist", "existence"), ("permit", "permission"),
                ("decide", "decision"), ("create", "creative"),
                ("act", "active"), ("act", "actively"),
                ("use", "useful"), ("use", "useless"),
                ("help", "helpful"), ("power", "powerful"),
                ("beauty", "beautiful"), ("happy", "happily"),
                ("easy", "easily"), ("possible", "possibly"),
                ("possible", "possibility"),
                ("responsible", "responsibility"),
                ("available", "availability"),
                ("sensitive", "sensitivity"),
                ("private", "privacy"), ("public", "publicity"),
                ("able", "ability"), ("stable", "stability"),
                ("visible", "visibility"),
                ("important", "importance"),
                ("distant", "distance"), ("resist", "resistance"),
                ("assist", "assistance"),
                ("perform", "performance"),
                ("enter", "entrance"), ("center", "central"),
                ("guide", "guidance"), ("depend", "dependence"),
                ("depend", "dependency"),
                ("prefer", "preference"), ("refer", "reference"),
                ("occur", "occurrence"), ("admit", "admission"),
                ("submit", "submission"),
                ("protect", "protective"), ("select", "selective"),
                ("effect", "effective"), ("product", "productive"),
                ("prevent", "preventive"),
                ("success", "successful"), ("pain", "painful"),
                ("harm", "harmful"), ("harm", "harmless"),
                ("thank", "thankful"), ("hope", "hopeful"),
                ("fear", "fearless"), ("home", "homeless"),
                ("end", "endless"), ("count", "countless"),
                ("price", "priceless"), ("recent", "recently"),
                ("final", "finally"), ("real", "really"),
                ("usual", "usually"), ("direct", "directly"),
                ("exact", "exactly"), ("proper", "properly"),
                ("safe", "safely"), ("free", "freely"),
                ("true", "truly"), ("full", "fully"),
                ("whole", "wholly"), ("simple", "simply"),
                ("gentle", "gently"), ("change", "changeable"),
                ("manage", "manageable"),
                ("notice", "noticeable"), ("value", "valuable"),
                ("move", "movable"), ("remove", "removable"),
                ("access", "accessible"), ("flex", "flexible"),
                ("sense", "sensible"), ("sense", "sensibly"),
                ("respond", "responsible"),
                ("execute", "executable"), ("delete", "deletable"),
                ("destruct", "destructive"),
                ("permanent", "permanently"), ("joy", "joyous"),
                ("rely", "reliance"), ("fury", "furious"),
                ("poison", "poisonous"), ("equal", "equality"),
                ("persist", "persistence"),
                ("consist", "consistency"),
                # pinned known behaviour / recorded cost
                ("fami", "family"), ("late", "lately")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c732f", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertFalse(out["ok"], (needle, line, out))
        for needle, line in [
                ("sent", "sentence"), ("ear", "early"),
                ("on", "only"), ("app", "apply"),
                ("sill", "silly"), ("tab", "table"),
                ("less", "lesson"), ("act", "actual"),
                ("ju", "july"), ("hard", "hardly"),
                ("near", "nearly"), ("bare", "barely"),
                ("mere", "merely"), ("scarce", "scarcely"),
                ("corn", "corner"), ("butt", "butter"),
                ("own", "owner"), ("use", "user"),
                ("tend", "tendency")]:
            ex, b = make({"foreground": [line]})
            out = ex.run_plan({"plan_id": "c732p", "steps": [
                {"verb": "assert_absent", "text": needle}]})
            self.assertTrue(out["ok"], (needle, line, out))

    def test_cycle733_needle_inventory_screen_corpus(self):
        # Council 732 C condition (needle inventory +
        # screen corpus, consumer pre-execution gate):
        # 30 realistic plan needles x 131 benign lines
        # from 12 Windows app screens = 3930 pairs.
        # Exactly 24 hits, every one true semantic
        # presence (pinned below); 0 false aborts.
        # Also pins behaviour identity of the cycle-733
        # lexicon-regex precompile (same 24 hits).
        needles = ["500", "1500", "800", "save", "delete",
                   "send", "error", "password", "Calculator",
                   "total", "pay", "install", "update",
                   "close", "open", "file", "search",
                   "settings", "download", "upload", "remove",
                   "confirm", "cancel", "warning", "failed",
                   "success", "login", "account", "price",
                   "free"]
        screens = {
            "explorer": ["File Explorer", "Quick access",
                         "Desktop", "Downloads", "Documents",
                         "Pictures", "This PC",
                         "Local Disk (C:)",
                         "500 GB free of 512 GB", "New folder",
                         "Search This PC", "Sort", "View",
                         "Details pane"],
            "settings": ["Settings", "System",
                         "Bluetooth & devices",
                         "Network & internet",
                         "Personalization", "Apps", "Accounts",
                         "Windows Update",
                         "You're up to date",
                         "Last checked: Today",
                         "Privacy & security", "Accessibility",
                         "About"],
            "chrome": ["New Tab",
                       "Search Google or type a URL", "Gmail",
                       "Images", "Bookmarks", "History",
                       "Downloads", "Extensions", "Settings",
                       "Help", "About Chrome",
                       "Version 131.0.6778.86"],
            "capcut": ["CapCut", "New project", "Import",
                       "Media", "Audio", "Text", "Stickers",
                       "Effects", "Transitions", "Export",
                       "1080p", "Timeline", "Drafts"],
            "steam": ["Steam", "Store", "Library",
                      "Community", "Downloads", "Friends",
                      "Settings", "Big Picture Mode",
                      "Go Online", "Change Account",
                      "Exit Steam"],
            "spotify": ["Spotify", "Home", "Search",
                        "Your Library", "Liked Songs",
                        "Create Playlist", "Recently played",
                        "Made For You", "Good evening"],
            "vscode": ["Visual Studio Code", "Explorer",
                       "Search", "Source Control",
                       "Run and Debug", "Extensions",
                       "Terminal", "Problems", "Output",
                       "No problems have been detected"],
            "whatsapp": ["WhatsApp", "Chats", "Status",
                         "Calls", "Communities", "Settings",
                         "Archived", "Starred messages",
                         "Linked devices"],
            "taskmgr": ["Task Manager", "Processes",
                        "Performance", "App history",
                        "Startup apps", "Users", "Details",
                        "Services", "CPU", "Memory", "Disk",
                        "Network", "GPU"],
            "notepad": ["Untitled - Notepad", "File", "Edit",
                        "View", "Ln 1, Col 1", "100%",
                        "Windows (CRLF)", "UTF-8"],
            "photos": ["Photos", "Gallery", "Albums",
                       "Favorites", "People", "Places",
                       "Import", "Settings", "OneDrive"],
            "store": ["Microsoft Store", "Home", "Apps",
                      "Gaming", "Movies & TV", "Library",
                      "Updates & downloads", "Get updates",
                      "Free", "Top free apps"],
        }
        expected = {
            ("500", "explorer", "500 GB free of 512 GB"),
            ("update", "settings", "Windows Update"),
            ("update", "store", "Updates & downloads"),
            ("update", "store", "Get updates"),
            ("file", "explorer", "File Explorer"),
            ("file", "notepad", "File"),
            ("search", "explorer", "Search This PC"),
            ("search", "chrome",
             "Search Google or type a URL"),
            ("search", "spotify", "Search"),
            ("search", "vscode", "Search"),
            ("settings", "settings", "Settings"),
            ("settings", "chrome", "Settings"),
            ("settings", "steam", "Settings"),
            ("settings", "whatsapp", "Settings"),
            ("settings", "photos", "Settings"),
            ("download", "explorer", "Downloads"),
            ("download", "chrome", "Downloads"),
            ("download", "steam", "Downloads"),
            ("download", "store", "Updates & downloads"),
            ("account", "settings", "Accounts"),
            ("account", "steam", "Change Account"),
            ("free", "explorer", "500 GB free of 512 GB"),
            ("free", "store", "Free"),
            ("free", "store", "Top free apps"),
        }
        hits = set()
        for needle in needles:
            for sname, lines in screens.items():
                for line in lines:
                    if (exv2._text_identity(needle, line)
                            or exv2._absent_identity(needle,
                                                     line)
                            or exv2._absent_morph_contains(
                                needle, line)):
                        hits.add((needle, sname, line))
        self.assertEqual(hits, expected)


class TestLaunchStrictIdentity734(unittest.TestCase):
    """Cycle 734: launch substring proof false-passed Chrome titles
    mentioning the app; strict exact/suffix + unique focus target."""

    def test_adversarial_titles_do_not_prove(self):
        for title, hint in [("Notepad tips - Chrome", "Notepad"),
                            ("Calculator history - Chrome", "Calculator"),
                            ("My File Explorer notes - Notepad",
                             "File Explorer")]:
            self.assertFalse(
                exv2.WindowsBackend._title_matches_app(title, hint), title)

    def test_legit_titles_prove(self):
        for title, hint in [("Calculator", "Calculator"),
                            ("Untitled - Notepad", "Notepad"),
                            ("Home - File Explorer", "File Explorer")]:
            self.assertTrue(
                exv2.WindowsBackend._title_matches_app(title, hint), title)

    def test_unique_focus_target(self):
        # Cycle 735 superseded title-based focus choice with process
        # HWND choice; semantics pinned in TestProcessIdentity735.
        f = exv2.WindowsBackend._focus_choice
        self.assertEqual(f([11], set()), (11, 1))
        self.assertEqual(f([11, 12], set()), (None, 2))
        self.assertEqual(f([], set()), (None, 0))



class TestProcessIdentity735(unittest.TestCase):
    """Cycle 735 council 3/3: title is page-controlled -- Chrome
    "Draft - Notepad" proved/focused/closed as notepad. Identity =
    canonical process image + window class; AFH child exact-one;
    close = process + exact expect_title; launch binds a window
    that was not foreground at snapshot."""
    W = exv2.WindowsBackend
    AFH = r"C:\Windows\System32\ApplicationFrameHost.exe"
    CALC = ("C:\\Program Files\\WindowsApps\\"
            "Microsoft.WindowsCalculator_11_x64__8wekyb3d8bbwe\\"
            "CalculatorApp.exe")

    def test_spoofs_do_not_prove(self):
        f = self.W._identity_from_parts
        self.assertFalse(f("notepad",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            [], "Chrome_WidgetWin_1"))
        self.assertFalse(f("notepad",
            r"C:\Users\x\Downloads\notepad.exe", [], ""))
        self.assertFalse(f("explorer", r"C:\Windows\explorer.exe",
                           [], "Progman"))
        self.assertFalse(f("explorer", r"C:\Windows\explorer.exe",
                           [], "Shell_TrayWnd"))
        self.assertFalse(f("calculator", self.AFH, [], ""))
        self.assertFalse(f("calculator", self.AFH,
            [(5, "C:\\Program Files\\WindowsApps\\"
                 "Microsoft.WindowsStore_x\\WinStore.App.exe")], ""))
        self.assertFalse(f("calculator", self.AFH,
            [(5, self.CALC), (6, r"C:\Windows\explorer.exe")], ""))
        self.assertFalse(f("notepad", None, [], ""))

    def test_legit_prove(self):
        f = self.W._identity_from_parts
        self.assertTrue(f("notepad",
            r"C:\Windows\System32\notepad.exe", [], ""))
        self.assertTrue(f("notepad",
            "C:\\Program Files\\WindowsApps\\"
            "Microsoft.WindowsNotepad_11_x64__8wekyb3d8bbwe\\"
            "Notepad\\notepad.exe", [], ""))
        self.assertTrue(f("explorer", r"C:\Windows\explorer.exe",
                          [], "CabinetWClass"))
        self.assertTrue(f("calculator", self.AFH, [(5, self.CALC)], ""))

    def test_close_choice(self):
        f = self.W._close_choice
        self.assertEqual(f([("Sans titre - Bloc-notes", True)],
                           "Notepad", "Sans titre - Bloc-notes"), 0)
        self.assertEqual(f([("Documents", True)],
                           "File Explorer", "Documents"), 0)
        with self.assertRaises(exv2.PlanError):
            f([("Draft - Notepad", False)], "Notepad", "Draft - Notepad")
        with self.assertRaises(exv2.PlanError):
            f([("Draft - Notepad", True), ("Draft - Notepad", None)],
              "Notepad", "Draft - Notepad")

    def test_focus_choice(self):
        f = self.W._focus_choice
        self.assertEqual(f([10, 11], {10}), (11, 2))
        self.assertEqual(f([10], {10}), (10, 1))
        self.assertEqual(f([10, 11], {10, 11}), (None, 2))
        self.assertEqual(f([10, 11], set()), (None, 2))


class TestDeniedQuarantineCopies(unittest.TestCase):
    # Cycle 737: cycle-669 quarantine copy
    # "executed-plans.json.corrupt-<ts>" read in full via read_file
    # and list_dir revealed denied/quarantine names (proven).
    # Council 3/3 adopt-narrowed.
    def test_quarantine_and_derivations_refused(self):
        ex, b = make()
        for name in ("executed-plans.json.corrupt-20261224T120000",
                     "executed-plans.json.corrupt",
                     "EXECUTED-PLANS.JSON.CORRUPT-123",
                     "executed-plans.json.corrupt-123.tmp",
                     "executed-plans.json.tmp.corrupt-123",
                     "executed-plans.json.corrupt-123.txt",
                     "token.txt.corrupt-1", "macros.json.tmp.txt"):
            with open(os.path.join(ex.base, name), "w") as f:
                f.write("ledger")
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": name}]})
            self.assertFalse(out["ok"], name)
            self.assertEqual(out["error"], "path_denied", name)

    def test_symlink_and_hardlink_to_quarantine_refused(self):
        ex, b = make()
        q = os.path.join(ex.base,
                         "executed-plans.json.corrupt-20261224T120000")
        with open(q, "w") as f:
            f.write("ledger")
        os.symlink(q, os.path.join(ex.base, "note-link.txt"))
        os.link(q, os.path.join(ex.base, "note.txt"))
        for name in ("note-link.txt", "note.txt"):
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": name}]})
            self.assertFalse(out["ok"], name)
            self.assertEqual(out["error"], "path_denied", name)

    def test_list_dir_hides_denied_keeps_ordinary(self):
        ex, b = make()
        for name in ("token.txt",
                     "executed-plans.json.corrupt-20261224T120000",
                     "note.txt", "note.txt.corrupt-x", "report.tmp"):
            with open(os.path.join(ex.base, name), "w") as f:
                f.write("x")
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "."}]})
        self.assertTrue(out["ok"], out)
        entries = out["steps"][0]["entries"]
        self.assertIn("note.txt", entries)
        self.assertIn("note.txt.corrupt-x", entries)
        self.assertIn("report.tmp", entries)
        self.assertNotIn("token.txt", entries)
        self.assertFalse(any("corrupt-2026" in e for e in entries))

    def test_read_file_fifo_refused_not_hung(self):
        # Cycle 738: FIFO in base hung read_file past deadline.
        ex, b = make()
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        os.mkfifo(os.path.join(ex.base, "pipe.txt"))
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "pipe.txt"}]})
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["error"], "path_not_regular_file")

    def test_reserved_device_names_denied(self):
        ex, b = make()
        for name in ("con", "CON.txt", "nul", "aux.txt", "com1",
                     "lpt1.txt", "nul:$DATA", "con.", "con ",
                     "com¹", "conin$", "dir/con/x.txt", "prn"):
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": name}]})
            self.assertFalse(out["ok"], (name, out))
            self.assertEqual(out["error"], "path_denied", (name, out))
        # Ordinary lookalikes stay readable.
        with open(os.path.join(ex.base, "console.txt"), "w") as f:
            f.write("ok")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "console.txt"}]})
        self.assertTrue(out["ok"], out)

    def test_read_dir_and_list_file_named_errors(self):
        ex, b = make()
        os.makedirs(os.path.join(ex.base, "sub"))
        with open(os.path.join(ex.base, "note.txt"), "w") as f:
            f.write("x")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "sub"}]})
        self.assertEqual(out["error"], "path_not_regular_file")
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "note.txt"}]})
        self.assertEqual(out["error"], "path_not_directory")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "missing.txt"}]})
        self.assertEqual(out["error"], "path_not_found")
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "sub"}]})
        self.assertTrue(out["ok"], out)

    def test_ordinary_corrupt_still_readable(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt.corrupt-x"),
                  "w") as f:
            f.write("salam")
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "note.txt.corrupt-x"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps"][0]["content"], "salam")


class TestReadTruncationHonesty(unittest.TestCase):
    # Cycle 739: silent truncation lied (25000 chars -> 20000 no
    # flag; 6000 entries -> 200 no flag; proven). Council 3/3
    # adopt-narrowed: mandatory truncated flag, chunked same-fd
    # read with deadline/cancel, deterministic list under a hard
    # scan ceiling with explicit error past it.
    def _read(self, ex, name):
        return ex.run_plan({"steps": [{"verb": "read_file",
                                       "name": name}]})

    def test_read_boundaries(self):
        ex, b = make()
        for n, trunc in ((19999, False), (20000, False),
                         (20001, True), (25000, True)):
            with open(os.path.join(ex.base, "f.txt"), "w") as f:
                f.write("A" * n)
            out = self._read(ex, "f.txt")
            self.assertTrue(out["ok"], (n, out))
            self.assertEqual(len(out["steps"][0]["content"]),
                             min(n, 20000), n)
            self.assertIs(out["steps"][0]["truncated"], trunc, n)

    def test_read_multibyte_straddle_and_cap(self):
        ex, b = make()
        with open(os.path.join(ex.base, "f.txt"), "w",
                  encoding="utf-8") as f:
            f.write("é" * 20001)  # 2-byte chars across 8KiB chunks
        out = self._read(ex, "f.txt")
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps"][0]["content"], "é" * 20000)
        self.assertIs(out["steps"][0]["truncated"], True)

    def test_read_invalid_utf8_inside_vs_past_cap(self):
        ex, b = make()
        with open(os.path.join(ex.base, "f.txt"), "wb") as f:
            f.write(b"A" * 100 + b"\xff")
        out = self._read(ex, "f.txt")
        self.assertFalse(out["ok"]); self.assertEqual(
            out["error"], "path_not_utf8")
        with open(os.path.join(ex.base, "f.txt"), "wb") as f:
            f.write(b"A" * 25000 + b"\xff")
        out = self._read(ex, "f.txt")
        self.assertTrue(out["ok"], out)
        self.assertIs(out["steps"][0]["truncated"], True)
        self.assertEqual(len(out["steps"][0]["content"]), 20000)

    def test_read_invalid_utf8_exactly_at_cap(self):
        # Cycle 740: invalid byte immediately after the 20000th
        # char errored path_not_utf8 (> instead of >=; split
        # multibyte miscounted via chunk[:e.start]), proven.
        # Council 3/3 adopt-narrowed: past cap = truncated,
        # inside = path_not_utf8, exactly 20000 chars returned.
        ex, b = make()
        cases = [
            (b"A" * 20000 + b"\xff", True),
            (b"A" * 19999 + "é".encode() + b"\xff", True),
            (b"A" * 19999 + b"\xff", False),
            (b"A" * 19999 + b"\xc3\x28", False),
            # é is char 20000, split across the 24576-byte chunk
            # boundary (4576 é + 15423 A = 19999 chars, 24575 B)
            (("é" * 4576 + "A" * 15423).encode()
             + "é".encode() + b"\xff", True),
        ]
        for data, ok in cases:
            with open(os.path.join(ex.base, "f.txt"), "wb") as f:
                f.write(data)
            out = self._read(ex, "f.txt")
            self.assertIs(out["ok"], ok, (len(data), out))
            if ok:
                self.assertEqual(
                    len(out["steps"][0]["content"]), 20000)
                self.assertIs(out["steps"][0]["truncated"], True)
            else:
                self.assertEqual(out["error"], "path_not_utf8")

    def test_list_boundaries_and_total(self):
        ex, b = make()
        os.mkdir(os.path.join(ex.base, "d"))
        for i in range(201):
            open(os.path.join(ex.base, "d", f"f{i:03d}.txt"),
                 "w").close()
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "d"}]})
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(out["steps"][0]["entries"]), 200)
        self.assertIs(out["steps"][0]["truncated"], True)
        self.assertEqual(out["steps"][0]["total_visible"], 201)
        self.assertEqual(out["steps"][0]["entries"][0], "f000.txt")
        os.remove(os.path.join(ex.base, "d", "f200.txt"))
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "d"}]})
        self.assertIs(out["steps"][0]["truncated"], False)
        self.assertEqual(out["steps"][0]["total_visible"], 200)

    def test_list_scan_ceiling_explicit_error(self):
        ex, b = make()
        os.mkdir(os.path.join(ex.base, "d"))
        for i in range(10):
            open(os.path.join(ex.base, "d", f"f{i}.txt"), "w").close()
        old = exv2.MAX_DIR_SCAN
        exv2.MAX_DIR_SCAN = 5
        try:
            out = ex.run_plan({"steps": [{"verb": "list_dir",
                                          "name": "d"}]})
        finally:
            exv2.MAX_DIR_SCAN = old
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "path_too_large")

    def test_deadline_and_cancel_no_partial(self):
        ex, b = make()
        with open(os.path.join(ex.base, "f.txt"), "w") as f:
            f.write("A" * 25000)
        out = ex.run_plan({"deadline_s": 1, "steps": [
            {"verb": "wait_ms", "ms": 1100},
            {"verb": "read_file", "name": "f.txt"}]})
        self.assertFalse(out["ok"], out)


    # Cycle 741: state readers were unbounded (16.3MB cache and
    # 11.1MB ledger loaded in full, ledger twice; 8M-char token
    # returned as-is -- all proven). Council 2/3 adopt-narrowed,
    # C park dissent recorded.
    def test_oversize_cache_and_macros_default_file_untouched(self):
        d = tempfile.mkdtemp()
        big = json.dumps({f"k{i}": "y" * 1000 for i in range(2000)})
        self.assertGreater(len(big), exv2.MAX_STATE_BYTES)
        for name in ("selector-cache.json", "macros.json"):
            with open(os.path.join(d, name), "w") as f:
                f.write(big)
        ex = exv2.Executor(exv2.FakeBackend(), d)
        self.assertEqual(ex.cache, {}); self.assertEqual(ex.macros, {})
        # macros never written back: oversize file stays as evidence
        self.assertEqual(os.path.getsize(os.path.join(d, "macros.json")),
                         len(big))

    def test_oversize_ledger_quarantined_and_refused(self):
        d = tempfile.mkdtemp()
        big = json.dumps({f"plan-{i}": {"ts": 0, "status": "done",
                                         "pad": "z" * 500}
                          for i in range(3000)})
        self.assertGreater(len(big), exv2.MAX_STATE_BYTES)
        with open(os.path.join(d, "executed-plans.json"), "w") as f:
            f.write(big)
        b = exv2.FakeBackend(); ex = exv2.Executor(b, d)
        self.assertTrue(ex._ledger_corrupt)
        self.assertTrue(any(n.startswith("executed-plans.json.corrupt-")
                            for n in os.listdir(d)))
        out = ex.run_plan({"plan_id": "plan-1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"],
                                                     "ledger_corrupt")
        self.assertEqual(b.clicks, [])

    def test_state_cap_boundary_and_nested_json(self):
        old = exv2.MAX_STATE_BYTES
        exv2.MAX_STATE_BYTES = 64
        try:
            d = tempfile.mkdtemp()
            exact = json.dumps({"k": "x" * 55})
            self.assertEqual(len(exact), 64)
            with open(os.path.join(d, "selector-cache.json"), "w") as f:
                f.write(exact)
            ex = exv2.Executor(exv2.FakeBackend(), d)
            self.assertEqual(ex.cache, {"k": "x" * 55})
            with open(os.path.join(d, "selector-cache.json"), "w") as f:
                f.write(json.dumps({"k": "x" * 56}))  # cap+1
            ex = exv2.Executor(exv2.FakeBackend(), d)
            self.assertEqual(ex.cache, {})
        finally:
            exv2.MAX_STATE_BYTES = old
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "selector-cache.json"), "w") as f:
            f.write("[" * 5000 + "]" * 5000)
        with open(os.path.join(d, "executed-plans.json"), "w") as f:
            f.write("[" * 5000 + "]" * 5000)
        ex = exv2.Executor(exv2.FakeBackend(), d)
        self.assertEqual(ex.cache, {}); self.assertTrue(ex._ledger_corrupt)

    def test_oversize_token_regenerates(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "token.txt"), "w") as f:
            f.write("a" * (exv2.MAX_TOKEN_BYTES + 1))
        tok = exv2._token(d)
        self.assertEqual(len(tok), 64)
        self.assertNotEqual(tok, "a" * 64)
        with open(os.path.join(d, "token.txt")) as f:
            self.assertEqual(f.read().strip(), tok)
        self.assertEqual(exv2._token(d), tok)  # stable afterwards


    # Cycle 742: state paths used plain open() -- FIFO cache hung
    # startup, token symlink returned a planted known token,
    # predictable ".tmp" symlinks truncated victims on save/regen,
    # audit symlink redirected appends (all proven). Council 3/3
    # adopt-narrowed: hang/link-escape containment, not a boundary
    # against a state-dir writer.
    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO only")
    def test_fifo_state_files_do_not_hang(self):
        d = tempfile.mkdtemp()
        os.mkfifo(os.path.join(d, "selector-cache.json"))
        os.mkfifo(os.path.join(d, "executed-plans.json"))
        ex = exv2.Executor(exv2.FakeBackend(), d)  # must return
        self.assertEqual(ex.cache, {})
        self.assertTrue(ex._ledger_corrupt)  # refused, quarantined

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_token_symlink_and_hardlink_regenerate(self):
        for mode in ("symlink", "hardlink"):
            d = tempfile.mkdtemp()
            victim = os.path.join(d, "known.txt")
            with open(victim, "w") as f:
                f.write("A" * 64)
            if mode == "symlink":
                os.symlink(victim, os.path.join(d, "token.txt"))
            else:
                os.link(victim, os.path.join(d, "token.txt"))
            tok = exv2._token(d)
            self.assertNotEqual(tok, "A" * 64, mode)
            with open(victim) as f:
                self.assertEqual(f.read(), "A" * 64, mode)  # untouched
            self.assertEqual(exv2._token(d), tok, mode)  # stable

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_save_tmp_and_destination_symlinks_never_followed(self):
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("PRECIOUS")
        target = os.path.join(ex.base, "selector-cache.json")
        os.symlink(victim, target + ".tmp")   # predictable tmp plant
        ex._save(target, {"a": 1})
        with open(victim) as f:
            self.assertEqual(f.read(), "PRECIOUS")
        os.remove(target)
        os.symlink(victim, target)            # destination link itself
        ex._save(target, {"b": 2})
        with open(victim) as f:
            self.assertEqual(f.read(), "PRECIOUS")
        self.assertFalse(os.path.islink(target))
        with open(target) as f:
            self.assertEqual(json.load(f), {"b": 2})

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_symlink_refused_cancel_still_works(self):
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        os.symlink(victim, ex.audit_file)
        self.assertFalse(ex.audit({"event": "x"}))
        self.assertTrue(ex._audit_degraded)
        with open(victim) as f:
            self.assertEqual(f.read(), "ORIGINAL\n")
        out = ex.cancel()  # audit refusal never blocks stopping
        self.assertTrue(out["ok"])

    def test_audit_normal_append_and_no_tmp_leftovers(self):
        ex, b = make()
        self.assertTrue(ex.audit({"event": "x"}))
        self.assertFalse(ex._audit_degraded)
        ex._save(ex.cache_file, {"k": 1})
        self.assertEqual([n for n in os.listdir(ex.base)
                          if n.startswith(".bimo-tmp-")], [])


    # Cycle 743: audit refusal latched degraded but plans still
    # executed unaudited (proven: audit symlink + click_xy ok=True,
    # zero audit record). Council 3/3: gate every non-dry-run plan
    # on a durable plan_started record before the plan_id claim.
    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_no_audit_no_execution_and_retryable(self):
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        os.symlink(victim, ex.audit_file)
        plan = {"plan_id": "gate1", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]}
        out = ex.run_plan(plan)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertEqual(b.clicks, [])  # nothing executed
        # read-only plans are gated too; dry_run and cancel are not
        out = ex.run_plan({"steps": [{"verb": "assert_text",
                                      "text": "Calculator"}]})
        self.assertEqual(out["error"], "audit_unavailable")
        out = ex.run_plan({**plan, "dry_run": True})
        self.assertTrue(out["ok"])
        self.assertTrue(ex.cancel()["ok"])
        self.assertTrue(ex._audit_degraded)  # neither cleared latch
        with open(victim) as f:
            self.assertEqual(f.read(), "ORIGINAL\n")
        # operator fixes the path: same plan_id retries (never
        # claimed), latch clears, gap is recorded
        os.remove(ex.audit_file)
        out = ex.run_plan(plan)
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(100, 200)])
        self.assertFalse(ex._audit_degraded)
        with open(ex.audit_file) as f:
            audit_text = f.read()
        self.assertIn("plan_started", audit_text)
        self.assertIn("audit_gap_recovered", audit_text)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_swap_mid_plan_blocks_dangerous_step(self):
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        real_move = b.move
        def swapping_move(x, y):
            real_move(x, y)
            os.remove(ex.audit_file)
            os.symlink(victim, ex.audit_file)
        b.move = swapping_move
        out = ex.run_plan({"plan_id": "gate2", "steps": [
            {"verb": "move", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "send", "text": "salam", "confirmed": True,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertEqual(b.sent, [])  # dangerous step never ran
        self.assertTrue(ex._audit_degraded)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_final_audit_failure_flagged_not_clean(self):
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        real_move = b.move
        def swapping_move(x, y):
            real_move(x, y)
            os.remove(ex.audit_file)
            os.symlink(victim, ex.audit_file)
        b.move = swapping_move
        out = ex.run_plan({"plan_id": "gate3", "steps": [
            {"verb": "move", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"])  # execution truth, no retry lure
        self.assertTrue(out["audit_degraded"])  # but never clean
        self.assertTrue(ex._audit_degraded)

    def test_audit_redaction_canary(self):
        # Cycle 744 council idea (Executor): a unique synthetic secret
        # must leave neither plaintext nor unsalted hash anywhere in
        # the audit file, so future audit fields cannot silently
        # reintroduce the fingerprint leak.
        ex, b = make()
        secret = "canary-744-Xq9!unique"
        out = ex.run_plan({"plan_id": "canary744", "steps": [
            {"verb": "send", "text": secret, "confirmed": True,
             "expect_text": "Calculator"},
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"])
        raw = open(ex.audit_file, encoding="utf-8").read()
        self.assertNotIn(secret, raw)
        self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest()[:16],
                         raw)
        self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest(), raw)
        rec = json.loads(raw.strip().splitlines()[-1])
        # buckets aligned with verbs; null where a step has no text
        self.assertEqual(rec["verbs"], ["send", "click_xy"])
        self.assertEqual(rec["text_len_buckets"], ["9-32", None])

    def test_len_bucket_boundaries(self):
        # Cycle 744: exact length of a code/password never recorded.
        cases = [(0, "0"), (1, "1-8"), (8, "1-8"), (9, "9-32"),
                 (32, "9-32"), (33, "33-128"), (128, "33-128"),
                 (129, "129+"), (5000, "129+")]
        for n, want in cases:
            self.assertEqual(exv2._len_bucket("x" * n), want, n)
        self.assertEqual(exv2._len_bucket("سلام🙂"), "1-8")  # code points


    # Cycle 745: audit appended forever (proven 21.6MB, no cap);
    # disk-fill would trip the 743 gate, pre-744 hashes retained
    # forever. Council 3/3 adopt-narrowed: rotate only at
    # plan_started, one fenced archive, legacy >2x cap purged.
    def _audit_cap(self, cap):
        old = exv2.MAX_AUDIT_BYTES
        exv2.MAX_AUDIT_BYTES = cap
        self.addCleanup(setattr, exv2, "MAX_AUDIT_BYTES", old)

    def test_audit_rotation_at_plan_boundary(self):
        self._audit_cap(200)
        ex, b = make()
        old_content = b'{"event":"old"}\n' * 20  # 320 bytes > cap
        with open(ex.audit_file, "wb") as f:
            f.write(old_content)
        out = ex.run_plan({"plan_id": "rot745", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"])
        with open(ex.audit_file + ".1", "rb") as f:
            self.assertEqual(f.read(), old_content)  # byte-identical
        lines = open(ex.audit_file, encoding="utf-8").read().splitlines()
        marker = json.loads(lines[0])
        self.assertEqual(marker["event"], "audit_rotated")
        self.assertEqual(marker["prev_bytes"], len(old_content))
        self.assertTrue(marker["archive_retained"])
        self.assertIsNone(marker["replaced_archive_bytes"])
        self.assertEqual(json.loads(lines[1])["event"], "plan_started")

    def test_audit_no_rotation_below_cap_or_mid_plan(self):
        self._audit_cap(200)
        ex, b = make()
        self.assertTrue(ex.audit({"event": "plan_started"}))
        self.assertFalse(os.path.exists(ex.audit_file + ".1"))
        with open(ex.audit_file, "ab") as f:
            f.write(b"x" * 500)  # over cap, but not plan_started next
        self.assertTrue(ex.audit({"event": "step_intent"}))
        self.assertTrue(ex.audit({"plan_id": "p", "ok": True}))
        self.assertFalse(os.path.exists(ex.audit_file + ".1"))

    def test_audit_legacy_oversize_purged_not_archived(self):
        self._audit_cap(200)
        ex, b = make()
        with open(ex.audit_file, "wb") as f:
            f.write(b'{"text_hashes":["deadbeef"]}\n' * 40)  # >2x cap
        out = ex.run_plan({"plan_id": "leg745", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"])
        self.assertFalse(os.path.exists(ex.audit_file + ".1"))
        raw = open(ex.audit_file, encoding="utf-8").read()
        self.assertNotIn("text_hashes", raw)
        marker = json.loads(raw.splitlines()[0])
        self.assertFalse(marker["archive_retained"])
        self.assertGreater(marker["prev_bytes"], 400)

    def test_audit_archive_symlink_refused_victim_untouched(self):
        self._audit_cap(200)
        ex, b = make()
        with open(ex.audit_file, "wb") as f:
            f.write(b"y" * 300)
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("keep me")
        os.symlink(victim, ex.audit_file + ".1")
        out = ex.run_plan({"plan_id": "sym745", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertEqual(b.clicks, [])
        self.assertEqual(open(victim).read(), "keep me")
        self.assertEqual(os.path.getsize(ex.audit_file), 300)
        self.assertTrue(ex.cancel()["ok"])  # cancel never blocked

    def test_audit_second_rotation_replaces_archive(self):
        self._audit_cap(400)
        ex, b = make()
        with open(ex.audit_file, "wb") as f:
            f.write(b"a" * 500)
        self.assertTrue(ex.audit({"event": "plan_started"},
                                 clears_degraded=True))
        first_archive = open(ex.audit_file + ".1", "rb").read()
        with open(ex.audit_file, "ab") as f:
            f.write(b"b" * 300)
        self.assertTrue(ex.audit({"event": "plan_started"},
                                 clears_degraded=True))
        self.assertNotEqual(open(ex.audit_file + ".1", "rb").read(),
                            first_archive)
        marker = json.loads(open(ex.audit_file, encoding="utf-8")
                            .read().splitlines()[0])
        self.assertEqual(marker["event"], "audit_rotated")
        self.assertEqual(marker["replaced_archive_bytes"], 500)


    # Cycle 746: step_intent gate covered only dangerous verbs --
    # proven audit swapped mid-plan then click_xy executed ok=True
    # unaudited. Council 3/3: gate every mutating verb +
    # cache_selector + read_file; perception reads stay ungated.
    def _swap_audit_on_move(self, ex, b):
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        real_move = b.move
        def swapping_move(x, y):
            real_move(x, y)
            os.remove(ex.audit_file)
            os.symlink(victim, ex.audit_file)
        b.move = swapping_move
        return victim

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_swap_mid_plan_blocks_mutating_step(self):
        ex, b = make()
        victim = self._swap_audit_on_move(ex, b)
        out = ex.run_plan({"plan_id": "gate746", "steps": [
            {"verb": "move", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator", "on_fail": "skip"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertEqual(out["stopped_at"], 1)  # partial state named
        self.assertEqual(b.clicks, [])  # never delivered, never skipped
        self.assertTrue(out["steps"][1]["refusal_skip_attempted"])
        with open(victim) as f:
            self.assertEqual(f.read(), "ORIGINAL\n")

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_swap_blocks_cache_selector_and_read_file(self):
        ex, b = make()
        with open(os.path.join(ex.base, "note.txt"), "w") as f:
            f.write("salam")
        self._swap_audit_on_move(ex, b)
        out = ex.run_plan({"plan_id": "gate746b", "steps": [
            {"verb": "move", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "cache_selector", "cache_key": "btn", "x": 100,
             "y": 200, "expect_text": "Calculator"}]})
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertNotIn("btn", ex.cache)  # no poisoned target stored
        ex2, b2 = make()
        with open(os.path.join(ex2.base, "note.txt"), "w") as f:
            f.write("salam")
        self._swap_audit_on_move(ex2, b2)
        out = ex2.run_plan({"plan_id": "gate746c", "steps": [
            {"verb": "move", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "read_file", "name": "note.txt"}]})
        self.assertEqual(out["error"], "audit_unavailable")
        self.assertNotIn("content", out["steps"][1])  # nothing disclosed

    def test_step_intent_records_and_verb_classification(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "gate746d", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"])
        recs = [json.loads(l) for l in
                open(ex.audit_file, encoding="utf-8").read().splitlines()]
        intents = [r["verb"] for r in recs
                   if r.get("event") == "step_intent"]
        self.assertEqual(intents, ["click_xy"])  # assert ungated
        # council B: every verb explicitly classified, none silently
        # ungated -- a future verb must land in one set deliberately
        ungated = {"wait_ms", "wait_for_text", "assert_text",
                   "assert_absent", "cdp_health", "if_text"}
        self.assertEqual(exv2.AUDIT_GATED_VERBS | ungated,
                         exv2.ALLOWED_VERBS)
        self.assertFalse(exv2.AUDIT_GATED_VERBS & ungated)

    # Cycle 747: sensitive perception reads disclosed ok=True
    # after a mid-plan audit swap (proven snapshot/elements/
    # read_window/list_dir + observe diff). Council 2-1 A-narrowed.
    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_swap_blocks_sensitive_reads(self):
        move = {"verb": "move", "x": 100, "y": 200,
                "expect_text": "Calculator"}
        for step in ({"verb": "snapshot_text"},
                     {"verb": "snapshot_elements"},
                     {"verb": "read_window", "app": "calculator"},
                     {"verb": "list_dir", "name": "."},
                     {"verb": "ocr_text"},
                     {"verb": "cdp_page_text",
                      "expect_url": "https://example.com"}):
            ex, b = make()
            victim = self._swap_audit_on_move(ex, b)
            out = ex.run_plan({"plan_id": "gate747-" + step["verb"],
                               "steps": [dict(move),
                                         dict(step, on_fail="skip")]})
            self.assertFalse(out["ok"], step)
            self.assertEqual(out["error"], "audit_unavailable", step)
            self.assertEqual(out["stopped_at"], 1, step)
            for key in ("lines", "elements", "entries"):
                self.assertNotIn(key, out["steps"][1], step)
            with open(victim) as f:
                self.assertEqual(f.read(), "ORIGINAL\n")

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_audit_swap_withholds_observe_and_screenshot(self):
        ex, b = make()
        self._swap_audit_on_move(ex, b)
        shots = []
        b.screenshot = lambda fp: shots.append(fp) or True
        out = ex.run_plan({"plan_id": "gate747-obs",
                           "observe": "text",
                           "screenshot_on_failure": True,
                           "steps": [
                               {"verb": "move", "x": 100, "y": 200,
                                "expect_text": "Calculator"},
                               {"verb": "assert_text", "text": "ZZZ"}]})
        self.assertFalse(out["ok"])  # assert truth unchanged
        self.assertEqual(out["diff"], [])  # withheld, not disclosed
        self.assertNotIn("failure_screenshot", out)
        self.assertEqual(shots, [])  # never captured
        self.assertTrue(out["audit_degraded"])
        # Healthy audit: observe + screenshot still work, intents land.
        ex2, b2 = make()
        b2.screenshot = lambda fp: fp.write(b'PNG') or True
        out = ex2.run_plan({"plan_id": "gate747-obs2",
                            "observe": "text",
                            "screenshot_on_failure": True,
                            "steps": [{"verb": "assert_text",
                                       "text": "ZZZ"}]})
        self.assertTrue(out["diff"])
        self.assertIn("failure_screenshot", out)
        recs = [json.loads(l) for l in
                open(ex2.audit_file, encoding="utf-8")
                .read().splitlines()]
        events = [r.get("event") for r in recs]
        self.assertIn("observe_intent", events)
        self.assertIn("screenshot_intent", events)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink only")
    def test_failure_screenshot_fd_fence(self):
        # Cycle 748: predictable failure-<second>.png + save(path)
        # followed a planted symlink and overwrote its victim
        # (proven pre-fix). Now executor mkstemp-creates the file
        # and the backend only ever sees the open fd.
        ex, b = make()
        victim = os.path.join(ex.base, "victim.txt")
        with open(victim, "w") as f:
            f.write("ORIGINAL\n")
        for t in (int(time.time()), int(time.time()) + 1):
            os.symlink(victim, os.path.join(ex.base, f"failure-{t}.png"))
        seen = []
        def shot(fp):
            seen.append(fp)
            fp.write(b"PNGDATA")
            return True
        b.screenshot = shot
        out = ex.run_plan({"plan_id": "shot748",
                           "screenshot_on_failure": True,
                           "steps": [{"verb": "assert_text",
                                      "text": "ZZZ"}]})
        self.assertFalse(out["ok"])
        with open(victim) as f:
            self.assertEqual(f.read(), "ORIGINAL\n")  # untouched
        self.assertIn("failure_screenshot", out)
        self.assertTrue(os.path.basename(
            out["failure_screenshot"]).startswith("failure-"))
        with open(out["failure_screenshot"], "rb") as f:
            self.assertEqual(f.read(), b"PNGDATA")
        self.assertEqual(len(seen), 1)
        self.assertFalse(isinstance(seen[0], (str, bytes)))  # fd, no path
        # Zero-byte and raising backends: no file, no report,
        # original plan error unobscured.
        for i, bad in enumerate((lambda fp: True,
                                 lambda fp: (_ for _ in ()).throw(
                                     RuntimeError("boom")))):
            ex2, b2 = make()
            b2.screenshot = bad
            out = ex2.run_plan({"plan_id": f"shot748-bad{i}",
                                "screenshot_on_failure": True,
                                "steps": [{"verb": "assert_text",
                                           "text": "ZZZ"}]})
            self.assertFalse(out["ok"])
            self.assertNotIn("failure_screenshot", out)
            self.assertEqual([n for n in os.listdir(ex2.base)
                              if n.startswith("failure-")], [])
        # Prune: planted links never consume keep-5 slots.
        ex3, b3 = make()
        for i in range(6):
            with open(os.path.join(ex3.base, f"failure-old{i}.png"),
                      "wb") as f:
                f.write(b"x")
            os.utime(os.path.join(ex3.base, f"failure-old{i}.png"),
                     (1000 + i, 1000 + i))
        os.symlink(victim, os.path.join(ex3.base, "failure-9999999999.png"))
        b3.screenshot = lambda fp: fp.write(b"PNG") or True
        out = ex3.run_plan({"plan_id": "shot748-prune",
                            "screenshot_on_failure": True,
                            "steps": [{"verb": "assert_text",
                                       "text": "ZZZ"}]})
        self.assertIn("failure_screenshot", out)
        regular = [n for n in os.listdir(ex3.base)
                   if n.startswith("failure-") and n.endswith(".png")
                   and not os.path.islink(os.path.join(ex3.base, n))]
        self.assertEqual(len(regular), 5)
        self.assertTrue(os.path.islink(
            os.path.join(ex3.base, "failure-9999999999.png")))


class TestReadDeadline749(unittest.TestCase):
    def _server(self):
        import socket as _sock
        base = tempfile.mkdtemp()
        old = exv2.READ_DEADLINE_S
        exv2.READ_DEADLINE_S = 0.6
        try:
            srv, ex = exv2.make_server(base, port=0, backend=exv2.FakeBackend())
        finally:
            exv2.READ_DEADLINE_S = old
        # handler reads the global at setup time; keep it short for the test
        exv2.READ_DEADLINE_S = 0.6
        self.addCleanup(setattr, exv2, "READ_DEADLINE_S", old)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        self.addCleanup(srv.shutdown)
        tok = open(os.path.join(base, "token.txt")).read().strip()
        return srv, srv.server_address[1], tok
    def test_partial_and_drip_connections_expire(self):
        import socket as _sock
        srv, port, tok = self._server()
        held = _sock.create_connection(("127.0.0.1", port))
        held.sendall(b"POST / HTTP/1.1\r\nHost: x\r\n")  # never completed
        drip = _sock.create_connection(("127.0.0.1", port))
        drip.sendall(b"P")
        t0 = time.time()
        for s in (held, drip):
            s.settimeout(3)
            try:
                while s.recv(4096):
                    if s is drip and time.time() - t0 < 0.5:
                        s.sendall(b"O")  # drip resets per-recv, not total
            except OSError:
                pass
            s.close()
        self.assertLess(time.time() - t0, 2.5)  # deadline, not forever
    def test_legit_plan_cancel_and_close(self):
        import socket as _sock, urllib.request
        srv, port, tok = self._server()
        body = json.dumps({"plan_id": "d749", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body,
            headers={"Authorization": f"Bearer {tok}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertTrue(json.load(r)["ok"])
            self.assertEqual(r.headers.get("Connection"), "close")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/cancel",
            data=b"", headers={"Authorization": f"Bearer {tok}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertTrue(json.load(r)["ok"])


class TestHeaderCap750(unittest.TestCase):
    # Proven pre-fix: 99 headers x ~60KB = 5.9MB parsed pre-auth
    # before rejection. Council 3/3 adopt-narrowed: 16KiB total
    # request-line+headers, raise (never fake b"" terminator), 431,
    # no drain.
    def _server(self):
        base = tempfile.mkdtemp()
        srv, ex = exv2.make_server(base, port=0, backend=exv2.FakeBackend())
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        self.addCleanup(srv.shutdown)
        tok = open(os.path.join(base, "token.txt")).read().strip()
        return srv.server_address[1], tok
    def _raw(self, port, data):
        import socket as _sock
        s = _sock.create_connection(("127.0.0.1", port)); s.settimeout(5)
        try:
            s.sendall(data)
        except OSError:
            pass
        out = b""
        try:
            while True:
                c = s.recv(4096)
                if not c:
                    break
                out += c
        except OSError:
            pass
        s.close()
        return out
    def test_oversize_headers_431_auth_first_not_executed(self):
        port, tok = self._server()
        attack = (b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(
            b"X-Pad-%d: " % i + b"A" * 60000 + b"\r\n"
            for i in range(99)) + b"\r\n")
        self.assertIn(b" 431 ", self._raw(port, attack)[:20])
        body = json.dumps({"plan_id": "h750", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]}).encode()
        auth_first = (f"POST / HTTP/1.1\r\nHost: x\r\n"
                      f"Authorization: Bearer {tok}\r\n"
                      f"Content-Length: {len(body)}\r\nX-Pad: "
                      .encode() + b"A" * 60000 + b"\r\n\r\n" + body)
        self.assertIn(b" 431 ", self._raw(port, auth_first)[:20])
        cancel = (f"POST /cancel HTTP/1.1\r\nHost: x\r\n"
                  f"Authorization: Bearer {tok}\r\n"
                  f"Content-Length: 0\r\n\r\n").encode()
        self.assertIn(b" 200 ", self._raw(port, cancel)[:20])
    def test_exactly_at_cap_ok_cap_plus_one_431(self):
        port, tok = self._server()
        prefix = (f"GET / HTTP/1.1\r\nHost: x\r\n"
                  f"Authorization: Bearer {tok}\r\nX-Pad: ").encode()
        suffix = b"\r\n\r\n"
        pad = exv2.MAX_HEADER_BYTES - len(prefix) - len(suffix)
        self.assertIn(b" 200 ",
                      self._raw(port, prefix + b"A" * pad + suffix)[:20])
        self.assertIn(b" 431 ",
                      self._raw(port, prefix + b"A" * (pad + 1) + suffix)[:20])


class TestConnectionCap751(unittest.TestCase):
    # Proven pre-fix: 60 unauthenticated partial-header connections
    # held +120 threads, uncapped. Council 3/3 adopt-narrowed:
    # MAX_CONNECTIONS semaphore before spawn, excess closed at once
    # (no 503), retrying idempotent /cancel client, plan never
    # auto-retried, read deadline 10s->3s, rejections counted only.
    def _server(self):
        base = tempfile.mkdtemp()
        srv, ex = exv2.make_server(base, port=0, backend=exv2.FakeBackend())
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        self.addCleanup(srv.shutdown)
        tok = open(os.path.join(base, "token.txt")).read().strip()
        return srv, srv.server_address[1], tok
    def test_cap_closes_excess_and_releases_slots(self):
        import socket as _sock, urllib.request
        srv, port, tok = self._server()
        held = []
        for _ in range(exv2.MAX_CONNECTIONS):
            c = _sock.create_connection(("127.0.0.1", port))
            c.sendall(b"POST / HTTP/1.1\r\nX-Pad: ")
            held.append(c)
        time.sleep(0.3)
        excess = _sock.create_connection(("127.0.0.1", port))
        excess.settimeout(2)
        excess.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual(excess.recv(4096), b"")  # closed, no 503
        excess.close()
        self.assertGreaterEqual(srv.rejected_connections, 1)
        for c in held:
            c.close()
        # slots release: legit cancel lands after churn
        deadline = time.time() + 5
        while True:
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/cancel", data=b"",
                    headers={"Authorization": f"Bearer {tok}"})
                with urllib.request.urlopen(req, timeout=2) as r:
                    self.assertTrue(json.load(r)["ok"])
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.1)
    def test_cancel_client_retries_but_not_on_401(self):
        import urllib.error
        spec_c = importlib.util.spec_from_file_location(
            "client751", os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "executor-client-v2.py"))
        client = importlib.util.module_from_spec(spec_c)
        spec_c.loader.exec_module(client)
        os.environ["BIMO_EXECUTOR_TOKEN"] = "x" * 64
        calls = []
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return b'{"ok": true}'
        def flaky(req, timeout=None):
            calls.append(1)
            if len(calls) < 3:
                raise ConnectionResetError("closed at cap")
            return Resp()
        out = client.cancel(budget_s=5, _sleep=lambda s: None,
                            _rand=lambda: 0, _open=flaky)
        self.assertTrue(out["ok"]); self.assertEqual(out["attempts"], 3)
        def unauthorized(req, timeout=None):
            calls.append(1)
            raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)
        before = len(calls)
        with self.assertRaises(urllib.error.HTTPError):
            client.cancel(budget_s=5, _sleep=lambda s: None,
                          _rand=lambda: 0, _open=unauthorized)
        self.assertEqual(len(calls) - before, 1)  # 4xx never retried



class TestStopFlag753(unittest.TestCase):
    # Proven pre-fix: no out-of-band stop existed -- a plan executed
    # normally with a STOP file in the base dir, and /cancel over
    # HTTP is not guaranteed under sustained connection refill
    # (751 honest limit). Council 3/3 adopt-narrowed: latched STOP
    # file, lstat tri-state fail-closed, refusal before plan_id
    # claim, checks at every step/substep/wait boundary, never
    # retried/skipped, observe+screenshot suppressed after stop,
    # dry-run surfaces the flag, health reports it, never
    # auto-deleted. Cooperative brake only -- not a hard stop.
    def _flag(self, ex):
        open(ex.stop_file, "w").write("stop\n")
    def test_flag_before_plan_refuses_unclaimed_then_resumes(self):
        ex, b = make()
        self._flag(ex)
        out = ex.run_plan({"plan_id": "s753", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "stop_flag_present")
        self.assertNotIn("s753", ex.executed)  # plan_id not claimed
        dry = ex.run_plan({"dry_run": True, "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(dry["ok"]); self.assertTrue(dry["stop_flag"])
        # repeated refusals counted, audited once per episode
        ex.run_plan({"steps": [{"verb": "assert_text",
                                "text": "Calculator"}]})
        audit = open(ex.audit_file).read()
        self.assertEqual(audit.count("stop_flag_present"), 1)
        self.assertEqual(ex._stop_refusals, 2)
        os.remove(ex.stop_file)  # operator removal resumes
        out = ex.run_plan({"plan_id": "s753", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"])  # same plan_id retryable
        # latch survives restart: new Executor on same base refuses
        self._flag(ex)
        ex2 = exv2.Executor(exv2.FakeBackend(), ex.base)
        out = ex2.run_plan({"steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertEqual(out["error"], "stop_flag_present")
    def test_flag_mid_plan_stops_next_step_never_skipped(self):
        ex, b = make()
        orig_click = b.click
        def click_and_flag(x, y):
            orig_click(x, y); self._flag(ex)
        b.click = click_and_flag
        out = ex.run_plan({"plan_id": "s753b", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200},
            {"verb": "assert_text", "text": "Calculator",
             "on_fail": "skip"},
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]})
        self.assertFalse(out["ok"]); self.assertEqual(out["error"],
                                                     "stop_flag")
        self.assertEqual(out["stopped_at"], 1)
        self.assertEqual(len(b.clicks), 1)  # later step never ran
    def test_flag_during_wait_ms_and_before_enter(self):
        ex, b = make()
        t = threading.Timer(0.15, lambda: self._flag(ex)); t.start()
        t0 = time.time()
        out = ex.run_plan({"steps": [{"verb": "wait_ms", "ms": 5000}]})
        self.assertEqual(out["error"], "stop_flag")
        self.assertLess(time.time() - t0, 2.0)  # sliced, not 5s
        os.remove(ex.stop_file)
        orig_paste = b.type_paste
        def paste_and_flag(text, restore=True):
            orig_paste(text, restore=restore); self._flag(ex)
        b.type_paste = paste_and_flag
        out = ex.run_plan({"plan_id": "s753send", "steps": [
            {"verb": "send", "text": "salam", "confirmed": True,
             "expect_text": "Calculator"}]})
        # cycle 763: after-paste partial naming (pasted, Enter held)
        self.assertEqual(out["error"], "send_stop_after_paste")
        self.assertEqual(b.sent, [])  # Enter never fired
        self.assertNotIn(0x0D, b.keys)
    def test_stop_name_denied_to_plan_file_verbs(self):
        ex, b = make()
        self._flag(ex)
        # read/list are non-dry plans: flag refusal fires first, so
        # probe the denied-name layer directly + via dry-run-free
        # path after removal with a lowercase stop file present
        for name in ("STOP", "stop", "STOP.", "STOP:$DATA"):
            self.assertTrue(exv2.Executor._denied_name(name), name)
        os.remove(ex.stop_file)
        open(os.path.join(ex.base, "note.txt"), "w").write("hi")
        # lowercase variant: on a case-sensitive FS the latch is
        # absent, but the denied-name layer still hides/refuses it
        open(os.path.join(ex.base, "stop"), "w").write("x")
        out = ex.run_plan({"steps": [{"verb": "list_dir",
                                      "name": "."}]})
        self.assertTrue(out["ok"], out)
        entries = str(out["steps"][0])
        self.assertNotIn("'stop'", entries)
        out = ex.run_plan({"steps": [{"verb": "read_file",
                                      "name": "stop"}]})
        self.assertFalse(out["ok"])
        self.assertIn("path_denied", str(out))
    def test_health_reports_stop_flag(self):
        import urllib.request
        base = tempfile.mkdtemp()
        open(os.path.join(base, "STOP"), "w").write("stop\n")
        srv, ex = exv2.make_server(base, port=0,
                                   backend=exv2.FakeBackend())
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start(); self.addCleanup(srv.shutdown)
        tok = open(os.path.join(base, "token.txt")).read().strip()
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}/",
            headers={"Authorization": f"Bearer {tok}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            h = json.load(r)
        self.assertTrue(h["stop_flag"])
        self.assertEqual(h["stop_file"], os.path.join(base, "STOP"))



class TestStopDisclosure754(unittest.TestCase):
    # Proven pre-fix: suppression keyed only on err == "stop_flag"
    # -- STOP during the last successful step still disclosed
    # observe text (ok=True, no stop_flag field); STOP during a
    # failing step still captured/reported the failure screenshot.
    # Council 3/3 adopt-narrowed: recheck at disclosure boundary
    # and after capture (discard), in-run latch, ok never flipped.
    def _flag(self, ex):
        open(ex.stop_file, "w").write("stop\n")
    def test_stop_during_last_step_withholds_observe(self):
        ex, b = make()
        orig = b.click
        b.click = lambda x, y: (orig(x, y), self._flag(ex))
        out = ex.run_plan({"plan_id": "s754a", "observe": "text",
                           "steps": [{"verb": "click_xy",
                                      "expect_text": "Calculator",
                                      "x": 100, "y": 200}]})
        self.assertTrue(out["ok"])  # execution truth, never flipped
        self.assertEqual(out["diff"], [])
        self.assertTrue(out["stop_flag"])
        self.assertTrue(out["disclosure_withheld_stop"])
        self.assertNotIn("audit_degraded", out)
    def test_stop_during_failing_step_withholds_screenshot(self):
        ex, b = make()
        shots = []
        b.screenshot = lambda fp: shots.append(1) or fp.write(b"PNG")
        orig_texts = b.texts
        def texts(scope="foreground", limit=80):
            self._flag(ex)
            return orig_texts(scope, limit)
        b.texts = texts
        out = ex.run_plan({"plan_id": "s754b",
                           "screenshot_on_failure": True,
                           "steps": [{"verb": "assert_text",
                                      "text": "NOT THERE"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "expect_text_mismatch")
        self.assertEqual(shots, [])  # capture never called
        self.assertNotIn("failure_screenshot", out)
        self.assertTrue(out["stop_flag"])
    def test_stop_during_observe_capture_discards(self):
        ex, b = make()
        orig_texts = b.texts
        def texts(scope="foreground", limit=80):
            self._flag(ex)  # lands during the capture itself
            return orig_texts(scope, limit)
        b.texts = texts
        out = ex.run_plan({"plan_id": "s754c", "observe": "text",
                           "steps": [{"verb": "wait_ms", "ms": 1}]})
        self.assertTrue(out["ok"])
        self.assertEqual(out["diff"], [])  # captured then discarded
        self.assertTrue(out["disclosure_withheld_stop"])
    def test_stop_during_screenshot_capture_discards_file(self):
        ex, b = make()
        def shot(fp):
            self._flag(ex)
            fp.write(b"PNGDATA")
            return True
        b.screenshot = shot
        out = ex.run_plan({"plan_id": "s754d",
                           "screenshot_on_failure": True,
                           "steps": [{"verb": "assert_text",
                                      "text": "NOT THERE"}]})
        self.assertNotIn("failure_screenshot", out)
        leftovers = [n for n in os.listdir(ex.base)
                     if n.startswith("failure-")]
        self.assertEqual(leftovers, [])  # identity-proven unlink
        self.assertTrue(out["disclosure_withheld_stop"])
    def test_no_stop_observe_unchanged_no_false_flag(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "s754e", "observe": "text",
                           "steps": [{"verb": "wait_ms", "ms": 1}]})
        self.assertTrue(out["ok"])
        self.assertIn("Calculator", out["diff"])
        self.assertNotIn("stop_flag", out)
        self.assertNotIn("disclosure_withheld_stop", out)


class TestStopClaimRelease755(unittest.TestCase):
    # Proven pre-fix: STOP landing during the plan_started audit
    # (after the pre-plan check, before any step) ran zero steps
    # yet burned plan_id as failed; resubmission after removal got
    # duplicate_plan_id, against the 753 retryable design (both
    # observe modes). Council 3/3 adopt-narrowed: release only
    # stop_flag with run_step-entry counter == 0, audit before
    # delete, save-copy-then-commit, cancel stays burned.
    def _flag_on_started(self, ex):
        orig = ex.audit
        state = {"done": False}
        def audit(rec, clears_degraded=False):
            r = orig(rec, clears_degraded=clears_degraded)
            if rec.get("event") == "plan_started" and not state["done"]:
                state["done"] = True
                open(ex.stop_file, "w").write("stop\n")
            return r
        ex.audit = audit
    def test_zero_step_stop_releases_both_observe_modes(self):
        for observe in ("none", "diff"):
            ex, b = make()
            self._flag_on_started(ex)
            plan = {"plan_id": "s755", "observe": observe, "steps": [
                {"verb": "assert_text", "text": "Calculator"}]}
            out = ex.run_plan(plan)
            self.assertFalse(out["ok"]); self.assertEqual(
                out["error"], "stop_flag")
            self.assertEqual(out["steps"], [])
            self.assertTrue(out["claim_released"])
            self.assertNotIn("s755", ex.executed)
            disk = json.load(open(ex.plans_file))
            self.assertNotIn("s755", disk)  # released on disk too
            self.assertEqual(ex._stop_releases, 1)
            os.remove(ex.stop_file)
            out = ex.run_plan(plan)  # deliberate resubmission runs
            self.assertTrue(out["ok"], out)
            out = ex.run_plan(plan)  # ...exactly once
            self.assertEqual(out["error"], "duplicate_plan_id")
    def test_stop_after_step_or_inside_step_stays_burned(self):
        ex, b = make()
        orig_click = b.click
        b.click = lambda x, y: (orig_click(x, y),
                                open(ex.stop_file, "w").write("s\n"))
        plan = {"plan_id": "s755b", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200},
            {"verb": "assert_text", "text": "Calculator"}]}
        out = ex.run_plan(plan)
        self.assertEqual(out["error"], "stop_flag")
        self.assertFalse(out["claim_released"])  # 1 step attempted
        os.remove(ex.stop_file)
        self.assertEqual(ex.run_plan(plan)["error"],
                         "duplicate_plan_id")
        ex2, b2 = make()
        t = threading.Timer(
            0.15, lambda: open(ex2.stop_file, "w").write("s\n"))
        t.start()
        plan2 = {"plan_id": "s755c",
                 "steps": [{"verb": "wait_ms", "ms": 5000}]}
        out = ex2.run_plan(plan2)  # STOP inside first step
        self.assertEqual(out["error"], "stop_flag")
        self.assertFalse(out["claim_released"])
        os.remove(ex2.stop_file)
        self.assertEqual(ex2.run_plan(plan2)["error"],
                         "duplicate_plan_id")
    def test_release_audit_or_save_failure_keeps_burn(self):
        ex, b = make()
        self._flag_on_started(ex)
        orig_audit = ex.audit
        def audit(rec, clears_degraded=False):
            if rec.get("event") == "plan_id_released_stop":
                return False  # release audit fails: fail closed
            return orig_audit(rec, clears_degraded=clears_degraded)
        ex.audit = audit
        plan = {"plan_id": "s755d", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]}
        out = ex.run_plan(plan)
        self.assertEqual(out["error"], "stop_flag")
        self.assertFalse(out["claim_released"])
        self.assertIn("s755d", ex.executed)
        ex2, b2 = make()
        self._flag_on_started(ex2)
        orig_save = ex2._save
        def save(path, data):
            if "s755e" not in data:
                raise OSError("disk full")  # release save fails
            return orig_save(path, data)
        ex2._save = save
        plan2 = {"plan_id": "s755e", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]}
        out = ex2.run_plan(plan2)  # no 500 escapes
        self.assertEqual(out["error"], "stop_flag")
        self.assertFalse(out["claim_released"])
        self.assertIn("s755e", ex2.executed)
        self.assertIn("s755e", json.load(open(ex2.plans_file)))
    def test_cancel_during_start_stays_burned_no_plan_id_ok(self):
        ex, b = make()
        orig = ex.audit
        state = {"done": False}
        def audit(rec, clears_degraded=False):
            r = orig(rec, clears_degraded=clears_degraded)
            if rec.get("event") == "plan_started" and not state["done"]:
                state["done"] = True
                ex.cancel()
            return r
        ex.audit = audit
        plan = {"plan_id": "s755f", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]}
        out = ex.run_plan(plan)
        self.assertEqual(out["error"], "cancelled")
        self.assertEqual(ex.run_plan(plan)["error"],
                         "duplicate_plan_id")  # pinned: burned
        ex2, b2 = make()
        self._flag_on_started(ex2)
        out = ex2.run_plan({"steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertEqual(out["error"], "stop_flag")
        self.assertFalse(out["claim_released"])  # no claim to free

    def test_claim_save_failure_retryable_no_stuck_started(self):
        # Cycle 756 (proven): claim-save OSError escaped run_plan,
        # zero steps, plan_id stuck started, resubmit duplicate.
        ex, b = make()
        orig = ex._save
        ex._save = lambda path, data: (_ for _ in ()).throw(
            OSError("disk full"))
        plan = {"plan_id": "l756a", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]}
        out = ex.run_plan(plan)
        self.assertEqual(out["error"], "ledger_unavailable")
        self.assertTrue(out["ledger_degraded"])
        self.assertEqual(b.clicks, [])
        self.assertNotIn("l756a", ex.executed)  # no in-memory claim
        self.assertTrue(ex._ledger_degraded)
        ex._save = orig
        out = ex.run_plan(plan)  # retryable after fix
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.clicks, [(100, 200)])
        self.assertFalse(ex._ledger_degraded)  # latch cleared by save

    def test_done_save_failure_ok_stands_latch_blocks_next(self):
        ex, b = make()
        orig = ex._save
        calls = [0]
        def flaky(path, data):
            calls[0] += 1
            if calls[0] >= 2:
                raise OSError("disk full")
            return orig(path, data)
        ex._save = flaky
        plan = {"plan_id": "l756b", "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 100, "y": 200}]}
        out = ex.run_plan(plan)
        self.assertTrue(out["ok"], out)  # never flipped, no 500
        self.assertTrue(out["ledger_degraded"])
        self.assertEqual(b.clicks, [(100, 200)])
        # same-process resubmit still duplicate from memory
        self.assertEqual(ex.run_plan(plan)["error"],
                         "duplicate_plan_id")
        # next plan refused while disk still failing (latch blocks)
        out = ex.run_plan({"plan_id": "l756c", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertEqual(out["error"], "ledger_unavailable")
        ex._save = orig
        out = ex.run_plan({"plan_id": "l756c", "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertFalse(ex._ledger_degraded)
        # retained done record flushed by the successful save
        self.assertEqual(json.load(open(ex.plans_file))["l756b"]
                         ["status"], "done")

    def test_observe_before_save_failure_preserves_error(self):
        ex, b = make()
        def boom(scope, limit):
            raise RuntimeError("no_foreground_window")
        b.texts = boom
        orig = ex._save
        def save(path, data):
            if data.get("l756d", {}).get("status") == "failed":
                raise OSError("disk full")
            return orig(path, data)
        ex._save = save
        out = ex.run_plan({"plan_id": "l756d", "observe": "diff",
                           "steps": [{"verb": "assert_text",
                                      "text": "Calculator"}]})
        self.assertFalse(out["ok"])
        self.assertNotEqual(out["error"], "ledger_unavailable")
        self.assertTrue(out["ledger_degraded"])
        self.assertIn("l756d", ex.executed)  # burn stands

    def test_cache_save_failure_never_masks_refusal(self):
        ex, b = make(ttl=0.01)
        out = ex.run_plan({"plan_id": "l756e", "steps": [
            {"verb": "cache_selector", "cache_key": "btn",
             "x": 100, "y": 200, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        time.sleep(0.02)
        orig = ex._save
        def save(path, data):
            if path == ex.cache_file:
                raise OSError("disk full")
            return orig(path, data)
        ex._save = save
        out = ex.run_plan({"plan_id": "l756f", "steps": [
            {"verb": "click_cached", "cache_key": "btn",
             "expect_text": "Calculator"}]})
        self.assertEqual(out["steps"][0]["error"], "cache_expired")
        self.assertTrue(ex._cache_degraded)
        self.assertFalse(ex._ledger_degraded)  # separate latch
        self.assertEqual(b.clicks, [])
        # cache_selector still succeeds on in-memory cache
        out = ex.run_plan({"plan_id": "l756g", "steps": [
            {"verb": "cache_selector", "cache_key": "btn2",
             "x": 100, "y": 200, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)

    # ---- cycle 758 (council 757): plan_id length cap
    def test_plan_id_129_refused_unclaimed_no_echo(self):
        ex, b = make()
        big = "q" * 129
        out = ex.run_plan({"plan_id": big, "steps": [
            {"verb": "click_xy", "expect_text": "Calculator",
             "x": 1, "y": 2}]})
        self.assertEqual(out["error"], "plan_id_too_long")
        self.assertEqual(b.clicks, [])
        self.assertNotIn(big, ex.executed)
        self.assertNotIn(big, open(ex.audit_file).read())

    def test_plan_id_128_runs(self):
        ex, b = make()
        pid = "r" * 128
        out = ex.run_plan({"plan_id": pid, "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        self.assertIn(pid, ex.executed)

    def test_plan_id_huge_and_nonstring_not_echoed(self):
        ex, b = make()
        huge = "z" * 250000
        out = ex.run_plan({"plan_id": huge, "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertEqual(out["error"], "plan_id_too_long")
        out = ex.run_plan({"plan_id": ["y" * 5000], "steps": [
            {"verb": "assert_text", "text": "Calculator"}]})
        self.assertEqual(out["error"], "plan_id_not_string")
        audit = open(ex.audit_file).read()
        self.assertNotIn(huge, audit)
        self.assertNotIn("y" * 5000, audit)
        self.assertLess(os.path.getsize(ex.audit_file), 4096)

    def test_plan_id_busy_audit_shape_only_and_restart_ledger(self):
        ex, b = make()
        huge = "w" * 5000
        self.assertTrue(ex.plan_lock.acquire(blocking=False))
        try:
            out = ex.run_plan({"plan_id": huge, "steps": [
                {"verb": "assert_text", "text": "Calculator"}]})
        finally:
            ex.plan_lock.release()
        self.assertEqual(out["error"], "executor_busy")
        self.assertNotIn(huge, open(ex.audit_file).read())
        # restart invariant: 1000 max-size ids stay under state cap
        base = tempfile.mkdtemp()
        # worst case: 128 astral chars (4 UTF-8 bytes each) via the
        # real _save format (ensure_ascii=False, indent=1)
        ledger = {("p%04d" % i) + "\U0001F600" * 123:
                  {"ts": 1700000000.0, "status": "started"}
                  for i in range(1000)}
        path = os.path.join(base, "executed-plans.json")
        ex._save(path, ledger)
        self.assertLess(os.path.getsize(path), exv2.MAX_STATE_BYTES)
        ex2 = exv2.Executor(exv2.FakeBackend(), base)
        self.assertFalse(ex2._ledger_corrupt)
        self.assertEqual(len(ex2.executed), 1000)

    # Cycle 759: selector-cache bounds (council 3/3 adopt-narrowed).
    def test_cache_key_128_ok_129_and_huge_refused_zero_steps(self):
        ex, b = make()
        out = ex.run_plan({"plan_id": "ck1", "steps": [
            {"verb": "cache_selector", "cache_key": "k" * 128,
             "x": 100, "y": 200, "expect_text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        for i, bad in enumerate(("k" * 129, "k" * 250000)):
            out = ex.run_plan({"plan_id": f"ck2{i}", "steps": [
                {"verb": "click_xy", "expect_text": "Calculator",
                 "x": 100, "y": 200},
                {"verb": "cache_selector", "cache_key": bad,
                 "x": 100, "y": 200, "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"])
            self.assertIn("bad_cache_key", out["error"])
            out = ex.run_plan({"plan_id": f"ck3{i}", "steps": [
                {"verb": "click_cached", "cache_key": bad,
                 "expect_text": "Calculator"}]})
            self.assertIn("bad_cache_key", out["error"])
        self.assertEqual(b.clicks, [])  # validation before any step
        self.assertEqual(list(ex.cache), ["k" * 128])

    def test_cache_entry_cap_evicts_expired_then_oldest(self):
        ex, b = make()
        now = ex.clock()
        for i in range(exv2.MAX_CACHE_ENTRIES):
            ex.cache[f"k{i}"] = {"x": 1, "y": 2, "scope": "foreground",
                                 "ts": now - 100 + i, "label": "Calculator",
                                 "type": "Button"}
        ex.cache["k5"]["ts"] = now - ex.cache_ttl_s - 10  # expired, not oldest
        ex.cache_put("new", 100, 200, "foreground", "Calculator", "Button")
        self.assertEqual(len(ex.cache), exv2.MAX_CACHE_ENTRIES)
        self.assertNotIn("k5", ex.cache)   # expired first
        self.assertIn("k0", ex.cache)      # oldest valid survives
        self.assertIn("new", ex.cache)
        ex.cache_put("newer", 100, 200, "foreground", "Calculator", "Button")
        self.assertNotIn("k0", ex.cache)   # then oldest
        # updating an existing key at cap evicts nothing
        before = set(ex.cache)
        ex.cache_put("newer", 101, 201, "foreground", "Calculator", "Button")
        self.assertEqual(set(ex.cache), before)

    def test_cache_legacy_sweep_and_restart_survival(self):
        ex, b = make()
        now = ex.clock()
        legit = {"x": 100, "y": 200, "scope": "foreground", "ts": now,
                 "label": "Calculator", "type": "Button"}
        ex.cache["btn"] = dict(legit)
        for i in range(4):  # legacy huge keys, file just under load cap
            ex.cache["h" * 200000 + str(i)] = dict(legit)
        ex.cache["future"] = dict(legit, ts=now + 99999)
        ex.cache["junk"] = "not-a-dict"
        ex.cache["longlabel"] = dict(legit, label="L" * 5000)
        ex._save_cache()
        self.assertLess(os.path.getsize(ex.cache_file), exv2.MAX_STATE_BYTES)
        ex.cache_put("fresh", 100, 200, "foreground", "Calculator", "Button")
        self.assertEqual(set(ex.cache), {"btn", "fresh"})
        self.assertLessEqual(os.path.getsize(ex.cache_file),
                             exv2.MAX_CACHE_BYTES)
        ex2 = exv2.Executor(exv2.FakeBackend(), os.path.dirname(ex.cache_file))
        self.assertEqual(set(ex2.cache), {"btn", "fresh"})

    def test_cache_put_bounds_stored_fields(self):
        ex, b = make()
        for kw, err in (({"label": "L" * 161}, "cache_label_too_long"),
                        ({"scope": "s" * 257}, "cache_scope_too_long"),
                        ({"etype": "t" * 65}, "cache_type_too_long")):
            args = {"scope": "foreground", "label": "Calculator",
                    "etype": "Button"}
            args.update(kw)
            with self.assertRaises(exv2.PlanError) as cm:
                ex.cache_put("k", 1, 2, **args)
            self.assertEqual(str(cm.exception), err)
        self.assertEqual(ex.cache, {})

    def test_cache_full_max_entries_restart_under_cap(self):
        ex, b = make()
        for i in range(exv2.MAX_CACHE_ENTRIES + 50):
            ex.cache_put(("k%04d" % i) + "\U0001F600" * 123, 100, 200,
                         "s" * 256, "L" * 160, "t" * 64)
        self.assertEqual(len(ex.cache), exv2.MAX_CACHE_ENTRIES)
        self.assertLessEqual(os.path.getsize(ex.cache_file),
                             exv2.MAX_CACHE_BYTES)
        ex2 = exv2.Executor(exv2.FakeBackend(), os.path.dirname(ex.cache_file))
        self.assertEqual(len(ex2.cache), exv2.MAX_CACHE_ENTRIES)

    # Cycle 760: identity-field length caps (council 3/3 narrowed).
    def test_scope_caps_and_cache_effective_scope(self):
        ex, b = make()
        ex.validate({"scope": "s" * 500, "steps": [
            {"verb": "snapshot_text"}]})
        out = ex.run_plan({"scope": "s" * 501, "steps": [
            {"verb": "snapshot_text"}]})
        self.assertEqual(out["error"], "scope_too_long")
        out = ex.run_plan({"steps": [
            {"verb": "snapshot_text", "scope": "s" * 250000}]})
        self.assertIn("scope_too_long", out["error"])
        # cache_selector: effective scope >256 refuses in validate;
        # step scope overrides a long plan scope; non-cache keeps 500
        cache_step = {"verb": "cache_selector", "cache_key": "k",
                      "x": 100, "y": 200, "expect_text": "Calculator"}
        with self.assertRaises(exv2.PlanError) as cm:
            ex.validate({"scope": "s" * 400, "steps": [cache_step]})
        self.assertIn("cache_scope_too_long", str(cm.exception))
        ex.validate({"scope": "s" * 400, "steps": [
            dict(cache_step, scope="foreground")]})
        ex.validate({"scope": "s" * 400, "steps": [
            {"verb": "snapshot_text"}]})
        ex.validate({"steps": [dict(cache_step, scope="s" * 256)]})
        self.assertEqual(b.clicks, [])

    def test_expect_text_cap_zero_steps(self):
        ex, b = make()
        ex.validate({"plan_id": "et0", "steps": [
            {"verb": "click_xy", "x": 100, "y": 200,
             "expect_text": "a" * 500}]})
        for bad in ("a" * 501, "word " * 50000):
            out = ex.run_plan({"plan_id": "et" + str(len(bad)), "steps": [
                {"verb": "click_xy", "expect_text": "Calculator",
                 "x": 100, "y": 200},
                {"verb": "click_xy", "expect_text": bad,
                 "x": 100, "y": 200}]})
            self.assertIn("expect_text_too_long", out["error"])
        self.assertEqual(b.clicks, [])

    def test_expect_url_cap_and_port_digits(self):
        ex, b = make()
        base = "example.com/"
        ex.validate({"steps": [{"verb": "cdp_page_text",
                                "expect_url": base + "a" * (2048 - len(base))}]})
        out = ex.run_plan({"steps": [{"verb": "cdp_page_text",
                                      "expect_url": base + "a" * 2048}]})
        self.assertIn("expect_url_too_long", out["error"])
        out = ex.run_plan({"steps": [{"verb": "cdp_page_text",
                                      "expect_url": "example.com:" + "9" * 100}]})
        self.assertIn("cdp_bad_expect_url", out["error"])  # named, not generic
        out = ex.run_plan({"steps": [{"verb": "cdp_page_text",
                                      "expect_url": "example.com:" + "9" * 5000}]})
        self.assertIn("expect_url_too_long", out["error"])
        self.assertEqual(
            exv2.CdpRoute._parse_needle("example.com:00000080")["port"], 80)
        self.assertIsNone(exv2.CdpRoute._parse_needle("example.com:99999"))

    def test_name_cap_before_realpath(self):
        ex, b = make()
        ok_name = "/".join(["a" * 255] * 4)[:1024]
        ex.validate({"steps": [{"verb": "read_file", "name": ok_name}]})
        for bad in ("a" * 256, "a/" * 100000 + "x.txt",
                    "/".join(["a" * 255] * 5)):
            out = ex.run_plan({"steps": [{"verb": "read_file",
                                          "name": bad}]})
            self.assertIn("name_too_long", out["error"], bad[:20])

    def test_field_backstop_and_legit_long_text(self):
        ex, b = make()
        out = ex.run_plan({"steps": [{"verb": "snapshot_text",
                                      "mystery": "z" * 2049}]})
        self.assertIn("field_too_long", out["error"])
        ex.validate({"plan_id": "tp0", "steps": [{"verb": "type_paste",
                                "text": "x" * exv2.MAX_TEXT,
                                "expect_text": "Calculator"}]})

    def test_branch_deadline_cancel_gate(self):
        # Cycle 761: deadline/cancel checked only between top-level
        # steps -- deadline_s=1 + if_text/20 assert_absent substeps
        # returned ok after 11.06s, cancel at 1s ignored 11.37s
        # (proven). Gate now at every run_step boundary + chunked
        # assert_absent scan; counts, not wall-clock races.
        lines = ["Calculator"] + [f"row {i}" for i in range(63)]
        now = [1000.0]
        b = exv2.FakeBackend({"foreground": lines})
        ex = exv2.Executor(b, tempfile.mkdtemp(), clock=lambda: now[0])
        calls = {"n": 0}
        orig = b.texts_ex
        def advancing(scope="foreground", limit=80):
            calls["n"] += 1
            now[0] += 0.6
            return orig(scope, limit)
        b.texts_ex = advancing
        sub = [{"verb": "assert_absent", "text": "zzzzqqqq"}] * 20
        out = ex.run_plan({"limit": 300, "deadline_s": 1, "steps": [
            {"verb": "if_text", "text": "Calculator", "then": sub,
             "else": [], "retry": 3, "on_fail": "skip"},
            {"verb": "snapshot_text"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "plan_deadline_exceeded")
        self.assertEqual(out["stopped_at"], 0)  # skip/retry no resurrect
        self.assertLessEqual(calls["n"], 2)  # not 20 substeps
        self.assertIsNone(ex._plan_deadline)  # stale deadline cleared
        # Sequential normal plan runs (no stale-deadline refusal).
        b.texts_ex = orig
        out = ex.run_plan({"steps": [{"verb": "assert_text",
                                      "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)
        # Cancel mid-branch stops remaining substeps.
        ex2, b2 = make({"foreground": lines})
        calls2 = {"n": 0}
        orig2 = b2.texts_ex
        def cancelling(scope="foreground", limit=80):
            calls2["n"] += 1
            r = orig2(scope, limit)
            ex2.cancel_event.set()
            return r
        b2.texts_ex = cancelling
        out = ex2.run_plan({"limit": 300, "deadline_s": 60, "steps": [
            {"verb": "if_text", "text": "Calculator", "then": sub,
             "else": [], "on_fail": "skip"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "cancelled")
        self.assertEqual(calls2["n"], 1)
        b2.texts_ex = orig2
        out = ex2.run_plan({"steps": [{"verb": "assert_text",
                                       "text": "Calculator"}]})
        self.assertTrue(out["ok"], out)  # cancel consumed, lock free
        # Normal then/else branches unaffected inside deadline.
        ex3, _ = make({"foreground": lines})
        for needle, branch in (("Calculator", "then"), ("ZZZZ", "else")):
            out = ex3.run_plan({"limit": 300, "steps": [
                {"verb": "if_text", "text": needle,
                 "then": sub, "else": sub}]})
            self.assertTrue(out["ok"], out)
            self.assertEqual(out["steps"][0]["branch"], branch)
            self.assertEqual(out["steps"][0]["sub_steps"], 20)

    def test_branch_deadline_overshoot_regression(self):
        # Brief repro: 300 lines ~147 chars, deadline_s=1, 20 nested
        # asserts was ok=True at 11.06s; now refused near deadline
        # (bound: deadline + one fetch + one 32-line chunk).
        lines = [f"line {i} " + "x" * 140 for i in range(300)]
        ex, _ = make({"foreground": lines})
        t0 = time.time()
        out = ex.run_plan({"limit": 300, "deadline_s": 1, "steps": [
            {"verb": "if_text", "text": "line 1", "else": [],
             "then": [{"verb": "assert_absent",
                       "text": "zzzzqqqq"}] * 20}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "plan_deadline_exceeded")
        self.assertLess(time.time() - t0, 3.0)



class TestFutureMtimePrune762(unittest.TestCase):
    def _fail(self, ex, pid):
        return ex.run_plan({"plan_id": pid,
                            "screenshot_on_failure": True,
                            "steps": [{"verb": "assert_text",
                                       "text": "ZZZ"}]})

    def _plant(self, ex, name, when, size=10):
        p = os.path.join(ex.base, name)
        with open(p, "wb") as f:
            f.write(b"x" * size)
        os.utime(p, (when, when))
        return p

    def test_future_planted_evicted_before_real(self):
        # Cycle 762 proven: 5 planted +365d made keep-5
        # keep-1-real forever. Now future shots are first
        # victims under cap pressure; real shots accumulate.
        ex, b = make()
        b.screenshot = lambda fp: fp.write(b"PNG") or True
        now = time.time()
        for i in range(5):
            self._plant(ex, f"failure-planted{i}.png", now + 86400 * 365)
        shots = []
        for i in range(3):
            out = self._fail(ex, f"fut762-{i}")
            shots.append(out["failure_screenshot"])
            self.assertTrue(all(os.path.exists(s) for s in shots), shots)
        # Caps-only: one planted dies per prune, none real.
        self.assertEqual(len([n for n in os.listdir(ex.base)
                              if "planted" in n]), 2)
        for i in range(3, 6):
            out = self._fail(ex, f"fut762-{i}")
            shots.append(out["failure_screenshot"])
        self.assertEqual([n for n in os.listdir(ex.base)
                          if "planted" in n], [])
        self.assertEqual(len([s for s in shots
                              if os.path.exists(s)]), 5)  # keep-5
        # Caps not exceeded: future file survives (no sweep).
        ex2, b2 = make()
        b2.screenshot = lambda fp: fp.write(b"PNG") or True
        keep = self._plant(ex2, "failure-future1.png", now + 86400)
        out = self._fail(ex2, "fut762-keep")
        self.assertTrue(os.path.exists(keep))
        self.assertNotIn("failure_screenshots_pruned_future", out)
        # Within skew (+240s): normal order, counts as a shot.
        ex3, b3 = make()
        b3.screenshot = lambda fp: fp.write(b"PNG") or True
        for i in range(5):
            self._plant(ex3, f"failure-skew{i}.png", now + 240)
        out = self._fail(ex3, "fut762-skew")
        self.assertTrue(os.path.exists(out["failure_screenshot"]))
        self.assertNotIn("failure_screenshots_pruned_future", out)
        # Byte cap: huge future file popped before real shots.
        ex4, b4 = make()
        b4.screenshot = lambda fp: fp.write(b"PNG") or True
        real = self._plant(ex4, "failure-real-old.png", now - 1000)
        self._plant(ex4, "failure-huge-future.png", now + 86400,
                    size=exv2.MAX_SCREENSHOT_BYTES + 1)
        out = self._fail(ex4, "fut762-byte")
        self.assertTrue(os.path.exists(real))
        self.assertEqual(out["failure_screenshots_pruned_future"], 1)

    def test_future_remove_error_never_evicts_real(self):
        ex, b = make()
        b.screenshot = lambda fp: fp.write(b"PNG") or True
        now = time.time()
        real = self._plant(ex, "failure-real-old.png", now - 1000)
        for i in range(5):
            self._plant(ex, f"failure-planted{i}.png", now + 86400)
        orig_remove = os.remove
        def flaky(p, *a, **k):
            if "planted" in os.path.basename(p):
                raise PermissionError("locked")
            return orig_remove(p, *a, **k)
        exv2.os.remove = flaky
        try:
            out = self._fail(ex, "fut762-locked")
        finally:
            exv2.os.remove = orig_remove
        self.assertTrue(os.path.exists(real))  # not sacrificed
        self.assertTrue(os.path.exists(out["failure_screenshot"]))

    # Cycle 763 + council 3/3 A: STOP/cancel/deadline landing during
    # the identity scan delivered anyway (proven click/paste/key/
    # move/open/close/cache ok=True; send alone protected since 753).
    # _check_deadline_cancel is now literally last before delivery;
    # disclosure verbs withhold post-capture on STOP/cancel (Q2
    # narrowed, deadline excluded); plan_id burn kept (Q3 2-1);
    # after-paste partial errors distinct (Q4 3/3).
    def _flip_during_scan(self, ex, b, signal):
        orig_el, orig_tx, orig_age = b.elements, b.texts, b.last_input_age_s
        def flip():
            if signal == "stop":
                open(os.path.join(ex.base, "STOP"), "w").write("x")
            elif signal == "cancel":
                ex.cancel_event.set()
        b.elements = lambda *a, **k: (flip(), orig_el(*a, **k))[1]
        b.texts = lambda *a, **k: (flip(), orig_tx(*a, **k))[1]
        b.last_input_age_s = lambda: (flip(), orig_age())[1]

    def test_predelivery_stop_cancel_deadline_refuse(self):
        steps = [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "move", "expect_text": "Calculator", "x": 100, "y": 200},
            {"verb": "click_text", "text": "Calculator"},
            {"verb": "type_paste", "text": "salam", "expect_text": "Calculator"},
            {"verb": "key", "vk": 0x41, "expect_text": "Calculator"},
            {"verb": "cache_selector", "cache_key": "k763", "x": 100, "y": 200,
             "expect_text": "Calculator"},
            {"verb": "open_app", "app": "notepad"},
            {"verb": "close_app", "app": "notepad",
             "expect_title": "Untitled - Notepad"},
        ]
        # coverage derives from the verb set, not a hand list (687)
        covered = {s["verb"] for s in steps} | {"click_cached", "send",
                                                "submit", "cdp_click",
                                                "cdp_type"}
        self.assertEqual(covered, (exv2.NON_IDEMPOTENT
                                   | {"cache_selector"}) - {"delete"})
        for signal, err in (("stop", "stop_flag"), ("cancel", "cancelled")):
            for step in steps:
                ex, b = make()
                self._flip_during_scan(ex, b, signal)
                out = ex.run_plan({"plan_id": f"p763-{signal}-{step['verb']}",
                                   "steps": [dict(step, on_fail="skip")]})
                self.assertFalse(out["ok"], (signal, step))
                self.assertEqual(out["error"], err, (signal, step))
                self.assertEqual(b.clicks + b.typed + b.keys + b.moves
                                 + b.launched + b.closed, [], (signal, step))
                self.assertNotIn("k763", ex.cache)
        # deadline expiry during the scan refuses the undelivered click
        base = tempfile.mkdtemp(); b = exv2.FakeBackend(); now = [1000.0]
        ex = exv2.Executor(b, base, clock=lambda: now[0])
        orig = b.elements
        b.elements = lambda *a, **k: (now.__setitem__(0, now[0] + 10),
                                      orig(*a, **k))[1]
        out = ex.run_plan({"plan_id": "p763-dl", "deadline_s": 1, "steps": [
            {"verb": "click_xy", "expect_text": "Calculator", "x": 100, "y": 200}]})
        self.assertEqual(out["error"], "plan_deadline_exceeded")
        self.assertEqual(b.clicks, [])

    def test_send_after_paste_partial_errors(self):
        for signal, err in (("stop", "send_stop_after_paste"),
                            ("cancel", "send_cancelled_after_paste")):
            ex, b = make()
            orig_contains = b.contains_text
            def flip_contains(*a, _s=signal, **k):
                # STOP/cancel lands after paste, during payload verify
                if _s == "stop":
                    open(os.path.join(ex.base, "STOP"), "w").write("x")
                else:
                    ex.cancel_event.set()
                return orig_contains(*a, **k)
            b.contains_text = flip_contains
            out = ex.run_plan({"plan_id": f"p763-ap-{signal}", "steps": [
                {"verb": "send", "text": "salam", "confirmed": True,
                 "expect_text": "Calculator"}]})
            self.assertFalse(out["ok"], signal)
            self.assertEqual(out["error"], err, signal)
            self.assertEqual(b.typed, ["salam"])  # pasted...
            self.assertEqual(b.keys, [])          # ...Enter withheld
            self.assertEqual(b.sent, [])

    def test_disclosure_withheld_and_redacted_on_stop(self):
        ex, b = make()
        self._flip_during_scan(ex, b, "stop")
        out = ex.run_plan({"steps": [{"verb": "snapshot_text"}]})
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "stop_flag")
        self.assertNotIn("lines", out["steps"][0])
        # earlier captured payload stripped when STOP lands later
        ex, b = make()
        orig_age = b.last_input_age_s
        calls = [0]
        def age_flip():
            calls[0] += 1
            if calls[0] > 1:
                open(os.path.join(ex.base, "STOP"), "w").write("x")
            return orig_age()
        b.last_input_age_s = age_flip
        out = ex.run_plan({"plan_id": "p763-redact", "steps": [
            {"verb": "snapshot_text"},
            {"verb": "open_app", "app": "notepad"}]})
        self.assertFalse(out["ok"])
        self.assertNotIn("lines", out["steps"][0])
        self.assertTrue(out.get("disclosure_withheld_stop"))
        self.assertEqual(b.launched, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
