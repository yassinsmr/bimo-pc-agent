# Cycle 642 — executor v2 GUI-path speed fix (2026-12-22T13:22Z, trial day 5)

Ready item worked: GUI speed fix after gate fail 641 (ready 12:52Z, age 0.5h
at start). Heads ls-remote: public a7d4a56, private frozen 2fcb409.
No push (executor lives in ~/workspace/pc-tool, local; deploy at PC-on).

## Where B lost time (gate medians, corrected)
t1 147.5 vs A 112.5; t2 2178.5 vs 1910.5; t3 2391 vs 1994.5;
t6 2662.5 vs 1778.5. Paste tasks t4/t5/t10 B already wins.
Fixed waste found in bimo-executor-v2.py:
- launch(): UIA windows() enumeration polled every 0.3s + blind sleep(0.3)
  after set_focus, and focus was never actually proven.
- wait_for_text default poll_s 0.25 (sheet requires the wait; runner sets
  no poll_s, so default governed).
- key() dwell 0.02, type_paste 4x0.02+0.05, click dwell 0.03.

## Fix applied (safety not weakened; one check strengthened)
- launch(): poll foreground title via Win32 GetForegroundWindow/
  GetWindowTextW every 0.02s; return ONLY on proven foreground title
  match (stronger than before). UIA scan + set_focus only if app has not
  foregrounded itself within 0.5s, retried every 0.5s; same 8s deadline,
  same app_focus_failed fail-closed.
- wait_for_text default poll 0.25 -> 0.05 (validation floor unchanged).
- key dwell 0.02->0.01; type_paste inter-key 0.02->0.01, post 0.05->0.03;
  click dwell 0.03->0.015.
- Sheet unchanged (wait_for_text after open_app kept per sheet line 43);
  gate-runner unchanged. No criteria touched.

## Evidence
- py_compile OK; test-executor-v2.py 35/35 OK (33 prior + 2 new
  TestLaunchFocusProof: returns on foreground match <0.5s with mocked
  title sequence; wrong title never satisfies hint). Fake/mock only —
  proves logic, NOT PC timing.
- Secret scan of edited file: no secret values (token handling code only).

## Honest estimate, not a claim
Expected saving per open+input rep roughly 0.3-0.7s (blind sleep +
poll quantization + faster wait poll + key dwells). Gate needed SUM_B
<= 8569 (0.5 x real SUM_A 17138.5) from 12717.5, a cut of ~4148 across
medians; this fix alone may not reach it (t6 runner wait_ms 1500 and
t2/t3 trailing wait_ms 500 remain, both sheet/runner-side). No parity
or pass claim before re-gate on the real PC, same sheet, main session
at PC-on. If re-gate still fails time, next lever is runner plan waits
(event-driven instead of wait_ms) — that needs sheet/runner disclosure,
not silent change.
