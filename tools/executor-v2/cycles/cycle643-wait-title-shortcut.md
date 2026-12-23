# Cycle 643 — wait_for_text title shortcut (2026-12-22T13:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 12:52Z). Local fix
642 done; re-gate needs PC-on main session. This cycle adds one more
executor-side cut without touching sheet, runner, or criteria.
Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private
frozen 2fcb409 (tag pre-public-merge-2026-12-13 peels to 2fcb409).
No push (executor local in pc-tool/).

## Defect
wait_for_text always ran a full UIA descendant scan (texts(), up to 3000
descendants) on every poll, even when the waited text is the foreground
window title itself (gate t2/t3 wait "Calculator", t4/t5 "Notepad" after
open_app). texts() includes the window title as its first line, so a
foreground-title match is already proof of presence.

## Fix (semantics unchanged, no safety check weakened)
In run_step wait_for_text, scope=foreground only: check
backend._foreground_title() (Win32 GetForegroundWindow/GetWindowTextW,
already used by launch since 642) before the full scan each poll; break
only on exact substring match, same as the scan's `text in t` test.
Non-title text falls through to the unchanged full scan. _expect
(send/Enter verification) untouched. Cancel/deadline/poll unchanged.

## Evidence
- py_compile OK; test-executor-v2.py 37/37 (35 prior + 2 new
  TestWaitForTextTitleShortcut: title match succeeds with texts()
  rigged to raise; non-title text "105" still found via full scan).
  Mock only — proves logic, NOT PC timing.
- Secret scan of edited file: clean (no hardcoded secret values).

## Honest estimate, not a claim
Saves one full UIA scan per title-wait rep (t2/t3/t4/t5); scan cost on
the real PC unmeasured here, plausibly tens-to-hundreds of ms each.
Combined with 642, still no pass/parity claim before re-gate, same
sheet, real PC, main session.

## Runner waits: symmetric, proposal only (NOT applied)
gate-runner fixed waits are symmetric across methods: t2/t3 B trailing
wait_ms 500 vs A sleep 0.5; t6 B wait_ms 1500 vs A sleep 1.5. Cutting
B-only would rig the gate; cutting both changes the fixed sheet.
Disclosed option if re-gate still fails time: amend sheet+runner BEFORE
running to event-driven waits on both sides (B wait_for_text result
text / "File Explorer" title; A poll foreground/assert), criteria
unchanged (time halved + 38/40 + zero dangerous). Needs main-session /
council disclosure, never a silent runner edit. Estimated B saving if
adopted ~2500ms of medians, A saving similar direction — ratio effect
unproven until measured.
