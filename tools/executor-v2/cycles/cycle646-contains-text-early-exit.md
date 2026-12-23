# Cycle 646 — executor v2 presence-scan early exit (2026-12-22T15:22Z, trial day 5)

Ready item worked first: executor v2 GUI fix + re-gate (ready 12:52Z, age
2.5h at check — STALL recorded, night audio by name+duration). No new
PC evidence since 645 (pc-tool/ newest still 14:53Z auto_id fix;
re-gate not run, auto_id fix not yet applied on PC in evidence).

## Lever taken (local, third GUI cut after 642 launch-focus, 643 title)
Every presence check paid a full texts() materialisation: up to 80
unique lines, one window_text() per descendant, even when the needle
was the second element. Callers: _expect (send/Enter/click_cached/
assert_text), wait_for_text non-title scan, if_text, send payload check.

Fix in ~/workspace/pc-tool/bimo-executor-v2.py:
- WindowsBackend.contains_text(scope, needle, limit): early-exit scan,
  result identical to any(needle in t for t in texts(scope, limit)) —
  title first, deduped, needle checked against 160-char truncation,
  descendant scan bounded by limit, unique-line bound limit.
  Fail-closed preserved (PlanError foreground/window, uia_unavailable).
- FakeBackend.contains_text delegates to texts (mock semantics same).
- 4 call sites switched; sheet, runner, criteria untouched; no safety
  check weakened (same proof, less scanning). click_text unchanged
  (ambiguity check needs all matches).

## Evidence
- test-executor-v2.py 40/40 (3 new TestContainsTextEarlyExit: stops at
  first descendant — 1 window_text call vs 79; miss bounded by limit;
  title match; needle past 80 descendants invisible to BOTH
  contains_text and texts — equivalence documented). Mock, not PC timing.
- py_compile OK; secret scan clean.
- Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged,
  private frozen 2fcb409. No push (executor local in pc-tool/).

## Honest state
Execution disabled, shadow frozen, glass unproven, links 12/11, gate
ratio still 0.742 FAIL until re-gate same sheet on PC. Not
complete/integrated. No progress-page update (no part % changed).
Next (647): main session applies auto_id fix + shadow re-run and/or
executor v2 re-gate same sheet on PC; verify exact head before stacking.
Queue: 18 ready, oldest stall 329 ~136.5h.
