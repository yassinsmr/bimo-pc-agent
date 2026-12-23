# Cycle 645 — pc_speed_tool auto_id fix ready (2026-12-22T14:52Z, trial day 5)

Ready item worked first: executor v2 GUI fix + re-gate (ready 12:52Z, age 2.0h
at start — stall threshold crossed, recorded). Re-gate still not run in
evidence (no new gate-results since 641; main session on PC doing desktop/
program work, proofs 14:30-14:39Z). This cycle took 644's named next lever:
fix the broken find_by_automation_id path. pc_speed_tool.py itself lives on
the PC (not in workspace), so the fix is delivered ready-to-apply, not
applied here — no claim it runs on the PC yet.

## Root cause (verified in pywinauto 0.6.9 wheel source, pip download)
- UIAElementInfo.descendants(**kwargs) -> IUIA.build_condition(process,
  class_name, title, control_type, content_only). No auto_id parameter
  exists; passing it is the TypeError seen in shadow run 1 (crash) and
  run 2 (ok=false, 104.85ms).
- auto_id is only accepted by findwindows.find_elements / child_window,
  and findwindows.py:266-267 filters in Python after gathering — not a
  server-side condition, plus child_window magic-lookup overhead.

## Fix delivered: ~/workspace/pc-tool/pc-speed-tool-autoid-fix.py
find_by_automation_id(win, automation_id, control_type=None):
1. Fast path (guarded): raw UIA CreatePropertyCondition on
   UIA_AutomationIdPropertyId (+ control_type AndCondition), FindFirst
   in descendants scope; any error falls through, never fails the find.
2. Portable path: win.descendants(control_type=...) server-side narrow,
   then filter element_info.automation_id in Python (findwindows
   semantics without magic lookup).
Drop-in: WindowsBackend.find() calls this when automation_id is given;
name path unchanged. No safety check touched (read-only find).

## Evidence
- Mock self-test in the file passes: descendants rigged to reject
  auto_id exactly like 0.6.9; hit/miss/no-control-type all correct.
  Mock proves logic, NOT PC timing.
- py_compile OK; secret scan clean.
- Executor v2 regression re-run: test-executor-v2.py 37/37 OK (642+643
  fixes intact, still undeployed, gate ratio still 0.742 fail).
- Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged,
  private frozen 2fcb409 (tag peels to 2fcb409). No push.

## Honest state
Execution disabled, shadow frozen, glass unproven, links 12/11, not
complete/integrated. No progress-page update (no part % changed).
Next (646): main session applies auto_id fix on PC + re-runs shadow
find_by_automation_id (expect ok=true + timing), and/or re-gate
executor v2 same sheet; verify exact head before stacking.
Queue: 18 ready, oldest stall 329 ~136h (night audio by name+duration).
