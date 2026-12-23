# Cycle 644 — shadow/safe-act evidence verification (2026-12-22T14:22Z)

Scope: oldest ready item = executor v2 GUI fix + re-gate (ready 2026-12-22T12:52Z).
No new gate-results file since 643; re-gate NOT run in evidence. Main session instead
ran pc_speed_tool line on the PC (separate from bimo-executor-v2.py; do not conflate).

## Raw evidence read
- ~/workspace/pc-tool/shadow-test-2026-12-22-results-run1.json (13:58:48)
- ~/workspace/pc-tool/shadow-test-2026-12-22-results.json (13:59:44, run 2)
- ~/workspace/pc-tool/safe-act-test-2026-12-22-results.json (14:10:47)
- Runners: shadow-v06-runner.py, safe-act-runner.py (pc_speed_tool.py not in workspace)

## Independently recomputed (python statistics.median on all_ms)
- snapshot_ms median 153.94 = claimed; min 147.04 max 159.55; 57 elements, not truncated
- find_by_name_cold median 117.13 = claimed (max 937.17 outlier)
- find_by_name_cached median 98.45 = claimed (max 357.88)
- wait_text_targeted_by_name median 107.34 = claimed
- shadow plan total 282.978 vs steps sum 280.002 (overhead ~3ms, plausible)
- safe-act plan total 239.969 vs steps sum 239.052 (validate 0.842 inside)

## Findings
1. BROKEN PATH: find_by_automation_id ok=false in run 2, same TypeError as run 1 crash:
   IUIA.build_condition() got unexpected keyword 'auto_id' (pywinauto 0.6.9 descendants
   kwarg). Name-based find works; automation-id find does not. Fix belongs to
   pc_speed_tool.find() on PC (kwargs mapping), not done here (file not in workspace).
2. Safe-act proven once: Calculator Seven invoke click, display "Display is 0" ->
   "Display is 7" via diff, same pid/handle after, calculator closed, stages_complete.
   Supervisor stop reply ok but returncode 1 (shadow run supervisor_exit 0) — named,
   not explained by evidence.
3. exe path in both results: C:\Users\test\Documents\BIMO\venv-pywinauto\... — profile
   name "test" differs from recorded local account (name withheld); flagged for main
   session to confirm, no conclusion drawn here.
4. Executor v2 fixes 642+643 still undeployed/unproven on PC; gate ratio still 0.742
   fail until re-gate same sheet. Shadow/safe-act numbers are pc_speed_tool timings,
   not gate evidence, no parity claim.

Heads ls-remote: public a7d4a56, private frozen 2fcb409 (tag peels to 2fcb409). No push.
Execution disabled, shadow frozen, glass unproven, links 12/11, not complete/integrated.
