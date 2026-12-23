# Cycle 651 — full result skips later-window traversal (2026-12-22T17:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 5.0h STALL>2h). No new PC evidence since 650 (pc-tool/ newest was own
17:24Z files); re-gate not run, auto_id fix 645 not applied on PC in
evidence. Heads ls-remote (absolute SSH paths): public a7d4a56, private
frozen 2fcb409. No push (executor local in pc-tool/).

Eighth local GUI cut: texts() and elements() entered descendant traversal
for every later window even when the result was already full — the inner
loop broke on its first iteration, but only after iter_descendants setup
+ first UIA step per window (scope=all = up to 12 windows). Now texts()
continues to the next window (titles still read and appended past limit,
exactly as before) and elements() breaks, both without starting
traversal. Identical results.

Gate sheet, runner, criteria unchanged; no safety check weakened.

Evidence: py_compile OK; direct run test-executor-v2.py 55/55 (3 new
TestFullResultSkipsTraversal: texts full -> later iter_descendants never
called, title past limit kept; elements full -> same; not-full still
scans later windows). Secret scan clean. Mock only — no pass/parity
claim before re-gate same sheet on PC (ratio still 0.742 FAIL).
