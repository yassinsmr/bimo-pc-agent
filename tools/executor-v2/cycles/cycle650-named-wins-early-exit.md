# Cycle 650 — named-scope _wins early exit (2026-12-22T17:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 4.5h STALL>2h). No new PC evidence since 649 (pc-tool/ newest 16:53Z,
own files); re-gate not run, auto_id fix 645 not applied on PC in evidence.
Heads ls-remote (absolute SSH paths): public a7d4a56, private frozen
2fcb409. No push (executor local in pc-tool/).

Seventh local GUI cut: `_wins(named scope)` built
`[w for w in wins if needle in w.window_text().lower()][:2]` — paying a
UIA window_text() call for EVERY top-level window before slicing to two.
read_window (title_hint scope) and any named-scope verb therefore cost
more with every open window even when the match was first. Now the scan
breaks at the 2nd match. Identical result: same enumeration order, same
first two matches, same window_not_found (full scan still paid when none
match, and when only one matches). One disclosed difference: a
window_text() exception on a window after the 2nd match no longer
propagates — it was never part of the returned result.

Gate sheet, runner, criteria unchanged; no safety check weakened.

Evidence: py_compile OK; direct run test-executor-v2.py 52/52 (3 new
TestNamedWinsEarlyExit: 3 window_text calls not 53 when matches are
1st+3rd; no-match scans all + raises; single match scans all). First run
errored 3/3 on missing `types` import in the new test helper — fixed in
the test, not the executor. Secret scan clean. Mock only — no
pass/parity claim before re-gate same sheet on PC (ratio still 0.742
FAIL).
