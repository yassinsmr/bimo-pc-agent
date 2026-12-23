# Cycle 649 — texts_ex early exit (2026-12-22T16:52Z, trial day 5)

Ready-queue gate first: 18 ready; GUI fix + re-gate (ready 12:52Z, age
4.0h, STALL>2h) worked first; oldest stall 329 ~138.0h. Heads ls-remote
(absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409.
No push (executor local in pc-tool/). No new PC evidence since 648
(pc-tool/ newest our own 16:23Z edits); re-gate not run, auto_id fix 645
not applied on PC in evidence. Gate ratio still 0.742 FAIL; no
pass/parity claim.

## Sixth local GUI cut: texts_ex (assert_absent scan)
texts_ex scanned up to 3000 descendants even after `out` filled to limit
and truncation was already proven — the remaining window_text() calls
could change neither return value (appends need len(out) < limit;
truncated only latches True). Now: break at first overflow, skip later
windows' descendants. Preserved exactly: later window titles still read
and appended even past limit (original semantics), and the scanned>=3000
cap still forces a full scan when out is not full (duplicate-only trees
still report truncated=True via the cap).

## Evidence
- py_compile OK both files.
- Direct run: Ran 49 tests OK (46 previous + 3 new TestTextsExEarlyExit:
  80 window_text calls not 3000 when full+truncated, identical lines;
  duplicate-only 3000 still fully scanned and truncated via cap; second
  window title still appended past limit, its descendants skipped).
- Secret scan of changed file clean (token mechanism names only).
- Mock only — not PC timing. No progress-page update (no part % changed).
