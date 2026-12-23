# Cycle 648 — click_text scan + test-guard defect (2026-12-22T16:22Z, trial day 5)

Ready-queue gate first: 18 ready; GUI fix + re-gate (ready 12:52Z, age 3.5h,
STALL>2h) worked first; oldest stall 329 ~137.5h. Heads ls-remote (absolute
SSH paths): public a7d4a56 unchanged, private frozen 2fcb409. No push
(executor local in pc-tool/). No new PC evidence since 647 (pc-tool/ newest
15:54Z ganter-icon.ps1, main session); re-gate not run, auto_id fix 645 not
applied on PC in evidence. Gate ratio still 0.742 FAIL; no pass/parity claim.

## Fifth local GUI cut: click_text
click_text filtered elements(scope, limit), which pays window_text() +
rectangle() + control_type (UIA calls) for every text-bearing descendant
(up to limit) even though only matches are clicked and ambiguity needs
only 2. New WindowsBackend.find_text_elements(scope, needle, limit,
max_matches): identical matches to the old filter (same _iter_desc limit
bound, same 160-char truncation in the match test, rectangle()-raising
elements skipped exactly as in elements()), but rectangle()/control_type
paid only for matches and scan stops at max_matches (1 with `first`, else
2). FakeBackend delegates via elements(). Sheet/runner/criteria unchanged;
ambiguity refusal unchanged (proven by test). snapshot_elements untouched.

## Defect found + fixed: test guard placement
test-executor-v2.py had `if __name__ == "__main__"` mid-file (line ~361):
direct `python3 test-executor-v2.py` silently ran only the 37 pre-guard
tests and exited OK; the 646/647 test classes after the guard ran only
under `python3 -m unittest`. Guard moved to end of file.

## Evidence
- py_compile OK both files.
- Direct run now: Ran 46 tests OK (43 previous + 3 new TestClickTextScan:
  rectangle paid once not 79 on single match; ambiguity scan stops after
  2 window_text calls; match past 80-descendant bound invisible to both
  old and new paths; ambiguous click_text still refused, no click).
- Secret scan of changed files clean (stdlib `secrets` module + test
  fixtures only).
- Mock only — not PC timing. No progress-page update (no part % changed).
