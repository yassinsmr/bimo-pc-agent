# Cycle 653 — contains_text later-title divergence fixed (2026-12-22T18:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 6.0h STALL>2h). No new PC evidence since 652 (pc-tool/ newest was own
652 files); re-gate not run, auto_id fix 645 not applied on PC in evidence.
Heads ls-remote (absolute SSH paths): public a7d4a56, private frozen
2fcb409 (tag pre-public-merge-2026-12-13 present). No push (executor
local in pc-tool/).

Defect proven before fixing (mock windows, limit=2): texts("all",2)
returned ['One','a','needle title'] — later titles append past limit
(cycle 651) — but contains_text("all","needle",2) returned False: it
returned False the moment the seen-set filled, never checking later
window titles. That broke its stated equivalence
any(needle in t for t in texts(scope, limit)) and could false-negative
wait/assert/expect on multi-window scopes (named scope = 2 windows,
all = up to 12).

Fix: a full seen-set now skips descendant traversal (descendants of a
full window cannot enter texts()) and continues to later window titles
instead of returning False; descendant loop breaks at the limit instead
of returning. Same results as texts() in all cases, fewer UIA calls
when full. Gate sheet, runner, criteria unchanged; no safety check
weakened (presence proof strictly strengthened).

Evidence: py_compile OK; direct run test-executor-v2.py 61/61 (3 new
TestContainsLaterTitlePastLimit: later title found with 0 descendant
yields, descendant-only needle past limit still False in both, not-full
later window still scanned). Secret scan clean. Mock only — no
pass/parity claim before re-gate same sheet on PC (ratio still 0.742
FAIL). Remaining lever unchanged: PC re-gate applying cuts
642+643+645+646+647+648+649+650+651+652+653 together.
