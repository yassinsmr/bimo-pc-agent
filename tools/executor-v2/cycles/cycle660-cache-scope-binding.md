# Cycle 660 — selector-cache scope binding enforced (2026-12-22T22:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 9.5h STALL>2h, oldest stall 329 age 143.5h).
No new PC evidence since 659; re-gate not run, auto_id fix 645 not
applied on PC in evidence. Heads ls-remote (absolute SSH paths):
public a7d4a56 unchanged, private frozen 2fcb409. No push (executor
local in pc-tool/).

Defect proven before fixing: the selector cache claimed scope binding
("bound to scope + expiry") but cache_get never checked it. Coords
cached under scope "Settings" (999,888) were clicked by a foreground
plan whose expect_text matched, and click_cached ignored its own step
scope (expect_text checked in the plan scope). A cached click could
land on another window's coords while every check reported ok.

Fix: cache_get(key, scope) fails closed with cache_scope_mismatch
(entry kept for a later same-scope plan); click_cached honours the
step scope for both expect_text and the cache check, like
assert/wait/click_text; non-string/empty scope rejected at validation
(plan and step). Gate sheet, runner, criteria unchanged; no safety
check weakened — the click surface only narrows.

Evidence: proof script now refused (cache_scope_mismatch, no click);
py_compile OK; direct run test-executor-v2.py 85/85 (4 new
TestCacheScopeBinding: cross-scope refused, same-scope via step scope
works, expect checked in step scope, bad scope type rejected); secret
scan clean. Mock only — no pass/parity claim before re-gate same sheet
on PC (ratio still 0.742 FAIL). Remaining lever unchanged: PC re-gate
applying cuts 642+643+645+646+647+648+649+650+651+652+653+654+655+656+
657+658+659+660 together. Execution disabled, shadow frozen, glass
unproven; links 12/11; not complete/integrated. No progress-page
update (no part % changed).
