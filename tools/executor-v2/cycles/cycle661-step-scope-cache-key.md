# Cycle 661 — step scope + cache_key validation (2026-12-22T22:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 10.0h STALL>2h, oldest stall 329 ~144h).
No new PC evidence since 660; re-gate not run, auto_id fix 645 not
applied on PC in evidence. Heads ls-remote (absolute SSH paths):
public a7d4a56 unchanged, private frozen 2fcb409. No push (executor
local in pc-tool/).

Defects proven before fixing (proof script, FakeBackend):
1. click_xy optional cache_key never validated: cache_key=["bad"]
   clicked (5,6) first, then cache_put raised "unhashable type" --
   step reported failure after the click landed; a replay under a
   new plan_id would click twice.
2. click_xy cached under the plan scope, ignoring its step scope:
   cached with scope "Settings", stored "foreground", so the
   same-scope click_cached then failed cache_scope_mismatch.
3. key-Enter and send/submit verified expect_text in the plan scope,
   ignoring the step scope: a send naming scope "Settings" pasted
   and Entered when expect_text existed only in the foreground
   (sent=['hi']); conversely a correct step-scope send was refused.

Fix: any cache_key present must be a non-empty string at validation
(before any step runs); click_xy caches under its step scope;
key-Enter and send/submit (both expects + payload check) honour the
step scope like assert/wait/click_text/click_cached. Gate sheet,
runner, criteria unchanged; checks only narrow/fail closed.

Evidence: proof script now refused pre-click (step_0_bad_cache_key,
no clicks), same-scope cache+click works, wrong-scope send refused
with nothing typed/sent; py_compile OK; direct run
test-executor-v2.py 90/90 (5 new TestStepScopeAndCacheKey); secret
scan clean. Mock only — no pass/parity claim before re-gate same
sheet on PC (ratio still 0.742 FAIL). Remaining lever unchanged: PC
re-gate applying cuts 642+643+645+646+647+648+649+650+651+652+653+
654+655+656+657+658+659+660+661 together. Execution disabled, shadow
frozen, glass unproven; links 12/11; not complete/integrated. No
progress-page update (no part % changed). Capsule 660 marker was
missing at head (659) — restored in the 661 marker.
