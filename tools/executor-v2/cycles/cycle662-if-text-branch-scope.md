# Cycle 662 — if_text branch scope (2026-12-22T23:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 10.5h STALL>2h, oldest stall 329 age 144.5h).
No new PC evidence since 661; re-gate not run, auto_id fix 645 not
applied on PC in evidence. Heads ls-remote (absolute SSH paths):
public a7d4a56 unchanged, private frozen 2fcb409. No push (executor
local in pc-tool/).

Defect proven before fixing (proof script, FakeBackend): if_text branch
steps inherited the PLAN scope, not the if_text step scope. An if_text
naming scope "Settings" ran its branch in the foreground:
- branch assert_text of foreground-only text PASSED (false pass);
- branch assert_text of Settings-only text FAILED expect_text_mismatch
  (false fail); branch snapshot likewise read the foreground.

Fix: branch steps run under the if_text effective scope; a sub-step's
own explicit scope still overrides. Gate sheet, runner, criteria
unchanged; checks only narrow to the named window.

Evidence: proof script now refuses the false pass and passes the
correct-scope assert; py_compile OK; direct run test-executor-v2.py
94/94 (4 new TestIfTextBranchScope); secret scan clean (only doc/test
mentions). Mock only — no pass/parity claim before re-gate same sheet
on PC (ratio still 0.742 FAIL). Remaining lever unchanged: PC re-gate
applying cuts 642+643+645+646+647+648+649+650+651+652+653+654+655+656+
657+658+659+660+661+662 together. Execution disabled, shadow frozen,
glass unproven; links 12/11; not complete/integrated. No progress-page
update (no part % changed).
