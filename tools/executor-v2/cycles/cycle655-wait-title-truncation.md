# Cycle 655 — wait_for_text title-shortcut truncation divergence fixed (2026-12-22T19:55Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 7.0h STALL>2h, ready-queue-check.py: 18 ready, oldest stall 329
~141.0h). No new PC evidence since 654 (pc-tool/ newest was own 654
files 19:24-19:25); re-gate not run, auto_id fix 645 not applied on PC
in evidence. Heads ls-remote (absolute SSH paths): public a7d4a56,
private frozen 2fcb409 (tag pre-public-merge-2026-12-13 present).
No push (executor local in pc-tool/).

Defect proven before fixing (mock, needle="needle"):
- title="x"*160+"needle": contains_text=False but wait_for_text ok.
- title="x"*158+"needle" (straddling): contains_text=False, wait ok.
- title="Calculator needle": both True (legit shortcut).
Root: cycle 643 shortcut searched the FULL foreground title, while
texts()/contains_text() truncate every line to 160 chars — the wait
could pass on text no snapshot shows and assert_text then rejects;
a wait gate before input verbs was fail-open past char 160.

Fix: shortcut searches (title or "")[:160] only; past/straddle falls
through to the full contains_text scan (fail-closed). Gate sheet,
runner, criteria unchanged; no safety check weakened.

Evidence: proof script both divergences now time out, within-160
still passes; py_compile OK; direct run test-executor-v2.py 67/67
(3 new TestWaitTitleTruncation: past-160 timeout, straddle timeout,
within-160 still skips scan). Secret scan clean. Mock only — no
pass/parity claim before re-gate same sheet on PC (ratio still 0.742
FAIL). Remaining lever unchanged: PC re-gate applying cuts
642+643+645+646+647+648+649+650+651+652+653+654+655 together.
Execution disabled, shadow frozen, glass unproven; links 12/11;
not complete/integrated. No progress-page update (no part % changed).
