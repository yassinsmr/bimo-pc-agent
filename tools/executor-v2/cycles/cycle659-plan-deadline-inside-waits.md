# Cycle 659 — plan deadline enforced inside waits (2026-12-22T21:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 9.0h STALL>2h, oldest stall 329 age 143.0h).
No new PC evidence since 658; re-gate not run, auto_id fix 645 not
applied on PC in evidence. Heads ls-remote (absolute SSH paths):
public a7d4a56 unchanged, private frozen 2fcb409. No push (executor
local in pc-tool/).

Defect proven before fixing: deadline_s was only checked between
steps. wait_ms 2000 inside deadline_s=1 ran the full 2.0s and reported
ok=True; wait_for_text timeout_s=2 inside deadline_s=1 waited the full
2.0s. A wait_for_text at the 120s cap could overrun a 1s plan deadline
by 119s, and a retry could start past the deadline unseen.

Fix: _run_plan_locked stores the plan deadline; wait_ms caps its nap
at the remaining plan time and fails plan_deadline_exceeded past it;
wait_for_text's effective deadline is min(own timeout, plan deadline)
with the error named plan_deadline_exceeded when the plan cap bites;
a retry never starts past the deadline; deadline failure never
on_fail-skips (same rule as cancel, 657). Gate sheet, runner,
criteria unchanged; no safety check weakened.

Evidence: py_compile OK; direct run test-executor-v2.py 81/81 (4 new
TestPlanDeadlineInsideWaits: wait_ms capped, wait_for_text capped,
deadline never skips, waits inside deadline unchanged); secret scan
clean. Mock only — no pass/parity claim before re-gate same sheet on
PC (ratio still 0.742 FAIL). Remaining lever unchanged: PC re-gate
applying cuts 642+643+645+646+647+648+649+650+651+652+653+654+655+656+
657+658+659 together. Execution disabled, shadow frozen, glass
unproven; links 12/11; not complete/integrated. No progress-page
update (no part % changed).
