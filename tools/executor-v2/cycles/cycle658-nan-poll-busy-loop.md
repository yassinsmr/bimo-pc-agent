# Cycle 658 — NaN poll busy-loop (2026-12-22T21:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 8.5h STALL>2h, oldest stall 329 age 142.6h).
No new PC evidence since 657 (pc-tool/ newest was own 657 files 20:55);
re-gate not run, auto_id fix 645 not applied on PC in evidence. Heads
ls-remote (absolute SSH paths): public a7d4a56, private frozen 2fcb409.
No push (executor local in pc-tool/).

Defect proven before fixing: wait_for_text poll_s=NaN passed validation
(every NaN comparison is False, so the poll<0.05 check never fired;
Python json.loads accepts the NaN literal, so it is reachable over
HTTP). Event.wait(nan) returns instantly, so the poll nap vanished and
the wait busy-looped: 76,820 contains_text scans in 0.3s vs 7 at
poll_s=0.05 (inf poll: 2 scans, capped by 657). On the real PC each
scan is a UIA traversal — a CPU burn against the performance budget,
worst during a game. Sibling float fields (deadline, ms, x/y,
timeout_s) already reject NaN via range checks; poll was the hole.

Fix: validation rejects non-finite poll_s (math.isfinite); run_step
also falls back to 0.05 if a non-finite poll ever reaches it (defense
in depth). Gate sheet, runner, criteria unchanged; no safety check
weakened.

Evidence: py_compile OK; direct run test-executor-v2.py 77/77 (3 new
TestNonFinitePoll: NaN rejected before any scan, inf rejected, finite
poll scan count unchanged); secret scan clean. Mock only — no
pass/parity claim before re-gate same sheet on PC (ratio still 0.742
FAIL). Remaining lever unchanged: PC re-gate applying cuts
642+643+645+646+647+648+649+650+651+652+653+654+655+656+657+658
together. Execution disabled, shadow frozen, glass unproven; links
12/11; not complete/integrated. No progress-page update (no part %
changed).
