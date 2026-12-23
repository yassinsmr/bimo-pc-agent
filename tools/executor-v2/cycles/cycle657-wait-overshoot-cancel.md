# Cycle 657 — wait overshoot + cancel responsiveness (2026-12-22T20:52Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready-queue-check.py:
18 ready, GUI item age 8.0h STALL>2h, oldest stall 329 ~142h). No new
PC evidence since 656 (pc-tool/ newest was own 656 files 20:25);
re-gate not run, auto_id fix 645 not applied on PC in evidence. Heads
ls-remote (absolute SSH paths): public a7d4a56, private frozen 2fcb409.
No push (executor local in pc-tool/).

Defects proven before fixing (timing proof script):
- wait_for_text timeout_s=0.2, poll_s=2 took 2.0s: poll_s has no upper
  bound in validation and the poll sleep ran a full poll past the
  wait's own deadline (10x overshoot), ignoring cancel meanwhile.
- wait_ms 3000 with cancel at 0.1s took the full 3.0s: plain sleep
  ignored cancel (up to 10s by validation cap).
- Cancel during retry backoff only delayed the retry: the next attempt
  still ran after a cancel (code inspection; same sleep pattern).

Fix: poll nap capped at remaining deadline and waits on cancel_event;
wait_ms waits on cancel_event and fails cancelled; retry backoff waits
on cancel_event and a cancel there stops the retry with
error=cancelled; a cancelled step never takes the on_fail=skip path.
Gate sheet, runner, criteria unchanged; no safety check weakened —
cancel is strictly stronger.

Evidence: py_compile OK; direct run test-executor-v2.py 74/74 (4 new
TestWaitOvershootCancel); secret scan clean (stdlib secrets module
only). Mock only — no pass/parity claim before re-gate same sheet on
PC (ratio still 0.742 FAIL). Remaining lever unchanged: PC re-gate
applying cuts 642+643+645+646+647+648+649+650+651+652+653+654+655+
656+657 together. Execution disabled, shadow frozen, glass unproven;
links 12/11; not complete/integrated. No progress-page update (no part
% changed).
