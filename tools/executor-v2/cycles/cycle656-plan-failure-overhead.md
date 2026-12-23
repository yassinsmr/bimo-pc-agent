# Cycle 656 — plan failure overhead + observe-before guard (2026-12-22T20:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 7.5h STALL>2h, ready-queue-check.py: 18 ready, oldest stall 329
~141.5h). No new PC evidence since 655 (pc-tool/ newest was own 655
files 19:55); re-gate not run, auto_id fix 645 not applied on PC in
evidence. Heads ls-remote (absolute SSH paths): public a7d4a56,
private frozen 2fcb409. No push (executor local in pc-tool/).

Defects proven before fixing (mock proof script):
- Failing step with retries=0 took 51ms: backoff sleep ran after the
  FINAL attempt, when no retry follows — 50ms pure waste per failure.
- observe=diff with texts() raising foreground_window_not_found:
  exception escaped run_plan (HTTP 500 internal_error), plan_id left
  claimed "started" forever, no step ran, no structured result. The
  after snapshot was guarded; the before snapshot was not.

Fix: backoff only when attempt < retries (between-attempts backoff
unchanged, proven by flaky-retry test >=50ms); before snapshot guarded
— structured ok=false with sanitized error, steps=[], no step runs,
plan marked failed, audit stage=observe_before. Gate sheet, runner,
criteria unchanged; no safety check weakened.

Evidence: proof script now 1ms failing step + structured observe
failure; py_compile OK; direct run test-executor-v2.py 70/70 (3 new
TestPlanFailureOverhead). Secret scan clean. Mock only — no
pass/parity claim before re-gate same sheet on PC (ratio still 0.742
FAIL). Remaining lever unchanged: PC re-gate applying cuts
642+643+645+646+647+648+649+650+651+652+653+654+655+656 together.
Execution disabled, shadow frozen, glass unproven; links 12/11;
not complete/integrated. No progress-page update (no part % changed).
