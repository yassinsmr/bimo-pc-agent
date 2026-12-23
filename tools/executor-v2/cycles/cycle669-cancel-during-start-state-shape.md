# Cycle 669 (2026-12-23T02:34Z, trial day 6) — cancel during start erased; wrong-shape state trusted

Ready-queue gate first: 18 ready; GUI-speed fix + re-gate age 13.7h STALL>2h worked first (local hardening of same executor; re-gate needs PC/main session); oldest stall council-329 survivors age 147.7h. Public head ls-remote verified 0237b5f (cycles 642-668 pushed 02:29Z at Yassin's direct order); private frozen 2fcb409, no push to it.

No new PC evidence since 668; re-gate not run, auto_id fix 645 not applied on PC in evidence.

## Defects proven before fixing (local, FakeBackend)
1. Cancel during start erased: validate slowed 0.3s, cancel() at 0.1s -> plan ok=True, click landed (5,6). The unconditional cancel_event.clear() before steps erased a cancel that arrived during validation/claiming.
2. Wrong-shape state trusted: selector-cache.json containing `[]` (valid JSON) -> click_xy clicked (1,2) first, then cache_put raised "list indices must be integers"; step failed after click landed, replay would click twice.
3. executed-plans.json with 1001 entries missing "ts" -> KeyError 'ts' escaped run_plan during prune (HTTP 500, plan stuck "started").
4. Corrupt cache entry raised instead of failing closed before click.

## Fix (bimo-executor-v2.py)
- Cancel generation counter + lock: check-and-clear atomic vs cancel(). Stale cancel before a plan does not block it; cancel during validation/claim stops the plan before any step, marked failed, audit stage=before_steps.
- _load: dict-or-default for all state files.
- cache_get: entry must have finite numeric x/y/ts (bool excluded) else dropped + cache_corrupt before any click.
- Prune: malformed entries sort oldest, presence still blocks replay, just-claimed plan_id never pruned.

## Evidence after fix
Direct test run 124/124 (6 new TestCancelDuringStartAndStateShape). Gate sheet/criteria unchanged.
Mock/local only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL). Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
