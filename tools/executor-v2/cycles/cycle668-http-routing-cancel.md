# Cycle 668 (2026-12-23T02:22Z, trial day 6) — HTTP routing: cancel-with-query / typo path executed the plan

Ready-queue gate first: 18 ready; GUI-speed fix + re-gate age 13.5h STALL>2h worked first (local hardening of the same executor; re-gate still needs the PC/main session); oldest stall council-329 survivors age 147.5h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409. No push.

No new PC evidence since 667; re-gate not run, auto_id fix 645 not applied on PC in evidence.

## Defect proven before fixing (live local server, FakeBackend)
`do_POST` routed as "exact `/cancel` cancels, anything else runs the body as a plan":
- `POST /cancel?reason=stop` with a click_xy plan -> 200 ok, click landed at (10,20). An intended emergency stop executed instead.
- `POST /cancle` (typo) -> 200 ok, click landed at (30,40).
- Exact `/cancel` cancelled as expected, but required a valid JSON body of 1..MAX_BODY bytes (empty body = 400 bad_body_size).

## Fix (bimo-executor-v2.py do_POST)
Route on the path component (query stripped): `/` runs a plan (unchanged body checks), `/cancel` cancels with no body required, anything else audits `unknown_path` (raw path never logged) and returns 404 running nothing. Auth still first. Gate sheet/criteria unchanged; surface only narrows.

## Evidence after fix
Proof script rerun: `/cancel?reason=stop` -> cancelled, clicks []; `/cancle` -> 404 unknown_path, clicks []; exact `/cancel` -> cancelled.
py_compile OK; direct test run 118/118 (4 new TestHttpRouting); secret scan clean.

Mock/local only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL). Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
