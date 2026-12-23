# Cycle 667 (2026-12-23T01:52Z, trial day 6) — non-ASCII Authorization header crashes handler

Ready-queue gate first (ready-queue-check.py): 18 ready; GUI-speed fix + re-gate age 13.0h STALL>2h worked first; oldest stall 329 age 147.0h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409. No push (executor files live in ~/workspace/pc-tool/, not the repo working copy).

No new PC evidence since 666; re-gate not run, auto_id fix 645 not applied on PC in evidence.

## Defect proven before fixing
`_auth` passed the raw Authorization header string to `secrets.compare_digest`, which raises TypeError on non-ASCII str input. A header carrying latin-1 bytes (e.g. `Bearer caféé`) crashed the handler thread: connection dropped with no response, no 401, no audit record — proven against a live local server (RemoteDisconnected + TypeError traceback), while an ASCII wrong token correctly got 401. Any local caller could kill handler threads at will; a legit client with a stray non-ASCII byte got a dropped connection instead of a refusal.

## Fix
`_auth` encodes both sides to bytes (UTF-8/surrogateescape for the given header, plain encode for the expected hex token) before compare_digest. Gate sheet/criteria unchanged; auth surface only narrows (crash -> clean 401).

## Evidence
Proof script: non-ascii 401 after fix (was connection error). py_compile OK; direct test run 114/114 (4 new: non-ASCII GET 401, non-ASCII POST 401, valid token 200, ASCII wrong 401); secret scan clean. Mock/local only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL).

Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
Queue closing line: ready standing = 18; oldest stall 329 age 147.0h (night audio by name+duration); v2 cuts/fixes 642+643+646-667 + auto_id fix 645 ready locally, re-gate + PC apply pending main session; settings + Monday entry in progress live; 333; 335; 337; 339; 341; run101; 347; 348; 351; 356; 359.
Next (668): main session applies auto_id fix on PC + shadow re-run and/or executor v2 re-gate same sheet; verify exact head before stacking.
