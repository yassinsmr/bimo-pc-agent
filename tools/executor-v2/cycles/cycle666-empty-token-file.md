# Cycle 666 (2026-12-23T01:22Z, trial day 6) — empty/short token file accepted as credential

Ready-queue gate first (ready-queue-check.py): 18 ready; GUI-speed fix + re-gate age 12.5h STALL>2h worked first; oldest stall 329 age 146.5h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409 (tag pre-public-merge-2026-12-13 -> 2fcb409). No push (executor files live in ~/workspace/pc-tool/, not the repo working copy).

No new PC evidence since 665; re-gate not run, auto_id fix 645 not applied on PC in evidence.

## Defect proven before fixing
`_token` returned an existing token.txt as-is. With an empty (or whitespace-only) file the accepted credential became literally `Bearer ` — proven: GET with `Authorization: Bearer ` returned 200 against a live local server; a 3-char token file likewise authenticated with that short value. A crash during rotate/write or a truncated copy therefore silently opened the executor to any local caller. Separately, `make_server` calls `_token` before `Executor`, so a first run with a missing base dir crashed on the token write.

## Fix
`_token` creates the base dir, and an existing token shorter than 32 chars is regenerated (64 hex chars) and overwritten instead of trusted. A valid existing token is preserved unchanged. Gate sheet/criteria unchanged; auth surface only narrows.

## Evidence
Proof before fix: empty/whitespace token.txt -> `Bearer ` GET 200; `abc` token.txt -> `Bearer abc` GET 200. py_compile OK; direct test run 110/110 (4 new: empty regenerates + 401, short regenerates + 401, valid token preserved + 200, missing base dir created); secret scan clean. Mock/local only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL).

Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
Queue closing line: ready standing = 18; oldest stall 329 age 146.5h (night audio by name+duration); v2 cuts/fixes 642+643+646-666 + auto_id fix 645 ready locally, re-gate + PC apply pending main session; settings + Monday entry in progress live; 333; 335; 337; 339; 341; run101; 347; 348; 351; 356; 359.
Next (667): main session applies auto_id fix on PC + shadow re-run and/or executor v2 re-gate same sheet; verify exact head before stacking.
