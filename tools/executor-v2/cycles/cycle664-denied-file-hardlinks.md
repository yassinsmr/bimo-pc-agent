# Cycle 664 (2026-12-23T00:22Z, trial day 6) — denied-file hardlinks

Ready-queue gate first: 18 ready; GUI-speed fix + re-gate age 11.5h STALL>2h worked first; oldest stall 329 age 145.5h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409 (tag pre-public-merge-2026-12-13 -> 2fcb409). No push (executor files live in ~/workspace/pc-tool/, not the repo working copy).

No new PC evidence since 663; re-gate not run, auto_id fix not applied on PC in evidence.

## Defect proven before fixing
Cycle 663 closed symlink + Windows name aliases for DENIED_FILES, but a HARDLINK carries no name trace: `note.txt` hardlinked to token.txt read the token value in full (ok=True), same for a hardlink to audit-v2.jsonl. realpath keeps the innocent name, so both name checks pass.

## Fix
`_scoped_path` now compares file identity (`os.path.samefile`) of the resolved path against every DENIED_FILES entry present in the base; a match raises path_denied. Absent denied files are skipped (OSError). Ordinary hardlinks to non-denied files still read; subdir hardlinks to token are refused too. Gate sheet/criteria unchanged; read surface only narrows.

## Evidence
Proof script after fix: both hardlink reads path_denied, nothing leaked. py_compile OK; direct test run 102/102 (4 new: hardlink->token, hardlink->audit, subdir hardlink->token, ordinary hardlink still readable; first run 101/102 — audit test needed the lazily-created audit file touched first, test fixed, rerun green); secret scan clean. Mock only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL).

Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
Queue closing line: ready standing = 18; oldest stall 329 age 145.5h (night audio by name+duration); v2 cuts/fixes 642+643+646-664 + auto_id fix 645 ready locally, re-gate + PC apply pending main session; settings + Monday entry in progress live; 333; 335; 337; 339; 341; run101; 347; 348; 351; 356; 359.
Next (665): main session applies auto_id fix on PC + shadow re-run and/or executor v2 re-gate same sheet; verify exact head before stacking.
