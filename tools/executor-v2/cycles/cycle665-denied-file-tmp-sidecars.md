# Cycle 665 (2026-12-23T00:52Z, trial day 6) — denied-file .tmp sidecars

Ready-queue gate first (ready-queue-check.py): 18 ready; GUI-speed fix + re-gate age 12.0h STALL>2h worked first; oldest stall 329 age 146.0h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409 (tag pre-public-merge-2026-12-13 -> 2fcb409). No push (executor files live in ~/workspace/pc-tool/, not the repo working copy).

No new PC evidence since 664; re-gate not run, auto_id fix 645 not applied on PC in evidence.

## Defect proven before fixing
`_save` writes `<file>.tmp` then `os.replace` — a crash/interrupt leaves a full copy of executed-plans.json / selector-cache.json / macros.json under the sidecar name, and the sidecar name is not in DENIED_FILES. Proven: read_file returned the sidecar content in full (ok=True) for executed-plans.json.tmp, selector-cache.json.tmp, macros.json.tmp, token.txt.tmp and audit-v2.jsonl.tmp. Cycle-664 hardlink identity cannot see it (separate file, same content).

## Fix
`_denied_name` strips trailing `.tmp` (repeatedly, after ADS/trailing-dot/space/case normalization) before the DENIED_FILES check, so a denied file's sidecar is denied under its Windows aliases too. Ordinary .tmp files still read. Gate sheet/criteria unchanged; read surface only narrows.

## Evidence
Proof script before fix: all five sidecars read in full. py_compile OK; direct test run 106/106 (4 new: sidecars refused, Windows-alias sidecars refused incl. .tmp.tmp and ADS form, subdir sidecar refused, ordinary .tmp still readable); secret scan clean. Mock only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL).

Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
Queue closing line: ready standing = 18; oldest stall 329 age 146.0h (night audio by name+duration); v2 cuts/fixes 642+643+646-665 + auto_id fix 645 ready locally, re-gate + PC apply pending main session; settings + Monday entry in progress live; 333; 335; 337; 339; 341; run101; 347; 348; 351; 356; 359.
Next (666): main session applies auto_id fix on PC + shadow re-run and/or executor v2 re-gate same sheet; verify exact head before stacking.
