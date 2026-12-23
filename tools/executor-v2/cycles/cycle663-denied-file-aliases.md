# Cycle 663 (2026-12-22T23:52Z, trial day 5) — denied-file aliases (symlink + Windows name forms)

Ready-queue gate first: 18 ready; GUI-speed fix + re-gate age 11.0h STALL>2h worked first; oldest stall 329 age 145.0h. Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged, private frozen 2fcb409 (tag present). No push (executor files live in ~/workspace/pc-tool/, not the repo working copy).

No new PC evidence since 662; re-gate not run, auto_id fix not applied on PC in evidence.

## Defect proven before fixing
`_scoped_path` checked DENIED_FILES case-sensitively on the requested name only:
- Symlink inside base -> token.txt: read_file returned the token value in full (ok=True). Same for a symlink -> audit-v2.jsonl.
- On Windows, "TOKEN.TXT", "token.txt.", "token.txt " and "token.txt:$DATA" all open the same file (case-insensitive FS, trailing dot/space stripped, ADS) without matching the denied set — not reproducible on this Linux FS, fixed by normalization regardless.

## Fix
`_denied_name()`: strip ADS suffix, strip trailing dots/spaces, lowercase, compare. Applied to both the requested basename and the resolved (realpath) basename, so symlink targets are checked too. Ordinary symlinks to non-denied files still read. Gate sheet/criteria unchanged; read surface only narrows.

## Evidence
Proof script after fix: token.txt / note-link.txt / log-link.txt / TOKEN.TXT / token.txt. / token.txt␣ all path_denied, nothing leaked. py_compile OK; direct test run 98/98 (4 new: symlink->token, symlink->audit, Windows alias names, ordinary symlink still readable); secret scan clean (only code words matched). Mock only — no pass/parity claim before re-gate same sheet on PC (ratio still 0.742 FAIL).

Execution disabled, shadow frozen, glass unproven; links 12/11; not complete/integrated. No progress-page update (no part % changed).
Queue closing line: ready standing = 18; oldest stall 329 age 145.0h (night audio by name+duration); v2 cuts/fixes 642+643+646-663 + auto_id fix 645 ready locally, re-gate + PC apply pending main session; settings + Monday entry in progress live; 333; 335; 337; 339; 341; run101; 347; 348; 351; 356; 359.
Next (664): main session applies auto_id fix on PC + shadow re-run and/or executor v2 re-gate same sheet; verify exact head before stacking.
