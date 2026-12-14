# authenticity-t1t5 (skeleton, cycle 402)

Test tool only — excluded from any installer (council 222-4). This skeleton is the
frozen manifest + result-schema checker (222-2/3): verdicts are re-derived from
manifest + raw result, absence is never clean, ci-dry can never say arrival-pass,
enablement stays blocked (222-5). Remaining cell executors are NOT built yet;
nothing here proves authenticity on any device. Execution disabled, shadow frozen.

Run: `python3 selftest.py` / `python3 check_result.py manifest.json <result.json>`

Cycle 403: `cells.json` freezes all 18 definition cards
(threat -> entry -> boundary -> verdict_rule), hash-pinned in
`check_cards.py` (self-test 5/5 with goalpost mutants). CI job I1
(`.github/workflows/authenticity-t1t5.yml`, logs only) runs selftest +
cards + installer exclusion + the first executor slice on every push
touching this tool. `run_slice.py` executes POS-1/T1a/MUT-T1 as a POSIX
permission model of the T1a boundary in ci-dry mode, evidence outside the
repo; it proves mechanism shape only, not Windows ACLs or the device.
Remaining cell executors are NOT built yet.

Cycle 404: `harness.py` is the tabular registry over the frozen cards
(11 built / 7 pending; pending proves nothing), `fuzz_checkers.py`
adversarially fuzzes every checker (seeded, 1804 cases; malformed input
must fail closed, never crash — the fuzz found and this cycle fixed
crash-on-wrong-type in all checkers), and `logic_cells.py` +
`check_logic.py` execute T1c/T3a-d/T5 with MUT-T3/MUT-T5 (and the T1c
mutant variant) as pure-logic models with independent re-derivation.
Remaining pending: T1b/T1d/T1e/T2/T4 + MUT-T2/MUT-T4 (Windows/fault
cells). Nothing here proves the device; enablement stays blocked.

Council 228/229 conditions applied same cycle: CI evidence dirs split
(sudo slice dir is root-owned), fuzz gates accepted mutations against a
named equivalence allowlist + cap and fuzzes every checker input surface
(2709 cases), harness "built" is tied to a checkable executor file+marker
and both pins, checker field holes closed (strict schema, boundary kind,
closed top-level schema, attacker uid, reason codes, commit binding via
--expect-commit in CI), T5 loader is default-deny (unknown/missing auth
refused), T1c seal is a keyed HMAC model (test-only key; resealed and
unkeyed forgeries refused; production key custody is arrival). MUT-T1C-
VARIANT is the pure-logic analogue of manifest MUT-T1, not a manifest
cell and never counted in the harness table.

Cycle 405: `windows/run_windows_probe.ps1` + `check_windows_probe.py`
(council 227 idea I2 + council 229 idea F6) run a real Windows ACL/pipe
probe on windows-latest in ci-dry: journal ACL refuses a restricted-token
write, positive control and no-ACL mutant writes succeed, journal hash
unchanged, named-pipe client pid/image/creation extracted, and a
FILE_FLAG_FIRST_PIPE_INSTANCE creation refuses a squatted pipe name.
Probe only: `cells_claimed` is mechanically empty, T1b/T1d/T1e remain
pending, admin is declared out of scope, enablement stays blocked.
