# authenticity-t1t5 (skeleton, cycle 402)

Test tool only — excluded from any installer (council 222-4). This skeleton is the
frozen manifest + result-schema checker (222-2/3): verdicts are re-derived from
manifest + raw result, absence is never clean, ci-dry can never say arrival-pass,
enablement stays blocked (222-5). Cell executors (T5/T3 first) are NOT built yet;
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
