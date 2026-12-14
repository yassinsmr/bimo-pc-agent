# authenticity-t1t5 (skeleton, cycle 402)

Test tool only — excluded from any installer (council 222-4). This skeleton is the
frozen manifest + result-schema checker (222-2/3): verdicts are re-derived from
manifest + raw result, absence is never clean, ci-dry can never say arrival-pass,
enablement stays blocked (222-5). Cell executors (T5/T3 first) are NOT built yet;
nothing here proves authenticity on any device. Execution disabled, shadow frozen.

Run: `python3 selftest.py` / `python3 check_result.py manifest.json <result.json>`
