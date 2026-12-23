# Cycle 682 (2026-12-23) — type_paste was blind single-line
Proven before fix (FakeBackend): type_paste "hello" ok into Sign-in/Password foreground with no expect_text; text="" ok; expect_text="Calculator" silently ignored single-line.
Fix (council 682 3/3 conditions applied): every paste needs expect_text visible>=3, re-verified in effective scope immediately before paste (fail-closed unreadable, clipboard untouched on refusal); blank/invisible-only text refused; bidi overrides + C1 controls forbidden; confirmed multiline-only unchanged. Tests 194/194.
Gate ratio 0.742 FAIL stands; re-gate on PC pending; execution disabled, shadow frozen, glass unproven.
