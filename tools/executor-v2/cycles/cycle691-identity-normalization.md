# Cycle 691 — identity normalization

Head receipt: public e6d49e5 ls-remote verified; CI exact head green
(Secret Scan #271 success + 2 more runs success via API).
Private frozen 2fcb409 untouched.

Defect proven pre-fix (FakeBackend): click_xy element "A" ok under
expect "a\u200b\u200b"/"a\u0301\u0301", "OK" under "ok\u200b" —
point-bound floor len(strip()) vs siblings len(_visible()).
Same root: _dangerous_label("حَذْف")=False, click_xy clicked it
unconfirmed; "حَفْظ" expect mismatched "حفظ" label.

Fix: _strip_marks (NFKD, Mn/Me, zero-width, tatweel) shared by
_identity_len (L/N count only), _label_tokens (Unicode letters),
_norm_label, CDP JS; dangerous list tokenized through same path.
Council light 3/3 ADOPT-WITH-CONDITIONS, applied same cycle.
Synthesis: ~/workspace/council/2026-12-23-cycle691-identity-normalization/
Tests 233/233 direct. Secret scan diff clean.
Gate ratio 0.742 FAIL stands; re-gate on PC pending; execution
disabled, shadow frozen, glass unproven; not complete/integrated.
