# Cycle 690 — text hygiene for send/submit/cdp_type (2026-12-23)

Defect proven pre-fix (FakeBackend): send "hi\tthere"
(verify_payload=false) ok+pasted+Enter; send ESC and U+202E ok;
cdp_type blank/tab/bidi ok. type_paste had closed this class in
675/682; its siblings never inherited it.

Fix (council light 3/3 ADOPT-WITH-CONDITIONS, applied same cycle):
one `_has_forbidden_control` predicate (C0/DEL/C1/bidi
overrides+isolates), type_paste refactored onto it; send/submit
refuse tab/control/bidi at validation, no confirmed override,
Unicode line separators in the newline class; cdp_type refuses
blank (deletion smuggled as insertion) and tab/control/bidi,
newline allowed (insertText content + JS post-value check);
expect_text held to the same predicate. ZWJ/ZWNJ/LRM/RLM/
diacritics/VS/emoji explicitly allowed, test-locked. Zero
backend side effects on refusal, proven by empty call logs.

Contrarian dissent recorded: pasted-tab behavior on the real PC
unproven; chair kept the type_paste precedent, real-PC behavior
is a re-gate observation. No claim this closes wrong-destination
Enter from every cause. Parked: explicit clear verb, pre-Enter
read-back verification.

Tests 228/228 direct. Gate ratio 0.742 FAIL stands; re-gate on
PC pending, sheet unchanged.
