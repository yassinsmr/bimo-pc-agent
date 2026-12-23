# Cycle 684 — held-modifier guard beyond key

Defect proven pre-fix (FakeBackend, modifier held, input age 10s):
type_paste ok, click_text ok, open_app ok; only key refused.
Ctrl+click / Shift+Enter change delivery semantics inside a
correctly identified window.

Fix (council light 3/3 ADOPT-WITH-CONDITIONS, applied): guard
click_xy/click_cached/click_text/type_paste/key/send/submit early +
pre-delivery; send/submit before paste and before Enter with
distinct *_modifier_held_after_paste partial error after 200ms
release-poll; backend primitives re-check; held_modifiers() names;
move/open/close/cdp exempt with documented rationale; completeness
classification test. Tests 202/202. Secret scan on diff clean.
Gate ratio 0.742 FAIL stands; re-gate pending on PC.
