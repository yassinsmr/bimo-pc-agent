# Cycle 685 — activity guard re-check before delivery

Defect proven pre-fix (FakeBackend): activity guard ran only at
step start; last_input_age flipping 10s->0.2s during
find_text_elements (Yassin starts typing mid-scan) still returned
click_text ok and clicked. move (679) and mouse/modifier guards
(680/684) already re-check pre-delivery; activity did not.

Fix (council light 3/3 ADOPT-WITH-CONDITIONS, applied): shared
_activity_guard re-run as last check before first side effect
(clipboard included) for click_xy/click_cached/click_text/
type_paste/key/send/submit/cdp_click/cdp_type/open_app/close_app
(move already did); send/submit also before Enter with distinct
*_activity_after_paste partial error (pasted, Enter withheld,
never blind-retry); activity refusal halts plan for every verb
(never on_fail-skipped); override_activity waives every phase.
Residual check-to-injection race narrowed, not closed — stated
in code. Tests 207/207 (transition flips, zero effects, partial,
override, own-input discount chained). Secret scan diff clean.
CI green on previous head 5c2bffc verified via API before build.
Gate ratio 0.742 FAIL stands; re-gate pending on PC.
