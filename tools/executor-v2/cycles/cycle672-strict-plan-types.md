# Cycle 672 (2026-12-23) — JSON truthiness is not a boolean

Defect proven (FakeBackend): override_activity="false" (string, truthy in
Python) bypassed the Yassin-activity guard — click landed while last input
was 0.1s ago; the same plan without the flag correctly refused
yassin_active_on_pc. click_text first="false" bypassed the ambiguity guard
and clicked the first of two "Save" elements. dry_run="false" dry-ran.
vk=true, x=true/y=false, limit=true passed isinstance(int) (bool subclasses
int). verify_payload=0 silently dropped the send payload check.

Fix: strict types at validation, before any step — plan flags
override_activity/dry_run/screenshot_on_failure and step flags
first/verify_payload/confirmed must be bool if present (null/0/1/[]/{}
refused, no coercion); observe is the enum none/diff/text; on_fail is
skip/stop; limit/deadline/x/y/vk/ms/timeout_s reject bool; x/y/ms are
integral (x=10.9 was truncated by int() at click time).

Council light 3/3 ADOPT-WITH-CONDITIONS, applied same cycle: identity
checks at the guards themselves (override_activity is True, first is True,
verify_payload is not False, dry_run/screenshot is True) so a caller
bypassing validation still cannot widen authority; unknown plan/step keys
refused (typo'd override_activty/dry_rnu/frist no longer silently
default); strict JSON parse refuses duplicate keys and NaN/Infinity
literals; whole-plan validation before side effects proven by test.
Parked (ready queue, named consumer): per-verb field allowlists and
confirmation binding to plan hash/nonce — larger schema change, next
schema cycle. Activity guard already rechecks per input step; click_text
ambiguity is checked at execution time, not validation time.
Synthesis: ~/workspace/council/2026-12-23-cycle672-strict-types/synthesis.md

Caller breakage (deliberate narrowing): string/0/1 flags, unknown keys,
float coordinates/ms, duplicate JSON keys now refuse. In-repo producers
use real booleans and ints (tests + gate sheet audited).

Tests 146/146 direct. CI on previous head ce5790c verified green
(T1-T5#239, Integration#201, Secret#252 all Success). Re-gate on real PC
still pending (main session); gate ratio 0.742 FAIL stands.
