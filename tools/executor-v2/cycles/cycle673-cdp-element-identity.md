# Cycle 673 — CDP element identity (uniqueness + label)

Defect proven (node DOM stub executing the exact JS the executor sends):
cdp_click selector=".btn" clicked "Delete account" (first of two, second
"Save") with no confirmed=true — validation checked dangerous words only
in the selector string and JS used querySelector (first match, no
ambiguity guard like click_text). cdp_type ".field" selectAll+insertText
wiped an existing draft in the first of two fields.

Fix (council 673 light 3/3 ADOPT-WITH-CONDITIONS, harm bundles applied):
querySelectorAll uniqueness in the same eval as URL guard + label check +
act; confirmed (exact bool, default False) waives label only; resolved-
element label check (text/value/aria-label/title/alt, token-boundary,
empty label needs confirmed, shared list incl. French/Arabic); click
actionability (disabled/aria-disabled/not rendered); type editable-only,
overwrite/password need confirmed, focus + execCommand + post-value
verified; distinct error codes, unknown = cdp_eval_failed, CDP refusals
not on_fail-skippable; `first` on CDP verbs rejected; click_text runtime
matched-element label check.

Node stub after fix: two .btn -> ambiguous, no click; unique dangerous
unconfirmed -> dangerous, no click; confirmed -> clicked; "Sender
settings" -> clicked (no substring trip); two fields -> ambiguous,
draft intact; draft overwrite unconfirmed -> overwrite, intact;
confirmed -> typed "hello". Tests 152/152 direct. Secret scan on diff
clean. Gate sheet/criteria unchanged; ratio 0.742 FAIL stands; no
pass/parity claim before re-gate on the real PC.
