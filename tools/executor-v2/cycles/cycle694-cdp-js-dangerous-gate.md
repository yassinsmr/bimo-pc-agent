# Cycle 694 — CDP JS dangerous-label gate, normalized single source

Proven pre-fix (real generated JS executed in Node, DOM stub):
click_selector's in-page gate normalized the label but compared
against the RAW DANGEROUS_LABELS, so إرسال (send) -> ارسال missed
and clicked without confirmed=true; plain ارسال missed too.
Python _dangerous_label was fixed for this in 691; JS mirror missed.
Council light 3/3 adopt-with-conditions, applied same cycle: one
normalized _dangerous_tokens() set consumed by Python and embedded
in JS (parity parsed from generated JS, exact set equality); JS
strip set mirrors _ZERO_WIDTH+tatweel incl. bidi controls, ß/ς
casefold expansions; label sources union (visible/value/placeholder/
aria-label/aria-labelledby/title/alt + interactive ancestor),
empty/icon-only stays dangerous; node differential corpus over
every dangerous entry + mutations agrees with Python, confirmed
clicks through. Parked: synonyms/unlisted languages, homoglyphs,
shadow DOM/iframes, deceptive benign labels, selector-as-identity
(authorization is origin+confirmed discipline, gate is defense).
Tests 241/241. Gate ratio 0.742 FAIL stands; execution disabled,
shadow frozen, glass unproven.
