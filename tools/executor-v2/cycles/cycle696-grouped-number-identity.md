# Cycle 696 — grouped-number identity (asymmetric join)

Proven pre-fix: _text_identity("1234", "المجموع 1,234 درهم") ==
False, likewise "1 234", "١٬٢٣٤", "1_234", "1.234" both ways, so
assert_absent("1234") passed with 1,234 on screen (false-absent
laundering, same class as 695) and expect failed. Parked item
from council 695 (grouping/decimal separators).

Council light 3/3 adopt-with-conditions, asymmetric (absence
over-matches safely = abort; action identity must not, since
MA/FR 1,234 is a decimal, 1.234 a version, 1_234 an identifier,
"1 234" two fields):
- Action (_ordered_tokens/_label_identity/_folded prefilter):
  join only unambiguous grouping — Arabic ٬, typographic spaces
  (NBSP/narrow/thin pre-marked to ٬ before NFKD erases them into
  plain space), apostrophe, comma chains >=2 (decimal
  impossible), both-separator forms (1,234.56 / 1.234,56).
  Dot chains never join action-side (version/IP).
- Absent (_absent_identity in assert_absent union): every
  separator joins, whole line, negation ignored.
- Strict shape: first group 1-3 digits, no leading zero
  action-side (0,123 decimal), later groups exactly 3, one
  consistent separator. Concatenation only: 007 != 7, decimal
  tail preserved (1234.50 != 1234.5). Clause split no longer
  cuts dot-between-digits. Click twins (1234 / ١٬٢٣٤) ambiguous,
  exact wins under first=true (695 guard reused).
Parked: Indian grouping 1,23,456, plain-space action identity
(fails closed, absent protected), full locale numeric
canonicalization, ambiguity-hit logging.

Tests 246/246. CI on previous head df3fb1c green (5/5 checks).
Gate ratio 0.742 FAIL stands; execution disabled, shadow
frozen, glass unproven.
