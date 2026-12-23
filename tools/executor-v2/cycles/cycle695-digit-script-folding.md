# Cycle 695 — decimal-digit script folding (Nd -> ASCII)

Proven pre-fix (executing current code): _text_identity("123",
"المجموع ١٢٣") == False and reverse False, so assert_absent("123")
passed with ١٢٣ on screen (false-absent laundering) and expect
"123" failed against it; _label_identity digit runs used raw \d+
("Save 123" != "Save ١٢٣"), tokenless "١٢٣" vs "123" raw
substring failed. Parked item from council 693.

Fix: _strip_marks (the one shared identity normalization) folds
category-Nd digits digit-by-digit to ASCII via unicodedata.decimal
— script fold, never value fold (007 != 7, leading zeros kept).
_label_identity digit runs and tokenless fallback compare folded.
No new No/Nl folding (Ⅻ stays Ⅻ; NFKD compat ²/① pre-existing).

Council light 3/3 adopt-with-conditions, applied same cycle:
distinct-object risk (Report123 vs Report١٢٣ coexisting) carried
by click_text ambiguity refusal (both twins eligible -> ambiguous)
plus exact raw-label precedence under first=true (scan order never
picks the folded twin); JS dangerous mirror token set carries no
digits, test-locked, so Python-only fold cannot drift it; mixed
script run 1٢٣ folds (Contrarian dissent recorded — same digit
sequence, ambiguity guard covers distinct objects); benchmark
_strip_marks 200x ~10k chars = 0.425s, no material regression.
Parked: structured raw/folded identity, fold_decisive shadow flag,
programmatic Nd-block test variants, grouping/decimal separators
(١٬٢٣٤ vs 1,234), homoglyphs.

Tests 245/245. Gate ratio 0.742 FAIL stands; execution disabled,
shadow frozen, glass unproven.
