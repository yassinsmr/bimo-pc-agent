# Cycle 675 (2026-12-23) — type_paste was Enter by composition

Proven before fix (FakeBackend): type_paste "hello\nworld",
"del file\r", "a\tb", "x\x1b[Z" all ok and pasted, unconfirmed,
no expect_text. Contrast: send/submit forbid newline + need
confirmed+expect_text; key Enter needs confirmed+expect_text.
Pasted into a terminal each line executes; into chat/form it
submits; tab moves focus/completes; ESC/Ctrl-C are keystrokes.

Fix:
- type_paste text containing CR/LF/tab/U+2028/U+2029/U+0085
  requires confirmed=true AND non-empty expect_text at validation
  (before any step); runtime re-verifies expect_text in the
  effective scope + unique-foreground scope immediately before
  paste, mirroring key Enter. expect_text may match the window
  title (texts() includes it), so empty-editor paste stays possible.
- All other C0 controls and DEL refused outright, no confirmed
  path. Plain single-line tab-free paste unchanged.

Council light 3/3 ADOPT-WITH-CONDITIONS; harm conditions applied.
Chair kept U+2028/29/U+0085 gated (contrarian) over allow
(first-principles): cost is only confirmed+expect on copied text.
Parked (ready queue): focused-element UIA classification +
terminal-surface refusal + expect_empty/min-specificity;
plan danger manifest; shared character-policy classifier.

Tests 159/159 direct. Gate ratio 0.742 FAIL stands; no pass claim
before re-gate on the PC with the same sheet. Execution disabled,
shadow frozen, glass unproven.
