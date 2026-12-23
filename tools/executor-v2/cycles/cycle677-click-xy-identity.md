# Cycle 677 — click_xy destination identity
- Proven: click_xy blind ok in "Delete account?" dialog; stale
  expect_text ignored. Twins all bind identity; click_xy bound none.
- Fix (council 677 conditions): expect_text >=3 chars required;
  cache_key forbidden; runtime binds point to unique element
  centered within 6px, label contains expect_text, dangerous-label
  gate, foreground recheck; identity refusals not on_fail-skippable.
- Narrowing: canvas/no-element targets no longer click_xy-able
  (parked decision); no in-repo/gate caller existed.
- Tests 164/164 (3 new adversarial). Gate 0.742 FAIL stands.
