# Cycle 678 — cache_selector/click_cached identity
- Proven: cache_selector stored blind coords (no expect_text);
  click_cached clicked them with expect_text merely in scope —
  "Delete account" coords clicked under expect "Save".
- Fix (council 678, 3/3): both verbs need expect_text >=3; point
  bound to unique element centered <=6px at cache AND click time;
  stored label/type consistency-only, live label must equal stored;
  full-label dangerous gate, click-time confirmed only; negated
  label refused; legacy entries cache_stale_recache_required;
  identity failure evicts; refusals not on_fail-skippable; clicks
  freshly verified center. Shared _bind_point with click_xy.
- Narrowing: background-scope caching refused (unverifiable);
  icon-only/empty-label not cacheable.
- Tests 173/173. Gate 0.742 FAIL stands; re-gate on PC pending.
