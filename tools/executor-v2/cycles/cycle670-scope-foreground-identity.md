# Cycle 670 (2026-12-23) — named scope must be the unique foreground window

Defect proven (FakeBackend): send with scope="Alice" (background) verified
expect_text in Alice, then paste+Enter delivered to foreground "Bob",
ok=True. Checks honoured scope (661); delivery (Ctrl+V/Enter/click) always
goes to the foreground window.

Fix: _require_foreground_scope fail-closed (scope_not_foreground, incl.
scope=all) unless scope is "foreground" or the backend proves identity:
Windows = unique _wins(scope) match whose handle == foreground HWND;
Fake = scope matches exactly one window title and it is foreground.
Gated: send/submit (pre-paste after expect scan, and last check pre-Enter
after payload verify), key, type_paste, click_text, click_cached,
click_xy, move. Recheck immediately before delivery after scans.
Residual: microsecond focus-steal race after final check not eliminated.

Council light 3/3 ADOPT-WITH-CONDITIONS; conditions applied same cycle:
identity-not-substring + ambiguity refusal, click_xy/move gated,
recheck-before-delivery, tests for ambiguous scope, click_xy bg,
focus-flip during expect. Re-gate on real PC still pending (main session).
Tests 131/131 direct. CI on previous head 8d8c174 verified green
(T1-T5#237, Integration#199, Secret#250 all Success).
