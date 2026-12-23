# Cycle 674 (2026-12-23) — open/close_app bypassed activity guard; close took first title match

Proven before fix (FakeBackend, last_input_age=0.2s = Yassin typing):
- click_xy refused yassin_active_on_pc, no click.
- close_app notepad returned ok, closed=[notepad].
- open_app calculator returned ok, launched=[calculator] (focus steal).
- WindowsBackend.close predicate over ["Yassin draft - Notepad",
  "Untitled - Notepad"] selected the draft (first match).
- Test then proved a third: prefix rule matched "Notepad tips - Chrome"
  as notepad.

Fix:
- ACTIVITY_GUARDED_VERBS = INPUT_VERBS + {open_app, close_app};
  open/close mint no own-input record (council adv1), synthetic input
  stamps own-input at verb completion (adv3).
- close_app requires exact expect_title (validation, before any step);
  unique exact-title + app-suffix match only, prefix rule removed,
  empty hint refused, ambiguity error carries count.
- WM_CLOSE verified: HWND must disappear within 2s else
  close_blocked:<recipe>; save prompt never answered, no force-kill.

Council light 3/3 ADOPT-WITH-CONDITIONS; harm conditions applied above.
Parked (ready queue, consumer = real-PC smoke before re-gate):
process-exe/window-class verification per recipe, Explorer-by-class
(folder titles), tabbed-window refusal, read_window uniqueness.

Tests 156/156 direct. Gate ratio 0.742 FAIL stands; no pass claim
before re-gate on the PC with the same sheet. Execution disabled,
shadow frozen, glass unproven.
