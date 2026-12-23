# Cycle 654 — find_text_elements global-limit divergence fixed (2026-12-22T19:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 6.5h STALL>2h). No new PC evidence since 653 (pc-tool/ newest was own
653 files); re-gate not run, auto_id fix 645 not applied on PC in evidence.
Heads ls-remote (absolute SSH paths): public a7d4a56, private frozen
2fcb409 (tag pre-public-merge-2026-12-13 present). No push (executor
local in pc-tool/).

Defect proven before fixing (mock windows, limit=2), both directions:
- unseen-click: w1=[a,b], w2=[needle] — elements("all",2) filter = []
  but find_text_elements returned ['needle']: click_text could click an
  element the snapshot never showed.
- ambiguity-flip: w1=[needle,a], w2=[needle 2] — elements filter =
  ['needle'] but find returned both, refusing as ambiguous.
Root: elements() caps appended elements globally across windows;
find_text_elements bounded descendants per window (cycle 648 claim of
identical matches was false on multi-window scopes: named scope = 2
windows, all = up to 12).

Fix: count text-bearing descendants globally, stop at `limit` exactly
where elements() stops appending; later windows not traversed once
full (also a speed cut: no UIA scan of window 2+ when window 1 fills
the cap). rectangle() failure still counts toward the cap where
elements() would not append — that edge stops earlier, fail-closed,
never a wider click scope. Gate sheet, runner, criteria unchanged;
no safety check weakened (click scope narrowed to the shown set).

Evidence: proof script both directions now agree with elements();
py_compile OK; direct run test-executor-v2.py 64/64 (3 new
TestFindTextGlobalLimit: past-limit match invisible + later window
yielded 0, ambiguity not flipped, not-full later window still
scanned). Secret scan clean. Mock only — no pass/parity claim before
re-gate same sheet on PC (ratio still 0.742 FAIL). Remaining lever
unchanged: PC re-gate applying cuts 642+643+645+646+647+648+649+650+
651+652+653+654 together.
