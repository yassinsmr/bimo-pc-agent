# Cycle 652 — full result, no extra iterator advance (2026-12-22T18:22Z, trial day 5)

Ready item worked first: GUI speed fix + re-gate (ready 2026-12-22T12:52Z,
age 5.5h STALL>2h). No new PC evidence since 651 (pc-tool/ newest was own
17:54Z files); re-gate not run, auto_id fix 645 not applied on PC in
evidence. Heads ls-remote (absolute SSH paths): public a7d4a56, private
frozen 2fcb409. No push (executor local in pc-tool/).

Ninth local GUI cut: texts()/elements() checked fullness at the loop top,
so after the result filled mid-window the descendant iterator still
advanced one extra UIA step before the break. Now both break immediately
after the filling append; later-window titles in texts() still append
past limit exactly as before (cycle 651 semantics kept). Identical
results, one fewer UIA step per full scan.

Gate sheet, runner, criteria unchanged; no safety check weakened.

Evidence: py_compile OK; direct run test-executor-v2.py 58/58 (3 new
TestFullResultNoExtraAdvance: texts yielded 1 not 2, elements yielded 1
not 2, title-past-limit kept with later traversal 0). Secret scan clean.
Mock only — no pass/parity claim before re-gate same sheet on PC
(ratio still 0.742 FAIL). Diminishing returns noted: remaining lever is
the PC re-gate itself (apply 642+643+645+646+647+648+649+650+651+652
together), not more micro-cuts.
