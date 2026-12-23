# Cycle 647 — executor v2 foreground handle direct (2026-12-22T15:52Z, trial day 5)

Ready item worked first: executor v2 GUI fix + re-gate (ready 12:52Z,
age 3.0h at check — STALL>2h recorded, night audio by name+duration).
Oldest stall 329 ~137h. New main-session evidence since 646:
hybrid-control-plan-2026-12-22.md (15:30Z) — missing piece 6 names the
~100ms window-enumeration floor; re-gate still NOT run, auto_id fix
still not applied on PC in evidence.

## Lever taken (local, fourth GUI cut after 642/643/646)
WindowsBackend._wins("foreground") enumerated EVERY top-level window
(Desktop.windows() defaults visible_only=False, enabled_only=False),
wrapped each, then filtered by foreground handle — paid on every GUI
verb (texts/contains_text/texts_ex/elements all route through _wins).

Fix in ~/workspace/pc-tool/bimo-executor-v2.py:
- Foreground scope now wraps the handle directly:
  Desktop(backend="uia").windows(handle=fg). Verified in pywinauto
  0.6.9 wheel source: find_elements(handle=...) short-circuits to
  [UIAElementInfo(handle)] via ElementFromHandle — no enumeration,
  no per-window wrapping (findwindows.py:180-181,
  uia_element_info.py UIAElementInfo.__init__).
- Fail closed preserved and tightened: no foreground handle, empty
  result, multiple results, or handle mismatch all raise
  foreground_window_not_found; never falls back to another window.
  Invalid handle raises COMError inside ElementFromHandle, caught by
  callers as uia_unavailable (fail closed, as before).
- Named/"all" scopes unchanged (still enumerate; title match needs it).

## Evidence
- test-executor-v2.py 43/43 (3 new TestForegroundHandleDirect with a
  fake pywinauto module: direct handle kwarg only, never bare
  windows(); no-foreground fails closed without any Desktop call;
  mismatch/empty/duplicate fail closed). Mock, not PC timing.
- py_compile OK; secret scan clean (no values; token handling
  untouched).
- Heads ls-remote (absolute SSH paths): public a7d4a56 unchanged,
  private frozen 2fcb409. No push (executor local in pc-tool/).

## Honest state
Execution disabled, shadow frozen, glass unproven, links 12/11, gate
ratio still 0.742 FAIL until re-gate same sheet on PC. Not
complete/integrated. No progress-page update (no part % changed).
Next (648): main session applies auto_id fix + shadow re-run and/or
executor v2 re-gate same sheet on PC (now carrying cuts 642+643+646+
647); verify exact head before stacking.
Queue: 18 ready, oldest stall 329 ~137h.
