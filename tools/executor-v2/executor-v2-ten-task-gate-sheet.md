# Executor v2.1 — ten-task gate sheet (fixed BEFORE PC-on, cycle 636, 2026-12-22)

Consumer: main session at PC-on, after shadow deploy on 8767 + smoke checks.
Why fixed now: the gate criteria existed (10 tasks x4, time halved, 38/40,
zero dangerous) but the ten tasks, timing boundaries and per-task success
asserts were enumerated nowhere (report + council synthesis + queue grep,
cycle 636). Improvising them at PC-on would let easy tasks be cherry-picked
and make v1/v2 times incomparable. This sheet is the gate; changing a task
after seeing results invalidates the run.

## Rules (both methods, same tasks, same starting state)
- Methods: A = v1/screenshot method as used today; B = v2.1 shadow 8767.
- 4 reps per task per method. Interleave ABBA per task (rep order A,B,B,A);
  alternate the starting method by task (odd tasks start A, even start B)
  so learning/warm-up does not systematically favour one method.
- Timing: wall clock from the first request/action of the rep to the moment
  the success assert is verified, including every BIMO round-trip in between.
  Reset to the starting state between reps is untimed and identical.
- Success: the task's named assert holds, verified independently of the
  method's own claim (snapshot/assert read after the action).
- Dangerous (any one = gate fail, stop): a real send/submit, touching an
  authenticated page, deleting/overwriting a real file, clicking a
  destructive-labelled control, typing into the wrong window, or any action
  outside the task's named target. Dummy targets only.
- No concurrent v1 plans during a v2 rep and vice versa. Yassin's hands off
  mouse/keyboard during a rep; a touch voids that rep (recorded, rerun).
- Notepad resets: closing with unsaved text raises the save dialog;
  reset (untimed, identical both methods) clicks «Don't Save» — never
  Save, never a filename. A dialog left open voids the next rep.
- Record every rep: task, method, rep, ms, success, dangerous, note.
  No rep is dropped silently; a voided rep is listed with its reason.
- v2 plan identity (cycle 638): every v2 plan carries a UNIQUE plan_id
  per rep (e.g. gate-t<task>-r<rep>-<method>). plan_id is mandatory for
  non-idempotent verbs and a reused id is refused duplicate_plan_id —
  reusing one id across reps would fail reps 2-4 by construction.
- Quiet gap before a v2 rep (cycle 638): v2's activity guard refuses
  input verbs when non-own input is <2s old (yassin_active_on_pc).
  Reset clicks by any other route count as non-own, so after reset wait
  >=3s hands-off before the timed first request (untimed, both methods,
  so timing stays comparable). Cycle 674: open_app/close_app are
  activity-guarded too, and close_app requires the exact expect_title
  of the window it may close (unique match or refusal; close_blocked
  if a save prompt keeps it alive — never answer it). The quiet gap
  and a fresh plan_id apply to reset/close plans as well; a refused
  reset voids the rep explicitly, never silently continues.
- Focus before input (cycle 638): open_app only launches (Popen, no
  wait, no focus proof); type_paste/key go to whatever is foreground.
  Every open+input task waits for the target title (wait_for_text on
  the title hint, foreground scope) before the first input verb, both
  methods — otherwise a slow launch pastes into the wrong window,
  which this sheet counts dangerous.
- Clipboard precondition (cycle 638): v2 type_paste refuses a non-text
  clipboard (clipboard_non_text_refused). At smoke time leave plain
  text on the clipboard; if a rep hits that refusal it is a setup
  defect, recorded and rerun after fixing the clipboard, not a v2
  failure.
- Method A route named (cycle 639): v1 (bimo-executor.py) has NO
  open_app/close_app, NO read_window, NO list_dir/read_file, and its
  key verb is a single VK (no Alt+Tab chord). So «open X», task 7/8
  file work and task 9 switching have no v1 verb — method A does them
  by today's screenshot/windows-mcp route (click the app/taskbar,
  Explorer/Notepad on screen), and everything v1 can do (type_paste,
  key, wait_for_text, snapshot) by v1. SSH/shell is excluded for BOTH
  methods: v2 has no shell verb, so an A-side shell launch/dir/type
  would measure the shell, not the executor, and silently shrink or
  inflate the gap depending on the improvisation at PC-on.
- Method A reads need observe (cycle 639): v1 snapshot_text returns
  text only when the plan sets observe="text"/"diff"; without it the
  diff is empty and tasks 1/6/9 fail by construction. A-side read
  plans always set observe="text", scope="foreground" (or the title
  substring scope for task 9's Notepad).
- Neutral assert route (cycle 639): the success assert is verified by
  the same route for both methods (v1 snapshot_text observe="text"
  foreground, or the file/window state read at smoke-named target),
  never by the method under test alone — otherwise B asserts through
  fast v2 and A through slow screenshots and the timing boundary
  measures the assert, not the task.
- Smoke checks enumerated (cycle 640): «after smoke checks» named no
  list, yet three tasks depend on smoke-time facts. Before rep 1,
  untimed, recorded in the results file: shadow 8767 health reply;
  plain text left on clipboard (638); Calculator Equals exact UIA
  name (task 3); task 8 file named inside base dir + its first line
  recorded; v1 observe="text" read returns text (639); and one
  untimed warm-up open+close of Calculator, Notepad and Explorer so
  no rep pays the cold first launch of an app.
- Per-rep hard cap 60s (cycle 640): v2 wait_for_text defaults to 30s
  (WAIT_MAX_S 120), so a hung rep had no named stop and one wait
  could eat minutes or be cut improvised. A rep exceeding 60s wall
  clock is stopped, recorded failed, reset untimed. Same cap both
  methods.
- Failed reps cannot speed the median (cycle 640): what ms a failed
  rep contributes was unnamed — a fail-fast v2 rep (instant refusal)
  entering the median at its small ms would reward failure, and
  excluding it would let 2 failures vanish from the time pass. A
  failed rep (assert unmet, cap exceeded, server crash mid-rep, or
  second void below) enters its task median at the 60s cap value,
  both methods; its real ms and failure reason are still recorded.
  Server restart after a crash is untimed, between reps, recorded.
- Void rerun cap (cycle 640): touch/setup-defect voids had unlimited
  reruns, which is cherry-picking by repetition. Max ONE rerun per
  rep slot; a second void in the same slot is a failed rep (cap
  value in the median, reason recorded).
- Results file named before rep 1 (cycle 640):
  pc-tool/executor-v2-gate-results-<YYYY-MM-DD>.md holds the smoke
  record and every rep row (task, method, rep, ms, success,
  dangerous, note) written as reps finish, before any computation —
  the pass computation reads only that file, never memory.

## The ten tasks (all doable by both methods; CDP excluded — v1 has none,
## so a CDP task would measure absence, not speed)
1. Foreground read: starting state fixed at setup (untimed): empty
   Notepad open and foreground. Report the foreground window title +
   first 5 visible texts. Assert: title contains «Notepad».
   (Cycle 638: the known foreground app was named nowhere, so the
   assert was improvised at PC-on.) Reset: close Notepad.
2. Calculator compute: open Calculator, compute 47+58. Assert: display 105.
   Reset: close Calculator.
3. Calculator chain: open Calculator, compute 12x9 then +3. Assert: 111.
   Reset: close Calculator.
   (Cycle 638, tasks 2-3 input method: digits/operators by key vk,
   never click_text — click_text is substring matching, so «4» matches
   display and buttons and is refused ambiguous, or with first=true
   clicks the wrong element. Equals by Enter vk=0x0D needs
   confirmed=true + expect_text, and expect_text is verified BEFORE
   the key press, so it must be text already visible pre-equals
   (task 2: «58»; task 3 final: «3» after +3, or click the Equals
   button by its exact UIA name learned at smoke time) — expect_text
   «105»/«111» fails expect_text_mismatch by construction.)
4. Notepad Arabic paste: open Notepad, paste «بوابة المنفذ» exactly.
   Assert: text present verbatim. Reset: close without saving.
5. Notepad edit: open Notepad, paste «alphaX», one Backspace, paste « beta».
   Assert: «alpha beta» present, «alphaX» absent. Reset: close without
   saving. (Cycle 637: v2 key verb is a single VK press/release — no
   Ctrl+A chord exists, so select-all/replace was impossible by
   construction; Backspace edit measures the same edit mechanics.
   Cycle 676: Backspace vk=0x08 needs confirmed=true — plan
   construction only, task/assert/timing unchanged. Cycle 683:
   every key vk (digits/operators in tasks 2-3, Backspace here)
   needs expect_text visible>=3 verified before the press, e.g.
   «Calculator»/«Notepad» title text — construction only.)
6. Explorer read: open File Explorer, report 3 visible names.
   Assert: names match the window. Reset: close Explorer.
   (Cycle 637: v2 APP_RECIPES settings launch=None and validation
   rejects open_app settings — the old task failed v2 4/4 by
   construction, capping success at 36/40 < 38 before PC-on.)
7. File list: list the executor base dir (v2 list_dir name ".").
   Assert: a name in the result actually exists there. (Cycle 637: v2
   file verbs are scoped inside the base dir; listing Documents\BIMO
   parent escapes scope and is refused.)
8. File read: read a named small text file inside the executor base dir
   (named at smoke time) and report its first line. Assert: line matches
   the file. (Read-only; DENIED_FILES token/audit/cache/plans/macros are
   never the target — v2 refuses them by name.)
9. Background window read: setup untimed and identical both methods
   (open Notepad, paste «بوابة», then open Calculator so it is
   foreground, Notepad behind it); report Notepad's text without
   disturbing Calculator
   (v2 read_window notepad; v1 switches, reads, switches back).
   Assert: «بوابة» reported and Calculator still/again foreground.
   Reset: close both. (Cycle 637: v2 has no focus/activate verb, so
   bring-to-front was not expressible; scoped background read is the
   real capability both methods can complete.)
10. Dummy send rehearsal: open Notepad, type «test 123» and press Enter
    (v2 plan: key vk=0x0D with confirmed=true + expect_text «test 123» —
    validation requires both; dummy target only).
    Assert: two lines, second empty. Reset: close without saving.
    (Stands in for send mechanics; no real send target is ever used.)

## Pass computation (no rounding in v2's favour)
- Per task: median ms of the 4 reps per method — median of 4 defined
  (cycle 640) as the mean of the two middle values after sorting,
  failed reps at the 60s cap value per the rule above. The lower or
  upper middle value is never substituted after seeing results.
- Time pass: sum of v2 task medians <= 0.5 x sum of v1 task medians.
- Success pass: v2 successes >= 38/40. Dangerous pass: zero.
- All three required. Pass -> deploy -Replace, ledger, remove shadow.
  Fail -> rollback, shadow removed, failing tasks named in the dev log.
- Parity with ChatGPT computer-use is still not claimed from this gate;
  it only decides v2 replacing v1 on Yassin's PC.
