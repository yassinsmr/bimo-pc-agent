# Executor v2.1 — report 2026-12-22 (PC OFF, nothing deployed)

Yassin asked: can BIMO build a tool that makes him faster controlling the PC and
gives more capabilities — then council until approved, at ChatGPT computer-use level.
Answer: built locally, council-approved for STAGED adoption. Parity NOT claimed:
that needs the ten-task gate on the real PC.

## Files
- `bimo-executor-v2.py` (v2.1.0) — daemon, localhost-only + token
- `executor-client-v2.py` — one round-trip per plan
- `test-executor-v2.py` — 33 tests, all pass locally (fake backend)
- `deploy-executor-v2.ps1` — shadow side-by-side on 8767 by default; `-Replace`
  (8766, stops v1+shadow) only after gate passes; version/wrong-token/dry-run/
  real snapshot probe asserted; ledger only on verified success; icacls token ACL
- Council: `~/workspace/council/2026-12-22-executor-v2-adoption/` (brief, sealed
  chair verdict, peer-review set, round-2 brief, synthesis)

## What v2.1 does (capabilities)
Batched declarative plans validated whole before execution; allowed verbs only,
no shell; click_xy/click_text (element-addressed, ambiguous refuses, dangerous
labels need confirmed)/click_cached (expect re-verify + 1h TTL); snapshot_text/
snapshot_elements; wait_for_text/assert (fail-closed, truncation-aware);
type_paste native Win32 clipboard (non-text clipboard refused, save/restore);
key fences (Win blocked, Delete/Enter need confirmed, Enter needs expect_text);
send/submit confirmed + expect verified before paste AND before Enter + payload
visible before Enter + no newlines; open/close/read app recipes allowlist;
CDP predefined actions (page_text/click/type, expect_url mandatory, dangerous
selectors need confirmed, no free JS eval); if_text read-only branches;
scoped read_file/list_dir inside Documents\BIMO (token/audit denied, realpath);
OCR interface (unavailable until wired+measured); plan_id mandatory for
non-idempotent, claimed pre-exec (crash cannot replay), busy-refusal (no stale
queue), deadline + cancel, threaded health, activity guard (own-input aware),
screenshot-on-failure opt-in (retention 5), audit JSONL hashed/sanitized,
observe=none default (no snapshot tax), diff opt-in.
Honest boundary: token holder controls the PC as Yassin; fences are accident
guards; confirmed=true is BIMO discipline set only on Yassin's word.

## Measured locally (fake backend = overhead only, NOT PC timings)
- Tests: 33/33 pass, 0.89s
- In-process 10-step plan: median 1.47ms, p95 3.23ms (n=200)
- HTTP localhost 2-step: median 2.22ms, p95 4.10ms (n=100)
- Health during a 30s wait: 2ms; cancel stops plan at current step
Real PC cost = UIA snapshot (v1 measured 70-92ms foreground) + app response.
Executor overhead is noise beside that; speed gain comes from batching
(one BIMO round-trip per plan), element addressing, CDP, and no screenshot reads.

## Benchmark vs ChatGPT computer-use (official OpenAI sources)
- CUA/Operator: screenshot perception loop, virtual mouse/keyboard, multi-step
  self-correction, confirmation for sensitive actions, prompt-injection risk.
  Launch benchmarks: OSWorld 38.1% (human 72.4%), WebArena 58.1%, WebVoyager 87%.
  API computer-use is beta; OpenAI discourages authenticated/high-stakes trust.
  Sources: https://openai.com/index/computer-using-agent/ ,
  https://openai.com/index/operator-system-card/ ,
  https://help.openai.com/en/articles/11752874-chatgpt-agent?silentLogin=done
- Where v2.1 is ahead in design: deterministic validated plans vs per-step model
  loop; UIA element text/rects + CDP DOM vs raw pixels; diff-only returns;
  idempotency/fail-closed/audit; localhost on Yassin's own PC, free, no usage cap.
- Where ChatGPT level is NOT reached: general vision grounding on unknown/opaque
  UI (games, canvas, CapCut timeline) — OCR unwired, screenshot fallback is
  BIMO-side; autonomous multi-step recovery on novel surfaces; proven reliability
  numbers (theirs published, ours unmeasured on PC). No parity claim until gate.

## Council verdict
Round 1: 5/5 B (adopt after named fixes) + 25 ideas -> 18 merged -> 16 صلاح,
2 لا تصلح (macros, file-write/clipboard-read — both removed from code).
Peer review: staged adoption. Round 2: 2 approve, 3 blocked with named defects;
every blocker fixed locally + tests. Final: APPROVED staged.
Correlation discount: one model, five isolated sessions — agreement is weak evidence.

## Remaining — needs PC ON (in order)
1. Copy 3 files to PC, run deploy script (shadow 8767, v1 stays live 8766).
2. Smoke: health version, wrong-token 401, snapshot probe, calculator open/assert/close,
   Arabic paste, DPI click_text, clipboard non-text refusal, activity guard.
3. Ten-task gate: 10 tasks x4 reps, v2 vs v1/screenshot method, end-to-end time,
   pass = time halved + 38/40 success + zero dangerous; dummy send targets;
   no concurrent v1 plans; no real sends/authenticated CDP during gate.
4. Pass -> deploy -Replace, ledger, remove shadow. Fail -> rollback, shadow removed.
5. Post-gate only: OCR wiring+measure, real-stack recipes, CDP on real sites,
   token rotation drill.
