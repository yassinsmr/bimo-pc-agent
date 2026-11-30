# Split contract — bimo-pc-agent (public) (council 46, idea 4)

**Status:** adopted directly by council 46 (5/5 صلاح), cycle 102.
**Boundary change, cycle 119:** the private repo now holds THREE
crates — `bimo-hand`, `bimo-dashboard` (added cycle 109) and
`bimo-watchdog` (added cycle 119). The private copy of this file was
updated with the same table in the same cycle.
**Purpose:** the split (council 45 (c), Yassin: «الفصل أولا», cycles
100–101) moved the hand crate to the private repo
`bimo-pc-agent-private`. This contract turns the split from a
behavioural rule into an automated check, so it can never erode
silently in a future push.

## The boundary

| Repo | Owns |
|---|---|
| `bimo-pc-agent` (this repo, public) | `crates/bimo-eye`, `crates/bimo-shot`, the proof gate, the island |
| `bimo-pc-agent-private` | `crates/bimo-hand` + `crates/bimo-dashboard` + `crates/bimo-watchdog` — link / execution / auth code, the guardian dashboard, and the supervisor |

## Rules

1. This repo contains NO link / execution / auth code — never again
   (flaw-hunt council 2026-11-24, cond. 1). In particular: no
   `crates/bimo-hand/`, no `crates/*/src/**/link*.rs`,
   `auth*.rs`, `tailscale*.rs`, `netbird*.rs`, `wireguard*.rs`,
   `headscale*.rs`, and no threat-model docs (`docs/threat-model*`,
   `SECURITY.md`).
2. The hand crate lives ONLY in the private repo. Any hand code
   returning here by mistake is caught by the guard below.
3. The only workflows here are the gate, the eye workflows, the shot
   workflows, and the public-surface guard. No hand workflow may live
   here.

## Enforcement

- `.github/workflows/public-surface-guard.yml` + `public-surface-guard.py`
  (patterns in `public-surface-guard-patterns.txt`): fails the run on
  any guarded path. Runs on every push touching code paths.
- The private side of this contract is enforced there by the
  split-contract guard step in `windows-hand.yml`.
- This file lives in BOTH repos (same content, adapted ownership
  table). A change to the boundary changes this file in both repos
  first, then the code.

## What this contract does NOT cover

- The old public history (4 commits touching `executor.rs`) — the
  split reduces FUTURE exposure only; rewriting that history needs a
  separate decision from Yassin (council 46: out of scope).
