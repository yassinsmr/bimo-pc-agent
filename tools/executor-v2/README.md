# Executor v2 (local PC control speed tool)

Localhost-only plan executor for BIMO's PC control: one batched plan per
round-trip, allowlisted verbs only (no free shell), token auth, audit log,
dangerous actions require explicit confirmation.

## Status (2026-12-23)

- Cycles 642-668 hardened and sped up the GUI path locally; mock-backend
  tests: **118/118** (`python3 test-executor-v2.py`).
- The ten-task gate on the real PC still **fails on time**: ratio 0.742
  against the <=0.5 target (success 40/40, zero dangerous). See
  `executor-v2-ten-task-gate-sheet.md` and
  `executor-v2-gate-results-2026-12-22.md`.
- No success/parity claim until the gate is re-run on the PC with the same
  sheet. Deployment stays shadow-only (port 8767 beside v1 on 8766);
  `-Replace` in `deploy-executor-v2.ps1` only after the gate passes.
- Per-cycle evidence: `cycles/cycle642-*.md` ... `cycles/cycle668-*.md`.

## Files

- `bimo-executor-v2.py` — the executor (binds 127.0.0.1 only)
- `test-executor-v2.py` — mock-backend tests, no PC needed
- `executor-client-v2.py` — batch client (token from env, never printed)
- `deploy-executor-v2.ps1` — shadow deploy + health/version assertions
