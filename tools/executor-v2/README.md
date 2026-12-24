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

## Out-of-band STOP latch (cycle 753)

If HTTP `/cancel` cannot get through (connection flood) or the
executor must refuse all new work, create the latch file — exact
name `STOP`, not `STOP.txt`:

```powershell
$stop = "$env:USERPROFILE\Documents\BIMO\executor\STOP"
if (!(Test-Path -LiteralPath $stop)) { New-Item -ItemType File -Path $stop | Out-Null }
```

While it exists: non-dry-run plans refuse with `stop_flag_present`
(plan_id NOT claimed — resend the same plan_id deliberately after
removal; never auto-retry), a running plan stops at the next
cooperative boundary with `stop_flag`, dry-run still validates but
reports `"stop_flag": true`, and health reports `stop_flag`,
`stop_refusals`, and the canonical `stop_file` path. The latch
survives executor restart — restarting does NOT clear it. Only
deliberate removal resumes:

```powershell
Remove-Item -LiteralPath "$env:USERPROFILE\Documents\BIMO\executor\STOP" -Force
```

then confirm health shows `"stop_flag": false` before sending work.
Cooperative brake only: a step already past its last check can
still land; killing the executor process remains the hard stop.

Cycle 754: if STOP lands during a plan's last step, the plan result
keeps its true `ok` (never flipped — a false failure invites a
non-idempotent retry) and adds `"stop_flag": true` meaning
completed-but-halted: start nothing further. Observe text/diff and
the failure screenshot are withheld/discarded if STOP is present at
the disclosure boundary or lands during capture
(`disclosure_withheld_stop`); removing the file mid-run does not
re-enable disclosure in that run.

Cycle 755: if STOP lands after the pre-plan check but before the
first step runs (zero steps executed), the `plan_id` claim is
released (`"claim_released": true`, counted as `stop_releases` in
health) so the same plan can be deliberately resent after removal.
Once any step has been attempted the claim stays burned, and a
cancelled plan's claim is never released.
