#!/usr/bin/env bash
# chain-order-regression.sh - council 121 idea 3 (DECIDED cycle
# 252: EXECUTE - the idea survived two untouched units, §69 then
# §71, so the decision was due in the §70 build/closeout cycle):
# a regression test for the seal chain's step order. It replays
# the exact sequence that once broke silently between chain
# steps - `--full` then `--auto` then check 30 - on TEMPORARY
# coverage/history files (the real files are never touched),
# and fails unless check 30 still passes after `--auto`.
# What it guards: a shallow `--auto` re-stamp downgrading the
# deep `--full` stamps (the monotone-merge rules of §68/§69
# plus the per-subfield stamps of §69/§70 are what make the
# sequence safe - this test proves the SEQUENCE, not just the
# rules in isolation; R9b/R13 prove the merge, this proves
# the end-to-end order). `--auto` runs ONE rotation in ONE
# mode per invocation, so step 2 runs it twice (delete, then
# --corrupt) to replay both modes. Cost: one real --full run
# (~19 min) plus two --auto rotations (~2 min each) - run
# DETACHED, never in the foreground, and never in parallel
# with another real-cell run (CPU contention). Consumer: the
# regression pack - run once per unit that touches the
# stamp/merge/check path (update_coverage, provenance_check,
# check_coverage), and its verdict is recorded in the dev log
# as closeout evidence. It is NOT wired into every seal
# chain: the chain already runs --full (step 2) and the
# controls (step 4) - this test is the on-demand ordering
# proof, run when the path it guards changes. ONE real-state
# touch: `--auto` advances the rotation pointer file
# (scripts/.seal-matrix-rotation) on success - the script
# backs it up before step 2 and restores it byte-identical
# afterwards (verified by sha256); the pointer is not seal
# evidence (the history file is the record), so the restore
# leaves no trace. Exit 0 only when all steps pass.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MATRIX="$ROOT/scripts/seal-deletion-matrix.py"
STATE="$ROOT/scripts/.seal-matrix-rotation"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c252-chain-order-XXXXXXXX")"
COV="$WORK/cov.json"
HIST="$WORK/hist.jsonl"
echo "chain-order regression: work dir $WORK (temp files only)"
echo "--- step 1: --full on a temp summary (expect 46/46)"
python3 -u "$MATRIX" --full --coverage-file "$COV" --history-file "$HIST" > "$WORK/full.log" 2>&1
FULL_RC=$?
if [ "$FULL_RC" -ne 0 ] || ! grep -q "deletion-matrix: 46/46 cells passed" "$WORK/full.log"; then
  echo "FAIL: --full did not reach 46/46 (rc=$FULL_RC; see $WORK/full.log)"
  tail -5 "$WORK/full.log"
  exit 1
fi
echo "step 1 GREEN: --full 46/46 on temp files"
echo "--- step 2: --auto after --full (delete, then corrupt) - rotation pointer backed up first"
STATE_SHA="$(sha256sum "$STATE" 2>/dev/null | cut -d' ' -f1)"
cp "$STATE" "$WORK/rotation-state.bak" 2>/dev/null || echo "INFO: no rotation state file to back up (first run)"
python3 -u "$MATRIX" --auto --coverage-file "$COV" --history-file "$HIST" > "$WORK/auto-delete.log" 2>&1
AUTO_RC=$?
if [ "$AUTO_RC" -ne 0 ]; then
  echo "FAIL: --auto (delete) failed after --full (rc=$AUTO_RC; see $WORK/auto-delete.log)"
  tail -5 "$WORK/auto-delete.log"
  cp "$WORK/rotation-state.bak" "$STATE" 2>/dev/null || true
  exit 1
fi
python3 -u "$MATRIX" --auto --corrupt --coverage-file "$COV" --history-file "$HIST" > "$WORK/auto-corrupt.log" 2>&1
AUTO_RC=$?
if [ "$AUTO_RC" -ne 0 ]; then
  echo "FAIL: --auto --corrupt failed after --full (rc=$AUTO_RC; see $WORK/auto-corrupt.log)"
  tail -5 "$WORK/auto-corrupt.log"
  cp "$WORK/rotation-state.bak" "$STATE" 2>/dev/null || true
  exit 1
fi
echo "step 2 GREEN: --auto delete + --auto corrupt rc=0 after --full"
echo "--- step 2b: restore the rotation pointer byte-identical"
if [ -f "$WORK/rotation-state.bak" ]; then
  cp "$WORK/rotation-state.bak" "$STATE"
  RESTORED_SHA="$(sha256sum "$STATE" | cut -d' ' -f1)"
  if [ "$RESTORED_SHA" != "$STATE_SHA" ]; then
    echo "FAIL: rotation pointer restore mismatch ($RESTORED_SHA != $STATE_SHA)"
    exit 1
  fi
  echo "rotation pointer restored byte-identical ($RESTORED_SHA)"
else
  rm -f "$STATE"
  echo "no rotation state file existed before - removed the one --auto created"
fi
echo "--- step 3: check 30 (strict) on the temp summary"
OUT="$(python3 "$MATRIX" --check-coverage --strict-coverage --coverage-file "$COV" 2>&1)"
CHECK_RC=$?
echo "$OUT"
if [ "$CHECK_RC" -ne 0 ] || ! printf '%s' "$OUT" | grep -q "matrix-coverage: PASS"; then
  echo "FAIL: check 30 broke after --full then --auto (rc=$CHECK_RC) - the ordering regression is BACK"
  exit 1
fi
echo "---"
echo "chain-order regression: PASS - --full then --auto (both modes) then check 30 holds (work dir $WORK)"
exit 0
