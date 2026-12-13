#!/usr/bin/env bash
# capture-test-output.sh — §38, council 86 idea C.
#
# Save every workspace test suite's full output, dated, so a
# failing test is never again "two failures, no names" (the
# flicker in cycles 146 and 147, where the names were lost
# because the output was not kept). Usage:
#
#   scripts/capture-test-output.sh <cycle-tag>   # e.g. c148
#
# Each suite (bimo-watchdog, bimo-dashboard, bimo-hand) runs on
# its own and its whole output lands in
#   hidden_files/dev/evidence/<tag>-<crate>.log
# plus one summary line per suite in <tag>-summary.txt. All three
# suites run even when one fails, and the script exits non-zero
# when any suite failed — after saving everything.
set -u

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 <cycle-tag>   (e.g. c148)" >&2
  exit 2
fi
TAG="$1"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# The repo root is hidden_files/dev/private-seed, so the shared
# evidence dir (hidden_files/dev/evidence, where the c147 hand
# capture lives) is one level up, not two.
EVIDENCE="$ROOT/../evidence"
# Fail loudly when the evidence dir is not where it must be:
# silently creating it in the wrong place (the first-run path
# bug in cycle 148) would hide the logs from the next cycle.
if [ ! -d "$EVIDENCE" ]; then
  echo "evidence dir missing: $EVIDENCE — refusing to create it; check the repo layout" >&2
  exit 2
fi

cd "$ROOT" || exit 2
export PATH="$HOME/.cargo/bin:$PATH"

OVERALL=0
: > "$EVIDENCE/$TAG-summary.txt"
for CRATE in bimo-watchdog bimo-dashboard bimo-hand; do
  LOG="$EVIDENCE/$TAG-$CRATE.log"
  echo "=== $TAG $CRATE: $(date -u +%Y-%m-%dT%H:%M:%SZ) ===" > "$LOG"
  if cargo test -p "$CRATE" >> "$LOG" 2>&1; then
    CODE=0
  else
    CODE=$?
    OVERALL=1
  fi
  # The lib suite's own verdict line — the FIRST "test result:"
  # line, ok or FAILED alike. (Taking the first *ok* line was a
  # defect: when the lib suite fails, its line reads FAILED and a
  # later bin's ok line would stand next to exit=1 — a lying
  # summary. Found by council 87 review, fixed before adoption.)
  RESULT="$(grep -E '^test result:' "$LOG" | head -1)"
  PASSED="$(echo "$RESULT" | sed -E 's/.* ([0-9]+) passed; .*/\1/')"
  FAILED="$(echo "$RESULT" | sed -E 's/.* ([0-9]+) failed; .*/\1/')"
  echo "$CRATE exit=$CODE passed=$PASSED failed=$FAILED :: $RESULT" >> "$EVIDENCE/$TAG-summary.txt"
  echo "$CRATE exit=$CODE passed=$PASSED failed=$FAILED"
done
echo "logs: $EVIDENCE/$TAG-{bimo-watchdog,bimo-dashboard,bimo-hand}.log"
cat "$EVIDENCE/$TAG-summary.txt"
exit $OVERALL
