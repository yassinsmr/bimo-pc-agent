#!/bin/sh
# build-rehearsal.sh — Linux mirror of build-rehearsal.ps1 (cycle 141).
# The PowerShell script is the reference (the supervisor runs
# Windows on arrival day); this one exists so the same pack can be
# built and checked on a Linux dev machine with the Linux binary.
# Keep the two in step: same four fixtures, same expected codes.
#
# Usage: ./build-rehearsal.sh <boot-scan binary> <fixtures dir> [root]
# Root defaults to ${TMPDIR:-/tmp}/rehearsal.
# Exit 0 when all four fixtures built; non-zero on first failure.
set -eu
BIN=$1
FIXTURES=$2
ROOT=${3:-${TMPDIR:-/tmp}/rehearsal}

[ -x "$BIN" ] || { echo "build-rehearsal: boot-scan binary not found at $BIN" >&2; exit 1; }
[ -f "$FIXTURES/current-manifest.json" ] || { echo "build-rehearsal: fixture current-manifest.json not found under $FIXTURES" >&2; exit 1; }

FP=$(sha256sum "$FIXTURES/current-manifest.json" | cut -d' ' -f1)

run_decision() {
  # $1 = dir, $2 = expected code, $3 = label, rest = args
  dir=$1; expected=$2; label=$3; shift 3
  code=0
  out=$("$BIN" --data-dir "$dir" "$@" 2>&1) || code=$?
  if [ "$code" -ne "$expected" ]; then
    echo "build-rehearsal: $label exited $code, expected $expected (output: $out)" >&2; exit 1
  fi
  printf '%s' "$out"
}

# Fresh root: a stale fixture from an earlier run would teach the
# wrong state (an old sidecar, a leftover log).
rm -rf "$ROOT"
mkdir -p "$ROOT"

# t1: a real delete decision (line + sidecar + quarantine).
mkdir -p "$ROOT/t1"
cp "$FIXTURES/current-manifest.json" "$ROOT/t1/manifest.json"
cp "$FIXTURES/current-manifest.json" "$ROOT/t1/manifest.target.json"
out=$(run_decision "$ROOT/t1" 0 "t1 decision" --record-decision manifest.target.json --decision delete --reason "t1 rehearsal: real delete decision" --fingerprint "$FP")
case "$out" in *'"outcome":"recorded"'*) ;; *) echo "build-rehearsal: t1 decision printed '$out', expected outcome recorded" >&2; exit 1;; esac
echo "t1 built: real delete decision recorded"

# t2: the audit log is a directory, so the decision-line write
# fails. The move stands and the sidecar survives (cycle 140,
# council 79): the decision exits 3 and its error must name the
# live position in orphans/ and the exact replay command.
mkdir -p "$ROOT/t2"
cp "$FIXTURES/current-manifest.json" "$ROOT/t2/manifest.json"
cp "$FIXTURES/current-manifest.json" "$ROOT/t2/manifest.target.json"
mkdir "$ROOT/t2/recheck.log.jsonl"
out=$(run_decision "$ROOT/t2" 3 "t2 decision" --record-decision manifest.target.json --decision delete --reason "t2 rehearsal: decision-line failure" --fingerprint "$FP")
case "$out" in *'orphans/'*) ;; *) echo "build-rehearsal: t2 decision error printed '$out', expected it to name the live position in orphans/" >&2; exit 1;; esac
case "$out" in *'--replay-decision-line'*) ;; *) echo "build-rehearsal: t2 decision error printed '$out', expected the replay command" >&2; exit 1;; esac
echo "t2 built: decision-line failure, move stands, sidecar survives"

# t3: all three contradictions in one dir.
mkdir -p "$ROOT/t3/orphans"
cp "$FIXTURES/current-manifest.json" "$ROOT/t3/manifest.json"
cp "$FIXTURES/current-manifest.json" "$ROOT/t3/manifest.target.json"
cp "$FIXTURES/current-manifest.json" "$ROOT/t3/manifest.pre-recover.json"
out=$(run_decision "$ROOT/t3" 0 "t3 keep decision" --record-decision manifest.target.json --decision keep --reason "t3 rehearsal: keep")
case "$out" in *'"outcome":"recorded"'*) ;; *) echo "build-rehearsal: t3 keep decision printed '$out', expected outcome recorded" >&2; exit 1;; esac
out=$(run_decision "$ROOT/t3" 0 "t3 delete decision" --record-decision manifest.pre-recover.json --decision delete --reason "t3 rehearsal: delete" --fingerprint "$FP")
case "$out" in *'"outcome":"recorded"'*) ;; *) echo "build-rehearsal: t3 delete decision printed '$out', expected outcome recorded" >&2; exit 1;; esac
rm -f "$ROOT/t3/manifest.target.json"
qcount=$(ls "$ROOT/t3/orphans"/*.orphan 2>/dev/null | wc -l)
[ "$qcount" -eq 1 ] || { echo "build-rehearsal: t3 delete decision left $qcount quarantined files, expected 1" >&2; exit 1; }
rm -f "$ROOT"/t3/orphans/*.orphan
cp "$FIXTURES/current-manifest.json" "$ROOT/t3/orphans/stray.json.1700000000.orphan"
echo "t3 built: three contradictions in one dir"

# t4: a fresh dir — no snapshot, no lines.
mkdir -p "$ROOT/t4"
echo "t4 built: fresh dir, no snapshot, no lines"

echo "rehearsal fixtures built under $ROOT"
