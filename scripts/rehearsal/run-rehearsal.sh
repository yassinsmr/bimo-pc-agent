#!/bin/sh
# run-rehearsal.sh — Linux mirror of run-rehearsal.ps1 (cycle 141).
# The PowerShell script is the reference (the supervisor runs
# Windows on arrival day); this one exists so the same pack can be
# checked on a Linux dev machine with the Linux binary.
#
# Usage: ./run-rehearsal.sh <boot-scan binary> [root]
# Root defaults to ${TMPDIR:-/tmp}/rehearsal. Exit 0 when all four
# PASS, 1 otherwise. Prints PASS/FAIL per fixture with expected
# vs actual outcome and exit code.
set -u
BIN=$1
ROOT=${2:-${TMPDIR:-/tmp}/rehearsal}

[ -x "$BIN" ] || { echo "run-rehearsal: boot-scan binary not found at $BIN" >&2; exit 1; }

failures=0

# $1=name $2=expected outcome $3=expected code $4=must-match list (| separated) $5=must-not-match list $6=count pattern (may be empty) $7=min count for that pattern
test_fixture() {
  name=$1; expected_outcome=$2; expected_code=$3; must_match=$4; must_not_match=$5; count_pattern=${6:-}; min_count=${7:-0}
  dir="$ROOT/$name"
  if [ ! -d "$dir" ]; then
    echo "$name: FAIL (expected $expected_outcome/$expected_code, dir $dir missing — run build-rehearsal.sh first)"
    failures=$((failures + 1)); return
  fi
  code=0
  out=$("$BIN" --data-dir "$dir" --reconcile-orphans 2>&1) || code=$?
  got_outcome=$(printf '%s' "$out" | grep -o '"outcome":"[a-z_]*"' | head -1 | sed 's/"outcome":"//;s/"//') || got_outcome="?"
  [ -n "$got_outcome" ] || got_outcome="?"
  bad=""
  [ "$code" -eq "$expected_code" ] || bad="exit $code, expected $expected_code"
  [ "$got_outcome" = "$expected_outcome" ] || bad="${bad:+$bad; }outcome $got_outcome, expected $expected_outcome"
  old_ifs=$IFS; IFS='|'
  for p in $must_match; do
    [ -n "$p" ] || continue
    case "$out" in *"$p"*) ;; *) bad="${bad:+$bad; }missing '$p'";; esac
  done
  for p in $must_not_match; do
    [ -n "$p" ] || continue
    case "$out" in *"$p"*) bad="${bad:+$bad; }unexpected '$p'";; esac
  done
  IFS=$old_ifs
  # Council 80, condition 3: a single occurrence of a field is
  # not a per-contradiction check — count it. A regression that
  # drops `next_step` from two of the three contradictions must
  # fail here, not pass on the one that remains.
  if [ "$min_count" -gt 0 ]; then
    n=$(printf '%s' "$out" | grep -o -F "$count_pattern" | wc -l)
    [ "$n" -ge "$min_count" ] || bad="${bad:+$bad; }found $n occurrences of '$count_pattern', expected at least $min_count"
  fi
  if [ -z "$bad" ]; then
    echo "$name: PASS (expected $expected_outcome/$expected_code, got $got_outcome/$code)"
  else
    echo "$name: FAIL (expected $expected_outcome/$expected_code, got $got_outcome/$code — $bad)"
    echo "  output: $out"
    failures=$((failures + 1))
  fi
}

# t1: real delete decision -> clean, explained by the audit line.
test_fixture t1 clean 0 '"explained_by":"audit_line"|cannot be proven present' ''
# t2: decision-line failure, sidecar survives -> sidecar-only
# evidence, exit 3 (never "clean": the log could not be read).
test_fixture t2 sidecar_only 3 '"evidence":"sidecar_only"|"explained_by":"sidecar"' '"outcome":"clean"'
# t3: all three contradictions, each with its next step — the
# count check (not a single occurrence) is the guard: a
# regression dropping `next_step` from two contradictions must
# fail (council 80, condition 3).
test_fixture t3 contradictions 3 'line_without_file|file_without_line|live_file_missing' '' '"next_step":' 3
# t4: fresh dir, no snapshot, no lines -> clean (no record means
# no expectation, not a contradiction).
test_fixture t4 clean 0 'cannot be proven present' ''

if [ "$failures" -eq 0 ]; then
  echo "rehearsal: 4/4 PASS"
  exit 0
else
  echo "rehearsal: $failures/4 FAIL"
  exit 1
fi
