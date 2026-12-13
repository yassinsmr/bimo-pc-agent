#!/bin/sh
# match-real.sh — Linux mirror of match-real.ps1 (cycle 143).
# The PowerShell script is the reference (the supervisor runs
# Windows on arrival day); this one exists so the same sort can
# be checked on a Linux dev machine with the Linux binary.
#
# Usage: ./match-real.sh <boot-scan binary> <real data dir> [timings log]
# Timings log defaults to timings.jsonl beside this script.
# Exit 0 when a row matched, 1 when no row matched or on a
# usage error. Prints the matched row and the literal work step.
set -u
BIN=$1
DIR=${2:-}
LOG=${3:-$(dirname "$0")/timings.jsonl}

[ -n "$DIR" ] || { echo "match-real: usage: match-real.sh <boot-scan binary> <real data dir> [timings log]" >&2; exit 1; }
[ -x "$BIN" ] || { echo "match-real: boot-scan binary not found at $BIN" >&2; exit 1; }
[ -d "$DIR" ] || { echo "match-real: data dir not found at $DIR" >&2; exit 1; }

start=$(date +%s%N)
code=0
out=$("$BIN" --data-dir "$DIR" --reconcile-orphans 2>&1) || code=$?
end=$(date +%s%N)
seconds=$(awk "BEGIN {printf \"%.2f\", ($end - $start) / 1000000000}")

outcome=$(printf '%s' "$out" | grep -o '"outcome":"[a-z_]*"' | head -1 | sed 's/"outcome":"//;s/"//')
[ -n "$outcome" ] || outcome="?"

row="none"
if [ "$outcome" = "clean" ]; then
  if printf '%s' "$out" | grep -q '"explained_by":"audit_line"'; then
    row="t1"
  elif printf '%s' "$out" | grep -q '"orphans":\[\]'; then
    # No orphans and no explained entries: the fresh dir.
    if printf '%s' "$out" | grep -q '"explained":\[\]'; then row="t4"; else row="t1"; fi
  else
    row="t1"
  fi
elif [ "$outcome" = "sidecar_only" ]; then
  row="t2"
elif [ "$outcome" = "contradictions" ]; then
  row="t3"
fi

# Timing (council 80 idea C): one JSON line per real sort.
# A measurement failure must never hide a matched row: warn
# and continue (council 82, condition 4). The braces put the
# redirect itself under 2>/dev/null, so a failed open does not
# leak the shell's own error line onto stderr.
{ printf '{"ts":"%s","outcome":"%s","row":"%s","seconds":%s,"reconcile_exit":%s}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$outcome" "$row" "$seconds" "$code" >> "$LOG"; } 2>/dev/null \
  || echo "match-real: warning: could not write timings log $LOG — continuing" >&2

if [ "$row" = "none" ]; then
  echo "match-real: NO ROW MATCHED (outcome $outcome, reconcile exit $code) — sort this failure by hand, do not trust any fixture row for it"
  echo "  raw output: $out"
  exit 1
fi

echo "match-real: row $row (outcome $outcome, reconcile exit $code, sorted in ${seconds}s)"

replay_command() {
  # $1 = quarantine path (orphans/<name>.orphan, relative to the
  # data dir). The command always carries the full --data-dir.
  echo "  $BIN --data-dir \"$DIR\" --replay-decision-line $1"
}

# $1 = sidecar file, $2 = field name — extract a string field,
# tolerating spaces around the colon: sidecars are JSON, and a
# sidecar rewritten by another tool need not be compact.
sidecar_field() {
  grep -o "\"$2\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$1" | head -1 | sed "s/\"$2\"[[:space:]]*:[[:space:]]*\"//;s/\"\$//"
}

if [ "$row" = "t1" ]; then
  # Name what actually explains the state — the row is a
  # training-row name, not a claim the decision was `delete`
  # (council 82, condition 3).
  bys=$(printf '%s' "$out" | grep -o '"explained_by":"[a-z_]*"' | sed 's/"explained_by":"//;s/"//' | sort -u | paste -sd ', ' -)
  echo "  step: no action — clean, a real record explains the state (explained_by: $bys; like t1)"
elif [ "$row" = "t4" ]; then
  echo "  step: no action — clean, no record at all (like t4). Note: clean means no record contradicts the observed state, not proof of presence"
elif [ "$row" = "t2" ]; then
  echo "  step 1: the audit log could not be read (like t2) — fix the log first, the reconcile cannot judge without it"
  if [ -d "$DIR/recheck.log.jsonl" ]; then
    echo "  the log is a directory (it is itself the failure) — remove it first; it holds no lines to lose:"
    echo "  rm -rf \"$DIR/recheck.log.jsonl\""
  else
    echo "  the log is not a directory — restore it from backup; do not delete it: every keep decision lives only in the log"
  fi
  echo "  step 2: restore the decision line for each orphan that has a decision sidecar (full commands — --data-dir included):"
  for qp in $(printf '%s' "$out" | grep -o '"quarantine_path":"[^"]*"' | sed 's/"quarantine_path":"//;s/"//' | sort -u); do
    if [ -f "$DIR/$qp.decision.json" ]; then
      # Read the decision first: replay refuses every
      # non-delete decision, so a printed replay command for
      # a `keep` sidecar would fail in the supervisor's hands
      # (council 82, condition 1).
      decision=$(sidecar_field "$DIR/$qp.decision.json" decision)
      if [ "$decision" = "delete" ]; then
        echo "  replay the decision line for $qp:"
        replay_command "$qp"
      elif [ "$decision" = "keep" ]; then
        # No command can restore a keep line (verified live,
        # cycle 143): replay refuses every non-delete decision,
        # and re-record refuses because the live file was moved
        # to orphans/ — the decision survives only in the
        # sidecar. After step 1 the reconcile is clean with the
        # orphan explained by the sidecar.
        echo "  the decision on $qp is keep — no command can restore its line (replay refuses non-delete; re-record refuses because the live file was moved); the decision survives only in the sidecar — do NOT delete it; after step 1, re-running the reconcile will be clean with the orphan explained by the sidecar"
      elif [ -n "$decision" ]; then
        # No command can decide it either: the live file was
        # moved to orphans/, so --record-decision refuses too.
        # Inspect the quarantine file by hand and, if it must
        # be kept, move it back to the data-dir root, then
        # record the decision on the restored live file.
        echo "  (orphan $qp records a $decision decision — no replay command; inspect the quarantine file by hand and, if it must be kept, move it back to the data-dir root, then record the decision on the restored live file)"
      else
        echo "  (orphan $qp has a sidecar but no readable decision — no replay command for it; inspect the quarantine file by hand and, if it must be kept, move it back to the data-dir root, then record the decision on the restored live file)"
      fi
    else
      echo "  (orphan $qp has no decision sidecar — no replay command for it; inspect the quarantine file by hand and, if it must be kept, move it back to the data-dir root, then record the decision on the restored live file)"
    fi
  done
  echo "  step 3: re-run the reconcile on the same dir:"
  echo "  $BIN --data-dir \"$DIR\" --reconcile-orphans"
elif [ "$row" = "t3" ]; then
  echo "  step: follow the next_step printed in each contradiction literally — it is the named order of work:"
  # Scope every extraction to the contradictions array: the
  # report carries `file` fields in `explained` too, and field
  # order is alphabetical, never source order. Kinds, files
  # and next_steps appear in document order, one per
  # contradiction, so pairing by index is exact.
  contra=$(printf '%s' "$out" | sed 's/.*"contradictions":\[//; s/\],"explained".*//')
  kinds=$(printf '%s' "$contra" | grep -o '"kind":"[a-z_]*"' | sed 's/"kind":"//;s/"//')
  steps=$(printf '%s' "$contra" | grep -o '"next_step":"[^"]*"' | sed 's/"next_step":"//;s/"$//')
  files=$(printf '%s' "$contra" | grep -o '"file":"[^"]*"' | sed 's/"file":"//;s/"//')
  i=0
  lwfi=0
  printf '%s\n' "$kinds" | while IFS= read -r kind; do
    i=$((i + 1))
    step=$(printf '%s\n' "$steps" | sed -n "${i}p")
    file=$(printf '%s\n' "$files" | sed -n "${i}p")
    echo "  [$kind] $file: $step"
    if [ "$kind" = "line_without_file" ]; then
      # The README's full replay command applies only when
      # the missing line was a `delete` decision. Take this
      # contradiction's whole object (fields serialize
      # alphabetically — kind, next_step, quarantine_path —
      # never assume adjacency) and read its sidecar — never
      # assume the decision.
      lwfi=$((lwfi + 1))
      qp=$(printf '%s' "$contra" | grep -o '"kind":"line_without_file"[^}]*}' | sed -n "${lwfi}p" | grep -o '"quarantine_path":"[^"]*"' | sed 's/"quarantine_path":"//;s/"//')
      if [ -n "$qp" ] && [ -f "$DIR/$qp.decision.json" ]; then
        decision=$(sidecar_field "$DIR/$qp.decision.json" decision)
        if [ "$decision" = "delete" ]; then
          echo "  the missing line was a delete decision — replay it (full command — --data-dir included):"
          replay_command "$qp"
        elif [ -n "$decision" ]; then
          echo "  (the missing line was a $decision decision, not delete — no replay command; follow the next_step above)"
        else
          echo "  (the sidecar names no decision — no replay command; follow the next_step above)"
        fi
      else
        echo "  (no decision sidecar for this quarantine path — the decision is unknown; no replay command; follow the next_step above)"
      fi
    fi
  done
fi
exit 0
