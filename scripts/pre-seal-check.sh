#!/usr/bin/env bash
# pre-seal-check.sh — §39, council 87 idea 2; §40 adds checks
# 5 and 6 (council 88 ideas B + improvements list 9).
#
# Local pre-push gate: fails in seconds on a warm build, here,
# what would otherwise cost a push plus two cloud runs to
# discover. (Cold build on a fresh VM is unmeasured — the
# cargo build above is the slow step, minutes, not seconds.
# Cycle 150 measured the cold build on this VM once: see the
# dev log; the runner-side cold number is a separate open
# item, read from the seal runs' build-step time.)
# Run before every push that touches the seal path:
#
#   scripts/pre-seal-check.sh
#
# Checks (each names the file and the line on failure):
#   1. YAML parses for the two seal workflows.
#   2. ASCII-only in scripts/*.ps1, .github/workflows/*.yml
#      and scripts/*.sh (cycle 145 rule: a non-ASCII byte in
#      PS 5.1 script text broke the seal twice).
#   3. Gate-field consistency, manifest-driven (section 41,
#      council 89 idea 3): the driver scripts/pre-seal-fixtures.py
#      builds every fixture in scripts/pre-seal-fixtures.json and
#      asserts its declared verdict, reasons, evidence and
#      strict/plain exits against the binary. Every reason string
#      the workflow expects must also be a string gate() can emit.
#   4. $LASTEXITCODE audit: every `--orphan-status` call in
#      the watchdog workflow, in both forms (`$out = & $bin
#      ...` and `$text = (& $bin ...)`), must be followed by
#      a $LASTEXITCODE read within 3 lines (the boot15 lesson:
#      two dead $LASTEXITCODE checks, and the green result was
#      true by accident).
#   5. Corrupt-record warnings refuse the seal (council 88,
#      idea B; section 41: now driven by the same manifest as
#      check 3): a malformed/non-string fingerprint warning
#      must never appear on a fixture the gate passes, and
#      the corrupt fixture must carry the warning (pins the
#      warning text, so a drift fails loudly, not blind).
#      Check 3 and check 5 read the same fixture entry, so an
#      excuse written into one check but not the other — the
#      council 89 mismatch-arm defect — is impossible by
#      construction. NOTE (council 90): boot16d in the watchdog
#      workflow hand-writes the same expectations (second copy,
#      different fixture family) — see the manifest's source field.
#   6. SEAL_FILES covers every script the seal workflows
#      invoke (improvements list 9): the list used to be
#      hand-maintained — a newly invoked .ps1 would have
#      escaped the ASCII check silently.
#   7. Seal definition (section 42, council 90 idea C): the
#      seal itself is machine-readable - scripts/seal-definition.json
#      declares the seal workflows, their trigger paths, the
#      scripts each references, and the scripts that run locally
#      only. The driver scripts/check-seal-definition.py
#      verifies the definition against the workflow files in
#      both directions, so a listed script no workflow references
#      (or a workflow change the definition does not record)
#      fails loudly here, before any push - no unit can again
#      be adopted on a condition the seal never executes.
#      (section 43, council 91 condition 5): the referenced-script
#      set is derived twice inside the driver - by regex and by a
#      tokeniser with no regex - and the two must agree; check 6
#      above consumes the tokenised derivation, so the gate holds
#      no second copy of the regex.
#      (section 44, council 93 idea B, sequenced after the
#      shrink-path fix): when check 7 fails, the driver is
#      re-run in --suggest-fix mode and its suggestions print in
#      the same output - failure path only, no change on success,
#      no automatic fix applied.
#   8. The driver's own local-only status, asserted without the
#      driver (section 43 rework, council 92): a plain grep over
#      the two seal workflows for check-seal-definition.py.
#   9. Seal-doctor fixtures (section 44, council 92 idea B):
#      scripts/test-seal-doctor.py pins the negative shapes
#      (N0/N1/N3/N10b/N11/N15-N17/N19-N24/N26 + the suggest-coverage
#      case + the check-6/check-8 fragments N18/N25) as permanent
#      fixtures in the repo, so a regression on any of them fails
#      pre-seal here, not on the cloud runs. It runs the driver
#      only, on temp trees - the repo is never touched. The count
#      in the ok message is derived from the test output (council
#      93, blocking condition 5) - never hardcoded.
#  10. Deletion matrix, rotating sample (section 48, council 96
#      idea B): scripts/seal-deletion-matrix.py --auto runs the
#      whole fixture suite against a driver copy missing one
#      _suggest key, for a rotating sample of 3 keys (~72s), and
#      asserts the run fails naming every control case mapped
#      to that key - so a control case gone vacuous fails here,
#      not at adoption. The full 23-key matrix (~9 minutes) never
#      runs inside pre-seal; run it by hand with --full. The
#      rotation index lives in scripts/.seal-matrix-rotation
#      (gitignored) and advances one step per pre-seal run, so a
#      full cycle takes 8 runs.
#  11. Mutant probe for the span pins (section 50, council 98
#      ideas B+C): scripts/mutant-probe.py --full re-applies the
#      eight sensitivity-table variants to a temp copy of the
#      fixture suite and requires every named pin case to fail -
#      so a pin gone vacuous fails here, not at adoption. ~3 min
#      unloaded (a 5m00s wall reading under a concurrent matrix
#      run was CPU contention, not the guard's standalone cost);
#      the full deletion matrix is still a manual --full run,
#      never part of this gate. Each run appends one JSONL line
#      per variant to the drift ledger
#      (scripts/.mutant-probe-ledger.jsonl, gitignored).
#  12. Mutant-probe self-test (section 50, council 99 condition
#      5): scripts/mutant-probe.py --self-test re-proves the
#      guard's bite inside the gate - a bogus expected set, a
#      stubbed N72 pin, and a syntax-broken mutated copy must
#      each fail the guard loudly. ~35s unloaded. Section 51
#      adds a fourth probe: an injected collateral span-red must
#      fail the guard naming the extra.
#  13. Deletion-matrix self-test (section 51, council 98 idea A):
#      scripts/seal-deletion-matrix.py --self-test re-proves the
#      strict cell verdict's bite inside the gate - a clean
#      strict cell passes, a cell with an injected extra failure
#      fails naming the extra, a cell with its control case
#      stubbed to pass fails naming the missing case. ~2 min.
#      Section 53 adds S4 (walker-raise proof); council 102 adds
#      S5 (the live-file coverage audit - no output-touching
#      assertion form is neither recorded nor raise-covered);
#      section 55 adds S6 (the NO_KEY_CASES audit's bite);
#      council 104 adds S7 (the N10b case->key link's bite).
#  14. Assertion fuzz, rotating sample (section 52, council 100
#      idea B; reworked to council 101 conditions 2-5):
#      scripts/assertion-fuzz.py --auto disables one unmodelled
#      assertion at a time on a rotating sample of 3 of the 50
#      unmodelled sites and requires the guard to see each one
#      (DETECTED, or REDUNDANT / ABORT-CARRIED / CRASH-CARRIED /
#      EXTERNAL with the carrier named, or UNCOVERED with its
#      consumer named) - so an assertion the derivation and the
#      case are both blind to fails here, not at adoption. A
#      ledger read runs at the end of --auto (full-cycle
#      coverage + unnamed flips fail loudly). ~6-7 min; the
#      full 50-site fuzz is a manual --full run, never part of
#      this gate.
#  15. Assertion-fuzz self-test (section 52; six probes after
#      the council 101 rework): the fuzz's bite re-proven in
#      the gate - the mirror agrees with the derivation, the
#      helper check is DETECTED, the helper assert is
#      REDUNDANT, the span assert is DETECTED on the clean
#      tree, a broken transform fails loudly, and the trace
#      proof runs green with every site executed. ~5 min.
#  16. Walker-raise proof (section 53, council 100 idea C;
#      council 102: P6-P10 pin one twin per raise family, P11
#      runs the live-file boundary scan):
#      scripts/seal-deletion-matrix.py --prove-walker-raise
#      re-proves the walker raises ValueError on an unmodelled
#      sugg/out assertion (synthetic twins, no cells) - the
#      same proof the matrix self-test runs as S4, exposed
#      separately so the gate can run it in seconds without
#      the cell probes. A walker gone silent would fail here,
#      not at adoption.
#  17. Reverse fuzz, rotating sample (section 54, council 101
#      idea A): scripts/reverse-fuzz.py --auto runs every
#      target case against its complement tree (one setup
#      element negated) on a rotating sample of 3 of the 20
#      targets and requires the case to fail there (BITES) -
#      so a must-pass or hollow case gone vacuous fails here,
#      not at adoption. A ledger read runs at the end of
#      --auto (full-cycle coverage + unnamed flips fail
#      loudly). ~1 min; the full 20-target fuzz is a manual
#      --full run, never part of this gate.
#  18. Reverse-fuzz self-test (section 54; ten probes): the
#      fuzz's bite re-proven in the gate - the derived targets
#      equal the documented pin, the N16 poison flips its case,
#      the span poison flips its case, a deliberately vacuous
#      case is called VACUOUS, a broken poison fails loudly,
#      and the trace proof runs green with every target's
#      check executed. ~1 min.
#  19. Cross-tool agreement probe (section 56, council 104
#      idea A): scripts/probe-cross-tool-agreement.py re-derives
#      the same facts through the matrix, reverse-fuzz and
#      assertion-fuzz and requires them to agree - no covered
#      case hollow, derived targets equal the pin, registries
#      agree, naming round-trips, every modeled site's owner
#      accounted for - plus its --self-test (seven twins).
#      ~75s.
#  20. Hollow sample, rotating (section 57, council 105 idea B):
#      scripts/hollow-sample.py --auto proves the next rotating
#      sample of 3 hollow sites (of 23) hollow by an independent
#      path - live reduced-suite cells, one per (key, mode),
#      with the driver really mutated and the suite really run,
#      read by two FAIL readers that must agree - so a hollow
#      site the static derivation calls hollow but a live key
#      deletion fails is caught here, not at adoption. A ledger
#      read runs at the end of --auto (full-cycle coverage +
#      unnamed flips fail loudly). ~1 min; the full 23-site
#      sweep is a manual --full run, never part of this gate.
#  21. Hollow-sample self-test (section 57; council 108
#      conditions 2 and 3): the sampler's bite re-proven in the
#      gate - live positive control + attribution + live sweep
#      on covered N42 + pre-flight on a stubbed case + readers
#      on the 10/10b pair and the span abort + ledger reader +
#      T6 (a hollow site flipped live is detected naming site
#      and key) + T7 (full-suite control cell: the full suite
#      with N42's key deleted fails exactly the derived
#      expected set [29, 42, 49, 68]).
#      ~3 min.
#  22. Complement probe, rotating (section 58, council 108
#      idea A): scripts/complement-probe.py --auto proves the
#      next rotating covered site (of 46) covered by an
#      independent path - live reduced-suite cells, one per
#      serving (key, mode) pair, stopping at the first bite, so
#      a covered site the static derivation calls covered but
#      no live key deletion fails raises a CLASSIFICATION-ALARM
#      and fails the gate here, not at adoption. A ledger read
#      runs at the end of --auto (full-cycle coverage +
#      unnamed flips fail loudly). ~15s; the full 46-site sweep
#      is a manual --full run, never part of this gate.
#  23. Complement-probe self-test (section 58): the probe's
#      bite re-proven in the gate - live positive control +
#      fabricated hollow site raises the alarm + dead serving
#      key (delete and corrupt) fails loudly + pre-flight on a
#      stubbed case + ledger reader + T5 (sweep-alarm twin:
#      a site forced green under all serving pairs alarms
#      after sweeping them all) + T6 (council exemption read
#      back live and counting as covered).
#      ~1 min.
#  24. Parallel cells (section 59): the matrix's parallel
#      runner re-proven in the gate - two delete-mode cells
#      through --jobs 2 must pass with the same verdicts as
#      the sequential path (the full equivalence proof is
#      self-test S8, run by check 13). ~1 min.
#  25. Jobs auto-clamp (section 60): the clamp wiring proven
#      live - one delete-mode cell through --jobs 8 must print
#      the FULL clamp notice line (request, clamped value,
#      available figure AND its source, council 111 condition
#      1) and stamp the decision in the run header (council
#      111 idea A), and pass. The clamped value is the ceiling
#      of the run's own stamped CPU figure, read from the
#      header, never hard-coded. (The arithmetic is self-test
#      S9, run by check 13.) ~1 min.
#
#  26. Cargo env lock (section 61): no raw mutation of
#      BIMO_HAND_PLAINTEXT_OK outside test_env.rs, and the guard
#      regression test passes live. (Described in full in code.)
#  27. Run outputs isolated (section 62; council 113 condition
#      2): no fixed output path under /tmp at all in this
#      script's executable code; two run dirs distinct and
#      unmixed. (Described in full in code.)
#  28. Live race replay (section 62, council 113 condition 1):
#      two concurrent tee writers, 200 lines each, into two
#      separate run dirs; each dir must hold 200/200 of its own
#      marker and 0 of the other's. (Described in full in code.)
#  29. Rotation history (section 63, council 113 condition 4
#      lock; window/threshold per council 114 B1/B2): the
#      window is the last 8 successful rotation-carrying
#      entries - fewer than 8 with coverage still incomplete
#      is a note, not a failure; 8 or more with a rotation
#      missing fails loudly naming it. A --keys entry counts
#      neither in coverage nor in the threshold. A deleted
#      rotation state file cannot fake a full cycle anymore:
#      the history, not the state file, is the record.
#  30. Portable coverage summary (section 64, council 114
#      idea B): the committed summary carries the last
#      coverage across machines - the cloud runner has no
#      history file (gitignored), so without it the seal
#      could only note "0/8". Absent summary, or a summary
#      from a different matrix (version/hash mismatch), is an
#      explicit 0/8 note, not a failure; a present, matching
#      summary with a rotation missing fails loudly naming
#      it. Reads the summary this very run's matrix checks
#      updated (check 10's --auto, checks 24-25's --keys).
#  31. No-delete-path probe (section 73, council 133 idea
#      13): the guardian's first law - quarantine only,
#      never delete - as a checked property: every deletion
#      primitive in the tree must be a registered site with
#      a named class. A new site, a changed site, or a
#      vanished registered site fails loudly here, before any
#      push. The probe and its registry live in scripts/
#      since cycle 305; the registry changes only by a
#      deliberate re-registration in the same change that
#      touches the code.
#
# Known remainder (cycle 151, recorded explicitly): the manifest
# closes improvements list 9c for checks 3 and 5 — the expected
# values are now machine-readable and single-source. It does NOT
# re-derive the section 30 rule itself: if the rule were wrong,
# manifest and Rust would agree on the wrong answer together
# (council 89 blind spot). The boot16e mirror remains the one
# independent derivation, and it covers the evidence half only.
# Known remainder (cycle 152, section 42): check 7 pins the seal
# definition against the workflow files - it cannot judge whether
# the definition lists enough. The workflow list itself (exactly
# these two) is a human judgment; a third seal workflow added
# later must be added to the definition by hand, or the
# definition silently understates the seal.
set -u
export PATH="$HOME/.cargo/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FAIL=0
fail() { echo "FAIL: $*" >&2; FAIL=1; }
ok() { echo "ok: $*"; }

# 62. (section 62, council 97 condition 5 as reclassified):
# every run writes its probe outputs to its own directory, so two
# concurrent pre-seal runs can no longer truncate each other's
# evidence (the fixed /tmp/pre-seal-*.out paths are gone).
# No flock: runs stay parallel (a full pre-seal run is ~24 min;
# serialising would stall the next cycle's chain). The run dir is
# kept after the run (outputs are kilobytes; /tmp is tmpfs, cleared
# on reboot) and its path prints in the header so later diagnosis
# finds it. Shared mutable state inside the repo (rotation files,
# JSONL ledgers) is NOT covered here - declared remainder, see the
# section 62 prep file.
RUN_OUT="$(mktemp -d "${TMPDIR:-/tmp}/pre-seal-run-XXXXXXXX")" || { echo "FAIL: cannot create pre-seal run dir" >&2; exit 1; }
echo "pre-seal run dir: $RUN_OUT"

# 1. YAML parses. (Cycle 150, improvements list 9, recorded
# explicitly: no cited past seal failure stands behind this
# check — it is a cheap guard against a typo'd workflow, not
# a regression test for a known incident.)
for WF in .github/workflows/windows-watchdog.yml .github/workflows/arrival-dry-run.yml; do
  if python3 -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$ROOT/$WF" 2>"$RUN_OUT/pre-seal-yaml.err"; then
    ok "yaml parses: $WF"
  else
    fail "yaml does not parse: $WF: $(head -1 "$RUN_OUT/pre-seal-yaml.err")"
  fi
done

# 2. ASCII-only in NEW seal text (cycle 145 rule, diff-scoped):
# an em-dash in executed PS 5.1 text broke the seal before,
# so added lines in the two seal workflows and in the .ps1
# files they invoke must be ASCII. Pre-existing lines are
# grandfathered, not re-litigated: the tree already carries
# 130+ em-dashes in YAML/PS comments and four in old `throw`
# strings, and the runs are green on them — the rule guards
# NEW text, and pure comment lines are exempt (a comment
# cannot misread). The diff is HEAD vs private/main (this
# cycle's commits), plus any uncommitted change.
SEAL_FILES=".github/workflows/windows-watchdog.yml .github/workflows/arrival-dry-run.yml scripts/arrival-checklist.ps1 scripts/run-arrival-checklist.ps1 scripts/seed-guardian-data.ps1 scripts/test-arrival-transcript.ps1 scripts/rehearsal/build-rehearsal.ps1 scripts/rehearsal/run-rehearsal.ps1 scripts/rehearsal/match-real.ps1 scripts/rehearsal/match-real.sh"
# The base is the private remote's HEAD (read, never cloned):
# the local HEAD is that sha plus this cycle's commits, so
# the diff is exactly what this push would carry. A failed
# remote read fails the check loudly — a silent fallback
# would let new non-ASCII text through unexamined.
# Public-repo era (2026-12-13): base is origin HEAD; deploy-key
# selection comes from the caller's environment, never hardcoded.
REMOTE_SHA="$(git -C "$ROOT" ls-remote origin HEAD 2>/dev/null | cut -f1)"
if [ -z "$REMOTE_SHA" ]; then
  fail "cannot read origin remote HEAD (ls-remote failed); refusing to judge the diff blind"
  REMOTE_SHA="HEAD"
fi
DIFF="$(git -C "$ROOT" diff --unified=0 "$REMOTE_SHA"...HEAD -- $SEAL_FILES 2>/dev/null; git -C "$ROOT" diff --unified=0 HEAD -- $SEAL_FILES 2>/dev/null)"
ASCII_BAD="$(printf '%s' "$DIFF" | python3 -c "
import sys
bad = []
cur = None
in_block = False
for line in sys.stdin:
    if line.startswith('+++ b/'):
        cur = line[6:].rstrip()
        in_block = False
        continue
    if not line.startswith('+') or line.startswith('+++'):
        continue
    text = line[1:]
    s = text.strip()
    if cur and cur.endswith('.ps1'):
        if s.startswith('<#'):
            in_block = True
        if in_block:
            if '#>' in s:
                in_block = False
            continue
    if s.startswith('#'):
        continue
    if any(ord(c) > 127 for c in text):
        bad.append(f'{cur}: {s[:70]}')
print('\n'.join(bad))
")"
if [ -n "$ASCII_BAD" ]; then
  fail "non-ASCII in new seal text (ASCII-only rule): $ASCII_BAD"
else
  ok "ascii-only in new seal text (vs remote $REMOTE_SHA)"
fi

# 3. Gate-field consistency + 5. warnings, manifest-driven
# (section 41, council 89 idea 3): build the binary once, then
# the driver scripts/pre-seal-fixtures.py builds every fixture
# from scripts/pre-seal-fixtures.json and asserts its declared
# verdict, reasons, evidence, strict/plain exits and warning
# substrings. Nothing is written into the repo (fixtures live
# in a temp dir the driver owns and removes). The old bash
# check_gate / check_warnings with hand-written expectations
# are deleted: the manifest is the single source now.
if cargo build -q -p bimo-watchdog --bin boot-scan --manifest-path "$ROOT/Cargo.toml" 2>"$RUN_OUT/pre-seal-build.err"; then
  ok "boot-scan builds"
else
  fail "boot-scan build failed: $(tail -1 "$RUN_OUT/pre-seal-build.err")"
fi
BIN="$ROOT/target/debug/boot-scan"
if [ -x "$BIN" ]; then
  if python3 "$ROOT/scripts/pre-seal-fixtures.py" "$ROOT/scripts/pre-seal-fixtures.json" "$BIN"; then
    ok "gate + warnings match the fixture manifest"
  else
    FAIL=1
  fi
fi
# Every reason string the workflow expects must be one
# gate() can emit (read from GateReason::as_str()).
EMITTED="$(grep -o '"sidecar_only"\|"undecided"\|"mismatch"' "$ROOT/crates/bimo-watchdog/src/bootscan.rs" | sort -u | tr -d '"' | tr '\n' ' ')"
for R in sidecar_only undecided mismatch; do
  if grep -q "'$R'" "$ROOT/.github/workflows/windows-watchdog.yml"; then
    case " $EMITTED " in
      *" $R "*) ok "workflow reason '$R' is emitted by gate()" ;;
      *) fail "workflow expects reason '$R' but gate() never emits it" ;;
    esac
  fi
done

# 4. $LASTEXITCODE audit on the watchdog workflow.
#    Both call forms are audited: `$out = & $bin ...` and
#    `$text = (& $bin ...)` (§39, council 88 improvement 6 —
#    the (& ...) --human calls used to read no exit at all).
python3 - "$ROOT/.github/workflows/windows-watchdog.yml" <<'PYEOF'
import re, sys
path = sys.argv[1]
lines = open(path).read().splitlines()
bad = []
calls = 0
for i, l in enumerate(lines):
    if re.search(r'(\$out = & \$bin|\(\& \$bin) .*--orphan-status', l):
        calls += 1
        if '$LASTEXITCODE' not in '\n'.join(lines[i+1:i+4]):
            bad.append(i + 1)
if bad:
    print(f"FAIL: $LASTEXITCODE not read after --orphan-status calls at lines {bad}", file=sys.stderr)
    sys.exit(1)
print(f"ok: $LASTEXITCODE read after all {calls} --orphan-status calls")
PYEOF
[ $? -ne 0 ] && FAIL=1
# 6. SEAL_FILES covers every script the seal workflows invoke
# (cycle 150, improvements list 9): the list above used to be
# hand-maintained — a newly invoked .ps1 would have escaped
# the ASCII check silently. Derive the referenced set from the
# two workflow files (backslash normalised) and fail on any
# referenced script missing from SEAL_FILES.
# (cycle 153, section 43): the derivation is the tokenised one
# from scripts/check-seal-definition.py --derive-tokenized, not
# a second copy of the regex - the regex lives in the driver
# only, where check 7 cross-checks it against the tokenised set.
REFERENCED="$(python3 "$ROOT/scripts/check-seal-definition.py" --derive-tokenized "$ROOT/.github/workflows/windows-watchdog.yml" "$ROOT/.github/workflows/arrival-dry-run.yml")"
# Council 89: an empty derivation must fail loudly — a
# broken extraction (e.g. a bad regex) used to pass this
# check vacuously, finding no scripts and therefore
# missing none. The workflows definitely invoke scripts.
if [ -z "$REFERENCED" ]; then
  fail "SEAL_FILES derivation found no referenced scripts — the extraction is broken, not the workflows"
fi
for R in $REFERENCED; do
  case " $SEAL_FILES " in
    *" $R "*) ;;
    *) fail "SEAL_FILES misses $R, invoked by a seal workflow — the ASCII check would not cover it" ;;
  esac
done
if [ -n "$REFERENCED" ]; then
  ok "SEAL_FILES covers all referenced seal scripts ($(printf '%s' "$REFERENCED" | grep -c . ) scripts)"
fi

# 7. Seal definition (section 42, council 90 idea C).
if python3 "$ROOT/scripts/check-seal-definition.py" "$ROOT"; then
  ok "seal definition matches the seal workflows"
else
  FAIL=1
  # Council 93, idea B (sequenced after the shrink-path fix):
  # on a check-7 failure only, re-run the driver as seal-doctor
  # and print its suggestions in the same output - the diagnosis
  # and the suggested fix in one run, no second manual command.
  echo "--- seal-doctor: suggestions for the check-7 failure above ---"
  python3 "$ROOT/scripts/check-seal-definition.py" --suggest-fix "$ROOT"
fi

# 8. The driver's own local-only status, asserted WITHOUT the
# driver (cycle 153, council 92 general improvement): the two
# seal workflows must not mention check-seal-definition.py - if
# one did, the driver's self-check would be the only witness.
# A plain grep, no import, no execution of the driver.
if grep -q "check-seal-definition.py" "$ROOT/.github/workflows/windows-watchdog.yml" "$ROOT/.github/workflows/arrival-dry-run.yml"; then
  fail "a seal workflow references scripts/check-seal-definition.py - the driver cannot verify its own local-only status"
else
  ok "no seal workflow references the seal-definition driver"
fi

# 9. Seal-doctor fixtures (section 44, council 92 idea B):
# permanent negative-shape fixtures for the seal driver.
# The count in the ok message is derived from the test output
# (council 93, blocking condition 5) - never hardcoded.
# (Council 97, blocking condition 1: the count is PINNED - the
# expected total is derived from the registration list in
# main() via AST, and the reported count must equal it. A case
# dropped from main() used to pass silently as 60/60; now the
# gate fails loudly on any count below the registered total.)
python3 "$ROOT/scripts/test-seal-doctor.py" 2>&1 | tee "$RUN_OUT/pre-seal-doctor.out"
TEST_RC=${PIPESTATUS[0]}
EXPECTED="$(python3 - "$ROOT/scripts/test-seal-doctor.py" <<'PYEOF'
import ast, sys
tree = ast.parse(open(sys.argv[1]).read())
for node in ast.walk(tree):
    if isinstance(node, ast.FunctionDef) and node.name == "main":
        for sub in ast.walk(node):
            if isinstance(sub, ast.For) and isinstance(sub.iter, ast.Tuple):
                print(len(sub.iter.elts))
                raise SystemExit(0)
print("0")
PYEOF
)"
if [ "$TEST_RC" -eq 0 ]; then
  COUNT="$(grep -o 'seal-doctor fixtures: [0-9]*/[0-9]* passed' "$RUN_OUT/pre-seal-doctor.out" | sed 's/seal-doctor fixtures: \([0-9]*\/[0-9]*\) passed/\1/' | head -1)"
  if [ -z "$EXPECTED" ] || [ "$EXPECTED" = "0" ]; then
    fail "cannot derive the expected fixture count from main() - refusing to judge the total blind"
  elif [ "$COUNT" = "$EXPECTED/$EXPECTED" ]; then
    ok "seal-doctor fixtures pass ($COUNT, pinned total $EXPECTED)"
  else
    fail "seal-doctor fixtures count is $COUNT, expected $EXPECTED/$EXPECTED - a case dropped from main() or from the file"
  fi
else
  FAIL=1
fi

# 10. Deletion matrix, rotating sample (section 48, council 96
# idea B): 3 keys per pre-seal run, ~72s; the full matrix is a
# manual --full run, never part of this gate.
python3 "$ROOT/scripts/seal-deletion-matrix.py" --auto 2>&1 | tee "$RUN_OUT/pre-seal-matrix.out"
MATRIX_RC=${PIPESTATUS[0]}
if [ "$MATRIX_RC" -eq 0 ]; then
  MCOUNT="$(grep -o 'deletion-matrix: [0-9]*/[0-9]* cells passed' "$RUN_OUT/pre-seal-matrix.out" | sed 's/deletion-matrix: \([0-9]*\/[0-9]*\) cells passed/\1/' | head -1)"
  if [ -n "$MCOUNT" ]; then
    ok "deletion-matrix rotating sample passes ($MCOUNT cells)"
  else
    ok "deletion-matrix rotating sample passes"
  fi
else
  FAIL=1
fi

# 11. Mutant probe for the span pins (section 50, council 98
# ideas B+C): 5 variants, ~2 min measured; a pin gone vacuous
# fails here, not at adoption.
python3 "$ROOT/scripts/mutant-probe.py" --full 2>&1 | tee "$RUN_OUT/pre-seal-mutant.out"
MUTANT_RC=${PIPESTATUS[0]}
if [ "$MUTANT_RC" -eq 0 ]; then
  PCOUNT="$(grep -o 'mutant-probe: [0-9]*/[0-9]* variants passed' "$RUN_OUT/pre-seal-mutant.out" | sed 's/mutant-probe: \([0-9]*\/[0-9]*\) variants passed/\1/' | head -1)"
  if [ -n "$PCOUNT" ]; then
    ok "mutant-probe passes ($PCOUNT variants)"
  else
    ok "mutant-probe passes"
  fi
else
  FAIL=1
fi

# 12. Mutant-probe self-test (section 50, council 99 condition 5):
# the guard's bite re-proven in the gate, not in a cycle log.
python3 "$ROOT/scripts/mutant-probe.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-mutant-selftest.out"
SELFTEST_RC=${PIPESTATUS[0]}
if [ "$SELFTEST_RC" -eq 0 ]; then
  ok "mutant-probe self-test passes (bogus set + stubbed pin + broken copy + collateral span-red all fail the guard)"
else
  FAIL=1
fi

# 13. Deletion-matrix self-test (section 51, council 98 idea A):
# the strict verdict's bite re-proven in the gate - a clean
# strict cell passes, an injected extra failure fails naming
# the extra, a stubbed control case fails naming the missing.
python3 "$ROOT/scripts/seal-deletion-matrix.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-matrix-selftest.out"
MSELFTEST_RC=${PIPESTATUS[0]}
if [ "$MSELFTEST_RC" -eq 0 ]; then
  ok "deletion-matrix self-test passes (clean cell + extra failure + stubbed control all behave)"
else
  FAIL=1
fi

# 14. Assertion fuzz, rotating sample (section 52, council 100
# idea B; council 101 conditions 2-5): 3 unmodelled sites per
# pre-seal run, rotating over all 50; the full fuzz is a
# manual --full run, never part of this gate.
python3 "$ROOT/scripts/assertion-fuzz.py" --auto 2>&1 | tee "$RUN_OUT/pre-seal-fuzz.out"
FUZZ_RC=${PIPESTATUS[0]}
if [ "$FUZZ_RC" -eq 0 ]; then
  FCOUNT="$(grep -o 'assertion-fuzz: [0-9]*/[0-9]* sites passed' "$RUN_OUT/pre-seal-fuzz.out" | sed 's/assertion-fuzz: \([0-9]*\/[0-9]*\) sites passed/\1/' | head -1)"
  if [ -n "$FCOUNT" ]; then
    ok "assertion-fuzz rotating sample passes ($FCOUNT sites)"
  else
    ok "assertion-fuzz rotating sample passes"
  fi
else
  FAIL=1
fi

# 15. Assertion-fuzz self-test (section 52; six probes after
# the council 101 rework): the fuzz's bite re-proven in the
# gate - mirror agreement + helper check DETECTED + helper
# assert REDUNDANT + span assert DETECTED on the clean tree +
# broken transform fails loudly + trace proof green.
python3 "$ROOT/scripts/assertion-fuzz.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-fuzz-selftest.out"
FSELFTEST_RC=${PIPESTATUS[0]}
if [ "$FSELFTEST_RC" -eq 0 ]; then
  ok "assertion-fuzz self-test passes (mirror + DETECTED + REDUNDANT + clean-tree DETECTED + broken transform + trace proof all behave)"
else
  FAIL=1
fi

# 16. Walker-raise proof (section 53, council 100 idea C):
# the walker raises on an unmodelled sugg/out assertion.
python3 "$ROOT/scripts/seal-deletion-matrix.py" --prove-walker-raise 2>&1 | tee "$RUN_OUT/pre-seal-walker-raise.out"
WRAISE_RC=${PIPESTATUS[0]}
if [ "$WRAISE_RC" -eq 0 ]; then
  ok "walker-raise proof passes (unmodelled in/count_sugg raise naming case+line; out-of-scope + modelled twins do not raise)"
else
  FAIL=1
fi

# 17. Reverse fuzz, rotating sample (section 54, council 101
# idea A): 3 targets per pre-seal run, rotating over all 20;
# the full fuzz is a manual --full run, never part of this gate.
python3 "$ROOT/scripts/reverse-fuzz.py" --auto 2>&1 | tee "$RUN_OUT/pre-seal-rfuzz.out"
RFUZZ_RC=${PIPESTATUS[0]}
if [ "$RFUZZ_RC" -eq 0 ]; then
  RCOUNT="$(grep -o 'reverse-fuzz: [0-9]*/[0-9]* targets passed' "$RUN_OUT/pre-seal-rfuzz.out" | sed 's/reverse-fuzz: \([0-9]*\/[0-9]*\) targets passed/\1/' | head -1)"
  if [ -n "$RCOUNT" ]; then
    ok "reverse-fuzz rotating sample passes ($RCOUNT targets)"
  else
    ok "reverse-fuzz rotating sample passes"
  fi
else
  FAIL=1
fi

# 18. Reverse-fuzz self-test (section 54; ten probes): the
# fuzz's bite re-proven in the gate - targets pin + N16 poison
# + span poison + VACUOUS demo + broken poison + trace proof
# + vacuous through run_target + N77 single-edit rejection
# + ledger change record + poison-specificity cross-check.
python3 "$ROOT/scripts/reverse-fuzz.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-rfuzz-selftest.out"
RFSELFTEST_RC=${PIPESTATUS[0]}
if [ "$RFSELFTEST_RC" -eq 0 ]; then
  ok "reverse-fuzz self-test passes (ten probes: targets pin + N16 BITES + span BITES + VACUOUS demo + broken poison + trace proof + vacuous through run_target + N77 single-edit rejection + ledger change record + cross-check all behave)"
else
  FAIL=1
fi

# 19. Cross-tool agreement probe (section 56, council 104
# idea A): the three tools must agree on the same facts - no
# covered case hollow, derived targets equal the pin,
# registries agree, naming round-trips, every modeled site's
# owner accounted for. The --self-test re-proves the probe's
# bite in the gate (seven twins: fabricated hollow N10b,
# stubbed case_n10b, unregistered case_n999, suffix-dropping
# reader, unaccounted modeled owner, modeled case_n999 through
# the real derivation, suffix-dropping second reader).
python3 "$ROOT/scripts/probe-cross-tool-agreement.py" 2>&1 | tee "$RUN_OUT/pre-seal-xtool.out"
XTOOL_RC=${PIPESTATUS[0]}
if [ "$XTOOL_RC" -eq 0 ] && grep -q "cross-tool agreement: PASS" "$RUN_OUT/pre-seal-xtool.out"; then
  ok "cross-tool agreement probe passes (covered/hollow + targets pin + registries + naming round-trip + modeled owners all agree)"
else
  FAIL=1
fi
python3 "$ROOT/scripts/probe-cross-tool-agreement.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-xtool-selftest.out"
XTOOLSELF_RC=${PIPESTATUS[0]}
if [ "$XTOOLSELF_RC" -eq 0 ] && grep -q "probe self-test: PASS" "$RUN_OUT/pre-seal-xtool-selftest.out"; then
  ok "cross-tool agreement self-test passes (seven twins bite: T1 fabricated hollow + T2 stubbed case + T3 unregistered case + T4 suffix reader + T5 unaccounted owner + T6 modeled case through the real derivation + T7 second reader)"
else
  FAIL=1
fi

# 20. Hollow sample, rotating (section 57, council 105 idea B):
# the next rotating sample of 3 hollow sites proved hollow by
# live reduced-suite cells (46 cells, ~1 min); the full 23-site
# sweep is a manual --full run, never part of this gate.
python3 "$ROOT/scripts/hollow-sample.py" --auto 2>&1 | tee "$RUN_OUT/pre-seal-hollow.out"
HOLLOW_RC=${PIPESTATUS[0]}
if [ "$HOLLOW_RC" -eq 0 ] && grep -q "hollow-sample: PASS" "$RUN_OUT/pre-seal-hollow.out"; then
  HCOUNT="$(grep -o 'hollow-sample: [0-9]*/[0-9]* sites HOLLOW' "$RUN_OUT/pre-seal-hollow.out" | head -1)"
  if [ -n "$HCOUNT" ]; then
    ok "hollow sample passes ($HCOUNT, live cells, two readers agree)"
  else
    ok "hollow sample passes (live cells, two readers agree)"
  fi
else
  FAIL=1
fi

# 21. Hollow-sample self-test (section 57): the sampler's bite
# re-proven in the gate - live positive control + attribution +
# live sweep on covered N42 + pre-flight on a stubbed case +
# readers on the 10/10b pair and the span abort + ledger reader.
python3 "$ROOT/scripts/hollow-sample.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-hollow-selftest.out"
HOLLOWSELF_RC=${PIPESTATUS[0]}
if [ "$HOLLOWSELF_RC" -eq 0 ] && grep -q "hollow-sample self-test: PASS" "$RUN_OUT/pre-seal-hollow-selftest.out"; then
  ok "hollow-sample self-test passes (live control + attribution + N42 bite + pre-flight bite + readers + ledger reader + T6 flipped hollow site + T7 full-suite control cell all behave)"
else
  FAIL=1
fi

# 22. Complement probe, rotating (section 58, council 108
# idea A): the next rotating covered site proved covered by
# live reduced-suite cells (stopping at the first bite); a
# site green under all its serving pairs raises a
# CLASSIFICATION-ALARM and fails the gate.
python3 "$ROOT/scripts/complement-probe.py" --auto 2>&1 | tee "$RUN_OUT/pre-seal-complement.out"
COMPLEMENT_RC=${PIPESTATUS[0]}
if [ "$COMPLEMENT_RC" -eq 0 ] && grep -q "complement-probe: PASS" "$RUN_OUT/pre-seal-complement.out"; then
  ok "complement probe passes (rotating covered site bites live under a serving pair)"
else
  FAIL=1
fi

# 23. Complement-probe self-test (section 58): the probe's bite
# re-proven in the gate - live positive control + fabricated
# hollow site raises the alarm + dead serving key (delete and
# corrupt) fails loudly + pre-flight on a stubbed case +
# ledger reader + T5 (a site forced green under all its serving
# pairs alarms after sweeping them all) + T6 (council exemption
# is read back live and counts as covered).
python3 "$ROOT/scripts/complement-probe.py" --self-test 2>&1 | tee "$RUN_OUT/pre-seal-complement-selftest.out"
COMPLEMENTSELF_RC=${PIPESTATUS[0]}
if [ "$COMPLEMENTSELF_RC" -eq 0 ] && grep -q "complement-probe self-test: PASS" "$RUN_OUT/pre-seal-complement-selftest.out"; then
  ok "complement-probe self-test passes (live control + hollow alarm + dead-key refusal + pre-flight bite + ledger reader + T5 sweep alarm + T6 exemption all behave)"
else
  FAIL=1
fi

# 24. Parallel cells (section 59): two delete-mode cells through
# --jobs 2 must pass - the regression for the parallel runner
# (the full equivalence proof is self-test S8 in check 13).
python3 "$ROOT/scripts/seal-deletion-matrix.py" --keys "version is,missing from the tree" --jobs 2 2>&1 | tee "$RUN_OUT/pre-seal-matrix-parallel.out"
MATRIXPAR_RC=${PIPESTATUS[0]}
if [ "$MATRIXPAR_RC" -eq 0 ] && grep -q "deletion-matrix: 2/2 cells passed" "$RUN_OUT/pre-seal-matrix-parallel.out"; then
  ok "parallel cells pass (two delete-mode cells via --jobs 2)"
else
  FAIL=1
fi

# 25. Jobs auto-clamp (section 60): one delete-mode cell
# through --jobs 8 must print the FULL clamp notice line and
# stamp the decision in the run header, and pass - the
# regression for the clamp wiring (the arithmetic is self-test
# S9 in check 13). The clamped value and the source are the
# ceiling / the source of the run's own stamped CPU figure,
# read from the header, never hard-coded, so the check stays
# honest on any machine.
python3 "$ROOT/scripts/seal-deletion-matrix.py" --keys "version is" --jobs 8 2>&1 | tee "$RUN_OUT/pre-seal-matrix-clamp.out"
MATRIXCLAMP_RC=${PIPESTATUS[0]}
CLAMP_STAMPED=$(grep -o 'cpus_available=[0-9.]*' "$RUN_OUT/pre-seal-matrix-clamp.out" | head -1 | cut -d= -f2)
CLAMP_SOURCE=$(grep -o 'cpus_available=[0-9.]* ([^)]*)' "$RUN_OUT/pre-seal-matrix-clamp.out" | head -1 | sed 's/.*(\(.*\))/\1/')
CLAMP_WANT=$(python3 -c "import math,sys; print(math.ceil(float(sys.argv[1])))" "$CLAMP_STAMPED" 2>/dev/null)
if [ "$MATRIXCLAMP_RC" -eq 0 ] && [ -n "$CLAMP_WANT" ] && [ -n "$CLAMP_SOURCE" ] && grep -q "deletion-matrix: 1/1 cells passed" "$RUN_OUT/pre-seal-matrix-clamp.out" && grep -q -- "--jobs 8 clamped to $CLAMP_WANT: $CLAMP_STAMPED CPUs available ($CLAMP_SOURCE)" "$RUN_OUT/pre-seal-matrix-clamp.out" && grep -q -- "jobs_effective=$CLAMP_WANT (requested 8, clamped, source=$CLAMP_SOURCE)" "$RUN_OUT/pre-seal-matrix-clamp.out"; then
  ok "jobs auto-clamp clamps live (--jobs 8 -> $CLAMP_WANT, $CLAMP_SOURCE; notice + header stamp)"
else
  echo "FAIL: jobs auto-clamp did not clamp live (rc=$MATRIXCLAMP_RC stamped=$CLAMP_STAMPED source=$CLAMP_SOURCE want=$CLAMP_WANT)" >&2
  FAIL=1
fi

# 26. Cargo env lock (section 61): no raw mutation of
# BIMO_HAND_PLAINTEXT_OK outside test_env.rs, and the guard
# regression test passes live — the regression for the parallel
# cargo test race (the raw set/remove pattern fails within ~50 ms
# when two threads interleave; the guard serialises it).
# The static grep matches the PROPERTY, not one spelling: any
# `set_var`/`remove_var` call mentioning the variable's name on the
# same line, in any spelling (`std::env::…`, `env::…` after
# `use std::env;`, aliased) and in any crate — a future raw writer in
# any spelling or crate fails the gate instead of silently
# re-opening the race (council 112, condition 1).
RAW_ENV=$(grep -rn "set_var\|remove_var" "$ROOT/crates" --include="*.rs" | grep "BIMO_HAND_PLAINTEXT_OK" | grep -v "test_env.rs" || true)
cargo test -q -p bimo-hand --lib test_env::tests::env_guard_serializes_concurrent_access 2>&1 | tee "$RUN_OUT/pre-seal-envguard.out"
ENVGUARD_RC=${PIPESTATUS[0]}
if [ -z "$RAW_ENV" ] && [ "$ENVGUARD_RC" -eq 0 ] && grep -q "test result: ok. 1 passed" "$RUN_OUT/pre-seal-envguard.out"; then
  ok "cargo env lock holds (no raw BIMO_HAND_PLAINTEXT_OK mutation outside test_env.rs; guard regression test passes)"
else
  echo "FAIL: cargo env lock broken (raw_env='$RAW_ENV' rc=$ENVGUARD_RC)" >&2
  FAIL=1
fi

# 27. Run outputs isolated (section 62; council 113 condition 2,
# mechanism: adopted idea A): no fixed output path under /tmp at
# all — not just the pre-seal-* spelling. Any literal /tmp/ (or
# $TMPDIR/) in this script's executable code fails loudly, with
# named exclusions only: comment lines, the mktemp template lines,
# and this check's own pattern lines. The live half proves the
# mechanism (two mktemp dirs distinct and unmixed); the real race
# itself is check 28. A $0 that cannot be read fails loudly too
# (no vacuous pass).
C27_READABLE=1
[ -r "$0" ] || C27_READABLE=0
C27_TMP=$(grep -n '/tmp/' "$0" | grep -v '^[0-9]*: *#' | grep -v 'mktemp -d' | grep -v 'C27_' | grep -v 'pre-seal-run-XXXXXXXX' || true)
C27_TMPDIR=$(grep -n '\$TMPDIR/' "$0" | grep -v '^[0-9]*: *#' | grep -v 'mktemp -d' | grep -v 'C27_' | grep -v 'pre-seal-run-XXXXXXXX' || true)
D27A="$(mktemp -d "${TMPDIR:-/tmp}/pre-seal-run-XXXXXXXX")"
D27B="$(mktemp -d "${TMPDIR:-/tmp}/pre-seal-run-XXXXXXXX")"
echo "check27-A" > "$D27A/marker"
echo "check27-B" > "$D27B/marker"
if [ "$C27_READABLE" -eq 1 ] && [ -z "$C27_TMP" ] && [ -z "$C27_TMPDIR" ] && [ -n "$D27A" ] && [ -n "$D27B" ] && [ "$D27A" != "$D27B" ] && [ "$(cat "$D27A/marker")" = "check27-A" ] && [ "$(cat "$D27B/marker")" = "check27-B" ]; then
  ok "run outputs isolated (no fixed output path under /tmp or \$TMPDIR in code; two run dirs distinct and unmixed)"
else
  echo "FAIL: run outputs not isolated (readable=$C27_READABLE fixed-tmp='$C27_TMP' fixed-tmpdir='$C27_TMPDIR' dirs='$D27A'/'$D27B')" >&2
  FAIL=1
fi
[ -n "$D27A" ] && [ -n "$D27B" ] && rm -rf "$D27A" "$D27B"

# 28. Live race replay (section 62, council 113 condition 1,
# mechanism: adopted idea B): the probe that proved the defect,
# as a permanent regression test — two concurrent tee writers,
# 200 lines each with distinct markers, into two separate run
# dirs; each dir must hold 200/200 of its own marker and 0 of the
# other's. A regression through a dynamically computed path
# (invisible to check 27's static grep) is caught here, because
# it exercises the same syscalls (open(O_TRUNC) + write + read)
# the defect lived in. ~1s.
D28A="$(mktemp -d "${TMPDIR:-/tmp}/pre-seal-run-XXXXXXXX")"
D28B="$(mktemp -d "${TMPDIR:-/tmp}/pre-seal-run-XXXXXXXX")"
( for i in $(seq 1 200); do echo "race-A-$i"; done | tee "$D28A/race.out" > /dev/null ) &
P28A=$!
( for i in $(seq 1 200); do echo "race-B-$i"; done | tee "$D28B/race.out" > /dev/null ) &
P28B=$!
wait $P28A $P28B
A28A=$(grep -c 'race-A-' "$D28A/race.out" 2>/dev/null || true)
B28A=$(grep -c 'race-B-' "$D28A/race.out" 2>/dev/null || true)
B28B=$(grep -c 'race-B-' "$D28B/race.out" 2>/dev/null || true)
A28B=$(grep -c 'race-A-' "$D28B/race.out" 2>/dev/null || true)
if [ "$A28A" = "200" ] && [ "$B28A" = "0" ] && [ "$B28B" = "200" ] && [ "$A28B" = "0" ]; then
  ok "live race replay clean (200/200 own markers in each run dir, 0 cross)"
else
  echo "FAIL: live race replay mixed (A dir: A=$A28A B=$B28A; B dir: A=$A28B B=$B28B)" >&2
  FAIL=1
fi
[ -n "$D28A" ] && [ -n "$D28B" ] && rm -rf "$D28A" "$D28B"

# 29. Rotation history (section 63, council 113 condition 4
# lock): the history, not the rotation state file, is the
# record of which rotations actually ran. Runs last so it
# reads the lines this very run appended (check 10's --auto,
# checks 24-25's --keys runs). A short history is a note,
# not a failure; a full cycle with a missing rotation fails
# loudly naming it.
python3 "$ROOT/scripts/seal-deletion-matrix.py" --check-history 2>&1 | tee "$RUN_OUT/pre-seal-matrix-history.out"
HISTORY_RC=${PIPESTATUS[0]}
if [ "$HISTORY_RC" -eq 0 ] && grep -q "matrix-history: PASS" "$RUN_OUT/pre-seal-matrix-history.out"; then
  ok "rotation history $(grep -o 'matrix-history: PASS - .*' "$RUN_OUT/pre-seal-matrix-history.out" | sed 's/matrix-history: PASS - //')"
else
  echo "FAIL: rotation history check failed (rc=$HISTORY_RC; see $RUN_OUT/pre-seal-matrix-history.out)" >&2
  FAIL=1
fi

# 30. Portable coverage summary (section 64, council 114
# idea B; section 65: strict mode). The committed summary,
# not the gitignored history, is what a fresh checkout
# (notably the cloud runner) can read. Check 30 runs the
# reader in STRICT mode: an absent summary FAILS naming the
# absence, and a stale-matrix summary FAILS naming both
# versions and hashes; a present, matching summary with a
# rotation missing fails loudly naming it. This is by design:
# the seal chain writes the summary in its matrix steps
# before this check, so a strict FAIL here names a real gap.
# A standalone pre-seal on a tree without a summary fails
# at this check - that is the intended strict behaviour,
# not a bootstrap break (the lenient reader stays the
# default for standalone --check-coverage use).
python3 "$ROOT/scripts/seal-deletion-matrix.py" --check-coverage --strict-coverage 2>&1 | tee "$RUN_OUT/pre-seal-matrix-coverage.out"
COVERAGE_RC=${PIPESTATUS[0]}
if [ "$COVERAGE_RC" -eq 0 ] && grep -q "matrix-coverage: PASS" "$RUN_OUT/pre-seal-matrix-coverage.out"; then
  ok "portable coverage $(grep -o 'matrix-coverage: PASS - .*' "$RUN_OUT/pre-seal-matrix-coverage.out" | sed 's/matrix-coverage: PASS - //')"
else
  echo "FAIL: portable coverage check failed (rc=$COVERAGE_RC; see $RUN_OUT/pre-seal-matrix-coverage.out)" >&2
  echo "HINT: repair the gap first with: python3 scripts/seal-deletion-matrix.py --repair-coverage (runs only the missing rotation(s), delete + corrupt each), or rebuild the summary with the seal chain (rotations 1-7, then --full) (see $RUN_OUT/pre-seal-matrix-coverage.out)" >&2
  FAIL=1
fi

# 31. No-delete-path probe (section 73, council 133 idea 13).
# Every deletion primitive in the tree must be a registered
# site with a named class; a new, changed or vanished site
# fails loudly here. The probe scans the whole worktree
# (tracked files only in effect - it walks the disk, so an
# untracked scratch file with a deletion call fails too, by
# design: a deletion site hiding in an untracked file is
# still a deletion site).
python3 "$ROOT/scripts/no-delete-path-probe.py" --root "$ROOT" 2>&1 | tee "$RUN_OUT/pre-seal-no-delete-path.out"
PROBE_RC=${PIPESTATUS[0]}
if [ "$PROBE_RC" -eq 0 ] && grep -q "no-delete-path-probe: scanned" "$RUN_OUT/pre-seal-no-delete-path.out" && grep -q "^PASS:" "$RUN_OUT/pre-seal-no-delete-path.out"; then
  ok "no-delete-path $(grep -o 'no-delete-path-probe: scanned .*' "$RUN_OUT/pre-seal-no-delete-path.out" | head -1)"
else
  echo "FAIL: no-delete-path probe failed (rc=$PROBE_RC; see $RUN_OUT/pre-seal-no-delete-path.out)" >&2
  echo "HINT: register a legitimate new site with its named class in scripts/no-delete-path-registry.json in the same change that touches the code - never by editing the probe to look away" >&2
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  echo "pre-seal-check: FAILED — fix the above before pushing" >&2
  exit 1
fi
echo "pre-seal-check: PASS"
