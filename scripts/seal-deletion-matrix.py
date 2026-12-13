#!/usr/bin/env python3
"""seal-deletion-matrix.py - section 48 (cycle 158, council 96 idea B;
rework cycle 158, council 97).

The rotating deletion matrix: for one _suggest table key at a time,
it builds a temp copy of the seal tree whose driver copy lost that
key (delete mode) or whose fix text for that key was corrupted
(corrupt mode), runs the whole seal-doctor fixture suite against
that copy in a subprocess, and asserts the run fails naming every
control case mapped to the key. That automates the sensitivity
probes run by hand in cycle 157, so the claim "any deletion is
caught by a failing fixture" is itself tested instead of asserted.

A cell passes only when BOTH hold: the suite exits non-zero AND
every control case mapped to the deleted key appears among the
suite's FAIL lines (by its N-number, matching either the check
name "N52 ..." or the aborted function "case_n52 ...", read from
the START of the FAIL line only - a number mentioned later in a
line is a referenced fixture, not the failing case). One failing
case is not enough - a key with two controls must lose both, or
a vacuous one could hide behind its sibling. A non-zero exit
alone is not enough either - the point is that the key's own
fixtures bite, not that something somewhere failed. (Probed
before pinning: deleting "unknown extensions" fails the suite
naming case_n52 (aborted); deleting "version is" names case_n45
(aborted); deleting the generic key names case_n46/n47/n66/n67;
deleting a swap-only key names case_n46.)

Section 51 (cycle 161, council 98 idea A): NO SIDE EFFECTS in
a cell verdict. The failing set must EQUAL the derived expected
set - control cases + every other case the mutation must break,
derived from the test file and the driver by AST (see
expected_failing_set). An extra failure is a loud MATRIX FAIL,
not a report line: the cycle-160 full matrix showed systematic
couplings (a case asserting another key's fix text fails when
that key is deleted), and the verdict now pins them by
derivation, so any NEW coupling fails loudly instead of hiding
inside a passing cell. The derivation was measured against the
full 46-cell matrix (probe in hidden_files/dev/probes-cycle161/)
before pinning: 45/46 predicted pre-relativization, the one
residual (N51 in the scripts_referenced cell) being the
underivable fallback-count coupling that section 51 removes by
relativizing the fallback assertions (the N65 pattern) instead
of deriving it. Council 100 refinement (same cycle): the
relativization proves ONE EXTRA fallback, not WHICH failure
fell back - the count alone lets a masquerade pass (the
intended failure falling through to a later key while another
failure falls back). The control cases now pin the identity:
the new fallback line's bracket must BE the intended
failure's message (see fallback_messages / new_fallbacks in
the test file), and N77 pins the clean-tree baseline (zero
fallback) that the relativization dropped.

Why TWO modes (council 97, blocking condition 3): a delete-mode
cell's signal is carried by the mutation helpers aborting before
any case assertion runs (the key is already gone from the driver
copy, so table_entry_span asserts). A neutered case assertion
therefore still passes its cell - the sensitivity rests on one
shared abort, not on the assertions. A corrupt-mode cell breaks
that single channel: the key stays in the table but its fix text
is replaced by a marker, so the case assertions themselves (the
specific fix must appear in the real driver's suggestions) are
what fail. Both modes must pass for a key to be covered.

Before any cell, a no-op pre-flight runs the suite once on an
unmutated temp tree and requires exit 0 (council 97, idea A):
it proves the suite CAN pass in a temp tree, so a MATRIX PASS
cannot be a false pass caused by a broken harness (e.g. a
fresh_tree failure making every case abort and print FAIL lines).

The key-to-case map is derived from test-seal-doctor.py by AST -
the same no-hand-list rule as N68: adding a control case updates
the map with no hand-kept list. Two pins guard what the
derivation cannot see (council 97, blocking condition 1):
- EXPECTED_CONTROL_CASES: the exact set of control-case numbers
  (24 today). A case that drops its control calls vanishes from
  the derived map silently - the pin names the difference loudly.
- NO_KEY_CASES (section 55): the exact set of letter-suffixed
  no-control-call cases (just "10b" today; council 104 renamed
  the old "driver-invariant" label - N10b flips when its key is
  deleted, so it is not invariant to the driver, it simply
  takes no control call). A case listed here
  is visited by the walker and derived by expected_failing_set
  but never enters control_map or the pin above; a
  letter-suffixed case NOT listed here fails the audit in main()
  loudly instead of dropping out of view silently.
- The suite total is pinned in pre-seal check 9 (derived from
  the registration list in main(), not hardcoded): a case
  dropped from main() lowers the total and fails the gate.

Modes (a cell takes 21-52 seconds measured, so the full matrix
never runs inside pre-seal whole):
  --full            all 23 keys in BOTH modes (46 cells, ~18 min)
  --auto            rotating delete-mode sample of 3 keys (default):
                    the next rotation index is read from
                    scripts/.seal-matrix-rotation (gitignored) and
                    advanced mod 8 ONLY after a successful sample,
                    so a failed sample is retried by the next
                    pre-seal run instead of being consumed;
                    rotations 0-6 take 3 keys each, rotation 7
                    takes the last 2
  --rotation N      one explicit delete-mode rotation, 0-7 (does
                    not advance the state file)
  --keys k1,k2      explicit keys (delete mode unless --corrupt)
  --corrupt         corrupt mode instead of delete mode (with
                    --keys, --rotation or --full)
  --list            print the derived key-to-case map and exit
  --self-test       re-prove the strict verdict's bite (three
                    internal probes on one key): a clean strict
                    cell passes, a cell with an injected extra
                    failure fails naming the extra, a cell with
                    its control case stubbed to pass fails naming
                    the missing case. S4 runs the walker-raise
                    proof; S5 runs the live-file coverage audit;
                    S6 re-proves the NO_KEY_CASES audit's bite;
                    S7 re-proves the N10b case->key link;
                    S8 (section 59) re-proves the parallel
                    path names the same verdicts as the
                    sequential path.
                    Pre-seal check 13 runs it.
  --prove-walker-raise
                    section 53 pin (pre-seal check 16): prove the
                    walker raises ValueError on an unmodelled
                    sugg/out assertion (synthetic twins P1-P10,
                    one per raise family, plus P11 the live-file
                    boundary scan) - the same proof run_self_test
                    runs as S4, exposed separately so the gate
                    can run it without the ~2 min of cell probes.
  --jobs N          section 59: run the selected cells in
                    parallel, N workers (1-8, default 1 - the
                    historical sequential path, unchanged).
                    Section 60 clamps the request to the CPUs
                    actually available (cgroup quota, else
                    affinity, else cpu_count - the same reader
                    as the run-header stamp), rounding a
                    fractional quota UP and never below 1, and
                    prints one notice line naming the source
                    when it clamps. The machine is read once
                    and the pair is passed to the header stamp.
                    Pre-seal check 24 runs two cells through
                    --jobs 2; check 25 proves the clamp live
                    (full notice line + header decision stamp).
                    jobs>2 (after clamping) prints a loud
                    warning: unmeasured on this machine
                    (council 110).
Consumer: the pre-seal gate (check 10 runs --auto, ~70-160s;
check 13 runs --self-test; check 16 runs --prove-walker-raise)
and the council on any change to the _suggest table or the
control cases. A failing cell keeps its temp tree and prints
the path (council 96, idea A); passing cells clean up.

Adding a new _suggest key (council 97, blocking condition 5):
  1. Add the entry to _suggest() in check-seal-definition.py
     (shape guarded by N48: starts at `("key",`, ends at `"),`).
  2. Add a control case case_nNN in test-seal-doctor.py with a
     constant-key call (_delete_key_case, delete_table_entry,
     swap_table_entries or corrupt_fix) - one case is enough for
     the matrix to pick the key up through the AST. The case's
     fix needle MUST sit in the FIRST literal chunk of the
     entry's fix text (corrupt mode replaces only that chunk;
     a needle in a later chunk survives corruption and the case
     passes vacuously - N51/N60, cycle 158). A swap case whose
     key shares its fix text with a twin key must pin the fix
     COUNT, not just its presence (N47, cycle 158).
  3. Register the function in the explicit list in main() - the
     AST map sees it either way, but without registration it
     never runs; the check-9 total pin is what catches a missed
     registration.
  4. Bump the N49 pin (len(table) == 23) to the new count.
  5. Add the new case number to EXPECTED_CONTROL_CASES below.
  6. Run --full once after the addition (both modes).

Section 59 (cycle 172, council 108 idea B; reworked by council
110): parallel cells. `--jobs N` (1-8, default 1) runs the
selected cells through a thread pool; each cell is a subprocess
on its own mkdtemp tree, so cells share no mutable state and
parallel verdicts equal sequential ones (re-proven by self-test
S8 on every gate run, and by a full 46-cell run at --jobs 2).
The no-op pre-flight stays sequential and first; the rotation
state is still advanced once, at the end, only on a full pass;
each cell prints one `cell done:` progress line as it completes
(flushed), and the canonical MATRIX lines are still printed at
the end in (mode, key) order, so logs compare line for line
except for the seconds and the additive progress lines. Two
processes running --auto at once still share the rotation state
file - that is a separate improvement (unique output file /
lock), not this one. Measured (cycle 172): on this VM (nproc 4,
cgroup allows 1.5 CPUs) --full --jobs 4 is SLOWER than
sequential (0.69x: 14m07s vs ~580s); --jobs 2 is ~1.45x on a
4-cell sample and is the measured recommendation on this VM;
Legion speed is unmeasured. jobs>2 prints a loud
unmeasured-setting warning. Every run header stamps the CPUs
actually available to the process (council 110 idea A: cgroup
quota, else affinity, else cpu_count), so a log reader never
again mistakes which machine produced a run.

Section 60 (cycle 173, council 110 idea B): automatic
group-aware clamp for --jobs. `_clamp_jobs(requested,
available)` is pure: available None means no clamp (nothing
readable); otherwise the limit is max(1, ceil(available)) -
a fractional quota rounds UP (1.5 -> 2) and the limit never
drops below 1, so the only measured-useful setting (jobs=2)
survives the clamp instead of being rounded away. The
available figure comes from `_available_cpus()` - the same
reader the run-header stamp uses (cgroup quota, else
affinity, else cpu_count), so the stamp and the clamp can
never disagree about the machine; on this VM the cgroup
namespace exposes no cpu.max, so both read affinity 4 and
the 1.5-CPU allowance stays runtime knowledge outside the
VM, not something the probe can see. On Windows the cgroup
file is absent and affinity is Unix-only, so the reader
falls through to cpu_count - the real core count. The clamp
never raises: an unreadable quota degrades to no clamp, and
the loud jobs>2 warning (council 110, condition 2) still
guards the effective setting whenever it stays above 2 -
the clamp removes the tax only where the quota is known.
Self-test S9 proves the arithmetic table-driven; pre-seal
check 25 proves the wiring live.

Adoption scope, recorded honestly (council 111, condition
3): §60 is adopted as clamp arithmetic + wiring + warning
guard. The claim "the over-subscription tax is removed" is
NOT adopted: the cgroup branch has never executed live -
on this VM /sys/fs/cgroup/cpu.max does not exist (the
reader falls back to affinity 4 while the runtime allowance
is 1.5 - an open blind spot, not a measured figure), Docker
is absent, a systemd-run scope exposes no cpu.max here, and
writing cpu.max in a fresh cgroup namespace is denied
(cycle 173, three attempts recorded). A stubbed-reader
probe proves the fractional path end-to-end (notice +
silenced warning + 2 workers), but it proves the code path,
not a real cgroup read. The residual risk is named: when
the clamp lands on 2 from a fallback source, the silenced
warning assumes the fallback figure approximates the true
allowance - on a host where it does not (quota below a
restricted affinity), jobs=2 runs unmeasured and unwarned.
Council 111 idea A stamps the clamp decision in the run
header so any slow clamped run stays explainable from its
own record.

Section 63 (cycle 198, council 113 condition 4 lock): the
rotation history. Every cell run appends one JSON line to
scripts/.seal-matrix-history.jsonl (gitignored) - mode,
rotation (null for --full/--keys), the keys run, the
rotations those keys cover, passed/total, rc, corrupt flag.
Failed runs are recorded too: a rotation that keeps failing
must show in the record, not vanish from it. CLI and audit
errors before any cell runs are not runs and write nothing.
--check-history reads the file only (never the rotation
state file) and is check 29 in pre-seal-check.sh: the
window is the last 8 successful rotation-carrying entries
(council 114 B1 - a --full entry older than that no longer
masks a gap); fewer than 8 such entries with coverage
still incomplete is a note, not a failure; 8 or more with
a rotation missing fails loudly naming it. The threshold
counts rotation-carrying entries only (council 114 B2):
a --keys entry counts neither in coverage nor in the
threshold. No trimming: a line is ~150 bytes and a full
cycle is 8 lines - growth is negligible. --history-file
PATH overrides the file for tests, so synthetic histories
never pollute the real one.

Section 64 (cycle 204, council 114 idea B - the portable
coverage summary): the history file is gitignored, so on a
fresh checkout (notably the cloud runner) the seal can only
say "0/8" - a silent pass on emptiness. The summary
scripts/.seal-matrix-coverage.json is COMMITTED (never
gitignored) and carries the last coverage state across
machines: per rotation, the last successful run covering
it (last writer wins - a partial local run never erases
the other rotations' records), plus the last successful
--full run (46/46). Only successful runs (rc=0) write: a
failed run claims no coverage. The prerequisite from
council 114 is the matrix version/hash field: MATRIX_VERSION
(backstop for semantics the hash cannot see - entry schema,
what "passed" means) + matrix_hash (sha256 over the ordered
key list AND each rotation's sample, in order - a key added,
removed or renamed changes it, and so does a change to
ROTATIONS, SAMPLE or the sampling rule; council 115 blocking
1). A summary from a different matrix
is never accepted blindly: the writer resets it, the
reader notes a mismatch (0/8 on this matrix). The reader
is --check-coverage, check 30 in pre-seal-check.sh: absent
summary is an explicit 0/8 note (not a failure - the first
cycle on a clean tree must not break the gate); a present,
matching summary with a rotation missing FAILS naming it.
Section 65 --strict-coverage (check 30 runs it): absent
summary FAILS naming the absence, and a stale-matrix summary
FAILS naming both versions and hashes - inside the seal chain
the summary is written by steps 1-2 before step 5, so a
strict FAIL there names a real gap, never a bootstrap. A
standalone pre-seal on a tree without a summary now fails
at check 30 by design; the lenient reader stays the default
for standalone --check-coverage use.

Section 66 (cycle 214, council 117 idea I3's sibling
--repair-coverage, council 115 idea 1): the repair mode.
--repair-coverage reads the portable summary; when it is
complete it prints PASS and does nothing. Otherwise it
first proves provenance (a): every present rotation entry
and the full entry must sit on ONE commit - the current
HEAD, or a single named sealed commit - and at full depth
for its mode (a --full stamp is 2 * len(keys) cells; a
--rotation/--auto stamp is that rotation's sample, one
mode). A summary whose entries span commits is refused
outright - a patchwork is never completed. A summary for a
different matrix is reset loudly and repaired from scratch
(all 8 rotations). A shallow entry (passed == total but
fewer cells than its mode stamps) is named and treated as
missing, so the repair re-runs that rotation at full depth
instead of trusting it. The repair runs only the missing
rotations, delete then corrupt each, as subprocess calls
to this same script, sequentially (the writer is serial -
no parallelism); any failing rotation stops the repair at
once with a named FAIL and no partial seal. The repair
never writes the summary itself: every stamp comes from a
real run's writer. After the runs it re-reads the summary,
re-proves provenance (a mid-repair commit would fail loudly
here), and re-runs the strict reader - PASS only then. The
strict reader re-proves the same provenance (a) before its
own verdict (council 120 condition C2), so the check-30
gate cannot PASS a patchwork the repair would refuse; the
lenient reader is unchanged. The
check-30 FAIL hint names --repair-coverage first (council
117 I1). NOTE (flagged to council 120): the prep's literal
R8 ("a 3/3 rotation entry is shallow") contradicts the
sealed section-65 summary, whose rotation 1 is a 3/3 auto stamp
accepted complete by council 117 (C1) - and a 46/46-per-
rotation rule would make the repair's own stamps fail its
own provenance, so the repair could never seal. Depth here
means mode-consistent totals.
The other half of improvement I2 (the history itself
across machine switches) stays open. Matrix runs execute
serially; concurrent writers are unsupported (council 115,
advisor B general 1) - two overlapping runs could lose each
other's rotation entries, because last writer wins the whole
file, not just its rotation. Threat model (T6,
documented, half-closed by section 70): the reader trusts
the recorded per-rotation entries without re-deriving
their passed/total counts from keys - a hand-written line
can fake counts. That remainder is accepted as an
incidental risk, not an adversarial one: whoever can write
scripts/ already owns the code. The key-list half IS
closed: since section 70 every subfield carries "keys_fp"
and the reader verifies it against the current key list
before the depth rule, so a hand-written line can no
longer fake coverage for a different cell universe. The
same version/hash fields ride on every history line, so
the local record is self-describing too. --coverage-file
PATH overrides the file for tests, so synthetic summaries
never pollute the real one.

A letter-suffixed case (case_nNNx) takes no control call by
design: it is classified in
NO_KEY_CASES instead of EXPECTED_CONTROL_CASES, and the audit
in main() fails loudly while it stays unclassified.

Usage: python3 scripts/seal-deletion-matrix.py [--full | --auto |
       --rotation N | --keys k1,k2 | --affected | --list | --self-test |
       --prove-walker-raise | --check-history | --check-coverage |
       --repair-coverage]
       [--corrupt] [--jobs N] [--strict-coverage]
       [--history-file PATH] [--coverage-file PATH]
Exit 0 when every cell passes, 1 otherwise. ASCII only.

Section 73 (cycle 305, council 133 idea 1): --affected runs
only the cells the current uncommitted change can touch.
The dependency map is derived from the cell definitions
themselves (AST, on the model of section 51): per key, the
driver span of its _suggest entry (plus its twin keys -
keys sharing an identical fix text serve a literal as one
unit, R2) and the test spans of its serving control cases
and its expected failing cases (both modes). A changed
line range selects a key iff it overlaps one of that key's
spans; a change to a global file (this script, the seal
definition, any seal workflow) or to a driver/test line
outside every key's span, or a pure-deletion hunk in the
driver or the test file, selects ALL keys - the suite runs
whole and the verdict is an exact set equality, so
suite-wide coupling outside the map is real and must not
be selected away. Files outside the map's universe
(crates, other scripts, docs) select nothing: the cells
only execute the driver and the test file on a temp tree.
Selection is ordered by last-failure date from the section
63 history (most recently failed first; never-failed last).
The mode is a development accelerator ONLY: --full stays
the seal gate, always complete; a selective run writes no
coverage and earns no rotation (its history line carries
rotations=[] like a --keys probe, plus its per-cell
verdicts). Shadow rule: the first two selective runs must
each be matched by a --full on the SAME tree (same commit,
same cell universe, same dirty set) with identical
per-cell verdicts; one surprise --full is due in every
five selective runs (a sixth selective run refuses until
a --full runs); any single shadow mismatch disables the
mode outright until a human understands the cause and
clears the flag by hand. Pairing rule (council 143, condition 1): a selective run that records a pending shadow pair must be closed by a --full on the same dirty tree before any commit; a commit voids the pending pair and it does not count. Until pairs_completed reaches 2, no selective result may be relied on for a seal. The shadow state lives in
scripts/.seal-matrix-affected-shadow.json (gitignored) -
a corrupt state file fails loudly, never resets silently.
The map's honest limit is written here, not hidden: the
map covers derivation dependencies, not the whole suite's
coupling; the shadow comparison, not the map, is what
catches a change outside the map that still moves a cell.
"""
import ast
import concurrent.futures
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "scripts" / "check-seal-definition.py"
TEST = ROOT / "scripts" / "test-seal-doctor.py"
STATE_FILE = ROOT / "scripts" / ".seal-matrix-rotation"
# Section 63 (cycle 198, council 113 condition 4 lock): the
# rotation history - one JSON line per cell run, append-only,
# gitignored. A deleted rotation state file cannot fake a full
# cycle anymore: the history, not the state file, is the record
# of which rotations actually ran. Read by --check-history
# (check 29 in pre-seal-check.sh).
HISTORY_FILE = ROOT / "scripts" / ".seal-matrix-history.jsonl"
# Section 64 (cycle 204, council 114 idea B): the portable
# coverage summary - COMMITTED, never gitignored. The last
# coverage state, readable on any checkout (notably the
# cloud runner, where the gitignored history is absent).
COVERAGE_FILE = ROOT / "scripts" / ".seal-matrix-coverage.json"
# Section 64 prerequisite (council 114): the matrix identity
# version. The fingerprint now covers ROTATIONS, SAMPLE and the
# sampling rule mechanically (council 115 blocking 1); bump
# the version by hand only when coverage semantics change in a
# way the hash cannot see (entry schema, what "passed" means)
# - a summary stamped with an older version is never accepted
# blindly.
# Section 68 (cycle 218): version 2 - rotation entries carry
# per-mode subfields ("modes": {"delete": {...}, "corrupt":
# {...}}), merged across runs instead of last-writer-wins;
# an entry counts as covering only with BOTH modes stamped.
# Section 69 (cycle 226): version 3 - each per-mode subfield
# carries its own stamp ("ts" + "commit": the run that
# stamped THAT subfield); the entry carries NO top-level
# ts/commit (council 122 condition C3 deleted the derived
# ones - a derived stamp looks like an independent claim and
# no reader needs it). A v2 summary resets loudly, never
# merges. Provenance refusal applies in BOTH reader modes
# (council 122 condition C2): a mixed summary fails lenient
# reads too, never passes silently.
# Section 71 (cycle 238): NO version bump - each per-mode
# subfield additionally carries "dirty" (true/false/null):
# whether the worktree held uncommitted changes OTHER than
# the summary file itself at stamp time (council 122's
# adopted idea: a stamp must not claim "measured on commit
# X" while the tree measured was X + uncommitted edits).
# A missing/null dirty reads as UNKNOWN, never as clean.
# The strict reader only REPORTS the dirty count (S11) -
# recording only, no refusal yet; the council measures the
# dirty share across seal chains before ruling on reader
# policy (council question 3). Council 123: the `full`
# entry is reported as its own section (S11c), and every
# subfield written on a dirty tree also records
# `dirty_paths` (sorted, first 20) + `dirty_paths_total`.
MATRIX_VERSION = 4
CELL_TIMEOUT = 300
SAMPLE = 3
ROTATIONS = 8
CORRUPT_MARKER = "CORRUPTED-FIX-MATRIX"

# Council 97, blocking condition 1: the exact set of live control
# cases (N42-N47 + N50-N67). Derived from the test file by AST;
# a case that drops its control calls vanishes from the derived
# map silently, so the pin names the difference loudly. Bump by
# hand when a control case is added or removed (see the new-key
# procedure in the module docstring).
EXPECTED_CONTROL_CASES = frozenset(
    list(range(42, 48)) + list(range(50, 68)))

# Section 55 (cycle 167): no-control-call cases with no control
# key (council 104 renamed the old "driver-invariant" label:
# N10b flips when its key is deleted). case_n10b mutates the
# workflow text and the definition
# directly and asserts on the driver's verdict - it has no
# control call, so control_map can never see it, yet its sugg
# assertion is served by exactly one key ("matches no trigger
# path") and the matrix derivation must count it. A
# letter-suffixed case listed here is visited by the walker,
# derived by expected_failing_set, and read by failing_cases;
# a letter-suffixed case NOT listed here fails the audit in
# main() loudly instead of dropping out of view silently.
NO_KEY_CASES = frozenset({"10b"})


def _case_token(name):
    """Token of a case_nNN function name: the int for a plain
    number, the "10b" string for a letter-suffixed case. Tokens
    are the derivation's case identity - ints stay ints so the
    control layer (control_map, EXPECTED_CONTROL_CASES) is
    untouched; only letter-suffixed cases travel as strings.
    Council 104, condition 4(b): the suffix is lowercased at
    generation, so case_n10B and case_n10b are one token."""
    suffix = name[len("case_n"):]
    return int(suffix) if suffix.isdigit() else suffix.lower()


def _token_key(tok):
    """Sort key for mixed case tokens: (number, suffix)."""
    s = str(tok)
    i = 0
    while i < len(s) and s[i].isdigit():
        i += 1
    return (int(s[:i]), s[i:])


def is_case_fn(node):
    """True for a case_nNN function, letter suffix allowed
    (council 104, condition 4(b): multi-letter suffixes and
    capitals share one alphabet with failing_cases - [a-z]*
    case-insensitive, lowercased by _case_token)."""
    return (isinstance(node, ast.FunctionDef)
            and re.fullmatch(r"case_n\d+[a-z]*", node.name,
                             re.IGNORECASE) is not None)


class RotationError(Exception):
    """A rotation state value that must fail loudly, not wrap."""


def _load_test_module():
    spec = importlib.util.spec_from_file_location(
        "seal_doctor_tests", TEST)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def control_map(test_src, table):
    """key -> sorted list of control-case tokens, derived by AST.

    Walks every case_nNN function and collects the keys its
    control calls touch: _delete_key_case (2nd arg), a direct
    delete_table_entry with a constant key, swap_table_entries
    (both keys), corrupt_fix (the needle identifies its key
    uniquely through the fix table, as N68 does). A non-constant
    key argument fails loudly here - a control the derivation
    cannot see must never pass silently. Council 104,
    condition 3: the value lists sort by _token_key, so a
    letter-suffixed case carrying a control call sorts instead
    of crashing with TypeError - the contradiction is then
    caught loudly by the pin check in main().
    """
    tree = ast.parse(test_src)
    mapping = {}
    for node in ast.walk(tree):
        if not is_case_fn(node):
            continue
        num = _case_token(node.name)
        for call in ast.walk(node):
            if not (isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)):
                continue
            name = call.func.id
            keys = []
            if name == "_delete_key_case" and len(call.args) >= 2:
                arg = call.args[1]
                if not isinstance(arg, ast.Constant):
                    raise ValueError(
                        f"case_n{num}: _delete_key_case key is not "
                        "a constant - the map cannot see it")
                keys = [arg.value]
            elif name == "delete_table_entry" and len(call.args) >= 2:
                arg = call.args[1]
                if not isinstance(arg, ast.Constant):
                    raise ValueError(
                        f"case_n{num}: delete_table_entry key is not "
                        "a constant - the map cannot see it")
                keys = [arg.value]
            elif name == "swap_table_entries" and len(call.args) >= 3:
                for arg in call.args[1:3]:
                    if not isinstance(arg, ast.Constant):
                        raise ValueError(
                            f"case_n{num}: swap_table_entries key is "
                            "not a constant - the map cannot see it")
                    keys.append(arg.value)
            elif name == "corrupt_fix" and len(call.args) >= 2:
                arg = call.args[1]
                if not isinstance(arg, ast.Constant):
                    raise ValueError(
                        f"case_n{num}: corrupt_fix needle is not a "
                        "constant - the map cannot see it")
                hits = [k for k, fix in table if arg.value in fix]
                if len(hits) != 1:
                    raise ValueError(
                        f"case_n{num}: corrupt needle {arg.value!r} "
                        f"hits {hits} - must identify one key")
                keys = hits
            for k in keys:
                mapping.setdefault(k, set()).add(num)
    return {k: sorted(v, key=_token_key) for k, v in mapping.items()}


def corrupt_fix_text(tsd, text, key):
    """Corrupt one _suggest entry's fix text (corrupt mode).

    Replaces the first literal part of the entry's fix with the
    marker, scoped to the entry's own line span (found by
    table_entry_span): the twin keys share one fix text, so a
    whole-file replacement would corrupt both. The first literal
    is read from the source tokens, not from the joined AST
    string - the source splits the fix across lines, so the
    joined text never occurs literally. Asserts exactly one
    occurrence inside the span.
    """
    lines = text.splitlines(keepends=True)
    start, end = tsd.table_entry_span(lines, key)
    span = "".join(lines[start:end + 1])
    strings = []
    for tok in tokenize.generate_tokens(
            io.StringIO(textwrap.dedent(span)).readline):
        if tok.type == tokenize.STRING:
            strings.append(ast.literal_eval(tok.string))
    # strings[0] is the key itself; strings[1] is the first part
    # of the fix.
    assert len(strings) >= 2, f"no fix literal found for {key!r}"
    needle = strings[1]
    assert span.count(needle) == 1, \
        f"fix needle for {key!r} occurs {span.count(needle)} times " \
        "in its span, expected exactly 1"
    new_span = span.replace(needle, CORRUPT_MARKER, 1)
    assert CORRUPT_MARKER in new_span, "corruption did not apply"
    return "".join(lines[:start]) + new_span + "".join(lines[end + 1:])


def failing_cases(out):
    """N-numbers of the cases the suite reports as FAIL.

    Read from the START of each FAIL line only - the check name
    ("N52 delete key: ...") or the aborted function
    ("case_n52 - aborted: ..."). A number mentioned later in a
    line is a referenced fixture ("N51 delete key: N15 ..."),
    not the failing case, and must not count as a hit. The
    digit run must not be followed by a letter or digit, so
    "N10b" is not read as case 10 (council 97 precision fix).
    Section 55: a letter suffix IS read - "N10b" returns the
    "10b" token, so a cell failing only N10b counts (before
    this fix it was invisible to the matrix). Council 104,
    condition 4(b): multi-letter suffixes read as one token
    ("10ab"), capitals lowercased ("10B" reads as "10b") -
    one alphabet with is_case_fn, never misattributed or
    dropped. Returns
    N-numbers as ints, letter-suffixed cases as "10b" strings,
    sorted by (number, suffix).
    """
    found = set()
    for line in out.splitlines():
        m = re.match(r"FAIL: (?:case_)?n(\d+[a-z]*)(?![\dA-Za-z])",
                     line, re.IGNORECASE)
        if m:
            tok = m.group(1)
            found.add(int(tok) if tok.isdigit() else tok.lower())
    return sorted(found, key=_token_key)


# ----------------------------------------------------------------
# Section 51 (cycle 161): the derived expected failing set.
# The cell verdict is exact: failed == expected_failing_set(key,
# mode). Every rule below is AST-derived from the test file and
# the driver - no hand-kept per-key lists. The derivation was
# measured against the full 46-cell matrix before pinning (probe
# in hidden_files/dev/probes-cycle161/side-effect-derive.py).
#
# R1 control(K): the control_map (AST, same as before).
# R2 IN-deps: a sugg-asserted literal S dies under mutation of K
#    iff the only serving twin-class intersecting the case's
#    triggered set is the singleton {K}. LINES literals are
#    vetoed when a triggered failure's MESSAGE contains S
#    (messages survive deletion) or S sits in the fallback text.
#    Corrupt mode additionally requires S not to survive in the
#    fix's remaining chunks. Twin classes: keys sharing an
#    identical fix text serve a literal as one unit.
# R3 COUNT-deps: a count assertion on S changes iff K
#    contributes (K triggered and S in fix(K)); a ==0 count
#    dies iff a triggered failure falls through from K to a
#    later key whose fix contains S.
# R4 structural delete: {N49, N68} (len pin + key-set equality).
# R5 N68 corrupt: fails iff a constant corrupt_fix needle loses
#    its only hit (needle in fix(K), not in its remaining
#    chunks).
# No fallback rule: the absolute fallback counts were
# relativized in section 51 (the N65 pattern), so a control
# case no longer fails when its tree triggers another deleted
# key. The one pre-relativization residual the probe could not
# derive (N51 in the scripts_referenced cell) is gone by that
# change, not by derivation - recorded in the probe.
# ----------------------------------------------------------------

def _template_consts(node):
    """Joined constant parts of a message template; placeholders
    become "" (a file path never carries a key phrase)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                parts.append("")
        return "".join(parts)
    return None


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = [v.value for v in node.values
                 if isinstance(v, ast.Constant)]
        if len(parts) == len(node.values):
            return "".join(parts)
    return None


def _resolve_str(node, consts):
    s = _const_str(node)
    if s is not None:
        return s
    if isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    return None


def suggest_table_info(tsd, driver_src):
    """key -> {fix, chunks, first, rest} from the driver source.

    chunks are the fix's string literals in source order (the
    first is what corrupt mode replaces); rest is the joined
    chunks after the first."""
    table = tsd._suggest_table(driver_src)
    lines = driver_src.splitlines(keepends=True)
    out = {}
    for k, fix in table:
        start, end = tsd.table_entry_span(lines, k)
        span = "".join(lines[start:end + 1])
        strings = []
        for tok in tokenize.generate_tokens(
                io.StringIO(textwrap.dedent(span)).readline):
            if tok.type == tokenize.STRING:
                strings.append(ast.literal_eval(tok.string))
        chunks = strings[1:]  # strings[0] is the key
        out[k] = {"fix": fix, "chunks": chunks,
                  "first": chunks[0] if chunks else "",
                  "rest": "".join(chunks[1:])}
    return out


def driver_fail_sites(driver_src, keys):
    """fail() call sites: (template constants, matched key,
    later keys in the template). The matched key is the first
    table key in the template; later keys are its fall-through
    chain - deleting the matched key makes the failure land on
    the next matching key instead of the fallback text."""
    tree = ast.parse(driver_src)
    sites = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "fail" and node.args):
            tpl = _template_consts(node.args[0])
            if tpl is None:
                continue
            hits = [k for k in keys if k in tpl]
            if not hits:
                continue
            sites.append({"tpl": tpl, "matched": hits[0],
                          "later": hits[1:]})
    return sites


def driver_fallback_text(driver_src):
    """The _suggest fallback fix text (no key matched)."""
    tree = ast.parse(driver_src)
    for node in ast.walk(tree):
        if (isinstance(node, ast.FunctionDef)
                and node.name == "_suggest"):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and sub.value:
                    s = _const_str(sub.value)
                    if s and "fix the named mismatch" in s:
                        return s
    return ""


def _test_module_constants(test_src):
    tree = ast.parse(test_src)
    consts = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            v = _const_str(node.value)
            if v is not None:
                consts[node.targets[0].id] = v
    return consts


# ----------------------------------------------------------------
# Section 53 (cycle 164, council 100 idea C): the walker raises
# ValueError on a sugg/out assertion it touches but cannot
# model, instead of skipping it silently. Before this section
# the six skip sites below swallowed unmodelled assertions, so
# a case could lose its bite and the derivation would never
# know - the diagnosis then cost a full 46-cell matrix run
# (~18 min); now it costs seconds, at derivation time, before
# any cell runs.
#
# Scope (measured, cycle 164 survey): the raise fires ONLY
# when the node mentions a walker output - sugg / sugg3 /
# out / out2 / out3 / suggested_lines / suggested_fixes /
# count_sugg - in a form the walker does not classify. A node
# that mentions none of them is outside the walker and never
# raises (e.g. `k in t` in the N49 vacuity audit, `rc == 1`,
# `done.count(marker) == 1`). Negative (NotIn) assertions
# never raise: they cannot fail by deletion, so they are "no
# dependency" by design, not a gap. The 9 unresolvable `in`
# compares in the live file were surveyed one by one before
# pinning: every one has a non-output right-hand side, so the
# new walker derives the live file identically (probe in
# hidden_files/dev/probes-cycle164/survey.py + baseline).
#
# Deliberately NOT raised here (named residuals, not hidden):
# - an `==`/`!=` compare whose left is a bare Name, not a call
#   (e.g. `sugg == [...]`, `sugg != []`) - no Call side, so the
#   gap-7 rule does not see it;
# - a Subscript into an output (`sugg[0] == "fix"`, bare
#   `assert sugg[0]`) - same reason;
# - `not (x in sugg)`: recorded as a POSITIVE IN dep (pre-existing
#   walker semantics - the inner Compare is read without its Not
#   wrapper). Do not write negative assertions in `not (...)`
#   form; use `not in`. No live case uses it;
# - local aliases of suggested_lines/suggested_fixes outputs
#   (`lines = suggested_lines(out2); "x" in lines`) - the walker
#   does no alias analysis, so neither it nor the coverage scan
#   can see the alias; only the §54 reverse fuzz (which executes
#   the cases) covers it;
# - assertions through helper calls outside case_nNN, and
#   `extra()` callables - the correlated-blindness gap, whose
#   only coverage is the §52 fuzz, then §54 reverse fuzz.
# - the new_fallbacks helper (see _uses_new_fallbacks): exempt
#   from gap 7 by name, because case_n58's attribution pin
#   (`new_fallbacks(out2, out3) == []`) cannot be modelled or
#   rewritten without weakening it; its failure mode is a loud
#   MATRIX FAIL, never a silent seal pass.
# ----------------------------------------------------------------
OUTPUT_NAMES = frozenset(
    ("sugg", "sugg3", "out", "out2", "out3",
     "suggested_lines", "suggested_fixes", "count_sugg"))


def _touches_outputs(node):
    """True if the node mentions a walker output by Name."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in OUTPUT_NAMES:
            return True
    return False


def _unmodelled(num, node, test_src, gap):
    """The ValueError for an unmodelled sugg/out assertion:
    file + case + line + gap + one source snippet, ASCII-safe.
    Gap numbers (section 53 scope comment): 1 unresolvable `in`
    left, 2 count_sugg needle, 3 .count needle, 4 Eq-int counter,
    5 unclassified `in` right-hand side, 7 widened Compare,
    8 bare assert. (Gap 6 is the prep's bare-Name-left `in`,
    the same code site as gap 1.)"""
    seg = ast.get_source_segment(test_src, node)
    if seg is None:
        seg = ast.dump(node)[:80]
    seg = " ".join(seg.split())[:80]
    try:
        rel = TEST.relative_to(ROOT)
    except ValueError:
        rel = TEST.name
    return ValueError(
        f"{rel}: case_n{num}:{node.lineno}: gap {gap}: unmodelled "
        f"sugg/out assertion: {ascii(seg)}")


def _counter_call(node, consts):
    """(needle, run) if node is a count_sugg call or a .count
    call on sugg/sugg3 with a resolvable needle, else None.
    This is exactly what pass 2 records, so a Compare built
    only from such calls is a modelled (relative) count."""
    if (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "count_sugg"
            and len(node.args) >= 2):
        s = _resolve_str(node.args[1], consts)
        if s is None:
            return None
        run = node.args[0].id if isinstance(
            node.args[0], ast.Name) else "out2"
        return (s, run)
    if (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "count"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("sugg", "sugg3")
            and node.args):
        s = _resolve_str(node.args[0], consts)
        if s is None:
            return None
        return (s, node.func.value.id)
    return None


def _is_counter_eq(sub, consts):
    """The classified Eq-int counter: exactly one Eq op, a
    Constant int comparator, and a counter call with a
    resolvable needle on the LEFT (pass 3 records only the
    left - a reversed `1 == sugg.count("x")` is unmodelled
    and raises under gap 7)."""
    return (len(sub.ops) == 1
            and isinstance(sub.ops[0], ast.Eq)
            and isinstance(sub.comparators[0], ast.Constant)
            and isinstance(sub.comparators[0].value, int)
            and _counter_call(sub.left, consts) is not None)


def _is_relative_count_eq(sub, consts):
    """An Eq whose every output-touching Call is a resolvable
    counter call (the N65 relative-count pattern:
    count_sugg(out2, X) == count_sugg(out3, X) + 1). Pass 2
    records both readings with expected None, so the Compare
    is modelled. Requires at least one such call."""
    if not (len(sub.ops) == 1
            and isinstance(sub.ops[0], ast.Eq)):
        return False
    found = False
    for call in ast.walk(sub):
        if not isinstance(call, ast.Call):
            continue
        if not _touches_outputs(call):
            continue
        if _counter_call(call, consts) is None:
            return False
        found = True
    return found


def _has_call_side(sub):
    """True if the Compare's left or any comparator is a Call
    touching outputs (the widened gap-7 shape)."""
    sides = [sub.left] + list(sub.comparators)
    return any(isinstance(s, ast.Call) and _touches_outputs(s)
               for s in sides)


def _uses_new_fallbacks(node):
    """True if any Call inside the node is to the new_fallbacks
    helper. NAMED EXEMPTION (council 102 rework, found live):
    case_n58 asserts `new_fallbacks(out2, out3) == []` - the
    council-100 attribution pin (a bare count equality would
    also pass if one fallback vanished and another appeared;
    the multiset difference must be empty). The walker cannot
    model multiset differences under mutation, and no modelled
    form expresses it, so the gap-7 rule exempts exactly this
    helper. Its failure mode is the old loud MATRIX FAIL (the
    exact verdict catches an unpredicted N58 failure), never a
    silent seal pass. Modelling new_fallbacks in the walker is
    a future research unit, not this rework. The exemption is
    shared by the gap-7 rule and the coverage scan, so the two
    can never disagree about it."""
    for sub in ast.walk(node):
        if (isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id == "new_fallbacks"):
            return True
    return False


def _test_case_assertions(test_src, consts):
    """Per case_nNN: out-lits + sugg assertions.

    sugg assertion: (S, kind, atype, expected, run) - kind LINES
    (suggested_lines) or FIXES (suggested_fixes / count_sugg),
    atype IN or COUNT, expected the compared number for COUNT
    (None for IN or for a relative count), run the output the
    count reads. Only `in` literals count as IN deps: a negative
    assertion cannot fail by deletion."""
    tree = ast.parse(test_src)
    cases = {}
    for node in ast.walk(tree):
        if not is_case_fn(node):
            continue
        num = _case_token(node.name)
        out_lits, sugg = set(), []
        sugg_kind = {}
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Assign)
                    and len(sub.targets) == 1
                    and isinstance(sub.targets[0], ast.Name)
                    and sub.targets[0].id in ("sugg", "sugg3")
                    and isinstance(sub.value, ast.Call)):
                dump = ast.dump(sub.value)
                if "suggested_lines" in dump:
                    sugg_kind[sub.targets[0].id] = "LINES"
                elif "suggested_fixes" in dump:
                    sugg_kind[sub.targets[0].id] = "FIXES"
        for sub in ast.walk(node):
            if isinstance(sub, ast.Compare):
                for op, comp in zip(sub.ops, sub.comparators):
                    if not isinstance(op, ast.In):
                        continue
                    s = _resolve_str(sub.left, consts)
                    if s is None:
                        # Section 53, gap 1/6: an unresolvable
                        # left side on an output is unmodelled,
                        # not ignorable - raise, naming the case.
                        if _touches_outputs(sub):
                            raise _unmodelled(num, sub, test_src, 1)
                        continue
                    rhs = comp
                    if (isinstance(rhs, ast.Name)
                            and rhs.id in ("sugg", "sugg3")):
                        sugg.append((s, sugg_kind.get(rhs.id, "FIXES"),
                                     "IN", None, rhs.id))
                    elif (isinstance(rhs, ast.Call)
                            and "suggested_lines" in ast.dump(rhs)):
                        sugg.append((s, "LINES", "IN", None, "out2"))
                    elif (isinstance(rhs, ast.Call)
                            and "suggested_fixes" in ast.dump(rhs)):
                        sugg.append((s, "FIXES", "IN", None, "out2"))
                    elif (isinstance(rhs, ast.Name)
                            and rhs.id in ("out", "out2", "out3")):
                        out_lits.add(s)
                    elif _touches_outputs(sub):
                        # Section 53, gap 5: a resolvable
                        # literal `in` an output-shaped form no
                        # branch classifies (e.g. a helper call
                        # on sugg) is unmodelled - raise.
                        raise _unmodelled(num, sub, test_src, 5)
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "count_sugg"
                    and len(sub.args) >= 2):
                s = _resolve_str(sub.args[1], consts)
                if s is None:
                    # Section 53, gap 2: count_sugg IS a walker
                    # output, so an unresolvable needle raises.
                    raise _unmodelled(num, sub, test_src, 2)
                run = sub.args[0].id if isinstance(
                    sub.args[0], ast.Name) else "out2"
                sugg.append((s, "FIXES", "COUNT", None, run))
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "count"
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id in ("sugg", "sugg3")
                    and sub.args):
                s = _resolve_str(sub.args[0], consts)
                if s is None:
                    # Section 53, gap 3: .count on sugg/sugg3
                    # with an unresolvable needle raises.
                    raise _unmodelled(num, sub, test_src, 3)
                sugg.append((s, sugg_kind.get(
                    sub.func.value.id, "FIXES"), "COUNT", None,
                    sub.func.value.id))
        cases[num] = {"out": out_lits, "sugg": sugg}
    for node in ast.walk(tree):
        if not is_case_fn(node):
            continue
        num = _case_token(node.name)
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Compare)
                    and len(sub.ops) == 1
                    and isinstance(sub.ops[0], ast.Eq)
                    and isinstance(sub.comparators[0], ast.Constant)
                    and isinstance(sub.comparators[0].value, int)):
                call = sub.left
                s = None
                run = "out2"
                if (isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Name)
                        and call.func.id == "count_sugg"
                        and len(call.args) >= 2):
                    s = _resolve_str(call.args[1], consts)
                    run = call.args[0].id if isinstance(
                        call.args[0], ast.Name) else "out2"
                elif (isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "count"
                        and call.args):
                    s = _resolve_str(call.args[0], consts)
                    run = call.func.value.id
                if s is None:
                    # Section 53, gap 4: a counter call on a
                    # walker output with an unresolvable needle
                    # raises; a counter on anything else (e.g.
                    # done.count(marker)) stays outside the
                    # walker and is skipped as before. A bare
                    # Name left (not a call) never reaches this
                    # branch with a counter - see the scope note
                    # above _test_case_assertions.
                    if isinstance(call, ast.Call) \
                            and _touches_outputs(call):
                        raise _unmodelled(num, sub, test_src, 4)
                else:
                    for i, (ss, kk, tt, _, rr) in enumerate(
                            cases[num]["sugg"]):
                        if ss == s and tt == "COUNT" and rr == run:
                            cases[num]["sugg"][i] = (
                                ss, kk, tt, sub.comparators[0].value, rr)
    # Council 102, condition 1 (gap 7 + gap 8): the widened
    # raise. Every Compare the earlier passes did not classify,
    # whose side is a Call touching outputs, raises - any op,
    # any comparator. And every bare assert on an output raises.
    # Guarded shapes (no raise): an In/NotIn op (pass 2
    # territory); the classified Eq-int counter; an Eq whose
    # every output-touching Call is a resolvable counter (the
    # N65 relative-count pattern); any Compare using the
    # new_fallbacks helper (named exemption - see
    # _uses_new_fallbacks). A bare Name left
    # (sugg == [...]) or a Subscript (sugg[0] == ...) has no
    # Call side and stays a documented residual.
    for node in ast.walk(tree):
        if not is_case_fn(node):
            continue
        num = _case_token(node.name)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Compare):
                if any(isinstance(op, (ast.In, ast.NotIn))
                       for op in sub.ops):
                    continue
                if not _touches_outputs(sub):
                    continue
                if _is_counter_eq(sub, consts):
                    continue
                if _is_relative_count_eq(sub, consts):
                    continue
                if _uses_new_fallbacks(sub):
                    continue
                if _has_call_side(sub):
                    raise _unmodelled(num, sub, test_src, 7)
            elif isinstance(sub, ast.Assert):
                t = sub.test
                if isinstance(t, ast.UnaryOp) \
                        and isinstance(t.op, ast.Not):
                    t = t.operand
                if isinstance(t, ast.Name) and t.id in OUTPUT_NAMES:
                    raise _unmodelled(num, sub, test_src, 8)
                if (isinstance(t, ast.Call)
                        and _touches_outputs(t)
                        and _counter_call(t, consts) is None):
                    raise _unmodelled(num, sub, test_src, 8)
    return cases


def expected_failing_set(test_src, driver_src, key, mode):
    """The exact set of cases that must fail when `key` is deleted
    (delete mode) or its fix text corrupted (corrupt mode).

    Derived by rules R1-R5 (see the section-51 block above).
    Honest error contract (council 100, condition 4; section
    53, cycle 164; narrowed by council 102): a derivation gap
    raises ValueError - the control_map (R1) raises on a
    non-constant control key, and the walker raises on a
    sugg/out assertion it touches but cannot model, in exactly
    these guarded shapes: (1) an `in` compare with an
    unresolvable left side, or an unclassified right-hand side
    (gaps 1, 5, 6); (2) a count_sugg call with an unresolvable
    needle (gap 2); (3) a .count call on sugg/sugg3 with an
    unresolvable needle (gap 3); (4) an Eq-int compare on a
    counter call with an unresolvable needle (gap 4); (5) any
    other Compare whose side is a Call touching outputs, any op
    and any comparator (gap 7); (6) a bare assert on an output
    - a bare Name, `not` of one, or a non-counter Call touching
    outputs (gap 8). The boundary is conservative Name-mention
    (`_touches_outputs`): it may raise on an incidental mention
    such as `done.count(out) == 1` - fail-safe, never silent.
    What does NOT raise is listed in the section-53 scope
    comment (aliases, bare-Name `==`/`!=`, subscripts,
    `not (x in sugg)`, helper calls, `extra()`, new_fallbacks)
    - documented-silent, with a loud MATRIX FAIL as the failure
    mode, never a silent seal pass.
    Returns a sorted list of case tokens - ints for plain
    numbers, "10b" strings for letter-suffixed cases - sorted
    by (number, suffix)."""
    tsd_table = _load_test_module()
    info = suggest_table_info(tsd_table, driver_src)
    keys = list(info)
    fix_of = {k: v["fix"] for k, v in info.items()}
    rest_of = {k: v["rest"] for k, v in info.items()}
    sites = driver_fail_sites(driver_src, keys)
    fallback = driver_fallback_text(driver_src)
    consts = _test_module_constants(test_src)
    cases = _test_case_assertions(test_src, consts)
    mapping = control_map(test_src, [(k, fix_of[k]) for k in keys])
    tree = ast.parse(test_src)
    needles = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "corrupt_fix"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)):
            needles.add(node.args[1].value)
    twin_of = {k: {j for j in keys if fix_of[j] == fix_of[k]}
               for k in keys}
    msg_of = {}
    for s in sites:
        msg_of.setdefault(s["matched"], set()).add(s["tpl"])
    fallthrough = {}
    for s in sites:
        fallthrough.setdefault(s["matched"], set()).update(s["later"])

    def fix_serve(s):
        return {k for k in keys if s in fix_of[k]}

    def trig_in(n):
        c = cases[n]
        trig = set()
        for lit in c["out"]:
            for s in sites:
                if lit in s["tpl"]:
                    trig.add(s["matched"])
        for k, ns in mapping.items():
            if n in ns:
                trig.add(k)
        for (s, kind, atype, _exp, _run) in c["sugg"]:
            if atype != "IN":
                continue
            serve = fix_serve(s)
            if len(serve) == 1:
                k = next(iter(serve))
                if not any(s in t for kk in trig
                           for t in msg_of.get(kk, ())):
                    trig.add(k)
        return trig

    def trig_count(n):
        c = cases[n]
        trig = set()
        for lit in c["out"]:
            for s in sites:
                if lit in s["tpl"]:
                    trig.add(s["matched"])
        for k, ns in mapping.items():
            if n in ns:
                trig.add(k)
        for (s, _kind, _atype, _exp, _run) in c["sugg"]:
            trig |= fix_serve(s)
        return trig

    def case_fails(n):
        # HAND PIN (council 100, improvement - the "no hand
        # lists" claim is not exact here): the structural / span
        # pins are excluded from derivation and added by the
        # caller (R4/R5 below). A NEW structural pin (a new
        # case_nNN in this set, or a new R4 member) must update
        # BOTH this tuple and the R4 set, or its cell fails
        # loudly as an extra - the failure is loud, not silent,
        # but the update is manual.
        if n in (48, 49, 68, 75, 76):
            return False  # structural / span pins: caller adds R4/R5
        c = cases[n]
        ti = trig_in(n)
        tc = trig_count(n)
        for (s, kind, atype, exp, _run) in c["sugg"]:
            if s == consts.get("GENERIC_FALLBACK"):
                continue  # relative since section 51: no dep
            if fallback and s in fallback:
                continue  # served by the fallback line itself
            serve = fix_serve(s)
            if atype == "IN":
                classes = {}
                for j in serve:
                    classes.setdefault(frozenset(twin_of[j]),
                                       set()).add(j)
                relevant = [cl for cl in classes.values() if cl & ti]
                if len(relevant) == 1 and relevant[0] == {key}:
                    if kind == "LINES" and any(
                            s in t for kk in ti
                            for t in msg_of.get(kk, ())):
                        continue
                    if mode == "delete":
                        return True
                    if s not in rest_of[key]:
                        return True
            elif atype == "COUNT":
                if exp == 0:
                    if (key in tc and any(
                            j in serve
                            for j in fallthrough.get(key, ()))):
                        return True
                elif exp:
                    if key in tc and key in serve:
                        if mode == "delete":
                            return True
                        if s not in rest_of[key]:
                            return True
        return False

    pred = set(mapping.get(key, []))
    for n in sorted(cases, key=_token_key):
        if case_fails(n):
            pred.add(n)
    if mode == "delete":
        pred |= {49, 68}
    else:
        for nd in needles:
            if fix_serve(nd) == {key} and nd not in rest_of[key]:
                pred.add(68)
                break
    return sorted(pred, key=_token_key)


def run_suite(tree):
    """Run the suite from a temp tree; return (rc, combined out)."""
    try:
        p = subprocess.run(
            [sys.executable,
             str(tree / "scripts" / "test-seal-doctor.py")],
            capture_output=True, text=True, timeout=CELL_TIMEOUT,
            cwd=str(tree))
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return None, f"timeout after {CELL_TIMEOUT}s"


def run_noop(tsd):
    """No-op pre-flight (council 97, idea A): the suite on an
    unmutated temp tree must pass, proving it CAN pass there -
    so a MATRIX PASS cannot be a false pass from a broken
    harness. Returns (ok, detail)."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        rc, out = run_suite(tree)
        secs = time.monotonic() - started
        ok = rc == 0
        detail = f"rc={rc} {secs:.0f}s"
        if not ok:
            detail += f" - kept failing tree: {tree}"
            return False, detail
        shutil.rmtree(tree, ignore_errors=True)
        return True, detail
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"pre-flight aborted: {e!r} - kept tree: {tree}"


def run_cell(tsd, key, expected, mode, tamper=None):
    """One matrix cell: suite on a driver copy with `key` deleted
    (delete mode) or its fix text corrupted (corrupt mode).

    Section 51: the verdict is EXACT - the failing set must
    equal the derived expected set. An extra failure (a case
    outside the expected set) fails the cell just as a missing
    control case does. `tamper` (self-test only) edits the
    tree's test file after the driver mutation, before the
    suite runs.

    Returns (ok, detail). The temp tree is kept on failure and
    its path printed (council 96, idea A); passing trees clean up.
    """
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        if mode == "delete":
            mutated = tsd.delete_table_entry(tsd.driver_text(tree), key)
            assert f'"{key}",' not in mutated, \
                f"key deletion did not apply for {key!r}"
        else:  # corrupt
            mutated = corrupt_fix_text(tsd, tsd.driver_text(tree), key)
            assert CORRUPT_MARKER in mutated, \
                f"fix corruption did not apply for {key!r}"
        tsd.set_driver_text(tree, mutated)
        if tamper is not None:
            tamper(tree)
        rc, out = run_suite(tree)
        if rc is None:
            return False, (f"cell timed out - kept tree: {tree}")
        failed = failing_cases(out)
        hits = [n for n in expected if n in failed]
        missing = [n for n in expected if n not in failed]
        extra = [n for n in failed if n not in expected]
        secs = time.monotonic() - started
        # Section 51: EXACT verdict - all expected cases must
        # fail AND nothing else may fail. An extra failure is a
        # coupling the derivation does not know about: loud, not
        # a report line.
        ok = rc != 0 and not missing and not extra
        detail = (f"[{mode}] rc={rc} expected={expected} "
                  f"hit={hits} missing={missing} extra={extra} "
                  f"failed={failed} {secs:.0f}s")
        if ok:
            shutil.rmtree(tree, ignore_errors=True)
        else:
            detail += f" - kept failing tree: {tree}"
        return ok, detail
    except Exception as e:  # noqa: BLE001 - abort becomes a cell FAIL
        return False, (f"cell aborted: {e!r} - kept tree: {tree}")


def _available_cpus():
    """Section 59, council 110 idea A: the CPUs actually
    available to this process - cgroup quota where readable,
    else sched_getaffinity, else cpu_count. Returns
    (value, source); value is a float (quota) or an int, or
    (None, "?") when nothing is readable. Never raises.
    Honest limit (cycle 172): on this VM the cgroup namespace
    exposes no cpu.max, so the stamp falls back to affinity
    and reads 4 - the 1.5-CPU allowance is runtime knowledge
    outside the VM, not something this probe can see."""
    try:
        with open("/sys/fs/cgroup/cpu.max") as f:
            parts = f.read().split()
        if len(parts) == 2 and parts[0] != "max":
            quota, period = float(parts[0]), float(parts[1])
            if period > 0:
                return quota / period, "cgroup"
    except Exception:
        pass
    try:
        return len(os.sched_getaffinity(0)), "affinity"
    except Exception:
        pass
    try:
        n = os.cpu_count()
        if n:
            return n, "cpu_count"
    except Exception:
        pass
    return None, "?"


def _format_cpus(value, source):
    """Format one (value, source) pair as the run-header stamp
    does: cpus_available=<n> (<source>). Never raises."""
    if value is None:
        return "cpus_available=? "
    if isinstance(value, float) and not value.is_integer():
        return f"cpus_available={value:g} ({source})"
    return f"cpus_available={int(value)} ({source})"


def _cpus_stamp(pair=None):
    """One-line stamp for run headers: cpus_available=<n>
    (<source>). Reads the machine when no pair is given;
    pass the pair main() already read so the stamp and the
    clamp can never disagree even by re-reading (council
    111: two separate reads are not one read). Never raises."""
    if pair is None:
        value, source = _available_cpus()
    else:
        value, source = pair
    return _format_cpus(value, source)


def _clamp_jobs(requested, available, source):
    """Section 60, council 110 idea B: clamp a --jobs request
    to the CPUs actually available. Pure - no I/O, never
    raises. available None means nothing was readable, so no
    clamp; otherwise the limit is max(1, ceil(available)) -
    a fractional quota rounds UP (1.5 -> 2, per the review
    settlement) and the limit never drops below 1, so the
    only measured-useful setting (jobs=2) survives the clamp
    instead of being rounded away. The notice names the
    reader's source (council 111, condition 1), so a
    fallback figure is never read as a measured quota.
    Returns (effective, notice) where notice is None when
    nothing was clamped, else the one notice line the caller
    prints, in the council's form."""
    if available is None:
        return requested, None
    limit = max(1, math.ceil(available))
    if requested <= limit:
        return requested, None
    return limit, (f"--jobs {requested} clamped to {limit}: "
                   f"{available:g} CPUs available ({source})")


def run_cells(tsd, jobs_list, jobs):
    """Run a list of (mode, key, expected) cells. jobs==1 is the
    historical sequential path, unchanged. jobs>1 (section 59)
    runs them through a thread pool; each cell is a subprocess
    on its own mkdtemp tree, so cells share no mutable state.
    Results return in canonical (mode, key) order, so the
    MATRIX lines match sequential output except for the
    seconds - plus one `cell done:` progress line per cell as
    it completes (council 110, condition 3), flushed.
    A future that raises (run_cell itself never raises - it
    converts aborts to FAIL) is reported as a loud cell FAIL,
    never swallowed. Returns [(key, mode, ok, detail), ...]."""
    if jobs <= 1:
        out = []
        for mode, key, expected in jobs_list:
            ok, detail = run_cell(tsd, key, expected, mode)
            out.append((key, mode, ok, detail))
        return out
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=jobs) as ex:
        futs = {ex.submit(run_cell, tsd, key, expected, mode):
                (mode, key)
                for mode, key, expected in jobs_list}
        by_key = {}
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            mode, key = futs[fut]
            try:
                ok, detail = fut.result()
            except Exception as e:  # noqa: BLE001 - loud FAIL
                ok, detail = False, (
                    f"parallel cell aborted: {e!r} - no tree kept "
                    f"(the abort happened outside run_cell)")
            # Council 110, condition 3: stream one progress line
            # per completed cell (flushed) so a long parallel run
            # is never silent; the canonical MATRIX lines are
            # still printed by the caller at the end, in order.
            done += 1
            print(f"cell done: {key!r} [{mode}] "
                  f"{'PASS' if ok else 'FAIL'} "
                  f"({done}/{len(jobs_list)})", flush=True)
            by_key[(mode, key)] = (key, mode, ok, detail)
    return [by_key[(mode, key)] for mode, key, _ in jobs_list]


def _prove_parallel_equivalence(tsd, test_src, driver_src, key):
    """Section 59, self-test S8: run (delete, key) and (corrupt,
    key) through run_cells with jobs=2 and with jobs=1; require
    both runs to pass and to name the same failed sets
    (seconds ignored - wall time is not a verdict).
    Returns (ok, detail)."""
    try:
        exp_d = expected_failing_set(test_src, driver_src, key, "delete")
        exp_c = expected_failing_set(test_src, driver_src, key, "corrupt")
    except ValueError as e:
        return False, f"derivation aborted: {e}"
    jobs_list = [("delete", key, exp_d), ("corrupt", key, exp_c)]

    def failed_set(detail):
        m = re.search(r"failed=\[([^\]]*)\]", detail)
        if not m:
            return None
        return [int(x) if x.isdigit() else x.strip("'\"")
                for x in (e.strip() for e in m.group(1).split(","))
                if x]

    par = run_cells(tsd, jobs_list, 2)
    seq = run_cells(tsd, jobs_list, 1)
    par_ok = all(ok for _, _, ok, _ in par)
    seq_ok = all(ok for _, _, ok, _ in seq)
    par_failed = [failed_set(d) for _, _, _, d in par]
    seq_failed = [failed_set(d) for _, _, _, d in seq]
    good = par_ok and seq_ok and par_failed == seq_failed
    detail = (f"parallel ok={par_ok} failed={par_failed} "
              f"sequential ok={seq_ok} failed={seq_failed}")
    return good, detail


def _prove_jobs_clamp():
    """Section 60, self-test S9: the clamp arithmetic is
    table-driven and machine-independent - fractional quotas
    round UP, the limit never drops below 1, and an
    unreadable quota (None) means no clamp. Pure, no cells.
    Returns (ok, detail)."""
    cases = [
        # (requested, available, source) -> (effective, clamped?)
        (4, 1.5, "cgroup", 2, True),
        (8, 1.5, "cgroup", 2, True),
        (2, 1.5, "cgroup", 2, False),
        (1, 1.5, "cgroup", 1, False),
        (8, None, "?", 8, False),
        (1, None, "?", 1, False),
        (3, 4, "affinity", 3, False),
        (8, 4, "affinity", 4, True),
        (2, 0.4, "cgroup", 1, True),
        (1, 0.4, "cgroup", 1, False),
    ]
    bad = []
    for requested, available, source, want_eff, want_clamped in cases:
        eff, notice = _clamp_jobs(requested, available, source)
        if eff != want_eff or (notice is not None) != want_clamped:
            bad.append((requested, available, eff, notice))
    if bad:
        return False, f"clamp table mismatches: {bad}"
    # The notice line names the request, the clamped value,
    # the available figure AND its source, in the council's
    # form (council 111, condition 1).
    _, notice = _clamp_jobs(4, 1.5, "cgroup")
    if notice != "--jobs 4 clamped to 2: 1.5 CPUs available (cgroup)":
        return False, f"notice form wrong: {notice!r}"
    return True, f"clamp table {len(cases)}/{len(cases)} + notice form"


def _stub_case(tree, fn_name, check_name, ok_value):
    """Replace one case_nNN function in the tree's test file with
    a stub that always reports ok_value (self-test only)."""
    p = tree / "scripts" / "test-seal-doctor.py"
    text = p.read_text()
    start = text.index(f"def {fn_name}():")
    nxt = text.index("\ndef ", start + 1)
    stub = (f"def {fn_name}():\n"
            f"    check({check_name!r}, {ok_value}, \"\")\n")
    p.write_text(text[:start] + stub + text[nxt + 1:])


def scan_walker_coverage(test_src, consts):
    """Council 102, condition 4 / idea A: the permanent
    walker-coverage audit. Re-walks every case_nNN, enumerates
    every Compare and every non-Compare Assert test touching a
    walker output, and reports the ones that are NEITHER
    recorded as a dependency NOR covered by a §53 raise site.
    Coverage is tested per leaf by feeding the leaf alone to
    _test_case_assertions in a synthetic case (record-or-raise);
    a leaf the walker silently drops is unexamined. Returns a
    list of (case, lineno, source, reason) - empty means the
    live file is clean. Known limits, stated not hidden: the
    scan shares the walker's blindness to local aliases (a
    Compare on `lines` cannot be seen as an output assertion -
    only §54 reverse fuzz, which executes the cases, covers
    it); `not (x in out)` is flagged directly (the walker reads
    the inner Compare without its Not, so a record there is a
    mis-record, not coverage); an all-NotIn Compare is covered
    by design (pass 2 models it as no dependency - a negative
    assertion cannot fail by deletion); the named
    new_fallbacks exemption applies here too, so the scan and
    the walker can never disagree about it."""
    tree = ast.parse(test_src)
    bad = []
    for node in ast.walk(tree):
        if not is_case_fn(node):
            continue
        num = _case_token(node.name)
        # Not-wrapped output-touching Compares: the walker reads
        # the inner Compare without its Not. If the inner form
        # records, the record is a mis-record - unexamined. If
        # it raises, the wrapper is already loud - covered.
        not_wrapped = set()
        for sub in ast.walk(node):
            if (isinstance(sub, ast.UnaryOp)
                    and isinstance(sub.op, ast.Not)
                    and isinstance(sub.operand, ast.Compare)
                    and _touches_outputs(sub.operand)):
                inner = sub.operand
                not_wrapped.add(id(inner))
                seg = ast.get_source_segment(test_src, inner)
                if seg is None:
                    continue
                twin = ("def case_n98():\n    out2 = run_driver()\n"
                        "    sugg = suggested_lines(out2)\n"
                        f"    assert ({seg})\n")
                try:
                    cases = _test_case_assertions(twin, consts)
                    recorded = bool(
                        cases.get(98, {}).get("out")
                        or cases.get(98, {}).get("sugg"))
                except ValueError:
                    continue  # inner form raises: loud, covered
                except Exception as e:  # noqa: BLE001 - fail open
                    bad.append((num, sub.lineno, " ".join(
                        seg.split())[:80],
                        f"twin did not parse: {e}"))
                    continue
                if recorded:
                    bad.append((num, sub.lineno, " ".join(
                        seg.split())[:80],
                        "not (x in out) recorded as positive IN dep"))
        leaves = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Compare):
                leaves.append(sub)
            elif isinstance(sub, ast.Assert):
                t = sub.test
                if not isinstance(t, (ast.Compare, ast.BoolOp)):
                    leaves.append(t)
        for leaf in leaves:
            if id(leaf) in not_wrapped:
                continue
            if not _touches_outputs(leaf):
                continue
            if _uses_new_fallbacks(leaf):
                continue
            if (isinstance(leaf, ast.Compare) and leaf.ops
                    and all(isinstance(op, ast.NotIn)
                            for op in leaf.ops)):
                # Negative assertion: pass 2 models it as "no
                # dependency" by design (it cannot fail by
                # deletion), not a gap - see the section-53 scope
                # comment. A surprise failure in a corrupt cell
                # would surface as a loud extra, never a silent
                # pass. The twin test cannot see this design
                # decision (it derives empty either way), so the
                # structural rule carries it.
                continue
            seg = ast.get_source_segment(test_src, leaf)
            if seg is None:
                continue
            twin = ("def case_n98():\n    out2 = run_driver()\n"
                    "    sugg = suggested_lines(out2)\n"
                    f"    assert ({seg})\n")
            try:
                cases = _test_case_assertions(twin, consts)
            except ValueError:
                continue  # raise-covered: loud, not silent
            except Exception as e:  # noqa: BLE001 - fail open
                bad.append((num, getattr(leaf, "lineno", "?"),
                            " ".join(seg.split())[:80],
                            f"twin did not parse: {e}"))
                continue
            got = cases.get(98, {})
            if got.get("out") or got.get("sugg"):
                continue  # recorded as a dependency
            bad.append((num, getattr(leaf, "lineno", "?"),
                        " ".join(seg.split())[:80],
                        "unmodelled and unrecorded"))
    return bad


def run_walker_raise_proof(tsd, table, driver_src):
    """Section 53 pin: the walker raises on an unmodelled
    sugg/out assertion and stays silent on everything else.
    Synthetic test sources (no repo file touched): the raise
    twin must raise ValueError naming the file, the case, the
    line and the gap, both at walker level
    (_test_case_assertions) and at derivation level
    (expected_failing_set); the out-of-scope twin
    (rc == 1 + a negative `not in out`) and the modelled twin
    (`"restore" in sugg`) must not raise. P6-P10 pin one twin
    per remaining raise family (gaps 3, 4, 5, 7, 8); P11 runs
    the live-file boundary scan (council 102, condition 4).
    Returns (ok, detail). Called by run_self_test as S4 and by
    --prove-walker-raise (pre-seal check 16)."""
    key = table[0][0]
    head = ("def case_n98():\n    out2 = run_driver()\n"
            "    sugg = suggested_lines(out2)\n")
    raise_src = head + "    assert f\"{prefix}restore\" in sugg\n"
    count_src = ("def case_n98():\n    out2 = run_driver()\n"
                 "    assert count_sugg(out2, VAR) == 1\n")
    scope_src = ("def case_n98():\n    rc, out = run_driver()\n"
                 "    assert rc == 1\n    assert \"x\" not in out\n")
    model_src = head + "    assert \"restore\" in sugg\n"
    dotcount_src = head + "    assert sugg.count(VAR) == 1\n"
    len_eq_src = head + "    assert len(sugg) == 0\n"
    pairs_src = ("def case_n98():\n    out2 = run_driver()\n"
                 "    assert \"x\" in suggested_pairs(out2)\n")
    gt_src = head + "    assert len(sugg) > 0\n"
    bare_src = head + "    assert sugg\n"
    results = []

    def _raises(src, label, gap):
        try:
            mx_cases = _test_case_assertions(src, {})
        except ValueError as e:
            msg = str(e)
            good = ("case_n98" in msg and "unmodelled" in msg
                    and f"gap {gap}" in msg
                    and "test-seal-doctor.py" in msg)
            return good, f"{label} raised ValueError: {e}"
        return False, (f"{label} did NOT raise "
                       f"(derived {mx_cases.get(98, {})})")

    good, detail = _raises(raise_src, "P1 unmodelled `in`", 1)
    results.append(("P1 unmodelled `in` raises naming case+line",
                    good, detail))
    good, detail = _raises(count_src, "P2 unmodelled count_sugg", 2)
    results.append(("P2 unmodelled count_sugg raises", good, detail))
    try:
        cases = _test_case_assertions(scope_src, {})
        good = cases.get(98, {}) == {"out": set(), "sugg": []}
        detail = f"scope twin derived {cases.get(98, {})}"
    except ValueError as e:
        good, detail = False, f"scope twin raised: {e}"
    results.append(("P3 out-of-scope + negative twin does not raise",
                    good, detail))
    try:
        cases = _test_case_assertions(model_src, {})
        sugg = cases.get(98, {}).get("sugg", [])
        good = len(sugg) == 1 and sugg[0][0] == "restore"
        detail = f"modelled twin derived sugg={sugg}"
    except ValueError as e:
        good, detail = False, f"modelled twin raised: {e}"
    results.append(("P4 modelled twin does not raise and records",
                    good, detail))
    try:
        expected_failing_set(raise_src, driver_src, key, "delete")
        good, detail = False, ("derivation on the raise twin did "
                                "NOT raise")
    except ValueError as e:
        good = "case_n98" in str(e)
        detail = f"derivation raised ValueError: {e}"
    results.append(("P5 derivation-level raise on the same twin",
                    good, detail))
    # Council 102, idea C: pin one twin per remaining raise
    # family (gaps 3, 4, 5, 7, 8).
    good, detail = _raises(dotcount_src, "P6 .count VAR", 3)
    results.append(("P6 unmodelled .count raises", good, detail))
    good, detail = _raises(len_eq_src, "P7 len(sugg)==0", 4)
    results.append(("P7 len(sugg)==0 raises", good, detail))
    good, detail = _raises(pairs_src, "P8 suggested_pairs", 5)
    results.append(("P8 suggested_pairs raises", good, detail))
    good, detail = _raises(gt_src, "P9 len(sugg)>0", 7)
    results.append(("P9 widened Compare raises", good, detail))
    good, detail = _raises(bare_src, "P10 bare assert sugg", 8)
    results.append(("P10 bare assert raises", good, detail))
    # Council 102, condition 4: the live-file boundary scan -
    # zero unexamined conjuncts on the current file.
    test_src = TEST.read_text()
    consts = _test_module_constants(test_src)
    bad = scan_walker_coverage(test_src, consts)
    good = not bad
    detail = (f"boundary scan: {len(bad)} unexamined "
              f"({bad[:3] if bad else 'clean'})")
    results.append(("P11 live-file boundary scan is clean",
                    good, detail))
    lines = []
    all_ok = True
    for name, good, detail in results:
        lines.append(f"{'WALKER-RAISE PASS' if good else 'WALKER-RAISE FAIL'}: "
                     f"{name} ({detail})")
        all_ok = all_ok and good
    return all_ok, "\n".join(lines)


def _prove_set_pin_bites(set_name):
    """Council 104, idea B: the generic set-pin bite proof - a
    temp copy of this module with the named set emptied must
    fail --list loudly naming the set's members and the set
    name. The emptying is an AST splice on the module-level
    assignment (lineno..end_lineno), not a text search - a
    reformat to multiple lines or an added element cannot
    dodge it. The copy resolves ROOT from its own path, so
    its ROOT line is pointed at the real repo; the copy is
    deleted after. Returns (ok, detail)."""
    import tempfile
    src = Path(__file__).read_text()
    tree = ast.parse(src)
    target = None
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == set_name):
            target = node
            break
    if target is None:
        return False, f"{set_name} assignment not found in module source"
    lines = src.splitlines(keepends=True)
    emptied = ("".join(lines[:target.lineno - 1])
               + f"{set_name} = frozenset()\n"
               + "".join(lines[target.end_lineno:]))
    # The ROOT line is before the set assignment, so the splice
    # above cannot move it; replace ONLY its first occurrence
    # (the module-level assignment - the literal also appears
    # inside this function's own replace call below).
    emptied = emptied.replace(
        'ROOT = Path(__file__).resolve().parent.parent',
        f'ROOT = Path({str(ROOT)!r})', 1)
    with tempfile.TemporaryDirectory() as td:
        copy_path = Path(td) / "seal-deletion-matrix.py"
        copy_path.write_text(emptied)
        p = subprocess.run([sys.executable, str(copy_path), "--list"],
                           capture_output=True, text=True, timeout=300)
        good = (p.returncode == 1 and "10b" in p.stdout
                and set_name in p.stdout)
        detail = (f"emptied copy rc={p.returncode} "
                  f"names 10b={'10b' in p.stdout} "
                  f"names {set_name}={set_name in p.stdout}")
        if not good:
            detail += (f" stdout={p.stdout.strip()[:200]!r} "
                       f"stderr={p.stderr.strip()[:200]!r}")
        return good, detail


def _prove_nokey_audit_bites():
    """Section 55: re-prove the NO_KEY_CASES audit's bite inside
    the gate - a temp copy of this module with the set emptied
    must fail --list loudly naming 10b and NO_KEY_CASES. The
    proof is the generic AST helper above (council 104, idea B
    - the helper IS the fix for the brittle text pin).
    Returns (ok, detail)."""
    return _prove_set_pin_bites("NO_KEY_CASES")


def _prove_nokey_link_bites(test_src, driver_src):
    """Council 104, condition 5(b): the N10b case->key link is
    live - expected_failing_set for "matches no trigger path"
    contains '10b' on the live tree and drops it when the
    case's sugg assertion is disabled in an in-memory copy
    (the needle replaced by a string no fix serves). A link
    the derivation alone sees, which a one-word edit can kill
    silently, must be re-proven on every gate run.
    Returns (ok, detail)."""
    key = "matches no trigger path"
    live = expected_failing_set(test_src, driver_src, key, "delete")
    patched = test_src.replace('"on.push.paths entry"',
                               '"zzz-no-such-entry"')
    if patched == test_src:
        return False, "N10b sugg needle not found in test source"
    dropped = expected_failing_set(patched, driver_src, key, "delete")
    good = "10b" in live and "10b" not in dropped
    detail = f"live={live} patched={dropped}"
    return good, detail


def run_self_test(tsd, table, mapping):
    """Section 51: re-prove the strict verdict's bite inside the
    gate. Three probes on the first key (delete mode) must each
    behave as expected, or the self-test fails. Section 53 adds
    S4: the walker-raise proof (synthetic twins, no cells).
    Council 102 adds S5: the live-file coverage audit. Section
    55 adds S6: the NO_KEY_CASES audit bites (temp copy).
    Council 104 adds S7: the N10b case->key link bites
    (in-memory). Section 59 adds S8: the parallel path matches
    the sequential verdicts (four cells, two modes).
    Section 60 adds S9: the --jobs auto-clamp table (pure,
    no cells). Section 73 adds S10-S13: the affected map
    covers every key (S10), the selection core on synthetic
    diffs (S11), the shadow state machine (S12) and the
    last-failure ordering (S13) - all pure, no cells.
    Returns (ok, detail)."""
    key = table[0][0]
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    # Council 102, condition 3: a derivation raise is a
    # designed failure, not a crash - fail the self-test
    # cleanly with the case and line, no traceback.
    try:
        expected = expected_failing_set(test_src, driver_src, key, "delete")
    except ValueError as e:
        return False, (f"SELF-TEST FAIL: derivation aborted: {e}")
    results = []
    # S1: a clean strict cell passes.
    ok, detail = run_cell(tsd, key, expected, "delete")
    results.append(("S1 clean strict cell passes",
                    ok, detail))
    # S2: an injected extra failure (case_n3 stubbed to fail)
    # must fail the cell naming the extra.
    ok, detail = run_cell(
        tsd, key, expected, "delete",
        tamper=lambda t: _stub_case(
            t, "case_n3", "N3 trigger_paths drift", False))
    good = (not ok) and "extra=[3]" in detail
    results.append(("S2 injected extra failure fails the cell",
                    good, detail))
    # S3: the control case stubbed to pass must fail the cell
    # naming the missing control case. (N68 also stops failing
    # here - correct, not a defect: the matrix already deleted
    # the key from the driver, so N68's two sets stay equal.
    # N68 guards a control dropped WITHOUT its key; the stub
    # drops both together.)
    control_fn = f"case_n{mapping[key][0]}"
    ok, detail = run_cell(
        tsd, key, expected, "delete",
        tamper=lambda t: _stub_case(
            t, control_fn, f"N{mapping[key][0]} stubbed pass", True))
    m = re.search(r"missing=\[([^\]]*)\]", detail)
    # Section 55: missing entries are tokens - ints for plain
    # numbers, "10b" strings for letter-suffixed cases (the
    # detail prints strings quoted).
    missing_list = [int(x) if x.isdigit() else x
                    for x in (e.strip().strip("'\"")
                              for e in m.group(1).split(","))
                    if x] if m else []
    good = (not ok) and mapping[key][0] in missing_list
    results.append(("S3 stubbed control case fails the cell",
                    good, detail))
    # S4: section 53 - the walker raises on an unmodelled
    # sugg/out assertion (synthetic twins, no cells).
    ok, detail = run_walker_raise_proof(tsd, table, driver_src)
    results.append(("S4 walker raises on unmodelled assertion",
                    ok, detail))
    # S5: council 102, idea A - the permanent walker-coverage
    # audit: no output-touching assertion form in the live file
    # is neither recorded nor raise-covered (pure AST, no cells).
    consts = _test_module_constants(test_src)
    bad = scan_walker_coverage(test_src, consts)
    good = not bad
    detail = (f"coverage scan: {len(bad)} unexamined "
              f"({bad[:3] if bad else 'clean'})")
    results.append(("S5 live-file coverage audit is clean",
                    good, detail))
    # S6: section 55 - the NO_KEY_CASES audit bites: a copy of
    # this module with the set emptied must fail --list loudly
    # naming 10b (subprocess on a temp copy, no cells).
    ok, detail = _prove_nokey_audit_bites()
    results.append(("S6 empty NO_KEY_CASES fails --list naming 10b",
                    ok, detail))
    # S7: council 104, condition 5(b) - the case->key link is
    # live and detectable: expected_failing_set for the N10b
    # key contains '10b' on the live tree and drops it when
    # the case's sugg assertion is disabled in an in-memory
    # copy (the P-F pattern from the council - a link that
    # can die silently must be re-proven here, in-memory,
    # no cells).
    ok, detail = _prove_nokey_link_bites(test_src, driver_src)
    results.append(("S7 N10b case-key link bites",
                    ok, detail))
    # S8: section 59 - the parallel path proves the same
    # verdicts as the sequential path (two cells, both modes,
    # on the first key; ~70s).
    ok, detail = _prove_parallel_equivalence(
        tsd, test_src, driver_src, key)
    results.append(("S8 parallel path matches sequential verdicts",
                    ok, detail))
    # S9: section 60 - the --jobs auto-clamp arithmetic
    # (table-driven, pure, no cells).
    ok, detail = _prove_jobs_clamp()
    results.append(("S9 jobs auto-clamp table",
                    ok, detail))
    # S10: section 73 - the affected map covers every key.
    ok, detail = _prove_affected_map_covers(
        tsd, table, mapping, test_src, driver_src)
    results.append(("S10 affected map covers every key",
                    ok, detail))
    # S11: section 73 - the selection core on synthetic
    # diffs (entry range, global file, residual range,
    # empty diff).
    ok, detail = _prove_affected_selection(
        tsd, table, mapping, test_src, driver_src)
    results.append(("S11 affected selection on synthetic diffs",
                    ok, detail))
    # S12: section 73 - the shadow state machine on
    # synthetic records (match, mismatch, void, gate).
    ok, detail = _prove_affected_shadow()
    results.append(("S12 affected shadow state machine",
                    ok, detail))
    # S13: section 73 - ordering by last-failure date from
    # synthetic history records.
    ok, detail = _prove_affected_ordering()
    results.append(("S13 affected last-failure ordering",
                    ok, detail))
    lines = []
    all_ok = True
    for name, good, detail in results:
        lines.append(f"{'SELF-TEST PASS' if good else 'SELF-TEST FAIL'}: "
                     f"{name} ({detail})")
        all_ok = all_ok and good
    return all_ok, "\n".join(lines)


def read_rotation():
    """Next rotation index (0-7); a missing/unreadable state file
    is rotation 0 with a note. An integer outside 0-7 fails
    loudly (council 97, blocking condition 4) - the old silent
    mod-8 wrap would re-test one rotation forever."""
    try:
        raw = STATE_FILE.read_text().strip()
    except Exception:  # noqa: BLE001 - first run
        print("note: rotation state missing or unreadable - "
              "starting at rotation 0")
        return 0
    try:
        value = int(raw)
    except ValueError:
        print("note: rotation state is not an integer - "
              "starting at rotation 0")
        return 0
    if not 0 <= value < ROTATIONS:
        raise RotationError(
            f"rotation state {value} is outside 0-7 - fix or "
            f"remove {STATE_FILE}, refusing to wrap silently")
    return value


def write_rotation(next_index):
    STATE_FILE.write_text(str(next_index % ROTATIONS) + "\n")


def sample_keys(keys, rotation):
    """3 keys per rotation; rotation 7 takes the last 2 (23 keys)."""
    start = SAMPLE * rotation
    if rotation == ROTATIONS - 1:
        return keys[start:]
    return keys[start:start + SAMPLE]


def covered_rotations(selected, keys):
    """Rotations whose whole sample is inside the selected keys -
    the coverage a run earns, whatever mode ran it. Coverage is
    about keys, not about the mode: an explicit --keys run and a
    --full run count exactly like the --auto runs that sampled
    the same keys (council 114 question 2, proposal adopted in
    the build - the council rules)."""
    chosen = set(selected)
    return [r for r in range(ROTATIONS)
            if set(sample_keys(keys, r)) <= chosen]


def append_history(mode, rotation, keys_selected, all_keys, passed,
                   total, rc, corrupt=False, history_path=None,
                   rotations_override=None, cells=None):
    """Append one JSON line for a cell run - including a failed
    run (rc=1 is itself historical information: a rotation that
    keeps failing must show in the record, not vanish from it).
    Append-only, like the fuzz ledgers. A write failure prints
    a WARNING and never changes the run's rc - the gap it
    leaves surfaces loudly in --check-history instead of
    failing this run for a logging fault. Section 73:
    rotations_override replaces the derived rotations (an
    --affected run passes [] - it earns no rotation, like a
    --keys probe); cells records the run's per-cell verdicts
    (an --affected run passes them, so the shadow pair can
    compare verdicts instead of run totals)."""
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": mode,
        "rotation": rotation,
        "keys": list(keys_selected),
        "rotations": (rotations_override
                      if rotations_override is not None
                      else covered_rotations(keys_selected, all_keys)),
        "passed": passed,
        "total": total,
        "rc": rc,
        "corrupt": bool(corrupt),
        # Section 64 prerequisite (council 114): the matrix
        # identity rides on every line, so the local record
        # is self-describing - a line from an older matrix
        # is recognisable as stale, not silently current.
        "matrix_version": MATRIX_VERSION,
        "matrix_hash": matrix_fingerprint(all_keys),
    }
    if cells is not None:
        rec["cells"] = dict(cells)
    try:
        with open(history_path or HISTORY_FILE, "a",
                  encoding="ascii") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception as e:  # noqa: BLE001 - logging must not fail a run
        print(f"WARNING: rotation history append failed: {e}",
              file=sys.stderr)


def read_history_records(history_path=None):
    """All history lines as dicts. A malformed line fails loudly
    naming its line number - a corrupt history must never pass
    silently as an empty one."""
    path = Path(history_path or HISTORY_FILE)
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except FileNotFoundError:
        return []
    except Exception as e:  # noqa: BLE001 - unreadable is a loud failure
        raise ValueError(f"history file {path} unreadable: {e}")
    records = []
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            raise ValueError(
                f"history file {path} line {n} is not valid JSON: "
                f"{line[:80]!r} - fix or remove the line, refusing "
                f"to judge coverage from a corrupt record")
        if not isinstance(rec, dict) or "rotations" not in rec \
                or "rc" not in rec:
            raise ValueError(
                f"history file {path} line {n} lacks the "
                f"'rotations'/'rc' fields - refusing to judge "
                f"coverage from a malformed record")
        records.append(rec)
    return records


def check_history(history_path=None):
    """The check-29 verdict on the rotation history.
    Council 114, condition B1: the window is the last 8
    successful rotation-carrying entries (rotations
    non-empty) - a --full entry older than that no longer
    masks a gap. Council 114, condition B2: the threshold
    of 8 counts only rotation-carrying successful entries;
    a --keys entry (rotations=[]) counts neither in
    coverage nor in the threshold, so one pre-seal run
    (one --auto + two --keys) advances the count by one,
    not three. Short history (fewer than 8
    rotation-carrying successful entries, with coverage
    still incomplete): a note, no failure - the first
    cycle on a clean tree must not break the gate
    (council 114 question 3, as recalibrated: 8 carrying,
    not 8 entries).
    Declared lock scope (council 114, Q2 justification,
    written here and in the dev log): coverage is about
    keys, not about the mode - an explicit --keys run and
    a --full run count exactly like the --auto runs that
    sampled the same keys - so this check certifies only
    that all eight rotation samples ran recently, NOT
    that the rotation state machine advanced correctly.
    Returns (ok, detail)."""
    try:
        records = read_history_records(history_path)
    except ValueError as e:
        return False, f"FAIL: {e}"
    carrying = [r for r in records
                if r.get("rc") == 0 and (r.get("rotations") or [])]
    window = carrying[-ROTATIONS:]
    covered = sorted({r for rec in window
                      for r in (rec.get("rotations") or [])})
    if covered == list(range(ROTATIONS)):
        basis = ("covered by a full run"
                 if any(r.get("mode") == "full" and r.get("rc") == 0
                        for r in window)
                 else f"covered by {len(window)} successful "
                      f"rotation-carrying entries")
        return True, (f"rotation coverage complete ({basis}; "
                      f"rotations 0-7 all present)")
    if len(carrying) < ROTATIONS:
        return True, (f"rotation cycle incomplete "
                      f"({len(carrying)}/{ROTATIONS} successful "
                      f"rotation-carrying entries; "
                      f"covered rotations: {covered}) - no "
                      f"failure yet")
    missing = [r for r in range(ROTATIONS) if r not in covered]
    return False, (f"FAIL: rotation coverage gap - rotations "
                   f"missing: {missing} ({len(carrying)} "
                   f"successful rotation-carrying entries, "
                   f"covered: {covered}) - a rotation was "
                   f"skipped or its state was reset; re-run "
                   f"the missing rotation(s) explicitly")


def matrix_fingerprint(keys):
    """The matrix identity (section 64 prerequisite, council
    114; council 115 blocking 1): sha256 over the ordered key
    list AND the rotation sampling - each rotation's sample,
    in order. A key added, removed or renamed changes the
    hash, and so does a change to ROTATIONS, to SAMPLE, or to
    the sampling rule itself - so a summary written for a
    differently-shaped matrix is recognised as stale instead
    of accepted blindly, with no manual bump. MATRIX_VERSION
    remains the backstop for what the hash cannot see (the
    entry schema, what "passed" means)."""
    h = hashlib.sha256()
    h.update(("\n".join(keys) + "\n").encode("ascii"))
    for r in range(ROTATIONS):
        h.update(f"{r}:{','.join(sample_keys(keys, r))}\n"
                 .encode("ascii"))
    return h.hexdigest()


def cell_list_fingerprint(keys):
    """The cell-list identity (section 70, council 121 idea
    2): first 12 hex chars (48 bits, as the idea states - the
    same [:12] shortening every hash display in this unit
    uses) of sha256 over the SORTED full key list, one key
    per line. Deliberately DIFFERENT from `matrix_fingerprint`
    (section 64): section 64 hashes the ordered list AND
    each rotation's sample - the matrix identity (cells +
    sampling). Section 70 hashes the sorted `all_keys` only -
    the identity of the cell SET, no order, no samples.
    Reordering the list alone changes section 64 and not
    section 70; changing a sample alone changes section 64
    and not section 70; adding/removing/renaming a cell
    changes both. The two fingerprints are different on
    purpose, not a duplication. One fingerprint per
    universe: `--keys` prints a rotation with selected keys
    that may be a superset of the sample, so a fingerprint
    over the exercised keys would fail falsely on a
    legitimate `--keys` stamp - the fingerprint names a drift
    of the universe, exactly what the council called "key
    list drift". A subfield carries its own copy ("keys_fp")
    so delete and corrupt stamps of one entry may name
    different universes when the universe changed between
    their runs - that drift is named, never hidden behind
    one entry-wide fingerprint."""
    return hashlib.sha256(
        ("\n".join(sorted(keys)) + "\n").encode("ascii")
    ).hexdigest()[:12]


# ----------------------------------------------------------------
# Section 73 (cycle 305, council 133 idea 1): --affected -
# run only the cells the current uncommitted change can
# touch. See the module docstring for the rules and the
# honest limit: the map covers derivation dependencies;
# the shadow comparison catches suite-wide coupling the
# map cannot see.
# ----------------------------------------------------------------
SHADOW_FILE = ROOT / "scripts" / ".seal-matrix-affected-shadow.json"
SHADOW_PAIRS_NEEDED = 2
SHADOW_SURPRISE_EVERY = 5
# Files whose change moves every cell (the runner itself,
# the seal definition the driver reads, the workflows the
# driver reads). The driver and the test file are NOT in
# this set: their lines are attributed per key, and only a
# change outside every key's span falls back to all keys.
AFFECTED_GLOBAL_FILES = frozenset({
    "scripts/seal-deletion-matrix.py",
    "scripts/seal-definition.json",
})
AFFECTED_DRIVER = "scripts/check-seal-definition.py"
AFFECTED_TEST = "scripts/test-seal-doctor.py"
AFFECTED_WORKFLOW_DIR = ".github/workflows"


def _case_fn_spans(test_src):
    """token -> (first, last) 1-based line span of every
    case_nNN function in the test file (AST). A case with no
    end line fails loudly - a span that cannot be read must
    never silently cover nothing."""
    tree = ast.parse(test_src)
    spans = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and is_case_fn(node):
            if node.end_lineno is None:
                raise ValueError(
                    f"case {node.name} has no end line - refusing "
                    "to build the affected map")
            spans[_case_token(node.name)] = (node.lineno,
                                             node.end_lineno)
    return spans


def _twin_classes(table):
    """key -> set of keys sharing its identical fix text
    (section 51 R2 twin classes: keys with one fix text
    serve a literal as one unit, so a change to one twin's
    entry can move the other's expected set)."""
    by_fix = {}
    for key, fix in table:
        by_fix.setdefault(fix, set()).add(key)
    twins = {}
    for key, fix in table:
        twins[key] = set(by_fix[fix])
    return twins


def dependency_map(tsd, test_src, driver_src, table, mapping, keys):
    """Per-key dependency spans + the global-file set.
    Returns (per_key, global_files) where per_key maps each
    key to {"driver": [(s, e)], "test": [(s, e)]} with
    1-based inclusive spans, and global_files is the set of
    relative paths whose change selects every key. Raises
    ValueError when a derivation aborts (a designed failure,
    like the one in main)."""
    driver_lines = driver_src.splitlines(keepends=True)
    case_spans = _case_fn_spans(test_src)
    twins = _twin_classes(table)
    per_key = {}
    for key in keys:
        driver_spans = []
        for twin in sorted(twins[key]):
            start, end = tsd.table_entry_span(driver_lines, twin)
            driver_spans.append((start + 1, end + 1))
        cases = set(mapping.get(key, []))
        for mode in ("delete", "corrupt"):
            cases |= set(expected_failing_set(
                test_src, driver_src, key, mode))
        test_spans = []
        for token in sorted(cases, key=_token_key):
            span = case_spans.get(token)
            if span is None:
                raise ValueError(
                    f"affected map: case {token!r} serving key "
                    f"{key!r} has no function span")
            test_spans.append(span)
        per_key[key] = {"driver": sorted(driver_spans),
                        "test": sorted(test_spans)}
    workflows = sorted(
        str(p.relative_to(ROOT))
        for p in (ROOT / AFFECTED_WORKFLOW_DIR).glob("*.yml"))
    global_files = set(AFFECTED_GLOBAL_FILES) | set(workflows)
    return per_key, global_files


def _ranges_overlap(a, b):
    """True when 1-based inclusive ranges a and b share a line."""
    return a[0] <= b[1] and b[0] <= a[1]


def _diff_line_ranges():
    """Changed line ranges vs HEAD, per relative path.
    Returns (changed, global_reason, error): changed maps
    relpath -> [(first, last)] 1-based inclusive new-side
    ranges; global_reason names why the whole key set is
    selected (None when the ranges attribute cleanly);
    error names a failure to read the diff at all (then the
    caller refuses --affected). Tracked changes come from
    `git diff HEAD -U0` (staged + unstaged); untracked
    files in the universe count as wholly changed. A
    pure-deletion hunk cannot be attributed to new-side
    lines, so any of them - or a deleted universe file -
    selects everything rather than guessing."""
    changed = {}
    global_reason = None
    try:
        diff = subprocess.run(
            ["git", "diff", "HEAD", "-U0", "--",
             AFFECTED_DRIVER, AFFECTED_TEST,
             "scripts/seal-deletion-matrix.py",
             "scripts/seal-definition.json",
             AFFECTED_WORKFLOW_DIR],
            cwd=str(ROOT), capture_output=True, text=True,
            timeout=30)
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(ROOT),
            capture_output=True, text=True, timeout=30)
    except Exception as e:  # noqa: BLE001 - git failure refuses
        return {}, None, f"git diff failed: {e}"
    if diff.returncode != 0 or status.returncode != 0:
        return {}, None, ("git diff/status failed - not a git "
                          "worktree or git unavailable")
    current = None
    for line in diff.stdout.splitlines():
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            path = line[4:].strip()
            if path == "/dev/null":
                # A deleted file in the universe: its lines
                # are gone, attribution is impossible.
                global_reason = "deleted file in the matrix universe"
                current = None
            else:
                current = path[2:] if path.startswith("b/") else path
        elif line.startswith("@@ ") and current is not None:
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@",
                         line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) else 1
            if count == 0:
                global_reason = ("pure-deletion hunk in "
                                 f"{current} - cannot attribute")
            else:
                changed.setdefault(current, []).append(
                    (start, start + count - 1))
    # Untracked files: wholly changed (their whole content is
    # new lines). Only universe files matter; a new script the
    # suite never imports selects nothing.
    for line in status.stdout.splitlines():
        if not line.startswith("?? "):
            continue
        path = line[3:].strip().strip('"')
        if path in AFFECTED_GLOBAL_FILES \
                or path.startswith(AFFECTED_WORKFLOW_DIR + "/") \
                or path in (AFFECTED_DRIVER, AFFECTED_TEST):
            global_reason = f"untracked universe file {path}"
    return changed, global_reason, None


def last_failure_dates(history_path=None):
    """key -> ts of the most recent failed run (rc=1) that
    selected it, from the section 63 history. Run-level
    granularity is all the log holds: a failed run names
    its selected keys, not which key failed, so the date is
    honestly 'last failed run containing the key', never
    'the key failed then'. Keys never in a failed run are
    absent. An unreadable history yields {} here - the
    ordering degrades to key order, and the loud failure
    stays with --check-history, which owns the verdict."""
    dates = {}
    try:
        records = read_history_records(history_path)
    except ValueError:
        return {}
    for rec in reversed(records):
        if rec.get("rc") != 1:
            continue
        ts = rec.get("ts")
        if not ts:
            continue
        for key in rec.get("keys") or []:
            if key not in dates:
                dates[key] = ts
    return dates


def order_affected(selected, history_path=None):
    """Most recently failed first (by the run-level date
    above), never-failed last in key order."""
    dates = last_failure_dates(history_path)
    dated = sorted((k for k in selected if k in dates),
                   key=lambda k: dates[k], reverse=True)
    undated = sorted(k for k in selected if k not in dates)
    return dated + undated


def select_affected(per_key, global_files, changed, keys,
                    history_path=None):
    """Pure selection core: (selected, rationale, is_global).
    A changed global file, or a changed driver/test range
    overlapping no key's span (shared code), selects every
    key; otherwise a key is selected iff a changed range
    overlaps one of its spans."""
    if not changed:
        return [], ["no changed lines vs HEAD"], False
    for path in sorted(changed):
        if path in global_files:
            return (order_affected(list(keys), history_path),
                    [f"global file changed: {path}"], True)
    for path, ranges in sorted(changed.items()):
        kind = None
        if path == AFFECTED_DRIVER:
            kind = "driver"
        elif path == AFFECTED_TEST:
            kind = "test"
        else:
            continue
        all_spans = [s for key in keys for s in per_key[key][kind]]
        for rng in ranges:
            if not any(_ranges_overlap(rng, s) for s in all_spans):
                return (order_affected(list(keys), history_path),
                        [f"global: {path}:{rng[0]}-{rng[1]} overlaps "
                         "no key span (shared code)"], True)
    selected = set()
    rationale = []
    for key in keys:
        spans = per_key[key]
        for path, ranges in sorted(changed.items()):
            kind = None
            if path == AFFECTED_DRIVER:
                kind = "driver"
            elif path == AFFECTED_TEST:
                kind = "test"
            else:
                continue
            for rng in ranges:
                if any(_ranges_overlap(rng, s)
                       for s in spans[kind]):
                    selected.add(key)
                    rationale.append(
                        f"{key!r} via {path}:{rng[0]}-{rng[1]}")
                    break
    return order_affected(sorted(selected), history_path), \
        rationale, False


def affected_selection(tsd, table, mapping, keys, test_src,
                       driver_src, history_path=None):
    """(selected, rationale, error): the keys the current
    uncommitted change can touch, ordered by last-failure
    date, with one rationale line per deciding input.
    error is None on success; on error selected is []."""
    try:
        per_key, global_files = dependency_map(
            tsd, test_src, driver_src, table, mapping, keys)
    except ValueError as e:
        return [], [], f"affected map aborted: {e}"
    changed, global_reason, error = _diff_line_ranges()
    if error is not None:
        return [], [], error
    if global_reason is not None:
        return (order_affected(list(keys), history_path),
                [f"global: {global_reason}"], None)
    selected, rationale, _is_global = select_affected(
        per_key, global_files, changed, keys, history_path)
    return selected, rationale, None


def _shadow_defaults():
    return {
        "version": 1,
        "pairs_needed": SHADOW_PAIRS_NEEDED,
        "pairs_completed": 0,
        "selective_since_full": 0,
        "disabled": False,
        "disabled_reason": None,
        "pending": None,
        "pairs": [],
    }


def load_shadow_state(shadow_path=None):
    """(state, error): the affected-mode shadow state. A
    missing file is fresh defaults; a corrupt file fails
    loudly (error) - a shadow record must never silently
    reset, or a mismatch could be forgotten."""
    path = Path(shadow_path or SHADOW_FILE)
    try:
        raw = path.read_text(encoding="ascii")
    except FileNotFoundError:
        return _shadow_defaults(), None
    except Exception as e:  # noqa: BLE001 - unreadable is loud
        return None, f"shadow state {path} unreadable: {e}"
    try:
        state = json.loads(raw)
    except ValueError:
        return None, (f"shadow state {path} is not valid JSON - "
                      "fix or remove it by hand, refusing to "
                      "judge the shadow from a corrupt record")
    if not isinstance(state, dict) \
            or state.get("version") != 1 \
            or not isinstance(state.get("pairs"), list):
        return None, (f"shadow state {path} has a wrong schema - "
                      "fix or remove it by hand")
    for field in ("pairs_completed", "selective_since_full"):
        if not isinstance(state.get(field), int):
            return None, (f"shadow state {path}: {field} is not "
                          "an integer")
    return state, None


def save_shadow_state(state, shadow_path=None):
    """Atomic write (temp + replace, like the coverage
    writer). Returns an error string, or None on success.
    A write failure never changes the run's rc - the gap
    surfaces at the next --affected run, which re-reads
    the state and finds the pending pair missing."""
    path = Path(shadow_path or SHADOW_FILE)
    try:
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2) + "\n",
                       encoding="ascii")
        os.replace(tmp, path)
    except Exception as e:  # noqa: BLE001 - logging must not fail
        return f"shadow state write failed: {e}"
    return None


def shadow_gate(state):
    """(ok, reason): whether --affected may run now. The
    surprise-full rule is enforced here, before any cell
    runs: five selective runs without a --full refuse the
    sixth."""
    if state.get("disabled"):
        return False, (f"affected mode DISABLED: "
                       f"{state.get('disabled_reason') or 'no reason recorded'}"
                       " - run --full until the cause is understood")
    if state.get("selective_since_full", 0) >= SHADOW_SURPRISE_EVERY:
        return False, (f"surprise --full is due: "
                       f"{state.get('selective_since_full')} selective "
                       "runs since the last --full - run --full first")
    return True, ""


def shadow_record_affected(state, record):
    """Record a selective run as the pending shadow pair. A
    previous pending pair with no --full since is marked
    superseded (it counts as no pair - the shadow compares
    selective vs full on the SAME tree, and the tree moved
    on)."""
    old = state.get("pending")
    if isinstance(old, dict):
        state["pairs"].append({
            "affected_ts": old.get("ts"),
            "full_ts": None,
            "outcome": "superseded",
            "mismatched_keys": [],
            "note": "a newer selective run replaced it before "
                    "any --full ran on its tree",
        })
    state["pending"] = record
    state["selective_since_full"] = \
        state.get("selective_since_full", 0) + 1
    return state


def shadow_close_full(state, full_cells, commit, keys_fp,
                      dirty_paths):
    """Close the pending shadow pair with a --full run's
    per-cell verdicts. full_cells maps (mode, key) -> bool.
    Returns (state, outcome, detail): outcome is 'none'
    (no pending pair), 'match', 'mismatch' or 'void'. Any
    --full that reaches cells resets the surprise-full
    counter, matched or not - the counter counts full runs,
    not matches."""
    state["selective_since_full"] = 0
    pending = state.get("pending")
    if not isinstance(pending, dict):
        return state, "none", "no pending selective run"
    state["pending"] = None
    if pending.get("commit") != commit \
            or pending.get("keys_fp") != keys_fp \
            or sorted(pending.get("dirty_paths") or []) \
            != sorted(dirty_paths or []):
        state["pairs"].append({
            "affected_ts": pending.get("ts"),
            "full_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime()),
            "outcome": "void",
            "mismatched_keys": [],
            "note": "tree changed since the selective run "
                    "(commit, cell universe or dirty set) - "
                    "the pair proves nothing",
        })
        return state, "void", ("pending selective run void: tree "
                               "changed since it ran")
    mode = pending.get("mode")
    cells = pending.get("cells") or {}
    selected = pending.get("selected") or []
    mismatched = [k for k in selected
                  if full_cells.get((mode, k)) != cells.get(k)]
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if not mismatched:
        state["pairs_completed"] = \
            state.get("pairs_completed", 0) + 1
        state["pairs"].append({
            "affected_ts": pending.get("ts"),
            "full_ts": now,
            "outcome": "match",
            "mismatched_keys": [],
            "note": "",
        })
        return state, "match", (
            f"shadow pair {state['pairs_completed']}/"
            f"{state.get('pairs_needed', SHADOW_PAIRS_NEEDED)} "
            "matched")
    state["disabled"] = True
    state["disabled_reason"] = (
        f"shadow mismatch on {mismatched} - selective verdicts "
        "disagree with --full on the same tree")
    state["pairs"].append({
        "affected_ts": pending.get("ts"),
        "full_ts": now,
        "outcome": "mismatch",
        "mismatched_keys": mismatched,
        "note": "",
    })
    return state, "mismatch", (
        f"shadow MISMATCH on {mismatched} - affected mode "
        "DISABLED until the cause is understood")


def _prove_affected_map_covers(tsd, table, mapping, test_src,
                                driver_src):
    """Self-test S10 (section 73): the affected map covers
    every key - each key has a driver span and at least one
    test span - and twin classes are mutual. Pure AST, no
    cells."""
    keys = [k for k, _ in table]
    try:
        per_key, global_files = dependency_map(
            tsd, test_src, driver_src, table, mapping, keys)
    except ValueError as e:
        return False, f"map aborted: {e}"
    uncovered = [k for k in keys
                 if not per_key[k]["driver"] or not per_key[k]["test"]]
    if uncovered:
        return False, f"keys without spans: {uncovered}"
    twins = _twin_classes(table)
    for key in keys:
        for twin in twins[key]:
            if key not in twins[twin]:
                return False, f"twin asymmetry: {key} <-> {twin}"
    return True, (f"{len(keys)} keys covered (driver + test spans); "
                  f"{len(global_files)} global files")


def _prove_affected_selection(tsd, table, mapping, test_src,
                              driver_src):
    """Self-test S11 (section 73): the selection core on
    synthetic diffs - a driver-entry range selects exactly
    its key plus its twins; a global-file change selects
    all keys; a test range overlapping no span selects all
    keys (the residual rule); an empty diff selects none.
    Pure, no cells, no git."""
    keys = [k for k, _ in table]
    try:
        per_key, global_files = dependency_map(
            tsd, test_src, driver_src, table, mapping, keys)
    except ValueError as e:
        return False, f"map aborted: {e}"
    first = keys[0]
    span = per_key[first]["driver"][0]
    selected, _r, is_global = select_affected(
        per_key, global_files,
        {AFFECTED_DRIVER: [span]}, keys)
    twins = _twin_classes(table)[first]
    if is_global or set(selected) != set(twins):
        return False, (f"driver-entry range selected {selected}, "
                       f"expected exactly {sorted(twins)}")
    selected, _r, is_global = select_affected(
        per_key, global_files,
        {"scripts/seal-definition.json": [(1, 5)]}, keys)
    if not is_global or set(selected) != set(keys):
        return False, ("global-file change did not select all keys: "
                       f"{len(selected)}/{len(keys)}")
    test_lines = test_src.splitlines()
    covered = set()
    for key in keys:
        for s, e in per_key[key]["test"]:
            covered.update(range(s, e + 1))
    bare = next((n for n in range(1, len(test_lines) + 1)
                 if n not in covered), None)
    if bare is None:
        return False, "no test line outside every key span"
    selected, _r, is_global = select_affected(
        per_key, global_files,
        {AFFECTED_TEST: [(bare, bare)]}, keys)
    if not is_global or set(selected) != set(keys):
        return False, (f"residual test range at line {bare} did not "
                       f"select all keys: {len(selected)}/{len(keys)}")
    selected, _r, is_global = select_affected(
        per_key, global_files, {}, keys)
    if selected or is_global:
        return False, f"empty diff selected {selected}"
    return True, (f"entry range -> {sorted(twins)} only; global and "
                  "residual ranges -> all keys; empty diff -> none")


def _prove_affected_shadow():
    """Self-test S12 (section 73): the shadow state machine
    on synthetic records - a matching pair increments the
    count, a mismatch disables with the keys named, a
    changed tree voids the pair, and five selective runs
    without a --full refuse the sixth. Pure, no files."""
    state = _shadow_defaults()
    ok, reason = shadow_gate(state)
    if not ok:
        return False, f"fresh state refused: {reason}"
    record = {"ts": "2026-12-09T16:00:00Z", "commit": "abc",
              "keys_fp": "0123456789ab", "dirty_paths": ["x"],
              "mode": "delete", "selected": ["k1"],
              "cells": {"k1": True}}
    state = shadow_record_affected(state, record)
    if state["selective_since_full"] != 1 \
            or not isinstance(state["pending"], dict):
        return False, "affected run was not recorded as pending"
    state, outcome, _d = shadow_close_full(
        state, {("delete", "k1"): True}, "abc", "0123456789ab",
        ["x"])
    if outcome != "match" or state["pairs_completed"] != 1:
        return False, f"matching pair gave {outcome}"
    if state["selective_since_full"] != 0:
        return False, "full run did not reset the counter"
    state = shadow_record_affected(state, record)
    state, outcome, _d = shadow_close_full(
        state, {("delete", "k1"): False}, "abc", "0123456789ab",
        ["x"])
    if outcome != "mismatch" or not state.get("disabled"):
        return False, f"mismatching pair gave {outcome}"
    ok, reason = shadow_gate(state)
    if ok:
        return False, "disabled state still allowed a run"
    if "k1" not in (state.get("disabled_reason") or ""):
        return False, "disabled reason does not name the key"
    state = _shadow_defaults()
    state = shadow_record_affected(state, record)
    state, outcome, _d = shadow_close_full(
        state, {("delete", "k1"): True}, "DIFFERENT",
        "0123456789ab", ["x"])
    if outcome != "void":
        return False, f"changed tree gave {outcome}, expected void"
    state = _shadow_defaults()
    state["selective_since_full"] = SHADOW_SURPRISE_EVERY
    ok, reason = shadow_gate(state)
    if ok or "--full" not in reason:
        return False, "fifth selective run without a full was allowed"
    return True, ("match increments, mismatch disables naming the "
                  "key, changed tree voids, surprise-full gate holds")


def _prove_affected_ordering():
    """Self-test S13 (section 73): ordering by last-failure
    date from synthetic history records - most recently
    failed first, never-failed last in key order. Writes
    one temp history file outside the repo (the OS cleans
    /tmp); the real history is never touched."""
    import tempfile
    path = os.path.join(tempfile.gettempdir(),
                        "seal-matrix-affected-order-test.jsonl")
    lines = [
        {"ts": "2026-12-09T10:00:00Z", "mode": "keys",
         "rotation": None, "keys": ["kb"], "rotations": [],
         "passed": 0, "total": 1, "rc": 1, "corrupt": False,
         "matrix_version": MATRIX_VERSION, "matrix_hash": "x"},
        {"ts": "2026-12-09T11:00:00Z", "mode": "keys",
         "rotation": None, "keys": ["ka"], "rotations": [],
         "passed": 0, "total": 1, "rc": 1, "corrupt": False,
         "matrix_version": MATRIX_VERSION, "matrix_hash": "x"},
        {"ts": "2026-12-09T12:00:00Z", "mode": "auto",
         "rotation": 0, "keys": ["ka", "kb"], "rotations": [0],
         "passed": 3, "total": 3, "rc": 0, "corrupt": False,
         "matrix_version": MATRIX_VERSION, "matrix_hash": "x"},
    ]
    try:
        with open(path, "w", encoding="ascii") as f:
            for rec in lines:
                f.write(json.dumps(rec) + "\n")
    except Exception as e:  # noqa: BLE001 - temp write is test-only
        return False, f"temp history write failed: {e}"
    ordered = order_affected(["ka", "kb", "kc"], path)
    if ordered != ["ka", "kb", "kc"]:
        return False, f"ordering gave {ordered}"
    return True, "most-recent failure first, never-failed last"


def _current_commit():
    """Best-effort HEAD of the worktree - the tree the run
    executed on. None when git is unavailable or this is not
    a worktree; a missing commit never fails a run, the
    summary stays useful without it."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT),
            capture_output=True, text=True, timeout=10)
    except Exception:  # noqa: BLE001 - best effort only
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


def _tree_status():
    """Best-effort dirtiness of the worktree at stamp time
    (section 71) plus the sorted list of dirty paths
    (council 123 adopted idea `dirty_paths`): returns
    (dirty, paths) - dirty True when `git status
    --porcelain` shows ANY change other than the coverage
    summary file itself (tracked modifications AND untracked
    files - the literal prep rule; the writer's own temp
    sibling `.seal-matrix-coverage.json.tmp` is the same
    logical file and is excluded too). The summary file is
    excluded because the writer rewrites it on every stamp -
    counting it would make every stamp dirty by
    construction. The rule is checked, not assumed:
    `__pycache__/` is gitignored, so ordinary runs leave no
    untracked noise behind (verified cycle 238). (None, [])
    when git is unavailable or this is not a worktree; a
    missing reading never fails a run - the subfield then
    carries dirty=None (unknown), never false."""
    try:
        out = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(ROOT),
            capture_output=True, text=True, timeout=10)
    except Exception:  # noqa: BLE001 - best effort only
        return None, []
    if out.returncode != 0:
        return None, []
    summary_rel = "scripts/.seal-matrix-coverage.json"
    tmp_rel = summary_rel + ".tmp"
    paths = []
    for line in out.stdout.splitlines():
        # Porcelain v1: XY + space + path (quoted when it
        # holds spaces; our paths never do).
        path = line[3:].strip().strip('"')
        # FP-G1 (council 123): the exclusion set is exactly
        # the files this writer writes - the summary itself
        # and its .tmp sibling; nothing else.
        if path in (summary_rel, tmp_rel):
            continue
        paths.append(path)
    paths.sort()
    return (len(paths) > 0), paths


def _tree_dirty():
    """The dirtiness sensor on its own (section 71): the
    boolean half of `_tree_status()` - True/False/None.
    Kept as the named sensor for the R16 control, which
    tests the real function in a scratch repo; the writer
    calls `_tree_status()` so one porcelain reading serves
    both the flag and the recorded paths."""
    return _tree_status()[0]


def update_coverage(mode, rotation, keys_selected, all_keys, passed,
                    total, rc, coverage_path=None, cell_mode=None):
    """Write the portable coverage summary (section 64).
    Section 68: per-mode subfields - a rotation entry carries
    one subfield per cell mode ("modes": {"delete": {...},
    "corrupt": {...}}), MERGED across runs: stamping delete
    then corrupt accumulates both subfields in the same entry
    instead of the corrupt stamp erasing the delete stamp
    (the last-writer-wins gap council 120 proved from first
    principles). The merge is MONOTONE per mode (council 121):
    a later shallower stamp never downgrades a deeper one -
    the entry keeps the strongest stamp per mode. Section 69:
    every subfield carries its own stamp ("ts" + "commit" -
    the run that stamped THAT subfield). Council 122
    condition C3 (deletion): the entry carries NO top-level
    "ts"/"commit" at all - a derived top-level stamp looks
    like an independent provenance claim and no in-repo
    consumer reads it (verified by the council's
    Contrarian); provenance lives ONLY in the subfields, and
    the readers prove it by ignoring any top-level stamps a
    hand-written summary may carry (S10d). At equal depth
    the NEWER stamp wins (its ts and commit replace the old
    one's); at unequal depth the deeper stamp keeps its
    ORIGINAL ts/commit (the re-stamp never re-dates a stamp
    it did not replace). cell_mode names the cell mode this run
    exercised ("delete"/"corrupt", or "both" for a --full run
    that exercised both in one invocation). The top-level
    passed/total of an entry is the SUM across its stamped
    subfields, never a single mode's numbers - a one-mode
    entry reads 3/3 on top and is still partial, named so by
    the readers. A --full success stamps both subfields at
    len(all_keys) each and the "full" entry the same way.
    Only successful runs (rc=0) write - a failed run claims
    no coverage. A run covering no rotation writes nothing,
    so a --keys probe never touches the file. A summary from
    a different matrix version/hash is reset, never merged:
    old coverage does not apply to a changed matrix. A
    corrupt committed summary is reset too, loudly (a WARNING
    names it - the reset is itself a record that the old
    file was unreadable). Atomic write (temp + os.replace).
    A write failure prints a WARNING and never changes the
    run's rc - the same policy as the history append: the gap
    it leaves surfaces loudly in --check-coverage instead of
    failing this run for a logging fault. Section 71: every
    subfield also carries "dirty" - one `git status
    --porcelain` reading per call (True when the tree held
    any change other than the summary file itself at stamp
    time, False when clean, None when git is unavailable).
    A kept deeper stamp keeps its ORIGINAL dirty value with
    its original ts/commit; the flag is recording only - no
    reader refuses a dirty stamp in this unit, and a
    pre-§71 subfield without the field reads as unknown,
    never as clean. Council 123 adopted idea `dirty_paths`:
    on a dirty tree each written subfield also records the
    sorted dirty paths (first 20) plus the total count, so
    the later policy decision can see what was dirty; a
    kept deeper stamp keeps its original paths with its
    original dirty/ts/commit. Section 70: every subfield
    written also carries "keys_fp" - the first 12 hex chars
    of sha256 over the sorted full key list (council 121
    idea 2) - so the readers can verify the entry names the
    current cell universe before applying the depth rule; a
    kept deeper stamp keeps its original fingerprint, and a
    v3 summary (no fingerprints) is reset by the version
    bump to 4, never merged (the writer rebuilds the summary
    fresh on first write). The summary-level `matrix_hash`
    is unchanged - it stays `matrix_fingerprint`."""
    if rc != 0:
        return
    covered = covered_rotations(keys_selected, all_keys)
    if not covered:
        return
    path = Path(coverage_path or COVERAGE_FILE)
    fingerprint = matrix_fingerprint(all_keys)
    # Section 70: the cell-list fingerprint of this run's
    # universe, stamped on every subfield this call writes -
    # one fingerprint per universe, per subfield (council
    # 121 idea 2). A kept deeper stamp keeps its ORIGINAL
    # fingerprint with its original ts/commit/dirty/paths
    # (the section 69 keep rule extends to it: a re-stamp
    # never re-fingerprints a stamp it did not replace); at
    # equal depth the newer stamp wins and carries the new
    # fingerprint.
    keys_fp = cell_list_fingerprint(all_keys)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    commit = _current_commit()
    # Section 71: one dirtiness reading per call - the same
    # value for both modes of this write (the tree does not
    # change mid-write). A kept deeper stamp keeps its
    # ORIGINAL dirty value with its original ts/commit (the
    # §69 rule: a re-stamp never re-dates - or re-flags - a
    # stamp it did not replace); at equal depth the newer
    # stamp wins and carries the new reading. Council 123
    # adopted idea `dirty_paths`: on a dirty tree each
    # subfield written also records the sorted dirty paths
    # (first 20) and the total count - so a later policy
    # council can see WHAT was dirty, not just that
    # something was; the kept-deeper rule extends to the
    # paths (a kept stamp keeps its original paths).
    dirty, dirty_paths = _tree_status()
    paths_field = {}
    if dirty is True:
        # The writer owns the stored invariant: sorted, first
        # 20 - sensor order is never assumed (R17 Part A
        # hands back an unsorted list on purpose).
        paths_field = {"dirty_paths": sorted(dirty_paths)[:20],
                       "dirty_paths_total": len(dirty_paths)}
    try:
        summary = json.loads(path.read_text(encoding="ascii"))
        if not isinstance(summary, dict) \
                or not isinstance(summary.get("rotations"), dict):
            raise ValueError("not an object with a rotations map")
    except FileNotFoundError:
        summary = None
    except Exception:  # noqa: BLE001 - a corrupt summary resets
        print(f"WARNING: coverage summary {path} unreadable - "
              f"resetting to the current matrix", file=sys.stderr)
        summary = None
    if summary is None \
            or summary.get("matrix_version") != MATRIX_VERSION \
            or summary.get("matrix_hash") != fingerprint:
        summary = {
            "matrix_version": MATRIX_VERSION,
            "matrix_hash": fingerprint,
            "updated_ts": now,
            "commit": commit,
            "full": None,
            "rotations": {},
        }
    summary["updated_ts"] = now
    summary["commit"] = commit
    for r in covered:
        old = summary["rotations"].get(str(r))
        modes = {}
        if isinstance(old, dict) and isinstance(old.get("modes"), dict):
            modes = dict(old["modes"])
        if cell_mode == "both":
            # A --full success ran both modes over all keys:
            # both subfields share this run's stamp.
            modes = {
                "delete": {"passed": len(all_keys),
                           "total": len(all_keys),
                           "ts": now, "commit": commit,
                           "dirty": dirty, "keys_fp": keys_fp,
                           **paths_field},
                "corrupt": {"passed": len(all_keys),
                            "total": len(all_keys),
                            "ts": now, "commit": commit,
                            "dirty": dirty, "keys_fp": keys_fp,
                            **paths_field},
            }
        elif cell_mode in ("delete", "corrupt"):
            # Monotone merge (council 121, FP condition 3)
            # with per-subfield stamps (section 69): a
            # shallower re-stamp never downgrades a deeper
            # subfield - the entry keeps the strongest stamp
            # per mode WITH ITS ORIGINAL ts/commit (a
            # re-stamp never re-dates a stamp it did not
            # replace). At EQUAL depth the newer stamp wins:
            # its ts/commit replace the old one's. A failed
            # run writes nothing (rc != 0 returns above), so
            # a kept subfield always comes from a passing run.
            new = {"passed": passed, "total": total,
                   "ts": now, "commit": commit, "dirty": dirty,
                   "keys_fp": keys_fp, **paths_field}
            old_sub = modes.get(cell_mode)
            if isinstance(old_sub, dict) \
                    and old_sub.get("total", 0) > total:
                pass  # keep the deeper stamp, stamp and all
            else:
                modes[cell_mode] = new
        # cell_mode None (should not happen - main always passes
        # one): keep whatever subfields the entry already had.
        top_passed = sum(m.get("passed", 0) for m in modes.values()
                         if isinstance(m, dict))
        top_total = sum(m.get("total", 0) for m in modes.values()
                        if isinstance(m, dict))
        # Council 122 condition C3: NO entry-level "ts"/"commit"
        # - provenance lives only in the subfields. (An earlier
        # draft derived them from the latest subfield; the
        # council deleted them: a derived stamp looks like an
        # independent claim, and no reader needs it.)
        summary["rotations"][str(r)] = {
            "mode": mode,
            "passed": top_passed,
            "total": top_total,
            "modes": modes,
        }
    if mode == "full" and passed == total:
        summary["full"] = {
            "passed": passed,
            "total": total,
            "modes": {
                "delete": {"passed": len(all_keys),
                           "total": len(all_keys),
                           "ts": now, "commit": commit,
                           "dirty": dirty, "keys_fp": keys_fp,
                           **paths_field},
                "corrupt": {"passed": len(all_keys),
                            "total": len(all_keys),
                            "ts": now, "commit": commit,
                            "dirty": dirty, "keys_fp": keys_fp,
                            **paths_field},
            },
        }
    try:
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(summary, indent=2) + "\n",
                       encoding="ascii")
        os.replace(tmp, path)
    except Exception as e:  # noqa: BLE001 - logging must not fail a run
        print(f"WARNING: coverage summary write failed: {e}",
              file=sys.stderr)


def read_coverage_summary(coverage_path=None):
    """The portable coverage summary as a dict, or None when
    absent. A malformed file fails loudly - a corrupt summary
    must never read as empty coverage."""
    path = Path(coverage_path or COVERAGE_FILE)
    try:
        text = path.read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    except Exception as e:  # noqa: BLE001 - unreadable is a loud failure
        raise ValueError(f"coverage summary {path} unreadable: {e}")
    try:
        summary = json.loads(text)
    except ValueError:
        raise ValueError(
            f"coverage summary {path} is not valid JSON - fix or "
            f"remove the file, refusing to judge coverage from "
            f"a corrupt record")
    if not isinstance(summary, dict) \
            or not isinstance(summary.get("rotations"), dict):
        raise ValueError(
            f"coverage summary {path} lacks the 'rotations' map - "
            f"refusing to judge coverage from a malformed record")
    return summary


def _dirty_note(summary):
    """Section 71: the strict reader's report on dirty stamps
    - how many of the rotation subfields were recorded on a
    dirty tree, and how many carry no dirty field at all
    (pre-§71 summaries). Council 123 condition C2: the
    `full` entry is reported as its OWN section - never
    folded into the rotation count (one measurement event,
    counted once, in its own place - a denominator of 18
    would count it twice). Report only: a dirty stamp still
    covers, and an unknown one is read as unknown, never as
    clean. Returns the note (with a leading '; ') or '' when
    the summary has no subfields to count and no full
    entry."""
    dirty = clean = unknown = 0
    rotations = summary.get("rotations") or {}
    for e in rotations.values():
        modes = e.get("modes") if isinstance(e, dict) else None
        if not isinstance(modes, dict):
            continue
        for sub in modes.values():
            if not isinstance(sub, dict):
                continue
            d = sub.get("dirty")
            if d is True:
                dirty += 1
            elif d is False:
                clean += 1
            else:
                unknown += 1
    total = dirty + clean + unknown
    full = summary.get("full")
    full_modes = full.get("modes") if isinstance(full, dict) \
        else None
    full_note = ""
    if isinstance(full_modes, dict):
        dirty_modes = sorted(
            m for m in ("delete", "corrupt")
            if isinstance(full_modes.get(m), dict)
            and full_modes[m].get("dirty") is True)
        known = [m for m in ("delete", "corrupt")
                 if isinstance(full_modes.get(m), dict)
                 and full_modes[m].get("dirty") in (True, False)]
        if dirty_modes:
            full_note = ("; full entry: dirty ("
                         + "+".join(dirty_modes) + ")")
        elif len(known) == 2:
            full_note = "; full entry: clean"
        else:
            full_note = "; full entry: unknown"
    if total == 0:
        return full_note
    return (f"; dirty stamps: {dirty}/{total} ({unknown} "
            f"unknown) - recorded only, no policy yet (§71)"
            f"{full_note}")


def check_coverage(keys, coverage_path=None, strict=False):
    """The check-30 verdict on the portable coverage summary.
    Absent summary: an explicit 0/8 note, not a failure -
    the first cycle on a clean tree must not break the gate
    (council 114 question 3, same principle as check 29's
    short history). A summary from a different matrix
    (version/hash mismatch): a mismatch note, 0/8 on this
    matrix - never accepted blindly (T5). A present,
    matching summary with a rotation missing: FAIL naming
    it (T3) - the file is a positive record of a gap.
    Complete: PASS naming the basis (a full run, or the
    per-rotation entries). Section 68: an entry counts as
    covering only when BOTH per-mode subfields are stamped
    with passed == total at or above their expected depth
    (a deeper stamp also proves the sample) and the
    top-level totals are the sum of the subfields - a
    one-mode entry, a v1-shaped entry with no subfields, or
    a self-contradictory entry covers nothing and is named,
    with the missing mode named in the FAIL. The full-run
    basis additionally requires the full entry's own
    subfields at len(keys) each; a bare 46/46 full entry
    falls back to the rotation-entries basis. Section 69: a
    subfield counts only with its own valid stamp (a
    non-empty "ts" and "commit") - an unstamped subfield is
    named and covers nothing, in lenient mode too.
    The reader trusts the recorded entries' passed/total
    counts without re-deriving them from keys (T6 remainder:
    accepted incidental risk, documented in the module
    docstring). Section 70 closes the key-list half of T6:
    every subfield carries "keys_fp" and `provenance_check`
    verifies it against the current key list before the
    depth rule, so an entry naming a different cell universe
    fails loudly instead of covering silently. Strict mode (section 65): absent summary
    FAILS naming the absence, and a stale-matrix summary
    FAILS naming both versions and hashes - the lenient
    notes become hard failures, so step 5 of the seal chain
    is a real gate: no silent pass on an absent or stale
    summary. The gap, corrupt and complete verdicts are
    unchanged by strict mode. Provenance (section 66,
    council 120 condition C2, extended to BOTH modes by
    council 122 condition C2): before any coverage verdict,
    a summary whose entries span commits or sit on a commit
    that is not HEAD FAILS naming it - in lenient mode too -
    so NO reader can PASS a patchwork the repair would
    refuse. Lenient mode still softens only absence and
    staleness (notes, not failures). Section 71: a subfield's
    "dirty" field (true/false/null) never changes the
    verdict in this unit - a dirty stamp covers, a missing
    field reads as unknown, never as clean. In strict mode
    only, a complete summary's verdict carries the dirty
    report (S11: "dirty stamps: D/T (U unknown)"; council
    123 condition C2 adds the `full` entry as its own
    section, S11c), the measurement the council rules on
    later. Returns (ok, detail)."""
    try:
        summary = read_coverage_summary(coverage_path)
    except ValueError as e:
        return False, f"FAIL: {e}"
    if summary is None:
        if strict:
            return False, ("FAIL: coverage summary absent - no "
                           "portable coverage on record - strict "
                           "mode requires a present summary")
        return True, ("coverage summary absent - 0/8 rotations on "
                      "record (no portable coverage yet) - note, "
                      "not a failure")
    fingerprint = matrix_fingerprint(keys)
    if summary.get("matrix_version") != MATRIX_VERSION \
            or summary.get("matrix_hash") != fingerprint:
        if strict:
            return False, ("FAIL: coverage summary is for a "
                           "different matrix (version "
                           f"{summary.get('matrix_version')}, hash "
                           f"{str(summary.get('matrix_hash'))[:12]}"
                           f"...) - this matrix (version "
                           f"{MATRIX_VERSION}, hash "
                           f"{fingerprint[:12]}...) - strict mode "
                           f"requires a matching summary")
        return True, ("coverage summary is for a different matrix "
                      f"(version {summary.get('matrix_version')}, "
                      f"hash {str(summary.get('matrix_hash'))[:12]}"
                      f"...) - 0/8 on this matrix (version "
                      f"{MATRIX_VERSION}, hash "
                      f"{fingerprint[:12]}...) - note, not a "
                      f"failure; re-run the matrix to refresh it")
    # Section 66, council 120 condition C2, extended to BOTH
    # modes by council 122 condition C2: the reader proves
    # provenance (a) before any coverage verdict - a complete
    # summary whose entries span commits, or sit on a commit
    # that is not HEAD, FAILS naming it, in lenient mode too.
    # Before council 122 this was a strict-mode gate only and
    # a mixed summary read directly would PASS here even though
    # --repair-coverage would refuse it; that lenient PASS was
    # the gap council 122 closed. Depth stays the repair's
    # job: an entry with passed == total still counts as
    # covering here, and a shallow entry is named and re-run
    # by the repair.
    ok_p, detail_p, _missing_p = provenance_check(keys, summary)
    if not ok_p:
        return False, detail_p
    rotations = summary.get("rotations") or {}
    covered = []
    non_covering = []
    missing_modes = []
    for r, e in rotations.items():
        try:
            ri = int(r)
        except (TypeError, ValueError):
            non_covering.append(str(r))
            continue
        if not 0 <= ri < ROTATIONS:
            non_covering.append(str(r))
            continue
        if not isinstance(e, dict):
            non_covering.append(str(r))
            continue
        modes = e.get("modes")
        if not isinstance(modes, dict) or not modes:
            non_covering.append(
                f"{r} (no per-mode subfields - v1-shaped entry)")
            missing_modes.append(f"rotation {ri}: no per-mode "
                                 f"subfields stamped")
            continue
        expected = _expected_mode_total(keys, ri, e.get("mode"))
        if expected is None:
            non_covering.append(f"{r} (unknown mode "
                                f"{e.get('mode')!r})")
            continue
        bad = []
        for m in ("delete", "corrupt"):
            sub = modes.get(m)
            if not isinstance(sub, dict):
                bad.append(f"mode '{m}' not stamped")
            elif not isinstance(sub.get("ts"), str) \
                    or not sub.get("ts") \
                    or not isinstance(sub.get("commit"), str) \
                    or not sub.get("commit"):
                # Section 69: a subfield without its own
                # stamp names no run - it proves nothing
                # about which code measured it.
                bad.append(f"mode '{m}' lacks a valid stamp "
                           f"(ts/commit)")
            elif sub.get("passed") != sub.get("total") \
                    or sub.get("total") is None \
                    or sub.get("total") < expected:
                # A deeper stamp also proves the sample: a
                # --full stamp ran the sample keys in that
                # mode (23 cells incl. the 3), so total >=
                # expected with passed == total covers. A
                # total below expected (2/2 for a sample of
                # 3) is shallow, not covering.
                bad.append(f"mode '{m}' shallow "
                           f"({sub.get('passed')}/"
                           f"{sub.get('total')}, expected "
                           f">= {expected})")
        top_p = sum(s.get("passed", 0) for s in modes.values()
                    if isinstance(s, dict))
        top_t = sum(s.get("total", 0) for s in modes.values()
                    if isinstance(s, dict))
        if e.get("passed") != top_p or e.get("total") != top_t:
            bad.append("top-level totals are not the sum of the "
                       "subfields")
        if bad:
            non_covering.append(f"{r} ({'; '.join(bad)})")
            missing_modes.append(f"rotation {ri}: "
                                 f"{'; '.join(bad)}")
        else:
            covered.append(ri)
    covered = sorted(set(covered))
    if covered == list(range(ROTATIONS)):
        full = summary.get("full")
        full_modes = full.get("modes") if isinstance(full, dict) \
            else None
        if isinstance(full, dict) \
                and full.get("passed") == full.get("total") \
                == 2 * len(keys) \
                and isinstance(full_modes, dict) \
                and all(isinstance(full_modes.get(m), dict)
                        and full_modes[m].get("passed")
                        == full_modes[m].get("total")
                        == len(keys)
                        and isinstance(full_modes[m].get("ts"), str)
                        and full_modes[m].get("ts")
                        and isinstance(full_modes[m].get("commit"),
                                      str)
                        and full_modes[m].get("commit")
                        for m in ("delete", "corrupt")):
            basis = (f"covered by a full run "
                     f"({full['passed']}/{full['total']})")
        else:
            basis = "covered by 8 rotation entries"
        detail = (f"portable coverage complete ({basis}; "
                  f"rotations 0-7 all present)")
        if strict:
            # Section 71 (S11): the strict reader REPORTS the
            # dirty share of a complete summary - never refuses
            # on it in this unit. The note is the measurement
            # the council rules on later (question 3).
            # Council 123 C2 (S11c): the `full` entry is
            # reported as its own section inside the note,
            # never folded into the rotation count.
            detail += _dirty_note(summary)
        return True, detail
    missing = [r for r in range(ROTATIONS) if r not in covered]
    extra = (f"; non-covering entries ignored: {non_covering}"
             if non_covering else "")
    modes_note = (f"; {'; '.join(missing_modes)}"
                  if missing_modes else "")
    return False, (f"FAIL: portable coverage gap - rotations "
                   f"missing: {missing} (covered: {covered}) - "
                   f"re-run the missing rotation(s) explicitly"
                   f"{extra}{modes_note}")


def _expected_mode_total(keys, rotation, entry_mode):
    """Minimum cells ONE mode's subfield must stamp to prove
    a rotation's sample in that mode (section 68): a --full
    entry stamps len(keys) cells per mode; a --rotation/--auto
    entry stamps that rotation's sample per mode
    (len(sample_keys) - 2 for rotation 7); a --keys entry that
    covered the sample stamps the same minimum. A subfield
    with passed == total at or above this minimum covers the
    rotation in that mode - a deeper stamp also proves the
    sample, because the run exercised the sample keys in that
    mode. A subfield below the minimum (2/2 for a sample of
    3) is shallow, not covering. Unknown entry modes have no
    honest expectation (None)."""
    if entry_mode == "full":
        return len(keys)
    if entry_mode in ("rotation", "auto", "keys"):
        return len(sample_keys(keys, rotation))
    return None


def _check_subfield_keys_fp(keys, sub, label):
    """Section 70: one subfield's cell-list fingerprint
    verdict - None when the subfield names the current cell
    universe, else the loud FAIL detail naming the rotation
    or entry, the mode, and the missing or drifted
    fingerprint. A subfield that is not a dict is not a
    subfield at all (the caller treats it as partial, never
    as a fingerprint failure). A fingerprint that is not a
    12-char lowercase hex string reads as missing - the
    validity rule is the same one the writer guarantees."""
    if not isinstance(sub, dict):
        return None
    expected = cell_list_fingerprint(keys)
    fp = sub.get("keys_fp")
    if not isinstance(fp, str) or len(fp) != 12 \
            or any(c not in "0123456789abcdef" for c in fp):
        return (f"FAIL: cell-list fingerprint missing for "
                f"{label} - the subfield carries no valid "
                f"keys_fp (expected {expected}) - a summary "
                f"without fingerprints names no cell universe")
    if fp != expected:
        return (f"FAIL: cell-list drift for {label} - recorded "
                f"keys_fp {fp} but the current cell list "
                f"fingerprints {expected} - the entry names a "
                f"different cell universe; re-run to re-stamp it")
    return None


def provenance_check(keys, summary):
    """Section 66 (a): provenance of a present, matching
    summary - the gate G3 closes (council 117). Returns
    (ok, detail, missing): ok False refuses any completion
    on this summary (entries on more than one commit - a
    patchwork - or entries on one commit that is not HEAD);
    missing lists the rotations the repair must (re-)run -
    every rotation without a full-depth entry on the single
    commit. A shallow subfield (passed == total but fewer
    cells than the rotation's sample in that mode) is named
    and treated as missing, so the repair re-runs that
    rotation at full depth. Section 68: full-depth means
    BOTH per-mode subfields stamped at or above their
    expected depth - a one-mode (partial) entry, a v1-shaped
    entry with no subfields, a shallow subfield, or
    top-level totals that are not the sum of the subfields is
    named and treated as missing. A shallow full entry is
    ignored (treated as absent) and named. An entry with no commit on a git tree cannot
    prove its provenance and is treated as missing too.
    When git is unavailable everywhere (HEAD None) the
    commit half of the check is vacuous and depth alone
    decides. The caller handles absent summaries (all 8
    missing) and stale-matrix summaries (loud reset, all 8
    missing) before this runs - neither reaches here.
    Section 70: before any depth rule, every subfield's
    "keys_fp" is verified against the current key list - a
    missing or drifted fingerprint is a loud proof failure
    (FAIL, both modes), never a gap the repair re-runs
    silently. The full entry's subfields are checked too,
    even when the entry is shallow: shallowness is a
    coverage gap and is ignored, drift is a proof failure
    and is not. The check lives here alone so
    `check_coverage` (which calls this first) gets it for
    free - no duplicated logic, same pattern as the
    patchwork rule."""
    rotations = summary.get("rotations") or {}
    head = _current_commit()
    commits = set()
    missing = []
    notes = []
    for r in range(ROTATIONS):
        e = rotations.get(str(r))
        if not isinstance(e, dict):
            missing.append(r)
            continue
        # Section 69: provenance is collected from the
        # per-subfield stamps, never from the entry-level
        # commit - that field is DERIVED (the latest
        # subfield's stamp) and trusting it would re-open
        # the mixed-commit gap section 69 closes: a
        # delete stamped on commit A and a corrupt on
        # commit B must surface as TWO commits here.
        modes = e.get("modes")
        if not isinstance(modes, dict) or not modes:
            notes.append(f"rotation {r}: no per-mode subfields "
                         f"(v1-shaped entry) - partial")
            missing.append(r)
            continue
        # Section 70: the fingerprint is verified BEFORE the
        # depth rule, in both modes - a missing or drifted
        # fingerprint is a loud proof failure, not a gap the
        # repair re-runs silently. (Same pattern as the
        # patchwork rule below: proof failures return False
        # here.)
        for m in ("delete", "corrupt"):
            err = _check_subfield_keys_fp(
                keys, modes.get(m), f"rotation {r} mode '{m}'")
            if err is not None:
                return False, err, []
        sub_commits_missing = False
        for m in ("delete", "corrupt"):
            sub = modes.get(m)
            if isinstance(sub, dict) \
                    and sub.get("commit") is not None:
                commits.add(sub["commit"])
            elif head is not None:
                notes.append(f"rotation {r}: mode '{m}' "
                             f"records no commit")
                sub_commits_missing = True
        if sub_commits_missing:
            missing.append(r)
            continue
        # Section 68: a rotation is proven only with BOTH
        # per-mode subfields at their expected depth. A
        # one-mode (partial) entry, a v1-shaped entry with no
        # subfields, a shallow subfield, or top-level totals
        # that are not the sum of the subfields is named and
        # treated as missing, so the repair re-runs that
        # rotation at full depth (both modes). Section 69: a
        # subfield without a valid stamp (ts) is partial too -
        # otherwise the repair would refuse to fix what the
        # strict reader fails.
        expected = _expected_mode_total(keys, r, e.get("mode"))
        if expected is None:
            notes.append(f"rotation {r}: unknown entry mode "
                         f"{e.get('mode')!r} - partial")
            missing.append(r)
            continue
        partial = False
        for m in ("delete", "corrupt"):
            sub = modes.get(m)
            if not isinstance(sub, dict):
                notes.append(f"rotation {r}: mode '{m}' not "
                             f"stamped - partial")
                partial = True
            elif not isinstance(sub.get("ts"), str) \
                    or not sub.get("ts"):
                notes.append(f"rotation {r}: mode '{m}' lacks "
                             f"a valid stamp (ts) - partial")
                partial = True
            elif sub.get("passed") != sub.get("total") \
                    or sub.get("total") is None \
                    or sub.get("total") < expected:
                notes.append(f"rotation {r}: shallow entry for "
                             f"mode '{m}' ({sub.get('passed')}/"
                             f"{sub.get('total')}, expected "
                             f">= {expected})")
                partial = True
        top_p = sum(s.get("passed", 0) for s in modes.values()
                    if isinstance(s, dict))
        top_t = sum(s.get("total", 0) for s in modes.values()
                    if isinstance(s, dict))
        if e.get("passed") != top_p or e.get("total") != top_t:
            notes.append(f"rotation {r}: top-level totals "
                         f"({e.get('passed')}/{e.get('total')}) "
                         f"are not the sum of the subfields "
                         f"({top_p}/{top_t}) - partial")
            partial = True
        if partial:
            missing.append(r)
    full = summary.get("full")
    if isinstance(full, dict):
        # Section 69: same rule as rotations - the full
        # entry's commit is derived; provenance comes from
        # its subfields' stamps.
        full_modes = full.get("modes")
        if isinstance(full_modes, dict):
            for m in ("delete", "corrupt"):
                sub = full_modes.get(m)
                if isinstance(sub, dict) \
                        and sub.get("commit") is not None:
                    commits.add(sub["commit"])
        full_shallow = full.get("passed") != 2 * len(keys) \
            or full.get("total") != 2 * len(keys)
        if isinstance(full_modes, dict) and full_modes:
            for m in ("delete", "corrupt"):
                sub = full_modes.get(m)
                if not isinstance(sub, dict) \
                        or sub.get("passed") != len(keys) \
                        or sub.get("total") != len(keys):
                    full_shallow = True
        if full_shallow:
            notes.append(f"full entry shallow "
                         f"({full.get('passed')}/"
                         f"{full.get('total')}, expected "
                         f"{2 * len(keys)}) - ignored")
        # Section 70: the full entry's subfields are checked
        # too - even when the entry is shallow (shallowness
        # is ignored, drift is not: the first is a coverage
        # gap, the second a proof failure).
        if isinstance(full_modes, dict):
            for m in ("delete", "corrupt"):
                err = _check_subfield_keys_fp(
                    keys, full_modes.get(m),
                    f"full entry mode '{m}'")
                if err is not None:
                    return False, err, []
    if len(commits) > 1:
        others = sorted(c for c in commits if c != head)
        head_s = f"{head[:12]}..." if head else "no HEAD"
        return False, (f"FAIL: coverage provenance refused - "
                       f"entries span {len(commits)} commits "
                       f"(HEAD {head_s} and "
                       f"{', '.join(str(c)[:12] + '...' for c in others)}) "
                       f"- a patchwork summary must not be completed; "
                       f"re-run --full on one commit first"), []
    if commits and head is not None and commits != {head}:
        only = next(iter(commits))
        return False, (f"FAIL: coverage provenance refused - all "
                       f"entries are on commit {str(only)[:12]}... "
                       f"but HEAD is {head[:12]}... - re-run --full "
                       f"on HEAD first"), []
    base = (f"provenance OK - single commit "
            f"{(next(iter(commits))[:12] + '...') if commits else 'none (no git)'}"
            f"; missing rotations: {missing}")
    detail = base + (f"; notes: {'; '.join(notes)}" if notes else "")
    return True, detail, missing


def repair_coverage(keys, coverage_path=None, history_path=None,
                    runner=None):
    """Section 66 --repair-coverage: repair only the missing
    rotations of the portable summary, after the provenance
    gate (a). Returns an exit code (0/1). runner(argv) -> rc
    runs one rotation; the default runs this same script as
    a subprocess (python3 <this file> --rotation N
    [--corrupt]), so every stamp comes from a real run's
    writer - the repair never writes the summary itself.
    --coverage-file/--history-file are forwarded to the
    subprocesses, so tests run against synthetic files and
    the real files are never touched by them."""
    script = str(Path(__file__).resolve())
    if runner is None:
        def runner(argv, _script=script):
            res = subprocess.run(
                [sys.executable, _script] + argv)
            return res.returncode
    try:
        summary = read_coverage_summary(coverage_path)
    except ValueError as e:
        print(f"FAIL: {e}")
        return 1
    if summary is None:
        print("repair-coverage: no summary on record - repairing "
              "all 8 rotations from scratch")
        missing = list(range(ROTATIONS))
    else:
        fingerprint = matrix_fingerprint(keys)
        if summary.get("matrix_version") != MATRIX_VERSION \
                or summary.get("matrix_hash") != fingerprint:
            print("repair-coverage: RESET - summary is for a "
                  "different matrix (version "
                  f"{summary.get('matrix_version')}, hash "
                  f"{str(summary.get('matrix_hash'))[:12]}...) - "
                  f"this matrix (version {MATRIX_VERSION}, hash "
                  f"{fingerprint[:12]}...) - discarding its "
                  f"entries and repairing all 8 rotations from "
                  f"scratch")
            missing = list(range(ROTATIONS))
        else:
            ok, detail, missing = provenance_check(keys, summary)
            print(f"repair-coverage: {detail}")
            if not ok:
                return 1
    if not missing:
        ok, detail = check_coverage(keys, coverage_path, strict=True)
        print(f"matrix-coverage: {'PASS' if ok else 'FAIL'} - {detail}")
        if ok:
            print("repair-coverage: nothing to do - coverage complete")
        return 0 if ok else 1
    print(f"repair-coverage: repairing rotations {missing} "
          f"(delete + corrupt each, sequential)")
    for r in missing:
        for corrupt in (False, True):
            argv = ["--rotation", str(r)]
            if corrupt:
                argv.append("--corrupt")
            if coverage_path is not None:
                argv += ["--coverage-file", str(coverage_path)]
            if history_path is not None:
                argv += ["--history-file", str(history_path)]
            rc = runner(argv)
            if rc != 0:
                print(f"FAIL: repair stopped - rotation {r} "
                      f"{'corrupt' if corrupt else 'delete'} "
                      f"failed (rc={rc}) - no partial seal; "
                      f"re-run --repair-coverage after fixing it")
                return 1
            print(f"repair-coverage: rotation {r} "
                  f"{'corrupt' if corrupt else 'delete'} GREEN")
    try:
        final = read_coverage_summary(coverage_path)
    except ValueError as e:
        print(f"FAIL: {e}")
        return 1
    if final is None:
        print("FAIL: repair ran but no summary exists - the writer "
              "failed on every rotation")
        return 1
    ok, detail, _missing = provenance_check(keys, final)
    if not ok:
        print(f"FAIL: repair finished but provenance failed - {detail}")
        return 1
    ok, detail = check_coverage(keys, coverage_path, strict=True)
    print(f"matrix-coverage: {'PASS' if ok else 'FAIL'} - {detail}")
    if ok:
        print("repair-coverage: PASS - rotations "
              f"{missing} repaired, coverage complete")
    return 0 if ok else 1


def main(argv):
    # Section 63: --check-history reads the rotation history
    # only - it runs before the test module loads, so a verdict
    # on the history never depends on the suite, and it never
    # touches the rotation state file (deleting that file
    # cannot change this verdict).
    if "--check-history" in argv:
        history_path = None
        if "--history-file" in argv:
            i = argv.index("--history-file")
            try:
                history_path = argv[i + 1]
            except IndexError:
                print("FAIL: --history-file needs a path")
                return 1
        ok, detail = check_history(history_path)
        print(f"matrix-history: {'PASS' if ok else 'FAIL'} - {detail}")
        return 0 if ok else 1
    tsd = _load_test_module()
    table = tsd._suggest_table(DRIVER.read_text())
    assert table, "table not found in driver"
    keys = [k for k, _ in table]
    mapping = control_map(TEST.read_text(), table)
    missing = sorted(set(keys) - set(mapping))
    extra = sorted(set(mapping) - set(keys))
    if missing or extra:
        print(f"FAIL: control map does not cover the table - "
              f"keys without a control case: {missing}; "
              f"controls for unknown keys: {extra}")
        return 1
    derived_cases = frozenset(
        n for cases in mapping.values() for n in cases)
    if derived_cases != EXPECTED_CONTROL_CASES:
        print(f"FAIL: derived control cases do not match the pin - "
              f"missing from the pin: "
              f"{sorted(EXPECTED_CONTROL_CASES - derived_cases, key=_token_key)}; "
              f"not in the pin: "
              f"{sorted(derived_cases - EXPECTED_CONTROL_CASES, key=_token_key)} "
              f"(update EXPECTED_CONTROL_CASES by hand when a "
              f"control case is added or removed)")
        return 1
    # Section 64: --check-coverage reads the portable summary.
    # It needs the live key list for the matrix fingerprint,
    # so it sits after the derivation (unlike --check-history,
    # which deliberately never depends on the suite). A suite
    # that cannot load fails this check loudly - the seal is
    # broken upstream of it anyway. Section 65:
    # --strict-coverage turns the absent/stale notes into
    # hard failures; the flag is meaningful only on this
    # path and has no effect anywhere else.
    if "--check-coverage" in argv:
        coverage_path = None
        if "--coverage-file" in argv:
            i = argv.index("--coverage-file")
            try:
                coverage_path = argv[i + 1]
            except IndexError:
                print("FAIL: --coverage-file needs a path")
                return 1
        strict = "--strict-coverage" in argv
        ok, detail = check_coverage(keys, coverage_path, strict)
        print(f"matrix-coverage: {'PASS' if ok else 'FAIL'} - {detail}")
        return 0 if ok else 1
    # Section 55 (cycle 167): every letter-suffixed case the
    # walker visits must be classified in NO_KEY_CASES - a
    # no-control-call case with no control key. Removing one
    # from the set fails loudly here instead of silently
    # dropping out of the walker's view. A derivation raise
    # here is a designed failure, not a crash.
    try:
        test_src = TEST.read_text()
        consts = _test_module_constants(test_src)
        visited = _test_case_assertions(test_src, consts)
    except ValueError as e:
        print(f"FAIL: derivation aborted: {e}")
        return 1
    letter = sorted([t for t in visited if isinstance(t, str)],
                    key=_token_key)
    unclassified = [t for t in letter if t not in NO_KEY_CASES]
    if unclassified:
        print(f"FAIL: letter-suffixed cases without a "
              f"NO_KEY_CASES classification: {unclassified} - "
              f"classify each in NO_KEY_CASES (no-control-call, "
              f"no control key) or give it a control call and a "
              f"pin in EXPECTED_CONTROL_CASES")
        return 1
    # Council 104, condition 4(a): the audit is two-way - a
    # NO_KEY_CASES entry with no visited case is an orphan
    # (a typo, or a case deleted without updating the set)
    # and must fail loudly naming it, not pass silently.
    orphans = sorted([t for t in NO_KEY_CASES if t not in visited],
                     key=_token_key)
    if orphans:
        print(f"FAIL: NO_KEY_CASES entries with no visited case: "
              f"{orphans} - remove each from NO_KEY_CASES or "
              f"restore its case")
        return 1
    # Section 59: --jobs N (1-8, default 1). A non-integer, a
    # value outside 1-8, or --jobs on a path that runs no cells
    # fails cleanly with a FAIL line, no traceback.
    jobs = 1
    if "--jobs" in argv:
        i = argv.index("--jobs")
        try:
            jobs = int(argv[i + 1])
        except (IndexError, ValueError):
            print("FAIL: --jobs needs an integer 1-8")
            return 1
        if not 1 <= jobs <= 8:
            print(f"FAIL: --jobs {jobs} is outside 1-8")
            return 1
        if ("--list" in argv or "--self-test" in argv
                or "--prove-walker-raise" in argv):
            print("FAIL: --jobs needs a cell run "
                  "(--full/--auto/--rotation/--keys)")
            return 1
    # Section 63: --history-file PATH overrides the history
    # file (tests only, so a synthetic history never pollutes
    # the real record). Meaningless without a cell run.
    history_path = None
    if "--history-file" in argv:
        i = argv.index("--history-file")
        try:
            history_path = argv[i + 1]
        except IndexError:
            print("FAIL: --history-file needs a path")
            return 1
        if ("--list" in argv or "--self-test" in argv
                or "--prove-walker-raise" in argv):
            print("FAIL: --history-file needs a cell run "
                  "(--full/--auto/--rotation/--keys)")
            return 1
    # Section 64: --coverage-file PATH overrides the coverage
    # summary (tests only, so a synthetic summary never
    # pollutes the real record). Same guard as --history-file.
    coverage_path = None
    if "--coverage-file" in argv:
        i = argv.index("--coverage-file")
        try:
            coverage_path = argv[i + 1]
        except IndexError:
            print("FAIL: --coverage-file needs a path")
            return 1
        if ("--list" in argv or "--self-test" in argv
                or "--prove-walker-raise" in argv):
            print("FAIL: --coverage-file needs a cell run "
                  "(--full/--auto/--rotation/--keys)")
            return 1
    # Section 66: --repair-coverage repairs only the missing
    # rotations (both modes each, sequential), after the
    # provenance gate (a) on the present summary. It sits
    # after the derivation and the --coverage-file /
    # --history-file parsing above, like --check-coverage: a
    # suite that cannot load fails loudly here too. It runs
    # both modes itself, so --rotation/--full/--auto/--keys/
    # --corrupt/--jobs/--strict-coverage and the other read
    # paths are meaningless with it and fail cleanly.
    if "--repair-coverage" in argv:
        for bad in ("--rotation", "--full", "--auto", "--keys",
                    "--list", "--self-test", "--prove-walker-raise",
                    "--check-history", "--check-coverage",
                    "--corrupt", "--jobs", "--strict-coverage"):
            if bad in argv:
                print(f"FAIL: --repair-coverage runs both modes "
                      f"itself - {bad} is meaningless with it")
                return 1
        return repair_coverage(keys, coverage_path, history_path)
    # Section 73: --affected is its own selection mode - it
    # cannot share an invocation with another selection or
    # read path.
    if "--affected" in argv:
        for bad in ("--full", "--auto", "--rotation", "--keys",
                    "--list", "--self-test", "--prove-walker-raise",
                    "--check-history", "--check-coverage",
                    "--repair-coverage"):
            if bad in argv:
                print(f"FAIL: --affected selects its own keys - "
                      f"{bad} is meaningless with it")
                return 1
    # Section 60 (cycle 173, council 110 idea B): clamp the
    # request to the CPUs actually available, using the same
    # reader as the run-header stamp (cgroup quota, else
    # affinity, else cpu_count). The machine is read ONCE
    # here and the pair is passed to the header stamp below
    # (council 111: two separate reads are not one read).
    # The clamp prints one notice line naming the source; it
    # never raises and never clamps below 1. The council 110
    # warning below still guards the EFFECTIVE setting: a
    # clamp to 2 silences it (the measured setting), a clamp
    # that still lands above 2 - or no readable quota at all -
    # keeps it.
    cpus_pair = _available_cpus()
    available, _source = cpus_pair
    requested_jobs = jobs
    jobs, clamp_notice = _clamp_jobs(jobs, available, _source)
    if clamp_notice is not None:
        print(clamp_notice)
    # Council 110, condition 2 (reworded by council 111,
    # condition 2): the evidence is this VM's, measured in
    # cycle 172 - the text must never read as a measurement
    # on whatever machine prints it (notably the Legion).
    # jobs>2 is unmeasured on this machine - warn loudly.
    # The parse range stays 1-8.
    if jobs > 2:
        print(f"WARNING: --jobs {jobs} is unmeasured on this "
              f"machine - jobs=4 measured 0.69x SLOWER than "
              f"sequential on the cycle-172 VM (council 110); "
              f"--jobs 2 is the measured recommendation on "
              f"that machine")
    if "--list" in argv:
        for k in keys:
            print(f"{k}: N" + ", N".join(str(n) for n in mapping[k]))
        print(f"{len(keys)} keys, all with a live control case; "
              f"{len(derived_cases)} control cases pinned")
        return 0
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd, table, mapping)
        print(detail)
        print(f"deletion-matrix self-test: {'PASS' if ok else 'FAIL'}"
              f" - {_cpus_stamp(cpus_pair)}")
        return 0 if ok else 1
    if "--prove-walker-raise" in argv:
        ok, detail = run_walker_raise_proof(
            tsd, table, DRIVER.read_text())
        print(detail)
        print(f"walker-raise proof: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    corrupt = "--corrupt" in argv
    mode = "corrupt" if corrupt else "delete"
    advance_rotation = False
    if "--full" in argv:
        selected = keys
        modes = ("delete", "corrupt")
        label = "full (both modes)"
        history_mode = "full"
        history_rotation = None
    elif "--keys" in argv:
        i = argv.index("--keys")
        wanted = argv[i + 1].split(",") if i + 1 < len(argv) else []
        unknown = [k for k in wanted if k not in keys]
        if unknown:
            print(f"FAIL: unknown keys: {unknown}")
            return 1
        selected = wanted
        modes = (mode,)
        label = "explicit"
        history_mode = "keys"
        history_rotation = None
    elif "--affected" in argv:
        # Section 73: selective mode - the keys the current
        # uncommitted change can touch, ordered by last
        # failure. Refuses when the shadow gate is closed
        # (disabled, or a surprise --full is due) and when
        # the diff cannot be read; an empty selection runs
        # nothing and exits 0.
        shadow_state, state_error = load_shadow_state()
        if state_error is not None:
            print(f"FAIL: {state_error}")
            return 1
        ok, reason = shadow_gate(shadow_state)
        if not ok:
            print(f"FAIL: {reason}")
            return 1
        test_src = TEST.read_text()
        driver_src = DRIVER.read_text()
        selected, rationale, sel_error = affected_selection(
            tsd, table, mapping, keys, test_src, driver_src)
        if sel_error is not None:
            print(f"FAIL: {sel_error}")
            return 1
        for line in rationale:
            print(f"affected: {line}")
        if not selected:
            print("affected: no affected cells - nothing to run")
            return 0
        modes = (mode,)
        label = "affected"
        history_mode = "affected"
        history_rotation = None
    else:
        if "--rotation" in argv:
            i = argv.index("--rotation")
            try:
                rotation = int(argv[i + 1])
            except (IndexError, ValueError):
                print("FAIL: --rotation needs an integer 0-7")
                return 1
            if not 0 <= rotation < ROTATIONS:
                print(f"FAIL: rotation {rotation} out of 0-7")
                return 1
            history_mode = "rotation"
        else:  # --auto or bare: rotating sample from the state file
            try:
                rotation = read_rotation()
            except RotationError as e:
                print(f"FAIL: {e}")
                return 1
            advance_rotation = True
            history_mode = "auto"
        history_rotation = rotation
        selected = sample_keys(keys, rotation)
        modes = (mode,)
        label = f"rotation {rotation}"
    # Section 68: the cell mode this invocation exercises -
    # "both" for a --full run (delete + corrupt in one call),
    # else the single mode named by --corrupt. The coverage
    # writer merges it into the rotation entry's per-mode
    # subfields instead of overwriting the other mode.
    cell_mode = "both" if history_mode == "full" else mode
    # Section 73: a selective run is never evidence - its
    # history line carries rotations=[] and its per-cell
    # verdicts, and it writes no coverage at all.
    is_affected = (history_mode == "affected")
    # No-op pre-flight first (council 97, idea A): the suite must
    # pass on an unmutated temp tree before any mutated cell runs.
    ok, detail = run_noop(tsd)
    print(f"{'NOOP PASS' if ok else 'NOOP FAIL'}: unmutated suite - "
          f"{detail}")
    if not ok:
        print("deletion-matrix: 0/0 cells passed "
              "(pre-flight failed - refusing to judge cells)")
        append_history(history_mode, history_rotation, selected,
                       keys, 0, len(selected) * len(modes), 1,
                       corrupt=corrupt, history_path=history_path,
                       rotations_override=[] if is_affected else None)
        # Section 64: a failed run claims no coverage (rc=1
        # is a no-op inside update_coverage, called here for
        # symmetry with the history write). Section 73: a
        # selective run writes no coverage at all.
        if not is_affected:
            update_coverage(history_mode, history_rotation, selected,
                            keys, 0, len(selected) * len(modes), 1,
                            coverage_path=coverage_path,
                            cell_mode=cell_mode)
        return 1
    # Section 51: derive the exact expected failing set per cell
    # once, from the current test file and driver.
    # Council 102, condition 3: a derivation raise is a designed
    # failure, not a crash - print a clean FAIL line naming the
    # case and return 1, with no traceback on stderr.
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    expected_map = {}
    try:
        for m in modes:
            for key in selected:
                expected_map[(m, key)] = expected_failing_set(
                    test_src, driver_src, key, m)
    except ValueError as e:
        print(f"FAIL: derivation aborted: {e}")
        append_history(history_mode, history_rotation, selected,
                       keys, 0, len(selected) * len(modes), 1,
                       corrupt=corrupt, history_path=history_path,
                       rotations_override=[] if is_affected else None)
        # Section 64: a failed run claims no coverage.
        # Section 73: a selective run writes no coverage.
        if not is_affected:
            update_coverage(history_mode, history_rotation, selected,
                            keys, 0, len(selected) * len(modes), 1,
                            coverage_path=coverage_path,
                            cell_mode=cell_mode)
        return 1
    print(f"deletion-matrix ({label}): {len(selected)} key(s) x "
          f"{len(modes)} mode(s) - {', '.join(selected)}"
          + (f" - {jobs} worker(s)" if jobs > 1 else "")
          + f" - {_cpus_stamp(cpus_pair)}"
          # Council 111, idea A: stamp the clamp decision in
          # the permanent run header (requested -> effective
          # + source), so a slow clamped run is explainable
          # from its own header, not from a transient notice.
          + (f" - jobs_effective={jobs} (requested "
             f"{requested_jobs}, clamped, source={_source})"
             if clamp_notice is not None else ""))
    jobs_list = [(m, key, expected_map[(m, key)])
                 for m in modes for key in selected]
    cell_results = run_cells(tsd, jobs_list, jobs)
    results = []
    for key, m, cell_ok, cell_detail in cell_results:
        results.append((key, m, cell_ok))
        print(f"{'MATRIX PASS' if cell_ok else 'MATRIX FAIL'}: "
              f"{key!r} - {cell_detail}")
    passed = sum(1 for _, _, ok in results if ok)
    print(f"deletion-matrix: {passed}/{len(results)} cells passed")
    rc = 0 if passed == len(results) else 1
    cells_field = None
    if is_affected:
        cells_field = {key: ok for key, m, ok in results
                       if m == mode}
    append_history(history_mode, history_rotation, selected, keys,
                   passed, len(results), rc,
                   corrupt=corrupt, history_path=history_path,
                   rotations_override=[] if is_affected else None,
                   cells=cells_field)
    # Section 64: the portable summary records this run's
    # coverage (successful runs only; last writer wins per
    # rotation; a --full success also stamps the full entry).
    # Section 73: a selective run writes no coverage.
    if not is_affected:
        update_coverage(history_mode, history_rotation, selected, keys,
                        passed, len(results), rc,
                        coverage_path=coverage_path,
                        cell_mode=cell_mode)
    if is_affected:
        # Section 73: record this selective run as the
        # pending shadow pair (same tree: commit, cell
        # universe and dirty set are the pair's identity).
        commit = _current_commit()
        _dirty, dirty_paths = _tree_status()
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "commit": commit,
            "keys_fp": cell_list_fingerprint(keys),
            "dirty_paths": sorted(dirty_paths),
            "mode": mode,
            "selected": list(selected),
            "cells": cells_field,
        }
        shadow_state = shadow_record_affected(shadow_state, record)
        err = save_shadow_state(shadow_state)
        if err is not None:
            print(f"WARNING: {err}", file=sys.stderr)
        print(f"affected shadow: pending pair recorded "
              f"({len(selected)} cell(s), {mode}); "
              f"pairs {shadow_state['pairs_completed']}/"
              f"{SHADOW_PAIRS_NEEDED} matched; "
              f"{shadow_state['selective_since_full']} selective "
              f"run(s) since the last --full")
    elif history_mode == "full":
        # Section 73: close the pending shadow pair with this
        # run's per-cell verdicts.
        full_cells = {(m, key): ok for key, m, ok in results}
        close_state, state_error = load_shadow_state()
        if state_error is not None:
            print(f"WARNING: {state_error}", file=sys.stderr)
        else:
            commit = _current_commit()
            _dirty, dirty_paths = _tree_status()
            close_state, _outcome, detail = shadow_close_full(
                close_state, full_cells, commit,
                cell_list_fingerprint(keys), sorted(dirty_paths))
            err = save_shadow_state(close_state)
            if err is not None:
                print(f"WARNING: {err}", file=sys.stderr)
            print(f"affected shadow: {detail}")
    if advance_rotation:
        if passed == len(results):
            write_rotation(rotation + 1)
            print(f"rotation advanced to {(rotation + 1) % ROTATIONS}")
        else:
            print(f"rotation stays at {rotation} - the failed "
                  f"sample will be retried by the next run")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
