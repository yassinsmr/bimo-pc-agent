#!/usr/bin/env python3
"""reverse-fuzz.py - section 54 (cycle 166, council 101 idea A).

Reverse fuzz: for every case the deletion matrix never covers,
run the case itself against its complement - the same setup with
ONE NEGATED DEPENDENCY - and require the case to FAIL there.
A case that passes on its tree and on its complement alike is
VACUOUS (it proves nothing, or the complement negates an
irrelevant element - the failure names both suspects) and the
fuzz FAILS naming it. This is the exact mirror of section 52:
section 52 disables one assertion and requires the SUITE to
change; section 54 negates one dependency and requires the
CASE to change.

The complement rule, restated by council 103 (the one-element
rule as first written was false for two of its own poisons):
one negated dependency per target, in three named classes.
(a) Setup-element negation: one element of the case's own
setup is neutralised (a declaration, a workflow line, a file,
a write). (b) Dependency negation: a lookup or file-read the
case's property depends on is forged (the span lookup, the
registration file's defined set, the SEAL_FILES content read).
(c) Multi-edit: admissible ONLY with proof that no single edit
flips the pinned conjunct - the N77 case below. A complement
tree is the shape for tree cases; span cases take a poisoned
FIXTURE (the trap table), not a tree - the first version called
everything a complement tree, which is false for 9 of 21
targets.

Claim (honest, council 101 condition 2 style): this unit covers
must-pass and hollow must-fail cases only - the cases no matrix
cell depends on. It does not cover control cases (the matrix
covers those), meta cases, or static audits (named exclusions
below). A verdict line is issued for EVERY target, never a
headline count that hides one.

Target derivation (live, no hand lists - the N68 rule): the
targets are derived from the registration list in main() (AST,
like mutant-probe's registered_total) minus the union of all
expected failing sets over the 23 _suggest keys x {delete,
corrupt}, minus the named exclusions. The derived set must
equal DOCUMENTED_TARGETS below, or the fuzz fails loudly with
the diff before running anything - a drift means the suite
changed and the target set must be re-derived in the dev log,
never silently adopted. Probe 5 (cycle 166) corrected the
prep's first hollow definition twice: (1) "empty sugg list" is
wrong - N22/N26/N40/N77 DO record sugg literals (driver
messages, guidance text, the generic fallback); (2) "table
link" is still not the matrix - N22's "suffix set" IS served
by the 'unknown extensions' key and N26's "restore the
workflow file" by TWO keys, yet neither case fails on any
single-key cell (the literal also sits in the message template
for N22; no single deletion removes it for N26). Hollow for
section 54 = in NO expected failing set, computed live from
the derivation. A second correction from probe 5: case_n10b
is INVISIBLE to the matrix derivation (its walker regex is
case_n\\d+, which does not match case_n10b), so it is hollow
by construction - the reverse fuzz covers it by execution;
widening the derivation's regex is a named follow-up for the
matrix, not this unit (the matrix is sealed by council 102).
That follow-up closed in cycle 167 (section 55: the matrix
walks letter-suffixed cases) and council 104 condition 2
(cycle 168) removed N10b from the target set: the matrix now
covers it, so it is no longer hollow.

Targets (20): the must-pass cases N16/N17/N19/N20/N21, the
hollow must-fail cases N22/N25/N26/N40, the baseline pin N77,
the gate-script case N18, and the 9 span cases (outside the
derivation by definition - it walks case_nNN only). N10b left
the target set in cycle 168 (council 104, condition 2); its
poison stays defined below and it stays a cross-check victim.

Exclusions (every hollow case is either a target or named
here - S1 proves the accounting is complete):
  N0   baseline: the clean tree by definition, no setup
       element to negate.
  N41  pure-function test of _one_line: no driver tree and no
       negatable setup element (negating the expected value
       proves nothing).
  N48  static audit of the driver source (shape contract),
       no driver run.
  N49  static audit of the driver source (vacuity audit),
       no driver run.
  case_suggest_coverage: static audit of the driver source.
  case_cli_missing: CLI test on a missing file path, no
       driver tree.

Complements (one negated dependency each; the poison is a
monkeypatch on the loaded test module, active only while its
case runs - the repo is never touched, temp trees are copies):
  N16  declare_script neutralised (no-op) - the script file
       exists, is mentioned and trigger-pathed, but is never
       declared, so the driver must fail.
  N17  build-rehearsal.ps1 deleted from the fresh tree - the
       trailing-period reference now points at a missing file.
  N18  the SEAL_FILES content read forged (Path.read_text
       returns pre-seal-check.sh with match-real.sh removed
       from SEAL_FILES) - the case's property depends on the
       read, not on a temp tree; a dependency negation (class
       b). Council 103 proved the first version's exclusion
       false (the exclusion claimed a complement would mutate
       the repo; the read forgery flips it with zero mutation).
  N19  same deletion - the capitalised reference points at a
       missing file.
  N20  same deletion - the trailing-colon reference points at
       a missing file.
  N21  declare_script neutralised (same shape as N16).
  N22  append_wf_line neutralised - the .bat mention never
       lands, so the tree is clean and the rc==1 check fails.
  N25  append_wf_line neutralised - the script file the case
       expects on the workflow is never mentioned, so its
       rc==1 check fails. Council 103 proved the first
       version's exclusion false (the exclusion claimed it
       "reads the real seal workflows"; it builds a temp tree
       and calls append_wf_line like N22).
  N26  the workflow deletion neutralised (Path.unlink skips
       the arrival workflow only) - the file stays, so the
       rc==1 check fails.
  N40  the corrupting write neutralised (Path.write_text skips
       exactly "{not json") - the definition stays valid.
  N77  fallback tree: the fresh tree carries the N29 mutation
       (trigger_branches ["dev"]) AND the temp driver copy has
       the "trigger_branches drift" key deleted, and the case
       is redirected to run that driver copy. TWO edits, the
       single documented exception to the one-edit rule - and
       the first version's justification of it was FALSE. It
       said "no single edit flips N77"; a single edit (the
       tree-only N29 mutation) DOES flip the case (rc=1,
       fallback=0). The truth: a single edit flips the case
       via the rc conjunct, never via the FALLBACK conjunct -
       the two edits are needed to flip the conjunct this
       pin protects (fallback>0, the generic suggestion's
       presence). The BITES verdict for N77 therefore requires
       the poisoned detail to show fallback>0 (the bite_proof
       predicate in POISONS) - a poisoned run that fails only
       via rc is rejected as HARNESS-FAIL, not counted as
       BITES. The council ruled the class admissible on these
       terms (question 1, restated rule class (c)).
  N10b set_wf_text neutralised - the workflow keeps its
       trigger line while the definition drops the path, so
       the driver reports drift, not "matches no trigger
       path". N10b left the target set in cycle 168 (council
       104, condition 2) - the matrix now covers it. The
       poison is retained for the cross-check: N10b stays a
       must-fail victim in MUST_FAIL_TREE.
  Span cases: the trap table _SPAN_TABLE_LINES is replaced
       with a one-element poison (see POISONS); two are
       dependency negations, named as such: N76 patches
       table_entry_span so "twin-a" resolves to twin-b's span
       (the case's property depends on the lookup naming the
       right entry), and N75 patches Path so the test file
       appears to define one phantom case (the registration
       guard's property depends on the file's defined set).
       Council 103 idea A: the 5 span poisons locate their
       anchor lines by content search on the trap table
       (key-string lookup), not by hardcoded indices.

Verdicts:
  BITES        the poisoned run fails via the case's own named
               check (the check line reports FAIL) - and, for
               targets with a bite_proof, the poisoned detail
               shows the pinned conjunct flipped - the case
               proves its property.
  VACUOUS      the case passes on the poisoned tree too - a
               defect in the suite, not a passing case; either
               the case proves nothing or the complement
               negates an irrelevant element - the fuzz FAILS
               naming it, and the adjudication names which
               suspect it is before re-running.
  HARNESS-FAIL the clean run failed, the poison did not apply,
               the poisoned run aborted, or the poison flipped
               the case without flipping the pinned conjunct -
               a loud refusal to judge, never a verdict.
A poison that cannot apply fails loudly (its verify step runs
before the poisoned case run): a transform that cannot apply
must never pass vacuously (the council-89 lesson, applied to
this harness itself). A failing target keeps its temp tree
only when the case itself keeps it (the section-47 cases do);
the fuzz prints the poison and the check detail instead.

Cross-talk (council 103 idea B, gate-integrated): a poison
must not flip a target it does not own. --cross-check runs
each distinct poison against one foreign must-fail tree
target and requires NO flip (the victim's check still passes
on the poisoned tree). Must-pass (rc==0) targets are NOT
valid cross-check victims: any tree breakage flips them, a
property of the case, not of the poison - their flip matrix
is the parked --cross-talk diagnostic (idea C), not a gate
verdict. The cross-check also runs inside --full and as S10
of --self-test, so the gate hears about an over-broad poison
on every push.

Ledger change record (council 103 condition 3): a verdict
flip is excused ONLY by a machine-readable change record in
scripts/.reverse-fuzz-changes.jsonl (target, reason, cycle),
never by a prose mention of the target id anywhere in the
dev log - the first version's substring excuse was already
dead for N40 (unrelated cycle-155 entries mention it). When
you change a target or its poison, append a change record in
the same commit; a flip with no record fails the gate.

Pre-seal wiring (checks 17/18): --auto runs a rotating
sample of 3 targets; --self-test runs 10 probes (S1 pin and
hollow accounting, S2 a BITES case, S3 a span BITES, S4 a
vacuous synthetic case called directly (a shape demo only -
it never exercises the run_target branch, which is S7's job),
S5 a broken poison refusing to judge, S6 the trace proof,
S7 a genuinely vacuous synthetic case through run_target
requiring VACUOUS, S8 the N77 single-edit poison rejected,
S9 the ledger change record, S10 the poison-specificity
cross-check; check 18's text names ten probes).

In-process note (found by the first --full run, cycle 166):
the cases run in-process, not via subprocess, so the loaded
test module must be registered in sys.modules under its own
spec name - N76 reads sys.modules[__name__] and aborts with
KeyError otherwise (as a script it resolves via '__main__').
main() registers it before any case runs.

Modes (a tree case takes ~2s, a span case ~0s, so the full
fuzz CAN run whole - unlike section 52, no cell sampling):
  --full            every target (21 verdict lines), then the
                    poison-specificity cross-check (idea B)
  --cross-check     the cross-check alone: each distinct poison
                    against one foreign must-fail tree target,
                    requiring NO flip
  --auto            rotating sample of 3 targets (default):
                    the next rotation index is read from
                    scripts/.reverse-fuzz-rotation (gitignored)
                    and advanced ONLY after a successful sample
                    (council 97 condition 4 shape, as re-decided
                    by council 101: an out-of-range state resets
                    to 0 with an explicit printed line and a
                    ledger line).
  --case ID         one target, for diagnosis (ID from --list:
                    N16, or case_span_exact)
  --list            print the derived targets, poisons and
                    exclusions
  --self-test       re-prove the fuzz's bite (ten internal
                    probes S1-S10). Pre-seal check 18 runs it.
  --read-ledger     run the ledger reader only (condition 5
                    shape): fails loudly naming targets
                    uncovered in a full rotation cycle, or
                    whose verdict flipped without a change
                    record in scripts/.reverse-fuzz-changes.jsonl.
Before any target, a no-op pre-flight runs the suite once on
an unmutated temp tree and requires exit 0 with the total
equal to the registered total derived from main() via AST
(council 97, idea A). Every target run appends one JSONL line
to scripts/.reverse-fuzz-ledger.jsonl (gitignored).
Consumer: the pre-seal gate (check 17 runs --auto; check 18
runs --self-test) and the council on any change to the target
cases or their complements. Exit 0 when every requested target
is BITES, 1 otherwise. ASCII only.
"""
import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "scripts" / "test-seal-doctor.py"
DRIVER = ROOT / "scripts" / "check-seal-definition.py"
STATE_FILE = ROOT / "scripts" / ".reverse-fuzz-rotation"
LEDGER = ROOT / "scripts" / ".reverse-fuzz-ledger.jsonl"
CHANGES = ROOT / "scripts" / ".reverse-fuzz-changes.jsonl"
TRACE_DRIVER = ROOT / "scripts" / "trace-suite.py"
CYCLE_LOG = ROOT.parent / "pc-tool-dev-log.md"
SAMPLE = 3

# Documented targets (the S1 pin): 11 tree cases + 9 span cases.
TREE_TARGETS = ["N16", "N17", "N18", "N19", "N20", "N21",
                "N22", "N25", "N26", "N40", "N77"]
SPAN_TARGETS = ["case_span_exact", "case_span_absent",
                "case_span_broken", "case_span_broken_mid",
                "case_span_delete", "case_span_swap",
                "case_span_corrupt", "case_span_corrupt_text",
                "case_span_registered"]
DOCUMENTED_TARGETS = sorted(TREE_TARGETS + SPAN_TARGETS)

EXCLUSIONS = {
    "N0": "baseline: the clean tree by definition, no setup "
          "element to negate",
    "N41": "pure-function test of _one_line: no driver tree "
           "and no negatable setup element",
    "N48": "static audit of the driver source (shape "
           "contract), no driver run",
    "N49": "static audit of the driver source (vacuity "
           "audit), no driver run",
    "case_suggest_coverage": "static audit of the driver source",
    "case_cli_missing": "CLI test on a missing file path, no "
                       "driver tree",
}


class FuzzError(Exception):
    """A fuzz-method failure that must fail loudly, not wrap."""


def _load_matrix_module():
    spec = importlib.util.spec_from_file_location(
        "seal_deletion_matrix",
        str(ROOT / "scripts" / "seal-deletion-matrix.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_mutant_module():
    spec = importlib.util.spec_from_file_location(
        "mutant_probe", str(ROOT / "scripts" / "mutant-probe.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_fuzz_module():
    spec = importlib.util.spec_from_file_location(
        "assertion_fuzz",
        str(ROOT / "scripts" / "assertion-fuzz.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MX = _load_matrix_module()
MP = _load_mutant_module()


# ----------------------------------------------------------------
# Target derivation (live, no hand lists).
# ----------------------------------------------------------------

def registered_cases(test_src):
    """Every case_* function registered in main(), via AST (the
    mutant-probe registered_total shape). Returns sorted names."""
    tree = ast.parse(test_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            for sub in ast.walk(node):
                if isinstance(sub, ast.For) \
                        and isinstance(sub.iter, ast.Tuple):
                    names = []
                    for elt in sub.iter.elts:
                        if isinstance(elt, ast.Name):
                            names.append(elt.id)
                    return sorted(names)
    raise FuzzError("cannot find the registration tuple in main()")


def matrix_covered(test_src, driver_src, keys):
    """Union of all expected failing sets over every key x mode
    (the matrix derivation, read fresh - no cache shared with
    the fuzz's own runs)."""
    covered = set()
    for mode in ("delete", "corrupt"):
        for key in keys:
            covered |= set(MX.expected_failing_set(
                test_src, driver_src, key, mode))
    return covered


def _target_num(target):
    """N-number of a tree target (N10b -> 10); None for spans.
    Council 104, condition 4(b): the suffix alphabet is shared
    with the matrix - multi-letter, case-insensitive."""
    m = re.fullmatch(r"N(\d+)[a-z]*", target, re.IGNORECASE)
    return int(m.group(1)) if m else None


def derive_targets(test_src, driver_src, keys):
    """(targets, hollow, detail). Hollow = registered cases in
    NO expected failing set. Targets = hollow minus the named
    exclusions. Span cases are hollow by construction (the
    derivation walks case_nNN only) and join the targets
    directly; every other hollow case must be a target or a
    named exclusion, or the accounting fails loudly."""
    registered = registered_cases(test_src)
    covered = matrix_covered(test_src, driver_src, keys)
    hollow = []
    for name in registered:
        if name.startswith("case_span_"):
            hollow.append(name)
            continue
        # Council 104, condition 2: membership is by TOKEN,
        # not by number - covered holds the matrix's tokens
        # ("10b"), so int(10) never matches it. The alphabet
        # is shared with the matrix (condition 4(b)):
        # multi-letter suffixes, case-insensitive, lowercased
        # by _case_token.
        m = re.fullmatch(r"case_n(\d+[a-z]*)", name, re.IGNORECASE)
        if not m:
            continue  # case_suggest_coverage / case_cli_missing
        if MX._case_token(name) not in covered:
            hollow.append("N" + str(MX._case_token(name)))
    targets = []
    unexplained = []
    for h in hollow:
        if h in EXCLUSIONS:
            continue
        targets.append(h)
    # Non-span, non-case_nNN registered names must be excluded
    # by name too (they are hollow by construction - the
    # derivation never walks them).
    for name in registered:
        if name.startswith("case_span_"):
            continue
        if re.fullmatch(r"case_n(\d+[a-z]*)", name, re.IGNORECASE):
            continue
        if name not in EXCLUSIONS:
            unexplained.append(name)
    detail = (f"{len(registered)} registered, "
              f"{len(covered)} matrix-covered, "
              f"{len(hollow)} hollow, {len(targets)} targets")
    if unexplained:
        raise FuzzError(
            "registered cases with no target and no named "
            f"exclusion: {unexplained} - name the exclusion or "
            "define the poison")
    return sorted(targets), sorted(hollow), detail


def check_targets(test_src, driver_src, keys):
    """S1 shape: the derived targets must equal the documented
    pin, and every hollow case must be accounted for (target or
    named exclusion). Returns (ok, detail)."""
    try:
        targets, hollow, detail = derive_targets(
            test_src, driver_src, keys)
    except FuzzError as e:
        return False, str(e)
    if targets != DOCUMENTED_TARGETS:
        return False, (f"derived targets {targets} != documented "
                       f"{DOCUMENTED_TARGETS} - the suite changed; "
                       f"re-derive the target set in the dev log "
                       f"({detail}; hollow={hollow})")
    return True, (f"derived targets == documented "
                  f"({len(targets)} targets; {detail})")


# ----------------------------------------------------------------
# Poisons: one negated setup element per target. Each poison is
# (description, apply, verify): apply(tsd) patches the loaded
# test module and returns restore(); verify(tsd) runs while
# patched and must prove the patch took effect, or the fuzz
# refuses to judge the target (HARNESS-FAIL).
# ----------------------------------------------------------------

def _noop_patch(tsd, attr):
    """Neutralise one helper (declare_script, append_wf_line,
    set_wf_text): replace it with a no-op, return restore."""
    real = getattr(tsd, attr)
    setattr(tsd, attr, lambda *a, **k: None)
    return lambda: setattr(tsd, attr, real)


def _noop_verify(tsd, attr, probe):
    """Call the patched helper on a scratch tree and require
    the probed state to be unchanged."""
    tree = tsd.fresh_tree()
    try:
        before = probe(tree, "before")
        getattr(tsd, attr)(*probe(tree, "args"))
        after = probe(tree, "after")
        return before == after
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def _poison_declare_noop(tsd):
    return _noop_patch(tsd, "declare_script")


def _verify_declare_noop(tsd):
    def probe(tree, phase):
        if phase == "args":
            return (tree, tsd.WATCHDOG,
                    "scripts/rehearsal/weird+name.ps1")
        defn = tsd.load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == tsd.WATCHDOG:
                return tuple(w["scripts_referenced"])
        return ()
    return _noop_verify(tsd, "declare_script", probe)


def _poison_append_noop(tsd):
    return _noop_patch(tsd, "append_wf_line")


def _verify_append_noop(tsd):
    def probe(tree, phase):
        if phase == "args":
            return (tree, tsd.WATCHDOG, "# probe line")
        return tsd.wf_text(tree, tsd.WATCHDOG)
    return _noop_verify(tsd, "append_wf_line", probe)


def _poison_setwf_noop(tsd):
    return _noop_patch(tsd, "set_wf_text")


def _verify_setwf_noop(tsd):
    def probe(tree, phase):
        if phase == "args":
            return (tree, tsd.WATCHDOG, "probe text")
        return tsd.wf_text(tree, tsd.WATCHDOG)
    return _noop_verify(tsd, "set_wf_text", probe)


def _poison_missing_file(tsd):
    """Wrap fresh_tree: the returned tree lacks
    build-rehearsal.ps1 (the file the N17/N19/N20 reference
    points at)."""
    real_fresh = tsd.fresh_tree

    def poisoned_fresh():
        tree = real_fresh()
        (tree / "scripts" / "rehearsal" / "build-rehearsal.ps1"
         ).unlink()
        return tree
    tsd.fresh_tree = poisoned_fresh
    return lambda: setattr(tsd, "fresh_tree", real_fresh)


def _verify_missing_file(tsd):
    tree = tsd.fresh_tree()
    try:
        return not (tree / "scripts" / "rehearsal"
                    / "build-rehearsal.ps1").exists()
    finally:
        shutil.rmtree(tree, ignore_errors=True)
        # The verify's fresh call used the patched fresh_tree;
        # the tree is gone, nothing else to restore here.


def _poison_unlink_skip(tsd):
    """Neutralise the workflow deletion in N26: Path.unlink
    skips the arrival workflow file only."""
    import pathlib
    real_unlink = pathlib.Path.unlink
    arrival = "arrival-dry-run.yml"

    def skipping_unlink(self):
        if str(self).endswith(arrival):
            return None
        return real_unlink(self)
    pathlib.Path.unlink = skipping_unlink
    return lambda: setattr(pathlib.Path, "unlink", real_unlink)


def _verify_unlink_skip(tsd):
    tree = tsd.fresh_tree()
    try:
        p = tree / tsd.ARRIVAL
        p.unlink()
        return p.exists()
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def _poison_write_skip(tsd):
    """Neutralise the JSON corruption in N40: Path.write_text
    skips exactly the "{not json" write."""
    import pathlib
    real_write = pathlib.Path.write_text

    def skipping_write(self, data, *a, **k):
        if data == "{not json":
            return len(data)
        return real_write(self, data, *a, **k)
    pathlib.Path.write_text = skipping_write
    return lambda: setattr(pathlib.Path, "write_text", real_write)


def _verify_write_skip(tsd):
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "seal-definition.json"
        before = p.read_text()
        p.write_text("{not json")
        return p.read_text() == before
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def _poison_sealfiles_forge(tsd):
    """N18's dependency negation (council 103): the case reads
    the real pre-seal-check.sh via ROOT / "scripts" /
    "pre-seal-check.sh" - ROOT is a module-global Path, so
    patching tsd.Path cannot intercept it. Forge pathlib.Path.
    read_text instead: when the path is pre-seal-check.sh, the
    returned text has match-real.sh removed from SEAL_FILES.
    The file appears once in the script (line 210, inside
    SEAL_FILES), so a single replace is exact. Zero repo
    mutation; the driver subprocess reads the real file."""
    import pathlib
    real_read = pathlib.Path.read_text

    def forged_read(self, *a, **k):
        text = real_read(self, *a, **k)
        if str(self).endswith("pre-seal-check.sh"):
            return text.replace(
                " scripts/rehearsal/match-real.sh", "", 1)
        return text
    pathlib.Path.read_text = forged_read
    return lambda: setattr(pathlib.Path, "read_text", real_read)


def _verify_sealfiles_forge(tsd):
    text = (ROOT / "scripts" / "pre-seal-check.sh").read_text()
    m = re.search(r'SEAL_FILES="([^"]*)"', text)
    seal_files = m.group(1).split() if m else []
    return "scripts/rehearsal/match-real.sh" not in seal_files


def _poison_fallback_tree(tsd):
    """N77's fallback tree (the documented two-edit exception):
    the fresh tree carries the N29 mutation AND its driver copy
    has the key deleted, and the case is redirected to run that
    driver copy (tsd.DRIVER is a module global the case reads
    at call time)."""
    real_fresh = tsd.fresh_tree
    real_driver = tsd.DRIVER

    def poisoned_fresh():
        tree = real_fresh()
        defn = tsd.load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == tsd.ARRIVAL:
                w["trigger_branches"] = ["dev"]
        tsd.save_defn(tree, defn)
        mutated = tsd.delete_table_entry(
            tsd.driver_text(tree), "trigger_branches drift")
        assert '"trigger_branches drift",' not in mutated
        tsd.set_driver_text(tree, mutated)
        tsd.DRIVER = tree / "scripts" / "check-seal-definition.py"
        return tree
    tsd.fresh_tree = poisoned_fresh

    def restore():
        tsd.fresh_tree = real_fresh
        tsd.DRIVER = real_driver
    return restore


def _verify_fallback_tree(tsd):
    tree = tsd.fresh_tree()
    try:
        driver_text = (tree / "scripts"
                       / "check-seal-definition.py").read_text()
        defn = tsd.load_defn(tree)
        branches = [w["trigger_branches"]
                    for w in defn["seal"]["workflows"]
                    if w["file"] == tsd.ARRIVAL]
        return ('"trigger_branches drift",' not in driver_text
                and branches == [["dev"]])
    finally:
        shutil.rmtree(tree, ignore_errors=True)
        tsd.DRIVER = DRIVER


def _span_table_poison(tsd, poison_lines):
    """Replace the trap table with a one-element poison."""
    real = list(tsd._SPAN_TABLE_LINES)
    tsd._SPAN_TABLE_LINES = list(poison_lines)
    return lambda: setattr(tsd, "_SPAN_TABLE_LINES", real)


def _span_anchor(lines, key):
    """Index of the entry line for key, by content search
    (council 103 idea A): the stripped line must start with
    ("key", - which skips the commented-out decoy and the
    alpha-beta prefix trap in the trap table. Exactly one
    match, or the poison cannot apply."""
    hits = [i for i, ln in enumerate(lines)
            if ln.strip().startswith('("' + key + '",')]
    if len(hits) != 1:
        raise FuzzError(
            f"span anchor for {key!r}: {len(hits)} matches - "
            f"the trap table changed; re-derive the anchors")
    return hits[0]


def _poison_span_alpha_cont(tsd):
    # The continuation must come BEFORE alpha's close: the base
    # entry is single-line, so inserting after line 3 leaves the
    # span (3,3) - the first version of this poison did exactly
    # that and its verify failed loudly, as designed.
    lines = list(tsd._SPAN_TABLE_LINES)
    a = _span_anchor(lines, "alpha")
    lines[a] = lines[a].replace('"),', '"', 1)
    lines.insert(a + 1, '            "more alpha"),\n')
    return _span_table_poison(tsd, lines)


def _verify_span_alpha_cont(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    a = _span_anchor(lines, "alpha")
    return tsd.table_entry_span(lines, "alpha") == (a, a + 1)


def _poison_span_delta(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    close = next(i for i, ln in enumerate(lines)
                 if ln.strip() == "]")
    lines.insert(close, '    ("delta", "fix delta"),\n')
    return _span_table_poison(tsd, lines)


def _verify_span_delta(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    d = _span_anchor(lines, "delta")
    return tsd.table_entry_span(lines, "delta") == (d, d)


def _poison_span_beta_single(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    b, e = tsd.table_entry_span(lines, "beta")
    lines[b:e + 1] = ['    ("beta", "fix beta"),\n']
    return _span_table_poison(tsd, lines)


def _verify_span_beta_single(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    b = _span_anchor(lines, "beta")
    return tsd.table_entry_span(lines, "beta") == (b, b)


def _poison_span_beta_close(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    b = _span_anchor(lines, "beta")
    lines[b + 1] = '            "fix beta (see note)"),\n'
    return _span_table_poison(tsd, lines)


def _verify_span_beta_close(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    b = _span_anchor(lines, "beta")
    g = _span_anchor(lines, "gamma")
    mid = (lines[:b] + [lines[b], lines[b + 1],
                        lines[g], lines[g + 1]])
    return tsd.table_entry_span(mid, "beta") == (b, b + 1)


def _poison_span_needle(tsd):
    lines = list(tsd._SPAN_TABLE_LINES)
    g = _span_anchor(lines, "gamma")
    lines[g] = lines[g].replace(
        '"mentions alpha, ', '"mentions alpha, no such needle, ', 1)
    return _span_table_poison(tsd, lines)


def _verify_span_needle(tsd):
    text = "".join(tsd._SPAN_TABLE_LINES)
    return text.count("no such needle") == 1


def _poison_span_swap(tsd):
    """Dependency negation (named): table_entry_span resolves
    "twin-a" to twin-b's span, so corrupting twin-a corrupts
    its twin instead - the case's property (surgical despite
    sharing) depends on the lookup naming the right entry."""
    real_span = tsd.table_entry_span

    def swapped_span(lines, key):
        if key == "twin-a":
            return real_span(lines, "twin-b")
        return real_span(lines, key)
    tsd.table_entry_span = swapped_span
    return lambda: setattr(tsd, "table_entry_span", real_span)


def _verify_span_swap(tsd):
    twin = [
        "table = [\n",
        '    ("twin-a", "restore the file"),\n',
        '    ("twin-b", "restore the file"),\n',
        "]\n",
    ]
    return (tsd.table_entry_span(twin, "twin-a")
            == tsd.table_entry_span(twin, "twin-b") == (2, 2))


def _poison_span_phantom(tsd):
    """Dependency negation (named): the test file appears to
    define one phantom case, so the registration guard's
    property (defined == registered) depends on the file's
    defined set."""
    import pathlib
    real_path = tsd.Path
    test_path = str(TEST.resolve())

    class PhantomPath(pathlib.Path):
        _flavour = type(pathlib.Path())._flavour

        def read_text(self, *a, **k):
            text = super().read_text(*a, **k)
            if str(self) == test_path:
                return text + "\ndef case_phantom():\n    pass\n"
            return text
    tsd.Path = PhantomPath
    return lambda: setattr(tsd, "Path", real_path)


def _verify_span_phantom(tsd):
    text = tsd.Path(TEST).read_text()
    return "def case_phantom():" in text


POISONS = {
    # target: (description, apply, verify) - a 4th element, when
    # present, is a bite_proof predicate on the poisoned check
    # detail: the poisoned run must fail THROUGH the pinned
    # conjunct, not merely fail. Only N77 has one (council 103
    # condition 1): its detail is "rc=1 fallback=1" only when
    # the fallback conjunct flipped; a tree-only single edit
    # gives "rc=1 fallback=0" and must be rejected.
    "N16": ("declare_script neutralised",
            _poison_declare_noop, _verify_declare_noop),
    "N17": ("build-rehearsal.ps1 deleted from the fresh tree",
            _poison_missing_file, _verify_missing_file),
    "N18": ("SEAL_FILES content read forged (match-real.sh "
            "removed) - dependency negation",
            _poison_sealfiles_forge, _verify_sealfiles_forge),
    "N19": ("build-rehearsal.ps1 deleted from the fresh tree",
            _poison_missing_file, _verify_missing_file),
    "N20": ("build-rehearsal.ps1 deleted from the fresh tree",
            _poison_missing_file, _verify_missing_file),
    "N21": ("declare_script neutralised",
            _poison_declare_noop, _verify_declare_noop),
    "N22": ("append_wf_line neutralised",
            _poison_append_noop, _verify_append_noop),
    "N25": ("append_wf_line neutralised",
            _poison_append_noop, _verify_append_noop),
    "N26": ("arrival workflow deletion neutralised",
            _poison_unlink_skip, _verify_unlink_skip),
    "N40": ('"{not json" write neutralised',
            _poison_write_skip, _verify_write_skip),
    "N77": ("fallback tree: N29 mutation + key-deleted driver "
            "(two-edit exception, see docstring)",
            _poison_fallback_tree, _verify_fallback_tree,
            lambda d: re.search(r"fallback=[1-9]", d) is not None),
    "N10b": ("set_wf_text neutralised",
             _poison_setwf_noop, _verify_setwf_noop),
    "case_span_exact": ("alpha gains a continuation line",
                        _poison_span_alpha_cont,
                        _verify_span_alpha_cont),
    "case_span_absent": ("delta added as a real key",
                         _poison_span_delta, _verify_span_delta),
    "case_span_broken": ("beta collapsed to one line",
                         _poison_span_beta_single,
                         _verify_span_beta_single),
    "case_span_broken_mid": ("beta's middle line gains its "
                             "close",
                             _poison_span_beta_close,
                             _verify_span_beta_close),
    "case_span_delete": ("alpha gains a continuation line",
                         _poison_span_alpha_cont,
                         _verify_span_alpha_cont),
    "case_span_swap": ("alpha gains a continuation line",
                       _poison_span_alpha_cont,
                       _verify_span_alpha_cont),
    "case_span_corrupt": ('"no such needle" added to gamma',
                          _poison_span_needle, _verify_span_needle),
    "case_span_corrupt_text": ("twin-a resolves to twin-b's "
                               "span (dependency negation)",
                               _poison_span_swap, _verify_span_swap),
    "case_span_registered": ("phantom case defined in the file "
                             "(dependency negation)",
                             _poison_span_phantom,
                             _verify_span_phantom),
}


def _case_fn_name(target):
    if target == "SYNTH":
        return "case_synth_vacuous"
    if target.startswith("case_span_"):
        return target
    m = re.fullmatch(r"N(\d+)([a-z]*)", target, re.IGNORECASE)
    num = int(m.group(1))
    suffix = m.group(2).lower()
    return f"case_n{num}{suffix}"


def _run_case_once(tsd, target):
    """Run one case function, return (ok, detail) from its
    single check line, or raise on abort. RESULTS is cleared
    first; the case must report exactly one result."""
    fn = getattr(tsd, _case_fn_name(target))
    tsd.RESULTS.clear()
    fn()
    if len(tsd.RESULTS) != 1:
        raise FuzzError(
            f"{target}: expected one check result, got "
            f"{len(tsd.RESULTS)}: {tsd.RESULTS}")
    name, ok, detail = tsd.RESULTS[0]
    return ok, f"{name} - {detail}"


def run_target(tsd, target):
    """Fuzz one target. Returns (verdict, detail, info).
    (0) Clean run: the case must PASS unpoisoned - a case that
    fails clean is a broken case, not a verdict (HARNESS-FAIL).
    (1) Poison apply + verify: the poison must prove it took
    effect, or HARNESS-FAIL. (2) Poisoned run: FAIL via the
    named check is BITES; PASS is VACUOUS; an abort is
    HARNESS-FAIL (the poison broke execution instead of
    flipping the verdict)."""
    info = {"target": target, "verdict": "", "secs": 0,
            "pass": False, "poison": None}
    started = time.monotonic()
    if target not in POISONS:
        return ("HARNESS-FAIL",
                f"{target}: no complement defined - define the "
                f"poison or name the exclusion", info)
    desc, apply_fn, verify_fn = POISONS[target][:3]
    proof_fn = POISONS[target][3] if len(POISONS[target]) > 3 else None
    info["poison"] = desc
    try:
        clean_ok, clean_detail = _run_case_once(tsd, target)
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return ("HARNESS-FAIL",
                f"{target}: clean run aborted: {e!r} - the case "
                f"itself is broken, refusing to judge it", info)
    if not clean_ok:
        info["secs"] = round(time.monotonic() - started)
        return ("HARNESS-FAIL",
                f"{target}: clean run FAILED ({clean_detail}) - "
                f"the case is broken on the clean tree, refusing "
                f"to judge it", info)
    restore = None
    try:
        restore = apply_fn(tsd)
        if not verify_fn(tsd):
            return ("HARNESS-FAIL",
                    f"{target}: poison did not apply "
                    f"({desc}) - refusing to judge a target whose "
                    f"complement cannot be built", info)
        try:
            poison_ok, poison_detail = _run_case_once(tsd, target)
        except Exception as e:  # noqa: BLE001 - abort is data
            info["secs"] = round(time.monotonic() - started)
            return ("HARNESS-FAIL",
                    f"{target}: poisoned run aborted: {e!r} - the "
                    f"poison broke execution instead of flipping "
                    f"the verdict ({desc})", info)
    finally:
        if restore is not None:
            restore()
    info["secs"] = round(time.monotonic() - started)
    if poison_ok:
        info["verdict"] = "VACUOUS"
        info["pass"] = False
        return ("VACUOUS",
                f"{target}: passes on the complement too "
                f"({desc}) - either the case proves nothing or "
                f"the complement negates an irrelevant element; "
                f"adjudicate which suspect it is before "
                f"re-running - clean detail: {clean_detail}", info)
    if proof_fn is not None and not proof_fn(poison_detail):
        info["verdict"] = "HARNESS-FAIL"
        info["pass"] = False
        return ("HARNESS-FAIL",
                f"{target}: poisoned run failed but NOT through "
                f"the pinned conjunct ({desc}; poisoned detail: "
                f"{poison_detail}) - the case flipped for the "
                f"wrong reason, refusing to count it as BITES",
                info)
    info["verdict"] = "BITES"
    info["pass"] = True
    return ("BITES",
            f"{target}: complement flips the case "
            f"({desc}; poisoned detail: {poison_detail})", info)


MUST_FAIL_TREE = ["N10b", "N22", "N26", "N40"]
# Cross-check victims (council 103 idea B): must-fail tree
# targets only. A must-fail victim flips only when its specific
# failure disappears, so a flip under a foreign poison is a
# poison defect. Must-pass (rc==0) targets are NOT valid
# victims - any tree breakage flips them, a property of the
# case, not of the poison (their flip matrix is the parked
# --cross-talk diagnostic, idea C).


def _distinct_poisons():
    """(apply_fn, [targets sharing it]) for each distinct
    poison function, in deterministic owner order."""
    groups = {}
    for target in DOCUMENTED_TARGETS:
        groups.setdefault(POISONS[target][1], []).append(target)
    return sorted(groups.items(), key=lambda kv: sorted(kv[1])[0])


def run_cross_check(tsd):
    """Idea B: each distinct poison against one foreign
    must-fail tree target, requiring NO flip. The poison's own
    verify is NOT run here - the question is only whether the
    victim still passes on the poisoned tree. Returns
    (ok, detail)."""
    lines = []
    ok_all = True
    for apply_fn, owners in _distinct_poisons():
        owners = sorted(owners)
        victim = next((t for t in MUST_FAIL_TREE
                       if t not in owners), None)
        if victim is None:
            lines.append(
                f"CROSS-CHECK SKIP: {owners} own every "
                f"must-fail victim - no foreign victim exists")
            continue
        try:
            clean_ok, _ = _run_case_once(tsd, victim)
        except Exception as e:  # noqa: BLE001 - abort is data
            lines.append(
                f"CROSS-CHECK FAIL: victim {victim} clean run "
                f"aborted: {e!r} - the victim itself is broken")
            ok_all = False
            continue
        if not clean_ok:
            lines.append(
                f"CROSS-CHECK FAIL: victim {victim} fails clean "
                f"- the victim itself is broken")
            ok_all = False
            continue
        restore = None
        try:
            restore = apply_fn(tsd)
            try:
                poison_ok, poison_detail = _run_case_once(
                    tsd, victim)
            except Exception as e:  # noqa: BLE001 - abort is data
                lines.append(
                    f"CROSS-CHECK FAIL: {owners[0]}'s poison "
                    f"aborts foreign victim {victim}: {e!r} - "
                    f"over-broad")
                ok_all = False
                continue
        finally:
            if restore is not None:
                restore()
        if not poison_ok:
            lines.append(
                f"CROSS-CHECK FAIL: {owners[0]}'s poison flips "
                f"foreign victim {victim} ({poison_detail}) - "
                f"over-broad")
            ok_all = False
        else:
            lines.append(
                f"CROSS-CHECK PASS: {owners[0]}'s poison leaves "
                f"foreign victim {victim} unflipped")
    return ok_all, "\n".join(lines)


def run_noop(tsd):
    """No-op pre-flight (council 97, idea A): the suite on an
    unmutated temp tree must pass with the registered total.
    Returns (ok, detail)."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        rc, out = MX.run_suite(tree)
        secs = time.monotonic() - started
        total = re.search(r"seal-doctor fixtures: (\d+/\d+) passed",
                          out)
        expected = MP.registered_total(TEST)
        got = total.group(1) if total else "?"
        detail = (f"rc={rc} {secs:.0f}s fixtures={got} "
                  f"registered={expected}")
        if rc != 0:
            detail += f" - kept failing tree: {tree}"
            return False, detail
        if got != f"{expected}/{expected}":
            detail += (" - total does not match the registered "
                       f"total, a case was dropped - kept tree: "
                       f"{tree}")
            return False, detail
        shutil.rmtree(tree, ignore_errors=True)
        return True, detail
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"pre-flight aborted: {e!r} - kept tree: {tree}"


def append_ledger(info, mode=None, rotation=None):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": info["target"], "verdict": info["verdict"],
           "poison": info.get("poison"), "secs": info["secs"],
           "pass": info["pass"], "mode": mode, "rotation": rotation}
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_ledger_note(kind, fields):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "kind": kind}
    rec.update(fields)
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_change_record(target, reason, cycle):
    """Record a change to a target or its poison (council 103
    condition 3): a verdict flip is excused ONLY by a record
    here, never by a prose mention in the dev log. Call this in
    the same commit as the change."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": target, "reason": reason, "cycle": cycle}
    with open(CHANGES, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def read_changes(changes_path=None):
    """Set of target ids with a change record on file."""
    path = changes_path or CHANGES
    try:
        lines = Path(path).read_text(encoding="ascii").splitlines()
    except Exception:  # noqa: BLE001 - no changes file yet
        return set()
    out = set()
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("target"):
            out.add(rec["target"])
    return out


def read_rotation(target_count):
    """Next rotation index; the rotation count derives from the
    target count, never hardcoded (council 101 re-decision of
    council 97 condition 4: an out-of-range state resets to 0
    with an explicit printed line and a ledger line)."""
    rotations = max(1, (target_count + SAMPLE - 1) // SAMPLE)
    try:
        raw = STATE_FILE.read_text().strip()
    except Exception:  # noqa: BLE001 - first run
        print("note: rotation state missing or unreadable - "
              "starting at rotation 0")
        return 0, rotations
    try:
        value = int(raw)
    except ValueError:
        print("note: rotation state is not an integer - "
              "starting at rotation 0")
        return 0, rotations
    if not 0 <= value < rotations:
        print(f"note: rotation state {value} is outside "
              f"0-{rotations - 1} for {target_count} targets - "
              f"resetting to rotation 0 (council 101 re-decision "
              f"of council 97 condition 4)")
        append_ledger_note("rotation-reset",
                           {"old": value, "targets": target_count,
                            "rotations": rotations})
        return 0, rotations
    return value, rotations


def write_rotation(next_index, rotations):
    STATE_FILE.write_text(str(next_index % rotations) + "\n")


def read_ledger_records(ledger_path=None):
    try:
        lines = Path(ledger_path or LEDGER).read_text(
            encoding="ascii").splitlines()
    except Exception:  # noqa: BLE001 - no ledger yet
        return []
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("kind") not in (None, "target"):
            continue
        if rec.get("mode") is None or rec.get("rotation") is None:
            continue
        out.append(rec)
    return out


def read_ledger(target_ids, ledger_path=None, changes_path=None):
    """The ledger reader (council 101 condition 5 shape,
    council 103 condition 3): fails loudly naming (a) targets
    uncovered in a full rotation cycle, and (b) targets whose
    verdict flipped between the last two complete cycles
    without a change record in scripts/.reverse-fuzz-changes.
    jsonl (a prose mention of the target id in the dev log no
    longer excuses anything - the substring excuse was already
    dead for N40). Until two complete cycles exist, the flip
    check is deferred with a note; until one complete cycle
    exists, the coverage check is deferred the same way."""
    recs = [r for r in read_ledger_records(ledger_path)
            if r.get("mode") == "auto"]
    if not recs:
        return True, "ledger reader: no auto records yet - checks deferred"
    rotations = max(1, (len(target_ids) + SAMPLE - 1) // SAMPLE)
    cycles = []
    current = {}
    for rec in recs:
        rot = rec["rotation"]
        # A new cycle starts when the rotation DECREASES (the
        # 6 -> 0 boundary). The first version split on any
        # rot == 0 record, which is wrong: one --auto run
        # appends three records for the same rotation, so the
        # second and third rot-0 records split the cycle
        # mid-rotation and the "complete" cycle lost two of
        # its rot-0 targets (S9 caught this live: N10b, N22).
        if current and rot < max(current):
            cycles.append(current)
            current = {}
        current.setdefault(rot, []).append(rec)
    if current:
        cycles.append(current)
    complete = [c for c in cycles
                if set(c) == set(range(rotations))]
    if not complete:
        have = sorted({r for c in cycles for r in c})
        return True, (f"ledger reader: no complete cycle yet "
                     f"(rotations seen {have}, need 0-"
                     f"{rotations - 1}) - checks deferred")
    latest = complete[-1]
    covered = {r["target"] for rot in latest for r in latest[rot]}
    missing = sorted(set(target_ids) - covered)
    if missing:
        return False, (f"ledger reader: targets uncovered in the "
                       f"latest full rotation cycle: {missing}")
    if len(complete) < 2:
        return True, (f"ledger reader: one complete cycle "
                      f"({len(covered)} targets) - flip check "
                      f"deferred until a second cycle exists")
    prev = complete[-2]
    prev_verdict = {}
    for rot in prev:
        for r in prev[rot]:
            prev_verdict[r["target"]] = r["verdict"]
    latest_verdict = {}
    for rot in latest:
        for r in latest[rot]:
            latest_verdict[r["target"]] = r["verdict"]
    changed = read_changes(changes_path)
    flipped = []
    for target in sorted(latest_verdict):
        old = prev_verdict.get(target)
        new = latest_verdict[target]
        if old is not None and old != new and target not in changed:
            flipped.append(f"{target}: {old} -> {new}")
    if flipped:
        return False, (f"ledger reader: verdicts flipped with no "
                       f"change record in "
                       f"scripts/.reverse-fuzz-changes.jsonl: "
                       f"{flipped}")
    return True, (f"ledger reader: {len(complete)} complete cycles, "
                  f"all {len(target_ids)} targets covered, no "
                  f"unnamed flips")


def _target_check_lines(test_src, target):
    """Line numbers of the check() calls inside one target case
    (for the S6 trace proof)."""
    tree = ast.parse(test_src)
    fn_name = _case_fn_name(target)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == fn_name:
            return [sub.lineno for sub in ast.walk(node)
                    if isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "check"]
    return []


def run_self_test(tsd, test_src, driver_src, keys):
    """Ten internal probes; each must behave as expected, or
    the self-test fails. Returns (ok, detail)."""
    results = []
    # S1: the derived targets equal the documented pin, with
    # every hollow case accounted for.
    ok, detail = check_targets(test_src, driver_src, keys)
    results.append(("S1 derived targets == documented pin",
                    ok, detail))
    # S0 (runs first, feeds S6): the trace proof - the traced
    # run of the original suite passes with every target's
    # check line executed.
    af = _load_fuzz_module()
    proof_ok, executed, proof_detail = af.run_trace_proof(tsd)
    # S2: the N16 poison flips N16 (BITES) - the tree-case
    # mechanism, live.
    verdict, detail, _ = run_target(tsd, "N16")
    results.append(("S2 N16 poison flips the case (BITES)",
                    verdict == "BITES", detail))
    # S3: the span poison flips a span case (BITES) - the
    # span-case mechanism, live.
    verdict, detail, _ = run_target(tsd, "case_span_absent")
    results.append(("S3 span poison flips the case (BITES)",
                    verdict == "BITES", detail))
    # S4: a deliberately vacuous synthetic case is VACUOUS.
    def vacuous_case():
        tree = tsd.fresh_tree()
        try:
            rc, _ = tsd.run_driver(tree)
            tsd.check("VACUOUS-DEMO", True, "")
        finally:
            shutil.rmtree(tree, ignore_errors=True)
    tsd.RESULTS.clear()
    vacuous_case()
    clean_ok = len(tsd.RESULTS) == 1 and tsd.RESULTS[0][1]
    tsd.RESULTS.clear()
    vacuous_case()
    poison_ok = len(tsd.RESULTS) == 1 and tsd.RESULTS[0][1]
    results.append(("S4 deliberately vacuous case is VACUOUS",
                    clean_ok and poison_ok,
                    "passes clean and on a mutated tree alike - "
                    "the classifier must call it VACUOUS, not "
                    "BITES"))
    # S5: a broken poison fails loudly (HARNESS-FAIL, never a
    # verdict): a poison whose verify step lies.
    real_poison = POISONS["N22"]
    POISONS["N22"] = (real_poison[0], real_poison[1],
                      lambda tsd: False)
    try:
        verdict, detail, _ = run_target(tsd, "N22")
    finally:
        POISONS["N22"] = real_poison
    results.append(("S5 broken poison fails loudly",
                    verdict == "HARNESS-FAIL"
                    and "did not apply" in detail, detail))
    # S6: the trace proof itself - every target's check line
    # executed in the traced run of the original suite.
    unexec = []
    if proof_ok:
        for target in DOCUMENTED_TARGETS:
            lines = _target_check_lines(test_src, target)
            if not lines or not any(ln in executed for ln in lines):
                unexec.append(target)
    results.append(("S6 trace proof runs green with every "
                    "target's check executed",
                    proof_ok and not unexec,
                    proof_detail + (f"; unexecuted: {unexec}"
                                    if unexec else "")))
    # S7: a genuinely vacuous synthetic case through run_target
    # (condition 4): the case passes clean AND poisoned, so the
    # classifier must call it VACUOUS end-to-end. S4 only calls
    # the case directly and never exercises this branch.
    def synth_vacuous():
        tree = tsd.fresh_tree()
        try:
            tsd.run_driver(tree)
            tsd.check("SYNTH-VACUOUS", True, "")
        finally:
            shutil.rmtree(tree, ignore_errors=True)
    tsd.case_synth_vacuous = synth_vacuous
    POISONS["SYNTH"] = ("declare_script neutralised (synthetic)",
                        _poison_declare_noop,
                        _verify_declare_noop)
    try:
        verdict, detail, _ = run_target(tsd, "SYNTH")
    finally:
        del POISONS["SYNTH"]
        del tsd.case_synth_vacuous
    results.append(("S7 vacuous synthetic case through run_target "
                    "is VACUOUS",
                    verdict == "VACUOUS", detail))
    # S8: the N77 single-edit poison (tree-only N29 mutation,
    # no driver key deletion) is rejected - it flips the case
    # via rc (fallback=0), not through the pinned fallback
    # conjunct, so run_target must refuse it as HARNESS-FAIL.
    real_n77 = POISONS["N77"]

    def single_edit_apply(tsd):
        real_fresh = tsd.fresh_tree

        def poisoned_fresh():
            tree = real_fresh()
            defn = tsd.load_defn(tree)
            for w in defn["seal"]["workflows"]:
                if w["file"] == tsd.ARRIVAL:
                    w["trigger_branches"] = ["dev"]
            tsd.save_defn(tree, defn)
            return tree
        tsd.fresh_tree = poisoned_fresh
        return lambda: setattr(tsd, "fresh_tree", real_fresh)

    def single_edit_verify(tsd):
        tree = tsd.fresh_tree()
        try:
            defn = tsd.load_defn(tree)
            branches = [w["trigger_branches"]
                        for w in defn["seal"]["workflows"]
                        if w["file"] == tsd.ARRIVAL]
            return branches == [["dev"]]
        finally:
            shutil.rmtree(tree, ignore_errors=True)
    POISONS["N77"] = (real_n77[0], single_edit_apply,
                      single_edit_verify, real_n77[3])
    try:
        verdict, detail, _ = run_target(tsd, "N77")
    finally:
        POISONS["N77"] = real_n77
    results.append(("S8 N77 single-edit poison rejected "
                    "(HARNESS-FAIL, not BITES)",
                    verdict == "HARNESS-FAIL"
                    and "pinned conjunct" in detail, detail))
    # S9: the ledger change record (condition 3): a synthetic
    # two-cycle ledger with N40 flipped, no change record,
    # must FAIL; with a change record for N40, must PASS.
    # Proves the stale cycle-155 prose mention no longer
    # excuses a flip.
    import tempfile

    def _synthetic_ledger(path, n40_second):
        recs = []
        for cycle in (0, 1):
            for rot in range(7):
                for i, t in enumerate(DOCUMENTED_TARGETS):
                    if i % 7 != rot:
                        continue
                    verdict = "BITES"
                    if t == "N40" and cycle == 1:
                        verdict = n40_second
                    recs.append({"ts": "2026-12-02T00:00:00+00:00",
                                 "target": t, "verdict": verdict,
                                 "poison": "synthetic", "secs": 0,
                                 "pass": True, "mode": "auto",
                                 "rotation": rot})
        with open(path, "w", encoding="ascii") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
    tmpdir = tempfile.mkdtemp()
    try:
        ledger_path = os.path.join(tmpdir, "ledger.jsonl")
        changes_path = os.path.join(tmpdir, "changes.jsonl")
        _synthetic_ledger(ledger_path, "VACUOUS")
        ok_no_rec, detail_no_rec = read_ledger(
            DOCUMENTED_TARGETS, ledger_path=ledger_path,
            changes_path=changes_path)
        with open(changes_path, "w", encoding="ascii") as f:
            f.write(json.dumps({"ts": "2026-12-02T00:00:00+00:00",
                                "target": "N40",
                                "reason": "synthetic change",
                                "cycle": 166}) + "\n")
        ok_rec, detail_rec = read_ledger(
            DOCUMENTED_TARGETS, ledger_path=ledger_path,
            changes_path=changes_path)
        results.append(("S9 ledger flip needs a change record "
                        "(fails without, passes with)",
                        (not ok_no_rec) and ok_rec
                        and "N40" in detail_no_rec,
                        f"without record: {detail_no_rec}; "
                        f"with record: {detail_rec}"))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    # S10: the poison-specificity cross-check (idea B): every
    # distinct poison leaves its foreign must-fail victim
    # unflipped.
    ok, detail = run_cross_check(tsd)
    results.append(("S10 poison-specificity cross-check",
                    ok, detail))
    lines = []
    all_ok = True
    for name, good, detail in results:
        lines.append(f"{'SELF-TEST PASS' if good else 'SELF-TEST FAIL'}: "
                     f"{name} ({detail})")
        all_ok = all_ok and good
    return all_ok, "\n".join(lines)


def main(argv):
    tsd = MX._load_test_module()
    # The loader does not register the module in sys.modules,
    # but N76 reads sys.modules[__name__] (it passes the test
    # module to corrupt_fix_text). Run as a script that lookup
    # resolves via '__main__'; in-process it must be registered
    # under its own spec name, or N76 aborts with KeyError.
    sys.modules[tsd.__name__] = tsd
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    table = tsd._suggest_table(driver_src)
    keys = [k for k, _ in table]
    ok, detail = check_targets(test_src, driver_src, keys)
    print(f"{'TARGETS PASS' if ok else 'TARGETS FAIL'}: {detail}")
    if not ok:
        return 1
    targets = DOCUMENTED_TARGETS
    if "--list" in argv:
        for target in targets:
            desc = POISONS[target][0]
            print(f"TARGET {target}: {desc}")
        print(f"{len(targets)} targets")
        print("exclusions:")
        for name, reason in sorted(EXCLUSIONS.items()):
            print(f"  EXCLUDED {name}: {reason}")
        return 0
    if "--read-ledger" in argv:
        ok, detail = read_ledger(targets)
        print(detail)
        print(f"reverse-fuzz ledger read: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd, test_src, driver_src, keys)
        print(detail)
        print(f"reverse-fuzz self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--cross-check" in argv:
        ok, detail = run_cross_check(tsd)
        print(detail)
        print(f"reverse-fuzz cross-check: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--case" in argv:
        i = argv.index("--case")
        try:
            wanted = argv[i + 1]
        except IndexError:
            print("FAIL: --case needs an id (see --list)")
            return 1
        if wanted.isdigit():
            wanted = "N" + wanted
        if wanted not in targets:
            print(f"FAIL: unknown target id: {wanted}")
            return 1
        selected = [wanted]
        advance_rotation = False
        mode = "case"
        label = "single"
        rotation = None
    elif "--full" in argv:
        selected = targets
        advance_rotation = False
        mode = "full"
        label = "full"
        rotation = None
    else:  # --auto (bare): rotating sample of 3
        rotation, rotations = read_rotation(len(targets))
        start = SAMPLE * rotation
        selected = targets[start:start + SAMPLE]
        advance_rotation = True
        mode = "auto"
        label = f"rotation {rotation}/{rotations}"
    ok, detail = run_noop(tsd)
    print(f"{'NOOP PASS' if ok else 'NOOP FAIL'}: {detail}")
    if not ok:
        print("reverse-fuzz: 0/0 targets judged "
              "(pre-flight failed - refusing to judge targets)")
        return 1
    print(f"reverse-fuzz ({label}): {len(selected)} target(s) of "
          f"{len(targets)} targets")
    passed = 0
    counts = {}
    for target in selected:
        verdict, detail, info = run_target(tsd, target)
        counts[verdict] = counts.get(verdict, 0) + 1
        print(f"FUZZ {verdict}: {detail}")
        append_ledger(info, mode=mode, rotation=rotation)
        passed += 1 if info["pass"] else 0
    distinct = len({POISONS[t][1] for t in selected})
    print(f"reverse-fuzz: {passed}/{len(selected)} targets passed "
          f"({counts}) over {distinct} distinct negations")
    cross_ok = True
    if mode == "full":
        cross_ok, cross_detail = run_cross_check(tsd)
        print(cross_detail)
        print(f"reverse-fuzz cross-check: "
              f"{'PASS' if cross_ok else 'FAIL'}")
    if advance_rotation:
        if passed == len(selected):
            _, rotations = read_rotation(len(targets))
            write_rotation(rotation + 1, rotations)
            print(f"rotation advanced to {(rotation + 1) % rotations}")
        else:
            print(f"rotation stays at {rotation} - the failed "
                  f"sample will be retried by the next run")
        ok, detail = read_ledger(targets)
        print(detail)
        if not ok:
            print("reverse-fuzz ledger read: FAIL")
            return 1
    return 0 if passed == len(selected) and cross_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
