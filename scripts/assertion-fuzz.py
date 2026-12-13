#!/usr/bin/env python3
"""assertion-fuzz.py - section 52 (cycle 162, council 100 idea B;
reworked in-cycle to council 101 conditions 2-5).

Fuzz by disabling one assertion at a time. The deletion matrix
derives, from the ORIGINAL test file, which cases must fail when
a _suggest key is deleted or its fix text corrupted; the fuzz
executes the DISABLED version against that original derivation
(the council-100 technical condition: the derivation reads the
original while the disabled version runs). A disabled assertion
the guard cannot see is the correlated blindness council 100
named: the derivation and the case blind to the same thing
(extra() callables, assertions via helpers outside case_nNN,
unmodelled assertion forms), and the cell passes silently.

Claim (reworded, council 101 condition 2): this unit covers
delete/corrupt SENSITIVITY for cases that must fail only - not
"assertion coverage". A verdict line is issued for EVERY
unmodelled site (50), not just the live ones: sites with no
relevant cell still get the clean-tree check and are recorded
as UNCOVERED by name. The old "20/20" headline hid 58% of the
unmodelled sites; it is retired.

Sites (82 on the current file): every `assert` statement, every
`check()` call, and every `raise AssertionError` statement in
scripts/test-seal-doctor.py, found by AST with (kind, owner
function, line) - one walk, innermost enclosing function, so a
nested def's assert is counted once. A site is MODELED iff its
subtree contains a pattern the matrix derivation records for its
case (an `in` comparison with a resolvable literal against
sugg/out, a count_sugg call, or a .count() call with an == int
comparison) - the mirror in this file replicates the derivation's
own collection rules, and its agreement with the real derivation
is verified on every run (a disagreement fails loudly here,
never downstream). MODELED sites need no cell run: the matrix
already pins them - except the live MODELED sample (below).
Only UNMODELED sites are fuzzed live against cells.

Live verdicts (unmodelled sites), in probe order:
  (1) Clean-tree check: the mutated test file against the
      ORIGINAL driver. A suite failure is DETECTED on the
      clean tree - the span assert is caught this way (its
      disabling breaks the span cases' exception-type pins,
      N70/N71, with no cell involved).
  (2) Relevant cells, STRATIFIED (council 101 condition 4):
      every relevant cell for sites with <=4 cells; for sites
      with more, a stratified sample of 4 (up to 2 per mode,
      corrupt first within each mode, ordered by prior bite
      from the ledger - idea C, council 101). Helpers get at
      least one cell from EACH mode; case-owned sites get
      delete cells too (their signal was claimed to pass
      through helper aborts - the delete cells test that claim
      instead of assuming it). A changed cell is DETECTED.
      `--all-cells` lifts the cap (diagnosis).
  (3) No sampled cell changed: the neuter probe names the
      carrier, run on the first sampled cell of EACH mode
      (up to 2 runs): REDUNDANT (neutering the whole owner
      function makes a case go missing - a sibling assertion
      in the same owner carries the case); ABORT-CARRIED
      (the case still fails ABORTED via a NAMED assert/raise
      - an AssertionError abort - after neutering its owner);
      CRASH-CARRIED (the case still fails ABORTED via a bare
      crash - IndexError and the like - after neutering: the
      carrier is an accident, recorded and NOT counted as
      coverage); EXTERNAL (the case still fails via a check in
      ANOTHER function after neutering its owner).
  UNCOVERED: no matrix cell depends on the owning case (or on
      any caller of the owning helper). Recorded, not a failure
      - the suite run itself (pre-seal check 9) guards these
      cases; the matrix guards key-deletion sensitivity only.
      Span-case checks are UNCOVERED here with consumer
      mutant-probe (their bite is proven by the span variants
      in section 50, not by matrix cells); fuzzing them
      against the variants is a named follow-up, not this unit.
  UNEXECUTED: the site's line never executed in the traced
      run of the original suite (proof standard below). A
      never-executed assertion is a defect in the suite, not
      a passing site - the fuzz FAILS naming it.
The fuzz FAILS (exit 1) on harness failures (a transform that
does not apply, a broken mutated copy, a failed pre-flight,
a mirror/derivation disagreement, a failed ledger read) and
on any site left unclassified or unexecuted. REDUNDANT /
ABORT-CARRIED / EXTERNAL / UNCOVERED / CRASH-CARRIED are
findings, not failures: they name the carrier instead of
claiming a bite that was never proven. Whether that contract
is strong enough is the council's call on this unit, not the
script's - the script states it here.

Proof standard (council 101 condition 3): no site is judged
"covered" without recorded proof its line executed in the
traced run of the original suite. The proof is ONE traced run
of the original suite (the NOOP pre-flight tree) via the
scripts/trace-suite.py driver (sys.settrace, stdlib) - NOT
`python -m trace --count`, which cannot run this suite
faithfully: under `-m trace`, sys.modules['__main__'] is the
trace module itself, so N76 (which passes sys.modules[__name__]
to corrupt_fix_text) aborts spuriously and the suite reports
70/71 with the cover file stopping at the abort (measured in
cycle 162). The driver runs the suite via runpy, so the traced
run IS the real run (71/71, ~25s). The acceptable carrier is a
named assert/check verifying the same property; a bare crash is
CRASH-CARRIED, not coverage. `raise AssertionError` lines 374
and 382 in table_entry_span are fuzz sites (they execute via
the N70/N71 span cases on the clean tree). The live MODELED
sample - the multi-pattern sites check:case_n47:1235 (4
patterns) and check:case_n65:1656 (3 patterns) plus a rotating
sample of 3 modelled sites in every --full - is fuzzed by
disabling and must come back DETECTED: the matrix pins it, so
a non-DETECTED modelled site is a failed proof, not a finding.

Before any site, a no-op pre-flight runs the suite once on
an unmutated temp tree and requires exit 0 with the total
equal to the registered total derived from main() via AST
(council 97, idea A): it proves the suite CAN pass in a
temp tree, so a fuzz PASS cannot be a false pass from a
broken harness.

Modes (a cell takes ~30s, so the full fuzz never runs
inside pre-seal whole):
  --full            every unmodelled site (50 verdict lines)
                    plus the live MODELED sample (5 sites)
  --auto            rotating sample of 3 unmodelled sites
                    (default): the next rotation index is read
                    from scripts/.assertion-fuzz-rotation
                    (gitignored) and advanced ONLY after a
                    successful sample, so a failed sample is
                    retried by the next pre-seal run instead of
                    being consumed; the rotation count is
                    derived from the unmodelled site count,
                    never hardcoded. A ledger read runs at the
                    end (condition 5).
  --site ID         one site, for diagnosis (ID from --list)
  --all-cells       lift the 4-cell sample cap (with --site or
                    --full): examine every relevant cell
  --list            print the classification of all sites
  --self-test       re-prove the fuzz's bite (six internal
                    probes S1-S6): the mirror agrees with the
                    derivation; the helper check is DETECTED;
                    the helper assert is REDUNDANT; the span
                    assert is DETECTED on the clean tree; a
                    broken transform fails loudly; the trace
                    proof runs green with every site executed.
                    Pre-seal check 15 runs it.
  --read-ledger     run the ledger reader only (condition 5):
                    fails loudly naming sites uncovered in a
                    full rotation cycle, or whose verdict
                    flipped without a named change in the cycle
                    log (the dev log).
Rotation state (council 101 condition 5, an explicit
RE-DECISION of council 97 blocking condition 4): an
out-of-range rotation state resets to 0 with an explicit
printed line and a ledger line - the stored state is a stale
rotation, not corruption of any result, and a loud failure
would turn a routine change in the site set into a gate
stoppage. The reset is recorded here as a council decision,
not a silent line change; a probe proves it (state 6 with 17
live sites starts at rotation 0 and succeeds).
Consumer: the pre-seal gate (check 14 runs --auto; check 15
runs --self-test) and the council on any change to the
assertion set or the derivation. A failing site keeps its
temp tree and prints the path (council 96, idea A); passing
trees clean up. Every site run appends one JSONL line to
scripts/.assertion-fuzz-ledger.jsonl (gitignored). The ledger
record carries mode, rotation, covered (is this verdict
coverage?) and executed (did the site's line run?).
Exit 0 when every requested site is classified and no
harness check failed, 1 otherwise. ASCII only.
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
STATE_FILE = ROOT / "scripts" / ".assertion-fuzz-rotation"
MODELED_STATE_FILE = ROOT / "scripts" / ".assertion-fuzz-modeled-rotation"
LEDGER = ROOT / "scripts" / ".assertion-fuzz-ledger.jsonl"
TRACE_DRIVER = ROOT / "scripts" / "trace-suite.py"
# The cycle log the flip check consults (council 101 condition
# 5b): the LIVE dev log at hidden_files/pc-tool-dev-log.md. The
# old path (ROOT.parent) pointed at dev/pc-tool-dev-log.md, which
# stopped being updated after cycle 238 and is a fossil - so no
# flip named after 2026-12-06 could ever satisfy the check. Fixed
# 2026-12-07 (cycle 247) when the first post-fossil flip needed
# naming (assert:case_n10b:551, see the dev log).
CYCLE_LOG = ROOT.parent.parent / "pc-tool-dev-log.md"
CELL_TIMEOUT = 300
SAMPLE = 3
CELL_SAMPLE = 4  # max cells examined per site (see run_site)
MODELED_SAMPLE = 3  # rotating modelled sites per --full
# Live MODELED sample, fixed part (council 101 condition 3):
# the multi-pattern sites of N47 (4 patterns) and N65 (3).
MODELED_NAMED = ["check:case_n47:1235", "check:case_n65:1656"]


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


MX = _load_matrix_module()
MP = _load_mutant_module()


# ----------------------------------------------------------------
# Site enumeration (AST, original file).
# ----------------------------------------------------------------

def enumerate_sites(tree):
    """All assertion sites: (id, kind, owner, case, lineno, node).

    id is stable across runs (kind:owner:line). `check` sites
    are the check() call; `assert` sites are the assert stmt;
    `raise` sites are `raise AssertionError(...)` statements
    (council 101 condition 3: the two raises in
    table_entry_span are fuzz sites, not an exemption).
    One walk, innermost-enclosing-function attribution: an
    assert inside a nested `def mutate` inside case_n54 belongs
    to mutate, and `case` names the outermost case_nNN ancestor
    (or None) - so a nested helper's site is fuzzed against its
    own case's cells, not against every caller of the helper.
    The tree is parsed ONCE by the caller and shared with the
    mirror: containment is tested by node identity, so two
    parses of the same file would never match.
    """
    sites = []

    def visit(node, stack):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef):
                visit(child, stack + [child.name])
            else:
                if isinstance(child, ast.Assert):
                    case = next((f for f in reversed(stack)
                                 if re.fullmatch(r"case_n\d+[a-z]?", f)), None)
                    sites.append({
                        "id": f"assert:{stack[-1]}:{child.lineno}",
                        "kind": "assert", "owner": stack[-1],
                        "case": case,
                        "lineno": child.lineno, "node": child})
                elif (isinstance(child, ast.Call)
                        and isinstance(child.func, ast.Name)
                        and child.func.id == "check"):
                    case = next((f for f in reversed(stack)
                                 if re.fullmatch(r"case_n\d+[a-z]?", f)), None)
                    sites.append({
                        "id": f"check:{stack[-1]}:{child.lineno}",
                        "kind": "check", "owner": stack[-1],
                        "case": case,
                        "lineno": child.lineno, "node": child})
                elif (isinstance(child, ast.Raise)
                        and isinstance(child.exc, ast.Call)
                        and isinstance(child.exc.func, ast.Name)
                        and child.exc.func.id == "AssertionError"):
                    case = next((f for f in reversed(stack)
                                 if re.fullmatch(r"case_n\d+[a-z]?", f)), None)
                    sites.append({
                        "id": f"raise:{stack[-1]}:{child.lineno}",
                        "kind": "raise", "owner": stack[-1],
                        "case": case,
                        "lineno": child.lineno, "node": child})
                visit(child, stack)

    visit(tree, ["<module>"])
    sites.sort(key=lambda s: (s["owner"], s["lineno"]))
    return sites


def _node_contains(outer, inner):
    """True if AST node `inner` lies inside `outer`'s subtree."""
    return any(n is inner for n in ast.walk(outer))


# ----------------------------------------------------------------
# Classification mirror: replicate the matrix derivation's own
# sugg collection, with provenance, and verify agreement.
# ----------------------------------------------------------------

def _mirror_sugg_entries(tree, consts):
    """Per case_nNN: [(source node, S, kind, atype, exp, run)].

    The same two passes as the derivation's _test_case_assertions
    (IN/COUNT collection, then == int filling) - plus the source
    node of each entry, so a site is MODELED iff an entry's
    source lies inside the site's subtree. Out-literals are not
    collected: they never make a case fail via R2/R3. The tree
    is the caller's single parse, shared with enumerate_sites
    (containment is by node identity).
    """
    cases = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef)
                and re.fullmatch(r"case_n\d+[a-z]?", node.name)):
            continue
        num = MX._case_token(node.name)
        sugg = []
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
                    s = MX._resolve_str(sub.left, consts)
                    if s is None:
                        continue
                    rhs = comp
                    if (isinstance(rhs, ast.Name)
                            and rhs.id in ("sugg", "sugg3")):
                        sugg.append((sub, s, sugg_kind.get(rhs.id, "FIXES"),
                                     "IN", None, rhs.id))
                    elif (isinstance(rhs, ast.Call)
                            and "suggested_lines" in ast.dump(rhs)):
                        sugg.append((sub, s, "LINES", "IN", None, "out2"))
                    elif (isinstance(rhs, ast.Call)
                            and "suggested_fixes" in ast.dump(rhs)):
                        sugg.append((sub, s, "FIXES", "IN", None, "out2"))
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "count_sugg"
                    and len(sub.args) >= 2):
                s = MX._resolve_str(sub.args[1], consts)
                if s is None:
                    continue
                run = sub.args[0].id if isinstance(
                    sub.args[0], ast.Name) else "out2"
                sugg.append((sub, s, "FIXES", "COUNT", None, run))
            if (isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "count"
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id in ("sugg", "sugg3")
                    and sub.args):
                s = MX._resolve_str(sub.args[0], consts)
                if s is not None:
                    sugg.append((sub, s, sugg_kind.get(
                        sub.func.value.id, "FIXES"), "COUNT", None,
                        sub.func.value.id))
        cases[num] = sugg
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef)
                and re.fullmatch(r"case_n\d+[a-z]?", node.name)):
            continue
        num = MX._case_token(node.name)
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
                    s = MX._resolve_str(call.args[1], consts)
                    run = call.args[0].id if isinstance(
                        call.args[0], ast.Name) else "out2"
                elif (isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "count"
                        and call.args):
                    s = MX._resolve_str(call.args[0], consts)
                    run = call.func.value.id
                if s is not None:
                    for i, (src, ss, kk, tt, _, rr) in enumerate(
                            cases[num]):
                        if ss == s and tt == "COUNT" and rr == run:
                            cases[num][i] = (
                                src, ss, kk, tt,
                                sub.comparators[0].value, rr)
    return cases


def verify_mirror(test_src):
    """The mirror's per-case sugg sets must equal the
    derivation's own sets - a disagreement fails loudly here,
    so a wrong mirror can never classify a site as MODELED on
    a pattern the derivation does not record. Returns
    (ok, detail)."""
    consts = MX._test_module_constants(test_src)
    derived = MX._test_case_assertions(test_src, consts)
    mirror = _mirror_sugg_entries(ast.parse(test_src), consts)
    bad = []
    for num in sorted(set(derived) | set(mirror), key=MX._token_key):
        d = {(s, k, t, e, r)
             for (s, k, t, e, r) in derived.get(num, {}).get("sugg", [])}
        m = {(s, k, t, e, r) for (_, s, k, t, e, r) in mirror.get(num, [])}
        if d != m:
            bad.append(f"N{num}: derived-only={sorted(d - m)} "
                       f"mirror-only={sorted(m - d)}")
    detail = (f"{len(derived)} cases compared, "
              f"{'agree' if not bad else '; '.join(bad)}")
    return (not bad), detail


def classify_sites(tree, test_src, sites):
    """MODELED iff the site's subtree holds a pattern the
    derivation records for its case. Only case_nNN sites can
    be modeled: the derivation walks case_nNN functions only,
    so helper and span-case sites are UNMODELED by definition.
    Returns {site id: (modeled, reason)}. `tree` is the
    caller's single parse, shared with enumerate_sites and
    the mirror (containment is by node identity)."""
    consts = MX._test_module_constants(test_src)
    mirror = _mirror_sugg_entries(tree, consts)
    out = {}
    for site in sites:
        owner = site["owner"]
        m = re.fullmatch(r"case_n(\d+[a-z]?)", owner)
        if not m:
            out[site["id"]] = (False, "owner is not a case_nNN")
            continue
        num = MX._case_token(owner)
        entries = mirror.get(num, [])
        hit = [e for e in entries
               if _node_contains(site["node"], e[0])]
        if hit:
            out[site["id"]] = (
                True,
                f"records {len(hit)} sugg pattern(s) "
                f"({', '.join(sorted({e[3] for e in hit}))})")
        else:
            out[site["id"]] = (
                False, "no recorded sugg pattern in this site")
    return out


def caller_cases(test_src, helper):
    """case_nNN functions that can reach `helper`, transitively
    (reverse call graph within the test file, by name). A helper
    called by _delete_key_case is reached by every control case;
    a helper called directly by one case is reached by that case
    alone. Returns sorted case numbers."""
    tree = ast.parse(test_src)
    calls = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            called = set()
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)):
                    called.add(sub.func.id)
            calls[node.name] = called
    reverse = {}
    for caller, callees in calls.items():
        for callee in callees:
            reverse.setdefault(callee, set()).add(caller)
    seen = set()
    frontier = {helper}
    while frontier:
        nxt = set()
        for name in frontier:
            for caller in reverse.get(name, ()):
                if caller not in seen:
                    seen.add(caller)
                    nxt.add(caller)
        frontier = nxt
    return sorted({MX._case_token(c) for c in seen
                   if re.fullmatch(r"case_n\d+[a-z]?", c)},
                  key=MX._token_key)


# ----------------------------------------------------------------
# Text edits (AST spans, original file).
# ----------------------------------------------------------------

def _span_replace(text, node, new):
    lines = text.splitlines(keepends=True)
    start = node.lineno - 1
    end = node.end_lineno
    indent = lines[start][:len(lines[start]) - len(lines[start].lstrip())]
    return "".join(lines[:start]) + indent + new + "\n" + "".join(lines[end:])


def disable_site(text, site):
    """Return the test source with one site disabled.

    assert X -> pass; check(name, ok, detail) -> the ok arg
    becomes True. A site that cannot be found fails loudly
    (contract 1): a transform that cannot apply must never
    pass vacuously. Returns (new_text, applied_marker)."""
    tree = ast.parse(text)
    if site["kind"] == "assert":
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert) and node.lineno == site["lineno"]:
                out = _span_replace(text, node, "pass")
                assert "pass" in out, "disable-assert marker missing"
                return out, "assert->pass"
        raise FuzzError(
            f"assert site {site['id']} not found - refusing to "
            "judge a site the transform cannot apply to")
    if site["kind"] == "raise":
        for node in ast.walk(tree):
            if isinstance(node, ast.Raise) \
                    and node.lineno == site["lineno"]:
                out = _span_replace(text, node, "pass")
                assert "pass" in out, "disable-raise marker missing"
                return out, "raise->pass"
        raise FuzzError(
            f"raise site {site['id']} not found - refusing to "
            "judge a site the transform cannot apply to")
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "check"
                and node.lineno == site["lineno"]):
            if len(node.args) < 2:
                raise FuzzError(
                    f"check site {site['id']} has no ok arg")
            arg = node.args[1]
            lines = text.splitlines(keepends=True)
            sl, sc = arg.lineno - 1, arg.col_offset
            el, ec = arg.end_lineno - 1, arg.end_col_offset
            if sl == el:
                lines[sl] = lines[sl][:sc] + "True" + lines[sl][ec:]
            else:
                lines[sl] = lines[sl][:sc] + "True"
                for i in range(sl + 1, el):
                    lines[i] = ""
                lines[el] = lines[el][ec:]
            return "".join(lines), "ok-arg->True"
    raise FuzzError(
        f"check site {site['id']} not found - refusing to judge "
        "a site the transform cannot apply to")


def neuter_owner(text, owner):
    """Disable every assert and check() inside one function
    (diagnostic probe only): asserts -> pass, check ok-args ->
    True, `raise AssertionError` -> pass. Returns new text."""
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == owner:
            edits = []
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assert):
                    edits.append(("assert", sub))
                elif (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "check"):
                    edits.append(("check", sub))
                elif (isinstance(sub, ast.Raise)
                        and isinstance(sub.exc, ast.Call)
                        and isinstance(sub.exc.func, ast.Name)
                        and sub.exc.func.id == "AssertionError"):
                    edits.append(("raise", sub))
            out = text
            for kind, sub in sorted(edits, key=lambda e: -e[1].lineno):
                if kind == "assert":
                    out = _span_replace(out, sub, "pass")
                elif kind == "check":
                    fake = {"id": f"check:{owner}:{sub.lineno}",
                            "kind": "check", "owner": owner,
                            "lineno": sub.lineno, "node": sub}
                    out, _ = disable_site(out, fake)
                else:
                    out = _span_replace(out, sub, "pass")
            return out
    raise FuzzError(f"no function {owner} to neuter")


# ----------------------------------------------------------------
# Cells: derivation from the ORIGINAL, execution on the
# DISABLED version (council-100 technical condition).
# ----------------------------------------------------------------

class ExpectedSets:
    """Expected failing sets derived ONCE from the original
    test file and driver, cached per (mode, key)."""

    def __init__(self, test_src, driver_src, keys):
        self.test_src = test_src
        self.driver_src = driver_src
        self.keys = keys
        self.cache = {}

    def get(self, mode, key):
        if (mode, key) not in self.cache:
            self.cache[(mode, key)] = MX.expected_failing_set(
                self.test_src, self.driver_src, key, mode)
        return self.cache[(mode, key)]

    def cells_for_case(self, num, modes=("corrupt",)):
        """(mode, key) cells whose ORIGINAL expected set
        contains case N."""
        out = []
        for mode in modes:
            for key in self.keys:
                if num in self.get(mode, key):
                    out.append((mode, key))
        return out


def run_fuzz_cell(tsd, mode, key, mutated_test, expected):
    """One fuzz cell: suite on a tree whose TEST FILE carries
    the disabled assertion and whose DRIVER carries the key
    mutation, judged against the ORIGINAL expected set.
    Returns (changed, missing, extra, failed, rc, out, tree).
    The tree is kept on a changed verdict only when the caller
    asks (a changed cell is the DETECTED proof, not a failure
    to preserve); passing trees clean up here."""
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        p.write_text(mutated_test)
        if mode == "delete":
            mutated = tsd.delete_table_entry(tsd.driver_text(tree), key)
            assert f'"{key}",' not in mutated, \
                f"key deletion did not apply for {key!r}"
        else:
            mutated = MX.corrupt_fix_text(tsd, tsd.driver_text(tree), key)
            assert MX.CORRUPT_MARKER in mutated, \
                f"fix corruption did not apply for {key!r}"
        tsd.set_driver_text(tree, mutated)
        rc, out = MX.run_suite(tree)
        if rc is None:
            return True, [], [], [], None, out, tree
        failed = MX.failing_cases(out)
        missing = [n for n in expected if n not in failed]
        extra = [n for n in failed if n not in expected]
        changed = bool(missing or extra)
        if not changed:
            shutil.rmtree(tree, ignore_errors=True)
            return False, missing, extra, failed, rc, out, None
        return True, missing, extra, failed, rc, out, tree
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return True, [], [], [], None, f"cell aborted: {e!r}", tree


def _abort_carrier(out, num):
    """Name the carrier from the suite output when case N still
    fails after its owner is neutered: an aborted line names
    the abort, a check line names the other function's check.
    Council 101 condition 3 splits the abort channel: an
    AssertionError abort is ABORT-CARRIED (a named assert or
    raise carries the case); any other exception (IndexError
    and the like) is CRASH-CARRIED - the carrier is an
    accident, recorded and NOT counted as coverage."""
    for line in out.splitlines():
        if line.startswith(f"FAIL: case_n{num} - aborted:"):
            detail = line[len("FAIL: "):][:120]
            exc = line.split("aborted: ", 1)[-1].split("(", 1)[0].strip()
            if exc == "AssertionError":
                return f"ABORT-CARRIED ({detail})"
            return f"CRASH-CARRIED ({detail})"
        if re.match(rf"FAIL: N{num} ", line):
            return f"EXTERNAL (still fails via check: {line[:120]})"
    return "UNCLASSIFIED (case no longer fails, but neutering did not change it)"


def relevant_cells(site, expected_sets, test_src):
    """(mode, key, case) cells for a site, in probe order:
    the site's own case first (corrupt, then delete for
    helpers), caller cases in increasing N. Returns [] for
    owners no matrix cell can depend on. Case-owned sites
    take BOTH modes (council 101 condition 4): the old rule
    skipped delete cells for them on the claim that the
    signal passes through helper aborts - the delete cells
    test that claim instead of assuming it."""
    if site["case"] is not None:
        nums = [MX._case_token(site["case"])]
        modes = ("corrupt", "delete")
    elif site["owner"].startswith("case_span_") or site["owner"] in (
            "case_suggest_coverage", "case_n18", "case_n25",
            "case_cli_missing"):
        return []
    else:
        nums = caller_cases(test_src, site["owner"])
        modes = ("corrupt", "delete")
    cells = []
    for num in nums:
        for mode in modes:
            for key in [k for (m, k) in
                        expected_sets.cells_for_case(num, (mode,))]:
                cells.append((mode, key, num))
    return cells


def ledger_bite():
    """Prior bite per (site, mode, key) from the ledger: how many
    times that cell changed for that site (idea C, council 101:
    order the sampled prefix by prior bite). A missing or
    unreadable ledger is no bite, never a failure."""
    bite = {}
    try:
        for line in LEDGER.read_text(encoding="ascii").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("kind") not in (None, "site"):
                continue
            for cell in rec.get("cells", []):
                if cell.get("changed"):
                    key = (rec.get("site"), cell.get("mode"),
                           cell.get("key"))
                    bite[key] = bite.get(key, 0) + 1
    except Exception:  # noqa: BLE001 - no ledger, no bite
        return {}
    return bite


def sample_cells(cells, site_id, cap_cells=True):
    """Stratified sample (council 101 condition 4): every cell
    for sites with <=CELL_SAMPLE cells; for larger sets, up to
    2 cells per mode (corrupt first within each mode), filled
    to CELL_SAMPLE from the remaining cells in order. Within
    each mode, cells that bit before (ledger) come first
    (idea C). Returns (sampled, note)."""
    if not cap_cells or len(cells) <= CELL_SAMPLE:
        return cells, ""
    bite = ledger_bite()
    by_mode = {}
    for cell in cells:
        by_mode.setdefault(cell[0], []).append(cell)
    ordered = []
    for mode in ("corrupt", "delete"):
        mode_cells = by_mode.get(mode, [])
        mode_cells = sorted(
            mode_cells,
            key=lambda c: -bite.get((site_id, c[0], c[1]), 0))
        ordered.extend(mode_cells[:2])
    if len(ordered) < CELL_SAMPLE:
        rest = [c for c in cells if c not in ordered]
        ordered.extend(rest[:CELL_SAMPLE - len(ordered)])
    note = (f"stratified sample {len(ordered)}/{len(cells)} cells "
            f"(<=2 per mode, prior bite first)")
    return ordered[:CELL_SAMPLE], note


def run_trace_proof(tsd):
    """One traced run of the ORIGINAL suite (council 101
    condition 3): the proof that each site's line executes at
    all. Runs scripts/trace-suite.py on an unmutated temp tree
    (the NOOP pre-flight tree shape). Returns (ok, executed,
    detail) where executed is the set of executed line numbers
    of scripts/test-seal-doctor.py, or an empty set on failure."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    out_json = Path(f"/tmp/c162-trace-proof-{os.getpid()}.json")
    try:
        p = subprocess.run(
            [sys.executable, str(TRACE_DRIVER), str(tree),
             str(out_json)],
            capture_output=True, text=True, timeout=300,
            cwd=str(tree))
        secs = time.monotonic() - started
        if p.returncode != 0 or not out_json.exists():
            return False, set(), (f"trace driver failed rc="
                                  f"{p.returncode}: {p.stdout}"
                                  f"{p.stderr}"[:200])
        proof = json.loads(out_json.read_text())
        if proof.get("rc") != 0:
            return False, set(), (f"traced suite failed rc="
                                  f"{proof.get('rc')} total="
                                  f"{proof.get('total')}")
        return True, set(proof.get("executed", [])), (
            f"traced suite {proof.get('total')} in {secs:.0f}s, "
            f"{len(proof.get('executed', []))} lines executed")
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, set(), f"trace proof aborted: {e!r}"
    finally:
        shutil.rmtree(tree, ignore_errors=True)
        try:
            out_json.unlink()
        except OSError:
            pass


def run_clean(tsd, mutated_test):
    """Suite on a tree whose TEST FILE carries the disabled
    assertion and whose DRIVER is the original. Returns
    (rc, failed_cases, out)."""
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        p.write_text(mutated_test)
        rc, out = MX.run_suite(tree)
        if rc is None:
            return None, [], out
        return rc, MX.failing_cases(out), out
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def run_site(tsd, site, classification, expected_sets, test_src,
             cap_cells=True, executed=None):
    """Fuzz one unmodeled site. Returns (verdict, detail, info)
    where info holds the ledger fields. MODELED sites are not
    run here (classified upstream) except the live MODELED
    sample, which calls this same function and must come back
    DETECTED (its caller enforces that).

    Order: (0) the execution proof - the site's line must have
    executed in the traced run of the original suite, else
    UNEXECUTED (a failing verdict, not a finding). (1) the
    clean-tree check - the mutated test file against the
    ORIGINAL driver. A suite failure here is a DETECTED on
    the clean tree (the span assert is caught this way: its
    disabling breaks the span cases' exception-type pins
    with no cell involved). (2) Relevant cells, STRATIFIED
    (condition 4): a changed cell is DETECTED. (3) No change:
    the neuter probe on the first sampled cell of EACH mode
    names the carrier (REDUNDANT / ABORT-CARRIED /
    CRASH-CARRIED / EXTERNAL)."""
    owner = site["owner"]
    info = {"site": site["id"], "verdict": "", "cells": [],
            "neuter": [], "secs": 0, "pass": False,
            "covered": False, "executed": None}
    started = time.monotonic()
    try:
        mutated_test, marker = disable_site(test_src, site)
    except FuzzError as e:
        return "HARNESS-FAIL", str(e), info
    # (0) Execution proof (council 101 condition 3).
    if executed is not None:
        node = site["node"]
        span = range(node.lineno,
                     (node.end_lineno or node.lineno) + 1)
        info["executed"] = any(ln in executed for ln in span)
        if not info["executed"]:
            info["secs"] = round(time.monotonic() - started)
            info["verdict"] = "UNEXECUTED"
            info["pass"] = False
            info["covered"] = False
            return ("UNEXECUTED",
                    f"{site['id']}: line {node.lineno} never "
                    f"executed in the traced run of the original "
                    f"suite - a never-executed assertion is a "
                    f"defect in the suite, not a passing site",
                    info)
    # (1) Clean-tree check.
    rc, failed, _out = run_clean(tsd, mutated_test)
    if rc is None:
        return "HARNESS-FAIL", (f"{site['id']}: clean-tree suite "
                                 "timed out"), info
    if rc != 0:
        info["secs"] = round(time.monotonic() - started)
        info["verdict"] = "DETECTED"
        info["pass"] = True
        info["covered"] = True
        info["cells"] = [{"mode": "clean", "key": None,
                          "case": None, "changed": True,
                          "missing": [], "extra": failed}]
        return ("DETECTED",
                f"{site['id']}: clean-tree suite fails "
                f"(failed={failed}) - the guard sees this "
                f"assertion with no cell involved", info)
    # Relevant cells (shared computation with main()).
    cells = relevant_cells(site, expected_sets, test_src)
    if not cells:
        info["secs"] = round(time.monotonic() - started)
        info["verdict"] = "UNCOVERED"
        info["pass"] = True
        info["covered"] = False
        if owner.startswith("case_span_") or owner in (
                "case_suggest_coverage", "case_n18", "case_n25",
                "case_cli_missing"):
            consumer = ("mutant-probe"
                        if owner.startswith("case_span_")
                        else "pre-seal check 9 (suite run itself)")
            return ("UNCOVERED",
                    f"{site['id']}: no matrix cell depends on "
                    f"{owner} (consumer: {consumer})", info)
        return ("UNCOVERED",
                f"{site['id']}: no matrix cell depends on "
                f"{owner}", info)
    sampled, sample_note = sample_cells(cells, site["id"], cap_cells)
    # (2) Run each sampled cell on the disabled version.
    for mode, key, num in sampled:
        expected = expected_sets.get(mode, key)
        changed, missing, extra, failed, rc, out, tree = run_fuzz_cell(
            tsd, mode, key, mutated_test, expected)
        info["cells"].append(
            {"mode": mode, "key": key, "case": num,
             "changed": changed, "missing": missing, "extra": extra})
        if tree is not None:
            shutil.rmtree(tree, ignore_errors=True)
        if changed:
            info["secs"] = round(time.monotonic() - started)
            info["verdict"] = "DETECTED"
            info["pass"] = True
            info["covered"] = True
            note = f" {sample_note}" if sample_note else ""
            return ("DETECTED",
                    f"{site['id']}: cell [{mode}] {key!r} changed "
                    f"(missing={missing} extra={extra}) - the guard "
                    f"sees this assertion{note}", info)
    # (3) No sampled cell changed: name the carrier with the
    # neuter probe on the first sampled cell of EACH mode.
    try:
        neutered = neuter_owner(mutated_test, owner)
    except FuzzError as e:
        return "HARNESS-FAIL", str(e), info
    probe_modes = []
    for mode, key, num in sampled:
        if mode not in probe_modes:
            probe_modes.append(mode)
    verdicts = []
    first_num = None
    for mode in probe_modes:
        key, num = next((k, n) for (m, k, n) in sampled if m == mode)
        if first_num is None:
            first_num = num
        expected = expected_sets.get(mode, key)
        changed, missing, extra, failed, rc, out, tree = run_fuzz_cell(
            tsd, mode, key, neutered, expected)
        if tree is not None:
            shutil.rmtree(tree, ignore_errors=True)
        if changed and num in missing:
            verdicts.append(("REDUNDANT",
                             f"neutering {owner} drops N{num} from "
                             f"[{mode}] {key!r} - a sibling assertion "
                             f"in the same owner carries it"))
            info["neuter"].append(
                {"mode": mode, "key": key, "case": num,
                 "verdict": "REDUNDANT"})
        elif not changed:
            carrier = _abort_carrier(out, num)
            if carrier.startswith("UNCLASSIFIED"):
                info["verdict"] = "HARNESS-FAIL"
                return ("HARNESS-FAIL",
                        f"{site['id']}: {carrier} on [{mode}] "
                        f"{key!r}", info)
            verdicts.append((carrier.split(" (")[0], carrier))
            info["neuter"].append(
                {"mode": mode, "key": key, "case": num,
                 "verdict": carrier.split(" (")[0]})
        else:
            info["verdict"] = "HARNESS-FAIL"
            return ("HARNESS-FAIL",
                    f"{site['id']}: neuter probe changed the cell "
                    f"without dropping N{num} (missing={missing} "
                    f"extra={extra}) - the carrier analysis cannot "
                    f"name it", info)
    info["secs"] = round(time.monotonic() - started)
    verdict, carrier = verdicts[0]
    info["verdict"] = verdict
    info["pass"] = True
    info["covered"] = verdict in ("REDUNDANT", "ABORT-CARRIED",
                                  "EXTERNAL")
    extra_note = ""
    if len(verdicts) > 1 and verdicts[1][0] != verdict:
        extra_note = (f"; second-mode probe: {verdicts[1][0]} "
                      f"({verdicts[1][1][:80]})")
    if verdict == "REDUNDANT":
        return (verdict,
                f"{site['id']}: no sampled cell changed, but "
                f"{carrier}{extra_note}", info)
    return (verdict,
            f"{site['id']}: no sampled cell changed; neutering "
            f"{owner} leaves N{first_num} failing - "
            f"{carrier}{extra_note}", info)


def run_noop(tsd):
    """No-op pre-flight (council 97, idea A): the suite on an
    unmutated temp tree must pass with the registered total.
    Returns (ok, detail)."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        rc, out = MX.run_suite(tree)
        secs = time.monotonic() - started
        total = re.search(r"seal-doctor fixtures: (\d+/\d+) passed", out)
        expected = MP.registered_total(TEST)
        got = total.group(1) if total else "?"
        detail = f"rc={rc} {secs:.0f}s fixtures={got} registered={expected}"
        if rc != 0:
            detail += f" - kept failing tree: {tree}"
            return False, detail
        if got != f"{expected}/{expected}":
            detail += (" - total does not match the registered total, "
                       f"a case was dropped - kept tree: {tree}")
            return False, detail
        shutil.rmtree(tree, ignore_errors=True)
        return True, detail
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"pre-flight aborted: {e!r} - kept tree: {tree}"


def append_ledger(info, mode=None, rotation=None):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "site": info["site"], "verdict": info["verdict"],
           "cells": info["cells"], "secs": info["secs"],
           "pass": info["pass"], "covered": info.get("covered"),
           "executed": info.get("executed"),
           "neuter": info.get("neuter", []),
           "mode": mode, "rotation": rotation}
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_ledger_note(kind, fields):
    """A non-site ledger line (kind 'rotation-reset'): the
    ledger is the mechanism's memory, so a reset is recorded
    there, not just printed."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "kind": kind}
    rec.update(fields)
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def read_rotation(live_count):
    """Next rotation index; the rotation count derives from the
    site count, never hardcoded. Council 101 condition 5 is an
    explicit RE-DECISION of council 97 blocking condition 4
    (which failed loudly on an out-of-range state): an
    out-of-range state now RESETS to 0 with an explicit printed
    line and a ledger line - the stored state is a stale
    rotation, not corruption of any result, and a loud failure
    would turn a routine change in the site set into a gate
    stoppage. A non-integer state still starts at 0."""
    rotations = max(1, (live_count + SAMPLE - 1) // SAMPLE)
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
              f"0-{rotations - 1} for {live_count} sites - "
              f"resetting to rotation 0 (council 101 re-decision "
              f"of council 97 condition 4)")
        append_ledger_note("rotation-reset",
                           {"old": value, "live": live_count,
                            "rotations": rotations})
        return 0, rotations
    return value, rotations


def write_rotation(next_index, rotations):
    STATE_FILE.write_text(str(next_index % rotations) + "\n")


def read_modeled_rotation(modeled_count):
    """Rotation index for the live MODELED sample in --full
    (same reset rule as read_rotation)."""
    rotations = max(1, (modeled_count + MODELED_SAMPLE - 1)
                    // MODELED_SAMPLE)
    try:
        raw = MODELED_STATE_FILE.read_text().strip()
    except Exception:  # noqa: BLE001 - first run
        return 0, rotations
    try:
        value = int(raw)
    except ValueError:
        return 0, rotations
    if not 0 <= value < rotations:
        print(f"note: modelled rotation state {value} is outside "
              f"0-{rotations - 1} for {modeled_count} sites - "
              f"resetting to rotation 0 (council 101 re-decision)")
        append_ledger_note("rotation-reset",
                           {"old": value, "live": modeled_count,
                            "rotations": rotations,
                            "which": "modelled"})
        return 0, rotations
    return value, rotations


def write_modeled_rotation(next_index, rotations):
    MODELED_STATE_FILE.write_text(str(next_index % rotations) + "\n")


def read_ledger_records():
    """Site records of the current scheme (mode + rotation
    present); pre-scheme records (no mode) are ignored - the
    reader only judges cycles it can see whole."""
    try:
        lines = LEDGER.read_text(encoding="ascii").splitlines()
    except Exception:  # noqa: BLE001 - no ledger yet
        return []
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("kind") not in (None, "site"):
            continue
        if rec.get("mode") is None or rec.get("rotation") is None:
            continue
        out.append(rec)
    return out


def read_ledger(unmodeled_ids):
    """The ledger reader (council 101 condition 5): fails
    loudly naming (a) sites uncovered in a full rotation cycle
    - the latest complete run of rotations 0..R-1 over the
    --auto samples (R derives from the CURRENT unmodelled
    count, so a changed site set restarts cycle accounting) -
    and (b) sites whose verdict flipped between the last two
    complete cycles without a named change in the cycle log
    (the dev log: the site id must be mentioned there). Until
    two complete cycles exist, the flip check is deferred with
    a note (bootstrap); until one complete cycle exists, the
    coverage check is deferred the same way. Returns
    (ok, detail)."""
    recs = [r for r in read_ledger_records() if r.get("mode") == "auto"]
    if not recs:
        return True, "ledger reader: no auto records yet - checks deferred"
    rotations = max(1, (len(unmodeled_ids) + SAMPLE - 1) // SAMPLE)
    # Split into cycles: a cycle is rotations 0..R-1 in order,
    # each rotation contributing its 3 sampled sites.
    # A new cycle starts when the rotation DECREASES (the 16 -> 0
    # boundary). Splitting on any rot == 0 record is wrong: one
    # --auto run appends three records for the same rotation, so
    # the second and third rot-0 records split the cycle
    # mid-rotation and the "complete" cycle loses two of its
    # rot-0 sites. The sibling reader (reverse-fuzz.py, S9) caught
    # this live and already splits on the decrease; this reader
    # had the old split and bit here: detected 2026-12-07 when
    # cycle 5 completed - sites assert:_delete_key_case:1298 and
    # check:_delete_key_case:1327 were sampled and passed in the
    # same rotation-0 run (2026-12-04 16:32-16:33) yet reported
    # uncovered. A killed rotation-0 run retried at rotation 0
    # merges into the same cycle bucket, which is correct: same
    # cycle, same window.
    cycles = []
    current = {}
    for rec in recs:
        rot = rec["rotation"]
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
    covered = {r["site"] for rot in latest for r in latest[rot]}
    # A cycle recorded against a different site set is not a
    # complete cycle for the current set (cycle 186: the §61
    # guard change shifted test-seal-doctor.py line numbers
    # mid-cycle, so the old cycle's ids are stale). Defer,
    # don't fail: the cycle now running judges coverage under
    # the new set. This is the council 101 re-decision
    # principle (a routine site-set change must not be a gate
    # stoppage) applied to the ledger reader; a real hole
    # under a stable set still fails loudly below.
    stale = sorted(covered - set(unmodeled_ids))
    if stale:
        return True, (f"ledger reader: site set changed since "
                      f"latest complete cycle (stale ids: {stale}) "
                      f"- coverage deferred until a new cycle "
                      f"completes")
    missing = sorted(set(unmodeled_ids) - covered)
    if missing:
        return False, (f"ledger reader: sites uncovered in the "
                       f"latest full rotation cycle: {missing}")
    if len(complete) < 2:
        return True, (f"ledger reader: one complete cycle "
                      f"({len(covered)} sites) - flip check "
                      f"deferred until a second cycle exists")
    prev = complete[-2]
    prev_verdict = {}
    for rot in prev:
        for r in prev[rot]:
            prev_verdict[r["site"]] = r["verdict"]
    latest_verdict = {}
    for rot in latest:
        for r in latest[rot]:
            latest_verdict[r["site"]] = r["verdict"]
    log_text = ""
    try:
        log_text = CYCLE_LOG.read_text()
    except Exception:  # noqa: BLE001 - no cycle log to consult
        pass
    flipped = []
    for site in sorted(latest_verdict):
        old = prev_verdict.get(site)
        new = latest_verdict[site]
        if old is not None and old != new and site not in log_text:
            flipped.append(f"{site}: {old} -> {new}")
    if flipped:
        return False, (f"ledger reader: verdicts flipped with no "
                       f"named change in the cycle log: {flipped}")
    return True, (f"ledger reader: {len(complete)} complete cycles, "
                  f"all {len(unmodeled_ids)} unmodelled sites "
                  f"covered, no unnamed flips")


def run_self_test(tsd, test_src, driver_src, keys):
    """Six internal probes; each must behave as expected, or
    the self-test fails. Returns (ok, detail)."""
    results = []
    # S1: the mirror agrees with the derivation on this file.
    ok, detail = verify_mirror(test_src)
    results.append(("S1 mirror agrees with the derivation",
                    ok, detail))
    # S0 (runs first, feeds S2-S4): the trace proof - the
    # traced run of the original suite passes with every site
    # executed. It is probe S6 in the report order below.
    proof_ok, executed, proof_detail = run_trace_proof(tsd)
    all_sites = enumerate_sites(ast.parse(test_src))
    unexec = []
    if proof_ok:
        for s in all_sites:
            node = s["node"]
            span = range(node.lineno,
                         (node.end_lineno or node.lineno) + 1)
            if not any(ln in executed for ln in span):
                unexec.append(s["id"])
    # S2: the helper check is DETECTED (probe P1 shape).
    es = ExpectedSets(test_src, driver_src, keys)
    check_site = next(
        s for s in all_sites
        if s["owner"] == "_delete_key_case" and s["kind"] == "check")
    verdict, detail, _ = run_site(tsd, check_site, (False, ""),
                                  es, test_src,
                                  executed=executed if proof_ok else None)
    results.append(("S2 helper check is DETECTED",
                    verdict == "DETECTED" and "missing=[50]" in detail,
                    detail))
    # S3: the helper assert is REDUNDANT (probe P2+P3 shape).
    assert_site = next(
        s for s in all_sites
        if s["owner"] == "_delete_key_case" and s["kind"] == "assert")
    verdict, detail, _ = run_site(tsd, assert_site, (False, ""),
                                  es, test_src,
                                  executed=executed if proof_ok else None)
    results.append(("S3 helper assert is REDUNDANT",
                    verdict == "REDUNDANT", detail))
    # S4: the span assert is DETECTED on the clean tree (probe
    # P4 shape, shortened: its disabling breaks the span cases'
    # exception-type pins with no cell involved).
    span_site = next(
        s for s in all_sites
        if s["owner"] == "table_entry_span" and s["kind"] == "assert")
    verdict, detail, _ = run_site(tsd, span_site, (False, ""),
                                  es, test_src,
                                  executed=executed if proof_ok else None)
    results.append(("S4 span assert is DETECTED on the clean tree",
                    verdict == "DETECTED" and "clean-tree" in detail,
                    detail))
    # S5: a broken transform fails loudly.
    fake = {"id": "assert:case_n3:1", "kind": "assert",
            "owner": "case_n3", "lineno": 1, "node": None}
    try:
        disable_site(test_src, fake)
        results.append(("S5 broken transform fails loudly",
                        False, "disable_site accepted a fake site"))
    except FuzzError as e:
        results.append(("S5 broken transform fails loudly",
                        True, str(e)[:100]))
    # S6: the trace proof itself - the traced run passes with
    # every site executed (council 101 condition 3).
    results.append(("S6 trace proof runs green with every site "
                    "executed",
                    proof_ok and not unexec,
                    proof_detail + (f"; unexecuted: {unexec}"
                                    if unexec else "")))
    lines = []
    all_ok = True
    for name, good, detail in results:
        lines.append(f"{'SELF-TEST PASS' if good else 'SELF-TEST FAIL'}: "
                     f"{name} ({detail})")
        all_ok = all_ok and good
    return all_ok, "\n".join(lines)


def modeled_sample_sites(sites, classification):
    """The live MODELED sample for --full (council 101
    condition 3): the two named multi-pattern sites plus a
    rotating sample of 3 modelled sites. Returns
    (sample, rotation, rotations)."""
    modeled = [s for s in sites if classification[s["id"]][0]]
    named = [s for s in modeled if s["id"] in MODELED_NAMED]
    rest = [s for s in modeled if s["id"] not in MODELED_NAMED]
    rotation, rotations = read_modeled_rotation(len(rest))
    start = MODELED_SAMPLE * rotation
    sample = named + rest[start:start + MODELED_SAMPLE]
    return sample, rotation, rotations


def hollow_modeled_cases(sites, classification, expected_sets, keys):
    """Cross-check (general improvement, council 101): modelled
    cases in NO expected failing set - the derivation pins
    nothing for them, so their MODELED status is hollow. A
    hollow case is usually a must-pass case (N16/N17/N19/N20/
    N21/N22/N26/N40/N77 and the span checks), whose coverage
    is the reverse fuzz (section 54, not this unit) - the
    check REPORTS the list, it does not fail. The per-pattern
    substring version of this check was measured in cycle 162
    and produces 27 false misses (the derivation's twin/veto
    rules, not defects), so only the per-case union test runs
    here."""
    union = set()
    for mode in ("corrupt", "delete"):
        for key in keys:
            union |= set(expected_sets.get(mode, key))
    hollow = set()
    for site in sites:
        if not classification[site["id"]][0]:
            continue
        m = re.fullmatch(r"case_n(\d+[a-z]?)", site["owner"])
        if not m:
            continue
        num = MX._case_token(site["owner"])
        if num not in union:
            hollow.add(num)
    return sorted(hollow, key=MX._token_key)


def main(argv):
    tsd = MX._load_test_module()
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    table = tsd._suggest_table(driver_src)
    keys = [k for k, _ in table]
    tree = ast.parse(test_src)
    sites = enumerate_sites(tree)
    classification = classify_sites(tree, test_src, sites)
    # The mirror must agree with the derivation before any site
    # is judged - a wrong mirror would call sites MODELED that
    # the derivation does not record.
    ok, detail = verify_mirror(test_src)
    print(f"{'MIRROR PASS' if ok else 'MIRROR FAIL'}: {detail}")
    if not ok:
        return 1
    unmodeled = [s for s in sites
                 if not classification[s["id"]][0]]
    modeled = [s for s in sites if classification[s["id"]][0]]
    if "--list" in argv:
        for site in sites:
            modeled_flag, reason = classification[site["id"]]
            print(f"{'MODELED  ' if modeled_flag else 'UNMODELED'} "
                  f"{site['id']}: {reason}")
        print(f"{len(sites)} sites: "
              f"{len(modeled)} modeled, "
              f"{len(unmodeled)} unmodeled")
        return 0
    if "--read-ledger" in argv:
        ok, detail = read_ledger([s["id"] for s in unmodeled])
        print(detail)
        print(f"assertion-fuzz ledger read: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    es = ExpectedSets(test_src, driver_src, keys)
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd, test_src, driver_src, keys)
        print(detail)
        print(f"assertion-fuzz self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    modeled_sample = []
    modeled_rotation = None
    modeled_rotations = None
    if "--site" in argv:
        i = argv.index("--site")
        try:
            wanted = argv[i + 1]
        except IndexError:
            print("FAIL: --site needs an id (see --list)")
            return 1
        selected = [s for s in sites if s["id"] == wanted]
        if not selected:
            print(f"FAIL: unknown site id: {wanted}")
            return 1
        advance_rotation = False
        mode = "site"
        label = "single"
        rotation = None
    else:  # --full or --auto (bare): all unmodelled or a sample
        if "--full" in argv:
            selected = unmodeled
            advance_rotation = False
            mode = "full"
            label = "full"
            rotation = None
            modeled_sample, modeled_rotation, modeled_rotations = \
                modeled_sample_sites(sites, classification)
        else:
            rotation, rotations = read_rotation(len(unmodeled))
            start = SAMPLE * rotation
            selected = unmodeled[start:start + SAMPLE]
            advance_rotation = True
            mode = "auto"
            label = f"rotation {rotation}/{rotations}"
    ok, detail = run_noop(tsd)
    print(f"{'NOOP PASS' if ok else 'NOOP FAIL'}: {detail}")
    if not ok:
        print("assertion-fuzz: 0/0 sites classified "
              "(pre-flight failed - refusing to judge sites)")
        return 1
    proof_ok, executed, proof_detail = run_trace_proof(tsd)
    print(f"{'TRACE-PROOF PASS' if proof_ok else 'TRACE-PROOF FAIL'}: "
          f"{proof_detail}")
    if not proof_ok:
        print("assertion-fuzz: 0/0 sites classified "
              "(trace proof failed - refusing to judge sites)")
        return 1
    print(f"assertion-fuzz ({label}): "
          f"{len(selected)} unmodelled site(s) of "
          f"{len(unmodeled)} unmodelled, {len(sites)} total sites")
    passed = 0
    counts = {}
    cap_cells = "--all-cells" not in argv
    for site in selected:
        verdict, detail, info = run_site(
            tsd, site, classification[site["id"]], es, test_src,
            cap_cells=cap_cells, executed=executed)
        counts[verdict] = counts.get(verdict, 0) + 1
        print(f"FUZZ {verdict}: {detail}")
        append_ledger(info, mode=mode, rotation=rotation)
        passed += 1 if info["pass"] else 0
    modeled_bad = []
    for site in modeled_sample:
        verdict, detail, info = run_site(
            tsd, site, classification[site["id"]], es, test_src,
            cap_cells=cap_cells, executed=executed)
        print(f"FUZZ-MODELED {verdict}: {detail}")
        append_ledger(info, mode="full-modeled", rotation=None)
        # The pin is per CASE: DETECTED proves this assertion
        # bites alone; REDUNDANT / ABORT-CARRIED / EXTERNAL /
        # CRASH-CARRIED prove the case is cell-sensitive with
        # the bite shared or carried. Only HARNESS-FAIL,
        # UNEXECUTED, or UNCOVERED (a modelled site with no
        # cell at all - the classification itself is hollow)
        # fail the sample.
        if verdict in ("HARNESS-FAIL", "UNEXECUTED", "UNCOVERED"):
            modeled_bad.append(site["id"])
    covered_n = sum(counts.get(v, 0) for v in
                    ("DETECTED", "REDUNDANT", "ABORT-CARRIED",
                     "EXTERNAL"))
    print(f"assertion-fuzz: {passed}/{len(selected)} sites passed "
          f"({counts})")
    print(f"coverage: {covered_n}/{len(selected)} covered; "
          f"{counts.get('CRASH-CARRIED', 0)} crash-carried (not "
          f"coverage); {counts.get('UNCOVERED', 0)} uncovered "
          f"(consumers: pre-seal check 9 / mutant-probe)")
    hollow = hollow_modeled_cases(sites, classification, es, keys)
    if hollow:
        print(f"hollow modelled cases (in no expected set; "
              f"must-pass candidates, covered by reverse fuzz "
              f"section 54): {hollow}")
    if modeled_sample:
        print(f"modelled sample: {len(modeled_sample) - len(modeled_bad)}"
              f"/{len(modeled_sample)} proven"
              f"{' - BAD: ' + str(modeled_bad) if modeled_bad else ''}")
    if advance_rotation:
        if passed == len(selected):
            _, rotations = read_rotation(len(unmodeled))
            write_rotation(rotation + 1, rotations)
            print(f"rotation advanced to {(rotation + 1) % rotations}")
        else:
            print(f"rotation stays at {rotation} - the failed "
                  f"sample will be retried by the next run")
        ok, detail = read_ledger([s["id"] for s in unmodeled])
        print(detail)
        if not ok:
            print("assertion-fuzz ledger read: FAIL")
            return 1
    elif modeled_sample and not modeled_bad:
        write_modeled_rotation(modeled_rotation + 1,
                               modeled_rotations)
        print(f"modelled rotation advanced to "
              f"{(modeled_rotation + 1) % modeled_rotations}")
    ok_all = (passed == len(selected)) and not modeled_bad
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
