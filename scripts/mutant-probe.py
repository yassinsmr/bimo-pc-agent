#!/usr/bin/env python3
"""mutant-probe.py - section 50 (cycle 160, council 98 ideas B+C).

The mutant guard for the span-strictness pins (section 49): it
re-applies the five sensitivity-table variants measured in cycle
159 to a temp copy of scripts/test-seal-doctor.py, runs the whole
fixture suite from that copy, and requires every named pin case
to fail. The pins themselves are guarded, not merely asserted.

A variant passes only when BOTH hold: the suite exits non-zero
AND every case in the variant's named red set appears among the
suite's FAIL lines (read from the START of the FAIL line only -
the same discipline as the deletion matrix). The guard pins the
named sets ONLY (council 98, idea B+C): it does not assert that
unnamed cases pass - that is section 51's job (idea A: no side
effects in a cell verdict). Extra failures are reported as
collateral, never as verdict.

Section 51 (cycle 161, council 98 idea A): the SPAN-red set
must EQUAL the named red set - an extra span failure fails the
variant, naming the collateral. Non-span collateral (other
cases breaking because the loosened helper feeds them) is
reported in full and recorded in the drift ledger, not judged:
it is helper-mediated and variant-specific, so pinning it as a
set would be a second, fragile pin; the span-red exactness
plus the full-set ledger close the blind spot the council
named (a vacuous pin hiding behind collateral), because a
vacuous span pin shows as a MISSING red, which already fails.
The full failing set (all N-numbers, span labels included) is
printed per variant and stored in the ledger as failed_all.

The five variants (measured in cycle 159, re-measured on the
final code by the cycle-160 probe in
hidden_files/dev/probes-cycle160/variant-probe.py - counts are
informational, the named sets are the pin):
  V1a fallback-assert: the uniqueness assert alone becomes a
      whole-file return; the final raise stays.
      Reds: N70, N71 (68/70).
  V1b fallback-raise: the final raise alone becomes a whole-file
      return; the assert stays. Reds: N71 (69/70).
  V2  eager end '")': the span ends at the first line ending
      in '")' (no comma). Reds: N69, N72, N73, N76 (43/70).
  V2b eager end ')"': the span ends at the first line ending
      in ')"'. Reds: N69, N71, N71b, N72, N73, N76 (41/70).
  V3  prefix start + starts[0]: the start matches a key prefix
      ('("alpha' also matches alpha-beta) and the first match
      is taken. Reds: N69, N70, N71, N72, N73 (65/70).
  V4  'in' start + starts[0]: the start matches by containment
      of the full '("key",' pattern (so the commented decoy
      line counts) and the first match is taken.
      Reds: N69, N71, N72, N73 (66/70).
  V5  assert deleted: the uniqueness assert is removed entirely
      and `start = starts[0]` is kept - the most plausible
      one-line loosening (a missing key raises IndexError, not
      AssertionError). Reds: N70, N71 (68/70).
  V6  corrupt_fix lenient: the needle-uniqueness assert in
      `corrupt_fix` is dropped (replace every occurrence, never
      raise). Reds: N74 (69/70).

The old composite V1 (assert AND final raise replaced together)
is split into V1a + V1b (council 99, condition 3): a composite
variant hides the death of one half behind the other.

Self-coverage (council 99, condition 4): at the start of main(),
the defined `case_span_*` functions in test-seal-doctor.py are
compared (via AST, like N75) with the SPAN_FN keys - a new pin
case with no red set assigned fails loudly here, naming the case.

NOOP total pin (council 99, condition 2): the no-op pre-flight
requires the fixture total to equal the registered total derived
from main()'s registration list via AST (the same derivation as
pre-seal check 9) - a case deleted silently lowers the total and
fails the guard. The total is derived, never hardcoded: a literal
70 would rot at the next legitimate case addition.

Self-test (council 99, condition 5): `--self-test` re-proves the
guard's bite inside the gate - three internal probes (a bogus
expected set, a stubbed N72 pin, a syntax-broken mutated copy)
must each fail the guard loudly. Pre-seal check 12 runs it.
Section 51 adds a fourth probe (S4): a variant with an
injected collateral span failure must fail the guard naming
the extra red.

Drift ledger (council 99, idea A): every --full / --variant run
appends one JSONL line per variant to
scripts/.mutant-probe-ledger.jsonl (gitignored): the measured red
set, the fixture total, and the run time - so a silent drift in
pin sensitivity shows as a line across cycles instead of an
unnoticed re-measurement. Section 51 adds the full failing set
(failed_all) to each line, so non-span collateral drift shows
too.

V3/V4 derivation note (pinned here, not hidden): the measured
red sets only reproduce when the loosened start keeps a
missing-key raise (``if not starts: raise AssertionError``)
and drops only the uniqueness assert. A variant that also
dropped the missing-key raise would redden N70 as well (V4
would read 65/70, not 66/70) - the probe measured 66/70, so
the missing-key raise is part of the variant definition.
Each transform asserts its anchor text exists and its marker
is present after the edit (contract 1): a transform that
cannot apply fails loudly instead of passing vacuously - so
running this guard on an already-loosened base fails here,
not downstream.

Before any variant, a no-op pre-flight runs the suite once on
an unmutated temp tree and requires exit 0 (council 97, idea
A): it proves the suite CAN pass in a temp tree, so a guard
PASS cannot be a false pass from a broken harness.

Modes:
  --full            all eight variants (~2.5 min measured)
  --variant NAME    one variant, for diagnosis
  --self-test       re-prove the guard's bite (three internal
                    probes); exit 0 only if all three fail the
                    guard loudly as expected
  --list            print the variants and their red sets
A failing variant keeps its temp tree and prints the path
(council 96, idea A); passing trees clean up.
Consumer: the pre-seal gate (check 11 runs --full, check 12
runs --self-test) and the council on any change to
table_entry_span, corrupt_fix, or the span pins.
Exit 0 when every requested variant passes, 1 otherwise.
ASCII only.
"""
import ast
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "scripts" / "test-seal-doctor.py"
LEDGER = ROOT / "scripts" / ".mutant-probe-ledger.jsonl"
VARIANT_TIMEOUT = 300

SPAN_FN = {
    "case_span_exact": "N69",
    "case_span_absent": "N70",
    "case_span_broken": "N71",
    "case_span_broken_mid": "N71b",
    "case_span_delete": "N72",
    "case_span_swap": "N73",
    "case_span_corrupt": "N74",
    "case_span_registered": "N75",
    "case_span_corrupt_text": "N76",
}

ASSERT_OLD = (
    '    assert len(starts) == 1, f"key {key!r} found {len(starts)} times"\n'
    "    start = starts[0]"
)
ASSERT_NEW = (
    "    if not starts:\n"
    '        raise AssertionError(f"key {key!r} not found")\n'
    "    start = starts[0]"
)
STARTS_OLD = (
    "    starts = [i for i, l in enumerate(lines)\n"
    "              if l.strip().startswith('(\"' + key + '\",')]"
)
END_OLD = "if lines[i].rstrip().endswith('\"),'):"
FINAL_RAISE_OLD = (
    "    raise AssertionError(\n"
    '        f"key {key!r}: entry at line {start} has no closing line")'
)


def _v1a(fn):
    """Atomic half of the old composite V1 (council 99,
    condition 3): the assert alone becomes the fallback return;
    the final raise stays."""
    anchor = ASSERT_OLD.split("\n")[0]
    assert anchor in fn, "V1a: uniqueness-assert anchor missing"
    fn = fn.replace(anchor, "    if len(starts) != 1:\n"
                    "        return 0, len(lines) - 1")
    assert "return 0, len(lines) - 1" in fn, "V1a: marker missing"
    assert FINAL_RAISE_OLD in fn, "V1a: final raise must stay"
    return fn


def _v1b(fn):
    """Atomic half of the old composite V1 (council 99,
    condition 3): the final raise alone becomes the fallback
    return; the assert stays."""
    assert FINAL_RAISE_OLD in fn, "V1b: final-raise anchor missing"
    fn = fn.replace(FINAL_RAISE_OLD, "    return start, len(lines) - 1")
    assert ASSERT_OLD.split("\n")[0] in fn, "V1b: assert must stay"
    return fn


def _v2(fn):
    """Eager end: first line ending in '\")' (no comma)."""
    assert END_OLD in fn, "V2: end anchor missing"
    fn = fn.replace(END_OLD, "if lines[i].rstrip().endswith('\")'):")
    assert "endswith('\")')" in fn, "V2: marker missing"
    return fn


def _v2b(fn):
    """Eager end: first line ending in ')\"'."""
    assert END_OLD in fn, "V2b: end anchor missing"
    fn = fn.replace(END_OLD, "if lines[i].rstrip().endswith(')\"'):")
    assert "endswith(')\"')" in fn, "V2b: marker missing"
    return fn


def _v3(fn):
    """Prefix start + first match (uniqueness assert dropped,
    missing-key raise kept - see the derivation note above)."""
    assert STARTS_OLD in fn, "V3: starts anchor missing"
    fn = fn.replace(
        STARTS_OLD,
        "    starts = [i for i, l in enumerate(lines)\n"
        "              if l.strip().startswith('(\"' + key)]")
    assert ASSERT_OLD in fn, "V3: assert anchor missing"
    fn = fn.replace(ASSERT_OLD, ASSERT_NEW)
    assert "startswith('(\"' + key)]" in fn, "V3: marker missing"
    return fn


def _v4(fn):
    """Containment start + first match (uniqueness assert
    dropped, missing-key raise kept - see above)."""
    assert STARTS_OLD in fn, "V4: starts anchor missing"
    fn = fn.replace(
        STARTS_OLD,
        "    starts = [i for i, l in enumerate(lines)\n"
        "              if ('(\"' + key + '\",') in l]")
    assert ASSERT_OLD in fn, "V4: assert anchor missing"
    fn = fn.replace(ASSERT_OLD, ASSERT_NEW)
    assert "in l]" in fn, "V4: marker missing"
    return fn


def _v5(fn):
    """Council 99, condition 1: delete the uniqueness assert
    entirely, keep `start = starts[0]` - the most plausible
    one-line loosening. A missing key now raises IndexError,
    not AssertionError, so N70 must redden on the wrong type."""
    assert ASSERT_OLD in fn, "V5: assert anchor missing"
    fn = fn.replace(ASSERT_OLD, "    start = starts[0]")
    assert ASSERT_OLD.split("\n")[0] not in fn, "V5: assert remains"
    return fn


CORRUPT_ASSERT_OLD = (
    "    assert text.count(needle) == 1, \\\n"
    "        f\"fix text {needle!r} found {text.count(needle)} times\"\n"
    "    return text.replace(needle, marker)"
)


def _v6(fn):
    """Council 99, condition 2: drop corrupt_fix's uniqueness
    assert - replace every occurrence, never raise. The function
    sliced here is corrupt_fix, not table_entry_span."""
    assert CORRUPT_ASSERT_OLD in fn, "V6: assert anchor missing"
    fn = fn.replace(CORRUPT_ASSERT_OLD,
                    "    return text.replace(needle, marker)")
    assert "assert text.count(needle)" not in fn, "V6: assert remains"
    return fn


# name -> (description, function header, transform, expected red set)
SPAN_HEADER = "def table_entry_span(lines, key):"
CORRUPT_HEADER = "def corrupt_fix(text, needle, marker):"
VARIANTS = {
    "V1a": ("fallback-assert only (final raise stays)",
            SPAN_HEADER, _v1a, {"N70", "N71"}),
    "V1b": ("fallback-raise only (assert stays)",
            SPAN_HEADER, _v1b, {"N71"}),
    "V2": ("eager end '\")' (no comma)",
           SPAN_HEADER, _v2, {"N69", "N72", "N73", "N76"}),
    "V2b": ("eager end ')\"'",
           SPAN_HEADER, _v2b, {"N69", "N71", "N71b", "N72", "N73", "N76"}),
    "V3": ("prefix start + starts[0]",
           SPAN_HEADER, _v3, {"N69", "N70", "N71", "N72", "N73"}),
    "V4": ("'in' start + starts[0]",
           SPAN_HEADER, _v4, {"N69", "N71", "N72", "N73"}),
    "V5": ("assert deleted, starts[0] kept",
           SPAN_HEADER, _v5, {"N70", "N71"}),
    "V6": ("corrupt_fix uniqueness assert dropped",
           CORRUPT_HEADER, _v6, {"N74"}),
}


def _load_test_module():
    spec = importlib.util.spec_from_file_location(
        "seal_doctor_tests", TEST)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _func_slice(text, header):
    """One function's source (up to the next def at column 0)."""
    start = text.index(header)
    nxt = text.index("\ndef ", start + 1)
    return text[start:nxt], start, nxt


def registered_total(test_path):
    """The suite total derived from main()'s registration list
    via AST (the same derivation as pre-seal check 9) - never
    hardcoded, so a legitimate new case does not rot the pin."""
    tree = ast.parse(Path(test_path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            for sub in ast.walk(node):
                if (isinstance(sub, ast.For)
                        and isinstance(sub.iter, ast.Tuple)):
                    return len(sub.iter.elts)
    return 0


def check_self_coverage(test_path):
    """Council 99, condition 4: the defined case_span_* functions
    in the test file must equal the SPAN_FN keys - a new pin case
    with no red set assigned fails loudly here, naming the case.
    Returns (ok, detail)."""
    tree = ast.parse(Path(test_path).read_text())
    defined = {n.name for n in tree.body
               if isinstance(n, ast.FunctionDef)
               and n.name.startswith("case_span_")}
    # SPAN_FN maps function name -> N-label; the wanted set is
    # its keys.
    wanted = set(SPAN_FN)
    missing = sorted(defined - wanted)
    extra = sorted(wanted - defined)
    detail = (f"defined={len(defined)} covered={len(wanted)} "
              f"uncovered={missing} unknown={extra}")
    if missing or extra:
        return False, detail
    return True, detail


def span_failures(out):
    """N-labels of failed span cases, from FAIL lines only.

    A check-name failure reads 'FAIL: N69 ...' (the N71b label
    keeps its 'b' suffix - the digit run must not be stripped);
    an aborted case reads 'FAIL: case_span_broken_mid - ...'
    and maps through SPAN_FN. A number mentioned later in a
    line is a referenced fixture, not the failing case.
    """
    found = set()
    for line in out.splitlines():
        m = re.match(r"FAIL: (N\d+b?) ", line)
        if m and m.group(1) in SPAN_FN.values():
            found.add(m.group(1))
            continue
        m = re.match(r"FAIL: (case_span_\w+) - aborted", line)
        if m and m.group(1) in SPAN_FN:
            found.add(SPAN_FN[m.group(1)])
    return found


def _load_matrix_module():
    """The deletion matrix, for its failing_cases parser (the
    same START-of-FAIL-line discipline). Imported lazily so the
    probe stays runnable on its own."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "seal_deletion_matrix",
        str(ROOT / "scripts" / "seal-deletion-matrix.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def all_failures(out):
    """All failing cases as N-labels: numeric cases from the
    matrix parser plus span labels (N71b keeps its suffix).
    Used for the full-set ledger, not for the span verdict."""
    mx = _load_matrix_module()
    found = {f"N{n}" for n in mx.failing_cases(out)}
    found |= span_failures(out)
    return sorted(found, key=lambda x: (int(x[1:].rstrip("b")), x))


def run_suite(tree):
    """Run the suite from a temp tree; return (rc, combined out)."""
    try:
        p = subprocess.run(
            [sys.executable,
             str(tree / "scripts" / "test-seal-doctor.py")],
            capture_output=True, text=True, timeout=VARIANT_TIMEOUT,
            cwd=str(tree))
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return None, f"timeout after {VARIANT_TIMEOUT}s"


def run_noop(tsd):
    """No-op pre-flight (council 97, idea A): the suite on an
    unmutated temp tree must pass, proving it CAN pass there.
    Council 99, condition 2: the fixture total must equal the
    registered total derived from main() via AST - a case
    deleted silently lowers the total and fails the guard.
    Returns (ok, detail)."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        rc, out = run_suite(tree)
        secs = time.monotonic() - started
        total = re.search(r"seal-doctor fixtures: (\d+/\d+) passed", out)
        expected = registered_total(TEST)
        got = total.group(1) if total else "?"
        detail = f"rc={rc} {secs:.0f}s fixtures={got} registered={expected}"
        if rc != 0:
            detail += f" - kept failing tree: {tree}"
            return False, detail
        if got != f"{expected}/{expected}":
            detail += (f" - total does not match the registered "
                       f"total, a case was dropped - kept tree: {tree}")
            return False, detail
        shutil.rmtree(tree, ignore_errors=True)
        return True, detail
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"pre-flight aborted: {e!r} - kept tree: {tree}"


def run_variant(tsd, name):
    """One variant: suite on a tree copy whose helper carries the
    loosening. Returns (ok, detail, info) where info holds the
    measured red set, the fixture total and the run seconds for
    the drift ledger. The temp tree is kept on failure and its
    path printed (council 96, idea A); passing trees clean up."""
    desc, header, transform, expected = VARIANTS[name]
    tree = tsd.fresh_tree()
    started = time.monotonic()
    info = {"variant": name, "red": [], "fixtures": "?",
            "secs": 0, "pass": False, "failed_all": []}
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        text = p.read_text()
        fn, s, e = _func_slice(text, header)
        try:
            new_fn = transform(fn)
        except AssertionError as ae:
            return False, (f"{name}: transform did not apply - {ae} "
                           f"- kept tree: {tree}"), info
        assert new_fn != fn, f"{name}: transform changed nothing"
        p.write_text(text[:s] + new_fn + text[e:])
        rc, out = run_suite(tree)
        secs = time.monotonic() - started
        total = re.search(r"seal-doctor fixtures: (\d+/\d+) passed", out)
        failed = span_failures(out)
        info["red"] = sorted(
            failed, key=lambda x: (int(x[1:].rstrip("b")), x))
        info["fixtures"] = total.group(1) if total else "?"
        info["secs"] = round(secs)
        info["failed_all"] = all_failures(out)
        missing = sorted(expected - failed,
                         key=lambda x: (int(x[1:].rstrip("b")), x))
        extra = sorted(failed - expected,
                       key=lambda x: (int(x[1:].rstrip("b")), x))
        detail = (f"rc={rc} {secs:.0f}s "
                  f"fixtures={info['fixtures']} "
                  f"red={info['red']} "
                  f"failed_all={info['failed_all']}")
        if rc is None:
            detail += f" - kept tree: {tree}"
            return False, detail, info
        if rc == 0:
            detail += (f" - suite passed under the loosening, "
                       f"expected red {sorted(expected)} - "
                       f"kept tree: {tree}")
            return False, detail, info
        if missing:
            detail += (f" - expected red {sorted(expected)} but "
                       f"missing {missing} - kept tree: {tree}")
            return False, detail, info
        if extra:
            # Section 51: the span-red set must EQUAL the named
            # set - an extra span failure is a coupling the
            # variant does not own, and it fails the variant.
            detail += (f" - collateral span-red {extra} not in "
                       f"the named set - kept tree: {tree}")
            return False, detail, info
        shutil.rmtree(tree, ignore_errors=True)
        info["pass"] = True
        return True, detail, info
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"{name}: aborted: {e!r} - kept tree: {tree}", info


def _stub_delete_tree(tsd, real_fresh):
    """A fresh tree whose case_span_delete never calls the
    helper (the guard-probes P3 shape, reused by --self-test)."""
    tree = real_fresh()
    p = tree / "scripts" / "test-seal-doctor.py"
    text = p.read_text()
    start = text.index("def case_span_delete():")
    nxt = text.index("\ndef ", start + 1)
    stub = ('def case_span_delete():\n'
            '    check("N72 delete removes exactly the entry\'s lines",\n'
            '          True, "")\n')
    p.write_text(text[:start] + stub + text[nxt + 1:])
    return tree


def _broken_tree(tsd, real_fresh):
    """A fresh tree whose test file is syntactically broken
    (garbage appended past the end) - the suite dies before
    printing any FAIL line."""
    tree = real_fresh()
    p = tree / "scripts" / "test-seal-doctor.py"
    p.write_text(p.read_text() + "\nbroken syntax here (((\n")
    return tree


def _stub_span_case(tsd, real_fresh, fn_name, check_name, ok_value):
    """A fresh tree whose named case_span_* case always reports
    ok_value (self-test probe shape, generalized from S2)."""
    tree = real_fresh()
    p = tree / "scripts" / "test-seal-doctor.py"
    text = p.read_text()
    start = text.index(f"def {fn_name}():")
    nxt = text.index("\ndef ", start + 1)
    stub = (f"def {fn_name}():\n"
            f"    check({check_name!r}, {ok_value}, \"\")\n")
    p.write_text(text[:start] + stub + text[nxt + 1:])
    return tree


def run_self_test(tsd):
    """Council 99, condition 5: re-prove the guard's bite inside
    the gate. Four internal probes must EACH fail the guard
    loudly, or the self-test fails. Returns (ok, detail)."""
    results = []
    # S1: a bogus expected set (N74 added to V2) must fail.
    orig = VARIANTS["V2"]
    VARIANTS["V2"] = (orig[0], orig[1], orig[2],
                      orig[3] | {"N74"})
    try:
        ok, detail, _ = run_variant(tsd, "V2")
    finally:
        VARIANTS["V2"] = orig
    results.append(("S1 bogus-expected-N74",
                    (not ok) and "N74" in detail and "missing" in detail,
                    detail))
    # S2: a stubbed N72 pin must fail the guard.
    real_fresh = tsd.fresh_tree
    tsd.fresh_tree = lambda: _stub_delete_tree(tsd, real_fresh)
    try:
        ok, detail, _ = run_variant(tsd, "V2")
    finally:
        tsd.fresh_tree = real_fresh
    results.append(("S2 stubbed-N72",
                    (not ok) and "N72" in detail and "missing" in detail,
                    detail))
    # S3: a syntax-broken mutated copy must fail the guard.
    tsd.fresh_tree = lambda: _broken_tree(tsd, real_fresh)
    try:
        ok, detail, _ = run_variant(tsd, "V2")
    finally:
        tsd.fresh_tree = real_fresh
    results.append(("S3 syntax-broken copy",
                    (not ok) and "missing" in detail,
                    detail))
    # S4 (section 51): an injected collateral span failure must
    # fail the guard naming the extra red. N70 is not in V2's
    # named set, so stubbing it to fail must fail the variant.
    tsd.fresh_tree = lambda: _stub_span_case(
        tsd, real_fresh, "case_span_absent", "N70 absent key", False)
    try:
        ok, detail, _ = run_variant(tsd, "V2")
    finally:
        tsd.fresh_tree = real_fresh
    results.append(("S4 injected collateral span-red",
                    (not ok) and "N70" in detail
                    and "collateral span-red" in detail,
                    detail))
    lines = []
    all_ok = True
    for name, good, detail in results:
        lines.append(f"{'SELF-TEST PASS' if good else 'SELF-TEST FAIL'}: "
                     f"{name} - guard-failed-as-expected={good} ({detail})")
        all_ok = all_ok and good
    return all_ok, "\n".join(lines)


def append_ledger(info):
    """Council 99, idea A: one JSONL line per variant run.
    Section 51: the full failing set rides along, so non-span
    collateral drift shows as a line across cycles too."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "variant": info["variant"], "red": info["red"],
           "fixtures": info["fixtures"], "secs": info["secs"],
           "pass": info["pass"],
           "failed_all": info.get("failed_all", [])}
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def main(argv):
    tsd = _load_test_module()
    if "--list" in argv:
        for name, (desc, _, _, expected) in VARIANTS.items():
            print(f"{name}: {desc} -> red {sorted(expected)}")
        print(f"{len(VARIANTS)} variants, all with a named red set")
        return 0
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd)
        print(detail)
        print(f"mutant-probe self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--variant" in argv:
        i = argv.index("--variant")
        try:
            selected = [argv[i + 1]]
        except IndexError:
            print("FAIL: --variant needs a name "
                  "(V1a, V1b, V2, V2b, V3, V4, V5, V6)")
            return 1
        unknown = [n for n in selected if n not in VARIANTS]
        if unknown:
            print(f"FAIL: unknown variant(s): {unknown}")
            return 1
    else:  # --full or bare: all eight
        selected = list(VARIANTS)
    # Council 99, condition 4: no pin case without a red set.
    ok, detail = check_self_coverage(TEST)
    print(f"{'COVERAGE PASS' if ok else 'COVERAGE FAIL'}: {detail}")
    if not ok:
        return 1
    ok, detail = run_noop(tsd)
    print(f"{'NOOP PASS' if ok else 'NOOP FAIL'}: {detail}")
    if not ok:
        return 1
    passed = 0
    for name in selected:
        ok, detail, info = run_variant(tsd, name)
        print(f"{'VARIANT PASS' if ok else 'VARIANT FAIL'}: "
              f"{name} - {detail}")
        append_ledger(info)
        passed += 1 if ok else 0
    print(f"mutant-probe: {passed}/{len(selected)} variants passed")
    return 0 if passed == len(selected) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
