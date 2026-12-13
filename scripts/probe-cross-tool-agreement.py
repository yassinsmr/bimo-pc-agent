#!/usr/bin/env python3
"""probe-cross-tool-agreement.py -- section 56 (cycle 169).

Council 104, idea A (adopted as a named unit): the cross-tool
agreement probe. Council 104's central defect was two tools
judging the same fact two ways (the matrix proved N10b covered
while reverse-fuzz counted it hollow) while every single-tool
self-test stayed green. No single tool's self-test can catch
the class "contradiction across tools". This probe is that
guard: it re-derives the same facts through the three tools
(seal-deletion-matrix, reverse-fuzz, assertion-fuzz) and
requires them to agree, on the live tree, before the seal.

The five checks (each names the offending case on failure):
  1. covered/hollow: no case the matrix covers may be hollow
     in reverse-fuzz. Tokens, not numbers (council 104
     condition 2: "10b" is not 10). SAFETY NET, not agreement
     evidence (council 105, condition 5): covered and hollow
     both derive from the same matrix_covered, so the check
     guards future drift between the two token paths; it cannot
     prove the derivation itself. Do not count it among the
     agreement evidence in the seal record.
  2. targets pin: the live-derived targets must equal
     DOCUMENTED_TARGETS. Derived here directly, NOT via
     RF.check_targets - the probe must not prove the pin by
     calling the pin's own checker. PIN SOURCE (council 105,
     condition 2): the pin was set from the live derivation in
     section 54, and each of its 20 targets is independently
     backed by its poison - the full reverse-fuzz run proves
     every target BITES. That poison backing, not the
     derivation, is the pin's independence.
  3. registries: the walker's case set, the case_nNN functions
     in the file, and the cases registered in main() must agree
     (token sets); every other registered name must be a named
     RF exclusion; span registrations must match the span
     functions in the file. A case one tool sees and another
     is blind to fails named (the split-blindness class,
     council 104 condition 4b).
  4. naming round-trip: for every live token, the matrix's
     failing_cases reader must read "FAIL: case_n<tok> - x"
     back as [tok], and reverse-fuzz's _case_fn_name must map
     "N<tok>" back to "case_n<tok>". The token must survive
     the trip between the tools. The fabricated line is not
     enough (council 105, condition 3): two REAL lines from a
     live cell run (cycle 169, key 'matches no trigger path'
     deleted) are pinned below and must also read back as their
     tokens - so a change in the suite's real output format
     fails loudly instead of passing on invented lines.
  5. modeled owners accounted for: every MODELED assertion
     site's owner (assertion-fuzz) must be matrix-covered, or
     a documented hollow target, or a named exclusion.
     ACCOUNTING INVARIANT (council 105, condition 2), not a
     modeling agreement: the four uncovered modeled owners
     pass through the DOCUMENTED TARGET basket, not through
     any named exclusion (N22/N26/N40/N77 are in TREE_TARGETS,
     none is in RF.EXCLUSIONS - corrected by council 105).
     REFORMULATION (cycle 169, live evidence): the prep as
     written said "covered or span" - that is FALSE on the
     live tree. Four modeled owners are uncovered by design:
     N22 (its LINES literal survives as message text - the R2
     message veto), N26 (twin-served by two keys - R2 needs a
     singleton server), N40 (its literal is served by no key -
     fallback-path-only), N77 (relative count, two-key flip -
     council 104). MODELED (assertion-fuzz records a sugg
     pattern) and matrix-covered (some single-key deletion
     fails the case) are different properties; the probe
     enforces the true invariant - modeled implies accounted
     for (covered, documented target, or named exclusion) -
     and the council ruled on this reformulation.

TRIAGE (council 105, idea A - read this first at the first
live failure): if the live probe fails and the self-test
passes, the drift is in the tree - re-run the full matrix and
the full fuzz to find the lying tool; if the self-test fails,
the fault is in this probe itself - do not touch the three
tools.

Twin levels in --self-test (honest split, stated here so the
council can judge it): T2, T3 and T6 are source-level (a variant
test source through the real derivation); T1, T4, T5 and T7 are
data-level (the real predicate on fabricated inputs). Check 1
has no source-level twin today: covered and hollow both derive
from the same matrix_covered, so they agree by construction
after section 55 - the check is a tripwire for FUTURE drift
between the two token paths, and only a fabricated hollow
list can prove its comparator bites. The council rules
whether data-level twins suffice for checks 1, 4 and 5.

Read-only: no files are written, no state advances. ASCII only.
Consumer: the pre-seal gate (check 19) and the council on any
change to the three tools' shared facts. Exit 0 when all five
checks pass, 1 otherwise.
"""
import ast
import importlib.util
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "scripts" / "test-seal-doctor.py"
DRIVER = ROOT / "scripts" / "check-seal-definition.py"

CASE_N_RE = re.compile(r"case_n\d+[a-z]*", re.IGNORECASE)
TARGET_N_RE = re.compile(r"N(\d+)([a-z]*)", re.IGNORECASE)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MX = _load("seal_deletion_matrix",
            ROOT / "scripts" / "seal-deletion-matrix.py")
AF = _load("assertion_fuzz", ROOT / "scripts" / "assertion-fuzz.py")
RF = _load("reverse_fuzz", ROOT / "scripts" / "reverse-fuzz.py")


class ProbeError(Exception):
    """A probe-method failure that must fail loudly, not wrap."""


def _target_token(name):
    """Token of a reverse-fuzz target name: "N10b" -> "10b",
    "N52" -> 52, span names -> None."""
    if name.startswith("case_span_"):
        return None
    m = TARGET_N_RE.fullmatch(name)
    if not m:
        return None
    num, suffix = m.group(1), m.group(2).lower()
    return int(num) if not suffix else num + suffix


# Real FAIL lines from a live cell run (cycle 169: suite on a
# temp tree with key 'matches no trigger path' deleted, rc=1,
# 5 FAIL lines; log /tmp/c169-real-fail-lines.txt). Pinned so
# check 4 also reads the suite's real output formats, not only
# lines the probe invents. (line, expected token) pairs.
REAL_LINES = [
    ("FAIL: N10b trigger-coverage hole - rc=1/1", "10b"),
    ("FAIL: case_n54 - aborted: AssertionError(\"key "
     "'matches no trigger path' found 0 times\")", 54),
]


def _probe_case_token(name):
    """Second token reader (council 105, idea C): written from
    the written alphabet spec, never imports MX._case_token.
    A second witness on the token layer shared by the three
    tools - the layer council 104's defect lived in. Any
    disagreement with the matrix reader fails loudly."""
    m = re.fullmatch(r"case_n(\d+)([a-z]*)", name, re.IGNORECASE)
    if not m:
        return None
    num, suffix = m.group(1), m.group(2).lower()
    return int(num) if not suffix else num + suffix


def check_token_readers(names, reader=None):
    """Check 3b: the probe's own token reader must agree with
    the matrix reader on every live case name. `reader`
    defaults to MX._case_token; the self-test passes a broken
    reader to prove the comparison bites."""
    if reader is None:
        reader = MX._case_token
    failures = []
    for name in sorted(set(names)):
        if not CASE_N_RE.fullmatch(name):
            continue
        mine = _probe_case_token(name)
        theirs = reader(name)
        if mine != theirs:
            failures.append(
                f"token readers disagree on {name}: probe={mine!r} "
                f"matrix={theirs!r}")
    return failures


def check_covered_hollow(covered, hollow):
    """Check 1: no hollow target may be matrix-covered."""
    hollow_tokens = set()
    for h in hollow:
        tok = _target_token(h)
        if tok is not None:
            hollow_tokens.add(tok)
    clash = sorted(hollow_tokens & set(covered), key=MX._token_key)
    if clash:
        return [f"covered but hollow: "
                f"{', '.join('N' + str(t) for t in clash)}"]
    return []


def check_targets_pin(targets, documented):
    """Check 2: live-derived targets must equal the pin."""
    if list(targets) != list(documented):
        extra = sorted(set(targets) - set(documented))
        missing = sorted(set(documented) - set(targets))
        return [f"derived targets != documented pin: "
                f"extra {extra}, missing {missing}"]
    return []


def check_registries(walker_keys, fn_tokens, reg_names, fn_span,
                     exclusions):
    """Check 3: walker set == file functions == registered set;
    other registered names must be named exclusions; span
    registrations must match the span functions in the file."""
    failures = []
    walker_keys = set(walker_keys)
    fn_tokens = set(fn_tokens)
    reg_n = {MX._case_token(n) for n in reg_names
             if CASE_N_RE.fullmatch(n)}
    reg_other = [n for n in reg_names
                 if not CASE_N_RE.fullmatch(n)
                 and not n.startswith("case_span_")]
    reg_span = {n for n in reg_names if n.startswith("case_span_")}
    if walker_keys != fn_tokens:
        diff = sorted(walker_keys ^ fn_tokens, key=MX._token_key)
        failures.append(
            f"walker set != file functions: {diff}")
    if walker_keys != reg_n:
        diff = sorted(walker_keys ^ reg_n, key=MX._token_key)
        failures.append(
            f"walker set != registered set: {diff}")
    bad_other = [n for n in reg_other if n not in exclusions]
    if bad_other:
        failures.append(
            f"registered names with no exclusion: {bad_other}")
    if reg_span != set(fn_span):
        failures.append(
            f"registered spans != file spans: "
            f"{sorted(reg_span ^ set(fn_span))}")
    return failures


def check_naming(tokens, line_for=None):
    """Check 4: every live token survives the round-trip
    between the matrix reader and reverse-fuzz naming. The two
    pinned REAL_LINES must also read back as their tokens."""
    if line_for is None:
        line_for = lambda tok: f"FAIL: case_n{tok} - x"  # noqa: E731
    failures = []
    for tok in tokens:
        if MX.failing_cases(line_for(tok)) != [tok]:
            failures.append(
                f"failing_cases misreads token {tok!r}: "
                f"{MX.failing_cases(line_for(tok))}")
        if RF._case_fn_name("N" + str(tok)) != f"case_n{tok}":
            failures.append(
                f"_case_fn_name misnames token {tok!r}: "
                f"{RF._case_fn_name('N' + str(tok))}")
    for line, tok in REAL_LINES:
        if MX.failing_cases(line) != [tok]:
            failures.append(
                f"failing_cases misreads real line for {tok!r}: "
                f"{line[:60]}")
    return failures


def check_modeled_owners(modeled_owners, covered, target_tokens,
                         exclusion_tokens):
    """Check 5: every MODELED site's owner is covered, a
    documented hollow target, or a named exclusion."""
    allowed = (set(covered) | set(target_tokens)
               | set(exclusion_tokens))
    failures = []
    for owner in sorted(set(modeled_owners)):
        if MX._case_token(owner) not in allowed:
            failures.append(
                f"modeled owner unaccounted for: {owner} "
                f"(neither covered, documented target, "
                f"nor named exclusion)")
    return failures


def run_checks(test_src, driver_src, keys):
    """All five checks on the given sources. Returns
    (failures, report). Raises ProbeError on a derivation
    failure (the tools themselves must not fail silently)."""
    failures = []
    report = {}
    try:
        covered = RF.matrix_covered(test_src, driver_src, keys)
        targets, hollow, detail = RF.derive_targets(
            test_src, driver_src, keys)
    except Exception as e:  # noqa: BLE001 - derivation must not fail blind
        raise ProbeError(f"derivation failed: {e}")
    report["covered"] = len(covered)
    report["hollow"] = len(hollow)
    report["targets"] = len(targets)
    report["detail"] = detail
    failures += check_covered_hollow(covered, hollow)
    failures += check_targets_pin(targets, RF.DOCUMENTED_TARGETS)
    try:
        consts = MX._test_module_constants(test_src)
        walker = MX._test_case_assertions(test_src, consts)
        tree = ast.parse(test_src)
    except Exception as e:  # noqa: BLE001 - derivation must not fail blind
        raise ProbeError(f"walker derivation failed: {e}")
    fn_tokens = {MX._case_token(n.name) for n in ast.walk(tree)
                 if MX.is_case_fn(n)}
    fn_names = [n.name for n in ast.walk(tree)
                if MX.is_case_fn(n)]
    fn_span = {n.name for n in ast.walk(tree)
               if isinstance(n, ast.FunctionDef)
               and n.name.startswith("case_span_")}
    reg_names = RF.registered_cases(test_src)
    failures += check_registries(set(walker), fn_tokens, reg_names,
                                 fn_span, RF.EXCLUSIONS)
    failures += check_token_readers(fn_names + reg_names)
    tokens = sorted(set(covered) | set(walker), key=MX._token_key)
    failures += check_naming(tokens)
    sites = AF.enumerate_sites(tree)
    cls = AF.classify_sites(tree, test_src, sites)
    modeled_owners = [s["owner"] for s in sites if cls[s["id"]][0]]
    report["sites"] = len(sites)
    report["modeled"] = len(modeled_owners)
    target_tokens = [_target_token(t) for t in RF.DOCUMENTED_TARGETS]
    target_tokens = [t for t in target_tokens if t is not None]
    exclusion_tokens = [_target_token(n) for n in RF.EXCLUSIONS]
    exclusion_tokens = [t for t in exclusion_tokens if t is not None]
    failures += check_modeled_owners(modeled_owners, covered,
                                     target_tokens, exclusion_tokens)
    return failures, report


def _stub_case_n10b(test_src):
    """Twin surgery for T2: case_n10b keeps its name but loses
    its assertions, so its sugg literal is served by no key."""
    start = test_src.find("def case_n10b():")
    if start < 0:
        raise ProbeError("T2 surgery: case_n10b not found")
    nxt = test_src.find("\ndef case_n", start + 1)
    if nxt < 0:
        raise ProbeError("T2 surgery: no next case after n10b")
    return (test_src[:start] + "def case_n10b():\n    pass\n"
            + test_src[nxt + 1:])


def _append_modeled_case_n999(test_src):
    """Twin surgery for T6: case_n999 carries a real sugg
    pattern (a LINES literal no key serves), so the real AF
    derivation models it while no check accounts for it."""
    return (test_src + "\n\ndef case_n999():\n"
            "    sugg = \"x\"\n"
            "    check(\"N999 modeled twin\", "
            "\"fix the JSON syntax\" in sugg)\n")


def _broken_reader(name):
    """Twin reader for T7: drops letter suffixes, so it reads
    case_n10b as 10 - the probe reader must catch it."""
    m = re.fullmatch(r"case_n(\d+)([a-z]*)", name, re.IGNORECASE)
    return int(m.group(1)) if m else None


def run_self_test(test_src, driver_src, keys):
    """Twins T1-T5 plus the live positive control. Each twin
    names the check it proves; a twin that does not bite fails
    loudly. Returns (ok, lines)."""
    lines = []
    ok = True

    def twin(name, cond, detail):
        nonlocal ok
        lines.append(f"{'TWIN PASS' if cond else 'TWIN FAIL'}: "
                     f"{name} - {detail}")
        if not cond:
            ok = False

    failures, report = run_checks(test_src, driver_src, keys)
    twin("T0 live positive control", not failures,
         f"live tree passes all five checks "
         f"({report['covered']} covered, {report['targets']} targets, "
         f"{report['modeled']} modeled sites)"
         if not failures else f"live failures: {failures}")
    covered = RF.matrix_covered(test_src, driver_src, keys)
    t1 = check_covered_hollow(covered, ["N10b"])
    twin("T1 check 1 bites (data-level)", len(t1) == 1
         and "N10b" in t1[0],
         f"fabricated hollow N10b rejected: {t1}")
    stubbed = _stub_case_n10b(test_src)
    ast.parse(stubbed)
    f2, _ = run_checks(stubbed, driver_src, keys)
    twin("T2 check 2 bites (source-level)", any(
        "N10b" in f for f in f2) and any(
        "derived targets" in f for f in f2),
        f"stubbed case_n10b fails: {f2}")
    twin("T2 isolation", not any(
        "covered but hollow" in f for f in f2),
         "check 1 stays green on the T2 twin")
    appended = test_src + "\n\ndef case_n999():\n    pass\n"
    ast.parse(appended)
    f3, _ = run_checks(appended, driver_src, keys)
    twin("T3 check 3 bites (source-level)", any(
        "case_n999" in f or "999" in f for f in f3) and any(
        "registered set" in f for f in f3),
        f"unregistered case_n999 fails: {f3}")
    t4 = check_naming(["10b"],
                      line_for=lambda tok: "FAIL: case_n10 - x")
    twin("T4 check 4 bites (data-level)", len(t4) >= 1
         and any("10b" in f for f in t4),
         f"suffix-dropping reader rejected for 10b: {t4}")
    t4b = MX.failing_cases("FAIL: case_n10 - x\nFAIL: case_n10b - y")
    twin("T4 reader separates the pair", t4b == [10, "10b"],
         f"failing_cases on 10/10b lines: {t4b}")
    t5 = check_modeled_owners(
        ["case_n999"], covered,
        [_target_token(t) for t in RF.DOCUMENTED_TARGETS
         if _target_token(t) is not None],
        [_target_token(n) for n in RF.EXCLUSIONS
         if _target_token(n) is not None])
    twin("T5 check 5 bites (data-level)", len(t5) == 1
         and "case_n999" in t5[0],
         f"unaccounted modeled owner rejected: {t5}")
    modeled = _append_modeled_case_n999(test_src)
    ast.parse(modeled)
    f6, _ = run_checks(modeled, driver_src, keys)
    twin("T6 check 5 bites (source-level)", any(
        "case_n999" in f and "modeled owner" in f for f in f6),
        f"modeled case_n999 fails check 5: {f6}")
    t7 = check_token_readers(["case_n10b"], reader=_broken_reader)
    twin("T7 second reader bites (data-level)", len(t7) == 1
         and "case_n10b" in t7[0] and "10b" in t7[0],
         f"suffix-dropping reader caught: {t7}")
    return ok, lines


def main(argv):
    tsd = MX._load_test_module()
    sys.modules[tsd.__name__] = tsd
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    keys = [k for k, _ in tsd._suggest_table(driver_src)]
    started = time.monotonic()
    if "--self-test" in argv:
        ok, lines = run_self_test(test_src, driver_src, keys)
        for line in lines:
            print(line)
        print(f"probe self-test: {'PASS' if ok else 'FAIL'} "
              f"({time.monotonic() - started:.1f}s)")
        return 0 if ok else 1
    try:
        failures, report = run_checks(test_src, driver_src, keys)
    except ProbeError as e:
        print(f"cross-tool agreement: FAIL - {e}")
        return 1
    print(f"covered {report['covered']}, hollow {report['hollow']}, "
          f"targets {report['targets']}, walker "
          f"{len(set(RF.registered_cases(test_src)))} registered, "
          f"{report['modeled']}/{report['sites']} sites modeled "
          f"({time.monotonic() - started:.1f}s)")
    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        print("cross-tool agreement: FAIL")
        return 1
    print("cross-tool agreement: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
