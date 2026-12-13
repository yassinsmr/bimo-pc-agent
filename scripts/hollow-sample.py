#!/usr/bin/env python3
"""hollow-sample.py -- section 57 (cycle 170).

Council 105, idea B (adopted as a named unit): the rotating hollow
sample on an independent path. Council 105, condition 5, left the
cross-tool probe's check 1 a SAFETY NET, not agreement evidence:
covered and hollow both derive from the same matrix_covered, so
they agree by construction. This script upgrades check 1 to real
agreement on a sample: every cycle it takes the next rotating
sample of 3 hollow sites (of 23) and proves each one hollow by a
path that never touches the shared derivation - live reduced-suite
cells on temp trees, one per (key, mode), with the driver mutated
for real and the suite actually run.

What "hollow" means here: no single-key deletion or corruption
fails the site. The static derivation (expected_failing_set) says
so; this script checks it by execution. A site that fails any
live cell fails loudly naming the site and the (mode, key) cell.

The live cell (independent path):
  fresh_tree() -> reduce the suite to the sampled cases only
  (text surgery on main()'s tuple in the temp tree copy) ->
  mutate the driver (delete_table_entry / corrupt_fix_text) ->
  run the reduced suite as a subprocess (MX.run_suite) ->
  read the FAIL lines with TWO independent readers that must
  agree on every cell output. No expected_failing_set, no
  matrix_covered anywhere in the verdict path.

Pre-flight (council 97, idea A shape): the reduced suite runs
once unmutated first and must pass rc=0 with the full count -
so a HOLLOW verdict can never be a false pass from a broken
harness. A pre-flight failure is HARNESS-FAIL, never a verdict.

Modes (a reduced cell is ~1s, so the full 46-cell sweep is
under a minute for a 3-site sample):
  --auto            rotating sample of 3 hollow sites (default):
                    the next rotation index is read from
                    scripts/.hollow-sample-rotation (gitignored)
                    and advanced ONLY after a successful sample
                    (council 97 condition 4 shape, as re-decided
                    by council 101: an out-of-range state resets
                    to 0 with an explicit printed line and a
                    ledger line).
  --full            all 23 hollow sites in one sweep (same 46
                    cells; the checked set is the only difference).
  --case ID         one hollow site, for diagnosis (ID from
                    --list: N16, or case_span_exact).
  --list            print the hollow sites, their tokens, and the
                    rotation state.
  --self-test       re-prove the sampler's bite (eight twins T0-T7).
  --read-ledger     run the ledger reader only (council 101
                    condition 5 shape): fails loudly naming hollow
                    sites uncovered in a full rotation cycle, or
                    whose verdict flipped between the last two
                    complete cycles without a change record in
                    scripts/.hollow-sample-changes.jsonl.
Before any cell, a no-op pre-flight runs the reduced suite once
and requires exit 0 with the count equal to the sample size.
Every --auto/--full/--case run appends one JSONL line per
sampled site to scripts/.hollow-sample-ledger.jsonl (gitignored).
Consumer: the pre-seal gate (check 20 runs --auto; check 21
runs --self-test) and the council on any change to the hollow
sites or the sweep. Exit 0 when every sampled site stays green
in every live cell, 1 otherwise. ASCII only.

Declared limits (read before citing this script as proof):
  1. Order-dependence: the reduced suite cannot see a failure
     that appears only through interaction with another case in
     the full suite. Mitigation: the pre-flight plus the full
     deletion matrix (exact verdict) remains the backstop.
  2. Shared line format: both FAIL readers assume the suite's
     "FAIL: <name>" line shape; the second reader guards the
     token extraction, not the format itself.
  3. Correlated blindness is reduced, not removed: the sweep
     proves no key deletion fails the site, not that the site's
     own assertions are non-vacuous - the poison BITES (full
     reverse-fuzz 20/20) is what proves each target can fail.
     Section 57 plus the full fuzz together cover the site;
     section 57 alone does not.
"""
import ast
import importlib.util
import json
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "scripts" / "test-seal-doctor.py"
DRIVER = ROOT / "scripts" / "check-seal-definition.py"
STATE_FILE = ROOT / "scripts" / ".hollow-sample-rotation"
LEDGER = ROOT / "scripts" / ".hollow-sample-ledger.jsonl"
CHANGES = ROOT / "scripts" / ".hollow-sample-changes.jsonl"
SAMPLE = 3


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MX = _load("seal_deletion_matrix",
            ROOT / "scripts" / "seal-deletion-matrix.py")
RF = _load("reverse_fuzz", ROOT / "scripts" / "reverse-fuzz.py")


class HollowError(Exception):
    """A sampler-method failure that must fail loudly, not wrap."""


def _token(text):
    """Token of a digit run with an optional letter suffix:
    "16" -> 16, "10b" -> "10b"."""
    return int(text) if text.isdigit() else text.lower()


def hollow_sites(test_src, driver_src, keys):
    """The hollow sites, live-derived (the derivation selects the
    sample only - the verdict never uses it). Sorted names: "N16"
    for tree cases, "case_span_..." for span cases."""
    _, hollow, _ = RF.derive_targets(test_src, driver_src, keys)
    return sorted(hollow)


def reduce_suite_text(text, fn_names):
    """Replace main()'s case tuple with only fn_names. Text surgery
    only (no AST unparse): the for header up to the closing paren
    is replaced, the loop body untouched. Raises HollowError if
    the header is not found (a changed main() must fail loudly).
    The reduced file also gains a module-level _SUITE_REDUCED
    marker naming the declared set: the N75 registration guard
    asserts defined == registered on a full file, which a reduced
    file breaks by construction (cycle 185: rotation 7 sampled
    case_span_registered and every pre-flight/cell failed on the
    guard, not on the site). In a reduced file the guard checks
    registered == the marker set and registered a subset of
    defined instead - the full suite still enforces equality."""
    if "for fn in (" not in text:
        raise HollowError("cannot find main()'s case tuple - "
                          "the test file changed shape")
    if "\ndef main():" not in text:
        raise HollowError("cannot find main() - the test file "
                          "changed shape")
    start = text.index("for fn in (")
    end = text.index("):", start)
    # Trailing comma always: a one-element tuple without it is
    # just the bare function, not a tuple (caught live by the
    # T2/T3 twins: "TypeError: 'function' object is not
    # iterable").
    reduced = (text[:start]
               + "for fn in (" + ", ".join(fn_names) + ","
               + text[end:])
    marker = ("_SUITE_REDUCED = " + repr(tuple(fn_names))
              + "  # reduced suite: main() registers this subset "
                "by design; N75 checks subset only\n")
    cut = reduced.index("\ndef main():")
    return reduced[:cut + 1] + marker + reduced[cut + 1:]


def site_tokens(test_src, fn_name):
    """(tokens, is_span) for one sampled site. Tokens come from
    the check("N<tok> ...") literals inside the case function
    plus the function's own token (case_nNN); span functions
    contribute their check token only (their abort line carries
    the fn name, read separately). A site with no token at all
    fails loudly - it cannot be attributed in a cell."""
    tree = ast.parse(test_src)
    tokens = set()
    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == fn_name:
            found = True
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "check"
                        and sub.args
                        and isinstance(sub.args[0], ast.Constant)
                        and isinstance(sub.args[0].value, str)):
                    m = re.match(r"N(\d+[a-z]*)",
                                 sub.args[0].value, re.IGNORECASE)
                    if m:
                        tokens.add(_token(m.group(1)))
    if not found:
        raise HollowError(f"sampled case {fn_name} not in the file")
    if fn_name.startswith("case_n"):
        tokens.add(MX._case_token(fn_name))
    if not tokens:
        raise HollowError(f"sampled case {fn_name} has no FAIL token "
                          f"- it cannot be attributed in a cell")
    return tokens, fn_name.startswith("case_span_")


def build_token_map(test_src, sample):
    """token -> site and span-fn -> site for the sample. A token
    shared by two sampled sites fails loudly (ambiguous
    attribution must never pass silently)."""
    token_to_site = {}
    span_to_site = {}
    for site in sample:
        fn = RF._case_fn_name(site)
        tokens, is_span = site_tokens(test_src, fn)
        for tok in tokens:
            if tok in token_to_site and token_to_site[tok] != site:
                raise HollowError(
                    f"token {tok!r} belongs to both "
                    f"{token_to_site[tok]} and {site} - attribution "
                    f"is ambiguous")
            token_to_site[tok] = site
        if is_span:
            span_to_site[fn] = site
    return token_to_site, span_to_site


def read_failures_own(out):
    """Second FAIL reader (council 105, idea C shape): written
    from the observed line shape with string operations, never
    MX.failing_cases' regex. Returns (tokens, span_aborts).
    A line is read from its start only: "FAIL: N<tok> ..." or
    "FAIL: case_n<tok> - ..." gives a token; "FAIL:
    case_span_<name> - ..." gives a span abort (the matrix
    reader cannot see span aborts - they carry no N-token)."""
    tokens = set()
    span_aborts = set()
    for line in out.splitlines():
        if not line.startswith("FAIL: "):
            continue
        rest = line[len("FAIL: "):]
        low = rest.lower()
        if low.startswith("case_span_"):
            name = rest.split(" - ")[0].strip()
            span_aborts.add(name)
            continue
        if low.startswith("case_n"):
            num = rest[len("case_n"):]
        elif low.startswith("n"):
            num = rest[1:]
        else:
            continue
        digits = ""
        while num and num[0].isdigit():
            digits, num = digits + num[0], num[1:]
        letters = ""
        while num and num[0].isalpha():
            letters, num = letters + num[0], num[1:]
        if not digits:
            continue
        if num and num[0].isalnum():
            continue  # no boundary: "N10b" is not "N10"
        tokens.add(_token(digits + letters))
    return tokens, span_aborts


def read_failures(out):
    """Both readers on one cell output; they must agree on the
    token set, or the cell fails loudly naming the disagreement.
    Returns (tokens, span_aborts)."""
    mine, span_aborts = read_failures_own(out)
    theirs = set(MX.failing_cases(out))
    if mine != theirs:
        raise HollowError(
            f"FAIL readers disagree: own={sorted(mine, key=MX._token_key)} "
            f"matrix={sorted(theirs, key=MX._token_key)}")
    return mine, span_aborts


def run_preflight(tsd, fn_names):
    """No-op pre-flight (council 97, idea A shape): the reduced
    suite on an unmutated temp tree must pass rc=0 with the full
    count, proving the harness can pass there. Returns
    (ok, detail)."""
    tree = tsd.fresh_tree()
    started = time.monotonic()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        p.write_text(reduce_suite_text(p.read_text(), fn_names))
        rc, out = MX.run_suite(tree)
        secs = time.monotonic() - started
        m = re.search(r"seal-doctor fixtures: (\d+)/(\d+) passed", out)
        count_ok = bool(m) and m.group(1) == m.group(2) == str(len(fn_names))
        ok = rc == 0 and count_ok
        detail = (f"rc={rc} count="
                  f"{m.group(0) if m else 'missing'} {secs:.0f}s")
        if not ok:
            detail += f" - kept tree: {tree}"
            return False, detail
        shutil.rmtree(tree, ignore_errors=True)
        return True, detail
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        return False, f"pre-flight aborted: {e!r} - kept tree: {tree}"


def attribute_failures(tokens, span_aborts, token_to_site,
                       span_to_site, mode, key):
    """Attribute one cell's read failures to sampled sites.
    Returns [(site, mode, key, token-or-span)]. Raises HollowError
    on an unattributed failure (a token or span abort belonging
    to no sampled site must never pass silently)."""
    out = []
    for tok in sorted(tokens, key=MX._token_key):
        site = token_to_site.get(tok)
        if site is None:
            raise HollowError(
                f"unattributed failure [{mode}] {key!r}: token "
                f"{tok!r} belongs to no sampled site")
        out.append((site, mode, key, tok))
    for fn in sorted(span_aborts):
        site = span_to_site.get(fn)
        if site is None:
            raise HollowError(
                f"unattributed span abort [{mode}] {key!r}: {fn}")
        out.append((site, mode, key, fn))
    return out


def run_sweep(tsd, sample, test_src, driver_src, keys):
    """The live sweep: pre-flight, then one reduced cell per
    (key, mode). Returns (failures, detail, stats) where failures
    are (site, mode, key, token-or-span) tuples. Raises
    HollowError on a harness failure (pre-flight, reader
    disagreement, unattributed failure)."""
    fn_names = [RF._case_fn_name(s) for s in sample]
    token_to_site, span_to_site = build_token_map(test_src, sample)
    ok, detail = run_preflight(tsd, fn_names)
    if not ok:
        raise HollowError(f"HARNESS-FAIL pre-flight: {detail}")
    failures = []
    cells = 0
    started = time.monotonic()
    for mode in ("delete", "corrupt"):
        for key in keys:
            tree = tsd.fresh_tree()
            keep = False
            try:
                p = tree / "scripts" / "test-seal-doctor.py"
                p.write_text(reduce_suite_text(p.read_text(), fn_names))
                if mode == "delete":
                    mutated = tsd.delete_table_entry(
                        tsd.driver_text(tree), key)
                    if f'"{key}",' in mutated:
                        raise HollowError(
                            f"key deletion did not apply for {key!r}")
                else:
                    mutated = MX.corrupt_fix_text(
                        tsd, tsd.driver_text(tree), key)
                    if MX.CORRUPT_MARKER not in mutated:
                        raise HollowError(
                            f"fix corruption did not apply for {key!r}")
                tsd.set_driver_text(tree, mutated)
                rc, out = MX.run_suite(tree)
                cells += 1
                if rc is None:
                    raise HollowError(
                        f"cell timed out [{mode}] {key!r} - kept tree: {tree}")
                tokens, span_aborts = read_failures(out)
                cell_failures = attribute_failures(
                    tokens, span_aborts, token_to_site, span_to_site,
                    mode, key)
                failures.extend(cell_failures)
                keep = bool(cell_failures)
                if rc != 0 and not tokens and not span_aborts:
                    keep = True
                    raise HollowError(
                        f"cell failed with no readable failure [{mode}] "
                        f"{key!r} rc={rc} - kept tree: {tree}\n"
                        f"{out[-1500:]}")
            except HollowError:
                keep = True
                raise
            except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
                keep = True
                raise HollowError(
                    f"cell aborted [{mode}] {key!r}: {e!r} - kept tree: {tree}")
            finally:
                if not keep:
                    shutil.rmtree(tree, ignore_errors=True)
    secs = time.monotonic() - started
    stats = {"cells": cells, "secs": secs}
    detail = (f"{cells} cells in {secs:.0f}s; "
              f"{len(failures)} site failures")
    return failures, detail, stats


def append_ledger(site, verdict, secs, mode, rotation):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": site, "verdict": verdict, "poison": None,
           "secs": round(secs, 1), "pass": verdict == "HOLLOW",
           "mode": mode, "rotation": rotation}
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_ledger_note(kind, fields):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "kind": kind}
    rec.update(fields)
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_change_record(site, reason, cycle):
    """Record a change to a hollow site (council 103 condition 3
    shape): a verdict flip is excused ONLY by a record here."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": site, "reason": reason, "cycle": cycle}
    with open(CHANGES, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def read_changes(changes_path=None):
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


def read_rotation(site_count, record=True):
    """Next rotation index; the rotation count derives from the
    site count, never hardcoded (council 101 re-decision of
    council 97 condition 4). A missing, unreadable or
    non-integer state writes a rotation-reset ledger line, like
    an out-of-range state does (council 108 condition 5) - a
    silent reset must leave a durable trace. Callers that must
    not write to the ledger (the self-test) pass record=False."""
    rotations = max(1, (site_count + SAMPLE - 1) // SAMPLE)
    try:
        raw = STATE_FILE.read_text().strip()
    except Exception:  # noqa: BLE001 - first run
        print("note: rotation state missing or unreadable - "
              "starting at rotation 0")
        if record:
            append_ledger_note("rotation-reset",
                               {"old": "missing", "sites": site_count,
                                "rotations": rotations})
        return 0, rotations
    try:
        value = int(raw)
    except ValueError:
        print("note: rotation state is not an integer - "
              "starting at rotation 0")
        if record:
            append_ledger_note("rotation-reset",
                               {"old": raw, "sites": site_count,
                                "rotations": rotations})
        return 0, rotations
    if not 0 <= value < rotations:
        print(f"note: rotation state {value} is outside "
              f"0-{rotations - 1} for {site_count} sites - "
              f"resetting to rotation 0 (council 101 re-decision "
              f"of council 97 condition 4)")
        append_ledger_note("rotation-reset",
                           {"old": value, "sites": site_count,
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


def read_ledger(site_names, ledger_path=None, changes_path=None):
    """The ledger reader (council 101 condition 5 shape): fails
    loudly naming (a) hollow sites uncovered in a full rotation
    cycle, and (b) sites whose verdict flipped between the last
    two complete cycles without a change record. Until one
    complete cycle exists, the coverage check is deferred with a
    note; until two, the flip check is deferred the same way."""
    recs = [r for r in read_ledger_records(ledger_path)
            if r.get("mode") == "auto"]
    if not recs:
        return True, "ledger reader: no auto records yet - checks deferred"
    rotations = max(1, (len(site_names) + SAMPLE - 1) // SAMPLE)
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
    covered = {r["target"] for rot in latest for r in latest[rot]}
    missing = sorted(set(site_names) - covered)
    if missing:
        return False, (f"ledger reader: hollow sites uncovered in the "
                       f"latest full rotation cycle: {missing}")
    if len(complete) < 2:
        return True, (f"ledger reader: one complete cycle "
                      f"({len(covered)} sites) - flip check "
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
    for site in sorted(latest_verdict):
        old = prev_verdict.get(site)
        new = latest_verdict[site]
        if old is not None and old != new and site not in changed:
            flipped.append(f"{site}: {old} -> {new}")
    if flipped:
        return False, (f"ledger reader: verdicts flipped with no "
                       f"change record in "
                       f"scripts/.hollow-sample-changes.jsonl: "
                       f"{flipped}")
    return True, (f"ledger reader: {len(complete)} complete cycles, "
                  f"all {len(site_names)} sites covered, no "
                  f"unnamed flips")


def run_self_test(tsd, test_src, driver_src, keys):
    """Eight twins T0-T7; each must behave as expected, or the
    self-test fails. Returns (ok, detail)."""
    results = []

    def twin(name, cond, detail):
        results.append((name, cond, detail))

    sites = hollow_sites(test_src, driver_src, keys)
    rot, rotations = read_rotation(len(sites), record=False)
    sample = sites[rot * SAMPLE:(rot + 1) * SAMPLE]
    # T0: live positive control - the rotating sample stays green
    # in every live cell (no state advanced, no ledger written).
    try:
        failures, detail, _ = run_sweep(tsd, sample, test_src,
                                        driver_src, keys)
        twin("T0 live positive control", not failures,
             f"rotation {rot} sample {sample}: {detail}"
             if not failures else f"unexpected failures: {failures}")
    except HollowError as e:
        twin("T0 live positive control", False, f"harness failed: {e}")

    # T1: the attribution bites (data-level) - fabricated failing
    # sets go through the real attribution: a token naming a
    # sampled site must attribute to it, and a token naming no
    # sampled site must fail loudly.
    token_to_site, span_to_site = build_token_map(test_src, sample)
    some_token = next(iter(token_to_site))
    attributed = attribute_failures(
        {some_token}, set(), token_to_site, span_to_site,
        "delete", "fake-key")
    twin("T1 attribution bites (data-level)",
         len(attributed) == 1
         and attributed[0][0] == token_to_site[some_token],
         f"fabricated token {some_token!r} attributes to "
         f"{attributed}")
    try:
        attribute_failures(
            {999999}, set(), token_to_site, span_to_site,
            "delete", "fake-key")
        twin("T1 unattributed token fails loudly", False,
             "token 999999 was attributed to a site")
    except HollowError as e:
        twin("T1 unattributed token fails loudly", True, str(e))

    # T2: the live sweep bites (source-level) - a covered control
    # case (N42) fed as a fake sample must fail naming N42 and
    # its serving cell.
    try:
        failures, detail, _ = run_sweep(tsd, ["N42"], test_src,
                                        driver_src, keys)
        twin("T2 live sweep bites on covered N42 (source-level)",
             len(failures) >= 1
             and all(f[0] == "N42" for f in failures),
             f"N42 fails in {len(failures)} cells: "
             f"{failures[:3]} ({detail})" if failures
             else "N42 stayed green - the sweep is blind")
    except HollowError as e:
        twin("T2 live sweep bites on covered N42 (source-level)",
             False, f"harness failed: {e}")

    # T3: the pre-flight bites - a sampled case stubbed to always
    # fail must fail the reduced suite unmutated (the exact run
    # the pre-flight performs), so the pre-flight would refuse
    # any verdict on that tree.
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        text = p.read_text()
        fn = RF._case_fn_name(sample[0])
        start = text.index(f"def {fn}():")
        nxt = text.index("\ndef ", start + 1)
        stub = (f"def {fn}():\n    check({sample[0]!r}, False, \"\")\n")
        p.write_text(reduce_suite_text(
            text[:start] + stub + text[nxt + 1:], [fn]))
        rc, out = MX.run_suite(tree)
        twin("T3 pre-flight bites on stubbed case",
             rc != 0 and sample[0] in out,
             f"stubbed {sample[0]} reduced suite rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)

    # T4: the second reader bites - a line the two readers parse
    # differently must fail loudly (suffix-dropping line).
    crafted = "FAIL: case_n10 - x\nFAIL: case_n10b - y\n"
    mine, _ = read_failures_own(crafted)
    theirs = set(MX.failing_cases(crafted))
    twin("T4 readers agree on the 10/10b pair",
         mine == theirs == {10, "10b"},
         f"own={sorted(mine, key=MX._token_key)} "
         f"matrix={sorted(theirs, key=MX._token_key)}")
    # A line only the own reader sees (span abort) is caught as
    # a span abort, not silently dropped.
    span_line = "FAIL: case_span_exact - aborted: boom\n"
    _, span_aborts = read_failures_own(span_line)
    twin("T4 span abort read by the second reader",
         span_aborts == {"case_span_exact"},
         f"span aborts: {span_aborts}")

    # T5: the ledger reader bites - a synthetic ledger missing a
    # site fails naming it.
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="hollow-ledger-t5-"))
    try:
        fake_ledger = tmp / "ledger.jsonl"
        rotations_n = max(1, (len(sites) + SAMPLE - 1) // SAMPLE)
        lines = []
        for rot_i in range(rotations_n):
            chunk = sites[rot_i * SAMPLE:(rot_i + 1) * SAMPLE]
            for site in chunk:
                if site == sites[-1]:
                    continue  # drop the last site on purpose
                lines.append(json.dumps(
                    {"target": site, "verdict": "HOLLOW",
                     "mode": "auto", "rotation": rot_i}))
        fake_ledger.write_text("\n".join(lines) + "\n")
        ok, detail = read_ledger(sites, ledger_path=fake_ledger)
        twin("T5 ledger reader names the missing site",
             not ok and sites[-1] in detail,
             detail)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # T6: the live sweep detects a hollow site flipped to covered
    # (source-level, council 108 condition 3): stub case_n16 in a
    # twin tree to assert its key is present in the driver, then a
    # reduced cell deleting that key must fail naming N16. The
    # cell machinery (mutation + run + both readers) is exercised
    # through the same primitives the sweep uses. NOTE: this twin
    # does NOT close the gutted-assertions defect (a site with no
    # assertions can never fail a key cell) - only the full fuzz
    # 20/20 guards that; T6 proves the flip direction only.
    key_t6 = "trigger_branches drift"
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        text = p.read_text()
        start = text.index("def case_n16():")
        nxt = text.index("\ndef ", start + 1)
        # The stub asserts the ENTRY form ('"key",') is present:
        # the bare key name also occurs in an error message
        # (driver line 392), so a bare-name check would survive
        # the deletion and the twin would be blind (caught live).
        stub = ('def case_n16():\n'
                '    tree = fresh_tree()\n'
                '    try:\n'
                '        check("N16 twin-key", '
                '\'"trigger_branches drift",\' in driver_text(tree), "")\n'
                '    finally:\n'
                '        shutil.rmtree(tree, ignore_errors=True)\n')
        p.write_text(reduce_suite_text(
            text[:start] + stub + text[nxt + 1:], ["case_n16"]))
        rc0, _ = MX.run_suite(tree)
        mutated = tsd.delete_table_entry(tsd.driver_text(tree), key_t6)
        if f'"{key_t6}",' in mutated:
            raise HollowError("T6 setup: key deletion did not apply")
        tsd.set_driver_text(tree, mutated)
        rc1, out1 = MX.run_suite(tree)
        tokens, _ = read_failures(out1)
        twin("T6 live sweep detects a flipped hollow site",
             rc0 == 0 and rc1 != 0 and tokens == {16},
             f"unmutated rc={rc0}, key-deleted rc={rc1} "
             f"tokens={sorted(tokens, key=MX._token_key)}")
    except HollowError as e:
        twin("T6 live sweep detects a flipped hollow site",
             False, f"harness failed: {e}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)

    # T7: full-suite control cell (council 108 condition 2): the
    # FULL suite with N42's key deleted must fail exactly the
    # derived expected set for that key - the order-dependence
    # guard (a failure visible only through interaction with
    # another case in the full suite would surface here as an
    # extra or a missing case). Correction to the condition as
    # first stated: the expected set is [29, 42, 49, 68], not
    # [42] alone (measured live, cycle 170 matrix log).
    expected_t7 = MX.expected_failing_set(
        test_src, driver_src, key_t6, "delete")
    ok_t7, detail_t7 = MX.run_cell(
        tsd, key_t6, expected_t7, "delete")
    twin("T7 full-suite control cell", ok_t7,
         f"key {key_t6!r} delete: {detail_t7}")

    bad = [r for r in results if not r[1]]
    detail = "\n".join(
        f"{'TWIN PASS' if ok else 'TWIN FAIL'}: {name} - {d}"
        for name, ok, d in results)
    return not bad, detail


def main(argv):
    tsd = MX._load_test_module()
    sys.modules[tsd.__name__] = tsd
    test_src = TEST.read_text()
    driver_src = DRIVER.read_text()
    keys = [k for k, _ in tsd._suggest_table(driver_src)]
    sites = hollow_sites(test_src, driver_src, keys)
    started = time.monotonic()
    if "--list" in argv:
        rot, rotations = read_rotation(len(sites))
        print(f"{len(sites)} hollow sites, sample {SAMPLE}, "
              f"{rotations} rotations, next rotation {rot}:")
        for site in sites:
            fn = RF._case_fn_name(site)
            toks, _ = site_tokens(test_src, fn)
            print(f"  {site} ({fn}): "
                  f"{sorted(toks, key=MX._token_key)}")
        return 0
    if "--read-ledger" in argv:
        ok, detail = read_ledger(sites)
        print(detail)
        print(f"hollow-sample ledger: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd, test_src, driver_src, keys)
        print(detail)
        print(f"hollow-sample self-test: {'PASS' if ok else 'FAIL'} "
              f"({time.monotonic() - started:.1f}s)")
        return 0 if ok else 1
    if "--case" in argv:
        i = argv.index("--case")
        if i + 1 >= len(argv) or argv[i + 1] not in sites:
            print(f"FAIL: --case needs a hollow site id (see --list)")
            return 1
        sample = [argv[i + 1]]
        mode, rotation = "case", None
    elif "--full" in argv:
        sample = sites
        mode, rotation = "full", None
    else:  # --auto (bare): rotating sample of 3
        rot, rotations = read_rotation(len(sites))
        sample = sites[rot * SAMPLE:(rot + 1) * SAMPLE]
        mode, rotation = "auto", rot
    try:
        failures, detail, stats = run_sweep(
            tsd, sample, test_src, driver_src, keys)
    except HollowError as e:
        print(f"hollow-sample: FAIL - {e}")
        return 1
    secs = time.monotonic() - started
    for site in sample:
        verdict = ("FAIL" if any(f[0] == site for f in failures)
                   else "HOLLOW")
        append_ledger(site, verdict,
                      stats["secs"] / max(1, len(sample)),
                      mode, rotation)
    if failures:
        for site, m, key, tok in failures:
            print(f"FAIL: {site} fails live [{m}] key {key!r} "
                  f"(token {tok!r}) - hollow by derivation, covered live")
        print(f"hollow-sample: FAIL - {detail}")
        return 1
    if mode == "auto":
        write_rotation(rotation + 1, rotations)
        ok, detail = read_ledger(sites)
        print(detail)
        if not ok:
            print("hollow-sample: FAIL - ledger reader failed")
            return 1
    print(f"hollow-sample: {len(sample)}/{len(sample)} sites HOLLOW "
          f"(rotation {rotation if rotation is not None else '-'}, "
          f"{stats['cells']} cells, {secs:.0f}s)")
    print(f"hollow-sample: PASS ({secs:.0f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
