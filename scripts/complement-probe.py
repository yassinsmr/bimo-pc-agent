#!/usr/bin/env python3
"""complement-probe.py -- section 58 (cycle 171).

Council 108, idea A (adopted as a named unit): the rotating
complement probe. Council 105, condition 5, left the cross-tool
probe's check 1 a SAFETY NET, not agreement evidence: covered
and hollow both derive from the same matrix_covered, so they
agree by construction. Section 57 upgraded check 1 to real
agreement on a sample of the hollow side. This script closes
the other side: every cycle it takes the next rotating covered
site (of 46) and proves it covered by a path that never trusts
the shared derivation for the verdict - live reduced-suite
cells on temp trees, one per serving (key, mode) pair, with
the driver mutated for real and the suite actually run.

What "covered" means here: some single-key deletion or
corruption fails the site. The static derivation
(expected_failing_set) says so and names the serving pairs;
this script checks it by execution. A site that stays green
under every serving pair raises a CLASSIFICATION-ALARM naming
the site and its pairs - it may be a hollow site misclassified
as covered, a dead serving key, or a drifted derivation - and
the probe FAILS loudly instead of passing silently.

The live cell (independent path):
  fresh_tree() -> reduce the suite to the sampled case only
  (text surgery on main()'s tuple in the temp tree copy) ->
  mutate the driver (delete_table_entry / corrupt_fix_text) ->
  run the reduced suite as a subprocess (MX.run_suite) ->
  read the FAIL lines with TWO independent readers that must
  agree on every cell output. No expected_failing_set, no
  matrix_covered anywhere in the verdict path.

Cost design (measured live in the cycle-171 pre-install
probes): one live cell bites in ~0.1s of suite time; the
dominant cost is the temp-tree boot. A site needs only ONE
biting pair to prove its coverage, so cells STOP at the first
bite - the usual cost is a single cell (~1-2s with boot). The
full pair sweep is paid only on the alarm path (a site green
under all its pairs). The serving-pair distribution over the
46 covered sites (live derivation sweep, cycle 171): {1: 3,
2: 30, 3: 1, 4: 5, 5: 1, 6: 4, 23: 1, 25: 1} - most sites are
served by one key in both modes (2 pairs); the poles 49 (23
pairs) and 68 (25 pairs) are served by nearly every key in
delete mode ("missing from the tree" sites).

Pre-flight (council 97, idea A shape): the reduced suite runs
once unmutated first and must pass rc=0 with the full count -
so a COVERED verdict can never be a false pass from a broken
harness, and an ALARM can never be a false alarm from a
broken harness either. A pre-flight failure is HARNESS-FAIL,
never a verdict.

Modes:
  --auto            rotating covered site (default): the next
                    rotation index is read from
                    scripts/.complement-probe-rotation (gitignored)
                    and advanced ONLY after a COVERED verdict
                    (council 97 condition 4 shape, as re-decided
                    by council 101: an out-of-range state resets
                    to 0 with an explicit printed line and a
                    ledger line; a missing state writes a
                    rotation-reset line, council 108 condition 5
                    shape).
  --full            all 46 covered sites in one sweep (the
                    checked set is the only difference).
  --case ID         one covered site, for diagnosis (ID from
                    --list: N42).
  --list            print the covered sites, their tokens, and
                    the rotation state.
  --self-test       re-prove the probe's bite (seven twins
                    T0-T6).
  --read-ledger     run the ledger reader only (council 101
                    condition 5 shape): fails loudly naming
                    covered sites uncovered in a full rotation
                    cycle, or whose verdict flipped between the
                    last two complete cycles without a change
                    record in
                    scripts/.complement-probe-changes.jsonl.
                    Between the last two complete cycles the
                    reader also WARNS (never fails) when a
                    site's serving-pair count shrinks or its
                    biting pair changes without a change record
                    - an early drift signal (council 109 ideas
                    B/C).
Before any cell, a no-op pre-flight runs the reduced suite once
and requires exit 0 with the count equal to the sample size.
Every --auto/--full/--case run appends one JSONL line per
sampled site to scripts/.complement-probe-ledger.jsonl
(gitignored): COVERED lines carry the biting pair, the cells
tried and the serving-pair count; ALARM lines carry the full
serving-pair list; a harness failure writes a "harness-fail"
note line (council 109 condition 5) instead of a verdict line.

The alarm release valve (council 109 condition 4): a site the
council confirms covered through a path outside its derived
serving keys is recorded as an exemption in
scripts/.complement-probe-changes.jsonl (council number +
reason). The probe passes over an exempt site with an EXEMPT
ledger line and the rotation advances. No exemption exists
without a council decision recorded there - there is no skip
flag in the probe. The other exit path needs no valve: fix
the derivation or the site until a serving pair bites, with
a change record if a verdict flips; if repair is impossible,
the matter returns to the council.

The two FAIL readers (council 109, G1): the cell verdict path
calls HS.read_failures, which runs the matrix reader
(MX.failing_cases) and the second reader (HS.read_failures_own)
and raises HollowError on ANY disagreement - the cell then
fails loudly as a ComplementError, never counted as a bite and
never counted as green. The agreement check lives in
hollow-sample.py, not here; this script relies on it and never
re-implements it.
Consumer: the pre-seal gate (check 22 runs
--auto; check 23 runs --self-test) and the council on any
change to the covered sites or the sweep. Exit 0 when every
sampled site bites under a serving pair, 1 otherwise.

Alarm diagnosis procedure (council 109, idea A - adopted as
a documented procedure): after a pre-seal failure on an
alarm, the cycle runs --case <site> + --full and writes one
diagnosis note: ISOLATED (only this site alarms) or
SYSTEMATIC (several sites alarm, or the same key fails
everywhere) - once per alarm episode, not every cycle.
Full automation of the diagnosis stays on the improvements
list.
ASCII only.

Declared limits (read before citing this script as proof):
  1. Order-dependence: the reduced suite cannot see a failure
     that appears only through interaction with another case in
     the full suite. Mitigation: the pre-flight plus the full
     deletion matrix (exact verdict) remains the backstop.
  2. The probe guards the classification, not the logic: a
     covered site biting under its key may itself assert
     something logically wrong - the correlated blindness in
     the shared derivation remains (the open blind spot).
  3. A classification alarm is a signal to investigate, not a
     final verdict: a green site may be covered through a path
     other than its derived serving keys (for example an
     assertion outside the table) - manual investigation
     decides, and the probe never reclassifies on its own.
"""
import importlib.util
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "scripts" / "test-seal-doctor.py"
DRIVER = ROOT / "scripts" / "check-seal-definition.py"
STATE_FILE = ROOT / "scripts" / ".complement-probe-rotation"
LEDGER = ROOT / "scripts" / ".complement-probe-ledger.jsonl"
CHANGES = ROOT / "scripts" / ".complement-probe-changes.jsonl"
SAMPLE = 1


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MX = _load("seal_deletion_matrix",
            ROOT / "scripts" / "seal-deletion-matrix.py")
RF = _load("reverse_fuzz", ROOT / "scripts" / "reverse-fuzz.py")
HS = _load("hollow_sample", ROOT / "scripts" / "hollow-sample.py")


class ComplementError(Exception):
    """A probe-method failure that must fail loudly, not wrap."""


def covered_sites(test_src, driver_src, keys):
    """The covered sites, live-derived (the derivation selects
    the sample and the serving pairs only - the verdict never
    uses it). Sorted names: "N42" for tree cases."""
    covered = RF.matrix_covered(test_src, driver_src, keys)
    return sorted(("N" + str(tok) for tok in covered),
                   key=lambda s: MX._token_key(
                       MX._case_token(RF._case_fn_name(s))))


def serving_pairs(test_src, driver_src, keys, site):
    """The (mode, key) pairs serving `site`, live-derived.
    A pair serves the site when the site's token is in that
    pair's expected failing set. Order: delete mode first,
    then corrupt, keys in suggest-table order - the first
    pair is the cheapest bite to try."""
    token = MX._case_token(RF._case_fn_name(site))
    pairs = []
    for mode in ("delete", "corrupt"):
        for key in keys:
            exp = MX.expected_failing_set(test_src, driver_src,
                                          key, mode)
            if token in exp:
                pairs.append((mode, key))
    return pairs


def run_cell_pair(tsd, site, mode, key, test_src):
    """One live cell: the reduced suite (the site's case only)
    on a temp tree with the driver mutated for (mode, key).
    Returns True when the site bites (fails naming itself).
    Raises ComplementError on any harness failure (mutation
    did not apply, timeout, unreadable failure, unattributed
    failure) - a dead serving key can never pass silently.
    Temp trees are kept ONLY on a harness failure (a defect
    to investigate). A bite is the expected success, so its
    tree is cleaned up - keeping one tree per biting cell
    left ~84M in /tmp per --full (council 109, chair-found:
    tmpfs is 512M and a full /tmp killed the matrix in
    cycle 167)."""
    fn = RF._case_fn_name(site)
    token_to_site, span_to_site = HS.build_token_map(test_src, [site])
    tree = tsd.fresh_tree()
    keep = False
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        p.write_text(HS.reduce_suite_text(p.read_text(), [fn]))
        if mode == "delete":
            mutated = tsd.delete_table_entry(tsd.driver_text(tree),
                                             key)
            if f'"{key}",' in mutated:
                raise ComplementError(
                    f"key deletion did not apply for {key!r}")
        else:
            mutated = MX.corrupt_fix_text(
                tsd, tsd.driver_text(tree), key)
            if MX.CORRUPT_MARKER not in mutated:
                raise ComplementError(
                    f"fix corruption did not apply for {key!r}")
        tsd.set_driver_text(tree, mutated)
        rc, out = MX.run_suite(tree)
        if rc is None:
            raise ComplementError(
                f"cell timed out [{mode}] {key!r} - kept tree: {tree}")
        tokens, span_aborts = HS.read_failures(out)
        cell_failures = HS.attribute_failures(
            tokens, span_aborts, token_to_site, span_to_site,
            mode, key)
        bites = any(f[0] == site for f in cell_failures)
        if rc != 0 and not tokens and not span_aborts:
            keep = True
            raise ComplementError(
                f"cell failed with no readable failure [{mode}] "
                f"{key!r} rc={rc} - kept tree: {tree}\n"
                f"{out[-1500:]}")
        return bites
    except ComplementError:
        keep = True
        raise
    except Exception as e:  # noqa: BLE001 - abort is a loud FAIL
        keep = True
        raise ComplementError(
            f"cell aborted [{mode}] {key!r}: {e!r} - kept tree: {tree}")
    finally:
        if not keep:
            shutil.rmtree(tree, ignore_errors=True)


def prove_site(tsd, site, test_src, driver_src, keys):
    """Prove one covered site live. Returns (verdict, detail,
    cells, pairs, biting_pair) where verdict is "COVERED"
    (bites under a serving pair) or "ALARM" (green under every
    serving pair, or no serving pair at all). Raises
    ComplementError on a harness failure. Cells stop at the
    first bite."""
    fn = RF._case_fn_name(site)
    ok, detail = HS.run_preflight(tsd, [fn])
    if not ok:
        raise ComplementError(f"HARNESS-FAIL pre-flight: {detail}")
    pairs = serving_pairs(test_src, driver_src, keys, site)
    if not pairs:
        return ("ALARM",
                f"{site}: no serving pair in the derivation - "
                f"claimed covered but no key serves it", 0, pairs, None)
    cells = 0
    for mode, key in pairs:
        cells += 1
        if run_cell_pair(tsd, site, mode, key, test_src):
            return ("COVERED",
                    f"{site} bites [{mode}] key {key!r} "
                    f"(cell {cells} of {len(pairs)})", cells, pairs,
                    [mode, key])
    return ("ALARM",
            f"{site} stayed green under all {len(pairs)} serving "
            f"pairs: {pairs}", cells, pairs, None)


def append_ledger(site, verdict, secs, mode, rotation, pairs=None,
                  biting_pair=None, cells=None):
    """One ledger line per sampled site. COVERED lines carry
    the biting pair, the cells tried and the serving-pair count
    (council 109 conditions 3 + ideas B/C: a dead serving pair
    must be visible in the permanent record, and the reader
    compares the biting pair and the pair count between complete
    cycles as an early drift signal). ALARM lines carry the
    full serving-pair list."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": site, "verdict": verdict, "poison": None,
           "secs": round(secs, 1), "pass": verdict in ("COVERED", "EXEMPT"),
           "mode": mode, "rotation": rotation}
    if pairs is not None:
        rec["pairs"] = [[m, k] for m, k in pairs]
        rec["pairs_count"] = len(pairs)
    if biting_pair is not None:
        rec["biting_pair"] = biting_pair
    if cells is not None:
        rec["cells"] = cells
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_ledger_note(kind, fields):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "kind": kind}
    rec.update(fields)
    with open(LEDGER, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_change_record(site, reason, cycle):
    """Record a change to a covered site (council 103 condition
    3 shape): a verdict flip is excused ONLY by a record here."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "target": site, "reason": reason, "cycle": cycle}
    with open(CHANGES, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def append_exemption(site, council, reason):
    """Record a council-granted exemption (council 109
    condition 4, the alarm release valve): a site the council
    confirmed covered through a path outside its derived
    serving keys. The probe passes over an exempt site with an
    EXEMPT ledger line and the rotation advances. No exemption
    exists without a council decision recorded here with its
    council number - there is no skip flag in the probe."""
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "kind": "exemption", "target": site, "council": council,
           "reason": reason}
    with open(CHANGES, "a", encoding="ascii") as f:
        f.write(json.dumps(rec) + "\n")


def read_exemptions(changes_path=None):
    """Sites with a live council exemption (see
    append_exemption)."""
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
        if rec.get("kind") == "exemption" and rec.get("target"):
            out.add(rec["target"])
    return out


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
    rotations = max(1, site_count)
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
        if record:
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
    loudly naming (a) covered sites uncovered in a full rotation
    cycle, and (b) sites whose verdict flipped between the last
    two complete cycles without a change record. Until one
    complete cycle exists, the coverage check is deferred with a
    note; until two, the flip check is deferred the same way."""
    recs = [r for r in read_ledger_records(ledger_path)
            if r.get("mode") == "auto"]
    if not recs:
        return True, "ledger reader: no auto records yet - checks deferred"
    rotations = max(1, len(site_names))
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
        return False, (f"ledger reader: covered sites uncovered in the "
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
                       f"scripts/.complement-probe-changes.jsonl: "
                       f"{flipped}")
    # Drift warnings (council 109 ideas B/C - signals, never
    # failures): a site's serving-pair count shrinking, or its
    # biting pair changing, between the last two complete
    # cycles without a change record. Both need the new ledger
    # fields, so records written before condition 3 simply
    # skip the comparison.
    def _cycle_map(cycle):
        out = {}
        for rot in cycle:
            for r in cycle[rot]:
                out[r["target"]] = r
        return out

    prev_map = _cycle_map(prev)
    latest_map = _cycle_map(latest)
    warnings = []
    for site in sorted(latest_map):
        old = prev_map.get(site)
        new = latest_map[site]
        if old is None or site in changed:
            continue
        old_count = old.get("pairs_count")
        new_count = new.get("pairs_count")
        if (isinstance(old_count, int) and isinstance(new_count, int)
                and new_count < old_count):
            warnings.append(
                f"pair-count shrank for {site}: {old_count} -> "
                f"{new_count}")
        old_bite = old.get("biting_pair")
        new_bite = new.get("biting_pair")
        if (old_bite is not None and new_bite is not None
                and old_bite != new_bite):
            warnings.append(
                f"biting pair changed for {site}: {old_bite} -> "
                f"{new_bite}")
    detail = (f"ledger reader: {len(complete)} complete cycles, "
              f"all {len(site_names)} sites covered, no "
              f"unnamed flips")
    if warnings:
        detail += " - DRIFT WARNINGS (investigate, not failures): " \
            + "; ".join(warnings)
    return True, detail


def run_self_test(tsd, test_src, driver_src, keys):
    """Seven twins T0-T6; each must behave as expected, or the
    self-test fails. Returns (ok, detail)."""
    results = []

    def twin(name, cond, detail):
        results.append((name, cond, detail))

    sites = covered_sites(test_src, driver_src, keys)
    rot, rotations = read_rotation(len(sites), record=False)
    site = sites[rot]

    # T0: live positive control - the rotating covered site
    # bites under a serving pair (no state advanced, no ledger
    # written).
    try:
        verdict, detail, cells, _pairs, _bite = prove_site(
            tsd, site, test_src, driver_src, keys)
        twin("T0 live positive control",
             verdict == "COVERED",
             f"rotation {rot} site {site}: {detail}" if verdict == "COVERED"
             else f"rotation {rot} site {site} did not bite: {detail}")
    except ComplementError as e:
        twin("T0 live positive control", False, f"harness failed: {e}")

    # T1: a fabricated hollow site in the sample must raise the
    # alarm, not pass - the probe's whole reason to exist. The
    # hollow site is derived live (never hardcoded): it has no
    # serving pair, so the alarm path is the only honest exit.
    hollow = HS.hollow_sites(test_src, driver_src, keys)
    if not hollow:
        twin("T1 fabricated hollow site raises the alarm",
             False, "no hollow site derived live - cannot run T1")
    else:
        fake = hollow[0]
        try:
            verdict, detail, _cells, _pairs, _bite = prove_site(
                tsd, fake, test_src, driver_src, keys)
            twin("T1 fabricated hollow site raises the alarm",
                 verdict == "ALARM",
                 f"hollow {fake} as a covered sample: {detail}"
                 if verdict == "ALARM"
                 else f"hollow {fake} PASSED as covered - the "
                      f"probe is blind: {detail}")
        except ComplementError as e:
            twin("T1 fabricated hollow site raises the alarm",
                 False, f"harness failed: {e}")

    # T2: a dead serving key is caught, not passed - a fabricated
    # key whose deletion cannot apply must fail loudly through
    # the real cell machinery (delete mode: the entry literal
    # is absent; corrupt mode: the entry span cannot be found).
    # NOTE: this twin proves the machinery refuses a
    # non-applying mutation; a real dead key cannot arise from
    # the live derivation (the suggest table is read from the
    # same driver), so the twin guards the method, not a live
    # key.
    try:
        run_cell_pair(tsd, site, "delete", "no-such-key", test_src)
        twin("T2 dead serving key (delete) fails loudly", False,
             "a fabricated key's cell passed silently")
    except ComplementError as e:
        twin("T2 dead serving key (delete) fails loudly", True, str(e))
    try:
        run_cell_pair(tsd, site, "corrupt", "no-such-key", test_src)
        twin("T2 dead serving key (corrupt) fails loudly", False,
             "a fabricated key's cell passed silently")
    except ComplementError as e:
        twin("T2 dead serving key (corrupt) fails loudly", True, str(e))

    # T3: the pre-flight bites - the rotating site's case
    # stubbed to always fail must fail the reduced suite
    # unmutated (the exact run the pre-flight performs), so the
    # pre-flight would refuse any verdict on that tree.
    tree = tsd.fresh_tree()
    try:
        p = tree / "scripts" / "test-seal-doctor.py"
        text = p.read_text()
        fn = RF._case_fn_name(site)
        start = text.index(f"def {fn}():")
        nxt = text.index("\ndef ", start + 1)
        stub = (f"def {fn}():\n    check({site!r}, False, \"\")\n")
        p.write_text(HS.reduce_suite_text(
            text[:start] + stub + text[nxt + 1:], [fn]))
        rc, out = MX.run_suite(tree)
        twin("T3 pre-flight bites on stubbed case",
             rc != 0 and site in out,
             f"stubbed {site} reduced suite rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)

    # T4: the ledger reader bites - a synthetic ledger with a
    # complete cycle that never covers the last site fails
    # naming it. With one site per rotation, dropping a site
    # would drop its rotation and the reader would (honestly)
    # defer as an incomplete cycle - so the last rotation
    # carries a DUPLICATE of the first site instead: all 46
    # rotations are present, but only 45 distinct sites.
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="complement-ledger-t4-"))
    try:
        fake_ledger = tmp / "ledger.jsonl"
        lines = []
        for rot_i in range(len(sites)):
            target = sites[rot_i] if rot_i < len(sites) - 1 else sites[0]
            lines.append(json.dumps(
                {"target": target, "verdict": "COVERED",
                 "mode": "auto", "rotation": rot_i}))
        fake_ledger.write_text("\n".join(lines) + "\n")
        ok, detail = read_ledger(sites, ledger_path=fake_ledger)
        twin("T4 ledger reader names the missing site",
             not ok and sites[-1] in detail,
             detail)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # T5: the sweep-alarm twin (council 109 condition 1) - the
    # production alarm path, which T1 never exercises (T1
    # takes the zero-pair branch with 0 cells). A covered site
    # with >= 2 derived serving pairs (N42: delete + corrupt
    # of one key) is FORCED green under every pair by stubbing
    # its case to always pass in a twin repo copy; the sweep
    # must then return ALARM after trying ALL its pairs
    # (cells == len(pairs)), naming the site and its pairs.
    # The pairs are derived from the REAL sources (the twin
    # repo only supplies the execution trees), so the twin
    # proves the loop, not the derivation.
    twin_site = None
    twin_pairs = None
    for cand in sites:
        p = serving_pairs(test_src, driver_src, keys, cand)
        if len(p) >= 2:
            twin_site, twin_pairs = cand, p
            break
    if twin_site is None:
        twin("T5 sweep-alarm twin (forced green under all pairs)",
             False, "no covered site with >= 2 serving pairs found")
    else:
        twin_repo = Path(tempfile.mkdtemp(prefix="complement-twin-t5-"))
        try:
            shutil.copytree(ROOT / "scripts", twin_repo / "scripts",
                            ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / ".github", twin_repo / ".github")
            p = twin_repo / "scripts" / "test-seal-doctor.py"
            text = p.read_text()
            fn = RF._case_fn_name(twin_site)
            start = text.index(f"def {fn}():")
            nxt = text.index("\ndef ", start + 1)
            stub = (f"def {fn}():\n    check({twin_site!r}, True, \"\")\n")
            p.write_text(text[:start] + stub + text[nxt + 1:])
            twin_tsd = _load("twin_test_seal_doctor",
                             twin_repo / "scripts" / "test-seal-doctor.py")
            verdict, detail, cells, pairs, _ = prove_site(
                twin_tsd, twin_site, test_src, driver_src, keys)
            twin("T5 sweep-alarm twin (forced green under all pairs)",
                 verdict == "ALARM" and cells == len(twin_pairs)
                 and pairs == twin_pairs,
                 f"{twin_site} forced green: {detail} "
                 f"(cells={cells}, pairs={len(twin_pairs)})"
                 if verdict == "ALARM"
                 else f"{twin_site} did not alarm: {detail}")
        except ComplementError as e:
            twin("T5 sweep-alarm twin (forced green under all pairs)",
                 False, f"harness failed: {e}")
        finally:
            shutil.rmtree(twin_repo, ignore_errors=True)

    # T6: the exemption valve (council 109 condition 4) - a
    # council-recorded exemption is read back as live, a site
    # without one is not exempt, and a ledger with an EXEMPT
    # line covers the site for the cycle. Data-level, on temp
    # files only: no exemption is written to the real changes
    # file by this twin.
    tmp = Path(tempfile.mkdtemp(prefix="complement-exempt-t6-"))
    try:
        fake_changes = tmp / "changes.jsonl"
        fake_changes.write_text(json.dumps(
            {"kind": "exemption", "target": sites[0],
             "council": 109, "reason": "twin exemption"}) + "\n")
        exempt = read_exemptions(changes_path=fake_changes)
        twin("T6 exemption is read back live",
             exempt == {sites[0]},
             f"exempt sites: {sorted(exempt)}")
        fake_ledger = tmp / "ledger.jsonl"
        lines = []
        for rot_i in range(len(sites)):
            target = sites[rot_i]
            verdict = "EXEMPT" if rot_i == 0 else "COVERED"
            lines.append(json.dumps(
                {"target": target, "verdict": verdict,
                 "mode": "auto", "rotation": rot_i}))
        fake_ledger.write_text("\n".join(lines) + "\n")
        ok, detail = read_ledger(sites, ledger_path=fake_ledger,
                                 changes_path=fake_changes)
        twin("T6 exempt site counts as covered in the cycle",
             ok and "one complete cycle" in detail,
             detail)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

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
    sites = covered_sites(test_src, driver_src, keys)
    started = time.monotonic()
    if "--list" in argv:
        rot, rotations = read_rotation(len(sites))
        print(f"{len(sites)} covered sites, sample {SAMPLE}, "
              f"{rotations} rotations, next rotation {rot}:")
        for site in sites:
            fn = RF._case_fn_name(site)
            toks, _ = HS.site_tokens(test_src, fn)
            print(f"  {site} ({fn}): "
                  f"{sorted(toks, key=MX._token_key)}")
        print("note: serving-pair counts are not derived here - "
              "one site's derivation is ~12s; see --case for a "
              "site's pairs")
        return 0
    if "--read-ledger" in argv:
        ok, detail = read_ledger(sites)
        print(detail)
        print(f"complement-probe ledger: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    if "--self-test" in argv:
        ok, detail = run_self_test(tsd, test_src, driver_src, keys)
        print(detail)
        print(f"complement-probe self-test: {'PASS' if ok else 'FAIL'} "
              f"({time.monotonic() - started:.1f}s)")
        return 0 if ok else 1
    if "--case" in argv:
        i = argv.index("--case")
        if i + 1 >= len(argv) or argv[i + 1] not in sites:
            print("FAIL: --case needs a covered site id (see --list)")
            return 1
        sample = [argv[i + 1]]
        mode, rotation = "case", None
    elif "--full" in argv:
        sample = sites
        mode, rotation = "full", None
    else:  # --auto (bare): rotating covered site
        rot, rotations = read_rotation(len(sites))
        sample = [sites[rot]]
        mode, rotation = "auto", rot
    cells_total = 0
    alarms = []
    exempted = 0
    exempt = read_exemptions()
    for site in sample:
        site_started = time.monotonic()
        if site in exempt:
            # Council-granted exemption (condition 4): the site
            # was confirmed covered through a path outside its
            # derived serving keys. The probe passes over it
            # with an EXEMPT ledger line and the rotation
            # advances - the exemption record (council number +
            # reason) is the audit trail.
            append_ledger(site, "EXEMPT",
                          time.monotonic() - site_started,
                          mode, rotation)
            print(f"EXEMPT: {site} (council exemption - covered "
                  f"via an off-table path, see "
                  f"scripts/.complement-probe-changes.jsonl)")
            exempted += 1
            continue
        try:
            verdict, detail, cells, pairs, biting_pair = prove_site(
                tsd, site, test_src, driver_src, keys)
        except ComplementError as e:
            # Council 109 condition 5: a harness failure leaves
            # a durable ledger line before exiting 1 - a pinned
            # rotation with no audit trail is a silent stall.
            append_ledger_note("harness-fail",
                               {"target": site, "error": str(e),
                                "mode": mode, "rotation": rotation})
            print(f"complement-probe: FAIL - {e}")
            return 1
        cells_total += cells
        append_ledger(site, verdict,
                      time.monotonic() - site_started,
                      mode, rotation,
                      pairs, biting_pair, cells)
        if verdict == "ALARM":
            alarms.append((site, detail))
        else:
            print(f"COVERED: {detail}")
    secs = time.monotonic() - started
    if alarms:
        for site, detail in alarms:
            print(f"CLASSIFICATION-ALARM: {detail}")
        print(f"complement-probe: FAIL - {len(alarms)} of "
              f"{len(sample)} sites alarmed "
              f"({cells_total} cells, {secs:.0f}s)")
        return 1
    if mode == "auto":
        write_rotation(rotation + 1, rotations)
        ok, detail = read_ledger(sites)
        print(detail)
        if not ok:
            print("complement-probe: FAIL - ledger reader failed")
            return 1
    covered_n = len(sample) - len(alarms) - exempted
    print(f"complement-probe: {covered_n}/{len(sample)} sites "
          f"COVERED"
          f"{f' + {exempted} EXEMPT' if exempted else ''} (rotation "
          f"{rotation if rotation is not None else '-'}, "
          f"{cells_total} cells, {secs:.0f}s)")
    print(f"complement-probe: PASS ({secs:.0f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
