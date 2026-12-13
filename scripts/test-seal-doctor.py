#!/usr/bin/env python3
"""test-seal-doctor.py - section 44 (cycle 154).

Permanent fixtures for the seal driver's negative shapes (council 92
improvements list, sunset rule: execute or delete explicitly in
cycle 154). Each case builds a mutated copy of the real seal tree
(scripts/ + .github/workflows/) in a temp dir - the repo is never
touched - runs the driver in normal mode and in --suggest-fix mode,
and asserts the exit code and the named failure / suggestion.

Shapes pinned (names from cycles 152-153):
  N0  baseline - clean tree passes both modes
  N1  declared script missing from the tree
  N3  trigger_paths drift (definition only)
  N10b trigger-coverage hole (path removed from workflow AND definition)
  N11 unclassified workflow file
  N15 regex-only mention (ghost.ps1.txt - derivations disagree +
      unknown extension). Mention only: no ghost.ps1 file, no
      declaration, no trigger line - a literal trigger line for
      ghost.ps1 would itself hand the tokeniser the name and mask
      the disagreement (builder's correction, found while pinning).
  N16 token-only name, now legitimate (weird+name.ps1 - exit 0)
  N17 trailing sentence period (ghost.ps1. - exit 0)
  N19 capitalised reference (Scripts/... - exit 0)
  N20 trailing colon (ghost.ps1: - exit 0)
  N21 dollar name, now legitimate (weird$name.ps1 - exit 0)
  N22 unknown extension mention (.bat)
  N23 orphan script file on disk
  N24 variable-held reference only (no literal scripts/ mention)
  N26 deleted seal workflow file - the doctor must say "restore
      the workflow file" and never suggest removing a seal workflow
      from the definition (council 93, blocking condition 1 - the
      seal-shrink path)
  suggest-coverage: every fail(...) message template in the driver
      matches at least one _suggest table key (council 93, idea A)
  N18 check-6 FRAGMENT: SEAL_FILES missing an invoked script
  N25 check-8 FRAGMENT: a seal workflow mentioning the driver
      (fragments pin the data, not the bash path: pre-seal checks
      6/8 bash loops are unpinned by fixtures and covered only by
      the live pre-seal run - council 93, recorded gap)
  CLI missing workflow file for --derive-tokenized
  N27-N39 (section 45, cycle 155): live fixtures for the 13
      _suggest keys the coverage check alone used to cover (cycle
      154 recorded gap: 10/23 practised live). After these, all 23
      keys are exercised by a real driver run, not just by key
      existence:
  N27 non-seal workflow listed but missing (new entry, absent file)
  N28 classified workflow file missing (same mutation as N27 -
      both messages fire together; this case pins the second one)
  N29 trigger_branches drift (definition says dev, workflow main)
  N30 no workflow_dispatch (line removed from arrival)
  N31 local-only script referenced by a workflow (capture-test-
      output.sh mentioned in a watchdog comment - also fires
      scripts_referenced drift, asserted by presence like N15;
      a .py local-only name would never be derived at all, so the
      .sh name is the one that exercises the check)
  N32 local-only script matches a trigger path (test-seal-doctor
      added as a watchdog trigger path, workflow + definition)
  N33 non-seal workflow with an empty reason
  N34 derivation found no referenced scripts (minimal new seal
      workflow with no scripts/ mention at all)
  N35 workflow YAML does not parse (broken line appended)
  N36 seal-definition.json version is 2, expected 1
  N37 definition lists no seal workflows
  N38 .github/workflows/ holds no .yml files
  N39 scripts/ holds no script files
  N40 (section 45, council 94 blocking condition 2): broken
      seal-definition.json - the 24th suggestion path, outside the
      _suggest table, pinned live at last
  N41 (section 45, council 94 idea 1, adopted directly): _one_line
      flattens a hand-made multi-line message - the flattening
      property itself, independent of PyYAML's wording
  N42-N47 (section 46, cycle 156): the integrated negative-control
      package (council 94 ideas 2+3, adopted directly merged) -
      three modes, two keys each, proving these six fixtures bite:
      mode 1 (delete a _suggest table key from a temp driver copy -
      the case must fall back to the generic suggestion), mode 2
      (corrupt a fix text - the corrupted marker must appear, the
      original must not), mode 3 (reverse the order of two nested
      keys - the generic "missing from the tree" key moved before a
      specific key must steal its suggestion). Each case asserts
      first that its driver mutation really applied, then runs the
      mutated driver AND the real driver on the same tree mutation
      as a positive control - a complete control pair per case.
      Scope, stated plainly (council 95, blocking condition 1):
      the negative control covered 6 of the 23 _suggest keys; the
      other 17 keys had no negative control yet - closed by
      section 47 (cycle 157), which adds a delete-mode control
      for every remaining key plus one nested order pair (N67).
      After section 47 the control covers 23 of the 23.
  N50-N66 (section 47, cycle 157): delete-mode negative control
      for the 17 remaining keys - one case per key, each reusing
      a live fixture's tree mutation (N53 adds the only new tree
      mutation: a script mentioned by a workflow but declared
      nowhere, firing scripts_referenced drift + unclassified
      script file). Each case asserts first that its key deletion
      really applied, then runs the mutated driver AND the real
      driver on the same tree mutation as a positive control.
      Multi-failure trees are asserted by counts, and the
      non-targeted suggestions must stay specific - proving the
      deletion touched the intended key alone. Two keys fall to
      the generic KEY's fix, not the fallback, because their
      messages contain "missing from the tree" (N58: classified
      workflow file missing; N66 deletes the generic key itself,
      so its failure falls to the fallback). After this section
      the negative control covers 23 of the 23 keys.
  N67 (section 47, cycle 157): one nested order pair - the
      generic key moved before "classified workflow file
      missing" on the N28 tree: only the classified line flips
      to the generic fix, the non-seal line keeps its specific
      fix (its key sits at position 0, before the moved generic).
      "Last pair" would be imprecise (council 96): one template
      matches three keys - the non-seal message contains the
      seal-listed key and the generic key - so two other order
      pairs exist (non-seal<>seal-listed, generic<>seal-listed);
      they have no dedicated mode-3 case, but the positive
      fixtures catch them (swap probes: 0<>1 fails
      N27+N46+N58+N64+N67, generic<>seal-listed fails N28+N46).
  N68 (section 47, council 96 blocking condition 2, adopted
      directly): the key-set equality meta-test - the set of keys
      with a live negative control (delete, swap, or corrupt)
      must equal the _suggest table keys, so a future 24th key
      cannot slip through by bumping N49's count alone. Static,
      like N49: it reads the test file's own AST, so adding a
      control case updates the set with no hand-kept list.
  Section 49 (cycle 159): the span-strictness pins N69-N74 -
      the mutation helper table_entry_span is the single shared
      channel every delete/swap/corrupt control uses to find its
      target, and its abort is what makes a delete cell fail
      (council 97). A lenient span passes the clean suite
      (every real key is present and unique) and still passes
      its matrix cell (the control fails by abort or by crash,
      which the cell counts as a hit) - so the drift is
      invisible until the pins catch it at the source, on a
      synthetic trap table in memory. The pins are named
      case_span_* on purpose, and every mutation-helper call in
      them passes its key/needle through a subscript, never a
      literal: the deletion-matrix derivation walks only
      case_nNN functions and demands constant keys there, and
      N68 walks every helper call in this file - a literal
      synthetic key in either place would poison the control
      map. A future reader must keep both: the case_span_*
      names AND the subscript keys, or the matrix and N68
      break loudly (which is the guard working, not a bug).
  N69-N74 + N71b + N75-N76 (section 49, cycle 159, reworked
      in-cycle by council 98): the span-strictness pins -
      N71b closes the swallowing hole (a new entry start before
      the close raises), N75 guards registration (defined cases
      equal registered cases), N76 pins the matrix's own
      corrupt_fix_text channel on twins. The helper normalises a
      missing close to an explicit AssertionError, and _raises is
      type-checked (a TypeError from a bug must not count as
      'failed loudly').
      the blind spot council 97 named. table_entry_span is the
      single shared channel every delete/swap/corrupt mutation
      finds its target through, so its strictness is pinned on a
      synthetic trap table in memory (never the driver): exact
      span boundaries (N69), a missing or prefix-only key failing
      loudly (N70), a duplicated key and a missing end failing
      loudly (N71), delete removing exactly the entry's lines
      (N72), swap exchanging exactly the two entries (N73), and
      corrupt asserting needle uniqueness (N74). Probed before
      pinning (cycle 159): a lenient fallback-span drift leaves
      the clean suite 61/61 green and a matrix cell MATRIX PASS
      while the control failed by crash, not by fallback - the
      pins are the only alarm for that drift. Naming guard: the
      cases are case_span_* (not case_nNN) and every mutation
      helper call in them passes its key/needle through a
      variable, so neither the matrix key-map derivation nor N68
      can read a synthetic key as a control - a literal would
      poison both.
  N48 (section 46, council 95 idea A, adopted directly): the
      shape-contract guard - one meta-test asserting every _suggest
      table entry still matches what table_entry_span assumes
      (starts at `("key",`, ends at `"),`, keys unique, spans
      disjoint and in order), so a reformat fails once, named,
      instead of six cases failing obscurely. Shape only, no count
      pin: a new well-shaped entry must not break it.
  N49 (section 46, council 95 idea C, adopted directly): the
      static vacuity audit for the whole _suggest table - for each
      of the 23 keys, its fix text must not be a substring of any
      fail() template carrying that key, and the generic "missing
      from the tree" key must come last among the keys matching its
      messages. The count 23 is pinned deliberately: adding a key
      must update this pin by hand. (Probed before pinning: zero
      collisions, zero order violations, generic index 22 of 23.)
      Guards vacuity and order only - the live negative controls
      for all 23 keys are N42-N47 (section 46) and N50-N67
      (section 47); N68 pins that the two sets are equal, so a
      new key cannot pass by bumping this pin alone.
  N42 delete "trigger_branches drift" key -> N29 mutation
  N43 delete "no workflow_dispatch" key -> N30 mutation
  N44 corrupt "set the workflow's trigger_paths" -> N3 mutation
  N45 corrupt "set version to 1" -> N36 mutation
  N46 generic "missing from the tree" moved before "non-seal
      workflow listed but missing" -> N27 mutation (both lines flip)
  N47 generic moved before "seal workflow file missing" only ->
      N26 mutation (only the inventory-loop line flips; the
      workflow-loop line stays specific - the swap touched the
      intended key alone)

Usage: python3 scripts/test-seal-doctor.py
Exit 0 when every case passes, 1 otherwise. ASCII only.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "scripts" / "check-seal-definition.py"
WATCHDOG = ".github/workflows/windows-watchdog.yml"
ARRIVAL = ".github/workflows/arrival-dry-run.yml"

RESULTS = []


def suggested_lines(out):
    """SUGGESTED FIX lines only (council 93, blocking condition 4).

    A suggestion assertion must prove the doctor said it - a
    substring that already appears in the normal-mode FAIL line
    proves nothing (the council-89 vacuous-pass lesson, found
    here in N3/N11/N22/N15 by the council).
    """
    return [l for l in out.splitlines()
            if l.startswith("SUGGESTED FIX")]


GENERIC_FALLBACK = "fix the named mismatch by hand"
GENERIC_KEY_FIX = ("remove the entry from scripts/seal-definition.json "
                   "or restore the file")


def suggested_fixes(out):
    """Fix texts only - the part after "]: " on each SUGGESTED FIX line.

    Section 47 (the N52 trap): a needle must prove the doctor's
    FIX said it, not the bracketed failure message - the
    unknown-extensions message itself contains "extend the suffix
    set", so a whole-line assertion would pass vacuously on the
    mutated driver. The format is "SUGGESTED FIX [<msg>]: <fix>",
    so the first "]: " separates the two.
    """
    fixes = []
    for l in suggested_lines(out):
        fixes.append(l.split("]: ", 1)[1] if "]: " in l else l)
    return fixes


def count_sugg(out, needle):
    """SUGGESTED FIX lines whose FIX part contains needle (a count).

    Section 47: multi-failure trees need counts - a targeted fix
    must be absent (0) while the other lines keep theirs, and
    exactly the targeted failure must fall back (generic == 1).
    Two different generics exist: the fallback text (no key
    matched) and the generic KEY's fix (the "missing from the
    tree" entry matched) - a case must name which one it expects.
    """
    return sum(1 for f in suggested_fixes(out) if needle in f)


def suggested_pairs(out):
    """(bracket message, fix text) pairs of the SUGGESTED FIX
    lines. The format is "SUGGESTED FIX [<msg>]: <fix>"."""
    pairs = []
    for l in suggested_lines(out):
        if "]: " not in l:
            continue
        bracket, fix = l.split("]: ", 1)
        pairs.append((bracket[len("SUGGESTED FIX ["):], fix))
    return pairs


def fallback_messages(out):
    """Bracketed failure messages of the SUGGESTED FIX lines
    whose FIX part is the generic fallback. Council 100,
    condition 2: a fallback COUNT alone cannot say WHICH
    failure fell back - the bracket names the failure, so
    attribution rides on the bracket, not on the count."""
    return [m for m, f in suggested_pairs(out)
            if GENERIC_FALLBACK in f]


def matched_key(msg, table_keys):
    """First table key (in table order) appearing in `msg` - the
    key _suggest itself would serve for this failure (it tries
    the table in order and returns the first substring hit).
    None when no key matches, which is exactly the fallback
    case."""
    for k in table_keys:
        if k in msg:
            return k
    return None


def new_fallbacks(out_mutated, out_real):
    """Messages that newly fell back: the multiset difference
    of fallback bracket-messages (mutated minus real). A count
    difference of +1 is not enough - the MESSAGE must be named,
    so a masquerade (the intended failure falling through to a
    later key while another failure falls back) cannot pass."""
    rest = list(fallback_messages(out_real))
    new = []
    for m in fallback_messages(out_mutated):
        if m in rest:
            rest.remove(m)
        else:
            new.append(m)
    return new


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name}"
          + (f" - {detail}" if detail and not ok else ""))


def fresh_tree():
    tmp = Path(tempfile.mkdtemp(prefix="seal-doctor-"))
    shutil.copytree(ROOT / "scripts", tmp / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / ".github", tmp / ".github")
    return tmp


def run_driver(tree, doctor=False):
    return run_driver_path(tree, DRIVER, doctor)


def run_driver_path(tree, driver_path, doctor=False):
    """Run a driver at a given path (the real one, or a mutated temp
    copy) against a temp tree. The negative-control cases (N42-N47)
    run a mutated copy; everything else runs the real driver."""
    cmd = [sys.executable, str(driver_path)]
    if doctor:
        cmd.append("--suggest-fix")
    cmd.append(str(tree))
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def driver_text(tree):
    return (tree / "scripts" / "check-seal-definition.py").read_text()


def set_driver_text(tree, text):
    (tree / "scripts" / "check-seal-definition.py").write_text(text)


def table_entry_span(lines, key):
    """(start, end) line indices of one _suggest table entry.

    An entry starts at the line `("key",` and ends at the first
    later line ending in `"),`. Asserts the key occurs exactly once
    - a mutation that cannot find its target must fail loudly here,
    never pass vacuously (the council-89 lesson, applied to the
    harness itself)."""
    starts = [i for i, l in enumerate(lines)
              if l.strip().startswith('("' + key + '",')]
    assert len(starts) == 1, f"key {key!r} found {len(starts)} times"
    start = starts[0]
    for i in range(start, len(lines)):
        # Council 98, condition 1 (swallowing): a new entry start
        # before the close line means this entry has no close of
        # its own - raise instead of swallowing the next entry's
        # close. Continuation lines start with a string quote,
        # never with '("', so only real entry starts trip this.
        if i > start and lines[i].strip().startswith('("'):
            raise AssertionError(
                f"key {key!r}: entry at line {start} has no closing "
                f"line before the next entry at line {i}")
        if lines[i].rstrip().endswith('"),'):
            return start, i
    # Council 98, condition 2 (normalisation): a missing close is
    # an explicit AssertionError like the other two failures, not
    # a leaked StopIteration from next().
    raise AssertionError(
        f"key {key!r}: entry at line {start} has no closing line")


def delete_table_entry(text, key):
    """Remove one _suggest table entry entirely (negative mode 1)."""
    lines = text.splitlines(keepends=True)
    start, end = table_entry_span(lines, key)
    return "".join(lines[:start] + lines[end + 1:])


def corrupt_fix(text, needle, marker):
    """Replace one fix-text substring with a corrupted marker
    (negative mode 2). Asserts the needle occurs exactly once."""
    assert text.count(needle) == 1, \
        f"fix text {needle!r} found {text.count(needle)} times"
    return text.replace(needle, marker)


def swap_table_entries(text, key_a, key_b):
    """Swap the positions of two _suggest table entries (negative
    mode 3). Works whichever entry comes first in the table."""
    lines = text.splitlines(keepends=True)
    sa, ea = table_entry_span(lines, key_a)
    sb, eb = table_entry_span(lines, key_b)
    assert sa != sb, "same entry"
    if sa > sb:
        sa, ea, sb, eb = sb, eb, sa, ea
    a = lines[sa:ea + 1]
    b = lines[sb:eb + 1]
    return "".join(lines[:sa] + b + lines[ea + 1:sb] + a + lines[eb + 1:])


def load_defn(tree):
    return json.loads((tree / "scripts" / "seal-definition.json").read_text())


def save_defn(tree, defn):
    (tree / "scripts" / "seal-definition.json").write_text(
        json.dumps(defn, ensure_ascii=False))


def wf_text(tree, wf):
    return (tree / wf).read_text()


def set_wf_text(tree, wf, text):
    (tree / wf).write_text(text)


def append_wf_line(tree, wf, line):
    p = tree / wf
    p.write_text(p.read_text() + line + "\n")


def add_trigger_path(tree, wf, script):
    """Add a trigger-path line for script to the workflow and definition."""
    text = wf_text(tree, wf)
    lines = text.splitlines()
    paths_idx = next(i for i, l in enumerate(lines)
                     if l.strip() == "paths:")
    insert_at = paths_idx + 1
    while (insert_at < len(lines)
           and lines[insert_at].startswith('      - "')):
        insert_at += 1
    lines.insert(insert_at, f'      - "{script}"')
    set_wf_text(tree, wf, "\n".join(lines) + "\n")
    defn = load_defn(tree)
    for w in defn["seal"]["workflows"]:
        if w["file"] == wf:
            w["trigger_paths"].append(script)
    save_defn(tree, defn)


def declare_script(tree, wf, script):
    defn = load_defn(tree)
    for w in defn["seal"]["workflows"]:
        if w["file"] == wf:
            w["scripts_referenced"].append(script)
    save_defn(tree, defn)


def add_nonseal_entry(tree, entry):
    defn = load_defn(tree)
    defn["seal"].setdefault("non_seal_workflows", []).append(entry)
    save_defn(tree, defn)


def add_empty_seal_workflow(tree):
    """Minimal seal workflow with no scripts/ mention at all (N34).

    Self-referencing trigger path only, so the only failure it can
    produce is 'derivation found no referenced scripts'.
    """
    wf = ".github/workflows/zz-empty.yml"
    (tree / wf).write_text(
        "name: zz-empty\n"
        "on:\n"
        "  workflow_dispatch:\n"
        "  push:\n"
        "    branches: [main]\n"
        "    paths:\n"
        '      - ".github/workflows/zz-empty.yml"\n'
        "jobs:\n"
        "  zz:\n"
        "    runs-on: windows-latest\n"
        "    steps:\n"
        "      - run: echo hi\n")
    defn = load_defn(tree)
    defn["seal"]["workflows"].append({
        "file": wf,
        "trigger_paths": [".github/workflows/zz-empty.yml"],
        "trigger_branches": ["main"],
        "scripts_referenced": [],
    })
    save_defn(tree, defn)


def case_n0():
    tree = fresh_tree()
    try:
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N0 baseline", rc == 0 and rc2 == 0
              and "nothing to suggest" in out2,
              f"rc={rc}/{rc2} out={out[:120]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n1():
    tree = fresh_tree()
    try:
        (tree / "scripts" / "test-arrival-transcript.ps1").unlink()
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N1 declared script missing", rc == 1 and rc2 == 1
              and "declared script missing" in out
              and "restore the file" in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n3():
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == ARRIVAL:
                w["trigger_paths"].remove(
                    "scripts/seed-guardian-data.ps1")
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N3 trigger_paths drift", rc == 1 and rc2 == 1
              and "trigger_paths drift" in out
              and "set the workflow's trigger_paths"
              in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n10b():
    tree = fresh_tree()
    try:
        text = wf_text(tree, WATCHDOG)
        line = '      - "scripts/rehearsal/run-rehearsal.ps1"\n'
        assert line in text, "trigger line not found"
        set_wf_text(tree, WATCHDOG, text.replace(line, "", 1))
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == WATCHDOG:
                w["trigger_paths"].remove(
                    "scripts/rehearsal/run-rehearsal.ps1")
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N10b trigger-coverage hole", rc == 1 and rc2 == 1
              and "matches no trigger path" in out
              and "on.push.paths entry"
              in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n11():
    tree = fresh_tree()
    try:
        (tree / ".github" / "workflows" / "zz-test.yml").write_text(
            "name: zz\non:\n  push:\n    branches: [main]\n"
            "jobs:\n  zz:\n    runs-on: windows-latest\n"
            "    steps:\n      - run: echo hi\n")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N11 unclassified workflow", rc == 1 and rc2 == 1
              and "unclassified workflow file" in out
              and "list it under non_seal_workflows with a reason "
              "in seal-definition.json"
              in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n15():
    tree = fresh_tree()
    try:
        # Mention only: the .txt file exists, but no ghost.ps1 file,
        # no declaration, no trigger line - a literal trigger line
        # would hand the tokeniser the name and mask the disagreement.
        (tree / "scripts" / "rehearsal" / "ghost.ps1.txt").write_text("x")
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/ghost.ps1.txt for details")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N15 ghost.ps1.txt (regex-only + unknown ext)",
              rc == 1 and rc2 == 1
              and "derivations disagree" in out
              and "unknown extensions" in out
              and "substring" in sugg
              and "suffix set" in sugg
              and "only for names that exist on disk" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n16():
    tree = fresh_tree()
    try:
        (tree / "scripts" / "rehearsal" / "weird+name.ps1").write_text(
            "# plus\n")
        append_wf_line(tree, WATCHDOG,
                       "# scripts/rehearsal/weird+name.ps1")
        declare_script(tree, WATCHDOG, "scripts/rehearsal/weird+name.ps1")
        add_trigger_path(tree, WATCHDOG, "scripts/rehearsal/weird+name.ps1")
        rc, _ = run_driver(tree)
        rc2, _ = run_driver(tree, doctor=True)
        check("N16 weird+name.ps1 now legitimate", rc == 0 and rc2 == 0,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n17():
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/build-rehearsal.ps1.")
        rc, _ = run_driver(tree)
        check("N17 trailing period now legitimate", rc == 0, f"rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n19():
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# Scripts/rehearsal/build-rehearsal.ps1")
        rc, _ = run_driver(tree)
        check("N19 capitalised reference now legitimate", rc == 0,
              f"rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n20():
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/build-rehearsal.ps1:")
        rc, _ = run_driver(tree)
        check("N20 trailing colon now legitimate", rc == 0, f"rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n21():
    tree = fresh_tree()
    try:
        (tree / "scripts" / "rehearsal" / "weird$name.ps1").write_text(
            "# dollar\n")
        append_wf_line(tree, WATCHDOG,
                       "# scripts/rehearsal/weird$name.ps1")
        declare_script(tree, WATCHDOG, "scripts/rehearsal/weird$name.ps1")
        add_trigger_path(tree, WATCHDOG, "scripts/rehearsal/weird$name.ps1")
        rc, _ = run_driver(tree)
        check("N21 weird$name.ps1 now legitimate", rc == 0, f"rc={rc}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n22():
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/ghost.bat")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N22 .bat mention", rc == 1 and rc2 == 1
              and "unknown extensions" in out
              and "suffix set" in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n23():
    tree = fresh_tree()
    try:
        (tree / "scripts" / "orphan-test.ps1").write_text("# orphan\n")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N23 orphan script file", rc == 1 and rc2 == 1
              and "unclassified script file" in out
              and "local_only.scripts"
              in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n24():
    tree = fresh_tree()
    try:
        (tree / "scripts" / "via-var.ps1").write_text("# var-held\n")
        append_wf_line(tree, WATCHDOG,
                       "# invoked via $dir\\via-var.ps1")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        check("N24 variable-held reference only", rc == 1 and rc2 == 1
              and "unclassified script file" in out
              and "local_only.scripts"
              in "\n".join(suggested_lines(out2)),
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n26():
    # Council 93, blocking condition 1: the seal-shrink path. On a
    # deleted seal workflow the doctor must say "restore the
    # workflow file" and must never suggest removing a seal workflow
    # from the definition - the guidance block, not a driver block:
    # a human can still shrink the seal by hand, and only the
    # definition diff would show it (recorded blind spot).
    tree = fresh_tree()
    try:
        (tree / ARRIVAL).unlink()
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N26 deleted seal workflow: restore, never declassify",
              rc == 1 and rc2 == 1
              and "seal workflow listed but missing" in out
              and "restore the workflow file" in sugg
              and "remove its classification" not in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n27():
    # Same mutation as N28: a non-seal entry whose file is absent
    # fires both "non-seal workflow listed but missing" and
    # "classified workflow file missing". This case pins the first.
    tree = fresh_tree()
    try:
        add_nonseal_entry(tree, {
            "file": ".github/workflows/zz-gone.yml",
            "reason": "gone in the test"})
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N27 non-seal workflow listed but missing",
              rc == 1 and rc2 == 1
              and "non-seal workflow listed but missing" in out
              and "remove the entry from non_seal_workflows" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n28():
    tree = fresh_tree()
    try:
        add_nonseal_entry(tree, {
            "file": ".github/workflows/zz-gone.yml",
            "reason": "gone in the test"})
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N28 classified workflow file missing",
              rc == 1 and rc2 == 1
              and "classified workflow file missing" in out
              and "remove its classification" in sugg
              and "never declassify a seal workflow" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n29():
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == ARRIVAL:
                w["trigger_branches"] = ["dev"]
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N29 trigger_branches drift",
              rc == 1 and rc2 == 1
              and "trigger_branches drift" in out
              and "set the workflow's trigger_branches" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n30():
    tree = fresh_tree()
    try:
        text = wf_text(tree, ARRIVAL)
        assert "  workflow_dispatch:\n" in text, "dispatch line missing"
        set_wf_text(tree, ARRIVAL,
                    text.replace("  workflow_dispatch:\n", "", 1))
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N30 no workflow_dispatch",
              rc == 1 and rc2 == 1
              and "no workflow_dispatch" in out
              and "add workflow_dispatch under on:" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n31():
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/capture-test-output.sh for the doctor")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N31 local-only script is referenced by workflow",
              rc == 1 and rc2 == 1
              and "is referenced by" in out
              and "remove the script from local_only.scripts" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n32():
    tree = fresh_tree()
    try:
        add_trigger_path(tree, WATCHDOG, "scripts/test-seal-doctor.py")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N32 local-only script matches trigger path",
              rc == 1 and rc2 == 1
              and "matches trigger path" in out
              and "narrow the trigger path" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n33():
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        defn["seal"]["non_seal_workflows"][0]["reason"] = ""
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N33 non-seal workflow has no reason",
              rc == 1 and rc2 == 1
              and "has no reason" in out
              and "add a reason for it in non_seal_workflows" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n34():
    tree = fresh_tree()
    try:
        add_empty_seal_workflow(tree)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N34 derivation found no referenced scripts",
              rc == 1 and rc2 == 1
              and "derivation found no referenced scripts" in out
              and "no scripts/ reference was found" in sugg,
              f"rc={rc}/{rc2} out={out[:200]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n35():
    tree = fresh_tree()
    try:
        append_wf_line(tree, ARRIVAL, "  bad: [unclosed")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N35 cannot parse workflow YAML",
              rc == 1 and rc2 == 1
              and "cannot parse workflow YAML" in out
              and "fix the YAML syntax" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n36():
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        defn["version"] = 2
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N36 version is 2, expected 1",
              rc == 1 and rc2 == 1
              and "version is 2" in out
              and "set version to 1" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n37():
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        defn["seal"]["workflows"] = []
        save_defn(tree, defn)
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N37 lists no seal workflows",
              rc == 1 and rc2 == 1
              and "lists no seal workflows" in out
              and "add the seal workflow entries" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n38():
    tree = fresh_tree()
    try:
        for p in (tree / ".github" / "workflows").glob("*.yml"):
            p.unlink()
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N38 holds no .yml files",
              rc == 1 and rc2 == 1
              and "holds no .yml files" in out
              and "check .github/workflows/" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n39():
    tree = fresh_tree()
    try:
        for p in (tree / "scripts").rglob("*"):
            if p.is_file() and p.suffix.lower() in (".ps1", ".psm1", ".sh"):
                p.unlink()
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N39 holds no script files",
              rc == 1 and rc2 == 1
              and "holds no script files" in out
              and "check scripts/" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n40():
    # Council 94, blocking condition 2: the broken-JSON suggestion
    # path - the 24th suggestion path, outside the _suggest table,
    # covered only statically until now. Corrupt the definition and
    # pin the JSON suggestion on its own SUGGESTED FIX line.
    tree = fresh_tree()
    try:
        (tree / "scripts" / "seal-definition.json").write_text("{not json")
        rc, out = run_driver(tree)
        rc2, out2 = run_driver(tree, doctor=True)
        sugg = "\n".join(suggested_lines(out2))
        check("N40 broken seal-definition.json",
              rc == 1 and rc2 == 1
              and "does not parse" in out
              and "fix the JSON syntax" in sugg,
              f"rc={rc}/{rc2}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n41():
    # Council 94, idea 1 (adopted directly): pin the flattening
    # property itself, independent of PyYAML's wording - a hand-made
    # multi-line message must come out one line through _one_line.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "seal_driver", ROOT / "scripts" / "check-seal-definition.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    multi = ('while parsing a flow sequence\n'
             '  in "<unicode string>", line 414:\n'
             '      bad: [unclosed\n'
             '           ^')
    check("N41 _one_line flattens a hand-made multi-line message",
          mod._one_line(multi)
          == 'while parsing a flow sequence in "<unicode string>", '
             'line 414: bad: [unclosed ^'
          and mod._one_line("single line") == "single line"
          and mod._one_line("") == "",
          f"got={mod._one_line(multi)!r}")


def case_n42():
    # Section 46, mode 1 (delete a key): with the
    # "trigger_branches drift" entry deleted from a temp driver
    # copy, the N29 mutation must still fail (detection unchanged)
    # but its specific fix must be gone, replaced by the generic
    # fallback - proving N29 bites on that key, not on the fallback.
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == ARRIVAL:
                w["trigger_branches"] = ["dev"]
        save_defn(tree, defn)
        mutated = delete_table_entry(driver_text(tree),
                                     "trigger_branches drift")
        assert '"trigger_branches drift",' not in mutated, \
            "key deletion did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        # Positive control: the real driver on the same tree.
        _, out3 = run_driver(tree, doctor=True)
        check("N42 delete key: N29 falls back to generic",
              rc == 1 and rc2 == 1
              and "trigger_branches drift" in out
              and "set the workflow's trigger_branches" not in sugg
              and "fix the named mismatch by hand" in sugg
              and "set the workflow's trigger_branches"
              in "\n".join(suggested_fixes(out3)),
              f"rc={rc}/{rc2} sugg={sugg[:160]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n43():
    # Section 46, mode 1, second key: delete "no
    # workflow_dispatch" - the N30 mutation must fall back too.
    tree = fresh_tree()
    try:
        text = wf_text(tree, ARRIVAL)
        assert "  workflow_dispatch:\n" in text, "dispatch line missing"
        set_wf_text(tree, ARRIVAL,
                    text.replace("  workflow_dispatch:\n", "", 1))
        mutated = delete_table_entry(driver_text(tree),
                                     "no workflow_dispatch")
        assert '"no workflow_dispatch",' not in mutated, \
            "key deletion did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        check("N43 delete key: N30 falls back to generic",
              rc == 1 and rc2 == 1
              and "no workflow_dispatch" in out
              and "add workflow_dispatch under on:" not in sugg
              and "fix the named mismatch by hand" in sugg
              and "add workflow_dispatch under on:"
              in "\n".join(suggested_fixes(out3)),
              f"rc={rc}/{rc2} sugg={sugg[:160]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n44():
    # Section 46, mode 2 (corrupt a fix text): the N3 fix text
    # replaced by a marker - the marker must appear on the
    # SUGGESTED FIX line and the original text must not.
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == ARRIVAL:
                w["trigger_paths"].remove(
                    "scripts/seed-guardian-data.ps1")
        save_defn(tree, defn)
        mutated = corrupt_fix(driver_text(tree),
                              "set the workflow's trigger_paths",
                              "CORRUPTED-FIX-44")
        assert "CORRUPTED-FIX-44" in mutated, \
            "fix corruption did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        check("N44 corrupt fix text: N3 shows the marker",
              rc == 1 and rc2 == 1
              and "trigger_paths drift" in out
              and "CORRUPTED-FIX-44" in sugg
              and "set the workflow's trigger_paths" not in sugg
              and "set the workflow's trigger_paths"
              in "\n".join(suggested_fixes(out3)),
              f"rc={rc}/{rc2} sugg={sugg[:160]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n45():
    # Section 46, mode 2, second fix text: corrupt "set version
    # to 1" - the N36 mutation must show the marker instead.
    tree = fresh_tree()
    try:
        defn = load_defn(tree)
        defn["version"] = 2
        save_defn(tree, defn)
        mutated = corrupt_fix(driver_text(tree),
                              "set version to 1",
                              "CORRUPTED-FIX-45")
        assert "CORRUPTED-FIX-45" in mutated, \
            "fix corruption did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        check("N45 corrupt fix text: N36 shows the marker",
              rc == 1 and rc2 == 1
              and "version is 2" in out
              and "CORRUPTED-FIX-45" in sugg
              and "set version to 1" not in sugg
              and "set version to 1"
              in "\n".join(suggested_fixes(out3)),
              f"rc={rc}/{rc2} sugg={sugg[:160]}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n46():
    # Section 46, mode 3 (reverse two nested keys): the generic
    # "missing from the tree" entry moved before the specific
    # "non-seal workflow listed but missing" entry - both N27
    # suggestion lines must flip to the generic fix (verified by
    # probe before pinning: the two messages both contain the
    # generic key, so the specific key never gets reached).
    tree = fresh_tree()
    try:
        add_nonseal_entry(tree, {
            "file": ".github/workflows/zz-gone.yml",
            "reason": "gone in the test"})
        mutated = swap_table_entries(
            driver_text(tree),
            "missing from the tree",
            "non-seal workflow listed but missing")
        assert (mutated.index('"missing from the tree"')
                < mutated.index('"non-seal workflow listed but missing"')), \
            "key swap did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = suggested_fixes(out2)
        generic = [l for l in sugg
                   if "remove the entry from scripts/seal-definition.json"
                   in l]
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        check("N46 swapped nested keys: N27 lines go generic",
              rc == 1 and rc2 == 1
              and "non-seal workflow listed but missing" in out
              and len(generic) == 2
              and "remove the entry from non_seal_workflows"
              not in "\n".join(sugg)
              and "remove its classification" not in "\n".join(sugg)
              and "remove the entry from non_seal_workflows" in sugg3
              and "remove its classification" in sugg3,
              f"rc={rc}/{rc2} generic-lines={len(generic)}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_n47():
    # Section 46, mode 3, second pair: the generic entry moved
    # before "seal workflow file missing" ONLY - on the N26 tree
    # the inventory-loop failure must go generic while the
    # workflow-loop failure ("seal workflow listed but missing")
    # keeps its specific fix, proving the swap touched the
    # intended key alone.
    # Twin-fix counting (cycle 158, council 97 condition 3):
    # the two keys share the IDENTICAL fix text, so no phrase
    # distinguishes them - only the COUNT does. The real driver
    # must show "restore the workflow file" twice (once per
    # line); corrupting either twin's fix drops the count to one,
    # so this case also fails on the twin's corrupt cell - that
    # collateral failure is expected, not a defect (same for
    # N50's extra, which counts the same phrase).
    tree = fresh_tree()
    try:
        (tree / ARRIVAL).unlink()
        mutated = swap_table_entries(
            driver_text(tree),
            "missing from the tree",
            "seal workflow file missing")
        assert (mutated.index('"missing from the tree"')
                < mutated.index('"seal workflow file missing"')), \
            "key swap did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        generic_lines = [l for l in suggested_fixes(out2)
                         if "remove the entry from "
                            "scripts/seal-definition.json" in l]
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        check("N47 swapped nested keys: only the inventory line flips",
              rc == 1 and rc2 == 1
              and "seal workflow file missing" in out
              and "seal workflow listed but missing" in out
              and "remove the entry from scripts/seal-definition.json"
              in sugg
              and len(generic_lines) == 1
              and "restore the workflow file" in sugg
              and sugg3.count("restore the workflow file") == 2
              and "remove the entry from scripts/seal-definition.json"
              not in sugg3,
              f"rc={rc}/{rc2} generic-lines={len(generic_lines)} "
              f"real-restore-lines="
              f"{sugg3.count('restore the workflow file')}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def _delete_key_case(name, key, fix_needle, mutate, extra=None):
    """One section-47 delete-mode control pair, shared shape.

    mutate(tree) applies a live fixture's tree mutation; the
    driver copy loses `key`; the mutated driver must still fail
    with the failure named, must lose the specific fix
    (fix_needle absent from its SUGGESTED FIX lines) and must
    gain exactly one fallback line - while the real driver on
    the same tree keeps the specific fix. `extra` is an optional
    callable (mutated_sugg_text, real_sugg_text) -> bool checked
    in addition, for the multi-failure trees whose other lines
    must stay specific. Returns nothing; the case function
    calls check() itself so the case name stays in RESULTS.
    Council 96, idea A (adopted directly): a failing case keeps
    its temp tree and prints the path, so the next reader can run
    the mutated driver on it instead of rebuilding the mutation
    from the code. Passing cases clean up as before.
    Section 51 (cycle 161): the fallback count is RELATIVE
    (mutated == real + 1, the N65 pattern) instead of absolute
    (1 and 0). An absolute count fails whenever the tree
    triggers ANOTHER deleted key - an underivable coupling
    (probe: N51 fails in the scripts_referenced cell although
    it asserts nothing served by that key). Council 100,
    condition 2: the relative form does NOT prove the same
    thing - it proves one extra fallback, not WHICH failure
    fell back (masquerade: the intended failure falls through
    to a later key while another failure falls back, and the
    count still reads +1). Attribution below pins the identity:
    the single new fallback line's bracket must BE the intended
    failure's message - the out3 line that matched this key and
    carried this fix. A tree where the intended failure cannot
    be named uniquely fails loudly here instead of passing on a
    count.
    """
    tree = fresh_tree()
    ok = False
    try:
        mutate(tree)
        # Table keys BEFORE this case's own deletion: in a direct
        # run the real table (key present); in a matrix cell the
        # cell's table (cell key absent, this key present). Either
        # way the deleted key is in the list, so matched_key can
        # name it on the new fallback line's bracket.
        table_keys = [k for k, _ in _suggest_table(driver_text(tree))]
        mutated = delete_table_entry(driver_text(tree), key)
        assert f'"{key}",' not in mutated, \
            f"key deletion did not apply for {key!r}"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        # Council 96, condition 1 (reclassified as improvement):
        # the failure detail names each sub-assertion, so a red
        # case says which one fell instead of printing values that
        # can match the passing ones.
        ok_rc = rc == 1 and rc2 == 1
        # Council 100, condition 2 (attribution): the intended
        # failure is the out3 line that matched this key and
        # carried this fix; the single new fallback line's
        # bracket must be that exact message.
        intended = [m for m, f in suggested_pairs(out3)
                    if matched_key(m, table_keys) == key
                    and (fix_needle is None or fix_needle in f)]
        new_fb = new_fallbacks(out2, out3)
        ok_fallback = (len(new_fb) == 1 and len(intended) == 1
                       and new_fb[0] == intended[0])
        ok_needle = True
        if fix_needle is not None:
            ok_needle = fix_needle not in sugg and fix_needle in sugg3
        ok_extra = extra(sugg, sugg3) if extra is not None else True
        ok = ok_rc and ok_fallback and ok_needle and ok_extra
        check(name, ok,
              f"rc={rc}/{rc2} rc-ok={ok_rc} fallback-ok={ok_fallback} "
              f"(new-fallback={new_fb} intended={intended}) "
              f"needle-ok={ok_needle} extra-ok={ok_extra}")
    finally:
        if ok:
            shutil.rmtree(tree, ignore_errors=True)
        else:
            print(f"kept failing tree: {tree}")


def case_n50():
    # Section 47, mode 1: delete "seal workflow listed but
    # missing" - the N26 tree. Both failures share the same fix
    # text ("restore the workflow file"), so the count pins it:
    # mutated must show exactly one restore line (the inventory
    # loop) plus one fallback line (the workflow loop).
    # Twin note (cycle 158): the same count makes this case fail
    # on the twin key's corrupt cell too (shared text) - that
    # collateral failure is expected, not a defect.
    def mutate(tree):
        (tree / ARRIVAL).unlink()

    def extra(sugg, sugg3):
        return (sugg.count("restore the workflow file") == 1
                and sugg3.count("restore the workflow file") == 2)
    _delete_key_case(
        "N50 delete key: N26 workflow-loop line falls back",
        "seal workflow listed but missing",
        None, mutate, extra)


def case_n51():
    # Section 47, mode 1: delete "derivations disagree" - the
    # N15 tree (probe: three failures - disagree, unknown
    # extensions, scripts_referenced drift). Only the disagree
    # line must fall back; the suffix-set line stays specific.
    # Needle rule (cycle 158): the needle must sit in the FIRST
    # literal chunk of the fix - corrupt mode replaces only that
    # chunk, so "substring" (second chunk) survived corruption
    # and the case passed vacuously until this fix.
    def mutate(tree):
        (tree / "scripts" / "rehearsal" / "ghost.ps1.txt").write_text("x")
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/ghost.ps1.txt for details")

    def extra(sugg, sugg3):
        return "suffix set" in sugg
    _delete_key_case(
        "N51 delete key: N15 disagree line falls back",
        "derivations disagree", "regex-only name", mutate, extra)


def case_n52():
    # Section 47, mode 1: delete "unknown extensions" - the N22
    # tree, a single failure. The needle "suffix set" is asserted
    # on the FIX part only (suggested_fixes): the failure message
    # itself contains "extend the suffix set", so a whole-line
    # assertion would pass vacuously on the mutated driver - the
    # same vacuity class the council caught in N3/N11/N22/N15.
    def mutate(tree):
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/rehearsal/ghost.bat")
    _delete_key_case(
        "N52 delete key: N22 falls back to generic",
        "unknown extensions", "suffix set", mutate)


def case_n53():
    # Section 47, mode 1: delete "scripts_referenced drift" -
    # the only new tree mutation in this section: a script the
    # workflow mentions but the definition declares nowhere
    # (probe: two failures - drift + unclassified script file).
    # The unclassified line must stay specific.
    def mutate(tree):
        (tree / "scripts" / "rehearsal" / "extra-drift.ps1").write_text(
            "# extra\n")
        append_wf_line(tree, WATCHDOG,
                       "# scripts/rehearsal/extra-drift.ps1")

    def extra(sugg, sugg3):
        return "list it under local_only.scripts" in sugg
    _delete_key_case(
        "N53 delete key: drift line falls back",
        "scripts_referenced drift", "set scripts_referenced",
        mutate, extra)


def case_n54():
    # Section 47, mode 1: delete "matches no trigger path" -
    # the N10b tree, a single failure.
    def mutate(tree):
        text = wf_text(tree, WATCHDOG)
        line = '      - "scripts/rehearsal/run-rehearsal.ps1"\n'
        assert line in text, "trigger line not found"
        set_wf_text(tree, WATCHDOG, text.replace(line, "", 1))
        defn = load_defn(tree)
        for w in defn["seal"]["workflows"]:
            if w["file"] == WATCHDOG:
                w["trigger_paths"].remove(
                    "scripts/rehearsal/run-rehearsal.ps1")
        save_defn(tree, defn)
    _delete_key_case(
        "N54 delete key: N10b falls back to generic",
        "matches no trigger path", "on.push.paths entry", mutate)


def case_n55():
    # Section 47, mode 1: delete "is referenced by" - the N31
    # tree (probe: two failures - referenced-by + drift). The
    # drift line must stay specific.
    def mutate(tree):
        append_wf_line(tree, WATCHDOG,
                       "# see scripts/capture-test-output.sh for the doctor")

    def extra(sugg, sugg3):
        return "set scripts_referenced" in sugg
    _delete_key_case(
        "N55 delete key: N31 referenced-by line falls back",
        "is referenced by", "remove the script from local_only.scripts",
        mutate, extra)


def case_n56():
    # Section 47, mode 1: delete "matches trigger path" - the
    # N32 tree (probe: two failures - unknown extensions for the
    # .py mention + matches trigger path; no drift and no
    # referenced-by, because .py is derived by neither
    # derivation). The suffix-set line must stay specific.
    def mutate(tree):
        add_trigger_path(tree, WATCHDOG, "scripts/test-seal-doctor.py")

    def extra(sugg, sugg3):
        return "suffix set" in sugg
    _delete_key_case(
        "N56 delete key: N32 trigger-path line falls back",
        "matches trigger path", "narrow the trigger path",
        mutate, extra)


def case_n57():
    # Section 47, mode 1: delete "unclassified workflow file" -
    # the N11 tree, a single failure.
    def mutate(tree):
        (tree / ".github" / "workflows" / "zz-test.yml").write_text(
            "name: zz\non:\n  push:\n    branches: [main]\n"
            "jobs:\n  zz:\n    runs-on: windows-latest\n"
            "    steps:\n      - run: echo hi\n")
    _delete_key_case(
        "N57 delete key: N11 falls back to generic",
        "unclassified workflow file",
        "list it under non_seal_workflows with a reason "
        "in seal-definition.json", mutate)


def case_n58():
    # Section 47, mode 1: delete "classified workflow file
    # missing" - the N28 tree. Unlike the other delete cases
    # this one does NOT fall to the fallback text: the message
    # contains "missing from the tree", so it lands on the
    # generic KEY's fix instead. The control is the same shape
    # with the expected generic named explicitly (probe: real
    # shows 0 generic-key lines, mutated shows exactly 1).
    tree = fresh_tree()
    ok = False  # council 96, idea A: keep the tree on failure
    try:
        add_nonseal_entry(tree, {
            "file": ".github/workflows/zz-gone.yml",
            "reason": "gone in the test"})
        mutated = delete_table_entry(
            driver_text(tree), "classified workflow file missing")
        assert '"classified workflow file missing",' not in mutated, \
            "key deletion did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        ok = (rc == 1 and rc2 == 1
              and "classified workflow file missing" in out
              and "remove its classification" not in sugg
              and count_sugg(out2, GENERIC_KEY_FIX) == 1
              # Council 100, condition 2 (attribution): no failure
              # may newly fall back here - the deleted key's
              # failure lands on the generic KEY fix instead. A
              # bare count equality would also pass if one
              # fallback vanished and another appeared; the
              # multiset difference must be empty.
              and new_fallbacks(out2, out3) == []
              and "remove the entry from non_seal_workflows" in sugg
              and "remove its classification" in sugg3
              and count_sugg(out3, GENERIC_KEY_FIX) == 0)
        check("N58 delete key: N28 classified line goes generic-key",
              ok,
              f"rc={rc}/{rc2} needle-absent="
              f"{'remove its classification' not in sugg} "
              f"generic-key={count_sugg(out2, GENERIC_KEY_FIX)} "
              f"new-fallback={new_fallbacks(out2, out3)} "
              f"non-seal-specific="
              f"{'remove the entry from non_seal_workflows' in sugg}")
    finally:
        if ok:
            shutil.rmtree(tree, ignore_errors=True)
        else:
            print(f"kept failing tree: {tree}")


def case_n59():
    # Section 47, mode 1: delete "has no reason" - the N33 tree,
    # a single failure.
    def mutate(tree):
        defn = load_defn(tree)
        defn["seal"]["non_seal_workflows"][0]["reason"] = ""
        save_defn(tree, defn)
    _delete_key_case(
        "N59 delete key: N33 falls back to generic",
        "has no reason",
        "add a reason for it in non_seal_workflows", mutate)


def case_n60():
    # Section 47, mode 1: delete "unclassified script file" -
    # the N23 tree, a single failure.
    # Needle rule (cycle 158): the needle must sit in the FIRST
    # literal chunk of the fix - corrupt mode replaces only that
    # chunk, so "local_only.scripts" (second chunk) survived
    # corruption and the case passed vacuously until this fix.
    def mutate(tree):
        (tree / "scripts" / "orphan-test.ps1").write_text("# orphan\n")
    _delete_key_case(
        "N60 delete key: N23 falls back to generic",
        "unclassified script file",
        "declare it in a seal workflow's scripts_referenced", mutate)


def case_n61():
    # Section 47, mode 1: delete "derivation found no referenced
    # scripts" - the N34 tree, a single failure.
    def mutate(tree):
        add_empty_seal_workflow(tree)
    _delete_key_case(
        "N61 delete key: N34 falls back to generic",
        "derivation found no referenced scripts",
        "no scripts/ reference was found", mutate)


def case_n62():
    # Section 47, mode 1: delete "cannot parse workflow YAML" -
    # the N35 tree, a single failure.
    def mutate(tree):
        append_wf_line(tree, ARRIVAL, "  bad: [unclosed")
    _delete_key_case(
        "N62 delete key: N35 falls back to generic",
        "cannot parse workflow YAML", "fix the YAML syntax", mutate)


def case_n63():
    # Section 47, mode 1: delete "lists no seal workflows" -
    # the N37 tree (probe: eleven failures - lists-no-seal +
    # two unclassified workflows + eight unclassified scripts).
    # Only the lists-no-seal line must fall back.
    def mutate(tree):
        defn = load_defn(tree)
        defn["seal"]["workflows"] = []
        save_defn(tree, defn)

    def extra(sugg, sugg3):
        return ("list it under non_seal_workflows" in sugg
                and "list it under local_only.scripts" in sugg)
    _delete_key_case(
        "N63 delete key: N37 lists-no-seal line falls back",
        "lists no seal workflows", "add the seal workflow entries",
        mutate, extra)


def case_n64():
    # Section 47, mode 1: delete "holds no .yml files" - the
    # N38 tree (probe: seventeen failures - the holds-no-yml
    # line plus the six non-seal entries missing twice over
    # and the two seal workflows missing twice over). Only the
    # holds-no-yml line must fall back.
    def mutate(tree):
        for p in (tree / ".github" / "workflows").glob("*.yml"):
            p.unlink()

    def extra(sugg, sugg3):
        return ("remove the entry from non_seal_workflows" in sugg
                and "restore the workflow file" in sugg)
    _delete_key_case(
        "N64 delete key: N38 holds-no-yml line falls back",
        "holds no .yml files", "check .github/workflows/",
        mutate, extra)


def case_n65():
    # Section 47, mode 1: delete "holds no script files" - the
    # N39 tree (probe: thirteen failures - the holds-no-scripts
    # line plus twelve generic-key lines: four local-only
    # listed-but-missing and eight declared-missing). The
    # fallback count must rise by exactly one, not to exactly
    # one - the other twelve lines already sit on the generic
    # key in the real driver, and must stay there.
    tree = fresh_tree()
    ok = False  # council 96, idea A: keep the tree on failure
    try:
        for p in (tree / "scripts").rglob("*"):
            if p.is_file() and p.suffix.lower() in (".ps1", ".psm1", ".sh"):
                p.unlink()
        mutated = delete_table_entry(driver_text(tree),
                                     "holds no script files")
        assert '"holds no script files",' not in mutated, \
            "key deletion did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        ok = (rc == 1 and rc2 == 1
              and "holds no script files" in out
              and "check scripts/" not in sugg
              and count_sugg(out2, GENERIC_FALLBACK)
              == count_sugg(out3, GENERIC_FALLBACK) + 1
              and count_sugg(out2, GENERIC_KEY_FIX)
              == count_sugg(out3, GENERIC_KEY_FIX)
              and "check scripts/" in sugg3)
        check("N65 delete key: N39 holds-no-scripts line falls back",
              ok,
              f"rc={rc}/{rc2} mutated-fallback="
              f"{count_sugg(out2, GENERIC_FALLBACK)} real-fallback="
              f"{count_sugg(out3, GENERIC_FALLBACK)} generic-key="
              f"{count_sugg(out2, GENERIC_KEY_FIX)}")
    finally:
        if ok:
            shutil.rmtree(tree, ignore_errors=True)
        else:
            print(f"kept failing tree: {tree}")


def case_n66():
    # Section 47, mode 1: delete "missing from the tree" itself
    # - the N1 tree, a single failure. Deleting the generic key
    # drops its only failure to the fallback text, which is how
    # the generic key's load-bearing status is proved.
    def mutate(tree):
        (tree / "scripts" / "test-arrival-transcript.ps1").unlink()
    _delete_key_case(
        "N66 delete key: N1 falls back to the fallback text",
        "missing from the tree", GENERIC_KEY_FIX, mutate)


def case_n67():
    # Section 47, mode 3, one nested order pair (not "the last"
    # - council 96: two other pairs exist but the positive
    # fixtures catch them; see the module docstring): the
    # generic key moved before "classified workflow file
    # missing" on the N28 tree (probe before pinning: exactly
    # one generic-key line, the classified one; the non-seal
    # line keeps its specific fix because its key sits at
    # position 0, before the moved generic).
    tree = fresh_tree()
    ok = False  # council 96, idea A: keep the tree on failure
    try:
        add_nonseal_entry(tree, {
            "file": ".github/workflows/zz-gone.yml",
            "reason": "gone in the test"})
        mutated = swap_table_entries(
            driver_text(tree),
            "missing from the tree",
            "classified workflow file missing")
        assert (mutated.index('"missing from the tree"')
                < mutated.index('"classified workflow file missing"')), \
            "key swap did not apply"
        set_driver_text(tree, mutated)
        mdrv = tree / "scripts" / "check-seal-definition.py"
        rc, out = run_driver_path(tree, mdrv)
        rc2, out2 = run_driver_path(tree, mdrv, doctor=True)
        sugg = "\n".join(suggested_fixes(out2))
        _, out3 = run_driver(tree, doctor=True)
        sugg3 = "\n".join(suggested_fixes(out3))
        ok = (rc == 1 and rc2 == 1
              and "classified workflow file missing" in out
              and "remove its classification" not in sugg
              and count_sugg(out2, GENERIC_KEY_FIX) == 1
              and "remove the entry from non_seal_workflows" in sugg
              and "remove its classification" in sugg3
              and count_sugg(out3, GENERIC_KEY_FIX) == 0)
        check("N67 swapped nested keys: only the classified line flips",
              ok,
              f"rc={rc}/{rc2} needle-absent="
              f"{'remove its classification' not in sugg} "
              f"generic-key={count_sugg(out2, GENERIC_KEY_FIX)} "
              f"non-seal-specific="
              f"{'remove the entry from non_seal_workflows' in sugg}")
    finally:
        if ok:
            shutil.rmtree(tree, ignore_errors=True)
        else:
            print(f"kept failing tree: {tree}")


def _suggest_table(src):
    """(key, fix) pairs of the driver's _suggest table, via ast.

    Shared by N48/N49: the table lives inside _suggest(), so it is
    read from the parsed source, never duplicated by hand here."""
    import ast
    for node in ast.walk(ast.parse(src)):
        if (isinstance(node, ast.Assign)
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "table"
                and isinstance(node.value, ast.List)):
            table = []
            for e in node.value.elts:
                fix_node = e.elts[1]
                if isinstance(fix_node, ast.JoinedStr):
                    fix = "".join(c.value for c in fix_node.values
                                  if isinstance(c, ast.Constant))
                else:
                    fix = fix_node.value
                table.append((e.elts[0].value, fix))
            return table
    return None


def case_n48():
    # Section 46, council 95 idea A (adopted directly): the
    # shape-contract guard. Every _suggest table entry must still
    # match what table_entry_span assumes - starts at `("key",`,
    # ends at `"),`, keys unique, spans disjoint and in order - so
    # a reformat fails once, named, instead of six cases failing
    # obscurely. No count pin: a new well-shaped entry must not
    # break this guard.
    src = (ROOT / "scripts" / "check-seal-definition.py").read_text()
    lines = src.splitlines()
    table = _suggest_table(src)
    assert table, "table not found in driver"
    keys = [k for k, _ in table]
    spans = [table_entry_span(lines, k) for k in keys]
    ok_unique = len(set(keys)) == len(keys)
    ok_shape = all(
        lines[s].strip().startswith('("' + k + '",')
        and lines[e].rstrip().endswith('"),')
        for (s, e), k in zip(spans, keys))
    ok_order = all(spans[i][1] < spans[i + 1][0]
                   for i in range(len(spans) - 1))
    check("N48 _suggest entries match the mutation-helper shape",
          bool(keys) and ok_unique and ok_shape and ok_order,
          f"keys={len(keys)} unique={ok_unique} shape={ok_shape} "
          f"order={ok_order}")


def case_n49():
    # Section 46, council 95 idea C (adopted directly): the static
    # vacuity audit for the whole _suggest table - for each of the
    # 23 keys, its fix text must not be a substring of any fail()
    # template carrying that key (the council-94 vacuity class,
    # closed for all 23 keys at once), and the generic "missing
    # from the tree" key must come last among the keys matching its
    # messages. Probed before pinning: zero collisions, zero order
    # violations, generic index 22 of 23. Guards vacuity and order
    # only - the live negative controls for all 23 keys are
    # N42-N47 (section 46) and N50-N67 (section 47).
    import ast
    src = (ROOT / "scripts" / "check-seal-definition.py").read_text()
    table = _suggest_table(src)
    assert table, "table not found in driver"
    templates = []
    for node in ast.walk(ast.parse(src)):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "fail" and node.args):
            arg = node.args[0]
            parts = []
            if isinstance(arg, ast.JoinedStr):
                for v in arg.values:
                    parts.append(str(v.value)
                                 if isinstance(v, ast.Constant) else "X")
            elif isinstance(arg, ast.Constant):
                parts.append(str(arg.value))
            else:
                parts.append("?")
            templates.append("".join(parts))
    vacuous = [(k, t[:60]) for k, fix in table for t in templates
               if k in t and fix in t]
    generic = "missing from the tree"
    gen_idx = next(i for i, (k, _) in enumerate(table) if k == generic)
    order_bad = []
    for t in templates:
        if generic in t:
            idxs = [i for i, (k, _) in enumerate(table) if k in t]
            if idxs and max(idxs) != gen_idx:
                order_bad.append(t[:60])
    check("N49 static vacuity audit: no fix inside its own template; "
          "generic last",
          len(table) == 23 and not vacuous and not order_bad,
          f"keys={len(table)} vacuous={vacuous} order-bad={order_bad}")


def case_n68():
    # Section 47, council 96 blocking condition 2 (Executor):
    # the key-set equality meta-test - the set of keys with a
    # live negative control (delete, swap, or corrupt) must equal
    # the _suggest table keys, so a future 24th key cannot slip
    # through by bumping N49's count alone. Static, like N49: it
    # reads the test file's own AST, so adding a control case
    # updates the set with no hand-kept list - and deleting one
    # fails loudly here. (Sensitivity probed before pinning: with
    # the N52 control call removed from a /tmp copy of this file,
    # the test flags "unknown extensions" missing.)
    import ast
    src = (ROOT / "scripts" / "check-seal-definition.py").read_text()
    table = _suggest_table(src)
    assert table, "table not found in driver"
    keys = {k for k, _ in table}
    fixes = dict(table)
    test_src = Path(__file__).read_text()
    controlled = set()
    for node in ast.walk(ast.parse(test_src)):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)):
            name = node.func.id
            if name in ("delete_table_entry", "_delete_key_case") \
                    and len(node.args) >= 2:
                arg = node.args[1]
                if isinstance(arg, ast.Constant):
                    controlled.add(arg.value)
            elif name == "swap_table_entries" and len(node.args) >= 3:
                for arg in node.args[1:3]:
                    if isinstance(arg, ast.Constant):
                        controlled.add(arg.value)
            elif name == "corrupt_fix" and len(node.args) >= 2:
                arg = node.args[1]
                if isinstance(arg, ast.Constant):
                    # The corrupted needle must identify its key
                    # uniquely; a needle shared by two fixes would
                    # mark both keys controlled and hide a gap.
                    hits = [k for k, fix in table if arg.value in fix]
                    assert len(hits) == 1, \
                        f"corrupt needle {arg.value!r} hits {hits}"
                    controlled.add(hits[0])
    missing = sorted(keys - controlled)
    extra = sorted(controlled - keys)
    check("N68 negative-control key set equals _suggest keys",
          not missing and not extra,
          f"missing={missing} extra={extra}")


# Section 49 (cycle 159): the span-strictness pins. Synthetic
# trap table, faithful to the driver's _suggest shape (4-space
# indented entries, `("key", "fix"),`): a single-line entry, a
# prefix sibling (alpha / alpha-beta), a multi-line entry whose
# middle line ends in `)"` with NO comma (the eager-end trap:
# an end matcher of endswith(')"') would stop there),
# a commented-out decoy entry, and a fix text that mentions
# another key. Expected spans: alpha (3,3), alpha-beta (2,2),
# beta (4,6), gamma (7,7). Keys/needles are passed to the
# mutation helpers through subscripts, never literals - see the
# naming guard in the module docstring (section 49).
_SPAN_TABLE_LINES = [
    "table = [\n",
    '    # ("alpha", "decoy commented out"),\n',
    '    ("alpha-beta", "fix alpha-beta"),\n',
    '    ("alpha", "fix alpha"),\n',
    '    ("beta", "fix beta part one "\n',
    '            "fix beta (see note)"\n',
    '            "fix beta part three"),\n',
    '    ("gamma", "mentions alpha, in its fix"),\n',
    "]\n",
]
_SPAN_KEYS = ["alpha", "alpha-beta", "beta", "gamma"]
_SPAN_EXPECTED = [(3, 3), (2, 2), (4, 6), (7, 7)]


def _raises(fn, exc):
    """True only if fn() raises an exc (type-checked).

    Council 98, condition 2: a bare 'any exception' check lets a
    pin pass for the wrong reason (a TypeError from a bug inside
    the helper would count as 'failed loudly'). The pin must prove
    the helper refused for the named cause."""
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


def case_n77():
    # Council 100, condition 3 (baseline pin): the clean tree
    # (no mutation at all) must produce ZERO generic fallback
    # lines. The section-51 relativization dropped the absolute
    # `== 0` baseline from every control case, so without this
    # pin a regression that makes the clean tree fall back would
    # pass silently through the whole suite. This case guards
    # that property directly, on its own, instead of smuggling
    # it inside a per-key control case.
    tree = fresh_tree()
    ok = False
    try:
        rc, out = run_driver(tree, doctor=True)
        ok = (rc == 0
              and count_sugg(out, GENERIC_FALLBACK) == 0)
        check("N77 clean tree: zero generic fallback",
              ok,
              f"rc={rc} "
              f"fallback={count_sugg(out, GENERIC_FALLBACK)}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_span_exact():
    # N69: exact span boundaries on the trap table. Catches a
    # start matcher without `",` (alpha finds two starts), an
    # end matcher without the comma (beta ends at line 5), and
    # an `in` matcher (the commented decoy line 1 and gamma's
    # fix text mentioning alpha).
    lines = list(_SPAN_TABLE_LINES)
    got = [table_entry_span(lines, k) for k in _SPAN_KEYS]
    check("N69 span boundaries exact on the trap table",
          got == _SPAN_EXPECTED,
          f"got={got} expected={_SPAN_EXPECTED}")


def case_span_absent():
    # N70: a missing key and a prefix-only string must fail
    # loudly, never return a silent span. Catches the
    # forgiving drift (starts[0] / a fallback span) that the
    # clean suite cannot see: on the real table every key is
    # present, so the drift leaves the suite green.
    lines = list(_SPAN_TABLE_LINES)
    ok_missing = _raises(lambda: table_entry_span(lines, "delta"),
                         AssertionError)
    ok_prefix = _raises(lambda: table_entry_span(lines, "alph"),
                        AssertionError)
    check("N70 missing key and prefix-only key fail loudly",
          ok_missing and ok_prefix,
          f"missing-raises={ok_missing} prefix-raises={ok_prefix}")


def case_span_broken():
    # N71: a duplicated key and an entry with no closing line
    # must fail loudly. A duplicate is the prefix trap made
    # real (the forgiving matcher deletes the wrong entry and
    # the control fails by abort while the key survives); a
    # missing end must never return a span that swallows the
    # rest of the table.
    dup = list(_SPAN_TABLE_LINES)
    dup.insert(4, '    ("alpha", "fix alpha again"),\n')
    ok_dup = _raises(lambda: table_entry_span(dup, "alpha"),
                     AssertionError)
    # Beta last, with no closing line anywhere after its start:
    # the end search must raise, not return a span. (If a later
    # entry existed, the span would swallow its close - that is
    # the helper's documented behaviour on a malformed table,
    # not something this pin pretends to catch.)
    no_end = (_SPAN_TABLE_LINES[:4] + [_SPAN_TABLE_LINES[4],
                                       _SPAN_TABLE_LINES[5], "]\n"])
    ok_no_end = _raises(lambda: table_entry_span(no_end, "beta"),
                        AssertionError)
    check("N71 duplicated key and missing end fail loudly",
          ok_dup and ok_no_end,
          f"dup-raises={ok_dup} no-end-raises={ok_no_end}")


def case_span_broken_mid():
    # N71b (council 98, condition 1): the mid-table swallowing
    # trap - beta without a close line and gamma after it. The
    # helper must raise, not return a span swallowing gamma's
    # close (the old behaviour returned (4, 7) and a delete of
    # beta removed gamma too, while the matrix cell still passed).
    mid = (_SPAN_TABLE_LINES[:4] + [_SPAN_TABLE_LINES[4],
                                    _SPAN_TABLE_LINES[5],
                                    _SPAN_TABLE_LINES[7],
                                    _SPAN_TABLE_LINES[8]])
    ok = _raises(lambda: table_entry_span(mid, "beta"),
                 AssertionError)
    check("N71b swallowing raises mid-table (beta unclosed, "
          "gamma after)",
          ok, f"mid-raises={ok}")


def case_span_delete():
    # N72: delete removes exactly the entry's lines - the
    # remainder is byte-identical to the table without those
    # lines, and the surviving keys keep their spans. Proves
    # the mutation is surgical, not a mangling the cell would
    # still pass (probe A2: a whole-file span passes the cell).
    text = "".join(_SPAN_TABLE_LINES)
    key_beta = _SPAN_KEYS[2]
    key_alpha = _SPAN_KEYS[0]
    cut_beta = delete_table_entry(text, key_beta)
    want_beta = "".join(_SPAN_TABLE_LINES[:4]
                        + _SPAN_TABLE_LINES[7:])
    cut_alpha = delete_table_entry(text, key_alpha)
    want_alpha = "".join(_SPAN_TABLE_LINES[:3]
                         + _SPAN_TABLE_LINES[4:])
    rest = cut_beta.splitlines()
    spans_ok = (table_entry_span(rest, _SPAN_KEYS[0]) == (3, 3)
                and table_entry_span(rest, _SPAN_KEYS[1]) == (2, 2)
                and table_entry_span(rest, _SPAN_KEYS[3]) == (4, 4))
    check("N72 delete removes exactly the entry's lines",
          cut_beta == want_beta and cut_alpha == want_alpha
          and spans_ok,
          f"beta-exact={cut_beta == want_beta} "
          f"alpha-exact={cut_alpha == want_alpha} spans-ok={spans_ok}")


def case_span_swap():
    # N73: swap exchanges exactly the two entries - every
    # other line byte-identical, in order. The multi-line beta
    # entry stays untouched between them.
    text = "".join(_SPAN_TABLE_LINES)
    key_alpha = _SPAN_KEYS[0]
    key_gamma = _SPAN_KEYS[3]
    swapped = swap_table_entries(text, key_alpha, key_gamma)
    want = "".join(_SPAN_TABLE_LINES[:3]
                   + [_SPAN_TABLE_LINES[7]]
                   + _SPAN_TABLE_LINES[4:7]
                   + [_SPAN_TABLE_LINES[3], _SPAN_TABLE_LINES[8]])
    check("N73 swap exchanges exactly the two entries",
          swapped == want,
          f"swapped-exact={swapped == want}")


def case_span_corrupt():
    # N74: corrupt asserts needle uniqueness - a needle
    # occurring twice and an absent needle must fail loudly,
    # and a single needle is replaced exactly once. The twice
    # needle is real: "fix alpha" occurs in the alpha entry
    # and inside "fix alpha-beta".
    text = "".join(_SPAN_TABLE_LINES)
    needle_twice = "fix alpha"
    needle_once = "fix beta part one "
    needle_absent = "no such needle"
    assert text.count(needle_twice) == 2
    assert text.count(needle_once) == 1
    ok_twice = _raises(lambda: corrupt_fix(text, needle_twice, "X"),
                       AssertionError)
    ok_absent = _raises(
        lambda: corrupt_fix(text, needle_absent, "X"),
        AssertionError)
    done = corrupt_fix(text, needle_once, "MARKER")
    ok_once = (done.count("MARKER") == 1
               and needle_once not in done)
    check("N74 corrupt asserts needle uniqueness",
          ok_twice and ok_absent and ok_once,
          f"twice-raises={ok_twice} absent-raises={ok_absent} "
          f"once-exact={ok_once}")


def case_span_corrupt_text():
    # N76 (council 98, condition 3): a direct pin for the
    # matrix's own corrupt channel, corrupt_fix_text in
    # seal-deletion-matrix.py - NOT corrupt_fix (N74 pins that
    # one). Two entries share one fix text (twins): corrupting
    # one must leave its twin byte-identical, with exactly one
    # marker in the whole text; an entry whose first fix literal
    # also occurs in its second literal is ambiguous and must
    # raise. Keys/needles pass through subscripts, never
    # literals (the section-49 naming guard).
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "seal_matrix", ROOT / "scripts" / "seal-deletion-matrix.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    twin_lines = [
        "table = [\n",
        '    ("twin-a", "restore the file from version control"),\n',
        '    ("twin-b", "restore the file from version control"),\n',
        '    ("solo", "do the other thing"),\n',
        "]\n",
    ]
    twin_keys = ["twin-a", "twin-b", "solo"]
    text = "".join(twin_lines)
    done = mod.corrupt_fix_text(sys.modules[__name__], text,
                                twin_keys[0])
    marker = mod.CORRUPT_MARKER
    twin_b_intact = twin_lines[2] in done
    solo_intact = twin_lines[3] in done
    ok_once = done.count(marker) == 1
    ok_twin = (twin_b_intact and solo_intact and ok_once
               and twin_lines[1] not in done)
    amb_lines = [
        "table = [\n",
        '    ("amb", "fix " "fix again"),\n',
        "]\n",
    ]
    amb_text = "".join(amb_lines)
    ok_amb = _raises(
        lambda: mod.corrupt_fix_text(sys.modules[__name__], amb_text,
                                     "amb"),
        AssertionError)
    check("N76 corrupt_fix_text is surgical on twins; ambiguous "
          "needle raises",
          ok_twin and ok_amb,
          f"twin-ok={ok_twin} (twin-b={twin_b_intact} "
          f"solo={solo_intact} once={ok_once}) amb-raises={ok_amb}")


def case_span_registered():
    # N75 (council 98, condition 4): the registration guard - the
    # set of case_* functions defined in this file must equal the
    # set registered in main(). A case defined but never
    # registered runs nowhere while pre-seal stays green: the
    # only silent hole left in the harness. Reads this file's own
    # AST, so adding a case updates both sides with no hand list.
    # (Sensitivity probed before pinning: a dummy unregistered
    # case made this fail, then was deleted.)
    # Reduced-suite mode (cycle 185): a file carrying a
    # module-level _SUITE_REDUCED tuple was produced by
    # reduce_suite_text, which registers a subset by design -
    # equality would fail by construction (rotation 7 proved it
    # live: case_span_registered failed every pre-flight/cell on
    # the guard, not on the site). In that mode the guard checks
    # registered == the declared set and registered a subset of
    # defined instead; the full file (no marker) still enforces
    # equality, so the sensitivity probe still bites there.
    # (Cycle 186: the predicate lives in a branch but the check
    # itself is a SINGLE call below, so the trace proof always
    # sees the N75 site execute - a second check call inside
    # the reduced branch never executed in a full-suite trace
    # and failed assertion-fuzz S6 deterministically.)
    import ast
    src = Path(__file__).read_text()
    tree = ast.parse(src)
    defined = {n.name for n in tree.body
               if isinstance(n, ast.FunctionDef)
               and n.name.startswith("case_")}
    registered = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.FunctionDef)
                and node.name == "main"):
            for sub in ast.walk(node):
                if (isinstance(sub, ast.For)
                        and isinstance(sub.iter, ast.Tuple)):
                    registered = {e.id for e in sub.iter.elts
                                  if isinstance(e, ast.Name)}
    declared = None
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "_SUITE_REDUCED"
                and isinstance(node.value, ast.Tuple)):
            declared = {e.value for e in node.value.elts
                        if isinstance(e, ast.Constant)
                        and isinstance(e.value, str)}
    if declared is not None:
        ok = (bool(registered) and registered == declared
              and registered <= defined)
        detail = (f"reduced mode: defined={len(defined)} "
                  f"registered={len(registered)} "
                  f"declared={len(declared)} "
                  f"missing={sorted(defined - registered)} "
                  f"extra={sorted(registered - defined)} "
                  f"undeclared={sorted(registered - declared)}")
    else:
        missing = sorted(defined - registered)
        extra = sorted(registered - defined)
        ok = not missing and not extra
        detail = (f"defined={len(defined)} registered={len(registered)} "
                  f"missing={missing} extra={extra}")
    check("N75 defined cases equal registered cases", ok, detail)


def case_suggest_coverage():
    # Council 93, idea A (adopted directly): every fail(...) message
    # template in the driver must match at least one _suggest table
    # key - no failure shape may silently fall to the generic
    # fallback. Static extraction via ast: adjacent string literals
    # join into one template, {..} parts become placeholders.
    import ast
    import importlib.util
    src = (ROOT / "scripts" / "check-seal-definition.py").read_text()
    spec = importlib.util.spec_from_file_location(
        "seal_driver", ROOT / "scripts" / "check-seal-definition.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    generic = mod._suggest("zzz no such failure zzz")
    templates = []
    for node in ast.walk(ast.parse(src)):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "fail" and node.args):
            arg = node.args[0]
            parts = []
            if isinstance(arg, ast.JoinedStr):
                for v in arg.values:
                    parts.append(str(v.value)
                                 if isinstance(v, ast.Constant) else "X")
            elif isinstance(arg, ast.Constant):
                parts.append(str(arg.value))
            else:
                parts.append("?")
            templates.append("".join(parts))
    unkeyed = [t for t in templates if mod._suggest(t) == generic]
    json_special = "fix the JSON syntax" in src
    check("suggest-coverage: every fail() shape keyed",
          len(templates) >= 20 and not unkeyed and json_special,
          f"{len(templates)} templates, unkeyed={unkeyed}, "
          f"json-special={json_special}")


def case_n18():
    # Check-6 fragment, on the real tree: the tokenised derivation
    # must be fully covered by SEAL_FILES in pre-seal-check.sh, and
    # the same membership loop must fire when an entry is dropped.
    p = subprocess.run(
        [sys.executable, str(DRIVER), "--derive-tokenized",
         str(ROOT / WATCHDOG), str(ROOT / ARRIVAL)],
        capture_output=True, text=True)
    referenced = p.stdout.split()
    text = (ROOT / "scripts" / "pre-seal-check.sh").read_text()
    m = re.search(r'SEAL_FILES="([^"]*)"', text)
    seal_files = m.group(1).split() if m else []
    missing = [r for r in referenced if r not in seal_files]
    dropped = [r for r in referenced
               if r not in [s for s in seal_files
                            if s != "scripts/rehearsal/match-real.sh"]]
    check("N18 SEAL_FILES covers derivation; drop fires (fragment)",
          p.returncode == 0 and not missing
          and dropped == ["scripts/rehearsal/match-real.sh"],
          f"referenced={len(referenced)} missing={missing} "
          f"dropped-miss={dropped}")


def case_n25():
    # Check-8 fragment: no seal workflow mentions the driver; a
    # mutated copy with the name appended must match the grep.
    wfs = [ROOT / WATCHDOG, ROOT / ARRIVAL]
    clean = all("check-seal-definition.py" not in p.read_text()
                for p in wfs)
    tree = fresh_tree()
    try:
        append_wf_line(tree, WATCHDOG,
                       "# check-seal-definition.py")
        mutated = "check-seal-definition.py" in (tree / WATCHDOG).read_text()
        check("N25 driver unmentioned; mention fires (fragment)",
              clean and mutated,
              f"clean={clean} mutated={mutated}")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


def case_cli_missing():
    p = subprocess.run(
        [sys.executable, str(DRIVER), "--derive-tokenized",
         str(ROOT / "no-such-workflow.yml")],
        capture_output=True, text=True)
    check("CLI missing workflow file", p.returncode == 1
          and "cannot read workflow file" in p.stderr,
          f"rc={p.returncode}")


def main():
    for fn in (case_n0, case_n1, case_n3, case_n10b, case_n11,
               case_n15, case_n16, case_n17, case_n19, case_n20,
               case_n21, case_n22, case_n23, case_n24, case_n26,
               case_n27, case_n28, case_n29, case_n30, case_n31,
               case_n32, case_n33, case_n34, case_n35, case_n36,
               case_n37, case_n38, case_n39, case_n40, case_n41,
               case_n42, case_n43, case_n44, case_n45, case_n46,
               case_n47, case_n48, case_n49,
               case_n50, case_n51, case_n52, case_n53, case_n54,
               case_n55, case_n56, case_n57, case_n58, case_n59,
               case_n60, case_n61, case_n62, case_n63, case_n64,
               case_n65, case_n66, case_n67, case_n68, case_n77,
               case_span_exact, case_span_absent, case_span_broken,
               case_span_broken_mid, case_span_delete, case_span_swap,
               case_span_corrupt, case_span_corrupt_text,
               case_span_registered,
               case_suggest_coverage,
               case_n18, case_n25, case_cli_missing):
        # Council 96, improvement 4 (Contrarian): an uncaught
        # assert inside a case must not kill the whole run and
        # hide the remaining cases - record it as a FAIL and
        # continue. The case's own finally already ran (its temp
        # tree is kept on failure by the §47 cases).
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - abort becomes a FAIL
            RESULTS.append((fn.__name__, False, f"aborted: {e!r}"))
            print(f"FAIL: {fn.__name__} - aborted: {e!r}")
    failed = [r for r in RESULTS if not r[1]]
    print(f"seal-doctor fixtures: "
          f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
