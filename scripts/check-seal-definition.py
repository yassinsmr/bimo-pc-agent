#!/usr/bin/env python3
"""check-seal-definition.py - section 42, council 90 idea C.

Reads scripts/seal-definition.json and verifies it against the seal
workflow files, in both directions:

  * every workflow listed exists, and its declared trigger_paths are
    exactly its real on.push.paths (a drift either way fails);
  * the workflow still offers workflow_dispatch - the manual seal run
    the definition promises would otherwise be impossible;
  * every script the workflow references (derived from its text:
    executed, or presence-checked as boot18 does for
    match-real.sh) is declared in scripts_referenced, and every
    declared script is really referenced (a listed script no
    workflow touches fails loudly);
  * every referenced script is trigger-covered: it matches at least
    one of its workflow's real on.push.paths (council 91, blocking
    condition 1 - a referenced script no push can trigger is a
    condition the seal never executes);
  * the declared trigger_branches are the workflow's real
    on.push.branches (council 91, general improvement);
  * every .github/workflows/*.yml file is either a declared seal
    workflow or a listed non_seal_workflow with a reason (council
    91, idea A - an unclassified workflow file fails loudly, so a
    third seal workflow can no longer silently understate the seal).
  * every local-only script exists in the tree, is referenced by no seal
    workflow, and matches no trigger path (a push touching it fires
    neither workflow - the council 90 finding, now a live invariant).
  * the referenced-script set is derived twice, by regex and by a
    tokeniser that uses no regex at all (section 43, council 91
    condition 5): the two derivations must agree exactly, so a bug
    in either extraction fails loudly instead of passing vacuously
    (the council 89 lesson, applied to the extractor itself).
    Known shared assumptions, recorded not hidden: both derivations
    agree on what a script suffix is (.ps1/.psm1/.sh) and on the
    literal scripts/ anchor - a reference held in a variable is
    missed by both together, and only the file-inventory check below
    catches it (for a script that exists on disk). Both derivations
    canonicalise to the lowercase on-disk path, so a capitalised
    reference agrees with the lowercase declaration; the agreed
    filename charset is the intersection of what the tokeniser can
    see and what is valid in a Windows filename, listed with
    _TOKEN_DELIMITERS. A new extension is caught by the
    unknown-extension audit, not by either derivation.
  * every script file under scripts/ is either declared referenced
    by a seal workflow or listed local-only (section 43 rework,
    council 92 condition 5 - the backstop for variable-held
    references, which both derivations miss together).

The check pins the definition against reality; it cannot judge
whether the definition lists enough - the workflow list itself
(exactly the two seal workflows) is a human judgment, recorded in
the definition's source field.

Usage: python3 scripts/check-seal-definition.py [repo-root]
  python3 scripts/check-seal-definition.py --suggest-fix [repo-root]
  python3 scripts/check-seal-definition.py --derive-tokenized <wf...>
Exit 0 on match, 1 with a named failure on any mismatch.
An empty derivation fails loudly (council 89 lesson): a broken
extraction must never pass this check vacuously.

--suggest-fix (section 44, council 92 idea B): the same checks, but
every failure is followed by a concrete SUGGESTED FIX naming the
file and the edit. The doctor suggests only - it never applies a
fix, and it changes no existing check: the default mode prints
exactly what it printed before.
"""
import fnmatch
import json
import re
import sys
from pathlib import Path

SCRIPT_RE = re.compile(
    r"scripts[\\/][A-Za-z0-9_/.\-\\+$\%@~!#^]+\.(?:ps1|psm1|sh)",
    re.IGNORECASE,
)


# Second derivation (section 43, council 91 condition 5): the same
# referenced-script set, derived without any regex. Splits the text
# on delimiter characters only, normalises backslashes, and takes
# every token whose scripts/ tail ends in a script suffix. It shares
# no code with the regex derivation, so a bug in either extraction
# fails loudly when the two sets disagree (checked in main()).
#
# The agreed filename charset (section 43 rework, council 92): the
# characters both derivations can see. The tokeniser splits on
# _TOKEN_DELIMITERS, so a filename character that is a delimiter
# cannot be found by it; the regex class lists exactly the
# non-delimiter characters valid in a Windows filename. A character
# outside this set is missed by both derivations together - the
# file-inventory check in main() is the backstop for such a file.
_TOKEN_DELIMITERS = set(" \t\r\n\"'`()[]{},;&|<>=")
_SCRIPT_SUFFIXES = (".ps1", ".psm1", ".sh")
# Trailing sentence punctuation, stripped from a token candidate
# before the suffix test (council 92 condition 2): an ordinary
# comment sentence may end in a script path.
_TRAILING_PUNCTUATION = ".:;!?"


def _tokenize(text):
    tokens = []
    current = []
    for ch in text:
        if ch in _TOKEN_DELIMITERS:
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        tokens.append("".join(current))
    return tokens


def _candidate(token):
    """The canonical script path a token mentions, or None.

    Normalises backslashes, finds the scripts/ anchor
    case-insensitively, strips trailing sentence punctuation, and
    lowercases: both derivations canonicalise to the on-disk
    lowercase path, so a capitalised reference agrees with the
    lowercase declaration and passes the Linux existence check
    (council 92 condition 1 - a prefix-only fix would merely move
    the failure to "declared script missing from the tree").
    """
    norm = token.replace("\\", "/")
    idx = norm.lower().find("scripts/")
    if idx < 0:
        return None
    return norm[idx:].rstrip(_TRAILING_PUNCTUATION).lower()


def derive_scripts_tokenized(text):
    found = set()
    for token in _tokenize(text):
        candidate = _candidate(token)
        if candidate is not None and candidate.endswith(_SCRIPT_SUFFIXES):
            found.add(candidate)
    return found


def find_unknown_extension_mentions(text):
    """scripts/ mentions with a dotted extension outside the known set.

    Bare directory mentions (scripts/rehearsal/) and extensionless
    tails are skipped. A mention neither derivation can see (a new
    extension) must fail loudly here instead of passing silently
    (council 92 condition 4 / idea A).
    """
    found = set()
    for token in _tokenize(text):
        candidate = _candidate(token)
        if candidate is None or candidate.endswith(_SCRIPT_SUFFIXES):
            continue
        tail = candidate.rsplit("/", 1)[-1]
        if "." not in tail:
            continue
        found.add(candidate)
    return found


def derive_tokenized_cli(paths):
    """Print the tokenised derivation for the given workflow files.

    Used by pre-seal-check.sh check 6, so the SEAL_FILES coverage
    check consumes the second derivation, not a second copy of the
    regex. Prints one path per line, sorted; exit 1 if a file is
    missing or unreadable. Takes workflow paths only - it never
    reads the definition, so a definition error cannot mask a
    derivation error here.
    """
    found = set()
    for path in paths:
        try:
            text = Path(path).read_text()
        except Exception as e:  # noqa: BLE001 - any read failure is fatal
            print(f"FAIL: cannot read workflow file {path}: {e}",
                  file=sys.stderr)
            return 1
        found |= derive_scripts_tokenized(text)
    for s in sorted(found):
        print(s)
    return 0


def _one_line(msg):
    """Flatten a failure message to one line (section 45, cycle 155).

    A multi-line failure (e.g. a YAML parse error) must stay on one
    SUGGESTED FIX line, so fixtures can pin the suggestion on its own
    line. The doctor print loop uses this; the normal-mode FAIL lines
    keep their original multi-line shape. Pinned directly by N41
    (council 94, idea 1), independent of PyYAML's wording.
    """
    return " ".join(str(msg).split())


def _suggest(msg):
    """The concrete fix for one driver failure message, or a fallback.

    Section 44 (council 92 idea B): a table keyed on the failure's
    own wording, so a new failure site gets a suggestion for free
    as long as it names its mismatch. The workflow file is the
    executed truth; the definition is the record that must match it.
    """
    table = [
        ("non-seal workflow listed but missing",
         "remove the entry from non_seal_workflows, or restore the file"),
        ("seal workflow listed but missing",
         "restore the workflow file from version control "
         "(git checkout) - never remove a seal workflow from the "
         "definition to clear this failure"),
        ("seal workflow file missing",
         "restore the workflow file from version control "
         "(git checkout) - never remove a seal workflow from the "
         "definition to clear this failure"),
        ("trigger_paths drift",
         "set the workflow's trigger_paths in scripts/seal-definition.json "
         "to its real on.push.paths (listed in the failure)"),
        ("trigger_branches drift",
         "set the workflow's trigger_branches in "
         "scripts/seal-definition.json to its real on.push.branches"),
        ("no workflow_dispatch",
         "add workflow_dispatch under on: in the workflow file"),
        ("derivations disagree",
         "the two derivations disagree on a name: a regex-only name "
         "usually means the regex matched a substring inside a "
         "longer dotted name (e.g. ghost.ps1 inside ghost.ps1.txt) "
         "while the tokeniser drops tokens not ending in a known "
         "suffix; a token-only name means SCRIPT_RE's charset "
         "misses a character the tokeniser can see - align the two "
         "derivations on the same definition of a script name"),
        ("unknown extensions",
         "extend the script suffix set in the driver (.ps1/.psm1/.sh) "
         "or fix the reference to a real script"),
        ("scripts_referenced drift",
         "set scripts_referenced in scripts/seal-definition.json to "
         "the derived set named in the failure - but only for names "
         "that exist on disk; a derived name with no file on disk "
         "is a broken reference to fix, not a script to declare"),
        ("matches no trigger path",
         "add an on.push.paths entry covering the script to the "
         "workflow and to the definition"),
        ("is referenced by",
         "remove the script from local_only.scripts, or stop the "
         "workflow referencing it"),
        ("matches trigger path",
         "narrow the trigger path, or remove the script from "
         "local_only.scripts"),
        ("unclassified workflow file",
         "declare it as a seal workflow, or list it under "
         "non_seal_workflows with a reason in seal-definition.json"),
        ("classified workflow file missing",
         "remove its classification from scripts/seal-definition.json "
         "(non-seal workflows only - never declassify a seal workflow)"),
        ("has no reason",
         "add a reason for it in non_seal_workflows, or remove the entry"),
        ("unclassified script file",
         "declare it in a seal workflow's scripts_referenced (if a "
         "workflow invokes it) or list it under local_only.scripts"),
        ("derivation found no referenced scripts",
         "check the workflow text: no scripts/ reference was found"),
        ("cannot parse workflow YAML",
         "fix the YAML syntax in the workflow file"),
        ("version is",
         "set version to 1 in scripts/seal-definition.json"),
        ("lists no seal workflows",
         "add the seal workflow entries to scripts/seal-definition.json"),
        ("holds no .yml files",
         "check .github/workflows/ - the inventory found nothing"),
        ("holds no script files",
         "check scripts/ - the inventory found nothing"),
        ("missing from the tree",
         "remove the entry from scripts/seal-definition.json or "
         "restore the file"),
    ]
    for key, fix in table:
        if key in msg:
            return fix
    return ("fix the named mismatch by hand in "
            "scripts/seal-definition.json or the workflow file, "
            "then re-run the driver")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--derive-tokenized":
        return derive_tokenized_cli(sys.argv[2:])
    suggest_fix = False
    args = sys.argv[1:]
    if args and args[0] == "--suggest-fix":
        suggest_fix = True
        args = args[1:]
    root = Path(args[0]) if args else Path(
        __file__).resolve().parent.parent
    failures = []
    suggestions = []

    def fail(msg):
        failures.append(msg)
        suggestions.append((msg, _suggest(msg)))
        print(f"FAIL: {msg}", file=sys.stderr)

    defn_path = root / "scripts" / "seal-definition.json"
    try:
        defn = json.loads(defn_path.read_text())
    except Exception as e:  # noqa: BLE001 - any read/parse failure is fatal
        print(f"FAIL: seal-definition.json does not parse: {e}",
              file=sys.stderr)
        if suggest_fix:
            # Council 94, blocking condition 2: the JSON suggestion
            # uses the same bracketed one-line shape as every other
            # suggestion (was a bare "SUGGESTED FIX:" line).
            print(f"SUGGESTED FIX [seal-definition.json does not parse: "
                  f"{_one_line(e)}]: fix the JSON syntax in "
                  "scripts/seal-definition.json (python3 -m json.tool "
                  "shows the error)")
        return 1
    if defn.get("version") != 1:
        fail("seal-definition.json version is "
             f"{defn.get('version')!r}, expected 1")
    seal = defn.get("seal") or {}
    workflows = seal.get("workflows") or []
    if not workflows:
        fail("seal-definition.json lists no seal workflows - "
             "the definition is empty, not the seal")
    local_only = (seal.get("local_only") or {}).get("scripts") or []
    non_seal = (seal.get("non_seal_workflows") or [])
    for e in non_seal:
        f = e.get("file", "")
        if not (root / f).is_file():
            fail(f"non-seal workflow listed but missing from the tree: {f}")
        if not (e.get("reason") or "").strip():
            fail(f"non-seal workflow {f} has no reason - classify it or remove it")
    # Workflow inventory (council 91, idea A): every workflow file
    # must be classified - seal or non-seal with a reason.
    classified = {w.get("file", "") for w in workflows}
    classified |= {e.get("file", "") for e in non_seal}
    seal_files = {w.get("file", "") for w in workflows}
    on_disk = sorted(str(p.relative_to(root)) for p in
                     (root / ".github" / "workflows").glob("*.yml"))
    if not on_disk:
        fail(".github/workflows/ holds no .yml files - the inventory "
             "derivation is broken, not the tree")
    for f in on_disk:
        if f not in classified:
            fail(f"unclassified workflow file {f} - declare it as a seal "
                 "workflow or list it under non_seal_workflows with a reason")
    for f in sorted(classified):
        if f and f not in on_disk:
            if f in seal_files:
                # Council 93, blocking condition 1: a missing seal
                # workflow must never be answered by declassifying
                # it - that silently shrinks the seal to green.
                fail(f"seal workflow file missing from the tree: {f}")
            else:
                fail(f"classified workflow file missing from the tree: {f}")

    for s in local_only:
        if not (root / s).is_file():
            fail(f"local-only script listed but missing from the tree: {s}")

    all_trigger_paths = []
    derived_by_workflow = {}
    for w in workflows:
        wf_rel = w.get("file", "")
        wf_path = root / wf_rel
        if not wf_path.is_file():
            fail(f"seal workflow listed but missing: {wf_rel}")
            continue
        text = wf_path.read_text()
        try:
            import yaml  # noqa: PLC0415 - only needed when parsing
            doc = yaml.safe_load(text)
            on = doc.get(True) or doc.get("on") or {}
            push = on.get("push") or {}
            actual_paths = push.get("paths") or []
            has_dispatch = "workflow_dispatch" in on
        except Exception as e:  # noqa: BLE001 - any parse failure is fatal
            fail(f"{wf_rel}: cannot parse workflow YAML: {e}")
            continue
        declared_paths = w.get("trigger_paths", [])
        if set(declared_paths) != set(actual_paths):
            fail(f"{wf_rel}: trigger_paths drift - declared-only "
                 f"{sorted(set(declared_paths) - set(actual_paths))}, "
                 f"actual-only "
                 f"{sorted(set(actual_paths) - set(declared_paths))}")
        declared_branches = w.get("trigger_branches", [])
        actual_branches = push.get("branches") or []
        if set(declared_branches) != set(actual_branches):
            fail(f"{wf_rel}: trigger_branches drift - declared-only "
                 f"{sorted(set(declared_branches) - set(actual_branches))}, "
                 f"actual-only "
                 f"{sorted(set(actual_branches) - set(declared_branches))}")
        if not has_dispatch:
            fail(f"{wf_rel}: no workflow_dispatch trigger - the manual "
                 "seal run the definition promises is impossible")
        derived = sorted({m.group(0).replace("\\", "/").lower()
                          for m in SCRIPT_RE.finditer(text)})
        derived_tokenized = sorted(derive_scripts_tokenized(text))
        if set(derived) != set(derived_tokenized):
            fail(f"{wf_rel}: script derivations disagree - regex-only "
                 f"{sorted(set(derived) - set(derived_tokenized))}, "
                 f"token-only "
                 f"{sorted(set(derived_tokenized) - set(derived))} "
                 f"(hint: the two derivations share one agreed filename "
                 f"charset, documented in the driver)")
        unknown_ext = sorted(find_unknown_extension_mentions(text))
        if unknown_ext:
            fail(f"{wf_rel}: scripts/ mentions with unknown extensions - "
                 f"{unknown_ext} - extend the suffix set or fix the "
                 f"reference")
        derived_by_workflow[wf_rel] = set(derived)
        if not derived:
            fail(f"{wf_rel}: derivation found no referenced scripts - "
                 "the extraction is broken, not the workflow")
        declared_scripts = w.get("scripts_referenced", [])
        if set(declared_scripts) != set(derived):
            fail(f"{wf_rel}: scripts_referenced drift - declared-only "
                 f"{sorted(set(declared_scripts) - set(derived))}, "
                 f"referenced-but-undeclared "
                 f"{sorted(set(derived) - set(declared_scripts))}")
        for s in declared_scripts:
            if not (root / s).is_file():
                fail(f"{wf_rel}: declared script missing from the tree: {s}")
            if not any(fnmatch.fnmatch(s, pat) for pat in actual_paths):
                fail(f"{wf_rel}: referenced script {s} matches no trigger "
                     "path - a push touching only it fires no seal workflow")
        all_trigger_paths.extend(actual_paths)

    for s in local_only:
        for wf_rel, derived in derived_by_workflow.items():
            if s in derived:
                fail(f"local-only script {s} is referenced by {wf_rel} - "
                     "update the definition by hand first")
        for pat in all_trigger_paths:
            if fnmatch.fnmatch(s, pat):
                fail(f"local-only script {s} matches trigger path {pat} "
                     "- a push touching it would fire the seal, "
                     "contradicting the definition")

    # File inventory (council 92 condition 5): every script file
    # under scripts/ must be declared referenced by a seal workflow
    # or listed local-only - a script the workflows invoke via a
    # variable is missed by both derivations together, so the
    # inventory is the backstop for it.
    referenced_all = set()
    for w in workflows:
        referenced_all |= set(w.get("scripts_referenced", []))
    classified_scripts = referenced_all | set(local_only)
    on_disk_scripts = sorted(
        str(p.relative_to(root)) for p in (root / "scripts").rglob("*")
        if p.is_file() and p.suffix.lower() in (".ps1", ".psm1", ".sh"))
    if not on_disk_scripts:
        fail("scripts/ holds no script files - the inventory derivation "
             "is broken, not the tree")
    for f in on_disk_scripts:
        if f not in classified_scripts:
            fail(f"unclassified script file {f} - declare it referenced "
                 f"by a seal workflow or list it under local_only")

    if failures:
        print(f"seal-definition: FAILED ({len(failures)} problem(s))",
              file=sys.stderr)
        if suggest_fix:
            for msg, fix in suggestions:
                # Section 45 (cycle 155): the message is flattened so
                # a multi-line failure (e.g. a YAML parse error) stays
                # on one SUGGESTED FIX line (see _one_line, pinned by
                # N41); normal-mode FAIL lines keep their shape.
                print(f"SUGGESTED FIX [{_one_line(msg)}]: {fix}")
        return 1
    n_scripts = sum(len(w.get("scripts_referenced", [])) for w in workflows)
    n_wf = len([p for p in (root / ".github" / "workflows").glob("*.yml")])
    print(f"ok: seal definition matches {len(workflows)} workflows "
          f"({n_scripts} scripts, {len(local_only)} local-only); "
          f"{n_wf} workflow files classified")
    if suggest_fix:
        print("seal-doctor: no problems found - nothing to suggest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
