#!/usr/bin/env python3
"""Refusal fixture-name lint (council 325 survivor F1).

Root it kills: cycle 456 (c24b018) CI went red only in the cloud
because a test fixture invented refusal names (first_cause /
second_cause style) that the closed refusal table does not contain;
the source-scan coverage test treats every `<unit>_refused:<reason>`
literal in hand sources as emitted vocabulary. This lint runs the
same extraction locally / pre-push and names the offending file and
literal immediately, instead of after a push.

Rules:
- The table in crates/bimo-hand/src/refusal.rs is the only source of
  canonical names. `--generate` prints one canonical fixture name
  per category, generated from the table, for test authors to copy
  instead of inventing names.
- Every `<unit>_refused:<reason>` literal in crates/**.rs and
  apps/**.rs (refusal.rs itself excluded: it holds the table and
  spoof fixtures) must be a table name. `delegation_escape_refused:*`
  is the brake vocabulary, documented exclusion with its own mapping.
- Dynamic construction (`caller_refused:{`) fails closed, mirroring
  the Rust coverage test. Only the four table units are in scope;
  other `*_refused:` vocabularies (brake, permit wrapper) have their
  own mappings. A deliberate unknown-name probe (testing that an
  invented name classifies NamedCorruption) must carry the marker
  `refusal-fixture: unknown-probe` on its line — unmarked invented
  names fail, marked probes are explicit and greppable.
Exit: 0 clean, 1 problems named, 2 table unreadable/empty.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE_SRC = ROOT / "crates/bimo-hand/src/refusal.rs"
UNITS = ("caller_refused", "enable_refused", "enable_act_refused",
         "enable_undo_refused")
# Council 355 conditions: exclusions are enumerated, never silent.
# A new *_refused wrapper unit or a new marked unknown-probe fails
# until it is listed here with its rationale in the same diff.
ALLOWED_WRAPPERS = {
    "delegation_escape_refused": "brake vocabulary, own mapping",
    "permit_refused": "wrapper prefix around brake reason",
    "caller_journal_refused": "journal-write failure wrapper, "
        "detail is record name + io kind, not table vocabulary",
    "enable_journal_refused": "journal-write failure wrapper, "
        "detail is record name + io kind, not table vocabulary",
}
EXPECTED_MARKED_PROBES = {
    ("apps/bimo-agent/tests/supervisor_contract_caller.rs",
     "caller_refused:no_such_name_439"),
    ("apps/bimo-agent/tests/supervisor_contract_caller.rs",
     "caller_refused:no_such_name_456"),
}
TABLE_RE = re.compile(
    r'\(\"((?:caller|enable|enable_act|enable_undo)_refused:[a-z0-9_]+)\"'
    r',\s*RefusalCategory::(\w+)\)')
NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_:")


def parse_table(text):
    """[(name, category)] from refusal.rs table rows."""
    return TABLE_RE.findall(text)


def extract_names(text):
    """Mirror refusal.rs emitted_names(): two-segment literals."""
    out = []
    for m in re.finditer(r"_refused:", text):
        i = m.start()
        start = i
        while start > 0 and (text[start - 1].islower()
                             or text[start - 1] == "_"):
            start -= 1
        end = m.end()
        while end < len(text) and text[end] in NAME_CHARS:
            end += 1
        parts = text[start:end].split(":")
        if len(parts) >= 2 and parts[0] in UNITS and parts[1]:
            out.append(f"{parts[0]}:{parts[1]}")
    return out


def lint_sources(sources, table_names):
    """sources: {path: text}. Returns sorted problem strings."""
    problems = []
    for path, text in sorted(sources.items()):
        for unit in UNITS:
            if f"{unit}:{{" in text:
                problems.append(
                    f"{path}: dynamic refusal construction {unit}:{{")
        for unit in sorted(set(re.findall(
                r'"([a-z][a-z0-9_]*_refused):' , text))):
            if unit not in UNITS and unit not in ALLOWED_WRAPPERS:
                problems.append(
                    f"{path}: unlisted refusal wrapper {unit}:"
                    " (allowlist with rationale or bring in scope)")
        marked = set()
        for line in text.splitlines():
            if "refusal-fixture: unknown-probe" in line:
                for name in extract_names(line):
                    marked.add(name)
                    if (path, name) not in EXPECTED_MARKED_PROBES:
                        problems.append(
                            f"{path}: unlisted unknown-probe {name}"
                            " (enumerate in EXPECTED_MARKED_PROBES"
                            " with reason in same diff)")
        for name in sorted(set(extract_names(text)) - marked):
            if name not in table_names:
                problems.append(
                    f"{path}: refusal name not in closed table: {name}"
                    " (copy a canonical name: --generate)")
    return problems


def collect_sources(root=ROOT):
    sources = {}
    for base in ("crates", "apps"):
        for p in sorted((root / base).rglob("*.rs")):
            if p == TABLE_SRC:
                continue
            sources[str(p.relative_to(root))] = p.read_text(
                encoding="utf-8", errors="replace")
    return sources


def generate(table):
    """One canonical fixture name per category, from the table."""
    seen, lines = set(), []
    for name, cat in table:
        if cat not in seen:
            seen.add(cat)
            lines.append(f"{cat}: {name}")
    return lines


def selftest():
    table = parse_table(TABLE_SRC.read_text(encoding="utf-8"))
    assert len(table) == 103, f"table rows {len(table)}"
    counts = {}
    for _, cat in table:
        counts[cat] = counts.get(cat, 0) + 1
    assert counts == {"Decide": 5, "SafeStop": 32,
                      "NamedCorruption": 66}, counts
    names = {n for n, _ in table}
    # The c24b018 class: invented fixture names must be named.
    bad = lint_sources(
        {"crates/x/src/t.rs":
         'write(dir, "caller_refused:first_cause", 100);'
         'write(dir, "caller_refused:second_cause", 200);'}, names)
    assert len(bad) == 2 and "first_cause" in bad[0], bad
    # Canonical names (incl. detail suffix) pass.
    ok = lint_sources(
        {"crates/x/src/t.rs":
         '"caller_refused:journal_corrupt" '
         '"caller_refused:journal_corrupt:some_file" '
         '"enable_refused:gate_disabled"'}, names)
    assert ok == [], ok
    # Brake vocabulary is the documented exclusion.
    assert lint_sources(
        {"a.rs": '"delegation_escape_refused:shell-interpreter"'},
        names) == []
    # Deliberate unknown probe: unmarked fails; marked but
    # unlisted also fails (council 355 enumeration condition).
    probe = '"caller_refused:no_such_name_999"'
    assert len(lint_sources({"a.rs": probe}, names)) == 1
    assert lint_sources(
        {"a.rs": probe + " // refusal-fixture: unknown-probe"},
        names), "marked-but-unlisted probe must fail"
    # Dynamic construction fails closed.
    dyn = lint_sources({"a.rs": 'format!("caller_refused:{}", r)'},
                       names)
    assert len(dyn) == 1 and "dynamic" in dyn[0], dyn
    # Generated fixtures are canonical, one per category.
    gen = generate(table)
    assert len(gen) == 3, gen
    for line in gen:
        assert line.split(": ", 1)[1] in names, line
    # Council 355 mutants: unlisted wrapper / unlisted marked
    # probe must go red, not merely pass a clean tree.
    assert lint_sources({"a.rs": '"newgate_refused:whatever"'},
                        names), "wrapper mutant must fail"
    assert lint_sources(
        {"a.rs": '"caller_refused:no_such_x"'
                 " // refusal-fixture: unknown-probe"}, names), \
        "unlisted marked probe must fail"
    # The real tree is clean right now (lint proves itself on it),
    # and every enumerated probe is still present (no stale list).
    sources = collect_sources()
    real = lint_sources(sources, names)
    assert real == [], real
    for path, name in EXPECTED_MARKED_PROBES:
        assert name in sources.get(path, ""), f"stale probe {name}"
    print("refusal_fixture_names_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    try:
        table = parse_table(TABLE_SRC.read_text(encoding="utf-8"))
    except OSError as e:
        print(f"refusal fixture lint: table unreadable: {e}")
        return 2
    if not table:
        print("refusal fixture lint: table empty, refusing to pass")
        return 2
    if "--generate" in argv:
        print("\n".join(generate(table)))
        return 0
    problems = lint_sources(collect_sources(),
                            {n for n, _ in table})
    if problems:
        print("refusal fixture lint FAILED:")
        for p in problems:
            print(" ", p)
        return 1
    print(f"refusal fixture lint: clean "
          f"({len(table)} table names, "
          f"{len(EXPECTED_MARKED_PROBES)} marked probes, "
          f"{len(ALLOWED_WRAPPERS)} allowed wrappers)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
