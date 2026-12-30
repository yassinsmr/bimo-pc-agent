#!/usr/bin/env python3
"""Required-link matrix (council 279 survivor F6, cycle 435).

Generates integration/required-links.md from integration/registry.json:
one row per declared link — producer / consumer / class / status /
caller / evidence. The matrix is generated, never hand-edited: --check
fails when the committed matrix is stale against the registry, so a
link added, renamed, reclassed or re-callered without regenerating
cannot pass CI. Caller honesty is explicit: 'production:' names a real
production call site, 'ci:' a CI gate, 'none:' means contract/test
proof only with zero production caller (visible, never hidden).
"""
import datetime
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"
OUT = ROOT / "integration" / "required-links.md"
CLASSES = {"verdict-chain", "liveness", "intake", "boundary", "surface",
           "adoption-gate", "contract"}
CALLER_PREFIXES = ("production:", "ci:", "none:")


def validate(reg: dict, today=None) -> list[str]:
    today = today or datetime.date.today()
    errors = []
    seen = set()
    for link in reg.get("links", []):
        if link.get("id") in seen:
            errors.append(f"link {link.get('id')}: duplicate link id")
        seen.add(link.get("id"))
        test = link.get("test") or {}
        if link.get("status") == "proven":
            f = ROOT / test.get("file", "")
            if not test.get("name") or not f.is_file() or \
                    f"fn {test['name']}(" not in f.read_text(encoding="utf-8", errors="ignore") and \
                    f"def {test['name']}(" not in f.read_text(encoding="utf-8", errors="ignore"):
                errors.append(f"link {link.get('id')}: evidence {test.get('file')}::{test.get('name')} does not resolve")
        caller = link.get("caller", "")
        if caller.startswith(("production:", "ci:")):
            ref = caller.split(": ", 1)[1].split(" (")[0]
            path, _, symbol = ref.partition("::")
            f = ROOT / path
            if not symbol or not f.is_file() or symbol not in f.read_text(encoding="utf-8", errors="ignore"):
                errors.append(f"link {link.get('id')}: caller {ref} does not resolve to a real call site")
        if link.get("class") not in CLASSES:
            errors.append(f"link {link.get('id')}: unknown/missing class {link.get('class')!r}")
        caller = link.get("caller", "")
        if not caller.startswith(CALLER_PREFIXES):
            errors.append(f"link {link.get('id')}: caller must start production:/ci:/none:, got {caller!r}")
        if link.get("status") == "unproven" and not caller.startswith("none:"):
            errors.append(f"link {link.get('id')}: unproven but caller claims {caller!r}")
    # Council 281 survivor I4: orphan burn board. Every semi-orphan part
    # and every none-caller link carries exactly one burn entry with a
    # named owner, next step and review date; extras are rejected so the
    # board can never claim debt that no longer exists (or hide new debt).
    expected = {(p["name"], "semi-orphan-part") for p in reg.get("parts", [])
                if p.get("status") == "semi-orphan"}
    expected |= {(l["id"], "none-link") for l in reg.get("links", [])
                 if str(l.get("caller", "")).startswith("none:")}
    seen_burn = set()
    for entry in reg.get("orphan_burn", []):
        key = (entry.get("subject"), entry.get("kind"))
        if key in seen_burn:
            errors.append(f"orphan_burn {key}: duplicate entry")
        seen_burn.add(key)
        if key not in expected:
            errors.append(f"orphan_burn {key}: no such semi-orphan/none-link debt")
        if entry.get("class") not in CLASSES:
            errors.append(f"orphan_burn {key}: unknown/missing class {entry.get('class')!r}")
        for field in ("owner", "next_step", "proof"):
            if not str(entry.get(field, "")).strip():
                errors.append(f"orphan_burn {key}: missing {field}")
        try:
            review = datetime.date.fromisoformat(str(entry.get("review_date", "")))
            if review < today:
                errors.append(f"orphan_burn {key}: review_date {review} expired "
                              f"(close by proven caller, delete/merge, or council renewal "
                              f"with new concrete step; no silent date rollover)")
        except ValueError:
            errors.append(f"orphan_burn {key}: review_date not ISO date {entry.get('review_date')!r}")
    semi_count = sum(1 for p in reg.get("parts", []) if p.get("status") == "semi-orphan")
    none_count = sum(1 for l in reg.get("links", [])
                     if str(l.get("caller", "")).startswith("none:"))
    if semi_count > 3 or none_count > 1:
        errors.append(f"orphan budget exceeded: semi-orphans {semi_count}/3, "
                      f"none-caller links {none_count}/1 (no net new orphans; "
                      f"close an existing debt in the same change)")
    for key in sorted(expected - seen_burn):
        errors.append(f"orphan_burn {key}: debt without burn entry (owner/next/review required)")
    return errors


def render(reg: dict) -> str:
    parts = {p["name"]: p.get("status", "?") for p in reg.get("parts", [])}
    rows = []
    for link in sorted(reg.get("links", []), key=lambda l: l["id"]):
        test = link.get("test") or {}
        evidence = f"{test.get('file', '')}::{test.get('name', '')}" if test.get("name") else "—"
        rows.append(
            f"| {link['from']} ({parts.get(link['from'], '?')}) "
            f"| {link['to']} ({parts.get(link['to'], '?')}) "
            f"| {link.get('class', '?')} | {link.get('status', '?')} "
            f"| {link.get('caller', '?')} | {evidence} |")
    proven = sum(1 for l in reg["links"] if l.get("status") == "proven")
    semi = [p["name"] for p in reg["parts"] if p.get("status") == "semi-orphan"]
    planned = [p["name"] for p in reg["parts"] if p.get("status") == "planned"]
    no_caller = sorted(l["id"] for l in reg["links"]
                       if str(l.get("caller", "")).startswith("none:"))
    burn_rows = [
        f"| {e['subject']} | {e['kind']} | {e['class']} | {e['owner']} "
        f"| {e['next_step']} | {e.get('proof', '')} | {e['review_date']} |"
        for e in sorted(reg.get("orphan_burn", []),
                        key=lambda e: (e.get("class", ""), e.get("subject", "")))]
    wired = sorted(l["id"] for l in reg["links"] if l.get("status") == "proven"
                   and not str(l.get("caller", "")).startswith("none:"))
    return "\n".join([
        "# Required-link matrix (generated — do not hand-edit)",
        "",
        "Generated by `scripts/gen-required-links.py` from `integration/registry.json`",
        "(council 279 survivor F6). Regenerate after any registry link change;",
        "`--check` in CI fails on a stale matrix.",
        "",
        f"Metric: links declared {len(reg['links'])} / proven {proven} / "
        f"semi-orphans {len(semi)} {semi}; planned outside metric {planned}.",
        f"Links with zero production caller (contract/test proof only): {no_caller}.",
        f"Proven split (council 280): proven-in-test {proven}; of those wired "
        f"production/CI {len(wired)} {wired}; the rest are not production-integrated.",
        "",
        "| producer | consumer | class | status | caller | evidence |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        "## Orphan burn board (council 281 survivor I4)",
        "",
        "Semi-orphan parts and none-caller links, sorted by class; each row",
        "names an owner, the next step and a review date. A debt without a",
        "row, or a row without a debt, fails validation above.",
        "",
        "| subject | kind | class | owner | next step | acceptance proof | review |",
        "|---|---|---|---|---|---|---|",
        *burn_rows,
        "",
    ])


def selftest() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    assert not validate(reg), validate(reg)
    base = render(reg)
    # mutant 1: registry changes, matrix not regenerated -> stale detected
    mut = json.loads(json.dumps(reg))
    mut["links"][0]["status"] = "unproven" if mut["links"][0]["status"] == "proven" else "proven"
    assert render(mut) != base, "stale-matrix mutant not detected"
    # mutant 2: missing caller rejected
    mut = json.loads(json.dumps(reg)); del mut["links"][0]["caller"]
    assert validate(mut), "missing-caller mutant not rejected"
    # mutant 3: unknown class rejected
    mut = json.loads(json.dumps(reg)); mut["links"][0]["class"] = "vibes"
    assert validate(mut), "unknown-class mutant not rejected"
    # mutant 4: unproven link claiming a production caller rejected
    mut = json.loads(json.dumps(reg))
    for link in mut["links"]:
        if link["status"] == "unproven":
            link["caller"] = "production: nowhere"
    assert validate(mut), "unproven-with-caller mutant not rejected"
    # mutant 5: fictional production caller rejected
    mut = json.loads(json.dumps(reg))
    for link in mut["links"]:
        if str(link.get("caller", "")).startswith("production:"):
            link["caller"] = "production: apps/bimo-agent/src/main.rs::NoSuchSymbolXYZ"
    assert validate(mut), "fictional-caller mutant not rejected"
    # mutant 6: missing evidence rejected
    mut = json.loads(json.dumps(reg)); mut["links"][0]["test"]["name"] = "no_such_test_xyz"
    assert validate(mut), "missing-evidence mutant not rejected"
    # mutant 7: duplicate link id rejected
    mut = json.loads(json.dumps(reg)); mut["links"].append(dict(mut["links"][0]))
    assert validate(mut), "duplicate-id mutant not rejected"
    # mutant 8: burn entry removed -> debt without owner/next/review
    mut = json.loads(json.dumps(reg)); mut["orphan_burn"] = mut["orphan_burn"][1:]
    assert validate(mut), "missing-burn-entry mutant not rejected"
    # mutant 9: burn entry for a debt that does not exist
    mut = json.loads(json.dumps(reg))
    mut["orphan_burn"].append({"subject": "guardian", "kind": "semi-orphan-part",
        "class": "intake", "owner": "x", "next_step": "y", "review_date": "2026-12-23"})
    assert validate(mut), "phantom-burn-entry mutant not rejected"
    # mutant 10: burn entry without owner / bad review date
    mut = json.loads(json.dumps(reg)); mut["orphan_burn"][0]["owner"] = ""
    assert validate(mut), "ownerless-burn mutant not rejected"
    mut = json.loads(json.dumps(reg)); mut["orphan_burn"][0]["review_date"] = "soon"
    assert validate(mut), "bad-review-date mutant not rejected"
    # mutant 11: duplicate burn entry
    mut = json.loads(json.dumps(reg)); mut["orphan_burn"].append(dict(mut["orphan_burn"][0]))
    assert validate(mut), "duplicate-burn mutant not rejected"
    # mutant 12: expired review date (council 304 hard expiry)
    mut = json.loads(json.dumps(reg)); mut["orphan_burn"][0]["review_date"] = "2020-01-01"
    assert validate(mut), "expired-review mutant not rejected"
    # mutant 13: burn entry without acceptance proof
    mut = json.loads(json.dumps(reg)); del mut["orphan_burn"][0]["proof"]
    assert validate(mut), "proofless-burn mutant not rejected"
    # mutant 14: net new orphans over budget (count-independent:
    # supervisor-contract folded 2026-12-30 left 2 semi-orphans)
    mut = json.loads(json.dumps(reg))
    for i in range(4):
        mut["parts"].append({"name": f"new-orphan-{i}", "status": "semi-orphan",
                             "produces": ["x"], "consumes": ["y"], "exposes": ["z"]})
        mut["orphan_burn"].append({"subject": f"new-orphan-{i}", "kind": "semi-orphan-part",
            "class": "intake", "owner": "x", "next_step": "y", "proof": "z",
            "review_date": "2999-01-01"})
    assert validate(mut), "over-budget-orphan mutant not rejected"
    print("required-links selftest: OK (14 mutants rejected)")
    return 0


def main() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    errors = validate(reg)
    if errors:
        for e in errors:
            print(f"REQUIRED-LINKS FAIL: {e}")
        return 1
    if "--selftest" in sys.argv:
        return selftest()
    text = render(reg)
    if "--check" in sys.argv:
        if not OUT.is_file() or OUT.read_text(encoding="utf-8") != text:
            print("REQUIRED-LINKS FAIL: integration/required-links.md stale; "
                  "run scripts/gen-required-links.py")
            return 1
        print("required-links matrix: OK (fresh)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
