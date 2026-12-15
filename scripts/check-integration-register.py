#!/usr/bin/env python3
"""Integration register gate (Supreme Council 236 law, Council 237 fix 1).

Fails when: a built/semi-orphan part lacks produces/consumes/exposes or
has no link line; a link names an unknown part; a 'proven' link points
at a missing test file or a test name absent from that file.
Planned (paper) parts are listed outside the headline metric.
Metric, two lines: built-part links declared/proven/semi-orphans;
planned parts named separately. Percentages measure proven links.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"


def check(reg_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    parts = {p["name"]: p for p in reg.get("parts", [])}
    links = reg.get("links", [])
    linked = set()
    seen_ids, seen_evidence = set(), {}
    for part in reg.get("parts", []):
        if part.get("status") not in ("built", "semi-orphan", "planned"):
            errors.append(f"part {part.get('name')}: unknown status {part.get('status')!r}")
    for link in links:
        if link.get("id") in seen_ids:
            errors.append(f"link {link.get('id')}: duplicate link id")
        seen_ids.add(link.get("id"))
        if link.get("status") not in ("proven", "unproven"):
            errors.append(f"link {link.get('id')}: unknown status {link.get('status')!r}")
        for side in ("from", "to"):
            if link.get(side) not in parts:
                errors.append(f"link {link.get('id')}: unknown part {link.get(side)}")
            linked.add(link.get(side))
        if link.get("status") == "proven":
            for side in ("from", "to"):
                if parts.get(link.get(side), {}).get("status") == "planned":
                    errors.append(f"link {link['id']}: proven but {side} endpoint {link.get(side)} is planned (council 278)")
            test = link.get("test") or {}
            name, rel = test.get("name", ""), test.get("file", "")
            if not name:
                errors.append(f"link {link['id']}: proven but empty evidence name")
            if name in seen_evidence:
                errors.append(f"link {link['id']}: evidence {name} already claimed by {seen_evidence[name]} (borrowed/swapped)")
            seen_evidence[name] = link.get("id")
            if rel in ("integration/registry.json", ""):
                errors.append(f"link {link['id']}: evidence may not cite the registry itself")
            f = ROOT / rel
            if not f.is_file():
                errors.append(f"link {link['id']}: proven but test file missing {rel}")
            elif name:
                text = f.read_text(encoding="utf-8", errors="ignore")
                if not re.search(r"(?:fn|def)\s+" + re.escape(name) + r"\s*\(", text):
                    errors.append(f"link {link['id']}: proven but no test definition {name} in {rel}")
                if not re.search(r"proves: " + re.escape(link["id"]) +
                                 r"[^\n]*\n\s*(?:fn|def)\s+" + re.escape(name) + r"\s*\(", text):
                    errors.append(f"link {link['id']}: evidence {name} not annotation-bound to this link")
    floor_path = ROOT / "integration" / "proven-floor.json"
    if floor_path.is_file():
        floor = json.loads(floor_path.read_text(encoding="utf-8")).get("proven_floor", [])
        live = {l["id"] for l in links if l.get("status") == "proven"}
        for fid in floor:
            if fid not in live:
                errors.append(f"proven floor: {fid} deleted or demoted (edit floor visibly to allow)")
    for name, part in parts.items():
        if part.get("status") == "planned":
            continue
        for field in ("produces", "consumes", "exposes"):
            if not part.get(field):
                errors.append(f"part {name}: empty {field}")
        if name not in linked:
            errors.append(f"part {name}: adopted/built with no link line (orphan)")
    return errors


def main() -> int:
    reg_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else REG
    errors = check(reg_path)
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    declared = len(reg.get("links", []))
    proven = sum(1 for l in reg["links"] if l.get("status") == "proven")
    semi = [p["name"] for p in reg["parts"] if p.get("status") == "semi-orphan"]
    planned = [p["name"] for p in reg["parts"] if p.get("status") == "planned"]
    print(f"integration metric: links declared {declared} / proven {proven} / semi-orphans {len(semi)} {semi}")
    if len(semi) > 3:
        errors.append(f"semi-orphan budget exceeded: {len(semi)} > 3")
    print(f"planned (outside metric, never counted linked): {planned}")
    if errors:
        for e in errors:
            print(f"INTEGRATION GATE FAIL: {e}")
        return 1
    print("integration register: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
