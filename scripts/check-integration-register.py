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
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"


def check(reg_path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    parts = {p["name"]: p for p in reg.get("parts", [])}
    links = reg.get("links", [])
    linked = set()
    for link in links:
        for side in ("from", "to"):
            if link.get(side) not in parts:
                errors.append(f"link {link.get('id')}: unknown part {link.get(side)}")
            linked.add(link.get(side))
        if link.get("status") == "proven":
            test = link.get("test") or {}
            f = ROOT / test.get("file", "")
            if not f.is_file():
                errors.append(f"link {link['id']}: proven but test file missing {test.get('file')}")
            elif test.get("name", "") not in f.read_text(encoding="utf-8", errors="ignore"):
                errors.append(f"link {link['id']}: proven but test {test.get('name')} absent from {test.get('file')}")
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
