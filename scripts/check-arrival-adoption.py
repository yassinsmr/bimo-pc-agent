#!/usr/bin/env python3
"""Arrival adoption gate: authenticity-probes -> arrival-package link.

No part enters the arrival package without re-derived evidence: a named
test present in a named file in this repo. Adopted parts must be built
and hold at least one proven link in integration/registry.json. Planned
(paper) parts are never adopted; semi-orphans stay excluded with a
reason; every non-planned part is either adopted or excluded, never
silently absent. Authenticity probes produce evidence, outside installer.
"""
import copy
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"
ADOPT = ROOT / "integration" / "arrival-adoption.json"


def evidence_body(text: str, name: str) -> str:
    i = text.find("fn " + name)
    if i < 0:
        return ""
    j = text.find("{", i)
    depth = 0
    for k in range(j, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[j:k + 1]
    return ""


def check(reg: dict, adopt: dict) -> list[str]:
    errors: list[str] = []
    parts = {p["name"]: p for p in reg.get("parts", [])}
    proven_parts = set()
    for link in reg.get("links", []):
        if link.get("status") == "proven":
            proven_parts.add(link.get("from"))
            proven_parts.add(link.get("to"))
    adopted = adopt.get("adopted", [])
    excluded = adopt.get("excluded", [])
    seen: set[str] = set()
    for entry in adopted:
        name = entry.get("part")
        if name in seen:
            errors.append(f"adopted {name}: duplicate")
        seen.add(name)
        part = parts.get(name)
        if part is None:
            errors.append(f"adopted {name}: unknown part")
            continue
        if part.get("status") != "built":
            errors.append(f"adopted {name}: status {part.get('status')} is not built")
        if name not in proven_parts:
            errors.append(f"adopted {name}: no proven link")
        ev = entry.get("evidence") or {}
        f = ROOT / ev.get("file", "")
        if not f.is_file():
            errors.append(f"adopted {name}: evidence file missing {ev.get('file')}")
        else:
            text = f.read_text(encoding="utf-8", errors="ignore")
            body = evidence_body(text, ev.get("name", ""))
            if not body:
                errors.append(f"adopted {name}: evidence {ev.get('name')} absent from {ev.get('file')}")
            elif "assert" not in body:
                errors.append(f"adopted {name}: evidence test hollow (no assert)")
            elif ev.get("body_sha256") != hashlib.sha256(body.encode()).hexdigest():
                errors.append(f"adopted {name}: evidence body hash drift (reviewed update required)")
    for entry in excluded:
        name = entry.get("part")
        if name in seen:
            errors.append(f"excluded {name}: also adopted or duplicate")
        seen.add(name)
        if name not in parts:
            errors.append(f"excluded {name}: unknown part")
        if not entry.get("reason"):
            errors.append(f"excluded {name}: no reason")
        if not entry.get("trigger"):
            errors.append(f"excluded {name}: no adoption trigger")
    if "does NOT count toward arrival" not in adopt.get("proven_not_adopted", ""):
        errors.append("proven_not_adopted label missing (excluded-endpoint link must not read as arrival readiness)")
    adopted_names = {e.get("part") for e in adopted}
    declared = {e.get("part"): set(e.get("depends_declared", [])) for e in adopted}
    for link in reg.get("links", []):
        for a, b in ((link.get("from"), link.get("to")), (link.get("to"), link.get("from"))):
            if a in adopted_names and b not in adopted_names and b not in declared.get(a, set()):
                errors.append(f"adopted {a}: undeclared dependency on non-adopted {b} via {link.get('id')}")
    for name, part in parts.items():
        if part.get("status") == "planned":
            if name in seen:
                errors.append(f"planned {name}: must never be adopted or excluded-listed")
        elif name not in seen:
            errors.append(f"part {name}: neither adopted nor excluded (silent)")
    return errors


# proves: authenticity-probes->arrival-package
def arrival_adoption_mutants_rejected() -> bool:
    """Deliberate-break mutants: each must be rejected by check()."""
    reg = json.loads(REG.read_text(encoding="utf-8"))
    adopt = json.loads(ADOPT.read_text(encoding="utf-8"))
    if check(reg, adopt):
        return False
    mutants = []
    m = copy.deepcopy(adopt)  # adopt a planned paper part
    m["adopted"].append({"part": "glass-island",
                         "evidence": {"file": "crates/bimo-hand/src/chain.rs",
                                      "name": "chain_meaning_flip"}})
    mutants.append(m)
    m = copy.deepcopy(adopt)  # adopt a semi-orphan
    m["excluded"] = [e for e in m["excluded"] if e["part"] != "secure-link"]
    m["adopted"].append({"part": "secure-link",
                         "evidence": {"file": "crates/bimo-hand/src/chain.rs",
                                      "name": "chain_meaning_flip"}})
    mutants.append(m)
    m = copy.deepcopy(adopt)  # evidence name absent
    m["adopted"][0]["evidence"]["name"] = "chain_does_not_exist"
    mutants.append(m)
    m = copy.deepcopy(adopt)  # silent part: drop an exclusion
    # (supervisor-contract folded into supervisor 2026-12-30; use a
    # part still on the excluded list)
    m["excluded"] = [e for e in m["excluded"] if e["part"] != "secure-link"]
    mutants.append(m)
    m = copy.deepcopy(adopt)  # exclusion without trigger
    del m["excluded"][0]["trigger"]
    mutants.append(m)
    m = copy.deepcopy(adopt)  # undeclared dependency on excluded part
    for e in m["adopted"]:
        if e["part"] == "hand":
            e["depends_declared"] = []
    mutants.append(m)
    m = copy.deepcopy(adopt)  # evidence body hash drift
    m["adopted"][0]["evidence"]["body_sha256"] = "0" * 64
    mutants.append(m)
    hollow = evidence_body("fn chain_x() { let _ = 1; }", "chain_x")
    if "assert" in hollow:
        return False
    return all(check(reg, m) for m in mutants)


def main() -> int:
    if "--selftest" in sys.argv:
        ok = arrival_adoption_mutants_rejected()
        print("arrival_adoption_mutants_rejected:", ok)
        return 0 if ok else 1
    reg = json.loads(REG.read_text(encoding="utf-8"))
    adopt = json.loads(ADOPT.read_text(encoding="utf-8"))
    errors = check(reg, adopt)
    print(f"arrival adoption: adopted {[e['part'] for e in adopt['adopted']]} "
          f"excluded {[e['part'] for e in adopt['excluded']]}")
    if errors:
        for e in errors:
            print(f"ARRIVAL ADOPTION FAIL: {e}")
        return 1
    print("arrival adoption: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
