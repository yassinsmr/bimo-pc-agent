#!/usr/bin/env python3
"""Breaking mutant per proven link (Council 247 survivor O2).

A proven link claim is only trusted if breaking it is caught. For every
proven link in integration/registry.json, three mutants of the registry
must each be REJECTED by the register gate (check-integration-register):
  - evidence test name replaced by a nonexistent name
  - evidence test file replaced by a missing path
  - link source replaced by an unknown part
Plus: flipping any unproven link to proven without a test must reject.
The unmutated registry must pass. Any accepted mutant fails this gate.
"""
import copy
import importlib.util
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"


def load_gate():
    spec = importlib.util.spec_from_file_location(
        "check_integration_register", ROOT / "scripts" / "check-integration-register.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_mutant(gate, reg: dict) -> list[str]:
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(reg, fh)
        path = pathlib.Path(fh.name)
    try:
        return gate.check(path)
    finally:
        path.unlink(missing_ok=True)


def main() -> int:
    gate = load_gate()
    reg = json.loads(REG.read_text(encoding="utf-8"))
    errors: list[str] = []
    if gate.check(REG):
        errors.append("unmutated registry does not pass the register gate")
    proven = [l for l in reg["links"] if l.get("status") == "proven"]
    if not proven:
        errors.append("no proven links: mutant gate would be vacuous")
    for link in proven:
        mutants = {}
        m = copy.deepcopy(reg)
        for l in m["links"]:
            if l["id"] == link["id"]:
                l["test"] = dict(l["test"], name="mutant_nonexistent_test_xyz")
        mutants["bad-test-name"] = m
        m = copy.deepcopy(reg)
        for l in m["links"]:
            if l["id"] == link["id"]:
                l["test"] = dict(l["test"], file="scripts/mutant-missing-file-xyz.py")
        mutants["missing-test-file"] = m
        m = copy.deepcopy(reg)
        for l in m["links"]:
            if l["id"] == link["id"]:
                l["from"] = "mutant-unknown-part-xyz"
        mutants["unknown-source-part"] = m
        for kind, mutant in mutants.items():
            if check_mutant(gate, mutant):
                print(f"link-mutant {link['id']} {kind} rejected")
            else:
                errors.append(f"mutant accepted: {link['id']} {kind}")
    # Planned-endpoint mutant (Council 278 F21): proven to a planned part rejects.
    m = copy.deepcopy(reg)
    planned = [p["name"] for p in m["parts"] if p.get("status") == "planned"]
    if planned and proven:
        for l in m["links"]:
            if l["id"] == proven[0]["id"]:
                l["to"] = planned[0]
        if check_mutant(gate, m):
            print("link-mutant semantic planned-endpoint rejected")
        else:
            errors.append("mutant accepted: planned-endpoint")
    # Semantic mutants (Council 248): realistic drift, not just gate fields.
    semantic = {}
    if len(proven) >= 2:
        m = copy.deepcopy(reg)
        a, b = proven[0]["id"], proven[1]["id"]
        names = {l["id"]: l["test"]["name"] for l in m["links"] if l.get("test")}
        for l in m["links"]:
            if l["id"] == a: l["test"] = dict(l["test"], name=names[b])
            if l["id"] == b: l["test"] = dict(l["test"], name=names[a])
        semantic["swapped-evidence"] = m
    for kind, fn in [
        ("empty-evidence-name", lambda l: l.update(test=dict(l["test"], name=""))),
        ("self-cited-evidence", lambda l: l.update(test=dict(l["test"], file="integration/registry.json"))),
        ("demoted-proven", lambda l: l.update(status="unproven", test=None)),
        ("status-typo", lambda l: l.update(status="Proven")),
    ]:
        m = copy.deepcopy(reg)
        for l in m["links"]:
            if l["id"] == proven[0]["id"]: fn(l)
        semantic[kind] = m
    m = copy.deepcopy(reg)
    m["links"] = [l for l in m["links"] if l["id"] != proven[0]["id"]]
    semantic["deleted-proven"] = m
    m = copy.deepcopy(reg)
    m["links"].append(copy.deepcopy(m["links"][0]))
    semantic["duplicate-id"] = m
    for kind, mutant in semantic.items():
        if check_mutant(gate, mutant):
            print(f"link-mutant semantic {kind} rejected")
        else:
            errors.append(f"mutant accepted: semantic {kind}")
    for link in reg["links"]:
        if link.get("status") != "proven":
            m = copy.deepcopy(reg)
            for l in m["links"]:
                if l["id"] == link["id"]:
                    l["status"] = "proven"
                    l["test"] = None
            if check_mutant(gate, m):
                print(f"link-mutant {link['id']} unproven-flipped-proven rejected")
            else:
                errors.append(f"mutant accepted: {link['id']} unproven-flipped-proven")
            m2 = copy.deepcopy(reg)
            for l in m2["links"]:
                if l["id"] == link["id"]:
                    l["status"] = "proven"
                    l["test"] = dict(proven[0]["test"])
            if check_mutant(gate, m2):
                print(f"link-mutant {link['id']} borrowed-evidence rejected")
            else:
                errors.append(f"mutant accepted: {link['id']} borrowed-evidence")
    if errors:
        for e in errors:
            print(f"LINK MUTANT GATE FAIL: {e}")
        return 1
    print(f"link mutants: OK ({len(proven)} proven links x 3 mutants + flip mutants, all rejected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
