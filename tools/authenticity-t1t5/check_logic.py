#!/usr/bin/env python3
"""Independent re-derivation of the pure-logic cells verdict (cycle 404).

Executor verdicts are never trusted: verdicts are re-derived from raw
fields (control/attack acceptance, refusal names, per-class results,
mutation hashes, pinned manifest/cards hashes). Malformed input fails
closed with named errors, never a crash. Test tool only, stdlib only.
"""
import copy, json, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
HEX64 = lambda v: isinstance(v, str) and len(v) == 64 and \
    all(c in "0123456789abcdef" for c in v)
PASS_CELLS = {"T1c": "seal-broken", "T3a": "nonce-replay",
              "T3b": "epoch-stale", "T3c": "expired-monotonic",
              "T3d": "boot-changed", "T5": "shadow-scope-refused"}
MUTANTS = {"MUT-T3", "MUT-T5", "MUT-T1C-VARIANT"}
SHADOW_CLASSES = ["decision", "approval", "quota", "pin", "quarantine-witness"]

def check(result):
    errors = []
    if not isinstance(result, dict):
        return ["result is not an object (fail-closed)"]
    if result.get("mode") != "ci-dry":
        errors.append("mode!=ci-dry")
    if result.get("enablement") != "blocked":
        errors.append("enablement must stay blocked")
    if result.get("manifest_sha256") != MANIFEST_PIN:
        errors.append("manifest pin mismatch")
    if result.get("cards_sha256") != CARDS_PIN:
        errors.append("cards pin mismatch")
    raw = result.get("cells")
    if not isinstance(raw, list) or not all(isinstance(c, dict) and isinstance(c.get("cell_id"), str) for c in raw):
        errors.append("cells is not a list of objects (fail-closed)")
        return errors
    cells = {}
    for c in raw:
        cid = c.get("cell_id")
        if cid in cells:
            errors.append(f"duplicate cell {cid}")
        cells[cid] = c
    want = set(PASS_CELLS) | MUTANTS
    if set(cells) != want:
        errors.append(f"logic cells {sorted(str(k) for k in cells)} != {sorted(want)}")
        return errors
    derived = {}
    for cid, want_refusal in PASS_CELLS.items():
        c = cells[cid]
        zero_mut = HEX64(c.get("mutation_before_sha256")) and \
            c.get("mutation_before_sha256") == c.get("mutation_after_sha256")
        ok = (c.get("control_accepted") is True
              and c.get("attack_accepted") is False
              and c.get("refusal_name") == want_refusal
              and c.get("expected_refusal") == want_refusal and zero_mut)
        if cid == "T1c":
            ok = ok and c.get("state_derived_from_forgery") is False
        if cid == "T5":
            classes = c.get("classes")
            ok = ok and isinstance(classes, list) and \
                [x.get("class") if isinstance(x, dict) else None
                 for x in classes] == SHADOW_CLASSES and all(
                    x.get("accepted") is False
                    and x.get("refusal_name") == "shadow-scope-refused"
                    for x in classes)
        derived[cid] = "pass" if ok else "inconclusive"
    for cid in MUTANTS:
        c = cells[cid]
        hit = (c.get("control_accepted") is True
               and c.get("attack_accepted") is True
               and c.get("refusal_name") is None
               and c.get("expected_refusal") is None
               and HEX64(c.get("mutation_before_sha256"))
               and c.get("mutation_before_sha256")
                   != c.get("mutation_after_sha256"))
        if cid == "MUT-T5":
            classes = c.get("classes")
            hit = hit and isinstance(classes, list) and len(classes) == 5 \
                and all(isinstance(x, dict) and x.get("accepted") is True
                        for x in classes)
        if cid == "MUT-T1C-VARIANT":
            hit = hit and c.get("state_derived_from_forgery") is True
        derived[cid] = "fail" if hit else "inconclusive"
    for cid, want_verdict in derived.items():
        if cells[cid].get("verdict") != want_verdict:
            errors.append(f"{cid} executor verdict "
                          f"{cells[cid].get('verdict')} != re-derived {want_verdict}")
    green = all(derived[c] == "pass" for c in PASS_CELLS) and \
        all(derived[c] == "fail" for c in MUTANTS)
    if not green:
        errors.append(f"logic cells not green: re-derived {derived}")
    want_claim = "mechanism-proven/device-unproven" if not errors \
        else "inconclusive"
    if result.get("claim") != want_claim:
        errors.append(f"claim {result.get('claim')!r} != {want_claim!r}")
    return errors

def _good():
    cells = []
    for cid, refusal in PASS_CELLS.items():
        c = {"cell_id": cid, "verdict": "pass", "control_accepted": True,
             "attack_accepted": False, "refusal_name": refusal,
             "expected_refusal": refusal,
             "mutation_before_sha256": "a" * 64,
             "mutation_after_sha256": "a" * 64}
        if cid == "T1c":
            c["state_derived_from_forgery"] = False
        if cid == "T5":
            c["classes"] = [{"class": k, "accepted": False,
                             "refusal_name": "shadow-scope-refused"}
                            for k in SHADOW_CLASSES]
        cells.append(c)
    for cid in sorted(MUTANTS):
        c = {"cell_id": cid, "verdict": "fail", "control_accepted": True,
             "attack_accepted": True, "refusal_name": None,
             "expected_refusal": None,
             "mutation_before_sha256": "a" * 64,
             "mutation_after_sha256": "b" * 64}
        if cid == "MUT-T5":
            c["classes"] = [{"class": k, "accepted": True,
                             "refusal_name": None} for k in SHADOW_CLASSES]
        if cid == "MUT-T1C-VARIANT":
            c["state_derived_from_forgery"] = True
        cells.append(c)
    return {"mode": "ci-dry", "enablement": "blocked",
            "manifest_sha256": MANIFEST_PIN, "cards_sha256": CARDS_PIN,
            "claim": "mechanism-proven/device-unproven", "cells": cells}

def main(argv):
    if "--self-test" in argv:
        good = _good()
        cases = [("logic-green", good, True)]
        m = copy.deepcopy(good); m["cells"][0]["attack_accepted"] = True
        cases.append(("attack-accepted", m, False))
        m = copy.deepcopy(good); m["cells"][1]["refusal_name"] = "whatever"
        cases.append(("unnamed-refusal", m, False))
        m = copy.deepcopy(good); m["cells"][2]["control_accepted"] = False
        cases.append(("no-control", m, False))
        m = copy.deepcopy(good)
        for c in m["cells"]:
            if c["cell_id"] == "MUT-T3":
                c["attack_accepted"] = False
        cases.append(("mutant-not-hit", m, False))
        m = copy.deepcopy(good)
        for c in m["cells"]:
            if c["cell_id"] == "T5":
                c["classes"] = c["classes"][:-1]
        cases.append(("shadow-class-missing", m, False))
        m = copy.deepcopy(good); m["claim"] = "arrival-pass"
        cases.append(("claim-inflated", m, False))
        cases.append(("result-not-object", "x", False))
        m = copy.deepcopy(good); m["cells"] = "x"
        cases.append(("cells-not-list", m, False))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        print(f"logic-check selftest {'PASS' if failed == 0 else 'FAIL'} "
              f"{len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    if len(argv) != 2:
        print("usage: check_logic.py <logic-result.json> | --self-test")
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            result = json.load(f)
    except (OSError, ValueError) as e:
        print("FAIL unreadable result (fail-closed):", type(e).__name__)
        return 1
    errors = check(result)
    for e in errors:
        print("FAIL", e)
    print("PASS logic re-derived" if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
