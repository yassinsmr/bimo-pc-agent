#!/usr/bin/env python3
"""Frozen cell definition cards check (council 224 next-now, cycle 403).

Cards must match the frozen manifest exactly (ids, order) and each card must
carry threat -> entry -> boundary -> verdict_rule plus reason codes and raw
evidence fields. The cards hash is pinned here, outside cells.json, so
swapping cards+manifest together still fails. Test tool only, stdlib only.
"""
import copy, hashlib, json, os, sys

PINNED_CARDS_SHA256 = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
PINNED_MANIFEST_SHA256 = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
REQUIRED = ("threat", "entry", "boundary", "verdict_rule")

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def cards_sha256(cards):
    return hashlib.sha256(canonical(cards)).hexdigest()

def check(manifest, cards):
    if not isinstance(manifest, dict) or not isinstance(cards, dict):
        return ["manifest/cards is not an object (fail-closed)"]
    if not isinstance(manifest.get("cells"), list) or not all(
            isinstance(c, dict) and isinstance(c.get("cell_id"), str)
            for c in manifest["cells"]):
        return ["manifest cells malformed (fail-closed)"]
    if not isinstance(cards.get("cells"), list) or not all(
            isinstance(c, dict) and isinstance(c.get("cell_id"), str)
            for c in cards["cells"]):
        return ["cards cells is not a list of objects (fail-closed)"]
    errors = []
    if hashlib.sha256(canonical(manifest)).hexdigest() != PINNED_MANIFEST_SHA256:
        errors.append("manifest does not match pinned hash (goalposts moved)")
    if cards.get("cards_version") != 1:
        errors.append("cards_version!=1")
    if cards_sha256(cards) != PINNED_CARDS_SHA256:
        errors.append("cards do not match pinned hash (goalposts moved)")
    manifest_ids = [c["cell_id"] for c in manifest["cells"]]
    card_ids = [c.get("cell_id") for c in cards.get("cells", [])]
    if card_ids != manifest_ids:
        errors.append(f"card ids {card_ids} != manifest ids {manifest_ids}")
    for card in cards.get("cells", []):
        cid = card.get("cell_id")
        for field in REQUIRED:
            if not str(card.get(field, "")).strip():
                errors.append(f"{cid} card missing {field}")
        if not card.get("reason_codes"):
            errors.append(f"{cid} card missing reason_codes")
        if not card.get("evidence"):
            errors.append(f"{cid} card missing evidence fields")
    return errors

def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    manifest = json.load(open(os.path.join(here, "manifest.json"), encoding="utf-8"))
    cards = json.load(open(os.path.join(here, "cells.json"), encoding="utf-8"))
    if "--self-test" in argv:
        cases = [("cards-green", cards, True)]
        m = copy.deepcopy(cards); m["cells"] = m["cells"][:-1]
        cases.append(("missing-card", m, False))
        m = copy.deepcopy(cards); m["cells"][0]["boundary"] = ""
        cases.append(("empty-boundary", m, False))
        m = copy.deepcopy(cards); m["cells"][0]["threat"] = "rewritten goalpost"
        cases.append(("goalpost-rewrite", m, False))
        m = copy.deepcopy(cards); m["cells"][0], m["cells"][1] = m["cells"][1], m["cells"][0]
        cases.append(("reordered-cards", m, False))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(manifest, doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        print(f"cards selftest {'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    errors = check(manifest, cards)
    for e in errors:
        print("FAIL", e)
    print("PASS cards" if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
