#!/usr/bin/env python3
"""Tabular harness over the frozen T1-T5 cards (council 227 idea I1,
cycle 404). One row per manifest cell: expected verdict, executor kind
and status, card reason codes and evidence fields. A pending cell can
never be counted as built or passing; the registry must cover the frozen
manifest exactly. Test tool only, stdlib only, read-only.
Execution disabled, shadow frozen.
"""
import copy, hashlib, json, os, sys

# cell_id -> (executor kind, status). Status "built" means an executor in
# this tool runs the cell in ci-dry; "pending" means no executor yet and
# the cell proves nothing. Kind names the honest model, never the device.
REGISTRY = {
    "T1a": ("posix-mode-model", "built"),
    "T1b": ("windows-pipe", "pending"),
    "T1c": ("pure-logic-model", "built"),
    "T1d": ("windows-pipe", "pending"),
    "T1e": ("windows-pipe", "pending"),
    "T2": ("windows-reparse", "pending"),
    "T3a": ("pure-logic-model", "built"),
    "T3b": ("pure-logic-model", "built"),
    "T3c": ("pure-logic-model", "built"),
    "T3d": ("pure-logic-model", "built"),
    "T4": ("fault-injection", "pending"),
    "T5": ("pure-logic-model", "built"),
    "POS-1": ("posix-mode-model", "built"),
    "MUT-T1": ("posix-mode-model", "built"),
    "MUT-T2": ("windows-reparse", "pending"),
    "MUT-T3": ("pure-logic-model", "built"),
    "MUT-T4": ("fault-injection", "pending"),
    "MUT-T5": ("pure-logic-model", "built"),
}
KINDS = {"posix-mode-model", "pure-logic-model", "windows-pipe",
         "windows-reparse", "fault-injection"}
# Built is checkable, not asserted (council 228): each built cell names
# its executor file and a marker that must exist in that file. Flipping
# pending->built without an executor entry fails; an entry for a pending
# cell fails too.
EXECUTORS = {
    "POS-1": ("run_slice.py", '"POS-1"'), "T1a": ("run_slice.py", '"T1a"'),
    "MUT-T1": ("run_slice.py", '"MUT-T1"'),
    "T1c": ("logic_cells.py", "run_t1c"), "T3a": ("logic_cells.py", "run_t3"),
    "T3b": ("logic_cells.py", "run_t3"), "T3c": ("logic_cells.py", "run_t3"),
    "T3d": ("logic_cells.py", "run_t3"), "T5": ("logic_cells.py", "run_t5"),
    "MUT-T3": ("logic_cells.py", "MUT-T3"),
    "MUT-T5": ("logic_cells.py", "MUT-T5"),
}
def executor_ok(cid):
    entry = EXECUTORS.get(cid)
    if entry is None:
        return False
    fname, marker = entry
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), fname)
    try:
        return marker in open(path, encoding="utf-8").read()
    except OSError:
        return False

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
def _sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()
def build_table(manifest, cards, registry):
    errors = []
    if not isinstance(manifest, dict) or not isinstance(cards, dict) \
            or not isinstance(registry, dict):
        return [], ["manifest/cards/registry not an object (fail-closed)"]
    if _sha(manifest) != MANIFEST_PIN:
        return [], ["manifest does not match pinned hash (goalposts moved)"]
    if _sha(cards) != CARDS_PIN:
        return [], ["cards do not match pinned hash (goalposts moved)"]
    manifest_cells = manifest.get("cells")
    card_cells = cards.get("cells")
    if not isinstance(manifest_cells, list) or not isinstance(card_cells, list):
        return [], ["manifest/cards cells not a list (fail-closed)"]
    card_by_id = {}
    for c in card_cells:
        if not isinstance(c, dict) or not isinstance(c.get("cell_id"), str):
            errors.append("card cell malformed (fail-closed)")
            continue
        if c["cell_id"] in card_by_id:
            errors.append(f"duplicate card {c['cell_id']}")
        card_by_id[c["cell_id"]] = c
    rows, seen = [], set()
    for spec in manifest_cells:
        if not isinstance(spec, dict):
            errors.append("manifest cell not an object")
            continue
        cid = spec.get("cell_id")
        if not isinstance(cid, str):
            errors.append("manifest cell_id not a string (fail-closed)")
            continue
        if cid in seen:
            errors.append(f"duplicate manifest cell {cid}")
        seen.add(cid)
        card = card_by_id.get(cid)
        if card is None:
            errors.append(f"{cid} has no frozen card")
            continue
        entry = registry.get(cid)
        if entry is None:
            errors.append(f"{cid} missing from executor registry "
                          "(absence is not clean)")
            continue
        kind, status = entry if isinstance(entry, (list, tuple)) \
            and len(entry) == 2 else (None, None)
        if kind not in KINDS:
            errors.append(f"{cid} executor kind {kind!r} not in closed set")
        if status not in ("built", "pending"):
            errors.append(f"{cid} status {status!r} not built/pending")
        if status == "built" and not executor_ok(cid):
            errors.append(f"{cid} claimed built with no checkable executor")
        if status == "pending" and cid in EXECUTORS:
            errors.append(f"{cid} pending but executor entry exists")
        rows.append({
            "cell_id": cid,
            "expected_verdict": spec.get("expected_verdict"),
            "executor_kind": kind, "status": status,
            "reason_codes": card.get("reason_codes"),
            "evidence_fields": card.get("evidence"),
            # Pending proves nothing; only built rows may ever count.
            "counts_toward_claim": status == "built",
        })
    for cid in registry:
        if cid not in seen:
            errors.append(f"registry cell {cid} not in frozen manifest")
    for cid in card_by_id:
        if cid not in seen:
            errors.append(f"card {cid} not in frozen manifest")
    return rows, errors

def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    manifest = json.load(open(os.path.join(here, "manifest.json"),
                              encoding="utf-8"))
    cards = json.load(open(os.path.join(here, "cells.json"), encoding="utf-8"))
    if "--self-test" in argv:
        cases = [("table-green", REGISTRY, True)]
        r = dict(REGISTRY); del r["T4"]
        cases.append(("registry-missing-cell", r, False))
        r = dict(REGISTRY); r["TX"] = ("pure-logic-model", "built")
        cases.append(("registry-extra-cell", r, False))
        r = dict(REGISTRY); r["T4"] = ("pure-logic-model", "passing")
        cases.append(("pending-counted-passing", r, False))
        r = dict(REGISTRY); r["T4"] = ("device", "built")
        cases.append(("kind-inflated-to-device", r, False))
        r = dict(REGISTRY); r["T4"] = ("pure-logic-model", "built")
        cases.append(("pending-flipped-built-no-executor", r, False))
        failed = 0
        for name, registry, want_pass in cases:
            rows, errors = build_table(manifest, cards, registry)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        rows, _ = build_table(manifest, cards, REGISTRY)
        built = [r["cell_id"] for r in rows if r["status"] == "built"]
        pending = [r["cell_id"] for r in rows if r["status"] == "pending"]
        print(f"harness built={len(built)} {built}")
        print(f"harness pending={len(pending)} {pending} "
              "(pending proves nothing)")
        print(f"harness selftest {'PASS' if failed == 0 else 'FAIL'} "
              f"{len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    rows, errors = build_table(manifest, cards, REGISTRY)
    for row in rows:
        print(f"{row['cell_id']:<8} expect={row['expected_verdict']:<4} "
              f"kind={row['executor_kind']:<18} status={row['status']}")
    for e in errors:
        print("FAIL", e)
    print("PASS harness" if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
