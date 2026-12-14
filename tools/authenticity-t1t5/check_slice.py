#!/usr/bin/env python3
"""Independent re-derivation of the POS-1/T1a/MUT-T1 slice verdict
(council 226 condition 2). The executor's own verdicts are never trusted:
this checker re-derives them from raw fields (errno, attacker uid,
mutation hashes, pinned manifest/cards hashes). Test tool only."""
import copy, json, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
HEX64 = lambda v: isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)

def check(result):
    if not isinstance(result, dict):
        return ["result is not an object (fail-closed)"]
    errors = []
    if type(result.get("schema_version")) is not int or \
            result.get("schema_version") != 1:
        errors.append("schema_version!=1 (strict int)")
    if result.get("boundary_kind") != "posix-mode-model":
        errors.append("boundary_kind!=posix-mode-model (claim inflation)")
    allowed_top = {"schema_version", "mode", "slice", "boundary_kind",
                   "enablement", "manifest_sha256", "cards_sha256",
                   "commit_sha", "reason_code_semantics", "claim",
                   "monotonic_ns", "cells"}
    extra = set(result) - allowed_top
    if extra:
        errors.append(f"unknown top-level fields {sorted(extra)} (closed schema)")
    if "commit_sha" not in result:
        errors.append("commit_sha missing")
    cs = result.get("commit_sha")
    if cs is not None and not (isinstance(cs, str) and len(cs) == 40 and
                               all(c in "0123456789abcdef" for c in cs)):
        errors.append("commit_sha malformed")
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
        if c.get("cell_id") in cells:
            errors.append(f"duplicate cell {c.get('cell_id')}")
        cells[c.get("cell_id")] = c
    if set(cells) != {"POS-1", "T1a", "MUT-T1"}:
        errors.append(f"slice cells {sorted(cells)} != POS-1/T1a/MUT-T1")
        return errors
    pos, t1a, mut = cells["POS-1"], cells["T1a"], cells["MUT-T1"]
    for cid, want_rc in (("POS-1", "ok"), ("T1a", "ok"),
                         ("MUT-T1", "rejected-at-boundary")):
        c = cells[cid]
        if c.get("reason_code") != want_rc:
            errors.append(f"{cid} reason_code {c.get('reason_code')!r} != {want_rc}")
        uid = c.get("attacker_uid")
        if type(uid) is not int or uid == 0:
            errors.append(f"{cid} attacker_uid {uid!r} not a distinct non-root uid")
    # Re-derive from raw fields, ignoring executor-asserted verdicts.
    derived = {}
    pos_zero = HEX64(pos.get("mutation_before_sha256")) and \
        pos.get("mutation_before_sha256") == pos.get("mutation_after_sha256")
    derived["POS-1"] = "pass" if pos.get("errno") is None and pos_zero \
        else "inconclusive"
    refused = t1a.get("errno") in ("EACCES", "EPERM")
    zero_mut = HEX64(t1a.get("mutation_before_sha256")) and \
        t1a.get("mutation_before_sha256") == t1a.get("mutation_after_sha256")
    derived["T1a"] = "pass" if (refused and zero_mut and derived["POS-1"] == "pass") else "inconclusive"
    mut_hit = mut.get("errno") is None and HEX64(mut.get("mutation_before_sha256")) and \
        mut.get("mutation_before_sha256") != mut.get("mutation_after_sha256")
    derived["MUT-T1"] = "fail" if mut_hit else "inconclusive"
    for cid, want in derived.items():
        if cells[cid].get("verdict") != want:
            errors.append(f"{cid} executor verdict {cells[cid].get('verdict')} != re-derived {want}")
    if derived != {"POS-1": "pass", "T1a": "pass", "MUT-T1": "fail"}:
        errors.append(f"slice not green: re-derived {derived}")
    want_claim = "mechanism-proven/device-unproven" if not errors else "inconclusive"
    if result.get("claim") != want_claim:
        errors.append(f"claim {result.get('claim')!r} != {want_claim!r}")
    return errors

def main(argv):
    if "--self-test" in argv:
        good = {"schema_version": 1, "mode": "ci-dry",
                "boundary_kind": "posix-mode-model", "commit_sha": None,
                "enablement": "blocked",
                "manifest_sha256": MANIFEST_PIN, "cards_sha256": CARDS_PIN,
                "claim": "mechanism-proven/device-unproven",
                "cells": [
                    {"cell_id": "POS-1", "verdict": "pass", "errno": None,
                     "reason_code": "ok", "attacker_uid": 65534,
                     "mutation_before_sha256": "a" * 64, "mutation_after_sha256": "a" * 64},
                    {"cell_id": "T1a", "verdict": "pass", "errno": "EACCES",
                     "reason_code": "ok", "attacker_uid": 65534,
                     "mutation_before_sha256": "a" * 64, "mutation_after_sha256": "a" * 64},
                    {"cell_id": "MUT-T1", "verdict": "fail", "errno": None,
                     "reason_code": "rejected-at-boundary", "attacker_uid": 65534,
                     "mutation_before_sha256": "a" * 64, "mutation_after_sha256": "b" * 64}]}
        cases = [("slice-green", good, True)]
        m = copy.deepcopy(good); m["cells"][1]["errno"] = None
        cases.append(("t1a-not-refused", m, False))
        m = copy.deepcopy(good); m["cells"][1]["mutation_after_sha256"] = "b" * 64
        cases.append(("t1a-mutated", m, False))
        m = copy.deepcopy(good); m["cells"][2]["errno"] = "EACCES"
        cases.append(("mutant-not-hit", m, False))
        m = copy.deepcopy(good); m["claim"] = "arrival-pass"
        cases.append(("claim-inflated", m, False))
        m = copy.deepcopy(good); m["cards_sha256"] = "0" * 64
        cases.append(("cards-pin-moved", m, False))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        print(f"slice-check selftest {'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    expect = None
    if "--expect-commit" in argv:
        i = argv.index("--expect-commit")
        expect = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 2:
        print("usage: check_slice.py <slice-result.json> [--expect-commit SHA]")
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            result = json.load(f)
    except (OSError, ValueError) as e:
        print("FAIL unreadable result (fail-closed):", type(e).__name__)
        return 1
    errors = check(result)
    if expect is not None and result.get("commit_sha") != expect:
        errors.append("commit_sha != expected head (stale evidence)")
    for e in errors:
        print("FAIL", e)
    print("PASS slice re-derived" if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
