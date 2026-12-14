#!/usr/bin/env python3
"""Skeleton self-test: one consistent green ci-dry result + named mutants must fail."""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_result import check, manifest_sha256

here = os.path.dirname(os.path.abspath(__file__))
manifest = json.load(open(os.path.join(here, "manifest.json"), encoding="utf-8"))

def green():
    cells = []
    for spec in manifest["cells"]:
        cells.append({
            "cell_id": spec["cell_id"], "verdict": spec["expected_verdict"],
            "reason_code": "ok" if spec["expected_verdict"]=="pass" else "rejected-at-boundary", "reached_boundary": True,
            "positive_control": "pass",
            "mutation_before_sha256": "a" * 64,
            "mutation_after_sha256": "a" * 64 if spec["expected_verdict"]=="pass" else "b" * 64,
        })
    return {"schema_version": 1, "commit_sha": "0" * 40, "mode": "ci-dry",
            "manifest_sha256": manifest_sha256(manifest),
            "enablement": "blocked",
            "verdict": "mechanism-proven/device-unproven", "cells": cells}

cases = [("green", green(), True)]
m = green(); m["cells"] = m["cells"][:-1]; cases.append(("missing-cell", m, False))
m = green(); m["cells"][0]["mutation_after_sha256"] = "b" * 64; cases.append(("mutation-delta", m, False))
m = green(); m["verdict"] = "arrival-pass"; cases.append(("ci-dry-arrival-pass", m, False))
m = green(); m["cells"][0]["positive_control"] = "missing"; cases.append(("no-positive-control", m, False))
m = green(); m["cells"][0]["reached_boundary"] = False; cases.append(("boundary-unproven", m, False))
m = green(); m["enablement"] = "enabled"; cases.append(("enablement-open", m, False))
m = green(); m["manifest_sha256"] = "0" * 64; cases.append(("manifest-tamper", m, False))
m = green(); m["cells"].append(dict(m["cells"][0], cell_id="TX")); cases.append(("unmanifested-cell", m, False))
m = green(); m["cells"][0]["mutation_before_sha256"] = None; m["cells"][0]["mutation_after_sha256"] = None; cases.append(("null-hashes", m, False))
m = green()
for c in m["cells"]:
    if c["cell_id"] == "MUT-T1": c["reached_boundary"] = False
cases.append(("mutant-wrong-reason", m, False))
m = green(); m["verdict"] = "green-ish"; cases.append(("verdict-enum", m, False))
m = green()
for c in m["cells"]:
    if c["cell_id"] == "MUT-T2": c["reason_code"] = "crashed"
cases.append(("mutant-crashed", m, False))
m = green()
for c in m["cells"]:
    if c["cell_id"] == "POS-1": c["verdict"] = "fail"
cases.append(("pos1-fail", m, False))

failed = 0
for name, result, want_pass in cases:
    errors = check(manifest, result)
    ok = (not errors) == want_pass
    print(("PASS" if ok else "FAIL"), name, errors if errors else "")
    failed += 0 if ok else 1
print(f"selftest {'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
sys.exit(1 if failed else 0)
