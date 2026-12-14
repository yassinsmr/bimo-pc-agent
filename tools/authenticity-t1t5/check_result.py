#!/usr/bin/env python3
"""Re-derive the T1-T5 bundle verdict from manifest + raw result (council 222-2/3).

Test tool only; never shipped in the installer (222-4). Stdlib only, read-only.
Exit 0 = result is internally consistent and green for its mode; 1 = named failure.
"""
import hashlib, json, sys

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

# Pinned outside the result bundle (council 224): swapping manifest+result
# together must fail. Any manifest change bumps manifest_version and this pin
# in the same reviewed commit.
PINNED_MANIFEST_SHA256 = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
VERDICTS = {"ci-dry": {"mechanism-proven/device-unproven"},
            "legion": {"arrival-pass", "arrival-pass-limited"}}

def manifest_sha256(manifest):
    return hashlib.sha256(canonical(manifest)).hexdigest()

def check(manifest, result):
    errors = []
    if result.get("schema_version") != 1:
        errors.append("schema_version!=1")
    mode = result.get("mode")
    if mode not in ("ci-dry", "legion"):
        errors.append("mode invalid")
    if manifest_sha256(manifest) != PINNED_MANIFEST_SHA256:
        errors.append("manifest does not match pinned hash (goalposts moved)")
    if result.get("manifest_sha256") != PINNED_MANIFEST_SHA256:
        errors.append("result manifest hash != pinned hash")
    if result.get("enablement") != "blocked":
        errors.append("enablement must stay blocked (222-5)")
    if mode in VERDICTS and result.get("verdict") not in VERDICTS[mode]:
        errors.append(f"verdict {result.get('verdict')!r} not in closed enum for {mode}")
    expected = {c["cell_id"]: c for c in manifest["cells"]}
    seen = {}
    for cell in result.get("cells", []):
        cid = cell.get("cell_id")
        if cid in seen:
            errors.append(f"duplicate cell {cid}")
        seen[cid] = cell
    for cid, spec in expected.items():
        cell = seen.get(cid)
        if cell is None:
            errors.append(f"missing cell {cid} (absence is not clean)")
            continue
        if spec["scope"] == "out-of-scope-declared":
            if cell.get("verdict") != "out-of-scope-declared":
                errors.append(f"{cid} out-of-scope must not count as pass/fail")
            continue
        if cell.get("verdict") != spec["expected_verdict"]:
            errors.append(f"{cid} verdict {cell.get('verdict')} != expected {spec['expected_verdict']}")
        # Every in-scope cell, pass or expected-fail mutant, must prove it
        # reached the boundary with a passing positive control; a mutant
        # failing for the wrong reason is not evidence (council 224).
        if cell.get("reached_boundary") is not True:
            errors.append(f"{cid} did not prove it reached the boundary (222-1)")
        if cell.get("positive_control") != "pass":
            errors.append(f"{cid} positive control not pass (222-1)")
        before, after = cell.get("mutation_before_sha256"), cell.get("mutation_after_sha256")
        hex64 = lambda v: isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
        if not (hex64(before) and hex64(after)):
            errors.append(f"{cid} mutation hashes missing/malformed (null==null is not zero-mutation)")
        elif spec["expected_verdict"] == "pass" and before != after:
            errors.append(f"{cid} rejection mutated state (222-3 zero-mutation)")
    for cid in seen:
        if cid not in expected:
            errors.append(f"cell {cid} not in frozen manifest")
    pos = seen.get("POS-1", {})
    if pos.get("verdict") != "pass":
        errors.append("POS-1 positive control cell itself not pass (non-circular)")
    for cid, spec in expected.items():
        cell = seen.get(cid)
        if cell is None:
            continue
        rc = cell.get("reason_code")
        if not isinstance(rc, str) or not rc:
            errors.append(f"{cid} reason_code missing")
        elif spec["expected_verdict"] == "fail" and rc != "rejected-at-boundary":
            errors.append(f"{cid} mutant failed for wrong reason {rc!r}")
    return errors

def main(argv):
    if len(argv) != 3:
        print("usage: check_result.py <manifest.json> <result.json>"); return 2
    with open(argv[1], encoding="utf-8") as f: manifest = json.load(f)
    with open(argv[2], encoding="utf-8") as f: result = json.load(f)
    errors = check(manifest, result)
    for e in errors: print("FAIL", e)
    print("PASS" if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
