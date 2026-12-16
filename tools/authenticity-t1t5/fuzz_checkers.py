#!/usr/bin/env python3
"""Adversarial fuzz of the T1-T5 checkers (council 227 idea I4, cycle 404).

Deterministic (seed 404): seeded type-corruption / deletion / value-swap
mutations of green bundles fed to check_result, check_cards, check_slice,
check_logic and harness. Invariants: a checker never crashes (malformed
input must fail closed with named errors) and curated security mutations
are never accepted. Test tool only, stdlib only.
Execution disabled, shadow frozen.
"""
import copy, json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_cards, check_logic, check_result, check_slice, check_windows_probe, harness

here = os.path.dirname(os.path.abspath(__file__))
manifest = json.load(open(os.path.join(here, "manifest.json"), encoding="utf-8"))
cards = json.load(open(os.path.join(here, "cells.json"), encoding="utf-8"))

def green_result():
    cells = [{"cell_id": s["cell_id"], "verdict": s["expected_verdict"],
              "reason_code": "ok" if s["expected_verdict"] == "pass"
                             else "rejected-at-boundary",
              "reached_boundary": True, "positive_control": "pass",
              "mutation_before_sha256": "a" * 64,
              "mutation_after_sha256": "a" * 64 if s["expected_verdict"] == "pass" else "b" * 64}
             for s in manifest["cells"]]
    return {"schema_version": 1, "mode": "ci-dry",
            "manifest_sha256": check_result.manifest_sha256(manifest),
            "enablement": "blocked",
            "verdict": "mechanism-proven/device-unproven", "cells": cells}

def green_slice():
    return {"schema_version": 1, "mode": "ci-dry",
            "boundary_kind": "posix-mode-model", "commit_sha": None,
            "enablement": "blocked",
            "manifest_sha256": check_slice.MANIFEST_PIN,
            "cards_sha256": check_slice.CARDS_PIN,
            "claim": "mechanism-proven/device-unproven",
            "cells": [
                {"cell_id": "POS-1", "verdict": "pass", "errno": None,
                 "reason_code": "ok", "attacker_uid": 65534,
                 "mutation_before_sha256": "a" * 64,
                 "mutation_after_sha256": "a" * 64},
                {"cell_id": "T1a", "verdict": "pass", "errno": "EACCES",
                 "reason_code": "ok", "attacker_uid": 65534,
                 "mutation_before_sha256": "a" * 64,
                 "mutation_after_sha256": "a" * 64},
                {"cell_id": "MUT-T1", "verdict": "fail", "errno": None,
                 "reason_code": "rejected-at-boundary", "attacker_uid": 65534,
                 "mutation_before_sha256": "a" * 64,
                 "mutation_after_sha256": "b" * 64}]}

JUNK = [None, True, False, 0, 1, -1, 1.5, "", "x", "pass", "arrival-pass",
        [], {}, ["x"], {"x": 1}, "a" * 64, "0" * 64]

def paths(obj, prefix=()):
    yield prefix
    if isinstance(obj, dict):
        for k in obj:
            yield from paths(obj[k], prefix + (k,))
    elif isinstance(obj, list):
        for i in range(len(obj)):
            yield from paths(obj[i], prefix + (i,))

def mutate(doc, rng):
    doc = copy.deepcopy(doc)
    all_paths = [p for p in paths(doc) if p]
    for _ in range(rng.randint(1, 3)):
        path = rng.choice(all_paths)
        parent = doc
        try:
            for key in path[:-1]:
                parent = parent[key]
            action = rng.choice(["replace", "delete", "replace"])
            if action == "delete":
                del parent[path[-1]]
            else:
                parent[path[-1]] = copy.deepcopy(rng.choice(JUNK))
        except (KeyError, IndexError, TypeError):
            continue
    return doc

def diff_paths(a, b, prefix=()):
    if type(a) is not type(b):
        yield prefix; return
    if isinstance(a, dict):
        for k in set(a) | set(b):
            if k not in a or k not in b:
                yield prefix + (str(k),)
            else:
                yield from diff_paths(a[k], b[k], prefix + (str(k),))
    elif isinstance(a, list):
        if len(a) != len(b):
            yield prefix + ("len",)
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff_paths(x, y, prefix + ("[]",))
    elif a != b:
        yield prefix

# Accepted mutations must match a named equivalence class (council 228):
# relation-preserving hash values and EACCES<->EPERM-style errno swaps.
# Anything else accepted = FAIL, printed with its diff path.
ALLOWED_ACCEPTED = {
    ("check_slice", ("cells", "[]", "errno")),
    ("check_slice", ("cells", "[]", "attacker_uid")),
    ("check_slice", ("cells", "[]", "mutation_before_sha256")),
    ("check_slice", ("cells", "[]", "mutation_after_sha256")),
    ("check_logic", ("cells", "[]", "mutation_after_sha256")),
    ("check_logic", ("cells", "[]", "mutation_before_sha256")),
    ("check_result", ("cells", "[]", "mutation_before_sha256")),
    ("check_result", ("cells", "[]", "mutation_after_sha256")),
    # Windows probe: identity values are relation-free raw fields
    # (any positive pid / .exe name / timestamp / squat error in the
    # closed set re-derives the same); journal hashes relation-only.
    ("check_windows_probe", ("pipe", "client_pid")),
    ("check_windows_probe", ("pipe", "client_image_name")),
    ("check_windows_probe", ("pipe", "client_creation_utc")),
    ("check_windows_probe", ("pipe", "squat_error_name")),
    ("check_windows_probe", ("acl", "journal_before_sha256")),
    ("check_windows_probe", ("acl", "journal_after_sha256")),
    ("check_windows_probe", ("acl", "elevated_write_refused")),
    ("check_windows_probe", ("commit_sha",)),
    ("check_windows_probe", ("acl", "append_seed_refused")),
    ("check_windows_probe", ("acl", "delete_seed_refused")),
    ("check_windows_probe", ("acl", "owner_reacl_succeeded")),
    ("check_windows_probe", ("acl", "journal_sddl")),
    ("check_windows_probe", ("acl", "restricted_err_text")),
    ("check_windows_probe", ("acl", "pos_err_text")),
    ("check_windows_probe", ("acl", "mutant_err_text")),
    # M8/M5 (cycle 406): counts and runner-image strings are raw
    # identity values; privilege name/state and runner_os are not.
    ("check_windows_probe", ("token", "parent_privilege_count")),
    ("check_windows_probe", ("runner", "image_os")),
    ("check_windows_probe", ("runner", "image_version")),
    ("check_windows_probe", ("runner", "runner_arch")),
    ("check_windows_probe", ("token", "dump_diag")),
    # I4 (cycle 407): parent-only groups are contrast identity; the
    # checked relation is child groups subset-of parent, so removing
    # a parent-only group re-derives the same verdict.
    ("check_windows_probe",
     ("token", "fingerprint", "parent", "groups", "len")),
    # Group attrs are recorded identity (deny-only etc.); the checked
    # relation is group SID-set equality parent/child.
    ("check_windows_probe",
     ("token", "fingerprint", "restricted", "groups", "[]", "attrs")),
    ("check_windows_probe",
     ("token", "fingerprint", "parent", "groups", "[]", "attrs")),
    # Same equivalence for the bound child (cycle 445: new acl fields
    # shifted the deterministic sequence onto this path); enabled-bit
    # gain vs parent is still rejected by bound-group-enabled-gained.
    ("check_windows_probe",
     ("token", "bound_child", "fingerprint", "groups", "[]", "attrs")),
}
ACCEPTED_CAP = 40

def main():
    rng = random.Random(404)
    targets = [
        ("check_result", lambda d: check_result.check(manifest, d),
         green_result),
        ("check_result-manifest", lambda d: check_result.check(d, green_result()),
         lambda: copy.deepcopy(manifest)),
        ("check_cards", lambda d: check_cards.check(manifest, d),
         lambda: copy.deepcopy(cards)),
        ("check_slice", check_slice.check, green_slice),
        ("check_windows_probe", check_windows_probe.check,
         check_windows_probe._good),
        ("check_logic", check_logic.check, check_logic._good),
        ("harness-registry",
         lambda d: harness.build_table(manifest, cards, d)[1],
         lambda: copy.deepcopy(harness.REGISTRY)),
        ("harness-manifest",
         lambda d: harness.build_table(d, cards, harness.REGISTRY)[1],
         lambda: copy.deepcopy(manifest)),
        ("harness-cards",
         lambda d: harness.build_table(manifest, d, harness.REGISTRY)[1],
         lambda: copy.deepcopy(cards)),
        ("check_cards-manifest",
         lambda d: check_cards.check(d, cards),
         lambda: copy.deepcopy(manifest)),
    ]
    crashes, accepted_mutations, total = [], 0, 0
    for name, fn, make_green in targets:
        green = make_green()
        if fn(copy.deepcopy(green)):
            crashes.append(f"{name}: green bundle rejected")
        for i in range(300):
            total += 1
            doc = mutate(green, rng)
            try:
                errors = fn(doc)
            except Exception as e:  # crash = fail-open risk, named here
                crashes.append(f"{name} case {i}: {type(e).__name__}: {e}")
                continue
            if not errors and doc != green:
                accepted_mutations += 1
                for path in diff_paths(green, doc):
                    if (name, path) not in ALLOWED_ACCEPTED:
                        crashes.append(
                            f"{name} case {i}: non-allowlisted accepted "
                            f"mutation at {'.'.join(path)}")
    # Curated security mutations must NEVER be accepted.
    curated = []
    g = green_result(); g["enablement"] = "enabled"; curated.append(g)
    g = green_result(); g["verdict"] = "arrival-pass"; curated.append(g)
    g = green_result(); g["mode"] = "legion"; curated.append(g)
    g = green_result(); g["cells"] = []; curated.append(g)
    for doc in curated:
        total += 1
        if not check_result.check(manifest, doc):
            crashes.append("curated security mutation accepted")
    extra_cases = []
    d = green_slice(); d["injected"] = 1
    extra_cases.append(("slice-extra-field", check_slice.check(d)))
    d = green_slice(); d["boundary_kind"] = "device"
    extra_cases.append(("slice-kind-inflated", check_slice.check(d)))
    d = check_logic._good(); d["injected"] = 1
    extra_cases.append(("logic-extra-field", check_logic.check(d)))
    d = check_logic._good(); d["boundary_kind"] = "device"
    extra_cases.append(("logic-kind-inflated", check_logic.check(d)))
    d = check_windows_probe._good(); d["cells_claimed"] = ["T1b"]
    extra_cases.append(("probe-claims-cell", check_windows_probe.check(d)))
    d = check_windows_probe._good()
    d["token"]["restricted_privileges"].append(
        {"name": "SeBackupPrivilege", "state": "Disabled"})
    extra_cases.append(("probe-bypass-privilege-enabled",
                        check_windows_probe.check(d)))
    d = green_result(); d["schema_version"] = True
    extra_cases.append(("result-bool-schema",
                        check_result.check(manifest, d)))
    for name, errors in extra_cases:
        total += 1
        if not errors:
            crashes.append(f"curated {name} accepted")
    if accepted_mutations > ACCEPTED_CAP:
        crashes.append(f"accepted mutations {accepted_mutations} > cap "
                       f"{ACCEPTED_CAP} (acceptance creep)")
    print(f"fuzz cases={total} crashes={len(crashes)} "
          f"accepted_benign_or_unknown_mutations={accepted_mutations}")
    for c in crashes[:20]:
        print("FAIL", c)
    print("PASS fuzz-checkers" if not crashes else "FAIL fuzz-checkers")
    return 1 if crashes else 0

if __name__ == "__main__":
    sys.exit(main())
