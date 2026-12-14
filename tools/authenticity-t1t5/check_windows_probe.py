#!/usr/bin/env python3
"""Independent re-derivation of the Windows ACL/pipe probe (council 227
idea I2 + council 229 idea F6, cycle 405). The probe runs on
windows-latest in ci-dry: journal ACL refuses a restricted-token write,
positive control and no-ACL mutant writes succeed, named-pipe client
identity is extracted, and a first-instance pipe creation refuses a
squatted name. This is a PROBE: cells_claimed must stay empty; T1b/T1d/
T1e remain pending and nothing here is device evidence. Test tool only.
Execution disabled, shadow frozen.
"""
import copy, json, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
HEX64 = lambda v: isinstance(v, str) and len(v) == 64 and \
    all(c in "0123456789abcdef" for c in v)
SQUAT_ERRORS = {"ERROR_ACCESS_DENIED", "ERROR_PIPE_BUSY"}

def _bool(v):
    return type(v) is bool

def check(result):
    if not isinstance(result, dict):
        return ["result is not an object (fail-closed)"]
    errors = []
    allowed_top = {"schema_version", "mode", "boundary_kind", "enablement",
                   "claim", "commit_sha", "manifest_sha256", "cards_sha256",
                   "cells_claimed", "probe_for", "acl", "pipe"}
    extra = set(result) - allowed_top
    if extra:
        errors.append(f"unknown top-level fields {sorted(extra)} (closed schema)")
    if type(result.get("schema_version")) is not int or \
            result.get("schema_version") != 1:
        errors.append("schema_version!=1 (strict int)")
    if result.get("mode") != "ci-dry":
        errors.append("mode!=ci-dry")
    if result.get("boundary_kind") != "windows-acl-pipe-probe":
        errors.append("boundary_kind!=windows-acl-pipe-probe (claim inflation)")
    if result.get("enablement") != "blocked":
        errors.append("enablement must stay blocked")
    if result.get("manifest_sha256") != MANIFEST_PIN:
        errors.append("manifest pin mismatch")
    if result.get("cards_sha256") != CARDS_PIN:
        errors.append("cards pin mismatch")
    cs = result.get("commit_sha")
    if cs is not None and not (isinstance(cs, str) and len(cs) == 40 and
                               all(c in "0123456789abcdef" for c in cs)):
        errors.append("commit_sha malformed")
    # Probe, not cells: claiming any pending cell here is inflation.
    if result.get("cells_claimed") != []:
        errors.append("cells_claimed must be [] (probe claims no cell)")
    if result.get("probe_for") != ["T1b", "T1d", "T1e"]:
        errors.append("probe_for != [T1b,T1d,T1e]")
    acl = result.get("acl")
    if not isinstance(acl, dict):
        errors.append("acl is not an object (fail-closed)")
        acl = {}
    allowed_acl = {"restricted_write_refused", "restricted_trustlevel",
                   "journal_before_sha256", "journal_after_sha256",
                   "pos_control_write_ok", "mutant_no_acl_write_ok",
                   "elevated_write_refused", "admin_scope"}
    if set(acl) - allowed_acl:
        errors.append(f"acl unknown fields {sorted(set(acl) - allowed_acl)}")
    pipe = result.get("pipe")
    if not isinstance(pipe, dict):
        errors.append("pipe is not an object (fail-closed)")
        pipe = {}
    allowed_pipe = {"client_pid", "client_image_name", "client_creation_utc",
                    "client_is_self", "squat_first_instance_refused",
                    "squat_error_name"}
    if set(pipe) - allowed_pipe:
        errors.append(f"pipe unknown fields {sorted(set(pipe) - allowed_pipe)}")
    # Re-derive from raw fields, ignoring any executor-asserted verdict.
    derived_acl = (
        acl.get("restricted_write_refused") is True and
        acl.get("restricted_trustlevel") == "0x20000" and
        HEX64(acl.get("journal_before_sha256")) and
        acl.get("journal_before_sha256") == acl.get("journal_after_sha256") and
        acl.get("pos_control_write_ok") is True and
        acl.get("mutant_no_acl_write_ok") is True and
        _bool(acl.get("elevated_write_refused")) and
        acl.get("admin_scope") == "out-of-scope-declared")
    pid = pipe.get("client_pid")
    derived_pipe = (
        type(pid) is int and pid > 0 and
        isinstance(pipe.get("client_image_name"), str) and
        pipe["client_image_name"].lower().endswith(".exe") and
        isinstance(pipe.get("client_creation_utc"), str) and
        len(pipe["client_creation_utc"]) >= 20 and
        pipe.get("client_is_self") is True and
        pipe.get("squat_first_instance_refused") is True and
        isinstance(pipe.get("squat_error_name"), str) and
        pipe["squat_error_name"] in SQUAT_ERRORS)
    if not derived_acl:
        errors.append("acl probe not green on re-derivation "
                      "(refusal/control/mutant/hash)")
    if not derived_pipe:
        errors.append("pipe probe not green on re-derivation "
                      "(client identity/squat refusal)")
    want_claim = "mechanism-proven/device-unproven" \
        if derived_acl and derived_pipe else "inconclusive"
    if result.get("claim") != want_claim:
        errors.append(f"claim {result.get('claim')!r} != {want_claim!r}")
    return errors

def _good():
    return {"schema_version": 1, "mode": "ci-dry",
            "boundary_kind": "windows-acl-pipe-probe",
            "enablement": "blocked",
            "claim": "mechanism-proven/device-unproven",
            "commit_sha": None,
            "manifest_sha256": MANIFEST_PIN, "cards_sha256": CARDS_PIN,
            "cells_claimed": [], "probe_for": ["T1b", "T1d", "T1e"],
            "acl": {"restricted_write_refused": True,
                    "restricted_trustlevel": "0x20000",
                    "journal_before_sha256": "a" * 64,
                    "journal_after_sha256": "a" * 64,
                    "pos_control_write_ok": True,
                    "mutant_no_acl_write_ok": True,
                    "elevated_write_refused": False,
                    "admin_scope": "out-of-scope-declared"},
            "pipe": {"client_pid": 4242,
                     "client_image_name": "pwsh.exe",
                     "client_creation_utc": "2026-12-14T08:00:00.0000000Z",
                     "client_is_self": True,
                     "squat_first_instance_refused": True,
                     "squat_error_name": "ERROR_ACCESS_DENIED"}}

def main(argv):
    if "--self-test" in argv:
        cases = [("probe-green", _good(), True)]
        def mut(name, fn):
            d = copy.deepcopy(_good()); fn(d); cases.append((name, d, False))
        mut("acl-not-refused",
            lambda d: d["acl"].update(restricted_write_refused=False))
        mut("pos-control-failed",
            lambda d: d["acl"].update(pos_control_write_ok=False))
        mut("mutant-not-hit",
            lambda d: d["acl"].update(mutant_no_acl_write_ok=False))
        mut("journal-mutated",
            lambda d: d["acl"].update(journal_after_sha256="b" * 64))
        mut("cells-claimed", lambda d: d.update(cells_claimed=["T1b"]))
        mut("claim-inflated", lambda d: d.update(claim="arrival-pass"))
        mut("squat-not-refused",
            lambda d: d["pipe"].update(squat_first_instance_refused=False))
        mut("client-pid-bool", lambda d: d["pipe"].update(client_pid=True))
        mut("extra-field", lambda d: d.update(injected=1))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        print(f"windows-probe-check selftest "
              f"{'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    expect = None
    if "--expect-commit" in argv:
        i = argv.index("--expect-commit")
        expect = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 2:
        print("usage: check_windows_probe.py <result.json> [--expect-commit SHA]")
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
    print("PASS windows-probe re-derived (probe only, no cell claimed)"
          if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
