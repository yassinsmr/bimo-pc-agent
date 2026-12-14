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
import copy, hashlib, json, re, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
HEX64 = lambda v: isinstance(v, str) and len(v) == 64 and \
    all(c in "0123456789abcdef" for c in v)
SQUAT_ERRORS = {"ERROR_ACCESS_DENIED"}  # council 230: PIPE_BUSY is the maxInstances confound, not flag evidence
# Council 231 idea M8 (cycle 406): an enabled bypass privilege in the
# restricted token would invalidate the ACL-denial evidence (backup/
# restore/take-ownership/debug read past DACLs), so the dump is checked,
# not just recorded. Disabled presence is fine; enabled is not.
BYPASS_PRIVILEGES = {"SeBackupPrivilege", "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege", "SeDebugPrivilege",
    "SeLoadDriverPrivilege", "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege", "SeTcbPrivilege",
    "SeCreateTokenPrivilege", "SeSecurityPrivilege"}

def _bool(v):
    return type(v) is bool

def check(result):
    if not isinstance(result, dict):
        return ["result is not an object (fail-closed)"]
    errors = []
    allowed_top = {"schema_version", "mode", "boundary_kind", "enablement",
                   "claim", "commit_sha", "manifest_sha256", "cards_sha256",
                   "cells_claimed", "probe_for", "acl", "pipe", "token",
                   "runner"}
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
                   "elevated_write_refused", "admin_scope",
                   "restricted_error_name", "append_seed_refused",
                   "delete_seed_refused", "owner_reacl_succeeded",
                   "journal_sddl", "claim_scope", "restricted_err_text",
                   "pos_err_text", "mutant_err_text"}
    if set(acl) - allowed_acl:
        errors.append(f"acl unknown fields {sorted(set(acl) - allowed_acl)}")
    pipe = result.get("pipe")
    if not isinstance(pipe, dict):
        errors.append("pipe is not an object (fail-closed)")
        pipe = {}
    allowed_pipe = {"client_pid", "client_image_name", "client_creation_utc",
                    "client_is_self", "squat_first_instance_refused",
                    "squat_error_name", "squat_mutant_no_flag_ok"}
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
        acl.get("admin_scope") == "out-of-scope-declared" and
        acl.get("restricted_error_name") == "ERROR_ACCESS_DENIED" and
        _bool(acl.get("append_seed_refused")) and
        _bool(acl.get("delete_seed_refused")) and
        _bool(acl.get("owner_reacl_succeeded")) and
        isinstance(acl.get("journal_sddl"), str) and
        "(D;" in acl["journal_sddl"] and
        acl.get("claim_scope") ==
            "naive-write-refusal-only; owner-reacl-recorded")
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
        pipe["squat_error_name"] in SQUAT_ERRORS and
        pipe.get("squat_mutant_no_flag_ok") is True)
    token = result.get("token")
    if not isinstance(token, dict):
        errors.append("token is not an object (fail-closed)")
        token = {}
    if set(token) - {"restricted_privileges", "parent_privilege_count",
                     "dump_diag"}:
        errors.append("token unknown fields (closed schema)")
    privs = token.get("restricted_privileges")
    priv_ok = isinstance(privs, list) and 1 <= len(privs) <= 64
    seen = set()
    if priv_ok:
        for e in privs:
            if not (isinstance(e, dict) and set(e) == {"name", "state"}
                    and isinstance(e["name"], str)
                    and e["name"].startswith("Se")
                    and e["name"][2:].isalpha()
                    and e["state"] in ("Enabled", "Disabled")
                    and e["name"] not in seen):
                priv_ok = False; break
            seen.add(e["name"])
            # Council 232: presence invalidates (a held-but-disabled
            # privilege is re-enableable by its holder), and the only
            # enabled privilege a basic-user restricted token may hold
            # is SeChangeNotifyPrivilege (allowlist, not denylist).
            if e["name"] in BYPASS_PRIVILEGES:
                priv_ok = False; break
            if e["state"] == "Enabled" and \
                    e["name"] != "SeChangeNotifyPrivilege":
                priv_ok = False; break
    ppc = token.get("parent_privilege_count")
    diag = token.get("dump_diag")
    diag_ok = diag is None or (isinstance(diag, str) and
        re.fullmatch(r"absent|len=\d+( err)?", diag) is not None)
    derived_token = priv_ok and type(ppc) is int and ppc > 0 and diag_ok
    if not derived_token:
        errors.append("token privilege dump missing/malformed or an "
                      "bypass privilege present / non-allowlisted "
                      "enabled privilege invalidates ACL evidence")
    runner = result.get("runner")
    if not isinstance(runner, dict):
        errors.append("runner is not an object (fail-closed)")
        runner = {}
    if set(runner) - {"image_os", "image_version", "runner_os",
                      "runner_arch"}:
        errors.append("runner unknown fields (closed schema)")
    derived_runner = (
        all(isinstance(runner.get(k), str) and 0 < len(runner[k]) <= 64
            for k in ("image_os", "image_version", "runner_arch"))
        and runner.get("runner_os") == "Windows")
    if not derived_runner:
        errors.append("runner image identity missing (staleness unjudgeable)")
    if not derived_acl:
        errors.append("acl probe not green on re-derivation "
                      "(refusal/control/mutant/hash)")
    if not derived_pipe:
        errors.append("pipe probe not green on re-derivation "
                      "(client identity/squat refusal)")
    want_claim = "mechanism-proven/device-unproven" \
        if derived_acl and derived_pipe and derived_token \
        and derived_runner else "inconclusive"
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
                    "admin_scope": "out-of-scope-declared",
                    "restricted_error_name": "ERROR_ACCESS_DENIED",
                    "append_seed_refused": True,
                    "delete_seed_refused": True,
                    "owner_reacl_succeeded": True,
                    "journal_sddl": "D:P(D;;0x100116;;;S-1-5-21-1)",
                    "claim_scope":
                        "naive-write-refusal-only; owner-reacl-recorded",
                    "restricted_err_text": "Access is denied.",
                    "pos_err_text": "", "mutant_err_text": ""},
            "pipe": {"client_pid": 4242,
                     "client_image_name": "pwsh.exe",
                     "client_creation_utc": "2026-12-14T08:00:00.0000000Z",
                     "client_is_self": True,
                     "squat_first_instance_refused": True,
                     "squat_error_name": "ERROR_ACCESS_DENIED",
                     "squat_mutant_no_flag_ok": True},
            "token": {"restricted_privileges": [
                          {"name": "SeChangeNotifyPrivilege",
                           "state": "Enabled"},
                      ],
                      "parent_privilege_count": 24,
                      "dump_diag": "len=512"},
            "runner": {"image_os": "win25", "image_version": "20261201.1",
                       "runner_os": "Windows", "runner_arch": "X64"}}

def check_receipt(receipt, result_bytes, expect_commit=None):
    """Council 231 idea M5: hash-bound evidence receipt. The receipt
    binds the exact result bytes + commit + runner image, so stale or
    swapped evidence is named instead of silently re-derived."""
    if not isinstance(receipt, dict):
        return ["receipt is not an object (fail-closed)"]
    errors = []
    if set(receipt) != {"schema_version", "result_file", "result_sha256",
                        "commit_sha", "runner_image_os",
                        "runner_image_version", "generated_utc",
                        "repository", "workflow", "run_id", "run_attempt"}:
        errors.append("receipt fields != closed schema")
    if type(receipt.get("schema_version")) is not int or \
            receipt.get("schema_version") != 1:
        errors.append("receipt schema_version!=1")
    if receipt.get("result_file") != "windows-probe-result.json":
        errors.append("receipt result_file mismatch")
    if receipt.get("result_sha256") != \
            hashlib.sha256(result_bytes).hexdigest():
        errors.append("receipt hash != result bytes (swapped/stale evidence)")
    if expect_commit is not None and \
            receipt.get("commit_sha") != expect_commit:
        errors.append("receipt commit != expected head (stale evidence)")
    for k in ("runner_image_os", "runner_image_version", "generated_utc",
              "repository", "workflow"):
        if not (isinstance(receipt.get(k), str) and receipt[k]):
            errors.append(f"receipt {k} missing")
    for k in ("run_id", "run_attempt"):
        v = receipt.get(k)
        if not (isinstance(v, str) and v.isdigit() and int(v) > 0):
            errors.append(f"receipt {k} not a positive CI id "
                          "(consistency-only, not provenance)")
    return errors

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
        mut("refusal-unobserved",
            lambda d: d["acl"].update(restricted_error_name="none"))
        mut("squat-mutant-failed",
            lambda d: d["pipe"].update(squat_mutant_no_flag_ok=False))
        mut("squat-pipe-busy-confound",
            lambda d: d["pipe"].update(squat_error_name="ERROR_PIPE_BUSY"))
        mut("bypass-privilege-enabled",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeBackupPrivilege", "state": "Enabled"}))
        mut("bypass-privilege-disabled-present",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeDebugPrivilege", "state": "Disabled"}))
        mut("enabled-not-allowlisted",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeShutdownPrivilege", "state": "Enabled"}))
        mut("dump-diag-free-text",
            lambda d: d["token"].update(
                dump_diag="len=9 head=C:\\Users\\someone"))
        mut("privilege-dump-empty",
            lambda d: d["token"].update(restricted_privileges=[]))
        mut("privilege-duplicate",
            lambda d: d["token"]["restricted_privileges"].append(
                {"name": "SeChangeNotifyPrivilege", "state": "Disabled"}))
        mut("runner-image-missing",
            lambda d: d["runner"].update(image_version=""))
        mut("sddl-no-deny-ace",
            lambda d: d["acl"].update(journal_sddl="D:P(A;;FA;;;S-1-5-21-1)"))
        failed = 0
        for name, doc, want_pass in cases:
            errors = check(doc)
            ok = (not errors) == want_pass
            print(("PASS" if ok else "FAIL"), name, errors if errors else "")
            failed += 0 if ok else 1
        raw = json.dumps(_good()).encode()
        rcpt = {"schema_version": 1,
                "result_file": "windows-probe-result.json",
                "result_sha256": hashlib.sha256(raw).hexdigest(),
                "commit_sha": "a" * 40, "runner_image_os": "win25",
                "runner_image_version": "20261201.1",
                "generated_utc": "2026-12-14T09:00:00Z",
                "repository": "yassinsmr/bimo-pc-agent",
                "workflow": "Authenticity T1-T5",
                "run_id": "49253445932", "run_attempt": "1"}
        if check_receipt(rcpt, raw, "a" * 40):
            print("FAIL receipt-good rejected"); failed += 1
        bad = dict(rcpt, result_sha256="b" * 64)
        if not check_receipt(bad, raw, "a" * 40):
            print("FAIL receipt-hash-mismatch accepted"); failed += 1
        print(f"windows-probe-check selftest "
              f"{'PASS' if failed == 0 else 'FAIL'} {len(cases)-failed}/{len(cases)}")
        return 1 if failed else 0
    expect = None
    if "--expect-commit" in argv:
        i = argv.index("--expect-commit")
        expect = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    # Council 230: pins must bind the actual checkout files, not literals.
    for flag, pin in (("--manifest", MANIFEST_PIN), ("--cards", CARDS_PIN)):
        if flag in argv:
            i = argv.index(flag)
            path = argv[i + 1] if i + 1 < len(argv) else None
            argv = argv[:i] + argv[i + 2:]
            try:
                doc = json.load(open(path, encoding="utf-8"))
                canon = hashlib.sha256(json.dumps(
                    doc, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
            except Exception as e:
                print(f"FAIL {flag} unreadable (fail-closed):", type(e).__name__)
                return 1
            if canon != pin:
                print(f"FAIL {flag} file does not match pinned hash")
                return 1
    receipt_path = None
    if "--receipt" in argv:
        i = argv.index("--receipt")
        receipt_path = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 2:
        print("usage: check_windows_probe.py <result.json> [--expect-commit SHA] [--manifest M] [--cards C] [--receipt R]")
        return 2
    try:
        raw = open(argv[1], "rb").read()
        result = json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError) as e:
        print("FAIL unreadable result (fail-closed):", type(e).__name__)
        return 1
    errors = check(result)
    if expect is not None and result.get("commit_sha") != expect:
        errors.append("commit_sha != expected head (stale evidence)")
    if receipt_path is not None:
        try:
            receipt = json.load(open(receipt_path, encoding="utf-8-sig"))
        except Exception as e:
            errors.append(f"receipt unreadable (fail-closed): {type(e).__name__}")
        else:
            errors += check_receipt(receipt, raw, expect)
            r = result.get("runner") if isinstance(result, dict) else None
            if isinstance(r, dict) and (
                    receipt.get("runner_image_os") != r.get("image_os") or
                    receipt.get("runner_image_version") !=
                    r.get("image_version")):
                errors.append("receipt runner image != result runner image")
    for e in errors:
        print("FAIL", e)
    print("PASS windows-probe re-derived (probe only, no cell claimed)"
          if not errors else f"FAIL {len(errors)} error(s)")
    return 0 if not errors else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
