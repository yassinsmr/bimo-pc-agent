#!/usr/bin/env python3
"""Compiler/symbol truth (Council 251 survivor S1).

Text scanning (check-safety-invariants.py) is a tripwire; this checks the
built artifact: a production-profile binary must contain NO
enable_execution / enabled_for_self_test symbol (mangled names contain
the plain substring), while the self-test binary built in the same CI
job MUST contain them (positive control: proves the scan can find what
it claims is absent). Fail closed: missing/tiny/non-ELF-PE binary, or a
binary with no bimo symbol at all (stripped beyond meaning), fails.
Logs only; no artifact sink.
"""
import pathlib
import sys
import tempfile

NEEDLES = [b"enable_execution", b"enabled_for_self_test"]


def scan(path: pathlib.Path, expect: str, label: str, anchor: str = "") -> list[str]:
    errors: list[str] = []
    if not path.is_file():
        return [f"{label}: binary missing: {path} (fail closed)"]
    data = path.read_bytes()
    if len(data) < 4096:
        errors.append(f"{label}: binary suspiciously small ({len(data)} bytes)")
    if not (data[:4] == b"\x7fELF" or data[:2] == b"MZ"):
        errors.append(f"{label}: not an ELF/PE binary (fail closed)")
    # Council 252: bare substring is not symbol-table evidence; require
    # repeated mangled-name occurrences (stripped binary keeps at most
    # stray path strings).
    anchored = data.count(anchor.encode()) >= 2 if anchor else (
        data.count(b"bimo_hand") + data.count(b"bimo_agent") >= 1 and data.count(b"bimo") >= 3)
    if not anchored:
        errors.append(f"{label}: insufficient bimo symbol evidence (stripped?)")
    found = [n.decode() for n in NEEDLES if n in data]
    if expect == "absent" and found:
        errors.append(f"{label}: production binary contains enable symbols {found}")
    if expect == "present" and set(found) != {n.decode() for n in NEEDLES}:
        errors.append(f"{label}: positive control missing symbols, found={found} (scanner broken?)")
    return errors


def selftest() -> bool:
    ok = True
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        prod = d / "prod"; prod.write_bytes(b"\x7fELF" + b"bimo_hand::a bimo_hand::b bimo_hand::c" + b"\0" * 8192)
        ctl = d / "ctl"; ctl.write_bytes(b"\x7fELF" + b"bimo_hand::a bimo_hand::b bimo_hand::c enable_execution enabled_for_self_test" + b"\0" * 8192)
        stripped = d / "stripped"; stripped.write_bytes(b"\x7fELF" + b"\0" * 8192)
        cases = [
            (scan(prod, "absent", "prod"), []),
            (scan(ctl, "present", "ctl"), []),
            (scan(ctl, "absent", "ctl-as-prod"), None),   # must error
            (scan(prod, "present", "prod-as-ctl"), None),  # must error
            (scan(stripped, "absent", "stripped"), None),  # must error
            (scan(d / "nope", "absent", "missing"), None),  # must error
            (scan(prod, "absent", "anchored", "bimo_hand"), []),
            (scan(prod, "absent", "bad-anchor", "recycle"), None),
        ]
        for got, want in cases:
            good = (got == []) if want == [] else (got != [])
            ok = ok and good
            print("selftest case:", "ok" if good else f"FAIL {got}")
    print("production symbols selftest:", ok)
    return ok


def main() -> int:
    args = sys.argv[1:]
    if "--selftest" in args:
        return 0 if selftest() else 1
    # usage: --absent LABEL=PATH [--anchor LABEL=STRING] --present LABEL=PATH
    anchors = {}
    clean = []
    i0 = 0
    while i0 < len(args):
        if args[i0] == "--anchor" and i0 + 1 < len(args):
            lab, _, val = args[i0 + 1].partition("=")
            anchors[lab] = val
            i0 += 2
        else:
            clean.append(args[i0]); i0 += 1
    args = clean
    errors: list[str] = []
    seen_absent = seen_present = 0
    i = 0
    while i < len(args):
        kind = args[i]
        if kind not in ("--absent", "--present") or i + 1 >= len(args):
            print(f"usage error at {kind!r}"); return 2
        label, _, p = args[i + 1].partition("=")
        if not label or not p:
            print("usage: --absent LABEL=PATH --present LABEL=PATH"); return 2
        errs = scan(pathlib.Path(p), kind[2:], label, anchors.get(label, ""))
        errors += errs
        print(f"{label}: expect {kind[2:]} -> {'OK' if not errs else errs}")
        seen_absent += kind == "--absent"
        seen_present += kind == "--present"
        i += 2
    if seen_absent == 0 or seen_present == 0:
        print("fail closed: need at least one --absent and one --present (positive control)")
        return 1
    if errors:
        print("production symbols: FAIL"); [print(" -", e) for e in errors]; return 1
    print("production symbols: OK (absent in production, present in positive control)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
