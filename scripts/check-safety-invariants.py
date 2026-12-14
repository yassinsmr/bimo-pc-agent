#!/usr/bin/env python3
"""Safety invariants + executed-evidence cross-check (Council 245 survivors).

Survivor 5: execution-disabled / shadow-frozen are read from the canonical
source, not from prose: HandConfig default false, enable_execution gated
cfg(test|self-test) and called only from the self-test binary, no default
feature enables self-test, brakes drill EXEC_ENABLED=false with compile
assert, shadow caller mints no production lease.
Survivor 10: with --executed LOG, every proven registry link's evidence
test name must appear in the actually-executed CI log (cargo test ok lines
or the python selftest marker), so a proven link cannot rest on a test
that never ran.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HAND = ROOT / "crates" / "bimo-hand"


def read(p: pathlib.Path) -> str:
    return p.read_text(encoding="utf-8", errors="ignore") if p.is_file() else ""


def check(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    hand = root / "crates" / "bimo-hand"
    executor = read(hand / "src" / "executor.rs")
    if "exec_enabled: false" not in executor:
        errors.append("executor: HandConfig default is not exec_enabled=false")
    if not re.search(r'#\[cfg\(any\(test, feature = "self-test"\)\)\]\s*\n\s*pub fn enable_execution', executor):
        errors.append("executor: enable_execution not gated cfg(test|self-test)")
    for rs in sorted((hand / "src").rglob("*.rs")):
        text = read(rs)
        rel = rs.relative_to(root)
        if "exec_enabled: true" in text or "EXEC_ENABLED: bool = true" in text:
            errors.append(f"{rel}: execution enabled literal")
        if ".enable_execution()" in text and rs.name not in ("self_test.rs", "executor.rs"):  # executor: cfg(test) unit tests
            errors.append(f"{rel}: enable_execution called outside self-test binary")
    cargo = read(hand / "Cargo.toml")
    if re.search(r"^default\s*=.*self-test", cargo, re.M):
        errors.append("Cargo.toml: default feature enables self-test")
    drill = read(hand / "src" / "bin" / "brakes_drill.rs")
    if "const EXEC_ENABLED: bool = false;" not in drill or "assert!(!EXEC_ENABLED" not in drill:
        errors.append("brakes_drill: EXEC_ENABLED=false + compile assert missing")
    caller = read(hand / "src" / "caller.rs")
    if '"production_lease_minting": "disabled_shadow_only"' not in caller:
        errors.append("caller: production lease minting not disabled_shadow_only")
    if "production_mint_disabled_shadow_only_council182" not in caller:
        errors.append("caller: production mint refusal missing (shadow not frozen)")
    if re.search(r'"production_lease_minting": "(?!disabled)', caller):
        errors.append("caller: a production_lease_minting value other than disabled_shadow_only")
    return errors


def cross_executed(log_text: str, root: pathlib.Path = ROOT) -> list[str]:
    reg = json.loads(read(root / "integration" / "registry.json"))
    errors = []
    for link in reg.get("links", []):
        if link.get("status") != "proven":
            continue
        name = (link.get("test") or {}).get("name", "")
        if not name or name not in log_text:
            errors.append(f"link {link.get('id')}: evidence test {name!r} not in executed log")
    return errors


def selftest() -> bool:
    import tempfile, shutil
    ok = check() == []
    with tempfile.TemporaryDirectory() as td:
        fake = pathlib.Path(td)
        shutil.copytree(HAND, fake / "crates" / "bimo-hand",
                        ignore=shutil.ignore_patterns("target"))
        (fake / "integration").mkdir()
        shutil.copy(ROOT / "integration" / "registry.json", fake / "integration")
        mutants = []
        ex = fake / "crates/bimo-hand/src/executor.rs"
        orig = read(ex)
        ex.write_text(orig.replace("exec_enabled: false", "exec_enabled: true", 1))
        mutants.append(("default-true", check(fake)))
        ex.write_text(orig.replace('#[cfg(any(test, feature = "self-test"))]\n    pub fn enable_execution',
                                   "pub fn enable_execution"))
        mutants.append(("ungated-enable", check(fake)))
        ex.write_text(orig)
        sup = fake / "crates/bimo-hand/src/bin/supervisor.rs"
        sup.write_text(read(sup) + "\nfn x(c:&mut HandConfig){c.enable_execution();}\n")
        mutants.append(("prod-caller", check(fake)))
        sup.write_text(read(sup).split("\nfn x(")[0])
        cg = fake / "crates/bimo-hand/Cargo.toml"
        cg.write_text(read(cg).replace("[features]", '[features]\ndefault = ["self-test"]'))
        mutants.append(("default-self-test", check(fake)))
        cg.write_text(read(cg).replace('default = ["self-test"]\n', ""))
        ca = fake / "crates/bimo-hand/src/caller.rs"
        ca.write_text(read(ca).replace("disabled_shadow_only", "enabled", 1))
        mutants.append(("mint-enabled", check(fake)))
        for name, errs in mutants:
            print(f"mutant {name}: {'rejected' if errs else 'ACCEPTED'}")
            ok = ok and bool(errs)
        ok = ok and bool(cross_executed("", fake))  # empty log must fail
        full = " ".join((l.get("test") or {}).get("name", "")
                        for l in json.loads(read(fake / "integration/registry.json"))["links"]
                        if l.get("status") == "proven")
        ok = ok and cross_executed(full, fake) == []
    print("safety invariants selftest:", ok)
    return ok


def main() -> int:
    args = sys.argv[1:]
    if "--selftest" in args:
        return 0 if selftest() else 1
    errors = check()
    if "--executed" in args:
        log = read(pathlib.Path(args[args.index("--executed") + 1]))
        errors += cross_executed(log)
    for e in errors:
        print(f"SAFETY INVARIANT FAIL: {e}")
    if errors:
        return 1
    print("safety invariants: OK (execution disabled, shadow frozen"
          + (", proven evidence executed" if "--executed" in args else "") + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
