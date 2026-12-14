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
        code = "\n".join(ln for ln in text.splitlines() if not ln.strip().startswith("//"))
        assigns = re.findall(r"exec_enabled\s*=\s*true|EXEC_ENABLED\s*=\s*true", code)
        # exactly one assignment exists: inside the cfg-gated enable_execution in executor.rs
        if assigns and not (rs.name == "executor.rs" and len(assigns) == 1
                            and "self.exec_enabled = true;" in code):
            errors.append(f"{rel}: execution enabled by assignment (council 249 survivor 4)")
        if re.search(r"\.\s*enable_execution\s*\(", text) and rs.name not in ("self_test.rs", "executor.rs"):  # executor: cfg(test) unit tests
            errors.append(f"{rel}: enable_execution called outside self-test binary")
    cargo = read(hand / "Cargo.toml")
    if re.search(r"^default\s*=.*self-test", cargo, re.M):
        errors.append("Cargo.toml: default feature enables self-test")
    drill = read(hand / "src" / "bin" / "brakes_drill.rs")
    if "const EXEC_ENABLED: bool = false;" not in drill or "assert!(!EXEC_ENABLED" not in drill:
        errors.append("brakes_drill: EXEC_ENABLED=false + compile assert missing")
    if (hand / "build.rs").is_file():
        errors.append("bimo-hand/build.rs: unclassified build script (fail closed, council 246)")
    for rs in sorted((hand / "src").rglob("*.rs")):
        text = read(rs)
        if re.search(r"use [^;]*enable_execution", text) or "enable_execution as " in text:
            errors.append(f"{rs.relative_to(root)}: alias/re-export of enable_execution")
        if "cfg_attr" in text and "self-test" in text:
            errors.append(f"{rs.relative_to(root)}: cfg_attr touching self-test (unclassified)")
    for toml in sorted((root / "crates").glob("*/Cargo.toml")):
        if toml.parent.name != "bimo-hand" and re.search(r"bimo-hand[^\n]*self-test|features\s*=\s*\[[^\]]*self-test", read(toml)):
            errors.append(f"{toml.relative_to(root)}: feature unification enabling self-test")
    if re.search(r"bimo-hand[^\n]*self-test|features\s*=\s*\[[^\]]*self-test", read(root / "Cargo.toml")):
        errors.append("Cargo.toml (workspace root): feature unification enabling self-test")
    defs = sum(read(rs).count("pub fn enable_execution")
               for rs in (hand / "src").rglob("*.rs"))
    if defs != 1:
        errors.append(f"enable_execution defined {defs} times across bimo-hand src, must be exactly 1")
    if executor.count("pub fn enable_execution") != 1:
        errors.append("executor: enable_execution must exist exactly once")
    caller = read(hand / "src" / "caller.rs")
    if "attempt_production_lease()" not in caller or "lease_minted" not in caller:
        errors.append("caller: behavioral mint-refusal test missing (string alone insufficient)")
    if '"production_lease_minting": "disabled_shadow_only"' not in caller:
        errors.append("caller: production lease minting not disabled_shadow_only")
    if "production_mint_disabled_shadow_only_council182" not in caller:
        errors.append("caller: production mint refusal missing (shadow not frozen)")
    if re.search(r'"production_lease_minting": "(?!disabled)', caller):
        errors.append("caller: a production_lease_minting value other than disabled_shadow_only")
    return errors


def cross_executed(log_text: str, root: pathlib.Path = ROOT, expect_sha: str = "") -> list[str]:
    reg = json.loads(read(root / "integration" / "registry.json"))
    errors = []
    if expect_sha and f"executed-log sha={expect_sha}" not in log_text:
        errors.append("executed log not bound to expected head SHA (stale/partial log)")
    lines = log_text.splitlines()
    for link in reg.get("links", []):
        if link.get("status") != "proven":
            continue
        name = (link.get("test") or {}).get("name", "")
        passed = any(re.search(rf"(^|::){re.escape(name)} \.\.\. ok$", ln.strip())
                     or ln.strip() == f"{name}: True" for ln in lines)
        bad = any(name in ln and re.search(r"FAILED|ignored|failures:", ln) for ln in lines)
        if not name or not passed or bad:
            errors.append(f"link {link.get('id')}: evidence test {name!r} has no exact pass record")
    # Council 249 survivor 9: exact executed-test manifest set-equality.
    manifest_path = root / "integration" / "executed-manifest.json"
    if not manifest_path.is_file():
        errors.append("executed manifest missing (fail closed, council 249 survivor 9)")
        return errors
    expected = json.loads(read(manifest_path)).get("executed_tests", [])
    if len(expected) != len(set(expected)) or not expected:
        errors.append("executed manifest has duplicates or is empty")
    executed: list[str] = []
    for ln in lines:
        s = ln.strip()
        m = re.match(r"test (?:\S+::)?(\w+) \.\.\. ok$", s) or re.match(r"(\w+): True$", s)
        if m:
            executed.append(m.group(1))
    dupes = sorted({n for n in executed if executed.count(n) > 1})
    if dupes:
        errors.append(f"executed log duplicates tests: {dupes}")
    if set(executed) != set(expected):
        errors.append(f"executed set != manifest: missing={sorted(set(expected)-set(executed))} "
                      f"extra={sorted(set(executed)-set(expected))}")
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
        shutil.copy(ROOT / "integration" / "executed-manifest.json", fake / "integration")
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
        ca.write_text(read(HAND / "src" / "caller.rs"))  # restore after mint-enabled mutant
        ok = ok and check(fake) == []  # restored tree must be clean before negative mutants
        ok = ok and bool(cross_executed("", fake))  # empty log must fail
        manifest = json.loads(read(fake / "integration/executed-manifest.json"))["executed_tests"]
        full = "executed-log sha=abc\n" + "\n".join(f"test x::{n} ... ok" for n in manifest)
        ok = ok and cross_executed(full, fake, "abc") == []
        ok = ok and bool(cross_executed(full, fake, "different-sha"))
        mention = "\n".join(f"warning: {n} mentioned" for n in manifest)
        ok = ok and bool(cross_executed(mention, fake))
        for label, log in [("extra-test", full + "\ntest x::evil_extra ... ok"),
                           ("duplicate-test", full + f"\ntest x::{manifest[0]} ... ok"),
                           ("missing-test", "\n".join(full.splitlines()[:-1])),
                           ("renamed-test", full.replace(manifest[0], manifest[0] + "_x"))]:
            errs = cross_executed(log, fake, "abc")
            print(f"mutant {label}:", "rejected" if errs else "ACCEPTED")
            ok = ok and bool(errs)
        (fake / "crates/bimo-hand/build.rs").write_text("fn main(){}")
        print("mutant build-rs:", "rejected" if check(fake) else "ACCEPTED")
        ok = ok and bool(check(fake))
        (fake / "crates/bimo-hand/build.rs").unlink()
        sup.write_text(read(sup) + "\nuse crate::executor::enable_execution;\n")
        print("mutant alias:", "rejected" if check(fake) else "ACCEPTED")
        ok = ok and bool(check(fake))
        sup.write_text(read(sup).split("\nuse crate::executor::enable_execution;")[0])
        # Council 249 survivor 4: negative-claim mutants (each was ACCEPTED before the fix).
        neg = []
        sup.write_text(read(sup) + "\nfn y(c:&mut HandConfig){c.exec_enabled = true;}\n")
        neg.append(("assign-true", check(fake)))
        sup.write_text(read(sup).split("\nfn y(")[0] + "\nfn y(c:&mut HandConfig){c . enable_execution ();}\n")
        neg.append(("spaced-call", check(fake)))
        sup.write_text(read(sup).split("\nfn y(")[0])
        (fake / "Cargo.toml").write_text('[workspace.dependencies]\nbimo-hand={features=["self-test"]}\n')
        neg.append(("root-cargo-unify", check(fake)))
        (fake / "Cargo.toml").unlink()
        ca.write_text(read(ca) + "\npub fn enable_execution(){}\n")
        neg.append(("second-def", check(fake)))
        ca.write_text(read(ca).split("\npub fn enable_execution(){}")[0])
        drill = fake / "crates/bimo-hand/src/bin/brakes_drill.rs"
        drill.write_text(read(drill).replace("assert!(!EXEC_ENABLED", "assert!(EXEC_ENABLED || !EXEC_ENABLED"))
        neg.append(("drill-assert-gutted", check(fake)))
        for name, errs in neg:
            print(f"mutant {name}:", "rejected" if errs else "ACCEPTED")
            ok = ok and bool(errs)
    print("safety invariants selftest:", ok)
    return ok


def main() -> int:
    args = sys.argv[1:]
    if "--selftest" in args:
        return 0 if selftest() else 1
    errors = check()
    if "--executed" in args:
        log = read(pathlib.Path(args[args.index("--executed") + 1]))
        sha = args[args.index("--expect-sha") + 1] if "--expect-sha" in args else ""
        errors += cross_executed(log, expect_sha=sha)
    for e in errors:
        print(f"SAFETY INVARIANT FAIL: {e}")
    if errors:
        return 1
    print("safety invariants: OK (execution disabled, shadow frozen"
          + (", proven evidence executed" if "--executed" in args else "") + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
