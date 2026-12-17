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
    # Council 342 condition: CHAIN_MAX_BYTES is the single source for
    # every guardian judgment; no literal cap may reappear elsewhere.
    guardian = read(hand / "src" / "guardian.rs")
    if guardian.count("pub const CHAIN_MAX_BYTES") != 1:
        errors.append("guardian: CHAIN_MAX_BYTES not defined exactly once")
    for rs in sorted((hand / "src").rglob("*.rs")):
        if rs.name == "guardian.rs":
            continue
        if "32 * 1024 * 1024" in read(rs):
            errors.append(f"{rs.relative_to(root)}: literal guardian cap duplicates CHAIN_MAX_BYTES")
    # Cycle 468: mirror the Windows Hand vlc-constants-check locally
    # (Integration) so a stray product constant in a comment fails
    # fast here, not only on the Windows runner (runs 104/105 root).
    for rs in sorted((hand / "src").rglob("*.rs")):
        if rs.name == "self_test.rs":
            continue
        if re.search(r"vlc|videolan|3\.0\.20|firefox|mozilla", read(rs), re.I):
            errors.append(f"{rs.relative_to(root)}: product constant outside self_test.rs (spec 8.11)")
    executor = read(hand / "src" / "executor.rs")
    if not re.search(r"exec_enabled: false(?![A-Za-z0-9_])", executor):
        errors.append("executor: HandConfig default is not exec_enabled=false")
    if not re.search(r'#\[cfg\(any\(test, feature = "self-test"\)\)\]\s*\n\s*pub fn enable_execution\b', executor):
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
    if "const EXEC_ENABLED: bool = false;" not in drill or not re.search(r"assert!\(!EXEC_ENABLED(?![A-Za-z0-9_])", drill):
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
    defs = sum(len(re.findall(r"pub fn enable_execution\b", read(rs)))
               for rs in (hand / "src").rglob("*.rs"))
    if defs != 1:
        errors.append(f"enable_execution defined {defs} times across bimo-hand src, must be exactly 1")
    if len(re.findall(r"pub fn enable_execution\b", executor)) != 1:
        errors.append("executor: enable_execution must exist exactly once")
    caller = read(hand / "src" / "caller.rs")
    if "attempt_production_lease()" not in caller or not re.search(r"lease_minted(?![A-Za-z0-9_])", caller):
        errors.append("caller: behavioral mint-refusal test missing (string alone insufficient)")
    if '"production_lease_minting": "disabled_shadow_only"' not in caller:
        errors.append("caller: production lease minting not disabled_shadow_only")
    if not re.search(r"production_mint_disabled_shadow_only_council182(?![A-Za-z0-9_])", caller):
        errors.append("caller: production mint refusal missing (shadow not frozen)")
    if re.search(r'"production_lease_minting": "(?!disabled)', caller):
        errors.append("caller: a production_lease_minting value other than disabled_shadow_only")
    # --- Council 250 now-conditions ---
    def code_of(text: str) -> str:
        return "\n".join(ln for ln in text.splitlines() if not ln.strip().startswith("//"))
    # presence checks must not be satisfied by comments
    if not re.search(r"exec_enabled: false(?![A-Za-z0-9_])", code_of(executor)):
        errors.append("executor: Default exec_enabled=false only in comment/absent")
    # non-literal writes / constructions of the flag anywhere in hand src
    for rs in sorted((hand / "src").rglob("*.rs")):
        code = code_of(read(rs))
        rel = rs.relative_to(root)
        for pat, label in [(r"exec_enabled\s*\|=", "or-assign"),
                           (r"exec_enabled\s*=\s*(!false|\(true\)|1\s*==\s*1)", "non-literal assign"),
                           (r"exec_enabled\s*:\s*(!false|true)\b", "struct-literal enable"),
                           (r"exec_enabled\s*:\s*(?!false\b|bool\b)[A-Za-z_(!]", "struct-literal non-false"),
                           (r"replace\(&mut [^)]*exec_enabled", "mem::replace write"),
                           (r"&mut [^;\n]*exec_enabled", "mutable borrow of flag")]:
            if re.search(pat, code):
                errors.append(f"{rel}: exec_enabled {label} (council 250)")
        if "include!" in code or "#[path" in code:
            errors.append(f"{rel}: include!/#[path] escape unscanned (council 250)")
        # any enable_execution mention outside the three known files (UFCS/fn-pointer/comment-split)
        if rs.name not in ("executor.rs", "self_test.rs") and "enable_execution" in code:
            errors.append(f"{rel}: enable_execution reference outside executor/self-test (council 250)")
        if rs.name not in ("enable.rs", "self_test.rs") and "enabled_for_self_test" in code:
            errors.append(f"{rel}: enabled_for_self_test reference outside enable/self-test (council 250)")
    enable_rs = code_of(read(hand / "src" / "enable.rs"))
    if not re.search(r'#\[cfg\(any\(test, feature = "self-test"\)\)\]\s*\n\s*pub fn enabled_for_self_test\b', enable_rs):
        errors.append("enable.rs: enabled_for_self_test not cfg-gated (council 250)")
    if ".store(true" in enable_rs and enable_rs.count(".store(true") > 0:
        # gate may only be born enabled in the gated constructor, never stored true later
        errors.append("enable.rs: .store(true) on gate (council 250)")
    # feature graph: no feature except self-test itself may enable self-test (transitive, TOML-parsed)
    try:
        import tomllib
        hand_toml = tomllib.loads(read(hand / "Cargo.toml"))
        feats = hand_toml.get("features", {})
        def enables_self_test(name: str, seen: frozenset = frozenset()) -> bool:
            if name == "self-test":
                return True
            if name in seen:
                return False
            return any(enables_self_test(dep.split("/")[-1], seen | {name})
                       for dep in feats.get(name, []) if not dep.startswith("dep:"))
        for fname in feats:
            if fname != "self-test" and enables_self_test(fname):
                errors.append(f"bimo-hand feature {fname!r} transitively enables self-test (council 250)")
    except Exception as e:  # fail closed
        errors.append(f"bimo-hand Cargo.toml unparsable: {e}")
    # whole-workspace scan: apps/tools/crates Cargo + sources, .cargo, workflows
    for base in ("apps", "tools", "crates"):
        for toml in sorted((root / base).rglob("Cargo.toml")) if (root / base).is_dir() else []:
            if toml == hand / "Cargo.toml":
                continue
            if re.search(r"self-test", read(toml)) and "bimo-hand" in read(toml):
                errors.append(f"{toml.relative_to(root)}: enables bimo-hand self-test (council 250)")
        for rs in sorted((root / base).rglob("*.rs")) if (root / base).is_dir() else []:
            if "target" in rs.parts or hand in rs.parents:
                continue
            code = code_of(read(rs))
            if "enable_execution" in code or "enabled_for_self_test" in code:
                errors.append(f"{rs.relative_to(root)}: enable reference outside bimo-hand (council 250)")
    cargo_cfg = root / ".cargo" / "config.toml"
    if cargo_cfg.is_file() and "self-test" in read(cargo_cfg):
        errors.append(".cargo/config.toml: injects self-test cfg (council 250)")
    wf = root / ".github" / "workflows"
    # Council 252 conditions: allowances bound to exact lines/counts.
    marker = "cargo build --release --locked -p bimo-hand --features self-test --bin bimo-hand-self-test # positive-control-only"
    all_features_exact = {
        "windows-hand.yml": 3, "windows-hand-thin-slice-run.yml": 1,
        "windows-hand-brakes-drill.yml": 2}
    marker_count = 0
    if wf.is_dir():
        for y in sorted(list(wf.glob("*.yml")) + list(wf.glob("*.yaml"))):
            af_count = 0
            for ln in read(y).splitlines():
                s = ln.strip()
                if "RUSTFLAGS" in ln and ("self-test" in ln or "feature" in ln):
                    errors.append(f"{y.relative_to(root)}: RUSTFLAGS cfg injection (council 252)")
                if re.search(r"--features[^\n]*self-test|features:\s*self-test", ln):
                    if y.name == "integration-register.yml" and s.endswith(marker):
                        marker_count += 1
                    else:
                        errors.append(f"{y.relative_to(root)}: workflow enables self-test (council 250/252)")
                if "--all-features" in ln:
                    af_count += 1
                    if y.name not in all_features_exact or "--bin bimo-hand-supervisor" in ln:
                        errors.append(f"{y.relative_to(root)}: workflow --all-features includes self-test (council 251/252)")
            if y.name in all_features_exact and af_count != all_features_exact[y.name]:
                errors.append(f"{y.relative_to(root)}: --all-features count {af_count} != bound {all_features_exact[y.name]} (council 252)")
        if marker_count != 1:
            errors.append(f"positive-control marker count {marker_count} != 1 (council 252)")
    # token-free enabling: config/data files must not carry exec_enabled true
    for base in ("apps", "tools", "crates"):
        for cfg in sorted((root / base).rglob("*")) if (root / base).is_dir() else []:
            if cfg.suffix in (".json", ".toml", ".yaml", ".yml") and "target" not in cfg.parts:
                body = "\n".join(ln for ln in read(cfg).splitlines() if not ln.strip().startswith("#"))
                if re.search(r'exec_enabled["\']?\s*[:=]\s*true', body):
                    errors.append(f"{cfg.relative_to(root)}: config enables execution token-free (council 252)")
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
    manifest = json.loads(read(manifest_path))
    entries = manifest.get("executed_tests", [])
    expected = [e.get("name", "") if isinstance(e, dict) else "" for e in entries]
    kinds = {e.get("name", ""): e.get("kind", "") for e in entries if isinstance(e, dict)}
    if len(expected) != len(set(expected)) or not expected:
        errors.append("executed manifest has duplicates or is empty")
    if len(expected) < int(manifest.get("floor", 0)):
        errors.append("executed manifest below its floor (silent shrink, council 250)")
    proven_names = {(l.get("test") or {}).get("name", "")
                    for l in reg.get("links", []) if l.get("status") == "proven"}
    basenames = {n.rsplit("::", 1)[-1] for n in expected}
    if not proven_names <= basenames:
        errors.append(f"manifest does not cover registry proven tests: {sorted(proven_names - basenames)}")
    executed: list[str] = []
    for ln in lines:
        s = ln.strip()
        m = re.match(r"test (\S+) \.\.\. ok$", s)
        if m:
            executed.append(m.group(1))
            continue
        m = re.match(r"(\w+): True$", s)
        if m:
            executed.append(m.group(1))
    for name in expected:
        if kinds.get(name) == "cargo" and f"{name.rsplit('::',1)[-1]}: True" in log_text:
            errors.append(f"cargo test {name} forged as python marker (council 250)")
        if any(name.rsplit("::", 1)[-1] in ln and re.search(r"FAILED|ignored", ln) for ln in lines):
            errors.append(f"manifest test {name} has FAILED/ignored line (council 250)")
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
        entries = json.loads(read(fake / "integration/executed-manifest.json"))["executed_tests"]
        manifest = [e["name"] for e in entries]
        full = "executed-log sha=abc\n" + "\n".join(
            f"{e['name']}: True" if e["kind"] == "python-marker" else f"test {e['name']} ... ok"
            for e in entries)
        ok = ok and cross_executed(full, fake, "abc") == []
        ok = ok and bool(cross_executed(full, fake, "different-sha"))
        mention = "\n".join(f"warning: {n} mentioned" for n in manifest)
        ok = ok and bool(cross_executed(mention, fake))
        for label, log in [("extra-test", full + "\ntest x::evil_extra ... ok"),
                           ("duplicate-test", full + f"\ntest {manifest[1]} ... ok"),
                           ("missing-test", "\n".join(full.splitlines()[:-1])),
                           ("renamed-test", full.replace(manifest[1], manifest[1] + "_x")),
                           ("basename-forgery", full.replace(manifest[1], "evil::" + manifest[1].rsplit("::", 1)[-1])),
                           ("marker-forgery", full.replace(f"test {manifest[1]} ... ok",
                                                           f"{manifest[1].rsplit('::',1)[-1]}: True")),
                           ("failed-alongside", full + f"\ntest {manifest[1]} ... FAILED")]:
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
        # Council 250 mutants: each was ACCEPTED before the fix.
        drill.write_text(read(HAND / "src/bin/brakes_drill.rs"))
        ok = ok and check(fake) == []
        c250 = []
        app = fake / "apps/bimo-agent"
        (app / "src").mkdir(parents=True)
        (app / "Cargo.toml").write_text('[dependencies]\nbimo-hand={path="../../crates/bimo-hand",features=["self-test"]}\n')
        (app / "src/main.rs").write_text("fn main(c:&mut HandConfig){HandConfig::enable_execution(c);}\n")
        c250.append(("apps-ufcs", check(fake)))
        shutil.rmtree(fake / "apps")
        cg2 = fake / "crates/bimo-hand/Cargo.toml"
        cg_orig = read(cg2)
        cg2.write_text(cg_orig.replace('supervisor-bin = []', 'supervisor-bin = ["self-test"]'))
        c250.append(("feature-forward", check(fake)))
        cg2.write_text(cg_orig.replace("[features]", '[features]\ndefault = [\n"self-test"]'))
        c250.append(("multiline-default", check(fake)))
        cg2.write_text(cg_orig)
        ex.write_text(orig + "\nimpl HandConfig{pub fn arm(&mut self){self.exec_enabled = !false;}}\n")
        c250.append(("arm-notfalse", check(fake)))
        ex.write_text(orig.replace("exec_enabled: false", "exec_enabled: !false") + "\n// exec_enabled: false\n")
        c250.append(("comment-decoy-default", check(fake)))
        ex.write_text(orig)
        en = fake / "crates/bimo-hand/src/enable.rs"
        en_orig = read(en)
        en.write_text(en_orig.replace('#[cfg(any(test, feature = "self-test"))]\n    pub fn enabled_for_self_test',
                                      "pub fn enabled_for_self_test"))
        c250.append(("ungated-enabled-for-self-test", check(fake)))
        en.write_text(en_orig)
        sup.write_text(read(sup) + '\ninclude!("../evil.rs");\n')
        c250.append(("include-escape", check(fake)))
        sup.write_text(read(sup).split('\ninclude!("../evil.rs");')[0])
        for name, errs in c250:
            print(f"mutant {name}:", "rejected" if errs else "ACCEPTED")
            ok = ok and bool(errs)
        ok = ok and check(fake) == []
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
        if not sha:
            errors.append("--executed without --expect-sha is fail-open (council 250)")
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
