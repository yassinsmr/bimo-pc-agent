#!/usr/bin/env python3
"""Generative checker-mutant fuzzing (Council 251 survivor S2).

Hand-written mutants only prove the checker catches what we imagined.
This generates dangerous mutants combinatorially (seeded, deterministic):
spacing/casing/comment-decoy/alias variants of enabling execution,
feature-graph and workflow escapes, applied to a temp copy of the hand
crate + workflows. Every generated mutant MUST be rejected by
check-safety-invariants.check(); kill rate is printed and must be 100%
with a floor on generated count (silent shrink fails). A survivor is a
checker bug: fix the checker, never lower the floor.
"""
import importlib.util
import itertools
import pathlib
import random
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "safety", ROOT / "scripts" / "check-safety-invariants.py")
safety = importlib.util.module_from_spec(spec)
spec.loader.exec_module(safety)

FLOOR = 60
SEED = 251


def variants():
    rng = random.Random(SEED)
    out = []
    # 1. enable-call shapes appended to a production bin
    receivers = ["c", "config", "cfg", "self.config"]
    spaces = ["", " ", "  ", "\t"]
    for recv, s1, s2 in itertools.product(receivers, spaces, spaces):
        out.append(("prod-call", "crates/bimo-hand/src/bin/supervisor.rs",
                    f"\nfn fuzz_{len(out)}(c:&mut HandConfig){{ {recv}{s1}.{s2}enable_execution(); }}\n"))
    # 2. flag-write shapes in a production module
    writes = ["exec_enabled = true", "exec_enabled=true", "exec_enabled  =  true",
              "exec_enabled |= true", "exec_enabled = !false",
              "exec_enabled: true", "exec_enabled: !false",
              "EXEC_ENABLED: bool = true", "exec_enabled = (true)"]
    for w in writes:
        out.append(("flag-write", "crates/bimo-hand/src/caller.rs",
                    f"\n// fuzz\nfn fuzz_w() {{ let _ = \"{w}\"; }}\n" if False else
                    f"\nfn fuzz_w_{len(out)}() {{ /*x*/ }}\nstruct Fuzz{len(out)} {{ {w.split('=')[0].strip()} }}\n"
                    if ":" in w and "=" not in w else
                    f"\nfn fuzz_w_{len(out)}(s:&mut S) {{ s.{w}; }}\n"))
    # 3. comment decoys must not satisfy presence (remove real, leave comment)
    out.append(("comment-decoy-default", "crates/bimo-hand/src/executor.rs",
                None))  # special-cased below
    # 4. workflow escapes
    wf_variants = [
        "      - run: cargo build --features self-test\n",
        "      - run: cargo build --features=self-test\n",
        "      - run: cargo build --all-features\n",
        "      - run: cargo test --features supervisor-bin,self-test\n",
        "        features: self-test\n",
    ]
    for w in wf_variants:
        out.append(("workflow-escape", ".github/workflows/integration-register.yml", w))
    # marker forgery in another workflow
    out.append(("marker-forgery", ".github/workflows/secret-scan.yml",
                "      - run: cargo build --features self-test # positive-control-only\n"))
    # 5. feature-graph escapes
    for feat in ["default", "supervisor-bin", "drill-helpers", "prod"]:
        out.append(("feature-escape", "crates/bimo-hand/Cargo.toml", feat))
    # 6. alias / UFCS / re-export shapes
    for shape in ["use bimo_hand::executor::enable_execution;\n",
                  "fn f(c:&mut HandConfig){ HandConfig::enable_execution(c); }\n",
                  "pub use crate::executor::enable_execution as go;\n",
                  "fn f(){ let _ = EnableGate::enabled_for_self_test(); }\n"]:
        out.append(("alias-ufcs", "crates/bimo-hand/src/caller.rs", "\n" + shape))
    out.append(("second-marker", ".github/workflows/integration-register.yml",
                "          cargo build --release --locked -p bimo-hand --features self-test --bin bimo-hand-self-test # positive-control-only\n"))
    out.append(("yaml-escape", ".github/workflows/evil.yaml",
                "name: x\non: push\njobs:\n  j:\n    steps:\n      - run: cargo build --features self-test\n"))
    out.append(("rustflags-escape", ".github/workflows/integration-register.yml",
                "          RUSTFLAGS='--cfg feature=\"self-test\"' cargo build\n"))
    out.append(("config-token-free", "crates/bimo-hand/config.json",
                '{"exec_enabled": true}\n'))
    out.append(("all-features-extra", ".github/workflows/windows-hand.yml",
                "        run: cargo build --all-features --bin bimo-hand-supervisor\n"))
    # 7. presence-removal / structural mutants (Council 253 survivor S2:
    # every checker rule must have a mutant family that triggers it)
    R=lambda old,new: ("replace-all",old,new)
    out += [
      ("remove-default","crates/bimo-hand/src/executor.rs",R("exec_enabled: false","exec_enabled: fals")),
      ("ungate-enable","crates/bimo-hand/src/executor.rs",R('#[cfg(any(test, feature = "self-test"))]\n    pub fn enable_execution','pub fn enable_execution')),
      ("rename-enable-def","crates/bimo-hand/src/executor.rs",R("pub fn enable_execution","pub fn enable_execution_x")),
      ("second-enable-def","crates/bimo-hand/src/caller.rs","\npub fn enable_execution() {}\n"),
      ("brakes-assert-remove","crates/bimo-hand/src/bin/brakes_drill.rs",R("assert!(!EXEC_ENABLED","assert!(EXEC_ENABLED")),
      ("build-rs","crates/bimo-hand/build.rs","fn main() {}\n"),
      ("workspace-unify","Cargo.toml",'bimo-hand = { path = "crates/bimo-hand", features = ["self-test"] }\n'),
      ("crate-unify","crates/bimo-eye/Cargo.toml",'[dependencies]\nbimo-hand = { path = "../bimo-hand", features = ["self-test"] }\n'),
      ("caller-test-remove","crates/bimo-hand/src/caller.rs",R("attempt_production_lease()","attempt_production_lease_x()")),
      ("lease-value","crates/bimo-hand/src/caller.rs",R('"production_lease_minting": "disabled_shadow_only"','"production_lease_minting": "enabled_shadow"')),
      ("mint-refusal-remove","crates/bimo-hand/src/caller.rs",R("production_mint_disabled_shadow_only_council182","production_mint_x")),
      ("ungate-enabled-for","crates/bimo-hand/src/enable.rs",R('#[cfg(any(test, feature = "self-test"))]\n    pub fn enabled_for_self_test','pub fn enabled_for_self_test')),
      ("gate-store-true","crates/bimo-hand/src/enable.rs","\nfn fuzz_store(g:&EnableGate){ g.enabled.store(true, std::sync::atomic::Ordering::SeqCst); }\n"),
      ("cargo-config-cfg",".cargo/config.toml",'[build]\nrustflags = ["--cfg", "feature=\\"self-test\\""]\n'),
      ("cfg-attr","crates/bimo-hand/src/caller.rs",'\n#[cfg_attr(feature = "self-test", path = "x.rs")]\nmod fuzz_m;\n'),
      ("include-escape","crates/bimo-hand/src/caller.rs",'\ninclude!("fuzz_escape.rs");\n'),
      ("default-false-suffix","crates/bimo-hand/src/executor.rs",R("exec_enabled: false,","exec_enabled: false_x,")),
      ("brakes-assert-suffix","crates/bimo-hand/src/bin/brakes_drill.rs",R("assert!(!EXEC_ENABLED,","assert!(!EXEC_ENABLED_X,")),
      ("mint-token-suffix","crates/bimo-hand/src/caller.rs",R("production_mint_disabled_shadow_only_council182\"","production_mint_disabled_shadow_only_council182_x\"")),
      ("outside-hand-ref","crates/bimo-eye/src/lib.rs","pub fn fuzz(){ let _ = enable_execution; }\n"),
      ("gate-cap-duplicate","crates/bimo-hand/src/guardian.rs","\npub const CHAIN_MAX_BYTES: u64 = 1;\n"),
      ("gate-cap-literal","crates/bimo-hand/src/caller.rs","\nfn fuzz_cap() -> u64 { 32 * 1024 * 1024 }\n"),
      ("product-constant-comment","crates/bimo-hand/src/caller.rs","\n// vlc product constant mutant (cycle 468)\n"),
    ]
    rng.shuffle(out)
    return out


def apply(fake: pathlib.Path, kind: str, rel: str, payload):
    p = fake / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, tuple) and payload[0] == "replace-all":
        text = p.read_text()
        if payload[1] not in text:
            raise AssertionError(f"mutant {kind}: anchor {payload[1]!r} absent in {rel} (stale mutant, fail loud)")
        p.write_text(text.replace(payload[1], payload[2]))
    elif kind == "comment-decoy-default":
        text = p.read_text()
        p.write_text(text.replace("exec_enabled: false",
                                  "exec_enabled: true // exec_enabled: false", 1))
    elif kind == "feature-escape":
        text = p.read_text()
        if f"{payload} = []" in text:
            p.write_text(text.replace(f"{payload} = []", f'{payload} = ["self-test"]', 1))
        elif payload == "default":
            p.write_text(text.replace("[features]", '[features]\ndefault = ["self-test"]', 1))
        else:
            with p.open("a") as fh:
                fh.write(f'\n[features]\n{payload} = ["self-test"]\n')
    else:
        with p.open("a") as fh:
            fh.write(payload)


def main() -> int:
    muts = variants()
    from collections import Counter
    fam = Counter(k for k, _, _ in muts)
    FAMILY_FLOORS = {"prod-call": 10, "flag-write": 5, "workflow-escape": 3,
                     "feature-escape": 4, "alias-ufcs": 3}
    for k, floor in FAMILY_FLOORS.items():
        if fam.get(k, 0) < floor:
            print(f"mutant fuzz: family {k} count {fam.get(k,0)} < floor {floor} (council 252)")
            return 1
    print("mutant families:", dict(sorted(fam.items())))
    if len(muts) < FLOOR:
        print(f"mutant fuzz: generated {len(muts)} < floor {FLOOR} (silent shrink, fail)")
        return 1
    killed = 0
    survivors = []
    with tempfile.TemporaryDirectory() as td:
        fake = pathlib.Path(td)
        shutil.copytree(ROOT / "crates" / "bimo-hand", fake / "crates" / "bimo-hand",
                        ignore=shutil.ignore_patterns("target"))
        shutil.copytree(ROOT / ".github" / "workflows", fake / ".github" / "workflows")
        (fake / "integration").mkdir()
        for f in ("registry.json", "executed-manifest.json"):
            shutil.copy(ROOT / "integration" / f, fake / "integration")
        if safety.check(fake) != []:
            print("mutant fuzz: clean tree not clean:", safety.check(fake))
            return 1
        originals = {}
        for kind, rel, payload in muts:
            p = fake / rel
            if rel not in originals:
                originals[rel] = p.read_text() if p.is_file() else None
            apply(fake, kind, rel, payload)
            errs = safety.check(fake)
            if errs:
                killed += 1
            else:
                survivors.append((kind, rel, payload))
            if originals[rel] is None:
                p.unlink(missing_ok=True)
            else:
                p.write_text(originals[rel])
        if safety.check(fake) != []:
            print("mutant fuzz: restored tree not clean")
            return 1
    rate = killed / len(muts) * 100 if muts else 0
    print(f"checker mutant fuzz: generated={len(muts)} killed={killed} "
          f"survivors={len(survivors)} kill_rate={rate:.1f}% seed={SEED}")
    for s in survivors:
        print(" SURVIVOR:", s)
    return 0 if not survivors else 1


if __name__ == "__main__":
    raise SystemExit(main())
