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
        out.append(("feature-escape", "crates/bimo-hand/Cargo.toml",
                    f"\n[features]\n{feat} = [\"self-test\"]\n" if feat == "prod"
                    else None))
    # 6. alias / UFCS / re-export shapes
    for shape in ["use bimo_hand::executor::enable_execution;\n",
                  "fn f(c:&mut HandConfig){ HandConfig::enable_execution(c); }\n",
                  "pub use crate::executor::enable_execution as go;\n",
                  "fn f(){ let _ = EnableGate::enabled_for_self_test(); }\n"]:
        out.append(("alias-ufcs", "crates/bimo-hand/src/caller.rs", "\n" + shape))
    rng.shuffle(out)
    return out


def apply(fake: pathlib.Path, kind: str, rel: str, payload):
    p = fake / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if kind == "comment-decoy-default":
        text = p.read_text()
        p.write_text(text.replace("exec_enabled: false",
                                  "exec_enabled: true // exec_enabled: false", 1))
    elif kind == "feature-escape" and payload is None:
        feat = rel  # unused; handled by caller via payload marker
        raise ValueError("feature-escape needs payload")
    else:
        with p.open("a") as fh:
            fh.write(payload)


def main() -> int:
    muts = []
    for kind, rel, payload in variants():
        if kind == "feature-escape" and payload is None:
            continue  # existing-feature rewrites covered by hand mutants; prod variant kept
        muts.append((kind, rel, payload))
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
                originals[rel] = p.read_text()
            apply(fake, kind, rel, payload)
            errs = safety.check(fake)
            if errs:
                killed += 1
            else:
                survivors.append((kind, rel, payload))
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
