#!/usr/bin/env python3
"""Rule -> mutant coverage ledger (Council 253 survivor S2).

Auto-generated, never hand-maintained: rule templates are extracted by AST
from check-safety-invariants.check() errors.append(...) calls; every mutant
from check-checker-mutant-fuzz is applied to a temp tree and the checker
errors it triggers are matched back to templates. CI fails if any checker
rule has no mutant family triggering it, if the rule count shrinks below
the floor, or if a mutant survives. Consumer: future cycles adding a rule
must add its mutant in the same change.
"""
import ast
import importlib.util
import json
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULE_FLOOR = 36


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rule_templates() -> list[str]:
    src = (ROOT / "scripts" / "check-safety-invariants.py").read_text()
    tree = ast.parse(src)
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "check":
            for n in ast.walk(node):
                if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                        and n.func.attr == "append" and n.args):
                    a = n.args[0]
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        out.append(a.value)
                    elif isinstance(a, ast.JoinedStr):
                        out.append("".join(
                            v.value if isinstance(v, ast.Constant) else "{}"
                            for v in a.values))
    return out


def template_rx(t: str):
    return re.compile("^" + re.escape(t).replace(re.escape("{}"), ".+?") + "$")


def main() -> int:
    templates = rule_templates()
    if len(templates) < RULE_FLOOR:
        print(f"ledger: rule templates {len(templates)} < floor {RULE_FLOOR} "
              "(silent rule shrink, fail)")
        return 1
    manifest = json.loads((ROOT / "integration" / "rule-manifest.json").read_text())
    if manifest.get("rules") != templates:
        print("ledger: rule identity drift vs integration/rule-manifest.json "
              "(added/removed/renamed/weakened rule needs reviewed manifest diff)")
        return 1
    if len(set(templates)) != len(templates):
        print("ledger: duplicate rule templates (ambiguous mapping, fail)")
        return 1
    fuzz = load("fuzz", "scripts/check-checker-mutant-fuzz.py")
    safety = fuzz.safety
    rxs = [(t, template_rx(t)) for t in templates]
    ledger = {t: set() for t in templates}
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
            print("ledger: clean tree not clean:", safety.check(fake))
            return 1
        originals = {}
        for kind, rel, payload in fuzz.variants():
            p = fake / rel
            if rel not in originals:
                originals[rel] = p.read_text() if p.is_file() else None
            fuzz.apply(fake, kind, rel, payload)
            errs = safety.check(fake)
            if not errs:
                survivors.append(kind)
            for e in errs:
                matched = [t for t, rx in rxs if rx.match(e)]
                if not matched:
                    print(f"ledger: checker error matches no rule template: {e!r}")
                    return 1
                for t in matched:
                    ledger[t].add(kind)
            if originals[rel] is None:
                p.unlink(missing_ok=True)
                # prune dirs created only for this mutant (e.g. crates/bimo-eye)
                d = p.parent
                while d != fake and d.is_dir() and not any(d.iterdir()):
                    d.rmdir()
                    d = d.parent
            else:
                p.write_text(originals[rel])
        if safety.check(fake) != []:
            print("ledger: restored tree not clean")
            return 1
    uncovered = [t for t in templates if not ledger[t]]
    print(json.dumps({t: sorted(ledger[t]) for t in templates},
                     indent=1, ensure_ascii=False))
    print(f"rule-mutant ledger: rules={len(templates)} "
          f"covered={len(templates) - len(uncovered)} uncovered={len(uncovered)} "
          f"survivors={len(survivors)}")
    for t in uncovered:
        print(" UNCOVERED RULE:", t)
    for k in survivors:
        print(" SURVIVOR:", k)
    return 0 if not uncovered and not survivors else 1


if __name__ == "__main__":
    raise SystemExit(main())
