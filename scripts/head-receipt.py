#!/usr/bin/env python3
"""One-command exact-head receipt (council 323 survivor).

Consumer: every project cycle's dev log. Prints ONE line:
head=<sha7> ci=<verdict> workflows=<name:conclusion,...>
manifest_floor=<n> — reusing the exact-head classifier, never a
second implementation. Unknown/pending/red are printed as such;
this script never renders an unverified head as green.
Exit mirrors classifier: 0 green, 1 red, 2 pending, 3 unknown.
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load_classifier():
    spec = importlib.util.spec_from_file_location(
        "ci_head_classifier", os.path.join(HERE, "ci-head-classifier.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def manifest_floor(root=ROOT):
    try:
        with open(os.path.join(root, "integration",
                               "executed-manifest.json"),
                  encoding="utf-8") as f:
            return json.load(f).get("floor")
    except (OSError, ValueError):
        return None


def receipt_line(sha, verdict, lines, floor):
    workflows = ",".join(
        line.replace(": ", "=").replace("/", ":")
        for line in lines if ": " in line and "/" in line)
    return (f"head={sha[:7]} ci={verdict} "
            f"workflows={workflows or 'none'} manifest_floor={floor}")


def selftest():
    line = receipt_line("abcdef1234567", "green",
                        ["Integration Register: completed/success"], 49)
    assert line == ("head=abcdef1 ci=green "
                    "workflows=Integration Register=completed:success "
                    "manifest_floor=49"), line
    assert "ci=unknown" in receipt_line("abcdef1", "unknown", [], None)
    assert isinstance(manifest_floor(), int)
    print("head_receipt_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    if "--head" not in argv:
        print("head=unknown ci=unknown workflows=none manifest_floor="
              f"{manifest_floor()}")
        return 3
    sha = argv[argv.index("--head") + 1]
    repo = argv[argv.index("--repo") + 1] if "--repo" in argv \
        else "yassinsmr/bimo-pc-agent"
    clf = load_classifier()
    runs, err = clf.fetch_runs(repo, sha)
    if runs is None:
        print(receipt_line(sha, "unknown", [], manifest_floor())
              + f" error={err}")
        return 3
    verdict, lines = clf.classify(runs)
    print(receipt_line(sha, verdict, lines, manifest_floor()))
    return {"green": 0, "red": 1, "pending": 2, "unknown": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
