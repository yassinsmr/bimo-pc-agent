#!/usr/bin/env python3
"""Public-surface guard (idea 5, council 45) — built cycle 94, NOT activated.

Scans a git ref of the PUBLIC repo for split-clause code: execution
(hand), link, auth code and security threat-model docs. The split clause
(flaw-hunt council 2026-11-24, condition 1, approved by Yassin) says none
of this code may live in the public repo; the hand crate is already on
public main, so this guard reports an OPEN debt until the split moves it
to bimo-pc-agent-private.

Rules (council 45 synthesis):
- Build in cycle 94; activate ONLY AFTER this merge, never before
  (otherwise it would block the merge itself).
- An allowlist explicitly permits delete/move commits DURING the split
  itself (paths listed there are exempted, and reported separately).

Usage:
  public-surface-guard.py [--repo PATH] [--ref REF]
      [--patterns FILE] [--allowlist FILE] [--mode report|enforce]
      [--out JSON_PATH]

Exit codes: report mode always 0 (prints DEBT-OPEN or CLEAN);
enforce mode exits 1 when non-exempt guarded files are present.
"""
import argparse
import fnmatch
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_PATTERNS = HERE / "public-surface-guard-patterns.txt"


def load_patterns(path):
    patterns = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def load_allowlist(path):
    if not path:
        return set()
    allowed = set()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            allowed.add(line)
    return allowed


def is_guarded(path, patterns):
    for pat in patterns:
        if pat.endswith("/"):
            if path.startswith(pat):
                return pat
        elif fnmatch.fnmatchcase(path, pat):
            return pat
    return None


def list_files(repo, ref):
    out = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", ref],
        capture_output=True, text=True, check=True,
    )
    return [l for l in out.stdout.splitlines() if l]


def main():
    ap = argparse.ArgumentParser(description="Public-surface guard")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--ref", default="origin/main")
    ap.add_argument("--patterns", default=str(DEFAULT_PATTERNS))
    ap.add_argument("--allowlist", default=None)
    ap.add_argument("--mode", choices=["report", "enforce"], default="report")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    patterns = load_patterns(args.patterns)
    allowlist = load_allowlist(args.allowlist)
    files = list_files(args.repo, args.ref)

    guarded = []
    exempted = []
    for f in files:
        pat = is_guarded(f, patterns)
        if pat is None:
            continue
        if f in allowlist:
            exempted.append({"path": f, "pattern": pat})
        else:
            guarded.append({"path": f, "pattern": pat})

    status = "DEBT-OPEN" if guarded else "CLEAN"
    report = {
        "ref": args.ref,
        "status": status,
        "guarded_count": len(guarded),
        "exempted_count": len(exempted),
        "guarded": guarded,
        "exempted": exempted,
    }
    print(f"ref: {args.ref}")
    print(f"status: {status}")
    print(f"guarded files: {len(guarded)}")
    for g in guarded:
        print(f"  GUARDED {g['path']}  (pattern: {g['pattern']})")
    print(f"exempted by allowlist: {len(exempted)}")
    for e in exempted:
        print(f"  EXEMPT  {e['path']}  (pattern: {e['pattern']})")
    if args.out:
        Path(args.out).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"report written: {args.out}")
    if args.mode == "enforce" and guarded:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
