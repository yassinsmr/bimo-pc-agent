#!/usr/bin/env python3
"""Mechanical installer-exclusion check (council 224 / 222-4): no packaging,
workflow, or build file may reference tools/authenticity-t1t5. There is no
installer yet; when one lands, this check must list its inputs instead."""
import os, sys
root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
hits = []
for dirpath, dirs, files in os.walk(root):
    dirs[:] = [d for d in dirs if d not in (".git", "target", "__pycache__")]
    rel = os.path.relpath(dirpath, root)
    if rel.startswith(os.path.join("tools", "authenticity-t1t5")):
        continue
    for name in files:
        path = os.path.join(dirpath, name)
        try:
            text = open(path, encoding="utf-8", errors="strict").read()
        except (UnicodeDecodeError, OSError):
            continue
        if "authenticity-t1t5" in text:
            hits.append(os.path.relpath(path, root))
for h in hits: print("FAIL referenced by", h)
print("PASS installer-exclusion" if not hits else f"FAIL {len(hits)} reference(s)")
sys.exit(1 if hits else 0)
