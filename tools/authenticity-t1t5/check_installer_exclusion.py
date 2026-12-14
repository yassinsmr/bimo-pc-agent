#!/usr/bin/env python3
"""Mechanical installer-exclusion check (council 224 / 222-4): no packaging,
workflow, or build file may reference tools/authenticity-t1t5. There is no
installer yet; when one lands, this check must list its inputs instead."""
import os, sys
root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Exactly one named exception (council 224 idea I1): the test-only CI
# workflow that runs this tool's checks. It has contents:read, no artifact
# or push sink, and ships nothing. Any other reference still fails.
ALLOWED = {os.path.join(".github", "workflows", "authenticity-t1t5.yml"),
           # Egress inventory entry naming that workflow (classification
           # record only; it packages and ships nothing).
           os.path.join("scripts", "publish-egress-inventory.json")}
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
        if "authenticity-t1t5" in text and os.path.relpath(path, root) not in ALLOWED:
            hits.append(os.path.relpath(path, root))
for h in hits: print("FAIL referenced by", h)
print("PASS installer-exclusion" if not hits else f"FAIL {len(hits)} reference(s)")
sys.exit(1 if hits else 0)
