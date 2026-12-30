"""Tests for registry_radar. Run: python3 test_registry_radar.py

Acceptance: the radar reads the real registry shape itself; an
unreadable or empty registry never prints clear; a missing date or a
duplicated subject is attention, never dropped.
"""
import json
import os
import tempfile
from datetime import date

from registry_radar import (
    RegistryUnreadable, load_parts, checkpoint_line_from_registry, main,
)

TODAY = date(2026, 12, 30)
checks = 0


def check(cond, label):
    global checks
    checks += 1
    assert cond, label


def write_registry(obj):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh)
    return path


def unreadable(path):
    try:
        load_parts(path)
    except RegistryUnreadable:
        return True
    return False


# Real registry shape: three renewed parts due 2027-01-04 (5 days),
# third subject carries its arrow name exactly as written.
real = write_registry({
    "parts": [{"name": "guardian", "status": "built"}],
    "orphan_burn": [
        {"subject": "secure-link", "review_date": "2027-01-04"},
        {"subject": "arrival-package", "review_date": "2027-01-04"},
        {"subject": "summary-gate->glass-island",
         "review_date": "2027-01-04"},
    ],
})
parts = load_parts(real)
check([p["name"] for p in parts] == [
    "secure-link", "arrival-package", "summary-gate->glass-island"],
    "subjects read verbatim, undated parts ignored")
line = checkpoint_line_from_registry(real, TODAY)
check("secure-link: due in 5d" in line, "due in 5d named")
check("summary-gate->glass-island: due in 5d" in line,
      "arrow subject named, not hand-shortened")
check(main(["registry_radar.py", real, "2026-12-30"]) == 2,
      "attention exit code")

# A dated parts[] entry joins the radar without code changes.
dated_part = write_registry({
    "parts": [{"name": "voice", "review_date": "2026-12-29"}],
    "orphan_burn": [{"subject": "secure-link",
                     "review_date": "2027-03-01"}],
})
line = checkpoint_line_from_registry(dated_part, TODAY)
check("voice: expired 1d ago" in line, "dated part scanned")
check("secure-link" not in line, "far part stays quiet")

# All far future: the only road to clear.
clear = write_registry({"orphan_burn": [
    {"subject": "secure-link", "review_date": "2027-03-01"}]})
check(checkpoint_line_from_registry(clear, TODAY)
      == "expiry radar: clear", "clear only on a read, dated source")
check(main(["registry_radar.py", clear, "2026-12-30"]) == 0,
      "clear exit code")

# Fail closed: nothing unreadable ever prints clear.
check(unreadable("/nonexistent/registry.json"), "missing file")
check(unreadable(write_registry("{not json")), "malformed json")
check(unreadable(write_registry([1, 2])), "registry not an object")
check(unreadable(write_registry({"parts": []})),
      "missing orphan_burn")
check(unreadable(write_registry({"orphan_burn": "soon"})),
      "orphan_burn not a list")
check(unreadable(write_registry({"orphan_burn": ["secure-link"]})),
      "entry not an object")
check(unreadable(write_registry({"orphan_burn": []})),
      "empty registry is not clear")
line = checkpoint_line_from_registry("/nonexistent/registry.json", TODAY)
check("REGISTRY UNREADABLE" in line and "clear" not in line.split("--")[0],
      "unreadable line screams, never clear")
check(main(["registry_radar.py", "/nonexistent/registry.json",
            "2026-12-30"]) == 3, "unreadable exit code")

# Missing date / missing subject / duplicate: attention, not dropped.
gaps = write_registry({"orphan_burn": [
    {"subject": "no-date"},
    {"review_date": "2027-01-04"},
    {"subject": "secure-link", "review_date": "2027-01-04"},
    {"subject": "secure-link", "review_date": "2027-06-01"},
]})
line = checkpoint_line_from_registry(gaps, TODAY)
check("no-date: review date unknown" in line, "missing date unknown")
check("<unnamed>: due in 5d" in line, "missing subject still scanned")
check("secure-link (duplicate): review date unknown" in line,
      "duplicate subject fails closed")
check("clear" not in line, "gaps never clear")

# Holes closed 2026-12-30 23:35 checkpoint, each proven failing first:
# a far-future typo year printed clear; a whitespace-padded duplicate
# evaded the duplicate check; a bad CLI date raised a traceback.
far = write_registry({"orphan_burn": [
    {"subject": "typo-year", "review_date": "2127-01-04"}]})
line = checkpoint_line_from_registry(far, TODAY)
check("typo-year: review date unknown" in line,
      "far-future typo fails closed, never clear")
check(main(["registry_radar.py", far, "2026-12-30"]) == 2,
      "far-future typo exit code")
ws = write_registry({"orphan_burn": [
    {"subject": "secure-link", "review_date": "2027-06-01"},
    {"subject": " secure-link ", "review_date": "2027-01-04"}]})
line = checkpoint_line_from_registry(ws, TODAY)
check("secure-link (duplicate): review date unknown" in line,
      "whitespace duplicate still fails closed")
check(main(["registry_radar.py", clear, "30-12-2026"]) == 3,
      "bad CLI date exits 3, no traceback")

print(f"registry_radar: ALL PASS ({checks} checks)")
print(checkpoint_line_from_registry(real, TODAY))
