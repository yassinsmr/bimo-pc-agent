"""Adversarial holes in registry_radar, failing first 2026-12-31.

Each case must fail closed (attention / unreadable), never clear,
never crash, never forge a second checkpoint line.
Run: python3 test_registry_radar_holes.py
"""
import json
import os
import tempfile
from datetime import date, datetime

from registry_radar import checkpoint_line_from_registry, main

TODAY = date(2026, 12, 31)
checks = 0


def check(cond, label):
    global checks
    checks += 1
    assert cond, label


def write_registry(obj):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return path


# 1. Conflicting dual dates: far review_date must not hide an
# expired review_by (or the reverse) behind a clear line.
dual = write_registry({"orphan_burn": [
    {"subject": "secure-link", "review_date": "2027-06-01",
     "review_by": "2026-12-01"}]})
line = checkpoint_line_from_registry(dual, TODAY)
check(line != "expiry radar: clear" and "unknown" in line,
      f"conflicting dual dates fail closed, got {line!r}")

# 2. Duplicate evasion by case / zero-width character.
for variant in ("Secure-Link", "secure-link\u200b", "secure-link\ufeff"):
    dup = write_registry({"orphan_burn": [
        {"subject": "secure-link", "review_date": "2027-06-01"},
        {"subject": variant, "review_date": "2027-06-01"}]})
    line = checkpoint_line_from_registry(dup, TODAY)
    check("duplicate" in line and line != "expiry radar: clear",
          f"duplicate variant {variant!r} fails closed, got {line!r}")

# 3. Name injection: newline/semicolon in a subject must not forge
# extra checkpoint lines or a fake clear segment.
evil = write_registry({"orphan_burn": [
    {"subject": "x\n expiry radar: clear; y",
     "review_date": "2026-12-01"}]})
line = checkpoint_line_from_registry(evil, TODAY)
check("\n" not in line and "expiry radar: clear" not in line
      and ";" not in line,
      f"name injection sanitised, got {line!r}")

# 4. today as datetime / string must not crash the checkpoint.
clear = write_registry({"orphan_burn": [
    {"subject": "secure-link", "review_date": "2027-06-01"}]})
line = checkpoint_line_from_registry(clear, datetime(2026, 12, 31, 9, 0))
check(line == "expiry radar: clear",
      f"datetime today accepted as its date, got {line!r}")
line = checkpoint_line_from_registry(clear, "2026-12-31")
check("REGISTRY UNREADABLE" in line,
      f"string today fails closed, no crash, got {line!r}")

# 5. Empty orphan_burn with one far dated part must not print clear:
# the renewed entries could have been deleted, leaving a decoy.
decoy = write_registry({
    "parts": [{"name": "voice", "review_date": "2027-06-01"}],
    "orphan_burn": []})
line = checkpoint_line_from_registry(decoy, TODAY)
check("REGISTRY UNREADABLE" in line,
      f"empty orphan_burn never clear, got {line!r}")
check(main(["registry_radar.py", decoy, "2026-12-31"]) == 3,
      "empty orphan_burn exit code 3")

print(f"registry_radar holes: ALL PASS ({checks} checks)")
