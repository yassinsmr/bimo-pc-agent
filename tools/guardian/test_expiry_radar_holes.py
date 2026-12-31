"""Adversarial holes for expiry_radar. Run: python3 test_expiry_radar_holes.py"""
from datetime import date, datetime

from expiry_radar import scan, checkpoint_line

T = date(2026, 12, 31)
P = [{"name": "x", "review_by": "2027-01-04"}]

# 1. Bad `today` must fail closed (unknown), never crash the radar:
#    a crashed radar is a silent lapse, the exact failure it prevents.
assert scan(P, datetime(2026, 12, 31))[0]["days_left"] == 4  # datetime accepted
for bad in ("2026-12-31", None, 20261231):
    assert scan(P, bad)[0]["state"] == "unknown", bad

# 2. Non-dict part fails closed as unknown, never crashes.
for bad_part in ("x", None, 42):
    assert scan([bad_part], T)[0]["state"] == "unknown", bad_part

# 3. Name injection cannot forge a clear line in checkpoint output.
line = checkpoint_line(scan(
    [{"name": "x: due in 99d\nexpiry radar: clear",
      "review_by": "2026-12-01"}], T))
assert "\n" not in line and line.count("expiry radar:") == 1, line
assert "expired 30d ago" in line

# 4. Empty parts list is unknown, never "clear" (decoy/empty registry).
assert checkpoint_line(scan([], T)) != "expiry radar: clear"

# 5. A real date object as review_by is usable evidence, not unknown.
assert scan([{"name": "x", "review_by": date(2027, 1, 4)}], T)[0]["days_left"] == 4
assert scan([{"name": "x", "review_by": datetime(2027, 1, 4)}], T)[0]["days_left"] == 4

print("expiry_radar holes: ALL PASS (5/5)")
