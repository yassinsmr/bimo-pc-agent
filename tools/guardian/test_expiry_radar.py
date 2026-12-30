"""Tests for expiry_radar. Run: python3 test_expiry_radar.py"""
from datetime import date

from expiry_radar import scan, attention, checkpoint_line

TODAY = date(2026, 12, 30)
PARTS = [
    {"name": "secure-link", "review_by": "2027-01-04"},        # due in 5
    {"name": "arrival-package", "review_by": "2027-01-04"},    # due in 5
    {"name": "summary-gate", "review_by": "2027-01-04"},       # due in 5
    {"name": "old-part", "review_by": "2026-12-28"},           # expired 2d
    {"name": "far-part", "review_by": "2027-03-01"},           # ok
    {"name": "no-date", "review_by": None},                    # unknown
    {"name": "bad-date", "review_by": "soon"},                 # unknown
    {"name": "edge-seven", "review_by": "2027-01-06"},         # due in 7
    {"name": "edge-eight", "review_by": "2027-01-07"},         # ok
]

rows = scan(PARTS, TODAY)
by_name = {r["name"]: r for r in rows}

assert by_name["secure-link"]["state"] == "due_soon"
assert by_name["secure-link"]["days_left"] == 5
assert by_name["old-part"]["state"] == "expired"
assert by_name["old-part"]["days_left"] == -2
assert by_name["far-part"]["state"] == "ok"
assert by_name["no-date"]["state"] == "unknown"
assert by_name["bad-date"]["state"] == "unknown"
assert by_name["edge-seven"]["state"] == "due_soon"
assert by_name["edge-eight"]["state"] == "ok"

# Most urgent first: expired before unknown before due_soon before ok.
states = [r["state"] for r in rows]
assert states == sorted(states, key=["expired", "unknown", "due_soon", "ok"].index)

hot = attention(rows)
assert {r["name"] for r in hot} == {
    "secure-link", "arrival-package", "summary-gate", "old-part",
    "no-date", "bad-date", "edge-seven",
}

line = checkpoint_line(rows)
assert "old-part: expired 2d ago" in line
assert "secure-link: due in 5d" in line
assert "no-date: review date unknown" in line
assert "far-part" not in line

assert checkpoint_line(scan([{"name": "x", "review_by": "2027-06-01"}], TODAY)) \
    == "expiry radar: clear"

print("expiry_radar: ALL PASS (9 parts, 7 need attention)")
print(line)
