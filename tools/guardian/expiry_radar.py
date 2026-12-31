"""Seven-day review-expiry radar for registry parts.

Council condition (2026-12-30, route two): a seven-day expiry radar joins
the checkpoint line, so a part's review date never lapses unseen again
(the 2026-12-28 expiry that turned CI red was caught only after the fact).

Pure logic, no I/O: the caller supplies parts as dicts with at least
{"name": str, "review_by": "YYYY-MM-DD"} and today's date. A part with a
missing or unparseable review date fails closed: it is reported as
"unknown" and counts as needing attention, never silently OK.
"""
from datetime import date, datetime
import re

RADAR_DAYS = 7
# A review date implausibly far out is a typo (2127 for 2027), not a
# plan: it would print "clear" for a century -- the exact silent
# lapse this radar exists to prevent. Fail closed as unknown.
MAX_HORIZON_DAYS = 370


def scan(parts, today):
    """Return one row per part: name, review_by, days_left, state.

    state is "expired" (days_left < 0), "due_soon" (0..RADAR_DAYS),
    "ok" (> RADAR_DAYS), or "unknown" (no usable date, fail closed).
    Rows are sorted most urgent first: expired, unknown, due_soon, ok.
    """
    if isinstance(today, datetime):
        today = today.date()
    today_ok = isinstance(today, date)
    rows = []
    for part in parts:
        if not isinstance(part, dict):
            rows.append({"name": "<unnamed>", "review_by": None,
                         "days_left": None, "state": "unknown"})
            continue
        name = part.get("name", "<unnamed>")
        raw = part.get("review_by")
        if not today_ok:
            rows.append({"name": name, "review_by": raw,
                         "days_left": None, "state": "unknown"})
            continue
        if isinstance(raw, datetime):
            review_by = raw.date()
        elif isinstance(raw, date):
            review_by = raw
        else:
            try:
                review_by = date.fromisoformat(raw)
            except (TypeError, ValueError):
                rows.append({"name": name, "review_by": raw,
                             "days_left": None, "state": "unknown"})
                continue
        days_left = (review_by - today).days
        if days_left > MAX_HORIZON_DAYS:
            rows.append({"name": name, "review_by": raw,
                         "days_left": None, "state": "unknown"})
            continue
        if days_left < 0:
            state = "expired"
        elif days_left <= RADAR_DAYS:
            state = "due_soon"
        else:
            state = "ok"
        rows.append({"name": name, "review_by": raw,
                     "days_left": days_left, "state": state})
    rank = {"expired": 0, "unknown": 1, "due_soon": 2, "ok": 3}
    rows.sort(key=lambda r: (rank[r["state"]],
                             r["days_left"] if r["days_left"] is not None else 0))
    return rows


def attention(rows):
    """Rows the checkpoint line must name: anything not plainly ok."""
    return [r for r in rows if r["state"] != "ok"]


def checkpoint_line(rows):
    """One line for the checkpoint reminder; foreign names stay isolated
    by the caller, this returns plain data text only."""
    if not rows:
        return "expiry radar: no parts (unknown)"
    hot = attention(rows)
    if not hot:
        return "expiry radar: clear"
    bits = []
    for r in hot:
        _n = str(r["name"])
        r = dict(r, name=_n if _n == "<unnamed>" else
                 re.sub(r"[^A-Za-z0-9_.> ()-]+", "-", _n).strip("-") or "<unnamed>")
        if r["state"] == "unknown":
            bits.append(f"{r['name']}: review date unknown")
        elif r["state"] == "expired":
            bits.append(f"{r['name']}: expired {-r['days_left']}d ago")
        else:
            bits.append(f"{r['name']}: due in {r['days_left']}d")
    return "expiry radar: " + "; ".join(bits)
