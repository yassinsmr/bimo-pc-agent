#!/usr/bin/env python3
"""Lifecycle invariant checker (council 178 condition 3, cycle 377).

Reads hand-self-test.json and validates every request lifecycle:
- terminal is exactly "started" xor "never-started";
- started  => never_started_reason is null AND a started event exists;
- never-started => reason is a non-empty string AND no started event;
- event order is legal (rank sequence non-decreasing, picked_up or
  recording_latch first, permit before launch/started, result_observed
  after any permit/launch/stop_bypass);
- since_pickup_ms is non-decreasing across events.

Usage: check-lifecycle-invariants.py hand-self-test.json
       check-lifecycle-invariants.py --self-test
Exit 0 = all invariants hold; 1 = violation (named); 2 = unreadable.
"""
import json
import sys

# Legal order ranks. Events sharing a rank may repeat/interleave.
RANKS = {
    "recording_latch": 0,
    "picked_up": 1,
    "stale_stop_decision": 2,
    "capture_before": 3,
    "stop_bypass_decision": 4,
    "stop_bypass": 5,
    "permit": 6,
    "launch": 7,
    "started": 8,
    "result_observed": 9,
    "capture_after": 10,
    "persistence_scan": 11,
}


def check_entry(rid, entry):
    errs = []
    terminal = entry.get("terminal")
    reason = entry.get("never_started_reason")
    events = entry.get("events")
    if not isinstance(events, list) or not events:
        return [f"{rid}: events missing or empty"]
    names = [e.get("event") for e in events]
    has_started = "started" in names
    if terminal == "started":
        if reason is not None:
            errs.append(f"{rid}: terminal=started but reason={reason!r} (xor violated)")
        if not has_started:
            errs.append(f"{rid}: terminal=started but no started event")
    elif terminal == "never-started":
        if not isinstance(reason, str) or not reason:
            errs.append(f"{rid}: terminal=never-started but reason={reason!r} (xor violated)")
        if has_started:
            errs.append(f"{rid}: terminal=never-started but started event present")
    else:
        errs.append(f"{rid}: terminal={terminal!r} not in (started, never-started)")
    if names[0] not in ("picked_up", "recording_latch"):
        errs.append(f"{rid}: first event {names[0]!r} not picked_up/recording_latch")
    last_rank = -1
    last_ms = -1
    for e in events:
        name = e.get("event")
        if name not in RANKS:
            errs.append(f"{rid}: unknown event {name!r}")
            continue
        if RANKS[name] < last_rank:
            errs.append(f"{rid}: illegal order {name!r} after rank {last_rank}")
        last_rank = max(last_rank, RANKS[name])
        ms = e.get("since_pickup_ms")
        if isinstance(ms, (int, float)):
            if ms < last_ms:
                errs.append(f"{rid}: since_pickup_ms regressed at {name!r}")
            last_ms = max(last_ms, ms)
    # permit must precede launch/started when both exist.
    for later in ("launch", "started"):
        if later in names and "permit" in names and names.index("permit") > names.index(later):
            errs.append(f"{rid}: permit after {later}")
    return errs


def check_report(report):
    entries = (report.get("request_lifecycles") or {}).get("entries")
    if not isinstance(entries, dict) or not entries:
        return ["request_lifecycles.entries missing or empty"]
    errs = []
    for rid, entry in sorted(entries.items()):
        errs.extend(check_entry(rid, entry))
    return errs


def ev(name, ms):
    return {"event": name, "ts_ms": ms, "since_pickup_ms": ms, "detail": {}}


def self_test():
    good_started = {
        "terminal": "started",
        "never_started_reason": None,
        "events": [ev("picked_up", 0), ev("capture_before", 10), ev("permit", 20),
                   ev("launch", 21), ev("started", 22), ev("result_observed", 100),
                   ev("capture_after", 110), ev("persistence_scan", 111)],
    }
    good_never = {
        "terminal": "never-started",
        "never_started_reason": "permit_refused:delegation_escape_refused:shell-interpreter",
        "events": [ev("picked_up", 0), ev("capture_before", 10), ev("permit", 20),
                   ev("result_observed", 21), ev("capture_after", 30),
                   ev("persistence_scan", 31)],
    }
    bad_cases = {
        "xor-started-with-reason": {**good_started, "never_started_reason": "x"},
        "xor-never-no-reason": {**good_never, "never_started_reason": None},
        "never-with-started-event": {**good_never, "events": good_started["events"]},
        "started-no-started-event": {**good_started, "events": good_never["events"]},
        "illegal-order": {**good_started, "events": [ev("picked_up", 0), ev("started", 1), ev("permit", 2)]},
        "unknown-event": {**good_never, "events": [ev("picked_up", 0), ev("teleported", 1)]},
        "ms-regression": {**good_never, "events": [ev("picked_up", 50), ev("permit", 10)]},
        "terminal-missing": {**good_never, "terminal": None},
    }
    failures = []
    for rid, entry in (("good-started", good_started), ("good-never", good_never)):
        errs = check_entry(rid, entry)
        if errs:
            failures.append(f"self-test {rid} should pass: {errs}")
    for rid, entry in bad_cases.items():
        if not check_entry(rid, entry):
            failures.append(f"self-test {rid} should fail but passed")
    if check_report({"request_lifecycles": {"entries": {"a": good_started, "b": good_never}}}):
        failures.append("self-test good report should pass")
    if not check_report({}):
        failures.append("self-test empty report should fail")
    return failures


def main(argv):
    if len(argv) == 2 and argv[1] == "--self-test":
        failures = self_test()
        if failures:
            for f in failures:
                print(f"lifecycle-invariants SELF-TEST FAIL: {f}")
            return 1
        print("lifecycle-invariants self-test: pass (2 good, 8 bad shapes)")
        return 0
    if len(argv) != 2:
        print(__doc__)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"lifecycle-invariants: cannot read {argv[1]}: {exc}")
        return 2
    errs = check_report(report)
    count = len((report.get("request_lifecycles") or {}).get("entries") or {})
    if errs:
        for e in errs:
            print(f"lifecycle-invariants FAIL: {e}")
        return 1
    print(f"lifecycle-invariants: pass ({count} lifecycles, terminal xor reason, legal order)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
