#!/usr/bin/env python3
"""Consumer for link.intake_coalescer_health (council 338).

Supervisor/night reader: latest snapshot per scope (refused,
duplicate) from hand.log.jsonl. States are never conflated:
missing (no snapshot), stale (old ts or wrong boot_epoch),
zero (quiet), overflow (degraded observability, unattributed),
normal. Torn/corrupt lines are counted and skipped, never fatal.
A previous zero snapshot is never presented as current health:
staleness is checked against --now/--max-age and --boot-epoch.
Exit: 0 both scopes present and fresh, 2 missing/stale.
"""
import json
import sys
import time

EVENT = "link.intake_coalescer_health"
SCOPES = ("refused", "duplicate")
DEFAULT_MAX_AGE = 26 * 3600


def digest(lines, now, max_age=DEFAULT_MAX_AGE, boot_epoch=None):
    latest, torn = {}, 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            torn += 1
            continue
        if isinstance(ev, dict) and ev.get("event") == EVENT \
                and ev.get("scope") in SCOPES:
            latest[ev["scope"]] = ev
    out = {"torn_lines": torn, "scopes": {}}
    ok = True
    for scope in SCOPES:
        ev = latest.get(scope)
        if ev is None:
            out["scopes"][scope] = {"state": "missing"}
            ok = False
            continue
        ts = ev.get("ts")
        stale = not isinstance(ts, (int, float)) or now - ts > max_age \
            or (boot_epoch is not None and ev.get("boot_epoch") != boot_epoch)
        if stale:
            state, ok = "stale", False
        elif ev.get("overflow_reason_total", 0) > 0:
            state = "overflow_degraded"
        elif ev.get("refused_total", 0) == 0:
            state = "zero"
        else:
            state = "normal"
        out["scopes"][scope] = {
            "state": state,
            "refused_total": ev.get("refused_total"),
            "suppressed_total": ev.get("suppressed_total"),
            "pending_suppressed": ev.get("pending_suppressed"),
            "overflow_reason_total": ev.get("overflow_reason_total"),
            "crash_loss_bound": ev.get("crash_loss_bound"),
            "crash_loss_scope": ev.get("crash_loss_scope"),
            "boot_epoch": ev.get("boot_epoch"),
            "ts": ts,
        }
    out["ok"] = ok
    return out, (0 if ok else 2)


def _ev(scope, ts, total=0, overflow=0, epoch=7):
    return json.dumps({"event": EVENT, "schema": "coalescer-health:v1",
                       "scope": scope, "ts": ts, "boot_epoch": epoch,
                       "refused_total": total, "suppressed_total": 0,
                       "pending_suppressed": 0,
                       "overflow_reason_total": overflow,
                       "crash_loss_bound": 99,
                       "crash_loss_scope": "per_scope_pending_suppressed_only"})


def selftest():
    now = 1_000_000
    # zero both scopes, fresh: ok, zero named
    out, code = digest([_ev("refused", now - 60), _ev("duplicate", now - 60)], now)
    assert code == 0 and out["scopes"]["refused"]["state"] == "zero"
    # missing scope: never ok
    out, code = digest([_ev("refused", now - 60)], now)
    assert code == 2 and out["scopes"]["duplicate"]["state"] == "missing"
    # stale zero is not current health
    out, code = digest([_ev("refused", now - 999999), _ev("duplicate", now)], now)
    assert code == 2 and out["scopes"]["refused"]["state"] == "stale"
    # wrong boot epoch = stale
    out, code = digest([_ev("refused", now, epoch=6), _ev("duplicate", now)], now,
                       boot_epoch=7)
    assert code == 2 and out["scopes"]["refused"]["state"] == "stale"
    # overflow = degraded, still present
    out, code = digest([_ev("refused", now, total=100, overflow=68),
                        _ev("duplicate", now)], now)
    assert code == 0 and out["scopes"]["refused"]["state"] == "overflow_degraded"
    # torn last line counted, not fatal
    out, code = digest([_ev("refused", now), _ev("duplicate", now),
                        '{"event": "link.intake_coalescer_he'], now)
    assert code == 0 and out["torn_lines"] == 1
    print("coalescer_health_digest_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    path = argv[argv.index("--log") + 1] if "--log" in argv else "hand.log.jsonl"
    now = int(argv[argv.index("--now") + 1]) if "--now" in argv else int(time.time())
    max_age = int(argv[argv.index("--max-age") + 1]) if "--max-age" in argv \
        else DEFAULT_MAX_AGE
    epoch = int(argv[argv.index("--boot-epoch") + 1]) if "--boot-epoch" in argv else None
    try:
        lines = open(path, encoding="utf-8", errors="replace").readlines()
    except OSError:
        lines = []
    out, code = digest(lines, now, max_age, epoch)
    print(json.dumps(out, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
