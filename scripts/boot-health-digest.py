#!/usr/bin/env python3
"""Boot-health digest (council 288 condition 2 + council 289 I2).

Named consumer of the supervisor boot journal: night audio reads
this one Arabic line instead of raw journal rows. It REQUIRES a
fresh `supervisor.contract_boot_check` event in hand.log.jsonl
(or its single rotated generation hand.log.jsonl.1): missing,
stale, fence-open/halt, and unknown refusals are surfaced by
name, never rendered as calm. Boot-probe counters are labelled
scope=boot_probe and never mixed with operational refusals.

Exit: 0 fresh+shut, 2 missing/stale/unreadable, 3 halt/open/corrupt.
"""
import json
import sys
import time

EVENT = "supervisor.contract_boot_check"
DEFAULT_MAX_AGE_SECS = 36 * 3600


def latest_boot_check(paths):
    """Last boot-check event across live journal then rotation."""
    found = None
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict) and ev.get("event") == EVENT:
                found = ev
        if found is not None:
            return found
    return found


def digest(ev, now, max_age=DEFAULT_MAX_AGE_SECS, tombstone=None):
    """Returns (exit_code, arabic_line)."""
    if tombstone:
        return 3, (
            "خطر: كاين شاهد وقوف إقلاع محفوظ "
            f"({tombstone.get('refusal', 'unknown')}) — خاص تدخل"
        )
    if ev is None:
        return 2, "صحة الإقلاع مجهولة: ما كاين حتى فحص بوابة في الجورنال"
    ts = ev.get("ts")
    if not isinstance(ts, (int, float)):
        return 2, "صحة الإقلاع مجهولة: فحص البوابة بلا وقت"
    age = now - ts
    if age < 0:
        return 2, "صحة الإقلاع مجهولة: وقت فحص البوابة في المستقبل"
    if age > max_age:
        hours = int(age // 3600)
        return 2, f"صحة الإقلاع قديمة: آخر فحص بوابة قبل {hours} ساعة"
    if ev.get("halt") or not ev.get("fence_shut"):
        return 3, (
            "خطر: بوابة التنفيذ ما تسداتش كما خاصها "
            f"({ev.get('refusal', 'unknown')}) والوكيل وقف"
        )
    unknown = ev.get("refusal_unknown") or 0
    operational_unknown = ev.get("operational_refusal_unknown") or 0
    if unknown or operational_unknown:
        return 3, (
            f"بوابة التنفيذ مسدودة، ولكن كاينة رفضات مجهولة: "
            f"مسبار الإقلاع {unknown}، التشغيلية {operational_unknown}"
        )
    counters = ev.get("refusal_counters") or []
    probe = [c for c in counters
             if isinstance(c, dict) and c.get("scope") == "boot_probe"]
    probe_total = sum(c.get("count", 0) for c in probe)
    probe_names = "، ".join(
        f"{c.get('name')}×{c.get('count', 0)}" for c in probe) or "حتى واحد"
    age_hours = int(age // 3600)
    return 0, (
        f"صحة الإقلاع مزيانة: بوابة التنفيذ مسدودة، آخر فحص قبل "
        f"{age_hours} ساعة، فحوص المسبار {probe_total} ({probe_names})، "
        f"حتى رفض مجهول"
    )


def selftest():
    now = 1_800_000_000
    fresh = {"event": EVENT, "ts": now - 60, "fence_shut": True,
             "halt": False, "refusal_unknown": 0,
             "operational_refusal_unknown": 0,
             "refusal_counters": [{"name": "x", "count": 3,
                                   "scope": "boot_probe"},
                                  {"name": "y", "count": 9,
                                   "scope": "operational"}]}
    code, line = digest(fresh, now)
    assert code == 0 and "3" in line and "9" not in line, line
    assert digest(None, now)[0] == 2
    assert digest({**fresh, "ts": now - 40 * 3600}, now)[0] == 2
    assert digest({**fresh, "ts": now + 60}, now)[0] == 2
    assert digest({**fresh, "halt": True, "fence_shut": False}, now)[0] == 3
    assert digest({**fresh, "refusal_unknown": 1}, now)[0] == 3
    assert digest({**fresh, "operational_refusal_unknown": 2}, now)[0] == 3
    assert digest({"event": EVENT}, now)[0] == 2
    assert digest(fresh, now, tombstone={"refusal": "x"})[0] == 3
    assert "ساعة" in digest(fresh, now)[1]
    print("boot_health_digest_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    journal = "hand.log.jsonl"
    if "--journal" in argv:
        journal = argv[argv.index("--journal") + 1]
    now = int(time.time())
    if "--now" in argv:
        now = int(argv[argv.index("--now") + 1])
    max_age = DEFAULT_MAX_AGE_SECS
    if "--max-age-secs" in argv:
        max_age = int(argv[argv.index("--max-age-secs") + 1])
    ev = latest_boot_check([journal, journal + ".1"])
    tombstone = None
    import os
    tomb_path = os.path.join(os.path.dirname(journal) or ".",
                             "boot-halt-tombstone.json")
    try:
        with open(tomb_path, encoding="utf-8") as f:
            tombstone = json.load(f)
    except (OSError, ValueError):
        tombstone = None
    code, line = digest(ev, now, max_age, tombstone)
    print(line)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
