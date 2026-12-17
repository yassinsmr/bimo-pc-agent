#!/usr/bin/env python3
"""Flake/run rule 216-v1 checker (councils 216+218, cycle 399).

Parses hand-flake-log.md lines carrying rule=216-v1 and computes the
closure state mechanically instead of by narrative:

- clean run = verdict pass AND 8.1 pass AND msiserver precondition
  is not msiserver-unknown (predeclared council 218).
- closure = two consecutive clean runs on the exact same SHA.
- any fail/inconclusive/not-clean run resets the count.
- failure signature = verdict|8.1|cancel_failure_kind; the same
  signature twice within 7 days flags mandatory investigation.
- council 313 survivor: lines may carry sig=<compare_key> (the
  ci-failure-signature ledger key appended automatically at
  publish time); the weekly count is computed per sig= when
  present (legacy lines keep the verdict signature), and the
  ledger summary prints every signature's max count in any
  7-day window plus investigation_required, mechanically.
- council 340 conditions: sig=none means clean/no failed step,
  sig=unavailable means the ledger could not compute (counted
  separately, never read as healthy); a malformed sig= line is
  quarantined with a visible count, never poisons the whole
  computation; legacy and sig= keys count separately during
  migration (documented fragmentation, a step-id rename resets
  that signature's history); investigation_required consumer is
  the next project cycle, which must enter it in ready-queue.md
  with owner+deadline (the publish step also emits a warning
  annotation so it is visible in Actions, not only in the log).
- historical lines without sha=/date=/rule=216-v1 reset the count
  and are never counted as clean.

Prints one state line; exit 0 unless the log is unreadable or a
rule line is malformed (fail loud, never guess).
"""
import argparse
import re
import sys
from datetime import datetime, timezone

LINE = re.compile(
    r"^\|\s*(?P<run>\d+)\s*\|\s*(?P<verdict>[^|]*?)\s*\|\s*(?P<p81>[^|]*?)\s*\|"
    r"\s*(?P<kind>[^|]*?)\s*\|[^|]*\|[^|]*\|[^|]*\|"
    r"\s*pre=(?P<pre>[^|]*?)\s*\|\s*after=[^|]*?\|\s*rule=216-v1\s*\|"
    r"\s*sha=(?P<sha>[0-9a-f]{40})\s*\|\s*date=(?P<date>[^|]*?)\s*\|"
    r"(?:\s*sig=(?P<sig>[^|]*?)\s*\|)?"
)
SIG = re.compile(r"^[0-9a-f]{16}\+[a-z0-9,-]*$")


def parse(text, stats=None):
    runs = []
    for raw in text.splitlines():
        if "rule=216-v1" not in raw or not raw.lstrip().startswith("|"):
            continue
        if "FLAKE/RUN RULE" in raw:
            continue
        m = LINE.match(raw.strip())
        if not m:
            raise ValueError(f"malformed rule=216-v1 flake line: {raw[:80]}")
        d = m.groupdict()
        try:
            when = datetime.fromisoformat(d["date"].replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"malformed flake date in run {d['run']}")
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        sig = (d.get("sig") or "").strip()
        if sig and sig not in ("none", "unavailable") and not SIG.match(sig):
            # Council 340: quarantine the one bad line visibly;
            # never let it disable the whole weekly computation.
            if stats is not None:
                stats["malformed_quarantined"] = \
                    stats.get("malformed_quarantined", 0) + 1
            continue
        clean = (
            d["verdict"] == "pass"
            and d["p81"] == "pass"
            and d["pre"] != "msiserver-unknown"
        )
        runs.append(
            {
                "run": int(d["run"]),
                "sha": d["sha"],
                "date": when,
                "clean": clean,
                "signature": f"{d['verdict']}|{d['p81']}|{d['kind']}",
                # Ledger key (council 313): compare_key when the
                # run recorded one; clean/none never counts.
                "ledger_key": sig if sig and sig not in
                ("none", "unavailable") else None,
                "sig_unavailable": sig == "unavailable",
            }
        )
    return runs


def weekly_ledger(runs):
    """Per-signature max occurrences in any 7-day window.

    Key = sig= compare_key when present, else the legacy verdict
    signature; clean runs never enter the ledger. Returns
    {key: max_in_7d} for keys seen at least once."""
    by_key = {}
    for r in runs:
        if r["clean"]:
            continue
        key = r.get("ledger_key") or r["signature"]
        by_key.setdefault(key, []).append(r["date"])
    out = {}
    for key, dates in by_key.items():
        dates.sort()
        best = 1
        for i, start in enumerate(dates):
            n = sum(1 for d in dates[i:]
                    if (d - start).total_seconds() <= 7 * 86400)
            best = max(best, n)
        out[key] = best
    return out


def state(runs):
    count = 0
    sha = None
    for r in runs:
        if r["clean"] and (count == 0 or r["sha"] == sha):
            count += 1
            sha = r["sha"]
        elif r["clean"]:
            count = 1
            sha = r["sha"]
        else:
            count = 0
            sha = None
    ledger = weekly_ledger(runs)
    repeats = sorted(k for k, n in ledger.items() if n >= 2)
    repeat = repeats[0] if repeats else None
    return count, sha, repeat


def self_test():
    sha_a = "a" * 40
    sha_b = "b" * 40
    def line(run, verdict, p81, kind, pre, sha, date):
        return (
            f"| {run} | {verdict} | {p81} | {kind} | 1 | 0 | runner "
            f"| pre={pre} | after={pre} | rule=216-v1 | sha={sha} | date={date} |"
        )
    cases = [
        ([line(1, "pass", "pass", "", "msiserver-stopped", sha_a, "2026-12-13T00:00:00Z")], (1, sha_a, None)),
        ([
            line(1, "pass", "pass", "", "msiserver-stopped", sha_a, "2026-12-13T00:00:00Z"),
            line(2, "pass", "pass", "", "msiserver-running-no-msiexec", sha_a, "2026-12-13T01:00:00Z"),
        ], (2, sha_a, None)),
        ([
            line(1, "pass", "pass", "", "msiserver-stopped", sha_a, "2026-12-13T00:00:00Z"),
            line(2, "pass", "pass", "", "msiserver-stopped", sha_b, "2026-12-13T01:00:00Z"),
        ], (1, sha_b, None)),
        ([
            line(1, "pass", "pass", "", "msiserver-unknown", sha_a, "2026-12-13T00:00:00Z"),
        ], (0, None, None)),
        ([
            line(1, "fail", "fail", "handler-never-fired", "msiexec-present", sha_a, "2026-12-13T00:00:00Z"),
            line(2, "fail", "fail", "handler-never-fired", "msiexec-present", sha_a, "2026-12-14T00:00:00Z"),
        ], (0, None, "fail|fail|handler-never-fired")),
    ]
    for text_lines, want in cases:
        got = state(parse("\n".join(text_lines)))
        if got != want:
            raise ValueError(f"self-test mismatch got={got} want={want}")
    # Council 313: sig= ledger weekly counting.
    def sigline(run, sig, date, verdict="fail"):
        return (f"| {run} | {verdict} | {verdict} | k | 1 | 0 | runner "
                f"| pre=x | after=x | rule=216-v1 | sha={sha_a} "
                f"| date={date} | sig={sig} |")
    key = "0123456789abcdef+run-self-test"
    led = weekly_ledger(parse("\n".join([
        sigline(1, key, "2026-12-13T00:00:00Z"),
        sigline(2, key, "2026-12-15T00:00:00Z"),
        sigline(3, key, "2026-12-25T00:00:00Z"),
        sigline(4, "none", "2026-12-14T00:00:00Z", verdict="pass"),
    ])))
    assert led == {key: 2}, led
    assert state(parse("\n".join([
        sigline(1, key, "2026-12-13T00:00:00Z"),
        sigline(2, key, "2026-12-21T00:00:00Z"),
    ])))[2] is None  # 8 days apart: no weekly repeat
    stats = {}
    assert parse(sigline(1, "bogus!!", "2026-12-13T00:00:00Z"),
                 stats) == []
    assert stats["malformed_quarantined"] == 1
    unavail = parse(sigline(1, "unavailable", "2026-12-13T00:00:00Z"))
    assert unavail[0]["sig_unavailable"] and \
        weekly_ledger(unavail) == {"fail|fail|k": 1}
    print("flake-rule self-test: PASS 5 cases + sig ledger (weekly max, 8d no-repeat, malformed sig quarantined, unavailable counted)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("log", nargs="?")
    args = parser.parse_args()
    try:
        if args.self_test:
            return self_test()
        if not args.log:
            parser.error("log path required")
        stats = {}
        with open(args.log, encoding="utf-8", errors="replace") as f:
            runs = parse(f.read(), stats)
    except (OSError, ValueError) as e:
        print(f"flake-rule: FAIL {e}", file=sys.stderr)
        return 1
    count, sha, repeat = state(runs)
    ledger = weekly_ledger(runs)
    print(
        f"flake-rule 216-v1: runs={len(runs)} consecutive_clean={count} "
        f"sha={sha or 'none'} closure={'yes' if count >= 2 else 'no'} "
        f"signature_repeat_7d={repeat or 'none'} "
        f"investigation_required={'yes' if repeat else 'no'} "
        f"sig_unavailable={sum(1 for r in runs if r.get('sig_unavailable'))} "
        f"malformed_quarantined={stats.get('malformed_quarantined', 0)}"
    )
    for key in sorted(ledger):
        print(f"flake-ledger: sig={key} max_in_7d={ledger[key]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
