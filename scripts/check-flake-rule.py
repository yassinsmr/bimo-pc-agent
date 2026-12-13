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
)


def parse(text):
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
            }
        )
    return runs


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
    repeat = None
    fails = [r for r in runs if not r["clean"]]
    for i, a in enumerate(fails):
        for b in fails[i + 1 :]:
            if a["signature"] == b["signature"] and abs(
                (b["date"] - a["date"]).total_seconds()
            ) <= 7 * 86400:
                repeat = a["signature"]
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
    print("flake-rule self-test: PASS 5 cases (count, same-SHA, SHA-change reset, unknown not clean, signature repeat)")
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
        with open(args.log, encoding="utf-8", errors="replace") as f:
            runs = parse(f.read())
    except (OSError, ValueError) as e:
        print(f"flake-rule: FAIL {e}", file=sys.stderr)
        return 1
    count, sha, repeat = state(runs)
    print(
        f"flake-rule 216-v1: runs={len(runs)} consecutive_clean={count} "
        f"sha={sha or 'none'} closure={'yes' if count >= 2 else 'no'} "
        f"signature_repeat_7d={repeat or 'none'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
