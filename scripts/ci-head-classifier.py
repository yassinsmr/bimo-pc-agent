#!/usr/bin/env python3
"""Exact-head CI classifier (council 277 survivor).

Classifies GitHub Actions runs for ONE exact head SHA. Verdicts:
  green   - at least one run, every run completed success
  red     - at least one completed non-success (named)
  pending - no failure yet, but some run not completed
  unknown - no runs for the head, or the API could not be read
            (rate limit / transport): never reported as green.

Fetch uses bounded backoff honouring Retry-After (capped), because
unauthenticated API rate limits repeatedly left exact-head CI
"unverified" in past cycles. --selftest runs offline fixtures.
Exit: 0 green, 1 red, 2 pending, 3 unknown.
"""
import json
import sys
import time
import urllib.error
import urllib.request

MAX_ATTEMPTS = 4
MAX_BACKOFF_SECS = 30


def classify(runs, expect=()):
    """runs: list of {name,status,conclusion}. Returns (verdict, lines).

    Council 302 condition: green requires every EXPECTED workflow
    present (latest attempt per name) and successful — "all runs
    the API happened to return passed" is never green while a
    required workflow is missing/unregistered. Advisory gate: it
    blocks stacking by cycle rule, not by branch protection.
    """
    # Latest attempt per workflow name wins (reruns supersede).
    latest = {}
    for r in runs:
        name = r.get("name") or "?"
        if name not in latest or (r.get("id") or 0) >= (latest[name].get("id") or 0):
            latest[name] = r
    runs = list(latest.values())
    missing = [n for n in expect if n not in latest]
    if not runs and not missing:
        return "unknown", ["no runs for exact head"]
    lines, red, pending = [], [], list(missing)
    if missing:
        lines.append("missing expected: " + ", ".join(missing))
    for r in runs:
        name = r.get("name") or "?"
        status, concl = r.get("status"), r.get("conclusion")
        lines.append(f"{name}: {status}/{concl}")
        if status != "completed":
            pending.append(name)
        elif concl != "success":
            red.append(f"{name}={concl}")
    if red:
        return "red", lines + ["failed: " + ", ".join(red)]
    if pending:
        return "pending", lines + ["pending: " + ", ".join(pending)]
    return "green", lines


def fetch_runs(repo, sha, opener=urllib.request.urlopen, sleep=time.sleep):
    url = f"https://api.github.com/repos/{repo}/actions/runs?head_sha={sha}&per_page=50"
    delay = 2
    for attempt in range(MAX_ATTEMPTS):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                        "User-Agent": "bimo-ci-head-classifier"})
            with opener(req, timeout=20) as resp:
                data = json.load(resp)
            return data.get("workflow_runs", []), None
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429, 500, 502, 503) or attempt == MAX_ATTEMPTS - 1:
                return None, f"http_{e.code}"
            retry = e.headers.get("Retry-After") if e.headers else None
            wait = min(int(retry), MAX_BACKOFF_SECS) if (retry or "").isdigit() else delay
            sleep(wait)
            delay = min(delay * 2, MAX_BACKOFF_SECS)
        except Exception as e:  # transport: unknown, never green
            if attempt == MAX_ATTEMPTS - 1:
                return None, f"transport_{type(e).__name__}"
            sleep(delay)
            delay = min(delay * 2, MAX_BACKOFF_SECS)
    return None, "attempts_exhausted"


def selftest():
    ok = {"name": "A", "status": "completed", "conclusion": "success"}
    bad = {"name": "B", "status": "completed", "conclusion": "failure"}
    run = {"name": "C", "status": "in_progress", "conclusion": None}
    assert classify([ok])[0] == "green"
    assert classify([ok, bad])[0] == "red"
    assert classify([ok, run])[0] == "pending"
    assert classify([bad, run])[0] == "red"  # failure beats pending
    assert classify([])[0] == "unknown"
    assert classify([{"name": "D", "status": "completed", "conclusion": "cancelled"}])[0] == "red"
    assert classify([{"name": "D", "status": "completed", "conclusion": "skipped"}])[0] == "red"
    # Council 302: missing expected workflow is never green.
    assert classify([ok], expect=["A", "B"])[0] == "pending"
    assert classify([], expect=["A"])[0] == "pending"
    assert classify([ok], expect=["A"])[0] == "green"
    # Rerun supersedes older failure of same workflow.
    old = {"name": "A", "status": "completed", "conclusion": "failure", "id": 1}
    new = {"name": "A", "status": "completed", "conclusion": "success", "id": 2}
    assert classify([old, new], expect=["A"])[0] == "green"
    assert classify([new, old], expect=["A"])[0] == "green"
    # Backoff: 403 with Retry-After, then success; waits recorded.
    waits, calls = [], {"n": 0}

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return json.dumps({"workflow_runs": [ok]}).encode()

    def opener(req, timeout=0):
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError(req.full_url, 403, "rate", {"Retry-After": "7"}, None)
        return Resp()

    runs, err = fetch_runs("o/r", "abc", opener=opener, sleep=waits.append)
    assert err is None and runs == [ok] and waits == [7], (runs, err, waits)
    # Persistent transport failure -> unknown error, bounded attempts.
    def dead(req, timeout=0):
        raise OSError("down")
    runs, err = fetch_runs("o/r", "abc", opener=dead, sleep=lambda s: None)
    assert runs is None and err.startswith("transport_")
    print("ci_head_classifier_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    repo = argv[argv.index("--repo") + 1] if "--repo" in argv else "yassinsmr/bimo-pc-agent"
    sha = argv[argv.index("--head") + 1] if "--head" in argv else None
    if not sha:
        print("unknown: --head required")
        return 3
    runs, err = fetch_runs(repo, sha)
    if runs is None:
        print(f"unknown: {err} (head {sha[:7]} unverified, not green)")
        return 3
    expect = []
    if "--expect" in argv:
        expect = [n for n in argv[argv.index("--expect") + 1].split(",") if n]
    verdict, lines = classify(runs, expect)
    print(f"head {sha[:7]} verdict={verdict}")
    for line in lines:
        print(" ", line)
    return {"green": 0, "red": 1, "pending": 2, "unknown": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
