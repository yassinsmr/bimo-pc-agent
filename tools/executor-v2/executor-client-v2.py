#!/usr/bin/env python3
"""Batch client for BIMO executor v2 (via SSH tunnel to 127.0.0.1:8766).
Usage: executor-client-v2.py plan.json | executor-client-v2.py --cancel
Plan: {"plan_id":"...","observe":"diff","steps":[...]}
Token from env BIMO_EXECUTOR_TOKEN (never printed). One round-trip per plan.
Prints compact metrics: rounds=1, steps, total_ms, client_ms, diff_lines."""
import http.client, json, os, random, sys, time, urllib.error, urllib.request

def run(plan, url="http://127.0.0.1:8766/"):
    tok = os.environ["BIMO_EXECUTOR_TOKEN"]
    t0 = time.time()
    req = urllib.request.Request(url, data=json.dumps(plan).encode(),
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        out = json.load(r)
    out["client_ms"] = round((time.time() - t0) * 1000)
    out["rounds"] = 1
    out["diff_lines"] = len(out.get("diff", []))
    return out

def cancel(url="http://127.0.0.1:8766/cancel", budget_s=30.0,
           _sleep=time.sleep, _rand=random.random, _open=None):
    """Cycle 751 + council: /cancel is idempotent, so it retries --
    the server caps concurrent connections (MAX_CONNECTIONS) and
    closes excess immediately; a burst must not deny the emergency
    stop. Retry refused/reset/EOF/timeout with jittered backoff for
    budget_s (spans several server read-deadline expiries); never
    retry 4xx (401 = wrong token, retrying cannot fix it). Plan
    POST (run above) is exactly one attempt, never auto-retried: a
    dropped connection does not prove the plan did not execute."""
    tok = os.environ["BIMO_EXECUTOR_TOKEN"]
    opener = _open or urllib.request.urlopen
    deadline = time.monotonic() + budget_s
    delay, attempts = 0.05, 0
    while True:
        attempts += 1
        req = urllib.request.Request(url, data=b"",
            headers={"Authorization": f"Bearer {tok}"})
        try:
            with opener(req, timeout=min(2.0,
                       max(0.1, deadline - time.monotonic()))) as r:
                out = json.load(r)
            out["attempts"] = attempts
            return out
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                raise
            err = e
        except (urllib.error.URLError, OSError,
                http.client.HTTPException) as e:
            err = e
        if time.monotonic() >= deadline:
            raise err
        _sleep(min(delay, 1.0) * (0.5 + _rand()))
        delay = min(delay * 2, 1.0)

if __name__ == "__main__":
    if sys.argv[1] == "--cancel":
        print(json.dumps(cancel(), ensure_ascii=False))
    else:
        plan = json.load(open(sys.argv[1], encoding="utf-8"))
        print(json.dumps(run(plan), ensure_ascii=False))
