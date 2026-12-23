#!/usr/bin/env python3
"""Batch client for BIMO executor v2 (via SSH tunnel to 127.0.0.1:8766).
Usage: executor-client-v2.py plan.json
Plan: {"plan_id":"...","observe":"diff","steps":[...]}
Token from env BIMO_EXECUTOR_TOKEN (never printed). One round-trip per plan.
Prints compact metrics: rounds=1, steps, total_ms, client_ms, diff_lines."""
import json, os, sys, time, urllib.request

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

if __name__ == "__main__":
    plan = json.load(open(sys.argv[1], encoding="utf-8"))
    print(json.dumps(run(plan), ensure_ascii=False))
