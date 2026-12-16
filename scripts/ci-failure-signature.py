#!/usr/bin/env python3
"""Published CI failure signature (council 287 survivor 1).

Why: Windows Hand runs #87/#88 failed early before publishing any
evidence, and the raw logs need authenticated API access, so the
failure signature stayed unknown and blocked hand-crate work
(council 286 condition 2). This writes a small allowlisted
signature naming the FIRST failed step, to a JSON file (uploaded
with the existing artifact) and to $GITHUB_STEP_SUMMARY, so the
signature is readable without log authentication.

Signature identity is stable across runs: sha256 over
workflow|job|first_failed_step only (never SHA/run id), so the
flake rule "same failure signature twice in one week" is checkable
by comparing signature_id values. Fields are an allowlist, values
sanitized/truncated; no payload, no environment dump, no e=
fingerprint can enter by construction.

Usage in a workflow (final steps, if: failure()):
  env: STEPS_JSON: ${{ toJSON(steps) }}
  run: python scripts/ci-failure-signature.py --order id1,id2,...
       --out "$RUNNER_TEMP/hand-results/ci-failure-signature.json"
--selftest runs offline fixtures. Exit 0 always on signature
written (it reports a failure, it is not one); 2 on bad input.
"""
import hashlib
import json
import os
import re
import sys

MAX_FIELD = 120
SAFE = re.compile(r"[^A-Za-z0-9._:/@ -]+")


def clean(value):
    return SAFE.sub("_", str(value or ""))[:MAX_FIELD]


def first_failed(steps, order):
    """First step id in declared order whose outcome is failure.
    Steps not in order are considered after, sorted, so a forgotten
    id still surfaces instead of vanishing. None if none failed."""
    ids = [i for i in order if i in steps]
    ids += sorted(i for i in steps if i not in order)
    for i in ids:
        if (steps.get(i) or {}).get("outcome") in ("failure", "cancelled"):
            return i
    return None


def signature(steps, order, env):
    failed = first_failed(steps, order)
    workflow = clean(env.get("GITHUB_WORKFLOW"))
    job = clean(env.get("GITHUB_JOB"))
    job_status = clean(env.get("JOB_STATUS"))
    # No failed step (e.g. job cancelled between steps): job status
    # enters the basis so unrelated |none signatures never collide.
    basis = f"{workflow}|{job}|{failed or ('none:' + job_status)}"
    sig = {
        "schema": "ci-failure-signature-v1",
        "signature_id": hashlib.sha256(basis.encode()).hexdigest()[:16],
        "workflow": workflow,
        "job": job,
        "first_failed_step": clean(failed) if failed else None,
        "failed_steps": sorted(
            clean(i) for i, s in steps.items()
            if (s or {}).get("outcome") == "failure"),
        "head_sha": clean(env.get("GITHUB_SHA"))[:40],
        "ref": clean(env.get("GITHUB_REF")),
        "run_id": clean(env.get("GITHUB_RUN_ID")),
        "run_attempt": clean(env.get("GITHUB_RUN_ATTEMPT")),
        "event": clean(env.get("GITHUB_EVENT_NAME")),
        "job_status": job_status,
        # Flake-rule comparison key: step signature + shape, never
        # signature_id alone (same step, different cause).
        "compare_key": None,  # filled below
    }
    sig["compare_key"] = sig["signature_id"] + "+" + ",".join(
        sig["failed_steps"])
    return sig


def render_md(sig):
    return (
        "## CI failure signature\n\n"
        f"- signature_id: `{sig['signature_id']}`\n"
        f"- workflow/job: {sig['workflow']} / {sig['job']}\n"
        f"- first_failed_step: `{sig['first_failed_step']}`\n"
        f"- failed_steps: {', '.join(sig['failed_steps']) or 'none'}\n"
        f"- compare_key: `{sig['compare_key']}`"
        " (flake rule compares this, not signature_id alone)\n"
        f"- head_sha: `{sig['head_sha']}` run {sig['run_id']}"
        f" attempt {sig['run_attempt']} ref {sig['ref']}"
        f" event {sig['event']} job_status {sig['job_status']}\n")


def selftest():
    steps = {"build": {"outcome": "success"},
             "test": {"outcome": "failure"},
             "publish": {"outcome": "failure"},
             "later": {"outcome": "skipped"}}
    env = {"GITHUB_WORKFLOW": "Windows Hand", "GITHUB_JOB": "hand",
           "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "1"}
    sig = signature(steps, ["build", "test", "publish"], env)
    assert sig["first_failed_step"] == "test", sig
    assert sig["failed_steps"] == ["publish", "test"]
    # Stable identity: different run/sha, same signature_id.
    env2 = dict(env, GITHUB_SHA="b" * 40, GITHUB_RUN_ID="2")
    assert signature(steps, ["build", "test"], env2)["signature_id"] \
        == sig["signature_id"]
    # Different first failed step: different identity.
    steps2 = {"build": {"outcome": "failure"}}
    assert signature(steps2, ["build"], env)["signature_id"] \
        != sig["signature_id"]
    # Forgotten id still surfaces; no failure -> None, named.
    assert first_failed({"zz": {"outcome": "failure"}}, ["build"]) == "zz"
    assert first_failed({"build": {"outcome": "success"}}, ["build"]) is None
    # Sanitization: no e= segment or newline can be smuggled in.
    dirty = signature({}, [], {"GITHUB_WORKFLOW": "x\ne=Name:abc|y"})
    assert "\n" not in dirty["workflow"] and "|" not in dirty["workflow"]
    assert "e=Name" not in json.dumps(dirty).replace("e_Name", "")
    # Cancelled outcome is classifiable; |none basis splits by status.
    assert first_failed({"build": {"outcome": "cancelled"}},
                        ["build"]) == "build"
    a = signature({}, [], dict(env, JOB_STATUS="cancelled"))
    b = signature({}, [], dict(env, JOB_STATUS="failure"))
    assert a["signature_id"] != b["signature_id"]
    assert sig["compare_key"].startswith(sig["signature_id"] + "+")
    print("ci-failure-signature selftest PASS")


def check_workflow(path):
    """Drift guard (council 312): every step has an id, --order in
    the workflow equals declared ids in order excluding the
    signature/upload tail steps, and this script contains exactly
    one step-summary write (the inventoried sink)."""
    text = open(path, encoding="utf-8").read()
    ids, names = [], 0
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"^      - name:", line):
            names += 1
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            m = re.match(r"^        id: ([a-z0-9-]+)$", nxt)
            if not m:
                print(f"drift: step without id at line {i + 1}")
                return 1
            ids.append(m.group(1))
    m = re.search(r"--order ([a-z0-9,-]+)", text)
    if not m:
        print("drift: no --order found")
        return 1
    order = m.group(1).split(",")
    expected = [i for i in ids
                if i not in ("ci-failure-signature", "upload-results")]
    if order != expected:
        print(f"drift: --order {order} != declared {expected}")
        return 1
    own = open(__file__, encoding="utf-8").read()
    if own.count("GITHUB_STEP_SUMMARY") != 3:  # doc+write+this check
        print("drift: step-summary sink count changed; re-inventory")
        return 1
    print(f"ci-failure-signature workflow check PASS steps={names}")
    return 0


def main(argv):
    if "--selftest" in argv:
        selftest()
        return 0
    if "--check-workflow" in argv:
        return check_workflow(argv[argv.index("--check-workflow") + 1])
    order, out = [], None
    it = iter(argv)
    for a in it:
        if a == "--order":
            order = [s for s in next(it, "").split(",") if s]
        elif a == "--out":
            out = next(it, None)
    raw = os.environ.get("STEPS_JSON", "")
    try:
        steps = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        print("ci-failure-signature: STEPS_JSON unparseable", file=sys.stderr)
        return 2
    if not isinstance(steps, dict):
        print("ci-failure-signature: STEPS_JSON not an object", file=sys.stderr)
        return 2
    sig = signature(steps, order, os.environ)
    if out:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(sig, f, indent=2, sort_keys=True)
            f.write("\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(render_md(sig))
    print(render_md(sig))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
