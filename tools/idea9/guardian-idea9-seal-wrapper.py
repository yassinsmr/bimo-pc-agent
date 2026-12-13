#!/usr/bin/env python3
"""Idea 161 O4: dumb pinned seal wrapper (cycle 357, 2026-12-12).

Does exactly four things, no judgement of its own:
1. Refuses to run if the verifier beside it does not hash to the pinned
   value (updating the pin is a deliberate, separate, reviewed edit).
2. Generates the seal manifest: every tracked file in the repo plus the
   git-ignored seal history (named in the allowlist), sha256 each.
3. Resolves the expected pushed commit from the remote (git ls-remote),
   never from local HEAD alone.
4. Invokes the verifier at mandatory full scope and appends its receipt
   plus this invocation to the receipt log. Exit code = verifier's.
"""
import hashlib, json, os, subprocess, sys, time

PINNED_VERIFIER_SHA256 = "31f91d726b58baa87660436ce44ed72e7c551bf23b1e29f94db553c1255b3616"
HISTORY_REL = "scripts/.seal-matrix-history.jsonl"
COVERAGE_REL = "scripts/.seal-matrix-coverage.json"


def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    repo, anchor, manifest_out, receipt = sys.argv[1:5]
    remote = sys.argv[5] if len(sys.argv) > 5 else "private"
    here = os.path.dirname(os.path.abspath(__file__))
    verifier = os.path.join(here, "guardian-idea9-verifier.py")
    got = sha256_file(verifier)
    if got != PINNED_VERIFIER_SHA256:
        print(f"VERDICT fail wrapper: verifier hash {got[:12]}… != pinned "
              f"{PINNED_VERIFIER_SHA256[:12]}… (refusing to run unpinned)")
        return 1
    tracked = subprocess.run(["git", "-C", repo, "ls-files"],
                             capture_output=True, text=True, check=True
                             ).stdout.splitlines()
    files = {rel: {"sha256": sha256_file(os.path.join(repo, rel))}
             for rel in tracked}
    files[HISTORY_REL] = {"sha256": sha256_file(os.path.join(repo, HISTORY_REL))}
    with open(manifest_out, "w") as f:
        json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                              time.gmtime()),
                   "files": files}, f, indent=1, sort_keys=True)
    ls = subprocess.run(["git", "-C", repo, "ls-remote", remote, "HEAD"],
                        capture_output=True, text=True, check=True)
    expected = ls.stdout.split()[0]
    cmd = [sys.executable, verifier,
           "--history", os.path.join(repo, HISTORY_REL),
           "--coverage", os.path.join(repo, COVERAGE_REL),
           "--anchor", anchor, "--manifest", manifest_out,
           "--manifest-base", repo, "--repo", repo,
           "--allowlist", HISTORY_REL,
           "--expected-commit", expected, "--receipt", receipt]
    with open(receipt, "a") as f:
        f.write(json.dumps({"wrapper_invocation": {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "repo": repo, "remote": remote, "expected_commit": expected,
            "manifest_files": len(files),
            "verifier_sha256": got}}, sort_keys=True) + "\n")
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main())
