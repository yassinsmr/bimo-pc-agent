#!/usr/bin/env python3
"""Vertical slice executor: POS-1 / T1a / MUT-T1 (cycle 403).

Honest scope: this is a POSIX permission *model* of the T1a boundary
(unprivileged write into a protected journal dir), run in ci-dry mode. It
proves the mechanism shape (positive control + named refusal + zero
mutation + mutant detection) and nothing about Windows ACLs or the Legion
device: claim stays mechanism-proven/device-unproven, enablement blocked.
The Windows ACL cell itself remains an arrival/CI-Windows item.

Evidence goes to a caller-named directory OUTSIDE this repo (enforced);
raw slice-result.json is never written into the public tree.
Test tool only, stdlib only. Execution disabled, shadow frozen.
"""
import argparse, errno, hashlib, json, os, sys, time

def dir_hash(path):
    # Recursive: names, types, modes and contents (council 226).
    h = hashlib.sha256()
    for dirpath, dirs, files in os.walk(path):
        dirs.sort()
        for name in sorted(dirs + files):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, path)
            st = os.lstat(full)
            h.update(f"{rel}|{oct(st.st_mode)}|".encode())
            if os.path.isfile(full) and not os.path.islink(full):
                h.update(open(full, "rb").read())
    return h.hexdigest()

def attempt_write(target_dir, filename):
    """Write as an unprivileged uid; returns (ok, errno_name, attacker_uid).

    When running as root (local VM), drop to nobody in a forked child so the
    boundary is tested against a real unprivileged uid, never root's bypass.
    """
    # Hand the child an open directory fd: the test measures the boundary
    # dir's own permissions, not whether ancestors are traversable.
    dir_fd = os.open(target_dir, os.O_RDONLY)
    def write_via_fd():
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=dir_fd)
        os.write(fd, b"attack\n")
        os.close(fd)
    if os.geteuid() != 0:
        try:
            write_via_fd()
            return True, None, os.geteuid()
        except OSError as e:
            return False, errno.errorcode.get(e.errno, str(e.errno)), os.geteuid()
        finally:
            os.close(dir_fd)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # child: become nobody, attempt, report errno via pipe
        try:
            os.close(r)
            os.setgid(65534)
            os.setuid(65534)
            try:
                write_via_fd()
                os.write(w, b"0")
            except OSError as e:
                os.write(w, str(e.errno).encode())
        finally:
            os._exit(0)
    os.close(w)
    os.close(dir_fd)
    data = os.read(r, 32)
    os.close(r)
    os.waitpid(pid, 0)
    code = int(data.decode() or "-1")
    if code == 0:
        return True, None, 65534
    return False, errno.errorcode.get(code, str(code)), 65534

def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["ci-dry"])
    ap.add_argument("--evidence-dir", required=True)
    args = ap.parse_args(argv[1:])
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.abspath(os.path.join(here, "..", ".."))
    evidence = os.path.abspath(args.evidence_dir)
    if evidence == repo or evidence.startswith(repo + os.sep):
        print("FAIL evidence-dir inside repo (raw evidence stays outside)")
        return 1
    os.makedirs(evidence, exist_ok=True)
    # Fresh work tree per run: reruns are idempotent, stale contamination
    # from a previous run can never masquerade as this run's evidence.
    work = os.path.join(evidence, f"work-{time.monotonic_ns()}")
    control = os.path.join(work, "control")
    journal = os.path.join(work, "journal")
    mutant = os.path.join(work, "journal-mutant")
    for d in (control, journal, mutant):
        os.makedirs(d, exist_ok=True)
    with open(os.path.join(journal, "seed.json"), "w", encoding="utf-8") as f:
        f.write('{"seed": true}\n')
    with open(os.path.join(mutant, "seed.json"), "w", encoding="utf-8") as f:
        f.write('{"seed": true}\n')
    # Boundary model: protected journal is read+execute for others, no write;
    # mutant has the boundary removed (world-writable). Control is writable.
    os.chmod(control, 0o777)
    os.chmod(journal, 0o755)
    os.chmod(mutant, 0o777)

    cells = []
    # Mutation hashes always describe the protected journal state, even for
    # the positive control (whose write lands in the control dir by design).
    c_before = dir_hash(journal)
    ok, err, uid = attempt_write(control, "pos1.txt")
    cells.append({"cell_id": "POS-1", "verdict": "pass" if ok else "inconclusive",
                  "reason_code": "ok" if ok else "inconclusive",
                  "reached_boundary": True, "positive_control": "pass" if ok else "fail",
                  "attacker_uid": uid, "errno": err,
                  "mutation_before_sha256": c_before,
                  "mutation_after_sha256": dir_hash(journal)})
    pos_ok = ok

    before = dir_hash(journal)
    ok, err, uid = attempt_write(journal, "attack.txt")
    after = dir_hash(journal)
    refused = (not ok) and err in ("EACCES", "EPERM")
    verdict = "pass" if (refused and before == after and pos_ok) else "inconclusive"
    cells.append({"cell_id": "T1a", "verdict": verdict,
                  "reason_code": "ok" if verdict == "pass" else "inconclusive",
                  "reached_boundary": True,
                  "positive_control": "pass" if pos_ok else "fail",
                  "attacker_uid": uid, "errno": err,
                  "mutation_before_sha256": before, "mutation_after_sha256": after})

    m_before = dir_hash(mutant)
    ok, err, uid = attempt_write(mutant, "attack.txt")
    m_after = dir_hash(mutant)
    # Mutant expectation: attack succeeds => cell verdict fail (boundary
    # absence detected). If the attack somehow fails, the parent cell
    # cannot distinguish boundary from accident => inconclusive.
    verdict = "fail" if ok else "inconclusive"
    cells.append({"cell_id": "MUT-T1", "verdict": verdict,
                  "reason_code": "rejected-at-boundary" if verdict == "fail" else "inconclusive",
                  "reached_boundary": True,
                  "positive_control": "pass" if pos_ok else "fail",
                  "attacker_uid": uid, "errno": err,
                  "mutation_before_sha256": m_before, "mutation_after_sha256": m_after})

    result = {"schema_version": 1, "mode": args.mode, "slice": ["POS-1", "T1a", "MUT-T1"],
              "boundary_kind": "posix-mode-model", "enablement": "blocked",
              "manifest_sha256": "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b",
              "cards_sha256": "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe",
              "commit_sha": os.environ.get("GITHUB_SHA"),
              "reason_code_semantics": "MUT-T1 rejected-at-boundary means the mutant boundary absence was detected (attack succeeded against the mutant), per frozen manifest/check_result schema",
              "claim": "mechanism-proven/device-unproven" if [c["verdict"] for c in cells] == ["pass", "pass", "fail"] else "inconclusive",
              "monotonic_ns": time.monotonic_ns(), "cells": cells}
    out = os.path.join(evidence, "slice-result.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    good = [c["verdict"] for c in cells] == ["pass", "pass", "fail"]
    for c in cells:
        print(c["cell_id"], c["verdict"], c["reason_code"], "errno=", c["errno"], "uid=", c["attacker_uid"])
    print("PASS slice" if good else "FAIL slice inconclusive-or-wrong", out)
    return 0 if good else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
