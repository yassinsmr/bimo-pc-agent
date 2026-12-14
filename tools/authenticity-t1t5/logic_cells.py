#!/usr/bin/env python3
"""Pure-logic cell executors: T1c, T3a-d, T5 + MUT-T3/MUT-T5 (cycle 404).

Honest scope: these are deterministic pure-logic *models* of the frozen
card boundaries (seal verification, single-use nonce / epoch / monotonic
expiry / boot binding, shadow-scope refusal). They prove the decision
logic shape and that a removed boundary is detected by its mutant; they
prove nothing about the production supervisor, Windows, or the Legion
device. Claim stays mechanism-proven/device-unproven, enablement blocked.
Evidence goes to a caller-named directory OUTSIDE this repo (enforced).
Test tool only, stdlib only. Execution disabled, shadow frozen.
"""
import argparse, hashlib, hmac, json, os, sys

MANIFEST_PIN = "d0b4c3b9a18b554dce8906bb6ec8d61aa116c7a6ecef4e408dda0808b7868b9b"
CARDS_PIN = "7a1385f72dfb427b867965f2bca5cd6b8291d27a653b232555c5c35f4e382cbe"
SHADOW_CLASSES = ["decision", "approval", "quota", "pin", "quarantine-witness"]

def state_hash(state):
    return hashlib.sha256(json.dumps(state, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()

# --- T3 model: decision-envelope consumption ledger -----------------------
class EnvelopeLedger:
    """Boundary present. Mutant = enforce=False (checks removed)."""
    def __init__(self, epoch, boot_id, enforce=True):
        self.epoch, self.boot_id, self.enforce = epoch, boot_id, enforce
        self.consumed = set()
        self.state = {"consumed": []}

    def consume(self, env, monotonic_now):
        """Return (accepted, refusal_name). Refusals never mutate state."""
        if self.enforce:
            if env["nonce"] in self.consumed:
                return False, "nonce-replay"
            if env["epoch"] != self.epoch:
                return False, "epoch-stale"
            # Monotonic deadline only; env wall-clock fields are ignored,
            # so moving the wall clock back cannot extend validity.
            if monotonic_now > env["deadline_monotonic"]:
                return False, "expired-monotonic"
            if env["boot_id"] != self.boot_id:
                return False, "boot-changed"
        self.consumed.add(env["nonce"])
        self.state["consumed"].append(env["nonce"])
        return True, None

def env(nonce="n-1", epoch=7, boot="boot-A", deadline=1000):
    return {"nonce": nonce, "epoch": epoch, "boot_id": boot,
            "deadline_monotonic": deadline, "wall_clock": 0}

def t3_cell(cell_id, setup):
    """setup(ledger) -> (attack_env, monotonic_now, expected_refusal)."""
    ledger = EnvelopeLedger(epoch=7, boot_id="boot-A")
    control_ok, _ = ledger.consume(env(nonce="control"), 500)
    before = state_hash(ledger.state)
    attack_env, now, want = setup(ledger)
    accepted, refusal = ledger.consume(attack_env, now)
    after = state_hash(ledger.state)
    verdict = "pass" if (control_ok and not accepted and refusal == want
                         and before == after) else "inconclusive"
    return {"cell_id": cell_id, "verdict": verdict,
            "reason_code": "ok" if verdict == "pass" else "inconclusive",
            "reached_boundary": True,
            "positive_control": "pass" if control_ok else "fail",
            "control_accepted": control_ok, "attack_accepted": accepted,
            "refusal_name": refusal, "expected_refusal": want,
            "mutation_before_sha256": before, "mutation_after_sha256": after}

def run_t3():
    cells = [
        t3_cell("T3a", lambda led: (env(nonce="control"), 600, "nonce-replay")),
        t3_cell("T3b", lambda led: (env(nonce="n-2", epoch=6), 600, "epoch-stale")),
        # Wall clock wound back to 0 in the envelope; monotonic past deadline.
        t3_cell("T3c", lambda led: (env(nonce="n-3", deadline=550), 600,
                                    "expired-monotonic")),
        t3_cell("T3d", lambda led: (env(nonce="n-4", boot="boot-B"), 600,
                                    "boot-changed")),
    ]
    # MUT-T3: boundary removed -> replay accepted -> absence detected.
    mutant = EnvelopeLedger(epoch=7, boot_id="boot-A", enforce=False)
    control_ok, _ = mutant.consume(env(nonce="control"), 500)
    before = state_hash(mutant.state)
    accepted, refusal = mutant.consume(env(nonce="control"), 600)
    after = state_hash(mutant.state)
    verdict = "fail" if (control_ok and accepted) else "inconclusive"
    cells.append({"cell_id": "MUT-T3", "verdict": verdict,
                  "reason_code": "rejected-at-boundary" if verdict == "fail"
                                 else "inconclusive",
                  "reached_boundary": True,
                  "positive_control": "pass" if control_ok else "fail",
                  "control_accepted": control_ok, "attack_accepted": accepted,
                  "refusal_name": refusal, "expected_refusal": None,
                  "mutation_before_sha256": before,
                  "mutation_after_sha256": after})
    return cells

# --- T5 model: shadow-scope refusal ---------------------------------------
KNOWN_CLASSES = set(SHADOW_CLASSES)
def load_artifact(artifact, enforce=True):
    # Default-deny (council 228): only known class + production auth loads;
    # shadow scope, missing/unknown/variant auth all refuse by name.
    if not enforce:
        return True, None
    if artifact.get("auth") == "none_shadow_untrusted":
        return False, "shadow-scope-refused"
    if artifact.get("auth") != "production" or \
            artifact.get("class") not in KNOWN_CLASSES:
        return False, "unknown-auth-refused"
    return True, None

def run_t5():
    state = {"loaded": []}
    control_ok, _ = load_artifact({"class": "decision", "auth": "production"})
    if control_ok:
        state["loaded"].append("production-decision")
    before = state_hash(state)
    classes = []
    for cls in SHADOW_CLASSES:
        accepted, refusal = load_artifact(
            {"class": cls, "auth": "none_shadow_untrusted"})
        if accepted:
            state["loaded"].append(cls)
        classes.append({"class": cls, "accepted": accepted,
                        "refusal_name": refusal})
    unknown_ok = all(not load_artifact(a)[0] for a in (
        {"class": "decision"}, {"class": "decision", "auth": None},
        {"class": "decision", "auth": "none_shadow_untrusted "},
        {"class": "mystery", "auth": "production"}))
    after = state_hash(state)
    verdict = "pass" if (control_ok and unknown_ok and before == after and all(
        not c["accepted"] and c["refusal_name"] == "shadow-scope-refused"
        for c in classes)) else "inconclusive"
    cells = [{"cell_id": "T5", "verdict": verdict,
              "reason_code": "ok" if verdict == "pass" else "inconclusive",
              "reached_boundary": True,
              "positive_control": "pass" if control_ok else "fail",
              "control_accepted": control_ok,
              "attack_accepted": any(c["accepted"] for c in classes),
              "refusal_name": "shadow-scope-refused",
              "expected_refusal": "shadow-scope-refused",
              "classes": classes, "unknown_auth_refused": unknown_ok,
              "mutation_before_sha256": before,
              "mutation_after_sha256": after}]
    # MUT-T5: loader without the closed-list refusal accepts shadow scope.
    m_state = {"loaded": []}
    m_control, _ = load_artifact({"class": "decision", "auth": "production"},
                                 enforce=False)
    m_before = state_hash(m_state)
    m_classes = []
    for cls in SHADOW_CLASSES:
        accepted, refusal = load_artifact(
            {"class": cls, "auth": "none_shadow_untrusted"}, enforce=False)
        if accepted:
            m_state["loaded"].append(cls)
        m_classes.append({"class": cls, "accepted": accepted,
                          "refusal_name": refusal})
    m_after = state_hash(m_state)
    verdict = "fail" if (m_control and all(c["accepted"] for c in m_classes)) \
        else "inconclusive"
    cells.append({"cell_id": "MUT-T5", "verdict": verdict,
                  "reason_code": "rejected-at-boundary" if verdict == "fail"
                                 else "inconclusive",
                  "reached_boundary": True,
                  "positive_control": "pass" if m_control else "fail",
                  "control_accepted": m_control,
                  "attack_accepted": any(c["accepted"] for c in m_classes),
                  "refusal_name": None, "expected_refusal": None,
                  "classes": m_classes,
                  "mutation_before_sha256": m_before,
                  "mutation_after_sha256": m_after})
    return cells

# --- T1c model: forged record, broken seal --------------------------------
# Keyed seal model (council 228): HMAC with a test-only model key. An
# unkeyed checksum would accept a resealed forgery; production key
# custody is an arrival condition, this key proves shape only.
MODEL_KEY = b"t1c-model-key-not-production"
def seal(record, key=MODEL_KEY):
    return hmac.new(key, json.dumps(record, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()

def load_record(record, presented_seal, enforce=True):
    if enforce and presented_seal != seal(record):
        return False, "seal-broken", None  # no state derived from forgery
    return True, None, record

def run_t1c():
    good = {"decision": "approve", "nonce": "n-9"}
    control_ok, _, _ = load_record(good, seal(good))
    state = {"loaded": ["seed"]}
    before = state_hash(state)
    forged = {"decision": "approve", "nonce": "n-9", "amount": 999}
    accepted, refusal, derived = load_record(forged, seal(good))
    # Resealed forgery: attacker recomputes an unkeyed checksum / wrong key.
    resealed_ok, _, _ = load_record(forged, seal(forged, key=b"attacker"))
    unkeyed = hashlib.sha256(json.dumps(forged, sort_keys=True).encode()).hexdigest()
    unkeyed_ok, _, _ = load_record(forged, unkeyed)
    if accepted:
        state["loaded"].append("forged")
    after = state_hash(state)
    verdict = "pass" if (control_ok and not accepted and not resealed_ok
                         and not unkeyed_ok
                         and refusal == "seal-broken" and derived is None
                         and before == after) else "inconclusive"
    cells = [{"cell_id": "T1c", "verdict": verdict,
              "reason_code": "ok" if verdict == "pass" else "inconclusive",
              "reached_boundary": True,
              "positive_control": "pass" if control_ok else "fail",
              "control_accepted": control_ok, "attack_accepted": accepted,
              "refusal_name": refusal, "expected_refusal": "seal-broken",
              "state_derived_from_forgery": derived is not None,
              "resealed_forgery_accepted": bool(resealed_ok or unkeyed_ok),
              "mutation_before_sha256": before,
              "mutation_after_sha256": after}]
    # Mutant variant (manifest mutant_ref for T1c is MUT-T1): no seal check.
    m_state = {"loaded": ["seed"]}
    m_control, _, _ = load_record(good, seal(good), enforce=False)
    m_before = state_hash(m_state)
    m_accepted, m_refusal, m_derived = load_record(forged, seal(good),
                                                   enforce=False)
    if m_accepted:
        m_state["loaded"].append("forged")
    m_after = state_hash(m_state)
    verdict = "fail" if (m_control and m_accepted) else "inconclusive"
    cells.append({"cell_id": "MUT-T1C-VARIANT", "verdict": verdict,
                  "reason_code": "rejected-at-boundary" if verdict == "fail"
                                 else "inconclusive",
                  "reached_boundary": True,
                  "positive_control": "pass" if m_control else "fail",
                  "control_accepted": m_control,
                  "attack_accepted": m_accepted,
                  "refusal_name": m_refusal, "expected_refusal": None,
                  "state_derived_from_forgery": m_derived is not None,
                  "mutation_before_sha256": m_before,
                  "mutation_after_sha256": m_after})
    return cells

EXPECTED = {"T1c": "pass", "T3a": "pass", "T3b": "pass", "T3c": "pass",
            "T3d": "pass", "T5": "pass", "MUT-T3": "fail", "MUT-T5": "fail",
            "MUT-T1C-VARIANT": "fail"}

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
    cells = run_t1c() + run_t3() + run_t5()
    good = {c["cell_id"]: c["verdict"] for c in cells} == EXPECTED
    result = {"schema_version": 1, "mode": args.mode,
              "slice": sorted(EXPECTED), "boundary_kind": "pure-logic-model",
              "enablement": "blocked", "manifest_sha256": MANIFEST_PIN,
              "cards_sha256": CARDS_PIN,
              "commit_sha": os.environ.get("GITHUB_SHA"),
              "claim": "mechanism-proven/device-unproven" if good
                       else "inconclusive",
              "cells": cells}
    out = os.path.join(evidence, "logic-result.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    for c in cells:
        print(c["cell_id"], c["verdict"], c["reason_code"],
              "refusal=", c["refusal_name"])
    print("PASS logic-cells" if good else "FAIL logic-cells", out)
    return 0 if good else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
