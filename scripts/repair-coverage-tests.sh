#!/usr/bin/env bash
# repair-coverage-tests.sh - section 66 --repair-coverage controls,
# committed as the unit's permanent regression test (flawhunt
# rule 6: every unit adds its own measurement to the regression
# pack before adoption). Runs in step 4 of the seal chain and
# standalone. Synthetic summaries only, via --coverage-file /
# --history-file: the real summary and history files are never
# touched (the repair forwards both flags to its subprocess
# rotation runs). Each test prints its verdict line and the
# script exits 0 only if every control behaves as designed.
# R1/R3/R8/R10/R11 run REAL rotation cells (~97 s each,
# sequential by design) - the full run takes ~60 min; run it
# detached. The synthetic summaries carry the CURRENT matrix
# fingerprint and the real HEAD commit, computed by the
# helper - so a fingerprint/commit bug fails the tests
# instead of passing them vacuously. Section 69: synthetic
# summaries carry matrix_version 4 and per-mode subfields,
# a rotation entry counts as covering only with BOTH modes
# stamped at or above their expected depth. NOTE: this repo
# copy's R6 runs the strict controls only; the dev copy
# (cycle214-logs) additionally re-runs the check-29 controls
# from the dev tree. Section 69: synthetic summaries carry
# matrix_version 4 and every per-mode subfield carries its
# own stamp ("ts" + "commit"); R12 proves the mixed-commit
# entry is written, named and refused; R13 proves the
# monotone merge keeps the deeper stamp's ORIGINAL stamp.
# Section 71: R14 proves the writer stamps dirty=true on a
# dirty tree (both subfields), the strict reader still
# PASSES it and reports 16/16, and a kept deeper stamp
# keeps its ORIGINAL dirty value under a shallow dirty
# re-stamp; R15 proves a clean tree stamps dirty=false and
# a pre-§71 summary without any dirty field passes strict
# reading as unknown, never as clean. Council 123: R16
# proves the REAL `_tree_dirty()` sensor in a scratch git
# repo (clean False, summary-only False, untracked True,
# tracked-modified True, .tmp sibling False); R17 proves
# the adopted `dirty_paths` field (sorted, capped at 20
# with the total count, kept with a kept deeper stamp).
# Section 70: R18 proves the writer stamps keys_fp (the
# cell-list fingerprint) in both rotation subfields and
# both `full` subfields, and a kept deeper stamp keeps its
# ORIGINAL fingerprint; R19 proves provenance_check fails
# loudly on a drifted fingerprint and --repair-coverage
# refuses the drifted summary without re-stamping it; R20
# proves a v3 summary (no fingerprints) is reset loudly
# and repaired to v4; R21 proves a missing fingerprint in
# a v4 summary fails loudly and is refused by the repair.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MATRIX="$ROOT/scripts/seal-deletion-matrix.py"
export MATRIX_ROOT="$ROOT"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c214-repair-XXXXXXXX")"
PASS=0
FAILN=0
note() { echo "--- $*"; }
ok() { echo "PASS: $*"; PASS=$((PASS+1)); checkpoint_write "$*"; }
bad() { echo "FAIL: $*"; FAILN=$((FAILN+1)); }
# --- checkpoint/resume (Council 130 verdict (d); unit built cycle 269) ---
# Checkpointing is OFF unless the launcher exports REPAIR_CHECKPOINT
# (checkpoint JSON path) and REPAIR_LOG (the log file this stdout
# goes to). The seal chain and any plain run leave both unset, so
# their behaviour is byte-identical to before this unit.
# Identity quad (d): fp + head + script_sha256 + dirty-diff hash and
# `git status --porcelain`. The 7 fresh controls (R1 R3 R8 R10 R11
# R19 R21) are NEVER skipped; the 16 in-process controls may be
# skipped only when their evidence lines verify literally.
RESUME_MODE=0
SKIPPED=0
RESUME_VERIFIED=""
FRESH_IDS="R1 R3 R8 R10 R11 R19 R21"
SKIPPABLE_IDS="R2 R4 R5 R6 R7 R8b R9 R9b R12 R13 R14 R15 R16 R17 R18 R20"
CKPT_ENABLED=0
CKPT_SCRIPT_SHA=""
CKPT_DIFF_SHA=""
CKPT_PORCELAIN=""
if [ "${1:-}" = "--resume" ]; then RESUME_MODE=1; fi
if [ -n "${REPAIR_CHECKPOINT:-}" ] && [ -n "${REPAIR_LOG:-}" ]; then
  if [ -f "${REPAIR_LOG:-}" ]; then
    CKPT_ENABLED=1
    CKPT_SCRIPT_SHA=$(sha256sum "${BASH_SOURCE[0]}" | cut -d' ' -f1)
    CKPT_DIFF_SHA=$(git -C "$ROOT" diff HEAD 2>/dev/null | sha256sum | cut -d' ' -f1)
    CKPT_PORCELAIN=$(git -C "$ROOT" status --porcelain 2>/dev/null)
    export CKPT_SCRIPT_SHA CKPT_DIFF_SHA CKPT_PORCELAIN
    if [ "$RESUME_MODE" = "0" ]; then rm -f "$REPAIR_CHECKPOINT"; fi
  else
    echo "CHECKPOINT-DISABLED: REPAIR_LOG $REPAIR_LOG is not a file - running without checkpoints"
  fi
elif [ -n "${REPAIR_CHECKPOINT:-}" ] || [ -n "${REPAIR_LOG:-}" ]; then
  echo "CHECKPOINT-DISABLED: set both REPAIR_CHECKPOINT and REPAIR_LOG - running without checkpoints"
fi
checkpoint_write() {
  # $1 = the ok() message ("R<n> ..."). Upserts the control in the
  # checkpoint JSON (atomic temp+rename). No-op unless checkpointing
  # is enabled. A FAIL is never written (bad() does not call this).
  [ "$CKPT_ENABLED" = "1" ] || return 0
  local id
  id=$(printf '%s' "$1" | sed -n 's/^\(R[0-9][0-9]*b\?\) .*/\1/p')
  [ -n "$id" ] || return 0
  local pass_line note_line now
  pass_line=$(wc -l < "$REPAIR_LOG")
  note_line=$(grep -n "^--- $id[ :]" "$REPAIR_LOG" | tail -1 | cut -d: -f1)
  [ -n "$note_line" ] || note_line=0
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  CKPT_FP="$FP" CKPT_HEAD="$HEAD" python3 - "$REPAIR_CHECKPOINT" "$id" "$now" "$note_line" "$pass_line" <<'PYEOF'
import json, os, sys
path, cid, at, note_line, pass_line = sys.argv[1:6]
note_line = int(note_line); pass_line = int(pass_line)
try:
    with open(path, encoding="utf-8") as f:
        ck = json.load(f)
except (OSError, ValueError):
    ck = None
if not isinstance(ck, dict) or "passed" not in ck:
    ck = {"fp": os.environ["CKPT_FP"], "head": os.environ["CKPT_HEAD"],
          "script_sha256": os.environ["CKPT_SCRIPT_SHA"],
          "diff_sha256": os.environ["CKPT_DIFF_SHA"],
          "porcelain": os.environ["CKPT_PORCELAIN"],
          "log": os.environ["REPAIR_LOG"],
          "started_at": at, "passed": []}
ck["passed"] = [p for p in ck["passed"] if p.get("id") != cid]
ck["passed"].append({"id": cid, "at": at, "log_lines": [note_line, pass_line]})
ck["passed"].sort(key=lambda p: p["id"])
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.write(json.dumps(ck, indent=2, sort_keys=True) + "\n")
os.replace(tmp, path)
PYEOF
}
resume_skip() {
  # $1 = control id. If verified-green, print the SKIP line, count
  # the PASS, and return 0 (caller skips the block). Else return 1.
  [ "$RESUME_MODE" = "1" ] || return 1
  [ -n "${RESUME_VERIFIED:-}" ] && [ -f "$RESUME_VERIFIED" ] || return 1
  local entry ts a b
  entry=$(grep "^$1|" "$RESUME_VERIFIED" 2>/dev/null) || return 1
  [ -n "$entry" ] || return 1
  ts=$(printf '%s' "$entry" | cut -d'|' -f2)
  a=$(printf '%s' "$entry" | cut -d'|' -f3)
  b=$(printf '%s' "$entry" | cut -d'|' -f4)
  echo "SKIP: $1 green at $ts (evidence: log lines $a-$b)"
  PASS=$((PASS+1))
  SKIPPED=$((SKIPPED+1))
  return 0
}
resume_load() {
  # Verifies the checkpoint quad and the evidence lines, and emits
  # verified skippable controls to $RESUME_VERIFIED (ID|ts|a|b).
  # Any quad mismatch -> loud refusal, checkpoint moved aside, and
  # the run continues FULL. The 7 fresh controls are never emitted.
  [ "$RESUME_MODE" = "1" ] || return 0
  if [ "$CKPT_ENABLED" != "1" ]; then
    echo "RESUME-REFUSED: checkpointing not configured (REPAIR_CHECKPOINT/REPAIR_LOG) - running FULL"
    RESUME_MODE=0
    return 0
  fi
  RESUME_VERIFIED="$WORK/resume-verified.txt"
  : > "$RESUME_VERIFIED"
  CKPT_FP="$FP" CKPT_HEAD="$HEAD" python3 - "$REPAIR_CHECKPOINT" "$REPAIR_LOG" "$RESUME_VERIFIED" <<'PYEOF'
import json, os, sys
path, logpath, outpath = sys.argv[1:4]
FRESH = {"R1", "R3", "R8", "R10", "R11", "R19", "R21"}
SKIPPABLE = {"R2", "R4", "R5", "R6", "R7", "R8b", "R9", "R9b", "R12", "R13",
             "R14", "R15", "R16", "R17", "R18", "R20"}
def refuse(msg):
    print("RESUME-REFUSED: " + msg + " - running FULL")
    sys.exit(2)
try:
    with open(path, encoding="utf-8") as f:
        ck = json.load(f)
except OSError:
    refuse("no checkpoint file at " + path)
except ValueError:
    refuse("checkpoint file is not valid JSON")
for field, want in (("fp", os.environ["CKPT_FP"]),
                    ("head", os.environ["CKPT_HEAD"]),
                    ("script_sha256", os.environ["CKPT_SCRIPT_SHA"]),
                    ("diff_sha256", os.environ["CKPT_DIFF_SHA"]),
                    ("porcelain", os.environ["CKPT_PORCELAIN"])):
    if ck.get(field) != want:
        refuse("quad mismatch on " + field)
if ck.get("log") != logpath:
    refuse("checkpoint log path does not match live log")
try:
    with open(logpath, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
except OSError:
    refuse("cannot read log " + logpath)
verified = []
for p in ck.get("passed", []):
    cid = p.get("id")
    if cid in FRESH:
        continue
    if cid not in SKIPPABLE:
        print("RESUME-NOTE: checkpoint entry " + repr(cid) + " is not a known skippable control - will run fresh")
        continue
    ll = p.get("log_lines") or []
    if len(ll) != 2:
        print("RESUME-EVIDENCE-MISMATCH: " + cid + " has no log_lines - will run fresh")
        continue
    a, b = ll
    def note_ok(line, cid):
        p = "--- " + cid
        return line.startswith(p) and len(line) > len(p) and line[len(p)] in (":", " ")
    ok_a = 1 <= a <= len(lines) and note_ok(lines[a-1], cid)
    ok_b = 1 <= b <= len(lines) and lines[b-1].startswith("PASS: " + cid + " ")
    if not (ok_a and ok_b):
        print("RESUME-EVIDENCE-MISMATCH: " + cid + " log lines " + str(a) + "-" + str(b) + " do not name it - will run fresh")
        continue
    verified.append(cid + "|" + str(p.get("at", "?")) + "|" + str(a) + "|" + str(b))
with open(outpath, "w", encoding="utf-8") as f:
    f.write("\n".join(verified) + ("\n" if verified else ""))
print("RESUME-VERIFIED: " + str(len(verified)) + " controls skippable (" + ", ".join(v.split("|")[0] for v in verified) + ")")
PYEOF
  if [ $? -eq 2 ]; then
    if [ -f "$REPAIR_CHECKPOINT" ]; then
      mv "$REPAIR_CHECKPOINT" "$REPAIR_CHECKPOINT.refused-$(date -u +%Y%m%dT%H%M%SZ)"
      echo "RESUME-REFUSED: checkpoint moved aside - running FULL"
    fi
    RESUME_MODE=0
  fi
}
# --- end checkpoint/resume ---
# The helper derives the live key list exactly like main() does,
# then builds every synthetic summary file with the real
# fingerprint and the real HEAD commit (or a deliberately
# foreign/stale one where the case demands it).
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, subprocess, sys
work = sys.argv[1]
import os
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
fp = m.matrix_fingerprint(keys)
kfp = m.cell_list_fingerprint(keys)
head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=os.environ["MATRIX_ROOT"],
                      capture_output=True, text=True).stdout.strip()
print(f"live matrix: {len(keys)} keys, fingerprint {fp[:12]}..., HEAD {head[:12]}...")
FOREIGN = "deadbeef" * 5

def summary(path, rotations, full=None, version=4, h=None, commit=None):
    s = {"matrix_version": version, "matrix_hash": h or fp,
         "updated_ts": "2026-12-05T10:00:00Z", "commit": commit or head,
         "full": full, "rotations": rotations}
    with open(path, "w", encoding="ascii") as f:
        f.write(json.dumps(s, indent=2) + "\n")

def modes_for(r, mode, commit=None):
    # Per-mode subfields for one rotation entry: a --full stamp
    # covers all 23 keys per mode; a rotation/auto stamp covers
    # the rotation's sample per mode (3, 2 for rotation 7).
    # Section 69: each subfield carries its own stamp.
    c = commit or head
    if mode == "full":
        return ({"delete": {"passed": 23, "total": 23,
                            "ts": "2026-12-05T10:00:00Z",
                            "commit": c, "keys_fp": kfp},
                 "corrupt": {"passed": 23, "total": 23,
                             "ts": "2026-12-05T10:00:00Z",
                             "commit": c, "keys_fp": kfp}}, 46, 46)
    per = 2 if r == 7 else 3
    return ({"delete": {"passed": per, "total": per,
                        "ts": "2026-12-05T10:00:00Z",
                        "commit": c, "keys_fp": kfp},
             "corrupt": {"passed": per, "total": per,
                         "ts": "2026-12-05T10:00:00Z",
                         "commit": c, "keys_fp": kfp}},
            2 * per, 2 * per)

def rot(r, mode="full", commit=None):
    # Council 122 C3: entries carry NO top-level ts/commit.
    modes, top_p, top_t = modes_for(r, mode, commit)
    return {"mode": mode, "passed": top_p, "total": top_t,
            "modes": modes}

def full46(commit=None):
    return {"passed": 46, "total": 46,
            "modes": {"delete": {"passed": 23, "total": 23,
                                 "ts": "2026-12-05T10:00:00Z",
                                 "commit": commit or head, "keys_fp": kfp},
                      "corrupt": {"passed": 23, "total": 23,
                                  "ts": "2026-12-05T10:00:00Z",
                                  "commit": commit or head, "keys_fp": kfp}}}

# R1: rotations 0-6 complete (full 46/46), rotation 7 missing.
summary(f"{work}/r1.json", {str(r): rot(r) for r in range(7)}, full=full46())
# R2: gap + foreign commit on rotation 0 (patchwork: 2 commits).
rots2 = {str(r): rot(r) for r in range(7)}
rots2["0"] = rot(0, commit=FOREIGN)
summary(f"{work}/r2.json", rots2, full=None)
# R3: stale matrix (version 0, zero hash), rotations present.
summary(f"{work}/r3.json", {str(r): rot(r) for r in range(8)},
        full=full46(), version=0, h="0" * 64)
# R4: complete (8 rotations + full entry, all HEAD).
summary(f"{work}/r4.json", {str(r): rot(r) for r in range(8)}, full=full46())
# R7: mixed commits (0-3 HEAD, 4-6 foreign) + rotation 7 missing.
rots7 = {str(r): rot(r) for r in range(4)}
rots7.update({str(r): rot(r, commit=FOREIGN) for r in range(4, 7)})
summary(f"{work}/r7.json", rots7, full=None)
# R8: rotation 3 shallow subfield (delete 2/2, sample is 3) and
# corrupt never stamped; rest full. The delete subfield carries
# a valid stamp, so the shallow note (not the stamp note) fires.
rots8 = {str(r): rot(r) for r in range(8)}
rots8["3"] = {"mode": "rotation", "passed": 2, "total": 2,
              "modes": {"delete": {"passed": 2, "total": 2,
                                   "ts": "2026-12-05T10:00:00Z",
                                   "commit": head, "keys_fp": kfp}}}
summary(f"{work}/r8.json", rots8, full=full46())
# R8b: full entry shallow (3/3) but rotations complete.
summary(f"{work}/r8b.json", {str(r): rot(r) for r in range(8)},
        full={"passed": 3, "total": 3})
# R10 (section 68): rotation 2 delete-only (one mode, partial);
# rest complete v3. The repair must re-run the WHOLE rotation
# (both modes), not just the missing mode. The delete subfield
# carries a valid stamp, so only the missing-corrupt note fires.
rots10 = {str(r): rot(r) for r in range(8)}
rots10["2"] = {"mode": "rotation", "passed": 3, "total": 3,
               "modes": {"delete": {"passed": 3, "total": 3,
                                    "ts": "2026-12-05T10:00:00Z",
                                    "commit": head, "keys_fp": kfp}}}
summary(f"{work}/r10.json", rots10, full=None)
# R11 (section 68): a v1 summary (version 1, old-shaped entries
# with no per-mode subfields, current hash) - the version bump
# must RESET it loudly, never merge it silently.
rots11 = {}
for r in range(8):
    modes, top_p, top_t = modes_for(r, "full")
    rots11[str(r)] = {"mode": "full", "passed": top_p,
                      "total": top_t}
summary(f"{work}/r11.json", rots11, full=full46(), version=1)
print("helper done")
print(f"FP={fp}")
print(f"HEAD={head}")
PYEOF
HELPER_RC=$?
if [ "$HELPER_RC" -ne 0 ]; then
  echo "FAIL: helper failed (rc=$HELPER_RC)"
  exit 1
fi
FP=$(python3 -c "import json; print(json.load(open('$WORK/r4.json'))['matrix_hash'])")
HEAD=$(python3 -c "import json; print(json.load(open('$WORK/r4.json'))['rotations']['0']['modes']['delete']['commit'])")
if [ "$RESUME_MODE" = "1" ]; then resume_load; fi

repair() { # repair <summary> <histfile> -> stdout in $ROUT, rc in $RRC
  ROUT="$(python3 "$MATRIX" --repair-coverage --coverage-file "$1" --history-file "$2" 2>&1)"
  RRC=$?
}
hist_lines() { # hist_lines <histfile> <rotation> -> count
  if [ -f "$1" ]; then grep -c "\"rotation\": $2" "$1" || true; else echo 0; fi
}

note "R1: one gap (rotation 7) on HEAD + full depth -> repair runs only rotation 7 (both modes), then PASS"
repair "$WORK/r1.json" "$WORK/r1-hist.jsonl"
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "repair-coverage: PASS" \
   && [ "$(hist_lines "$WORK/r1-hist.jsonl" 7)" -eq 2 ] \
   && python3 -c "import json,sys; s=json.load(open('$WORK/r1.json')); e=s['rotations'].get('7',{}); m=e.get('modes',{}); d=m.get('delete',{}); c=m.get('corrupt',{}); sys.exit(0 if e.get('passed')==4 and e.get('total')==4 and d.get('passed')==d.get('total')==2 and c.get('passed')==c.get('total')==2 and d.get('ts') and d.get('commit') and c.get('ts') and c.get('commit') else 1)"; then
  ok "R1 repaired rotation 7 only (2 runs), final PASS, both subfields 2/2"
else
  bad "R1 (rc=$RRC): $ROUT"
fi

note "R2: gap + foreign commit (patchwork) -> refuse before any run, summary unchanged"
if ! resume_skip "R2"; then
SHA_BEFORE=$(sha256sum "$WORK/r2.json" | cut -d' ' -f1)
repair "$WORK/r2.json" "$WORK/r2-hist.jsonl"
SHA_AFTER=$(sha256sum "$WORK/r2.json" | cut -d' ' -f1)
if [ "$RRC" -ne 0 ] && printf '%s' "$ROUT" | grep -q "provenance refused" \
   && [ "$SHA_BEFORE" = "$SHA_AFTER" ] && [ ! -s "$WORK/r2-hist.jsonl" ]; then
  ok "R2 refused patchwork, no runs, summary byte-identical"
else
  bad "R2 (rc=$RRC): $ROUT"
fi
fi

note "R3: stale matrix -> loud RESET, repair all 8 rotations, new hash"
repair "$WORK/r3.json" "$WORK/r3-hist.jsonl"
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "RESET" \
   && printf '%s' "$ROUT" | grep -q "repair-coverage: PASS" \
   && [ "$(wc -l < "$WORK/r3-hist.jsonl")" -eq 16 ] \
   && python3 -c "import json,sys; s=json.load(open('$WORK/r3.json')); sys.exit(0 if s['matrix_hash']=='$FP' and s['matrix_version']==4 and len(s['rotations'])==8 else 1)"; then
  ok "R3 reset + repaired all 8 (16 runs), hash refreshed, version 4, final PASS"
else
  bad "R3 (rc=$RRC): $ROUT"
fi

note "R4: complete summary -> PASS, nothing to do, no runs"
if ! resume_skip "R4"; then
repair "$WORK/r4.json" "$WORK/r4-hist.jsonl"
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "nothing to do" \
   && [ ! -s "$WORK/r4-hist.jsonl" ]; then
  ok "R4 no-op PASS, no runs"
else
  bad "R4 (rc=$RRC): $ROUT"
fi
fi

note "R5: a rotation failing mid-repair -> immediate named FAIL, no partial seal (in-process, fake runner)"
if ! resume_skip "R5"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, io, json, os, sys
from contextlib import redirect_stdout
work = sys.argv[1]
import os
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
# Build the R5 summary: rotations 0,1,3-7 complete, rotation 2 missing.
import subprocess
head = subprocess.run(["git", "rev-parse", "HEAD"],
    cwd=os.environ["MATRIX_ROOT"],
    capture_output=True, text=True).stdout.strip()
fp = m.matrix_fingerprint(keys)
kfp = m.cell_list_fingerprint(keys)
def rot(r):
    return {"mode": "full", "passed": 46, "total": 46,
            "modes": {"delete": {"passed": 23, "total": 23,
                                 "ts": "2026-12-05T10:00:00Z",
                                 "commit": head, "keys_fp": kfp},
                      "corrupt": {"passed": 23, "total": 23,
                                  "ts": "2026-12-05T10:00:00Z",
                                  "commit": head, "keys_fp": kfp}}}
s = {"matrix_version": 4, "matrix_hash": fp, "updated_ts": "2026-12-05T10:00:00Z",
     "commit": head,
     "full": {"passed": 46, "total": 46,
              "modes": {"delete": {"passed": 23, "total": 23,
                                   "ts": "2026-12-05T10:00:00Z",
                                   "commit": head, "keys_fp": kfp},
                        "corrupt": {"passed": 23, "total": 23,
                                    "ts": "2026-12-05T10:00:00Z",
                                    "commit": head, "keys_fp": kfp}}},
     "rotations": {str(r): rot(r) for r in [0, 1, 3, 4, 5, 6, 7]}}
with open(f"{work}/r5.json", "w", encoding="ascii") as f:
    f.write(json.dumps(s, indent=2) + "\n")
before = open(f"{work}/r5.json", "rb").read()
calls = []
def fake_runner(argv):
    calls.append(argv)
    # rotation 2 delete "succeeds", rotation 2 corrupt "fails"
    if argv[:2] == ["--rotation", "2"] and "--corrupt" in argv:
        return 1
    return 0
buf = io.StringIO()
with redirect_stdout(buf):
    rc = m.repair_coverage(keys, f"{work}/r5.json", f"{work}/r5-hist.jsonl",
                           runner=fake_runner)
out = buf.getvalue()
after = open(f"{work}/r5.json", "rb").read()
ok = (rc == 1
      and "FAIL: repair stopped - rotation 2 corrupt failed" in out
      and "repair-coverage: PASS" not in out
      and len(calls) == 2
      and calls[0][:2] == ["--rotation", "2"]
      and calls[1][:2] == ["--rotation", "2"]
      and before == after
      and not __import__("os").path.exists(f"{work}/r5-hist.jsonl"))
print(("R5-OK" if ok else "R5-BAD") + f" rc={rc} calls={len(calls)}")
print(out)
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R5 stops at first failing rotation, named FAIL, no seal, summary unchanged"; else bad "R5 in-process test failed (see above)"; fi
fi

note "R6: regression - strict controls S1-S12c re-run green (repo copy: check-29 T1-T8 run in the dev copy only)"
if ! resume_skip "R6"; then
if bash "$ROOT/scripts/check30-strict-tests.sh" > "$WORK/r6-strict.log" 2>&1; then
  ok "R6 strict controls S1-S12c green"
else
  bad "R6 strict controls failed (see $WORK/r6-strict.log)"
fi
fi

note "R7: mixed commits (0-3 HEAD, 4-6 foreign) + gap -> refuse before any run, summary unchanged"
if ! resume_skip "R7"; then
SHA_BEFORE=$(sha256sum "$WORK/r7.json" | cut -d' ' -f1)
repair "$WORK/r7.json" "$WORK/r7-hist.jsonl"
SHA_AFTER=$(sha256sum "$WORK/r7.json" | cut -d' ' -f1)
if [ "$RRC" -ne 0 ] && printf '%s' "$ROUT" | grep -q "provenance refused" \
   && [ "$SHA_BEFORE" = "$SHA_AFTER" ] && [ ! -s "$WORK/r7-hist.jsonl" ]; then
  ok "R7 refused mixed-commit summary, no runs, summary byte-identical"
else
  bad "R7 (rc=$RRC): $ROUT"
fi
fi

note "R8: shallow rotation entry (delete 2/2, sample is 3; corrupt never stamped) -> named, treated as missing, re-run at full depth"
repair "$WORK/r8.json" "$WORK/r8-hist.jsonl"
# C3 (council 122): the repair names a commit-less mode "records no commit"
# and treats the rotation as missing before reaching the "shallow entry"
# note, so the R8 assertion reads the C3-era naming.
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "records no commit" \
   && printf '%s' "$ROUT" | grep -q "repair-coverage: PASS" \
   && [ "$(hist_lines "$WORK/r8-hist.jsonl" 3)" -eq 2 ] \
   && python3 -c "import json,sys; s=json.load(open('$WORK/r8.json')); e=s['rotations']['3']; m=e.get('modes',{}); d=m.get('delete',{}); c=m.get('corrupt',{}); sys.exit(0 if e['passed']==e['total']==6 and d.get('passed')==d.get('total')==3 and c.get('passed')==c.get('total')==3 and d.get('ts') and d.get('commit') and c.get('ts') and c.get('commit') else 1)"; then
  ok "R8 shallow rotation 3 re-run (2 runs), final PASS at full depth, both subfields 3/3"
else
  bad "R8 (rc=$RRC): $ROUT"
fi

note "R8b: shallow FULL entry (3/3) but rotations complete -> ignored with a note, PASS, no runs"
if ! resume_skip "R8b"; then
repair "$WORK/r8b.json" "$WORK/r8b-hist.jsonl"
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "full entry shallow" \
   && printf '%s' "$ROUT" | grep -q "nothing to do" \
   && [ ! -s "$WORK/r8b-hist.jsonl" ]; then
  ok "R8b shallow full entry ignored, PASS, no runs"
else
  bad "R8b (rc=$RRC): $ROUT"
fi
fi

note "R9 (section 68): accumulation, not erasure - delete stamp then corrupt stamp on one rotation keeps BOTH subfields (in-process)"
if ! resume_skip "R9"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r9.json"
sample0 = m.sample_keys(keys, 0)
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
s1 = json.load(open(cov))
e1 = s1["rotations"]["0"]
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="corrupt")
s2 = json.load(open(cov))
e2 = s2["rotations"]["0"]
ok = (s1["matrix_version"] == 4
      and e1["modes"]["delete"].get("passed") == 3
      and e1["modes"]["delete"].get("total") == 3
      and e1["modes"]["delete"].get("ts")
      and e1["modes"]["delete"].get("commit")
      and e1["passed"] == 3 and e1["total"] == 3
      and e2["modes"]["delete"].get("passed") == 3
      and e2["modes"]["delete"].get("total") == 3
      and e2["modes"]["corrupt"].get("passed") == 3
      and e2["modes"]["corrupt"].get("total") == 3
      and e2["modes"]["delete"].get("ts")
      and e2["modes"]["corrupt"].get("ts")
      and e2["passed"] == 6 and e2["total"] == 6)
print(("R9-OK" if ok else "R9-BAD")
      + f" after-delete={e1} after-corrupt={e2}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R9 delete+corrupt accumulate in one entry (3/3 + 3/3 = 6/6)"; else bad "R9 in-process test failed (see above)"; fi
fi

note "R9b (section 68, council 121 condition 3): merge is monotone - a shallower re-stamp never downgrades a deeper subfield (in-process)"
if ! resume_skip "R9b"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r9b.json"
sample0 = m.sample_keys(keys, 0)
# A --full stamp first (both modes, 23 cells each).
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov, cell_mode="both")
s1 = json.load(open(cov))
e1 = s1["rotations"]["0"]
# Then a shallow --auto delete re-stamp (3/3) must NOT downgrade it.
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
s2 = json.load(open(cov))
e2 = s2["rotations"]["0"]
ok = (e1["modes"]["delete"].get("passed") == 23
      and e1["modes"]["delete"].get("total") == 23
      and e1["modes"]["corrupt"].get("passed") == 23
      and e1["modes"]["corrupt"].get("total") == 23
      and e1["passed"] == 46
      and e2["modes"]["delete"].get("passed") == 23
      and e2["modes"]["delete"].get("total") == 23
      and e2["modes"]["corrupt"].get("passed") == 23
      and e2["modes"]["corrupt"].get("total") == 23
      and e2["passed"] == 46 and e2["mode"] == "rotation")
print(("R9b-OK" if ok else "R9b-BAD")
      + f" after-full={e1} after-shallow={e2}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R9b merge monotone (23/23 survives a 3/3 re-stamp)"; else bad "R9b in-process test failed (see above)"; fi
fi

note "R10 (section 68): delete-only (partial) rotation 2 -> named as partial, WHOLE rotation re-run (both modes), final PASS"
repair "$WORK/r10.json" "$WORK/r10-hist.jsonl"
# C3 (council 122): same as R8 - a commit-less mode is named
# "records no commit" before the "not stamped" note is reachable.
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "records no commit" \
   && printf '%s' "$ROUT" | grep -q "repair-coverage: PASS" \
   && [ "$(hist_lines "$WORK/r10-hist.jsonl" 2)" -eq 2 ] \
   && python3 -c "import json,sys; s=json.load(open('$WORK/r10.json')); e=s['rotations']['2']; m=e.get('modes',{}); d=m.get('delete',{}); c=m.get('corrupt',{}); sys.exit(0 if e['passed']==e['total']==6 and d.get('passed')==d.get('total')==3 and c.get('passed')==c.get('total')==3 and d.get('ts') and d.get('commit') and c.get('ts') and c.get('commit') else 1)"; then
  ok "R10 partial rotation 2 re-run whole (2 runs), final PASS, both subfields 3/3"
else
  bad "R10 (rc=$RRC): $ROUT"
fi

note "R11 (section 68): v1 summary (version 1, old-shaped entries, current hash) -> loud RESET, never silent merge; repair all 8, new version 4"
repair "$WORK/r11.json" "$WORK/r11-hist.jsonl"
if [ "$RRC" -eq 0 ] && printf '%s' "$ROUT" | grep -q "RESET" \
   && printf '%s' "$ROUT" | grep -q "repair-coverage: PASS" \
   && [ "$(wc -l < "$WORK/r11-hist.jsonl")" -eq 16 ] \
   && python3 -c "import json,sys; s=json.load(open('$WORK/r11.json')); sys.exit(0 if s['matrix_version']==4 and s['matrix_hash']=='$FP' and len(s['rotations'])==8 else 1)"; then
  ok "R11 v1 reset + repaired all 8 (16 runs), version 4, final PASS"
else
  bad "R11 (rc=$RRC): $ROUT"
fi

note "R12 (section 69): mixed-commit entry - delete stamped on commit A, corrupt on commit B (in-process, monkeypatched HEAD)"
if ! resume_skip "R12"; then
python3 - "$WORK" <<'PYEOF'
import hashlib, importlib.util, io, json, os, subprocess, sys
from contextlib import redirect_stdout
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r12.json"
sample0 = m.sample_keys(keys, 0)
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
real_commit = m._current_commit
# Part A (writer): delete stamped under commit A, corrupt under B.
m._current_commit = lambda: COMMIT_A
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
s1 = json.load(open(cov))
m._current_commit = lambda: COMMIT_B
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="corrupt")
m._current_commit = real_commit
s2 = json.load(open(cov))
e2 = s2["rotations"]["0"]
writer_ok = (s2["matrix_version"] == 4
             and "ts" not in e2 and "commit" not in e2
             and e2["modes"]["delete"].get("commit") == COMMIT_A
             and e2["modes"]["corrupt"].get("commit") == COMMIT_B
             and e2["modes"]["delete"].get("ts")
             and e2["modes"]["corrupt"].get("ts")
             and e2["passed"] == 6 and e2["total"] == 6)
# Part B (reader): the strict reader must FAIL naming the
# patchwork - the mixed entry must NOT pass silently.
proc = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
reader_ok = (proc.returncode == 1
             and "entries span" in proc.stdout
             and "bbbbbbbbbbbb" in proc.stdout)
# Part C (repair): refuse before any run, summary unchanged.
before = open(cov, "rb").read()
calls = []
def refusing_runner(argv):
    calls.append(argv)
    return 0
buf = io.StringIO()
with redirect_stdout(buf):
    rc = m.repair_coverage(keys, cov, f"{work}/r12-hist.jsonl",
                           runner=refusing_runner)
out = buf.getvalue()
after = open(cov, "rb").read()
repair_ok = (rc == 1 and "provenance refused" in out
             and len(calls) == 0 and before == after
             and not os.path.exists(f"{work}/r12-hist.jsonl"))
# Part D (v2 loud reset): a v2 summary (old version, no
# subfield stamps) resets loudly and is repaired to v4 by a
# stamping fake runner - no real cells, in-process.
fp = m.matrix_fingerprint(keys)
v2 = {"matrix_version": 2, "matrix_hash": fp,
      "updated_ts": "2026-12-05T10:00:00Z", "commit": COMMIT_A,
      "full": None,
      "rotations": {str(r): {"ts": "2026-12-05T10:00:00Z",
                             "commit": COMMIT_A, "mode": "full",
                             "passed": 46, "total": 46}
                    for r in range(8)}}
cov2 = f"{work}/r12-v2.json"
with open(cov2, "w", encoding="ascii") as f:
    f.write(json.dumps(v2, indent=2) + "\n")
stamp_calls = []
def stamping_runner(argv):
    stamp_calls.append(argv)
    r = int(argv[argv.index("--rotation") + 1])
    corrupt = "--corrupt" in argv
    sample = m.sample_keys(keys, r)
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov2,
                      cell_mode="corrupt" if corrupt else "delete")
    return 0
buf2 = io.StringIO()
with redirect_stdout(buf2):
    rc2 = m.repair_coverage(keys, cov2, f"{work}/r12-v2-hist.jsonl",
                            runner=stamping_runner)
out2 = buf2.getvalue()
s3 = json.load(open(cov2))
reset_ok = (rc2 == 0 and "RESET" in out2
            and "repair-coverage: PASS" in out2
            and len(stamp_calls) == 16
            and s3["matrix_version"] == 4
            and len(s3["rotations"]) == 8
            and all(s3["rotations"][str(r)]["modes"][mm].get("ts")
                    and s3["rotations"][str(r)]["modes"][mm].get("commit")
                    and s3["rotations"][str(r)]["modes"][mm].get("keys_fp")
                    == m.cell_list_fingerprint(keys)
                    for r in range(8) for mm in ("delete", "corrupt")))
ok = writer_ok and reader_ok and repair_ok and reset_ok
print(("R12-OK" if ok else "R12-BAD")
      + f" writer={writer_ok} reader={reader_ok}"
      f" repair={repair_ok} reset={reset_ok}"
      f" entry={e2} reader_rc={proc.returncode}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R12 mixed-commit entry written (A/B stamps), named by strict reader, refused by repair, v2 reset to v4"; else bad "R12 in-process test failed (see above)"; fi
fi

note "R13 (section 69, monotone WITH stamps): a shallower re-stamp keeps the deeper subfield's ORIGINAL ts/commit (in-process)"
if ! resume_skip "R13"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r13.json"
sample0 = m.sample_keys(keys, 0)
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
real_commit = m._current_commit
# A --full stamp first under commit A (both modes, 23 each).
m._current_commit = lambda: COMMIT_A
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov, cell_mode="both")
s1 = json.load(open(cov))
e1 = s1["rotations"]["0"]
ts1 = e1["modes"]["delete"]["ts"]
# Then a shallow --auto delete re-stamp (3/3) under commit B.
m._current_commit = lambda: COMMIT_B
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
m._current_commit = real_commit
s2 = json.load(open(cov))
e2 = s2["rotations"]["0"]
ok = (e1["modes"]["delete"].get("passed") == 23
      and e1["modes"]["delete"].get("commit") == COMMIT_A
      and "ts" not in e2 and "commit" not in e2
      and e2["modes"]["delete"].get("passed") == 23
      and e2["modes"]["delete"].get("total") == 23
      and e2["modes"]["delete"].get("commit") == COMMIT_A
      and e2["modes"]["delete"].get("ts") == ts1
      and e2["modes"]["corrupt"].get("commit") == COMMIT_A
      and e2["passed"] == 46 and e2["mode"] == "rotation")
print(("R13-OK" if ok else "R13-BAD")
      + f" after-full={e1} after-shallow={e2}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R13 deeper stamp keeps its original ts/commit (23/23 on A survives a 3/3 re-stamp on B)"; else bad "R13 in-process test failed (see above)"; fi
fi

note "R14 (section 71): dirty tree -> writer stamps dirty=true in both subfields; strict reader still PASSES and reports 16/16; kept deeper stamp keeps its ORIGINAL dirty=false (in-process)"
if ! resume_skip "R14"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, subprocess, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r14.json"
# Part A (writer): a dirty tree stamps dirty=true in every
# subfield it writes (8 rotations x 2 modes).
m._tree_status = lambda: (True, ["scripts/seal-deletion-matrix.py"])
for r in range(8):
    sample = m.sample_keys(keys, r)
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov,
                      cell_mode="delete")
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov,
                      cell_mode="corrupt")
s = json.load(open(cov))
all_dirty = all(sub.get("dirty") is True
                for e in s["rotations"].values()
                for sub in e["modes"].values())
# Part B (reader): the strict reader PASSES a fully dirty
# summary (recording only) and reports the share.
proc = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
reader_ok = (proc.returncode == 0
             and "dirty stamps: 16/16 (0 unknown)" in proc.stdout
             and "portable coverage complete" in proc.stdout)
# Part C (monotone keep): a deep CLEAN stamp (23/23, dirty
# false) keeps its ORIGINAL dirty value under a shallow
# dirty re-stamp (3/3) - the §69 keep rule extends to the
# flag: a re-stamp never re-flags a stamp it did not
# replace.
cov2 = f"{work}/r14-keep.json"
m._tree_status = lambda: (False, [])
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov2, cell_mode="both")
m._tree_status = lambda: (True, ["scripts/seal-deletion-matrix.py"])
sample0 = m.sample_keys(keys, 0)
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov2, cell_mode="delete")
s2 = json.load(open(cov2))
e2 = s2["rotations"]["0"]
keep_ok = (e2["modes"]["delete"].get("passed") == 23
           and e2["modes"]["delete"].get("total") == 23
           and e2["modes"]["delete"].get("dirty") is False
           and e2["modes"]["corrupt"].get("dirty") is False
           and e2["passed"] == 46)
ok = all_dirty and reader_ok and keep_ok
print(("R14-OK" if ok else "R14-BAD")
      + f" all_dirty={all_dirty} reader={reader_ok}"
      f" keep={keep_ok} entry={e2}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R14 dirty tree stamps dirty=true (16/16), strict passes reporting 16/16, kept deep stamp keeps dirty=false"; else bad "R14 in-process test failed (see above)"; fi
fi

note "R15 (section 71): clean tree -> writer stamps dirty=false in both subfields; a pre-§71 summary without any dirty field passes strict reading as unknown, never as clean (in-process)"
if ! resume_skip "R15"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, subprocess, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r15.json"
# Part A (writer): a clean tree stamps dirty=false in every
# subfield it writes (8 rotations x 2 modes).
m._tree_status = lambda: (False, [])
for r in range(8):
    sample = m.sample_keys(keys, r)
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov,
                      cell_mode="delete")
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov,
                      cell_mode="corrupt")
s = json.load(open(cov))
all_clean = all(sub.get("dirty") is False
                for e in s["rotations"].values()
                for sub in e["modes"].values())
proc = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
reader_ok = (proc.returncode == 0
             and "dirty stamps: 0/16 (0 unknown)" in proc.stdout
             and "portable coverage complete" in proc.stdout)
# Part B (backward tolerance): strip every dirty field - a
# pre-§71 v3 summary - the strict reader must still PASS
# and read the missing field as unknown, never as clean.
for e in s["rotations"].values():
    for sub in e["modes"].values():
        sub.pop("dirty", None)
if isinstance(s.get("full"), dict):
    for sub in s["full"].get("modes", {}).values():
        if isinstance(sub, dict):
            sub.pop("dirty", None)
with open(cov, "w", encoding="ascii") as f:
    f.write(json.dumps(s, indent=2) + "\n")
proc2 = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
old_ok = (proc2.returncode == 0
          and "dirty stamps: 0/16 (16 unknown)" in proc2.stdout
          and "portable coverage complete" in proc2.stdout)
ok = all_clean and reader_ok and old_ok
print(("R15-OK" if ok else "R15-BAD")
      + f" all_clean={all_clean} reader={reader_ok}"
      f" old={old_ok}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R15 clean tree stamps dirty=false (0/16), pre-§71 summary passes strict as 0/16 (16 unknown)"; else bad "R15 in-process test failed (see above)"; fi
fi

note "R16 (section 71, council 123 C3): the real _tree_dirty() sensor in a scratch git repo - clean False, summary-only False, untracked True, tracked-modified True, .tmp sibling False (in-process)"
if ! resume_skip "R16"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, os, subprocess, sys, tempfile
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tmp = tempfile.mkdtemp(prefix="c239-r16-")
def git(*args):
    return subprocess.run(["git", *args], cwd=tmp,
                          capture_output=True, text=True)
git("init", "-q")
git("config", "user.email", "r16@test.local")
git("config", "user.name", "R16")
os.makedirs(os.path.join(tmp, "scripts"), exist_ok=True)
open(os.path.join(tmp, "scripts", "code.py"), "w").write("x = 1\n")
git("add", ".")
git("commit", "-qm", "base")
# The sensor reads cwd=str(ROOT) - point the module at the
# scratch repo for the five cases. (The None path - git
# unavailable - is best-effort code, documented, not
# simulated here.)
m.ROOT = tmp
cases = {}
cases["clean"] = (m._tree_dirty(), False)
# (b) the summary file alone modified -> False (excluded:
# the writer rewrites it on every stamp).
open(os.path.join(tmp, "scripts",
                  ".seal-matrix-coverage.json"), "w").write("{}\n")
cases["summary-only"] = (m._tree_dirty(), False)
os.remove(os.path.join(tmp, "scripts",
                       ".seal-matrix-coverage.json"))
# (c) an untracked file -> True.
open(os.path.join(tmp, "untracked.txt"), "w").write("new\n")
cases["untracked"] = (m._tree_dirty(), True)
os.remove(os.path.join(tmp, "untracked.txt"))
# (d) a tracked file modified -> True.
open(os.path.join(tmp, "scripts", "code.py"), "a").write("y = 2\n")
cases["tracked-modified"] = (m._tree_dirty(), True)
subprocess.run(["git", "checkout", "--", "scripts/code.py"],
               cwd=tmp, capture_output=True)
# (e) the .tmp sibling alone -> False (same logical file).
open(os.path.join(tmp, "scripts",
                  ".seal-matrix-coverage.json.tmp"), "w").write("{}\n")
cases["tmp-sibling"] = (m._tree_dirty(), False)
ok = all(got == want for got, want in cases.values())
print(("R16-OK" if ok else "R16-BAD") + f" {cases}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R16 real sensor: clean False, summary-only False, untracked True, tracked-modified True, .tmp sibling False"; else bad "R16 in-process test failed (see above)"; fi
fi

note "R17 (section 71, council 123 adopted idea): dirty_paths recorded per subfield - sorted, capped at 20 with total; kept deeper stamp keeps its original paths (in-process)"
if ! resume_skip "R17"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r17.json"
# Part A: unsorted input paths are stored sorted, capped at
# 20, total kept - in BOTH subfields of the rotation.
m._tree_status = lambda: (True, ["b.py", "a.py"])
sample0 = m.sample_keys(keys, 0)
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="corrupt")
s = json.load(open(cov))
e0 = s["rotations"]["0"]
paths_ok = all(sub.get("dirty_paths") == ["a.py", "b.py"]
               and sub.get("dirty_paths_total") == 2
               and sub.get("dirty") is True
               for sub in e0["modes"].values())
# Part B: cap - 25 paths -> first 20 stored, total 25.
m._tree_status = lambda: (True, [f"f{i:02d}.py" for i in range(25)])
m.update_coverage("rotation", 1, m.sample_keys(keys, 1), keys, 3, 3, 0,
                  coverage_path=cov, cell_mode="delete")
s = json.load(open(cov))
e1 = s["rotations"]["1"]["modes"]["delete"]
cap_ok = (len(e1.get("dirty_paths", [])) == 20
          and e1.get("dirty_paths_total") == 25
          and e1["dirty_paths"][0] == "f00.py"
          and e1["dirty_paths"][-1] == "f19.py")
# Part C: keep - a deep CLEAN stamp (23/23, no paths) keeps
# its original paths (none) and dirty=False under a shallow
# dirty re-stamp (3/3) - the §69 keep rule extends to paths.
cov2 = f"{work}/r17-keep.json"
m._tree_status = lambda: (False, [])
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov2, cell_mode="both")
m._tree_status = lambda: (True, ["z.py"])
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov2, cell_mode="delete")
s2 = json.load(open(cov2))
e2 = s2["rotations"]["0"]
keep_ok = (e2["modes"]["delete"].get("passed") == 23
           and e2["modes"]["delete"].get("dirty") is False
           and "dirty_paths" not in e2["modes"]["delete"]
           and e2["modes"]["corrupt"].get("dirty") is False)
ok = paths_ok and cap_ok and keep_ok
print(("R17-OK" if ok else "R17-BAD")
      + f" paths={paths_ok} cap={cap_ok} keep={keep_ok}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R17 dirty_paths sorted + capped at 20 with total, kept deep stamp keeps original paths"; else bad "R17 in-process test failed (see above)"; fi
fi

note "R18 (section 70): writer stamps keys_fp in both rotation subfields and both full subfields; kept deeper stamp keeps its ORIGINAL fingerprint (in-process)"
if ! resume_skip "R18"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, os, sys
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r18.json"
kfp = m.cell_list_fingerprint(keys)
# Part A: a --full stamp writes keys_fp in both rotation
# subfields (all 8 rotations) and both `full` subfields.
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov, cell_mode="both")
s = json.load(open(cov))
stamped_ok = (s["matrix_version"] == 4
              and all(sub.get("keys_fp") == kfp
                      for e in s["rotations"].values()
                      for sub in e["modes"].values())
              and all(sub.get("keys_fp") == kfp
                      for sub in s["full"]["modes"].values()))
# Part B: keep - a deep stamp (23/23) keeps its ORIGINAL
# fingerprint under a shallow re-stamp - the section 69
# keep rule extends to the fingerprint (the kept dict is
# untouched, so its ts and its keys_fp are both original).
COMMIT_A = "a" * 40
real_commit = m._current_commit
m._current_commit = lambda: COMMIT_A
cov2 = f"{work}/r18-keep.json"
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov2, cell_mode="both")
s1 = json.load(open(cov2))
e1 = s1["rotations"]["0"]
ts1 = e1["modes"]["delete"]["ts"]
m._current_commit = lambda: "b" * 40
sample0 = m.sample_keys(keys, 0)
m.update_coverage("rotation", 0, sample0, keys, 3, 3, 0,
                  coverage_path=cov2, cell_mode="delete")
m._current_commit = real_commit
s2 = json.load(open(cov2))
e2 = s2["rotations"]["0"]
keep_ok = (e2["modes"]["delete"].get("passed") == 23
           and e2["modes"]["delete"].get("keys_fp") == kfp
           and e2["modes"]["delete"].get("ts") == ts1
           and e2["modes"]["delete"].get("commit") == COMMIT_A)
ok = stamped_ok and keep_ok
print(("R18-OK" if ok else "R18-BAD")
      + f" stamped={stamped_ok} keep={keep_ok}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R18 writer stamps keys_fp (rotation + full subfields), kept deep stamp keeps its original fingerprint"; else bad "R18 in-process test failed (see above)"; fi
fi

note "R19 (section 70): provenance_check fails loudly on a drifted fingerprint; --repair-coverage refuses the drifted summary without re-stamping it (in-process)"
python3 - "$WORK" <<'PYEOF'
import importlib.util, io, json, os, subprocess, sys
from contextlib import redirect_stdout
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r19.json"
kfp = m.cell_list_fingerprint(keys)
# Build a complete v4 summary with the real writer, then
# drift ONE subfield's fingerprint by hand.
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov, cell_mode="both")
s = json.load(open(cov))
s["rotations"]["3"]["modes"]["corrupt"]["keys_fp"] = "deadbeefcafe"
with open(cov, "w", encoding="ascii") as f:
    f.write(json.dumps(s, indent=2) + "\n")
# Part A (reader): the strict reader must FAIL naming the
# drift (rotation + mode + both fingerprints).
proc = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
reader_ok = (proc.returncode == 1
             and "cell-list drift for rotation 3 mode 'corrupt'" in proc.stdout
             and "deadbeefcafe" in proc.stdout
             and kfp in proc.stdout)
# Part B (repair): refuse before any run, summary unchanged.
before = open(cov, "rb").read()
calls = []
def refusing_runner(argv):
    calls.append(argv)
    return 0
buf = io.StringIO()
with redirect_stdout(buf):
    rc = m.repair_coverage(keys, cov, f"{work}/r19-hist.jsonl",
                           runner=refusing_runner)
out = buf.getvalue()
after = open(cov, "rb").read()
repair_ok = (rc == 1 and "cell-list drift" in out
             and len(calls) == 0 and before == after
             and not os.path.exists(f"{work}/r19-hist.jsonl"))
ok = reader_ok and repair_ok
print(("R19-OK" if ok else "R19-BAD")
      + f" reader={reader_ok} repair={repair_ok}"
      f" reader_rc={proc.returncode} repair_rc={rc}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R19 drifted fingerprint named by strict reader, refused by repair, summary unchanged"; else bad "R19 in-process test failed (see above)"; fi

note "R20 (section 70): v3 summary (no fingerprints) resets loudly and is repaired to v4 by a stamping fake runner - no real cells, in-process"
if ! resume_skip "R20"; then
python3 - "$WORK" <<'PYEOF'
import importlib.util, io, json, os, sys
from contextlib import redirect_stdout
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
fp = m.matrix_fingerprint(keys)
kfp = m.cell_list_fingerprint(keys)
# A v3 summary: complete rotations, current hash, but NO
# keys_fp anywhere (the pre-section-70 shape).
def rot(r):
    per = 2 if r == 7 else 3
    return {"mode": "rotation", "passed": 2 * per, "total": 2 * per,
            "modes": {"delete": {"passed": per, "total": per,
                                 "ts": "2026-12-05T10:00:00Z",
                                 "commit": "a" * 40},
                      "corrupt": {"passed": per, "total": per,
                                  "ts": "2026-12-05T10:00:00Z",
                                  "commit": "a" * 40}}}
v3 = {"matrix_version": 3, "matrix_hash": fp,
      "updated_ts": "2026-12-05T10:00:00Z", "commit": "a" * 40,
      "full": None,
      "rotations": {str(r): rot(r) for r in range(8)}}
cov = f"{work}/r20.json"
with open(cov, "w", encoding="ascii") as f:
    f.write(json.dumps(v3, indent=2) + "\n")
stamp_calls = []
def stamping_runner(argv):
    stamp_calls.append(argv)
    r = int(argv[argv.index("--rotation") + 1])
    corrupt = "--corrupt" in argv
    sample = m.sample_keys(keys, r)
    m.update_coverage("rotation", r, sample, keys, len(sample),
                      len(sample), 0, coverage_path=cov,
                      cell_mode="corrupt" if corrupt else "delete")
    return 0
buf = io.StringIO()
with redirect_stdout(buf):
    rc = m.repair_coverage(keys, cov, f"{work}/r20-hist.jsonl",
                           runner=stamping_runner)
out = buf.getvalue()
s = json.load(open(cov))
ok = (rc == 0 and "RESET" in out
      and "repair-coverage: PASS" in out
      and len(stamp_calls) == 16
      and s["matrix_version"] == 4
      and len(s["rotations"]) == 8
      and all(sub.get("keys_fp") == kfp
              for e in s["rotations"].values()
              for sub in e["modes"].values()))
print(("R20-OK" if ok else "R20-BAD")
      + f" rc={rc} calls={len(stamp_calls)} version={s['matrix_version']}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R20 v3 reset loudly + repaired all 8 (16 runs) to v4 with keys_fp"; else bad "R20 in-process test failed (see above)"; fi
fi

note "R21 (section 70): missing fingerprint in a v4 summary fails loudly naming it; the repair refuses without re-stamping (in-process)"
python3 - "$WORK" <<'PYEOF'
import importlib.util, io, json, os, subprocess, sys
from contextlib import redirect_stdout
work = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "m", os.path.join(os.environ["MATRIX_ROOT"],
                      "scripts/seal-deletion-matrix.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tsd = m._load_test_module()
table = tsd._suggest_table(m.DRIVER.read_text())
keys = [k for k, _ in table]
cov = f"{work}/r21.json"
m.update_coverage("full", 0, keys, keys, 46, 46, 0,
                  coverage_path=cov, cell_mode="both")
s = json.load(open(cov))
del s["rotations"]["5"]["modes"]["delete"]["keys_fp"]
with open(cov, "w", encoding="ascii") as f:
    f.write(json.dumps(s, indent=2) + "\n")
proc = subprocess.run(
    [sys.executable, os.path.join(os.environ["MATRIX_ROOT"],
     "scripts/seal-deletion-matrix.py"), "--check-coverage",
     "--strict-coverage", "--coverage-file", cov],
    capture_output=True, text=True)
reader_ok = (proc.returncode == 1
             and "cell-list fingerprint missing for rotation 5 mode 'delete'" in proc.stdout)
before = open(cov, "rb").read()
calls = []
def refusing_runner(argv):
    calls.append(argv)
    return 0
buf = io.StringIO()
with redirect_stdout(buf):
    rc = m.repair_coverage(keys, cov, f"{work}/r21-hist.jsonl",
                           runner=refusing_runner)
out = buf.getvalue()
after = open(cov, "rb").read()
repair_ok = (rc == 1 and "cell-list fingerprint missing" in out
             and len(calls) == 0 and before == after
             and not os.path.exists(f"{work}/r21-hist.jsonl"))
ok = reader_ok and repair_ok
print(("R21-OK" if ok else "R21-BAD")
      + f" reader={reader_ok} repair={repair_ok}")
sys.exit(0 if ok else 1)
PYEOF
if [ $? -eq 0 ]; then ok "R21 missing fingerprint named by strict reader, refused by repair, summary unchanged"; else bad "R21 in-process test failed (see above)"; fi

echo "---"
if [ "$RESUME_MODE" = "1" ]; then echo "resume: $SKIPPED skipped (evidence verified), 7 fresh"; fi
echo "repair-coverage controls: $PASS passed, $FAILN failed (work dir $WORK)"
[ "$FAILN" -eq 0 ]
