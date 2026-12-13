#!/usr/bin/env bash
# check30-strict-tests.sh - section 65 --strict-coverage controls,
# promoted to a permanent regression test in section 66 (I3,
# council 117): runs in step 4 of the seal chain and standalone.
# Cycle 208 version was dev/cycle208-logs/c208-check30-strict-tests.sh.
# Section 66 (council 120 condition C2): S8/S8b prove the
# strict reader refuses a complete summary whose entries
# span commits or sit on a commit that is not HEAD. Section
# 68: S9/S9b prove the v2 per-mode rule - a complete summary
# with both subfields passes, a one-mode entry fails naming
# the missing mode. Synthetic entries are stamped with the
# REAL HEAD (git rev-parse): under C2 a "test" commit would
# fail strict, so the helper must stamp HEAD for the PASS
# cases and a foreign commit only where the control demands
# it. Synthetic summaries carry matrix_version 4 and per-mode
# subfields ("modes": {"delete": {...}, "corrupt": {...}}),
# each subfield carrying its own stamp ("ts" + "commit") and
# its own cell-list fingerprint ("keys_fp", section 70):
# a v4 entry counts as covering only with BOTH subfields at
# or above their expected depth (3 per mode for a rotation
# sample, 2 for rotation 7, 23 per mode for a --full stamp)
# AND each subfield stamped AND fingerprinted. Section 69: S10 proves the v3
# shape - a complete v3 summary passes, a subfield without
# its stamp fails naming it, and a mixed-commit entry
# (delete on HEAD, corrupt on a foreign commit) fails
# naming the patchwork at subfield granularity. Council 122:
# S10d proves the reader never trusts top-level stamps
# (a lying top-level commit/ts must still PASS), and S10e
# proves a mixed summary fails the LENIENT read too (C2:
# provenance refusal applies in both modes). Entries carry
# NO top-level ts/commit (C3 deleted the derived ones).
# Section 71: S11 proves the strict reader REPORTS the
# dirty share of a complete summary ("dirty stamps: D/T (U
# unknown)") and still PASSES it - recording only, no
# refusal; S11b proves a pre-§71 summary without any dirty
# field passes strict and reads as unknown, never as clean.
# Council 123 C2: S11c proves the `full` entry is reported
# as its own section ("full entry: dirty (corrupt+delete)")
# and never folded into the rotation count (0/16 stays 16).
# Section 70: S12 proves a complete v4 summary with a
# drifted rotation fingerprint FAILS strict naming the
# drift (rotation + mode + both fingerprints); S12b proves
# a subfield without keys_fp FAILS strict naming the
# missing fingerprint; S12c proves a drifted `full` entry
# fingerprint FAILS strict too (the full entry is checked
# even when shallow - drift is a proof failure, not a gap).
# Synthetic summaries only, via --coverage-file: the real summary
# file is never touched by these tests (the live pre-seal proofs
# run separately, c208-preseal-live.sh, on the real file).
# Each test prints its verdict line and the script exits 0 only
# if every control behaves as designed. The synthetic summaries
# carry the CURRENT matrix fingerprint, computed from the live
# table by the helper below - so a fingerprint bug would fail
# S2/S3 instead of passing them vacuously.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MATRIX="$ROOT/scripts/seal-deletion-matrix.py"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c208-check30-strict-XXXXXXXX")"
PASS=0
FAILN=0
note() { echo "--- $*"; }
check() { # check <name> <want_rc> <want_substr> <summaryfile> [extra flags...]
  local name="$1" want_rc="$2" want="$3" sum="$4"; shift 4
  local out rc
  out="$(python3 "$MATRIX" --check-coverage "$@" --coverage-file "$sum" 2>&1)"
  rc=$?
  if [ "$rc" -eq "$want_rc" ] && printf '%s' "$out" | grep -qF "$want"; then
    echo "PASS: $name (rc=$rc): $out"
    PASS=$((PASS+1))
  else
    echo "FAIL: $name (want rc=$want_rc containing '$want'; got rc=$rc): $out"
    FAILN=$((FAILN+1))
  fi
}
# The helper derives the live key list exactly like main() does,
# then builds every synthetic summary file with the real
# fingerprint (or a deliberately stale one for S2).
export MATRIX_ROOT="$ROOT"
TEST_HEAD="$(git -C "$ROOT" rev-parse HEAD)"
if [ -z "$TEST_HEAD" ]; then
  echo "FAIL: cannot read HEAD - the strict controls need a real commit to stamp"
  exit 1
fi
export TEST_HEAD
python3 - "$WORK" <<'PYEOF'
import importlib.util, json, sys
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
head = os.environ["TEST_HEAD"]
foreign = "0" * 40
print(f"live matrix: {len(keys)} keys, fingerprint {fp[:12]}..., cell-list fp {kfp}...")
print(f"HEAD: {head[:12]}..., foreign: {foreign[:12]}...")

def summary(path, rotations, full=None, version=4, h=None):
    s = {"matrix_version": version, "matrix_hash": h or fp,
         "updated_ts": "2026-12-05T10:00:00Z", "commit": head,
         "full": full, "rotations": rotations}
    with open(path, "w", encoding="ascii") as f:
        f.write(json.dumps(s, indent=2) + "\n")

def modes_for(r, mode, commit=None, dirty=None):
    # Per-mode subfields for one rotation entry: a --full stamp
    # covers all 23 keys per mode; a rotation/auto stamp covers
    # the rotation's sample per mode (3, 2 for rotation 7).
    # Section 69: each subfield carries its own stamp.
    # Section 71: dirty=None leaves the field OUT (a pre-§71
    # subfield); dirty=True/False stamps it explicitly.
    c = commit or head
    def sub(passed, total):
        d = {"passed": passed, "total": total,
             "ts": "2026-12-05T10:00:00Z", "commit": c,
             "keys_fp": kfp}
        if dirty is not None:
            d["dirty"] = dirty
        return d
    if mode == "full":
        return ({"delete": sub(23, 23),
                 "corrupt": sub(23, 23)}, 46, 46)
    per = 2 if r == 7 else 3
    return ({"delete": sub(per, per),
             "corrupt": sub(per, per)},
            2 * per, 2 * per)

def rot(r, mode="auto", commit=None, dirty=None):
    # Council 122 C3: entries carry NO top-level ts/commit -
    # provenance lives only in the subfields.
    modes, top_p, top_t = modes_for(r, mode, commit, dirty)
    return {"mode": mode, "passed": top_p, "total": top_t,
            "modes": modes}

def rot_mixed(r, delete_commit, corrupt_commit):
    # Section 69: one entry, two commits - delete stamped on
    # one commit, corrupt on another. No top-level stamp (C3).
    modes = {"delete": {"passed": 3, "total": 3,
                        "ts": "2026-12-05T10:00:00Z",
                        "commit": delete_commit,
                        "keys_fp": kfp},
             "corrupt": {"passed": 3, "total": 3,
                         "ts": "2026-12-05T10:00:00Z",
                         "commit": corrupt_commit,
                         "keys_fp": kfp}}
    return {"mode": "rotation", "passed": 6, "total": 6,
            "modes": modes}

def full46(commit=None, dirty=None):
    def sub():
        d = {"passed": 23, "total": 23,
             "ts": "2026-12-05T10:00:00Z",
             "commit": commit or head, "keys_fp": kfp}
        if dirty is not None:
            d["dirty"] = dirty
        return d
    return {"passed": 46, "total": 46,
            "modes": {"delete": sub(), "corrupt": sub()}}

# S3: full coverage, full-run basis.
summary(f"{work}/s3.json",
        {str(r): rot(r) for r in range(8)},
        full=full46())
# S4: rotations 0-6 only, rotation 7 missing.
summary(f"{work}/s4.json",
        {str(r): rot(r) for r in range(7)}, full=None)
# S2: stale matrix hash.
summary(f"{work}/s2.json",
        {str(r): rot(r) for r in range(8)},
        full=full46(), h="0" * 64)
# S7 (council 116 idea I2): corrupt JSON file.
open(f"{work}/s7.json", "w", encoding="ascii").write("{not json\n")
# S8 (section 66, council 120 C2): complete coverage, but the
# entries span commits - rotations 0-3 on HEAD, 4-7 foreign.
# The strict reader must FAIL naming the patchwork, even
# though every rotation is covered.
summary(f"{work}/s8.json",
        {str(r): rot(r, commit=head) for r in range(4)} |
        {str(r): rot(r, commit=foreign) for r in range(4, 8)},
        full=full46())
# S8b (section 66, council 120 C2): complete coverage, all
# entries on ONE foreign commit (not HEAD) - FAIL strict
# naming both commits.
summary(f"{work}/s8b.json",
        {str(r): rot(r, commit=foreign) for r in range(8)},
        full=full46(commit=foreign))
# S9 (section 68): complete coverage WITHOUT a full entry
# - both subfields stamped per rotation - PASS strict on the
# rotation-entries basis.
summary(f"{work}/s9.json",
        {str(r): rot(r) for r in range(8)}, full=None)
# S9b (section 68): rotation 3 stamped delete-only (one mode)
# - FAIL strict naming the missing 'corrupt' mode.
rots9b = {str(r): rot(r) for r in range(8)}
rots9b["3"] = {"mode": "rotation", "passed": 3, "total": 3,
               "modes": {"delete": {"passed": 3, "total": 3,
                                    "ts": "2026-12-05T10:00:00Z",
                                    "commit": head,
                                    "keys_fp": kfp}}}
summary(f"{work}/s9b.json", rots9b, full=None)
# S10a (section 69): complete v4 summary, every subfield
# stamped with its own ts/commit on HEAD - PASS strict.
summary(f"{work}/s10a.json",
        {str(r): rot(r) for r in range(8)},
        full=full46())
# S10b (section 69): rotation 5 subfields carry passed/total
# but NO stamp (no ts/commit) - FAIL strict naming it.
rots10b = {str(r): rot(r) for r in range(8)}
rots10b["5"] = {"mode": "rotation", "passed": 6, "total": 6,
                "modes": {"delete": {"passed": 3, "total": 3,
                                     "keys_fp": kfp},
                          "corrupt": {"passed": 3, "total": 3,
                                      "keys_fp": kfp}}}
summary(f"{work}/s10b.json", rots10b, full=None)
# S10c (section 69): rotation 2 mixed INSIDE one entry -
# delete stamped on HEAD, corrupt on a foreign commit - FAIL
# strict naming the patchwork at subfield granularity.
rots10c = {str(r): rot(r) for r in range(8)}
rots10c["2"] = rot_mixed(2, head, foreign)
summary(f"{work}/s10c.json", rots10c, full=None)
# S10d (section 69, council 122 C3 + adopted idea): every
# subfield stamped on HEAD, but the TOP-LEVEL ts/commit of
# each entry LIE (foreign commit, ancient ts) - the strict
# reader MUST still PASS: it never trusts top-level stamps.
# If anyone later simplifies provenance_check to read the
# entry-level commit, this control fails loudly instead of
# the mixed-entry gap reopening silently.
rots10d = {str(r): rot(r) for r in range(8)}
for _e in rots10d.values():
    _e["ts"] = "2000-01-01T00:00:00Z"
    _e["commit"] = "f" * 40
_f10d = full46()
_f10d["ts"] = "2000-01-01T00:00:00Z"
_f10d["commit"] = "f" * 40
summary(f"{work}/s10d.json", rots10d, full=_f10d)
# S11 (section 71): complete summary, rotation 0 stamped on a
# dirty tree (both modes dirty=true), rotations 1-7 clean, full
# entry clean - the strict reader must PASS and REPORT the
# dirty share: "dirty stamps: 2/16 (0 unknown)".
rots11 = {str(r): rot(r, dirty=False) for r in range(1, 8)}
rots11["0"] = rot(0, dirty=True)
summary(f"{work}/s11.json", rots11, full=full46(dirty=False))
# S11b (section 71): complete summary with NO dirty field
# anywhere (a pre-§71 v3 summary) - the strict reader must
# PASS and read the missing field as unknown, never as clean:
# "dirty stamps: 0/16 (16 unknown)".
summary(f"{work}/s11b.json",
        {str(r): rot(r) for r in range(8)},
        full=full46())
# S11c (section 71, council 123 C2): complete summary, all
# rotations clean, but the `full` entry dirty in both modes -
# the strict reader must PASS, keep the rotation count at
# 16 (the full entry is NOT folded in), and report the full
# entry as its own section: "dirty stamps: 0/16 (0 unknown)"
# + "full entry: dirty (corrupt+delete)".
summary(f"{work}/s11c.json",
        {str(r): rot(r, dirty=False) for r in range(8)},
        full=full46(dirty=True))
# S12 (section 70): complete v4 summary, but rotation 3
# delete subfield carries a DRIFTED fingerprint (a
# different universe) - the strict reader must FAIL naming
# the drift (rotation + mode + both fingerprints).
rots12 = {str(r): rot(r) for r in range(8)}
rots12["3"]["modes"]["delete"]["keys_fp"] = "deadbeefcafe"
summary(f"{work}/s12.json", rots12, full=full46())
# S12b (section 70): complete v4 summary, but rotation 5
# corrupt subfield carries NO keys_fp at all - the strict
# reader must FAIL naming the missing fingerprint.
rots12b = {str(r): rot(r) for r in range(8)}
del rots12b["5"]["modes"]["corrupt"]["keys_fp"]
summary(f"{work}/s12b.json", rots12b, full=full46())
# S12c (section 70): complete v4 summary, rotations clean,
# but the `full` entry delete subfield carries a drifted
# fingerprint - the strict reader must FAIL naming the
# drift in the full entry too.
_f12c = full46()
_f12c["modes"]["delete"]["keys_fp"] = "deadbeefcafe"
summary(f"{work}/s12c.json",
        {str(r): rot(r) for r in range(8)}, full=_f12c)
print("helper done")
PYEOF
HELPER_RC=$?
if [ "$HELPER_RC" -ne 0 ]; then
  echo "FAIL: helper failed (rc=$HELPER_RC) - the fingerprint or writer is broken"
  exit 1
fi

note "S1: absent summary + --strict-coverage -> FAIL naming the absence (rc=1)"
check "S1 absent summary fails strict" 1 "FAIL: coverage summary absent" "$WORK/does-not-exist.json" --strict-coverage

note "S2: stale-hash summary + --strict-coverage -> FAIL naming the mismatch (rc=1)"
check "S2 stale hash fails strict" 1 "different matrix" "$WORK/s2.json" --strict-coverage
check "S2 stale hash names both hashes" 1 "strict mode requires a matching summary" "$WORK/s2.json" --strict-coverage

note "S3: complete summary + --strict-coverage -> PASS (rc=0)"
check "S3 complete passes strict" 0 "portable coverage complete (covered by a full run (46/46)" "$WORK/s3.json" --strict-coverage

note "S4: rotation 7 missing + --strict-coverage -> FAIL naming it (rc=1)"
check "S4 gap fails strict naming rotation 7" 1 "missing: [7]" "$WORK/s4.json" --strict-coverage

note "S5 (regression T1): absent summary WITHOUT the flag -> note 0/8 (rc=0), lenient unchanged"
check "S5 absent summary stays a note without the flag" 0 "coverage summary absent - 0/8" "$WORK/does-not-exist.json"

note "S5b (regression T5): stale-hash summary WITHOUT the flag -> mismatch note (rc=0)"
check "S5b stale hash stays a note without the flag" 0 "different matrix" "$WORK/s2.json"

note "S7 (council 116 idea I2): corrupt summary JSON + --strict-coverage -> FAIL loudly (rc=1)"
check "S7 corrupt summary fails strict" 1 "is not valid JSON" "$WORK/s7.json" --strict-coverage

note "S8 (section 66, council 120 C2): complete summary, entries span commits -> FAIL strict naming the patchwork (rc=1)"
check "S8 mixed-commit summary fails strict" 1 "entries span" "$WORK/s8.json" --strict-coverage
check "S8 mixed-commit names the foreign commit" 1 "000000000000" "$WORK/s8.json" --strict-coverage

note "S8b (section 66, council 120 C2): complete summary, all entries on one foreign commit -> FAIL strict naming both (rc=1)"
check "S8b single foreign commit fails strict" 1 "but HEAD is" "$WORK/s8b.json" --strict-coverage
check "S8b names the foreign commit" 1 "000000000000" "$WORK/s8b.json" --strict-coverage

note "S9 (section 68): complete summary, no full entry -> PASS strict on the rotation-entries basis (rc=0)"
check "S9 complete passes strict" 0 "covered by 8 rotation entries" "$WORK/s9.json" --strict-coverage

note "S9b (section 68): rotation 3 delete-only (one mode) -> FAIL strict naming the missing 'corrupt' mode (rc=1)"
check "S9b one-mode entry fails strict" 1 "missing: [3]" "$WORK/s9b.json" --strict-coverage
check "S9b names the missing corrupt mode" 1 "mode 'corrupt' not stamped" "$WORK/s9b.json" --strict-coverage

note "S10a (section 69): complete v3 summary, every subfield stamped -> PASS strict (rc=0)"
check "S10a complete v4 passes strict" 0 "portable coverage complete (covered by a full run (46/46)" "$WORK/s10a.json" --strict-coverage

note "S10b (section 69): rotation 5 subfields without ts/commit -> FAIL strict naming rotation 5 and the missing stamp (rc=1)"
check "S10b unstamped subfields fail strict" 1 "missing: [5]" "$WORK/s10b.json" --strict-coverage
check "S10b names the missing stamp" 1 "lacks a valid stamp" "$WORK/s10b.json" --strict-coverage

note "S10c (section 69): rotation 2 mixed inside one entry (delete HEAD, corrupt foreign) -> FAIL strict naming the patchwork (rc=1)"
check "S10c mixed entry fails strict" 1 "entries span" "$WORK/s10c.json" --strict-coverage
check "S10c names the foreign commit" 1 "000000000000" "$WORK/s10c.json" --strict-coverage

note "S10d (section 69, council 122 C3 + adopted idea): lying top-level stamps, honest subfields -> PASS strict (rc=0)"
check "S10d lying top stamp still passes strict" 0 "portable coverage complete (covered by a full run (46/46)" "$WORK/s10d.json" --strict-coverage

note "S10e (section 69, council 122 C2): mixed entry WITHOUT --strict-coverage -> FAIL naming the patchwork (rc=1)"
check "S10e mixed entry fails lenient too" 1 "entries span" "$WORK/s10c.json"

note "S11 (section 71): complete summary, rotation 0 dirty -> PASS strict AND reports the dirty share (rc=0)"
check "S11 dirty stamps reported, strict still passes" 0 "dirty stamps: 2/16 (0 unknown)" "$WORK/s11.json" --strict-coverage
check "S11 verdict is still a PASS" 0 "portable coverage complete" "$WORK/s11.json" --strict-coverage

note "S11b (section 71): pre-§71 summary, no dirty field anywhere -> PASS strict, reads as unknown never clean (rc=0)"
check "S11b missing dirty reads as unknown" 0 "dirty stamps: 0/16 (16 unknown)" "$WORK/s11b.json" --strict-coverage
check "S11b verdict is still a PASS" 0 "portable coverage complete" "$WORK/s11b.json" --strict-coverage

note "S11c (section 71, council 123 C2): full entry dirty, rotations clean -> PASS strict, full reported as a separate section, rotation count stays 16 (rc=0)"
check "S11c full entry dirty reported separately" 0 "full entry: dirty (corrupt+delete)" "$WORK/s11c.json" --strict-coverage
check "S11c rotation count stays 16" 0 "dirty stamps: 0/16 (0 unknown)" "$WORK/s11c.json" --strict-coverage
check "S11c verdict is still a PASS" 0 "portable coverage complete" "$WORK/s11c.json" --strict-coverage

note "S12 (section 70): complete v4 summary, rotation 3 delete fingerprint drifted -> FAIL strict naming the drift (rc=1)"
check "S12 drifted rotation fingerprint fails strict" 1 "cell-list drift for rotation 3 mode 'delete'" "$WORK/s12.json" --strict-coverage

note "S12b (section 70): rotation 5 corrupt subfield without keys_fp -> FAIL strict naming the missing fingerprint (rc=1)"
check "S12b missing fingerprint fails strict" 1 "cell-list fingerprint missing for rotation 5 mode 'corrupt'" "$WORK/s12b.json" --strict-coverage

note "S12c (section 70): full entry delete fingerprint drifted -> FAIL strict naming the drift in the full entry (rc=1)"
check "S12c drifted full-entry fingerprint fails strict" 1 "cell-list drift for full entry mode 'delete'" "$WORK/s12c.json" --strict-coverage

note "S6a (wiring): check 30 in pre-seal-check.sh invokes --strict-coverage"
if grep -q "seal-deletion-matrix.py\" --check-coverage --strict-coverage" "$ROOT/scripts/pre-seal-check.sh"; then
  echo "PASS: S6a check 30 invokes --strict-coverage"
  PASS=$((PASS+1))
else
  echo "FAIL: S6a check 30 does not invoke --strict-coverage"
  FAILN=$((FAILN+1))
fi

note "S6b/S6c (live): full pre-seal runs on the real file - see the cycle pre-seal-live script + log (background, launched per cycle)"
echo "INFO: S6 live proofs run in the background; their verdicts are recorded in the cycle log and the council carries them as a blocking condition."

echo "---"
echo "check30-strict controls: $PASS passed, $FAILN failed (work dir $WORK)"
[ "$FAILN" -eq 0 ]
