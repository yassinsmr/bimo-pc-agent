#!/usr/bin/env python3
# pre-seal-fixtures.py -- section 41, council 89 idea 3 (manifest survivor).
#
# Drives pre-seal checks 3 (gate) and 5 (warnings) from one fixture
# manifest (scripts/pre-seal-fixtures.json), the single source of
# fixture intent. Before this file, the expected verdicts lived
# hand-written twice: once in check_gate's call arguments and once
# in check_warnings' want_warn arguments, in bash -- the two could
# drift apart, and council 89 proved they did (the mismatch arm
# excused a corrupt warning check 5 was built to catch).
#
# The manifest declares, per fixture: how to build it (log state,
# orphan fingerprint kind), what the gate must say (verdict,
# reasons, evidence, strict/plain exits), and which warning
# substrings it must carry or must never carry. This driver builds
# each fixture from the manifest, runs the binary in strict and
# plain form, and asserts every declared value. Check 3 and check
# 5 read the same fixture entry, so an excuse written into one
# check but not the other is impossible by construction.
#
# The driver also validates the manifest against itself at load
# time: a fixture corrupt by construction MUST require a corrupt
# warning substring, and a fixture that is not corrupt MUST
# forbid both corrupt substrings. A manifest that violates that
# rule fails loudly here, before any binary runs -- the rule is
# enforced once, in code, not re-asserted per fixture by hand.
#
# Usage: pre-seal-fixtures.py <manifest.json> <boot-scan-binary>
# Exit 0 when every fixture matches its manifest entry, 1 otherwise.
# Every failure names the fixture, the field, the manifest value
# and the observed value.
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CORRUPT_SUBSTRINGS = ("malformed fingerprint", "non-string fingerprint")
FINGERPRINT_KINDS = ("matching", "zero", "malformed")
LOG_STATES = ("absent", "directory")

# Construction -> expect consistency table (council 90, rework of
# the Contrarian's proven hole): a fixture's declared verdict and
# reasons must follow from its construction kind and log state.
# A manifest that contradicts its own construction fails at load,
# naming the construction -- it must never reach the binary and
# masquerade as a binary regression. Any construction not in this
# table is rejected at load: a genuinely new fixture shape extends
# the table deliberately, in the same commit that adds it.
EXPECT_BY_CONSTRUCTION = {
    (None, "absent"): ("pass", []),
    ("matching", "directory"): ("fail", ["sidecar_only"]),
    ("zero", "absent"): ("fail", ["mismatch"]),
    ("malformed", "absent"): ("fail", ["mismatch"]),
}


def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def fingerprint(kind, orphan_bytes):
    if kind == "matching":
        return hashlib.sha256(orphan_bytes.encode()).hexdigest()
    if kind == "zero":
        return "0" * 64
    if kind == "malformed":
        return "deadbeef"
    die(f"manifest: unknown fingerprint kind {kind!r} (want one of {FINGERPRINT_KINDS})")


def validate_manifest(manifest):
    if manifest.get("version") != 1:
        die(f"manifest: unsupported version {manifest.get('version')!r} (want 1)")
    fixtures = manifest.get("fixtures")
    if not fixtures:
        # Council 89 lesson (check 6): an empty derivation must fail
        # loudly -- zero fixtures would pass this driver vacuously.
        die("manifest: no fixtures -- the manifest is empty or broken, not passing")
    names = set()
    kinds_seen = set()
    for fx in fixtures:
        name = fx.get("name")
        if not name or name in names:
            die(f"manifest: fixture name {name!r} is missing or duplicated")
        names.add(name)
        build = fx.get("build") or {}
        if build.get("log") not in LOG_STATES:
            die(f"manifest: fixture {name}: unknown log state {build.get('log')!r}")
        orphan = build.get("orphan")
        if orphan is not None and orphan.get("fingerprint") not in FINGERPRINT_KINDS:
            die(f"manifest: fixture {name}: unknown fingerprint kind {orphan.get('fingerprint')!r}")
        if orphan is not None:
            kinds_seen.add(orphan.get("fingerprint"))
        expect = fx.get("expect") or {}
        for key in ("verdict", "reasons", "evidence", "strict_exit", "plain_exit"):
            if key not in expect:
                die(f"manifest: fixture {name}: expect is missing {key!r}")
        # Construction -> expect consistency (council 90 rework):
        # the declared verdict/reasons must be the ones this
        # construction pins. A coherent flip (rebuild the corrupt
        # fixture with a zero fingerprint and adjust the warnings
        # to match) used to pass 4/4 with no corrupt cell left --
        # the table below makes that a load failure instead.
        kind = orphan.get("fingerprint") if orphan else None
        construction = (kind, build.get("log"))
        if construction not in EXPECT_BY_CONSTRUCTION:
            die(f"manifest: fixture {name}: construction {construction} has no pinned expectation -- extend EXPECT_BY_CONSTRUCTION deliberately, do not guess")
        want_verdict, want_reasons = EXPECT_BY_CONSTRUCTION[construction]
        if expect.get("verdict") != want_verdict or expect.get("reasons") != want_reasons:
            die(f"manifest: fixture {name}: construction {construction} pins verdict {want_verdict!r} / reasons {want_reasons!r} but the manifest expects {expect.get('verdict')!r} / {expect.get('reasons')!r}")
        warnings = fx.get("warnings") or {}
        must_contain = warnings.get("must_contain", [])
        must_not = warnings.get("must_not_contain", [])
        # The load-time invariant: corrupt by construction implies
        # the warning is required; not corrupt implies it is
        # forbidden. Either side missing is a manifest authoring
        # slip, caught here instead of in a seal run. (The
        # verdict/reasons half of the old corrupt check now lives
        # in the construction table above, not here.)
        is_corrupt = bool(orphan) and orphan.get("fingerprint") == "malformed"
        if is_corrupt:
            if not any(s in must_contain for s in CORRUPT_SUBSTRINGS):
                die(f"manifest: fixture {name} is corrupt by construction but requires no corrupt warning substring")
        else:
            for s in CORRUPT_SUBSTRINGS:
                if s not in must_not:
                    die(f"manifest: fixture {name} is not corrupt but does not forbid {s!r}")
    # Coverage pin (council 90 rework): every fingerprint kind
    # must appear at least once. A coherent edit that rebuilds
    # the corrupt cell as a second mismatch deletes the malformed
    # kind entirely -- without this pin the driver would pass 4/4
    # with no corrupt fixture left and nothing would notice.
    missing_kinds = [k for k in FINGERPRINT_KINDS if k not in kinds_seen]
    if missing_kinds:
        die(f"manifest: no fixture uses fingerprint kind(s) {missing_kinds} -- a coverage cell is missing, not passing")
    return fixtures


def build_fixture(root, fx, orphan_bytes, orphan_file, orphan_ts):
    build = fx["build"]
    if build["log"] == "directory":
        (root / "recheck.log.jsonl").mkdir(parents=True)
    orphan = build.get("orphan")
    if orphan is not None:
        orphans = root / "orphans"
        orphans.mkdir(parents=True)
        stem = f"{orphan_file}.{orphan_ts}.orphan"
        (orphans / stem).write_text(orphan_bytes)
        sidecar = {
            "file": orphan_file,
            "fingerprint": fingerprint(orphan["fingerprint"], orphan_bytes),
            "decision": orphan["decision"],
            "reason": orphan["reason"],
            "requested_by": "supervisor",
            "ts": orphan_ts,
            "quarantine_path": f"orphans/{stem}",
        }
        (orphans / f"{stem}.decision.json").write_text(json.dumps(sidecar))


def run_binary(binary, data_dir, strict):
    cmd = [str(binary), "--data-dir", str(data_dir), "--orphan-status"]
    if strict:
        cmd.append("--strict")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        die(f"binary output is not JSON on {data_dir} (strict={strict}): {proc.stdout[:200]!r}")


def check_fixture(binary, tmp, fx, orphan_bytes, orphan_file, orphan_ts):
    name = fx["name"]
    expect = fx["expect"]
    warnings = fx["warnings"]
    failures = []

    def mismatch(field, want, got):
        failures.append(f"fixture {name}: {field} is {got!r} (manifest wants {want!r})")

    root = Path(tmp) / name
    root.mkdir(parents=True)
    build_fixture(root, fx, orphan_bytes, orphan_file, orphan_ts)

    strict_code, strict_out = run_binary(binary, root, strict=True)
    plain_code, plain_out = run_binary(binary, root, strict=False)

    gate = strict_out.get("gate", {})
    if strict_code != expect["strict_exit"]:
        mismatch("strict exit", expect["strict_exit"], strict_code)
    if gate.get("verdict") != expect["verdict"]:
        mismatch("verdict", expect["verdict"], gate.get("verdict"))
    if gate.get("reasons") != expect["reasons"]:
        mismatch("reasons", expect["reasons"], gate.get("reasons"))
    if plain_out.get("evidence") != expect["evidence"]:
        mismatch("evidence", expect["evidence"], plain_out.get("evidence"))
    if plain_code != expect["plain_exit"]:
        mismatch("plain exit", expect["plain_exit"], plain_code)
    # Council 90 hardening: the plain run's gate and warnings must
    # equal the strict run's. The driver used to assert them from
    # the strict run only; a binary that diverged by mode would
    # have passed unnoticed. (Probed: they agree on every fixture
    # today -- this pins that agreement, it does not assume it.)
    if plain_out.get("gate") != strict_out.get("gate"):
        mismatch("plain gate differs from strict gate", strict_out.get("gate"), plain_out.get("gate"))
    if (plain_out.get("warnings") or []) != (strict_out.get("warnings") or []):
        mismatch("plain warnings differ from strict warnings", strict_out.get("warnings"), plain_out.get("warnings"))

    warns = strict_out.get("warnings") or []
    joined = "\n".join(warns)
    for sub in warnings.get("must_contain", []):
        if sub not in joined:
            mismatch("warnings must contain", sub, warns)
    for sub in warnings.get("must_not_contain", []):
        if sub in joined:
            mismatch("warnings must not contain", sub, warns)

    for f in failures:
        print(f"FAIL: {f}", file=sys.stderr)
    if failures:
        return False
    print(f"ok: fixture {name}: verdict {gate.get('verdict')}, reasons {gate.get('reasons')}, "
          f"evidence {plain_out.get('evidence')}, strict {strict_code}, plain {plain_code}")
    return True


def main(argv):
    if len(argv) != 3:
        die("usage: pre-seal-fixtures.py <manifest.json> <boot-scan-binary>")
    manifest_path, binary = Path(argv[1]), Path(argv[2])
    if not manifest_path.is_file():
        die(f"manifest not found: {manifest_path}")
    if not binary.is_file():
        die(f"binary not found: {binary}")
    try:
        manifest = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as e:
        die(f"manifest does not parse as JSON: {e}")
    fixtures = validate_manifest(manifest)
    orphan_bytes = manifest.get("orphan_bytes", "")
    orphan_file = manifest.get("orphan_file", "manifest.target.json")
    orphan_ts = manifest.get("orphan_ts", 1795953600)

    tmp = tempfile.mkdtemp(prefix="pre-seal-fixtures-")
    try:
        passed = 0
        for fx in fixtures:
            if check_fixture(binary, tmp, fx, orphan_bytes, orphan_file, orphan_ts):
                passed += 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if passed != len(fixtures):
        print(f"FAIL: fixtures {passed}/{len(fixtures)} match the manifest {manifest_path}",
              file=sys.stderr)
        return 1
    print(f"ok: fixtures {passed}/{len(fixtures)} match the manifest {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
