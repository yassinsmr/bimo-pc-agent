#!/usr/bin/env python3
"""Council 216 conditions 2+4 / ideas N14 + M14 (cycle 399).

Publish-boundary leak scanner + systematic CI egress inventory.

Why: hand task fingerprints carry per-element e=Name:hash16 values.
They may be published only after ephemeral-salt redaction
(scripts/redact-element-hashes.py). A scanner cannot distinguish a
salted hash from an original by shape alone, so this checker proves
the boundary three ways instead of pretending otherwise:

1. Inventory: every CI egress sink (artifact upload, git push,
   step summary, CircleCI store_artifacts) in every workflow file
   must match scripts/publish-egress-inventory.json exactly. A new
   or removed sink fails until it is classified in the same change.
2. Wiring: the five workflows that can carry hand evidence must
   still contain their redaction + scanner steps, and no other
   workflow may reference a hand evidence producer at all.
3. File scan: published files must contain only well-formed e=
   segments and must not contain a forbidden token (the known
   canary original). Malformed e= fails closed. Hash values are
   never printed by this scanner.

Self-test covers the negative shapes: unclassified sink, leaked
canary token, malformed e=, redactor canary, malformed redactor
input. Synthetic values only.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SINK_PATTERNS = {
    "upload-artifact": re.compile(r"actions/upload-artifact"),
    "git-push": re.compile(r"\bgit push\b"),
    "step-summary": re.compile(r"GITHUB_STEP_SUMMARY"),
    "store-artifacts": re.compile(r"\bstore_artifacts\b"),
    "store-test-results": re.compile(r"\bstore_test_results\b"),
    "gh-release": re.compile(r"\bgh release\b"),
}

# Workflows allowed to reference hand evidence producers. Each must
# keep its redaction/scanner wiring (checked below).
HAND_EGRESS_WORKFLOWS = {
    ".github/workflows/windows-hand.yml": [
        "redact-element-hashes.py $canary",
        "redact canary: original hash survived",
        "redact canary: malformed e= accepted",
        "check-publish-egress.py --scan-file",
    ],
    ".github/workflows/windows-hand-thin-slice-run.yml": [
        r'redact-element-hashes.py "$sliceDir\hand-slice.json"',
        r'check-publish-egress.py --scan-file "$sliceDir\slice-results.json"',
        "Publish egress redact + scan — slice artifact",
    ],
    ".github/workflows/windows-hand-brakes-drill.yml": [
        "redact-element-hashes.py brakes-drill.json",
        "check-publish-egress.py --scan-file brakes-drill.json",
    ],
    ".github/workflows/windows-organize.yml": [
        "redact-element-hashes.py $jsonPath",
        "check-publish-egress.py --scan-file $jsonPath",
    ],
    ".github/workflows/windows-recycle-spike.yml": [
        "redact-element-hashes.py",
        "check-publish-egress.py --scan-file",
    ],
}

# Council 252: integration builds hand bins for symbol scan, logs only,
# zero sinks; allowed only while sink-free and evidence-ref-free.
LOGS_ONLY_HAND_WORKFLOWS = {
    ".github/workflows/integration-register.yml": ["check-production-symbols.py"],
}

HAND_PRODUCER_REFS = (
    "bimo-hand",
    "hand-self-test",
    "hand-slice",
    "brakes-drill.json",
    "organize-selftest",
    "recycle-spike-results",
    "redact-element-hashes",
    ";e=",
)

E_SEGMENT = re.compile(r";e=([^;\"]*)")
ENTRY = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:#\d+)?:[0-9a-f]{16}$")
CANARY_ORIGINAL = "0123456789abcdef"


class EgressError(Exception):
    pass


def workflow_files(root: Path):
    wf = root / ".github" / "workflows"
    files = sorted(list(wf.glob("*.yml")) + list(wf.glob("*.yaml")))
    circle = root / ".circleci" / "config.yml"
    if circle.exists():
        files.append(circle)
    return files


def derive_sinks(text: str):
    sinks = {}
    for name, pattern in SINK_PATTERNS.items():
        count = len(pattern.findall(text))
        if count:
            sinks[name] = count
    return sinks


def check_workflows(root: Path, inventory_path: Path) -> list:
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except Exception as e:
        raise EgressError(f"inventory unreadable: {e}")
    if inventory.get("version") != 1 or not isinstance(inventory.get("entries"), dict):
        raise EgressError("inventory schema: expected version=1 with entries object")
    entries = inventory["entries"]
    seen = {}
    for path in workflow_files(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        seen[rel] = derive_sinks(text)
        if rel in LOGS_ONLY_HAND_WORKFLOWS:
            for needle in LOGS_ONLY_HAND_WORKFLOWS[rel]:
                if needle not in text:
                    raise EgressError(f"logs-only wiring missing: {rel} no longer contains {needle!r}")
            if seen[rel]:
                raise EgressError(f"logs-only workflow gained a sink: {rel} {seen[rel]}")
            for ref in ("brakes-drill.json", "recycle-spike-results", "redact-element-hashes", ";e="):
                if ref in text:
                    raise EgressError(f"logs-only workflow references hand evidence {ref!r}: {rel}")
        elif rel not in HAND_EGRESS_WORKFLOWS:
            for ref in HAND_PRODUCER_REFS:
                if ref in text:
                    raise EgressError(
                        f"unclassified hand egress: {rel} references {ref!r} "
                        "but is not a redacted-e workflow"
                    )
        else:
            for needle in HAND_EGRESS_WORKFLOWS[rel]:
                if needle not in text:
                    raise EgressError(
                        f"redaction wiring missing: {rel} no longer contains {needle!r}"
                    )
    if set(seen) != set(entries):
        missing = sorted(set(seen) - set(entries))
        stale = sorted(set(entries) - set(seen))
        raise EgressError(
            f"egress inventory drift: unclassified={missing} stale={stale}"
        )
    for rel, sinks in seen.items():
        entry = entries[rel]
        if entry.get("sinks") != sinks:
            raise EgressError(
                f"egress sink drift: {rel} inventory={entry.get('sinks')} actual={sinks}"
            )
        if entry.get("classification") not in (
            "redacted-e",
            "e-free-no-hand-producer",
            "logs-only",
        ):
            raise EgressError(f"egress classification invalid: {rel}")
        if not str(entry.get("rationale", "")).strip():
            raise EgressError(f"egress rationale missing: {rel}")
    total = sum(sum(s.values()) for s in seen.values())
    return [
        f"publish-egress inventory: PASS workflows={len(seen)} sinks={total} "
        f"redacted-e={sum(1 for e in entries.values() if e['classification'] == 'redacted-e')}"
    ]


def scan_text(name: str, text: str, forbidden):
    for token in forbidden:
        if token and token in text:
            raise EgressError(f"leak scan: forbidden token present in {name}")
    segments = 0
    entries = 0
    for seg_index, match in enumerate(E_SEGMENT.finditer(text)):
        segments += 1
        segment = match.group(1)
        if segment == "":
            continue
        for entry in segment.split(","):
            entries += 1
            if not ENTRY.match(entry):
                raise EgressError(
                    f"leak scan: malformed e= entry in {name} segment {seg_index}"
                )
    return segments, entries


def scan_files(paths, forbidden):
    lines = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise EgressError(f"leak scan: file missing: {path}")
        data = path.read_bytes()
        # Encoded e= segments are rejected, never shape-passed:
        # UTF-16LE/BE null-separated and JSON-escaped spellings.
        if b";\x00e\x00=\x00" in data or b"\x00;\x00e\x00=" in data or b"\\u003be=" in data:
            raise EgressError(f"leak scan: encoded e= segment in {path}")
        text = data.decode("utf-8", errors="replace")
        segments, entries = scan_text(str(path), text, forbidden)
        lines.append(
            f"publish-egress scan: PASS file={path.name} e_segments={segments} e_entries={entries}"
        )
    return lines


def expect_error(label, fn):
    try:
        fn()
    except EgressError:
        return f"publish-egress self-test: PASS negative {label} rejected"
    raise EgressError(f"self-test negative {label} was accepted")


def self_test(root: Path) -> list:
    lines = []
    # Positive: well-formed salted shape scans clean.
    segments, entries = scan_text(
        "synthetic",
        '{"f":"t3:w=aaaaaaaabbbbbbbb;e=Enabled:1111111122222222;u=0;x=0"}',
        [CANARY_ORIGINAL],
    )
    if (segments, entries) != (1, 1):
        raise EgressError("self-test positive shape miscounted")
    lines.append("publish-egress self-test: PASS positive salted shape")
    lines.append(
        expect_error(
            "leaked-canary",
            lambda: scan_text(
                "synthetic",
                '{"f":"t3:w=0;e=Enabled:' + CANARY_ORIGINAL + ';u=0;x=0"}',
                [CANARY_ORIGINAL],
            ),
        )
    )
    lines.append(
        expect_error(
            "malformed-e",
            lambda: scan_text(
                "synthetic", '{"f":"t3:w=0;e=Enabled:NOTHEX;u=0;x=0"}', []
            ),
        )
    )
    with tempfile.TemporaryDirectory() as td:
        enc = Path(td) / "enc.log"
        enc.write_bytes('{"f":"t3:w=0;e=Enabled:1111111122222222;u=0;x=0"}'.encode("utf-16le"))
        lines.append(
            expect_error("encoded-e", lambda: scan_files([str(enc)], []))
        )
    # Inventory negative: a workflow with an unclassified sink.
    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        wf = troot / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "new.yml").write_text(
            "steps:\n  - uses: actions/upload-artifact@v4\n", encoding="utf-8"
        )
        inv = troot / "inventory.json"
        inv.write_text(json.dumps({"version": 1, "entries": {}}), encoding="utf-8")
        lines.append(
            expect_error("unclassified-sink", lambda: check_workflows(troot, inv))
        )
    # Redactor canary: known original must be salted away; malformed
    # input must fail closed. Uses the real redactor script.
    redactor = root / "scripts" / "redact-element-hashes.py"
    with tempfile.TemporaryDirectory() as td:
        canary = Path(td) / "canary.json"
        canary.write_text(
            '{"f":"t3:w=aaaaaaaabbbbbbbb;e=Enabled:' + CANARY_ORIGINAL + ';u=0;x=0"}',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(redactor), str(canary)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise EgressError("self-test redactor canary failed to run")
        if CANARY_ORIGINAL in canary.read_text(encoding="utf-8"):
            raise EgressError("self-test redactor canary original survived")
        lines.append("publish-egress self-test: PASS redactor canary salted")
        canary.write_text(
            '{"f":"t3:w=0;e=Enabled:NOTHEX;u=0;x=0"}', encoding="utf-8"
        )
        proc = subprocess.run(
            [sys.executable, str(redactor), str(canary)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            raise EgressError("self-test redactor accepted malformed e=")
        lines.append("publish-egress self-test: PASS redactor malformed fail-closed")
    # M9 (council 219, cycle 400): synthetic injection canary with a
    # positive control. The same realistic evidence shape must PASS
    # scan_files when clean (proving the scanner is not always-fail)
    # and must FAIL when the canary original is injected into it.
    with tempfile.TemporaryDirectory() as td:
        evidence = Path(td) / "hand-self-test.json"
        clean = (
            '{"proofs":{"8.12":{"measured":{"finding_fingerprint":'
            '"t3:w=aaaaaaaabbbbbbbb;a=1111111111111111;e=Enabled:'
            '2222222233333333;u=0;x=0"}}}}'
        )
        evidence.write_text(clean, encoding="utf-8")
        scan_files([str(evidence)], [CANARY_ORIGINAL])
        lines.append("publish-egress self-test: PASS M9 positive control clean")
        evidence.write_text(
            clean.replace("2222222233333333", CANARY_ORIGINAL),
            encoding="utf-8",
        )
        lines.append(
            expect_error(
                "M9-injected-canary",
                lambda: scan_files([str(evidence)], [CANARY_ORIGINAL]),
            )
        )
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument(
        "--inventory", default="scripts/publish-egress-inventory.json"
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--check-workflows", action="store_true")
    parser.add_argument("--scan-file", action="append", default=[])
    parser.add_argument("--forbid", action="append", default=[])
    args = parser.parse_args()
    root = Path(args.root)
    try:
        lines = []
        if args.self_test:
            lines += self_test(root)
        if args.check_workflows or (not args.self_test and not args.scan_file):
            lines += check_workflows(root, root / args.inventory)
        if args.scan_file:
            forbidden = list(args.forbid)
            if CANARY_ORIGINAL not in forbidden:
                forbidden.append(CANARY_ORIGINAL)
            lines += scan_files(args.scan_file, forbidden)
    except EgressError as e:
        print(f"publish-egress: FAIL-CLOSED {e}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
