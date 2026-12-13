#!/usr/bin/env python3
"""Cycle 397, council 212 condition 3 (low-entropy e= hash privacy).

The t3 task fingerprint carries per-element 16-hex hashes (e=Name:hash)
so an ambient change can be classified from the published raw alone.
Those hashes cover guessable element values (Enabled=true, a boundary
timestamp, a command path), so an unsalted hash16 is dictionary-
reversible once published.

Resolution (council 212 option: redaction at the publish boundary,
with an ephemeral per-run salt): before hand-self-test.json is
published to the public hand-results branch (or uploaded as an
artifact), every e= hash is rehashed with a random per-run salt that
is never written anywhere. Element NAMES, counts (u=/x=) and
within-run equality (baseline vs finding, changed vs unchanged) are
preserved, so classification still works; dictionary reversal does
not. The local incident record keeps the full fingerprint, so
cross-process cleanup comparability is untouched.

Fail-closed: if an e= segment exists but an entry inside it does not
match the Name:hash16 shape, exit nonzero and publish nothing.
"""
import hashlib
import os
import re
import secrets
import sys

E_SEGMENT = re.compile(r";e=([^;\"]*)")
ENTRY = re.compile(r"^([A-Za-z][A-Za-z0-9]*(?:#\d+)?):([0-9a-f]{16})$")


def redact(text: str, salt: str) -> str:
    def fix_segment(m: re.Match) -> str:
        seg = m.group(1)
        if seg == "":
            return m.group(0)
        out = []
        for entry in seg.split(","):
            em = ENTRY.match(entry)
            if not em:
                raise ValueError("unmatched e= entry shape (entry not echoed)")
            name, h = em.group(1), em.group(2)
            salted = hashlib.sha256(f"{salt}:{h}".encode()).hexdigest()[:16]
            out.append(f"{name}:{salted}")
        return ";e=" + ",".join(out)

    return E_SEGMENT.sub(fix_segment, text)


def redact_file(path: str, salt: str) -> int:
    # surrogateescape: artifact logs may not be valid UTF-8; the
    # e= pattern is ASCII, and untouched bytes must round-trip.
    with open(path, "rb") as f:
        raw = f.read()
    if b";\x00e\x00=\x00" in raw or b"\x00;\x00e\x00=" in raw or b"\\u003be=" in raw:
        print("redact-element-hashes: FAIL-CLOSED encoded e= segment", file=sys.stderr)
        return 1
    text = raw.decode("utf-8", errors="surrogateescape")
    try:
        redacted = redact(text, salt)
    except ValueError as e:
        print(f"redact-element-hashes: FAIL-CLOSED {e}", file=sys.stderr)
        return 1
    # Post-redaction verifier (council 214): no original e= hash may
    # survive anywhere in the output.
    for m in E_SEGMENT.finditer(text):
        for entry in m.group(1).split(","):
            em = ENTRY.match(entry)
            if em and em.group(2) in redacted:
                print("redact-element-hashes: FAIL-CLOSED original hash survived", file=sys.stderr)
                return 1
    if redacted != text:
        # Atomic replace: never leave a half-redacted file behind.
        tmp = path + ".redact-tmp"
        with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(redacted)
        os.replace(tmp, path)
        print("redact-element-hashes: e= hashes salted for publication")
    else:
        print("redact-element-hashes: no e= segment present")
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: redact-element-hashes.py <file> [file...]", file=sys.stderr)
        return 2
    # One ephemeral salt per invocation: pass every file of a run in
    # ONE call so cross-file e= equality survives (council 218).
    salt = secrets.token_hex(32)  # CSPRNG, 256-bit, never persisted/logged
    for path in sys.argv[1:]:
        rc = redact_file(path, salt)
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
