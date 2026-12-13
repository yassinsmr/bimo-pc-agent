#!/usr/bin/env python3
"""Classify every site in no-delete-path-registry.json (council 133 idea 13).

Rules are derived from reading the sites (cycle 277):
  - Rust test-context sites (after the first #[cfg(test)] in the file, or
    selftest/spike bins) delete only self-created test dirs.
  - Watchdog production sites delete only the tool's OWN data-dir files
    (recheck requests + recovery snapshots per section 25's own named
    deletion paths, orphan bookkeeping, diagnostics pruning, temp files).
    No production watchdog site deletes a quarantined or user file.
  - Hand production sites are its own control files, plus the journaled
    move semantics of organize/revert (copy verified, then source
    removed; revert removes the copies it made).
  - Python/shell/PowerShell sites in scripts/, .github/, rehearsal are
    test-harness cleanup of self-created temp trees/files, test-case
    calls on throwaway copies, one test-double, one fixture text.

Any site the rules cannot classify stays UNCLASSIFIED and the probe
keeps failing on it - that is deliberate.
ASCII only. Run once per deliberate registry rebuild.
"""
import importlib.util
import io
import json
import os
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
# Section 73 (cycle 305): the probe toolset moved into the repo
# (scripts/) with the pre-seal link, so the root is the repo
# root (the parent of scripts/) and the registry is the
# sibling file - the old dev/guardian-tools/ paths are gone.
ROOT = os.path.join(HERE, "..")
REG = os.path.join(HERE, "no-delete-path-registry.json")

spec = importlib.util.spec_from_file_location(
    "ndp", os.path.join(HERE, "no-delete-path-probe.py"))
ndp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ndp)

_cfg_cache = {}


def first_cfgtest(rel):
    if rel in _cfg_cache:
        return _cfg_cache[rel]
    val = None
    try:
        with open(os.path.join(ROOT, rel), encoding="utf-8",
                  errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if "#[cfg(test)]" in line:
                    val = i
                    break
    except OSError:
        pass
    _cfg_cache[rel] = val
    return val


PROD_CLASSES = [
    ("crates/bimo-watchdog/src/recheck.rs", "own-state-file",
     "section 25 named deletion paths: the recheck request file and the "
     "recovery snapshot files in the tool's own data dir, deleted on "
     "consume/clear after the verdict line is logged. Never a quarantined "
     "or user file."),
    ("crates/bimo-watchdog/src/bootscan.rs", "own-state-file",
     "orphan + sidecar cleanup inside the watchdog's own ORPHANS_DIR "
     "bookkeeping area."),
    ("crates/bimo-watchdog/src/diagnostics.rs", "own-state-file",
     "prunes its own old alert files beyond the keep count."),
    ("crates/bimo-watchdog/src/execute.rs", "own-state-file",
     "removes its own temp file."),
    ("crates/bimo-watchdog/src/bin/dummy-agent.rs", "own-state-file",
     "test agent removes its own stop-request file."),
    ("crates/bimo-hand/src/control.rs", "own-state-file",
     "the hand's own control files (heartbeat/ping/pong/deadman) in its "
     "data dir."),
    ("crates/bimo-hand/src/bin/supervisor.rs", "own-state-file",
     "the supervisor's own ping/trigger/command files in the data dir."),
    ("crates/bimo-hand/src/organize.rs", "move-semantics",
     "journaled move semantics: staged copies cleaned; source removed "
     "only as the second half of a verified move; undo removes the "
     "copies it made. Proposal-based and revertible by design."),
    ("crates/bimo-hand/src/revert.rs", "move-semantics",
     "revert removes the destination copies it created and its own "
     "markers, per the revert journal."),
]


def _match_in_strings_only(path, line_no, pat):
    """True when every occurrence of the probe pattern named by
    pat on this line lies inside a string literal (pattern
    table, module docstring, fixture payload) - never as a
    call. Uses the probe's own pattern regex and tokenizes
    the whole file, so a triple-quoted docstring covering the
    line counts. A line the tokenizer cannot read returns
    False (fall through to the other rules, never a silent
    fixture-text)."""
    rx = dict(ndp.PATTERNS).get(pat)
    if rx is None:
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except Exception:
        return False
    lines = src.splitlines()
    if line_no < 1 or line_no > len(lines):
        return False
    text = lines[line_no - 1]
    matches = list(rx.finditer(text))
    if not matches:
        return False
    for t in toks:
        if t.type == tokenize.STRING and t.start[0] < line_no < t.end[0]:
            return True  # whole line sits inside a string literal
    string_spans = [(t.start[1], t.end[1]) for t in toks
                    if t.type == tokenize.STRING
                    and t.start[0] == line_no]
    for m in matches:
        s, e = m.span()
        if not any(a <= s and e <= b for a, b in string_spans):
            return False
    return True


def classify(site):
    f = site["file"]
    pat = site["pattern"]
    line = site.get("example_line") or site.get("line", "")
    if f == "scripts/no-delete-path-probe.py":
        # Section 73: the probe scans itself. Its pattern
        # table and docstring name the primitives inside
        # string literals (fixture-text by the probe's own
        # class definition); its self-test removes only temp
        # files it created in its own mkdtemp dir.
        if _match_in_strings_only(os.path.join(ROOT, f),
                                  site.get("line_no", 0), pat):
            return ("fixture-text",
                    "the primitive's name appears inside a string "
                    "literal (module docstring, pattern table, or "
                    "self-test fixture payload), not as a call in "
                    "this file.")
        return ("harness-temp-cleanup",
                "the probe's own self-test removes temp files it "
                "created in its mkdtemp dir - never a repo or user "
                "file.")
    if pat == "pathlib.unlink.assign":
        return ("test-double",
                "assignment that neutralises Path.unlink with a skipping "
                "stub (reverse-fuzz N26) - the opposite of a deletion.")
    if line.lstrip().startswith(("'", '"')) and "rmtree" in line:
        return ("fixture-text",
                "the primitive's text inside a string literal the harness "
                "writes as a fixture, not a call in this file.")
    if f.endswith(".rs"):
        base = os.path.basename(f)
        if "selftest" in base or "self_test" in base or base == "recycle_spike.rs":
            return ("harness-temp-cleanup",
                    "self-test/spike binary removing only its own test "
                    "files and dirs.")
        ct = first_cfgtest(f)
        # line number is not in the registry; recover it by rescanning
        return ("NEEDS-LINE", "")
    if f.startswith("scripts/") or f.startswith(".github/"):
        if pat in ("path.unlink", "os.remove"):
            return ("test-case-call",
                    "test fixture call on a throwaway copy under a temp "
                    "dir.")
        return ("harness-temp-cleanup",
                "harness removes only self-created temp trees/files "
                "(failing trees are kept for inspection by design).")
    return ("UNCLASSIFIED", "")


def main():
    sites = ndp.scan(ROOT)
    by_key = {}
    for s in sites:
        by_key[ndp.site_key(s)] = s
    data = json.load(open(REG, encoding="utf-8"))
    counts = {}
    leftover = []
    for entry in data["sites"]:
        s = by_key.get(entry["key"])
        if s is None:
            leftover.append(entry["key"])
            continue
        cls, just = classify(s)
        if cls == "NEEDS-LINE":
            ct = first_cfgtest(s["file"])
            if ct is not None and s["line_no"] > ct:
                cls, just = ("harness-temp-cleanup",
                             "test-module cleanup of self-created test "
                             "dirs (site is inside #[cfg(test)] code).")
            else:
                cls, just = ("UNCLASSIFIED", "")
                for prefix, pcls, pjust in PROD_CLASSES:
                    if s["file"] == prefix:
                        cls, just = pcls, pjust
                        break
        entry["class"] = cls
        entry["justification"] = just
        counts[cls] = counts.get(cls, 0) + 1
    json.dump(data, open(REG, "w", encoding="utf-8"), indent=1,
              ensure_ascii=True)
    with open(REG, "a", encoding="utf-8") as fh:
        fh.write("\n")
    print("classified:", counts)
    print("registry keys not found in tree:", len(leftover))
    return 0


if __name__ == "__main__":
    sys.exit(main())
