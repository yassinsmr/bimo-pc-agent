#!/usr/bin/env python3
"""No-Delete-Path probe (Council 133, idea 13) - static invariant check.

Scans the guardian's code and build tree for any deletion call
(unlink / remove / rmtree / DeleteFile / rm -rf / Remove-Item / fs::remove*)
and fails loudly on any site that is not in the explicit registry.

The guardian's first law is "quarantine only, never delete". This probe
turns that law from a documented promise into a checked property:
every deletion primitive in the tree must be a registered site with a
named class and justification. A new site, a changed site, or a vanished
registered site all fail the probe - the registry may only change by a
deliberate re-registration in the same change that touches the code.

Registry classes:
  harness-temp-cleanup : call deletes only a scratch tree/file the same
                         script created itself (temp work tree, own
                         checkpoint, driver-owned temp dir).
  test-case-call       : call inside a test fixture, operating on a
                         throwaway copy under a temp dir.
  test-double          : assignment that NEUTRALISES a deletion
                         primitive (monkeypatch to a skipping stub).
  fixture-text         : the primitive's name appears inside a string
                         literal / fixture payload, not as a call.

Usage:
  no-delete-path-probe.py --root <tree> [--registry <json>]
  no-delete-path-probe.py --root <tree> --register [--force]
  no-delete-path-probe.py --self-test

Exit codes: 0 = PASS (all sites registered, registry exact),
            1 = FAIL (unregistered / stale / changed site),
            2 = usage or IO error.
ASCII only. No third-party imports.
"""
import hashlib
import json
import os
import re
import sys
import tempfile

PATTERNS = [
    ("shutil.rmtree", re.compile(r"shutil\.rmtree\s*\(")),
    ("os.remove", re.compile(r"os\.remove\s*\(")),
    ("os.unlink", re.compile(r"os\.unlink\s*\(")),
    ("os.rmdir", re.compile(r"os\.rmdir\s*\(")),
    ("path.unlink", re.compile(r"\.unlink\s*\(")),
    ("pathlib.unlink.assign", re.compile(r"Path\.unlink\s*=")),
    ("rust.remove_file", re.compile(r"remove_file\s*\(")),
    ("rust.remove_dir_all", re.compile(r"remove_dir_all\s*\(")),
    ("rust.remove_dir", re.compile(r"remove_dir\s*\(")),
    ("win.DeleteFile", re.compile(r"DeleteFile")),
    ("win.RemoveDirectory", re.compile(r"RemoveDirectory")),
    ("shell.rm", re.compile(r"\brm\s+-[a-zA-Z]*[rf]")),
    ("ps.Remove-Item", re.compile(r"Remove-Item")),
]

SCAN_EXTS = {".py", ".sh", ".rs", ".ps1", ".yml", ".yaml"}
SKIP_DIRS = {".git", "target", "__pycache__", "node_modules"}


def line_hash(text):
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16]


def scan(root):
    sites = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if os.path.splitext(name)[1] not in SCAN_EXTS:
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            seen = {}
            for lineno, line in enumerate(lines, 1):
                for pname, rx in PATTERNS:
                    for _m in rx.finditer(line):
                        base = (rel, pname, line_hash(line))
                        occ = seen.get(base, 0)
                        seen[base] = occ + 1
                        sites.append({
                            "file": rel,
                            "pattern": pname,
                            "line_hash": base[2],
                            "occ": occ,
                            "line_no": lineno,
                            "line": line.strip()[:160],
                        })
    return sites


def site_key(s):
    return "%s|%s|%s|%d" % (s["file"], s["pattern"], s["line_hash"], s["occ"])


def load_registry(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {entry["key"]: entry for entry in data["sites"]}


def check(root, registry_path):
    sites = scan(root)
    registry = load_registry(registry_path)
    current = {}
    for s in sites:
        current[site_key(s)] = s
    failures = []
    for key, s in sorted(current.items()):
        if key not in registry:
            failures.append("UNREGISTERED %s:%d %s :: %s"
                            % (s["file"], s["line_no"], s["pattern"], s["line"]))
        elif registry[key].get("class") in (None, "", "UNCLASSIFIED"):
            failures.append("UNCLASSIFIED %s:%d %s :: %s"
                            % (s["file"], s["line_no"], s["pattern"], s["line"]))
    for key in sorted(registry):
        if key not in current:
            failures.append("STALE-REGISTRY %s (registered site no longer present)"
                            % key)
    by_area = {}
    for s in sites:
        area = s["file"].split("/")[0]
        by_area[area] = by_area.get(area, 0) + 1
    print("no-delete-path-probe: scanned %d site(s) in %s" % (len(sites), root))
    for area in sorted(by_area):
        print("  area %-10s %d site(s)" % (area, by_area[area]))
    print("  runtime areas apps/ + crates/ sites: %d"
          % sum(v for k, v in by_area.items() if k in ("apps", "crates")))
    if failures:
        print("FAIL: %d problem(s)" % len(failures))
        for f in failures:
            print("  " + f)
        return 1
    print("PASS: every deletion site is registered with a named class; "
          "registry is exact (no stale entries)")
    return 0


def register(root, registry_path, force):
    if os.path.exists(registry_path) and not force:
        print("refusing to overwrite existing registry without --force")
        return 2
    sites = scan(root)
    entries = []
    for s in sites:
        entries.append({
            "key": site_key(s),
            "file": s["file"],
            "pattern": s["pattern"],
            "line_hash": s["line_hash"],
            "occ": s["occ"],
            "class": "UNCLASSIFIED",
            "justification": "",
            "example_line": s["line"],
        })
    entries.sort(key=lambda e: e["key"])
    data = {
        "probe": "no-delete-path-probe (council 133 idea 13)",
        "root_note": "paths relative to the scanned tree root",
        "sites": entries,
    }
    with open(registry_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=True)
        fh.write("\n")
    print("registered %d site(s) -> %s (all UNCLASSIFIED; classify before use)"
          % (len(entries), registry_path))
    return 0


def self_test():
    tmp = tempfile.mkdtemp(prefix="ndp-selftest-")
    reg = os.path.join(tmp, "registry.json")
    clean = os.path.join(tmp, "clean.py")
    with open(clean, "w", encoding="utf-8") as fh:
        fh.write("import shutil\nshutil.rmtree(tree, ignore_errors=True)\n")
    rc = register(tmp, reg, False)
    if rc != 0:
        print("self-test FAIL: register rc=%d" % rc)
        return 1
    # classify the single registered site by hand, as an operator would
    data = json.load(open(reg, encoding="utf-8"))
    for e in data["sites"]:
        e["class"] = "harness-temp-cleanup"
        e["justification"] = "self-test fixture"
    json.dump(data, open(reg, "w", encoding="utf-8"), indent=1)
    rc = check(tmp, reg)
    if rc != 0:
        print("self-test FAIL: clean tree did not pass")
        return 1
    bad = os.path.join(tmp, "injected.py")
    with open(bad, "w", encoding="utf-8") as fh:
        fh.write("import os\nos.remove(target)\n")
    rc = check(tmp, reg)
    if rc != 1:
        print("self-test FAIL: injected os.remove was not caught")
        return 1
    os.remove(bad)
    print("self-test PASS: clean tree passes, injected deletion is caught")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    root = None
    registry_path = None
    force = "--force" in argv
    do_register = "--register" in argv
    i = 0
    while i < len(argv):
        if argv[i] == "--root" and i + 1 < len(argv):
            root = argv[i + 1]
            i += 2
        elif argv[i] == "--registry" and i + 1 < len(argv):
            registry_path = argv[i + 1]
            i += 2
        else:
            i += 1
    if not root:
        print("usage: --root <tree> [--registry <json>] [--register] | --self-test")
        return 2
    if registry_path is None:
        registry_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "no-delete-path-registry.json")
    if do_register:
        return register(root, registry_path, force)
    if not os.path.exists(registry_path):
        print("registry not found: %s (run --register first)" % registry_path)
        return 2
    return check(root, registry_path)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
