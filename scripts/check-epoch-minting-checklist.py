#!/usr/bin/env python3
"""Epoch minting adoption gate (council 275 survivor, cycle 455).

The checklist is a hard adoption condition, so its required lines
and the fixture tests it names are machine-checked: dropping a
line or renaming a fixture test turns Integration red instead of
silently weakening the condition. --selftest proves a mutant
(checklist with a required line removed) is rejected.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REQUIRED = [
    "Hard adoption condition",
    "mint_boot_epoch",
    "eye_summary_epoch_unknown",
    "never guesses an epoch",
    "strictly increasing across producer boots",
    "Ordering is not authenticity",
    "mint_boot_epoch_increases_and_fails_closed",
    "epoch_adversarial_vectors_double_producer_race_and_table_harness",
    "11..=18",
    "Approval is bound to an exact head",
    "Double-producer disposition",
]
# Council 320 now-condition: enumerate actual mint callers.
# Only the definition+its tests (bimo-core) and the one adopted
# production caller (bimo-agent main) may name mint_boot_epoch;
# any other .rs file naming it is an unregistered caller and
# fails closed until its checklist approval is recorded here.
ALLOWED_CALLER_FILES = {
    "crates/bimo-core/src/lib.rs",
    "apps/bimo-agent/src/main.rs",
}
SOURCES = {
    "mint_boot_epoch_increases_and_fails_closed": "crates/bimo-core/src/lib.rs",
    "epoch_adversarial_vectors_double_producer_race_and_table_harness":
        "crates/bimo-island/src/lib.rs",
}


DIRECT_MINT = "mint_boot_epoch_direct"
DIRECT_ALLOWED = {"crates/bimo-core/src/lib.rs"}
# Council 353/354 (475): exact occurrence invariant in the one
# allowed file — compile_fail doctest line + wrapper call +
# definition = 3. A fourth (alias/second path) fails closed.
DIRECT_OCCURRENCES = 3
# Scan roots derived, not fixed: every top-level dir except
# build output/VCS, so a new crate root cannot escape (353).
SCAN_EXCLUDE = {"target", ".git"}
def scan_roots():
    return sorted(d for d in ROOT.iterdir()
                  if d.is_dir() and d.name not in SCAN_EXCLUDE)

def check(checklist_text, read_source, caller_files=None, direct_caller_files=None):
    errors = [f"missing required line: {line}" for line in REQUIRED
              if line not in checklist_text]
    for name, rel in SOURCES.items():
        if name not in read_source(rel):
            errors.append(f"fixture test {name} not found in {rel}")
    for rel in (caller_files or []):
        if rel not in ALLOWED_CALLER_FILES:
            errors.append(f"unregistered mint_boot_epoch caller: {rel}")
    for rel in (direct_caller_files or []):
        if rel not in DIRECT_ALLOWED:
            errors.append(f"direct mint outside wrapper module: {rel}")
    allowed_text = read_source("crates/bimo-core/src/lib.rs")
    if allowed_text.count(DIRECT_MINT) != DIRECT_OCCURRENCES:
        errors.append(
            f"direct mint occurrences {allowed_text.count(DIRECT_MINT)}"
            f" != {DIRECT_OCCURRENCES} in allowed file")
    if "compile_fail" not in allowed_text:
        errors.append("compile_fail privacy doctest missing")
    if "mod mint_inner" not in allowed_text:
        errors.append("private mint_inner submodule missing")
    return errors


def find_caller_files():
    found = []
    for base in scan_roots():
        for path in sorted(base.rglob("*.rs")):
            if "mint_boot_epoch" in path.read_text(errors="ignore"):
                found.append(str(path.relative_to(ROOT)))
    return found

def find_direct_caller_files():
    found = []
    for base in scan_roots():
        for path in sorted(base.rglob("*.rs")):
            if DIRECT_MINT in path.read_text(errors="ignore"):
                found.append(str(path.relative_to(ROOT)))
    return found


def main(argv):
    checklist = (ROOT / "integration/epoch-minting-checklist.md").read_text()
    read = lambda rel: (ROOT / rel).read_text()
    if "--selftest" in argv:
        # Per-requirement mutants: removing ANY required line fails.
        for line in REQUIRED:
            mutant = checklist.replace(line, "removed")
            assert check(mutant, read), f"mutant survived: {line}"
        # Unknown-caller mutant fails closed.
        assert check(checklist, read, ["crates/evil/src/lib.rs"])
        # Council 321 S1 mutant: planted direct-mint caller fails.
        assert check(checklist, read, [], ["apps/evil/src/main.rs"])
        # Council 354 bypass corpus: every shape naming the direct
        # mint outside the allowed file fails, incl. build.rs and
        # a brand-new top-level crate root.
        for evil in ("crates/evil/src/lib.rs", "crates/evil/build.rs",
                     "newroot/src/lib.rs", "apps/evil/tests/t.rs",
                     "tools/evil/benches/b.rs"):
            assert check(checklist, read, [], [evil]), evil
        # Wrapper re-export mutant: unregistered caller fails.
        assert check(checklist, read, ["crates/evil/src/lib.rs"])
        assert not check(checklist, read, find_caller_files(),
                         find_direct_caller_files()), \
            check(checklist, read, find_caller_files(),
                  find_direct_caller_files())
        print("epoch_minting_checklist_selftest: True")
        return 0
    errors = check(checklist, read, find_caller_files(),
                   find_direct_caller_files())
    for e in errors:
        print(f"epoch-minting-checklist: {e}")
    print(f"epoch_minting_checklist: {not errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
