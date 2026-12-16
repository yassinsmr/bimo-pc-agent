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
]
SOURCES = {
    "mint_boot_epoch_increases_and_fails_closed": "crates/bimo-core/src/lib.rs",
    "epoch_adversarial_vectors_double_producer_race_and_table_harness":
        "crates/bimo-island/src/lib.rs",
}


def check(checklist_text, read_source):
    errors = [f"missing required line: {line}" for line in REQUIRED
              if line not in checklist_text]
    for name, rel in SOURCES.items():
        if name not in read_source(rel):
            errors.append(f"fixture test {name} not found in {rel}")
    return errors


def main(argv):
    checklist = (ROOT / "integration/epoch-minting-checklist.md").read_text()
    read = lambda rel: (ROOT / rel).read_text()
    if "--selftest" in argv:
        mutant = checklist.replace("Hard adoption condition", "Suggestion")
        assert check(mutant, read), "mutant checklist was not rejected"
        assert not check(checklist, read), check(checklist, read)
        print("epoch_minting_checklist_selftest: True")
        return 0
    errors = check(checklist, read)
    for e in errors:
        print(f"epoch-minting-checklist: {e}")
    print(f"epoch_minting_checklist: {not errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
