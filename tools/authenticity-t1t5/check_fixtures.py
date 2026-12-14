#!/usr/bin/env python3
"""Golden-fixture replay (council 231 idea M2, cycle 406).

Frozen evidence documents under fixtures/ are replayed through their
checker on every CI push: each file's sha256 must match fixtures/
index.json (a silent fixture edit is named, not absorbed) and the
re-derived verdict must match the recorded expectation. This catches
checker drift that self-tests written beside the checker cannot: the
fixture bytes predate the change. Test tool only, stdlib only.
Execution disabled, shadow frozen; fixtures claim no cell.
"""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_windows_probe

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKERS = {"check_windows_probe": check_windows_probe.check}


def replay(index, read_bytes):
    """read_bytes(name) -> bytes. Returns list of error strings."""
    if not isinstance(index, dict) or set(index) != {"schema_version",
                                                    "fixtures"}:
        return ["index fields != closed schema (fail-closed)"]
    if type(index.get("schema_version")) is not int or \
            index["schema_version"] != 1:
        return ["index schema_version!=1"]
    fixtures = index.get("fixtures")
    if not isinstance(fixtures, list) or not fixtures:
        return ["index fixtures empty/malformed (fail-closed)"]
    errors, seen = [], set()
    for entry in fixtures:
        if not isinstance(entry, dict) or set(entry) != {
                "file", "checker", "expected", "sha256"}:
            errors.append(f"fixture entry malformed: {entry!r}")
            continue
        name = entry["file"]
        if not (isinstance(name, str) and name.endswith(".json")
                and "/" not in name and "\\" not in name
                and name not in seen):
            errors.append(f"fixture name unsafe/duplicate: {name!r}")
            continue
        seen.add(name)
        if entry["checker"] not in CHECKERS:
            errors.append(f"{name}: unknown checker {entry['checker']!r}")
            continue
        if entry["expected"] not in ("pass", "fail"):
            errors.append(f"{name}: expected not pass/fail")
            continue
        try:
            raw = read_bytes(name)
        except Exception as e:
            errors.append(f"{name}: unreadable ({type(e).__name__})")
            continue
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            errors.append(f"{name}: sha256 != index (fixture edited "
                          "without re-freezing)")
            continue
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
        except Exception as e:
            errors.append(f"{name}: unparseable ({type(e).__name__})")
            continue
        verdict = "pass" if not CHECKERS[entry["checker"]](doc) else "fail"
        if verdict != entry["expected"]:
            errors.append(f"{name}: replay verdict {verdict} != "
                          f"expected {entry['expected']} (checker drift)")
    return errors


def main():
    index = json.load(open(os.path.join(HERE, "fixtures", "index.json"),
                           encoding="utf-8"))
    errors = replay(index, lambda n: open(
        os.path.join(HERE, "fixtures", n), "rb").read())
    # Self-test: a tampered byte and a flipped expectation are both named.
    good = open(os.path.join(HERE, "fixtures",
                             "windows-probe-good.json"), "rb").read()
    tampered = replay(index, lambda n: good + b" " if
                      n == "windows-probe-good.json" else open(
                          os.path.join(HERE, "fixtures", n), "rb").read())
    if not any("sha256" in e for e in tampered):
        errors.append("self-test: tampered fixture not named")
    flipped = json.loads(json.dumps(index))
    flipped["fixtures"][0]["expected"] = "fail"
    if not any("drift" in e for e in replay(
            flipped, lambda n: open(os.path.join(HERE, "fixtures", n),
                                    "rb").read())):
        errors.append("self-test: flipped expectation not named")
    for e in errors:
        print("FAIL", e)
    print(f"fixtures replay {'PASS' if not errors else 'FAIL'} "
          f"{len(index['fixtures'])} fixtures")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
