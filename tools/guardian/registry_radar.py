"""Feed the seven-day expiry radar from the real registry file.

expiry_radar.py is pure logic: it scans parts a caller hands it. Until
now the checkpoint hand-named the three renewed parts, so the radar
could only warn about what a human remembered to type -- the exact
silent-lapse failure the council condition (2026-12-30, route two)
created it to prevent. Hand-naming already drifted: the checkpoint
said "summary-gate", the registry subject is
"summary-gate->glass-island".

This adapter reads the registry JSON itself. Review dates live in
orphan_burn[] as {subject, review_date}; a parts[] entry carrying
review_date/review_by is picked up too, so a future dated part joins
the radar without code changes.

Fail closed, house style: a missing file, malformed JSON, a registry
that is not an object, a missing/non-list orphan_burn, a non-object
entry, or zero dated entries all raise RegistryUnreadable -- the
checkpoint line then screams REGISTRY UNREADABLE and never prints
"clear" on an unread source. An entry missing its subject or date, or
a duplicated subject, becomes an "unknown" radar row (attention),
never silently dropped.

CLI: python3 registry_radar.py <registry.json> [YYYY-MM-DD]
Exit 0 = clear, 2 = attention (expired/unknown/due soon),
3 = registry unreadable. Local only; no PC entry, nothing installed.
"""
import json
import sys
from datetime import date

from expiry_radar import scan, checkpoint_line


class RegistryUnreadable(Exception):
    pass


def _entry_part(entry, name_key, date_keys, seen, parts):
    name = entry.get(name_key)
    if not isinstance(name, str) or not name.strip():
        name = "<unnamed>"
    else:
        # " x " must not evade the duplicate check against "x".
        name = name.strip()
    review_by = None
    for key in date_keys:
        if key in entry:
            review_by = entry[key]
            break
    parts.append({"name": name, "review_by": review_by})
    if name in seen:
        # A duplicated subject means one of the two dates may be the
        # stale one; fail closed instead of trusting either.
        parts.append({"name": f"{name} (duplicate)", "review_by": None})
    seen.add(name)


def load_parts(path):
    """Return radar parts [{name, review_by}] from a registry file.

    Raises RegistryUnreadable on anything that would make a "clear"
    verdict a guess.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            registry = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryUnreadable(f"cannot read registry: {exc}") from exc
    if not isinstance(registry, dict):
        raise RegistryUnreadable("registry is not a JSON object")
    orphan_burn = registry.get("orphan_burn")
    if not isinstance(orphan_burn, list):
        raise RegistryUnreadable("registry has no orphan_burn list")
    raw_parts = registry.get("parts", [])
    if not isinstance(raw_parts, list):
        raise RegistryUnreadable("registry parts is not a list")

    parts, seen = [], set()
    for entry in orphan_burn:
        if not isinstance(entry, dict):
            raise RegistryUnreadable("orphan_burn entry is not an object")
        _entry_part(entry, "subject", ("review_date", "review_by"),
                    seen, parts)
    for entry in raw_parts:
        if not isinstance(entry, dict):
            raise RegistryUnreadable("parts entry is not an object")
        if "review_date" in entry or "review_by" in entry:
            _entry_part(entry, "name", ("review_date", "review_by"),
                        seen, parts)
    if not parts:
        raise RegistryUnreadable(
            "no dated entries in registry; refusing to call that clear")
    return parts


def checkpoint_line_from_registry(path, today=None):
    """One checkpoint line from the real registry; never a false clear."""
    today = today if today is not None else date.today()
    try:
        rows = scan(load_parts(path), today)
    except RegistryUnreadable as exc:
        return (f"expiry radar: REGISTRY UNREADABLE ({exc}) "
                "-- treat as attention, never clear")
    return checkpoint_line(rows)


def main(argv):
    if len(argv) not in (2, 3):
        print("usage: registry_radar.py <registry.json> [YYYY-MM-DD]",
              file=sys.stderr)
        return 3
    try:
        today = (date.fromisoformat(argv[2])
                 if len(argv) == 3 else date.today())
    except ValueError:
        print(f"expiry radar: REGISTRY UNREADABLE "
              f"(bad date argument {argv[2]!r}) "
              f"-- treat as attention, never clear")
        return 3
    line = checkpoint_line_from_registry(argv[1], today)
    print(line)
    if "REGISTRY UNREADABLE" in line:
        return 3
    return 0 if line == "expiry radar: clear" else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
