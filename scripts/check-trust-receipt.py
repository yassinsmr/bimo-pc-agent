#!/usr/bin/env python3
"""Per-head trust receipt (Council 247 survivor O3).

One receipt per exact head binding what was actually verified on it:
head SHA, registry sha256, proven link ids with evidence test names,
semi-orphan count, and the executed-evidence log sha256. Verify mode
recomputes every field from the live tree and rejects a stale SHA, a
tampered registry hash, a dropped/added proven link, or a mismatched
executed log. Logs only: the receipt is printed, never uploaded.
It is a fence receipt, not proof of device behaviour or enablement.
"""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"
CEILING = "CI head only; device unproven; execution disabled; shadow frozen"
FIELDS = {"receipt", "head_sha", "registry_sha256", "proven_links",
          "semi_orphans", "executed_log_sha256", "unproven_links",
          "claim_ceiling"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_receipt(head_sha: str, executed_log: pathlib.Path | None,
                  root: pathlib.Path = ROOT) -> dict:
    reg_bytes = (root / "integration" / "registry.json").read_bytes()
    reg = json.loads(reg_bytes)
    proven = sorted(
        ({"id": l["id"], "evidence": (l.get("test") or {}).get("name", "")}
         for l in reg["links"] if l.get("status") == "proven"),
        key=lambda x: x["id"])
    return {
        "receipt": "bimo-trust-receipt-v1",
        "head_sha": head_sha,
        "registry_sha256": sha256_bytes(reg_bytes),
        "proven_links": proven,
        "semi_orphans": sorted(p["name"] for p in reg["parts"]
                               if p.get("status") == "semi-orphan"),
        "executed_log_sha256": (sha256_bytes(executed_log.read_bytes())
                                if executed_log else None),
        "unproven_links": sorted(l["id"] for l in reg["links"]
                                 if l.get("status") != "proven"),
        "claim_ceiling": CEILING,
    }


def verify(receipt: dict, head_sha: str, executed_log: pathlib.Path | None,
           root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    if receipt.get("receipt") != "bimo-trust-receipt-v1":
        errors.append("unknown receipt kind")
    if set(receipt) != FIELDS:
        errors.append(f"receipt fields differ: {sorted(set(receipt) ^ FIELDS)}")
    if receipt.get("claim_ceiling") != CEILING:
        errors.append("claim ceiling tampered or inflated")
    if not receipt.get("executed_log_sha256"):
        errors.append("receipt binds no executed log")
    import re as _re
    if not _re.fullmatch(r"[0-9a-f]{40}", receipt.get("head_sha") or ""):
        errors.append("head SHA is not a full commit hash")
    if not head_sha or receipt.get("head_sha") != head_sha:
        errors.append("receipt head SHA stale or mismatched")
    expected = build_receipt(head_sha, executed_log, root)
    for field in ("registry_sha256", "proven_links", "semi_orphans",
                  "executed_log_sha256", "unproven_links"):
        if receipt.get(field) != expected[field]:
            errors.append(f"receipt field {field} does not recompute from live tree")
    if not expected["proven_links"]:
        errors.append("no proven links: receipt would be vacuous")
    return errors


def selftest() -> bool:
    import tempfile
    ok = True
    with tempfile.TemporaryDirectory() as td:
        log = pathlib.Path(td) / "executed.log"
        log.write_text("executed-log sha=abc\n", encoding="utf-8")
        receipt = build_receipt("a" * 40, log)
        ok = ok and verify(receipt, "a" * 40, log) == []
        ok = ok and bool(verify(receipt, "different-sha", log))  # stale head
        tampered = dict(receipt, registry_sha256="0" * 64)
        ok = ok and bool(verify(tampered, "a" * 40, log))  # tampered registry
        dropped = dict(receipt, proven_links=receipt["proven_links"][:-1])
        ok = ok and bool(verify(dropped, "a" * 40, log))  # dropped proven link
        ceiling = dict(receipt, claim_ceiling="device proven; execution enabled")
        ok = ok and bool(verify(ceiling, "a" * 40, log))  # ceiling tamper
        extra = dict(receipt, device_proven=True)
        ok = ok and bool(verify(extra, "a" * 40, log))  # unknown field
        log.write_text("executed-log sha=abc\ntampered\n", encoding="utf-8")
        ok = ok and bool(verify(receipt, "a" * 40, log))  # executed log changed
    print("trust receipt selftest:", "OK" if ok else "FAIL")
    return ok


def main() -> int:
    args = sys.argv[1:]
    if "--selftest" in args:
        return 0 if selftest() else 1
    head = args[args.index("--head") + 1] if "--head" in args else ""
    log = (pathlib.Path(args[args.index("--executed") + 1])
           if "--executed" in args else None)
    if "--make" in args:
        out = pathlib.Path(args[args.index("--make") + 1])
        receipt = build_receipt(head, log)
        out.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n",
                       encoding="utf-8")
        print(json.dumps(receipt, sort_keys=True))
        return 0
    if "--verify" in args:
        receipt = json.loads(pathlib.Path(
            args[args.index("--verify") + 1]).read_text(encoding="utf-8"))
        errors = verify(receipt, head, log)
        if errors:
            for e in errors:
                print(f"TRUST RECEIPT FAIL: {e}")
            return 1
        print(f"trust receipt: OK (head {head[:12]}, "
              f"{len(receipt['proven_links'])} proven links bound)")
        return 0
    print("usage: --selftest | --make FILE --head SHA [--executed LOG] | "
          "--verify FILE --head SHA [--executed LOG]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
