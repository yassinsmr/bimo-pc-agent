#!/usr/bin/env python3
"""Caller-candidate scanner (council 281 survivor I2, cycle 447).

For every integration debt on the orphan burn board (semi-orphan parts
and none-caller links) this proposes REAL production source sites that
mention the part's exposed symbols or name tokens, so a human/council
can judge whether a genuine production caller already exists or where
one would naturally attach.

Hard rule: the scanner only proposes. It never writes the registry,
never edits a caller field and never promotes a link — promotion stays
a council-judged registry edit with executed evidence. Test files are
excluded: a test mention is contract proof, not a production caller.
Output is deterministic (sorted) and bounded per subject.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"
SRC_GLOBS = ("apps/*/src/**/*.rs", "crates/*/src/**/*.rs")
MAX_PER_SUBJECT = 8
STOP = {"the", "and", "only", "with", "from", "contract", "package",
        "bimo", "hand", "link", "gate", "arrival", "checklist",
        "decision", "accept", "tested", "spec", "frozen", "installer",
        "dry", "run", "receipt", "table", "classify", "consumed"}


def terms_for(subject: str, parts: dict) -> dict:
    """term -> specificity (2 = exposed symbol, 1 = name token)."""
    terms = {}
    names = subject.split("->") if "->" in subject else [subject]
    for name in names:
        part = parts.get(name, {})
        for exposed in part.get("exposes", []):
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", exposed):
                if tok.lower() not in STOP:
                    terms[tok] = 2
        for tok in name.split("-"):
            if len(tok) >= 4 and tok not in STOP:
                terms.setdefault(tok, 1)
    return terms


def scan(reg: dict, root: pathlib.Path = ROOT) -> dict:
    parts = {p["name"]: p for p in reg.get("parts", [])}
    sources = sorted({f for g in SRC_GLOBS for f in root.glob(g)
                      if "tests" not in f.parts})
    texts = {f: f.read_text(encoding="utf-8", errors="ignore") for f in sources}
    out = {}
    for entry in reg.get("orphan_burn", []):
        subject = entry["subject"]
        hits = []
        for term, score in terms_for(subject, parts).items():
            pat = re.compile(r"\b" + re.escape(term) + r"\b")
            for f in sources:
                for i, line in enumerate(texts[f].splitlines(), 1):
                    if pat.search(line):
                        hits.append({"term": term, "score": score,
                                     "site": f"{f.relative_to(root)}:{i}"})
        # most specific first, then path/line numeric; dedup by site
        def key(h):
            path, _, line = h["site"].rpartition(":")
            return (-h["score"], path, int(line), h["term"])
        seen, dedup = set(), []
        for h in sorted(hits, key=key):
            if h["site"] not in seen:
                seen.add(h["site"])
                dedup.append({"term": h["term"], "site": h["site"]})
        out[subject] = {"total_found": len(dedup), "candidates": dedup[:MAX_PER_SUBJECT]}
    return out


def selftest() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    before = REG.read_bytes()
    result = scan(reg)
    assert REG.read_bytes() == before, "scanner wrote the registry (promotion risk)"
    assert set(result) == {e["subject"] for e in reg["orphan_burn"]}, result.keys()
    for subject, entry in result.items():
        hits = entry["candidates"]
        assert entry["total_found"] >= len(hits), "total_found hides truncation"
        assert len(hits) <= MAX_PER_SUBJECT
        for h in hits:
            path, _, line = h["site"].rpartition(":")
            f = ROOT / path
            assert f.is_file() and "tests" not in f.parts, h
            assert h["term"] in f.read_text(encoding="utf-8", errors="ignore").splitlines()[int(line) - 1], h
    # determinism: second scan identical
    assert scan(reg) == result, "scanner output not deterministic"
    # a debt with no real sites proposes nothing (never invents a caller)
    mut = json.loads(json.dumps(reg))
    mut["orphan_burn"] = [{"subject": "zzqqxww", "kind": "semi-orphan-part",
                           "class": "intake", "owner": "x", "next_step": "y",
                           "review_date": "2026-12-23"}]
    assert scan(mut)["zzqqxww"] == {"total_found": 0, "candidates": []}, "scanner invented a candidate"
    print(f"caller-candidate scanner selftest: OK "
          f"({sum(len(v['candidates']) for v in result.values())} candidates proposed, "
          f"registry untouched, no promotion)")
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    reg = json.loads(REG.read_text(encoding="utf-8"))
    result = scan(reg)
    print("Caller candidates (proposals only — never auto-promoted):")
    for subject in sorted(result):
        hits = result[subject]["candidates"]
        total = result[subject]["total_found"]
        print(f"- {subject}: {len(hits)} of {total} candidate site(s) shown")
        for h in hits:
            print(f"    {h['site']}  ({h['term']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
