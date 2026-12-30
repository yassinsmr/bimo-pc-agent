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
import datetime
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "integration" / "registry.json"
DISP = ROOT / "integration" / "candidate-dispositions.json"
HISTORY = ROOT / "integration" / "debt-history.jsonl"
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


def scan(reg: dict, root: pathlib.Path = ROOT, dispositions=()) -> dict:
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
        today = datetime.date.today()
        rejected, stale = set(), []
        for d in dispositions:
            if d["subject"] != subject or d["disposition"] != "rejected":
                continue
            path, _, line = d["site"].rpartition(":")
            f = root / path
            anchor_ok = False
            if f.is_file():
                lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
                if 1 <= int(line) <= len(lines):
                    anchor_ok = hashlib.sha256(
                        lines[int(line) - 1].strip().encode()).hexdigest()[:16] == d["line_hash"]
            if anchor_ok and today <= datetime.date.fromisoformat(d["review_by"]):
                rejected.add(d["site"])
            else:
                stale.append(d["site"])  # expired or drifted: resurfaces
        kept = [h for h in dedup if h["site"] not in rejected]
        out[subject] = {"total_found": len(dedup),
                        "suppressed_rejected": len(dedup) - len(kept),
                        "suppressed_sites": sorted(rejected),
                        "stale_dispositions": sorted(stale),
                        "candidates": kept[:MAX_PER_SUBJECT]}
    return out


def validate_dispositions(data: dict) -> list:
    """Council 305 I1: judged candidates are remembered. A rejection
    without a recorded reason is invalid (it would silently bury a site);
    duplicate subject+site judgments are invalid (one verdict per site)."""
    disp = data.get("dispositions")
    assert isinstance(disp, list), "dispositions must be a list"
    seen = set()
    for d in disp:
        assert d.get("disposition") in ("rejected", "accepted"), d
        assert isinstance(d.get("subject"), str) and d["subject"], d
        assert isinstance(d.get("site"), str) and ":" in d["site"], d
        assert len(str(d.get("reason", "")).strip()) >= 8, \
            f"disposition without recorded reason: {d}"
        datetime.date.fromisoformat(d["date"])  # raises on bad date
        assert datetime.date.fromisoformat(d["review_by"]) > \
            datetime.date.fromisoformat(d["date"]), f"review_by must follow date: {d}"
        assert len(str(d.get("line_hash", ""))) == 16, f"line_hash anchor required: {d}"
        key = (d["subject"], d["site"])
        assert key not in seen, f"duplicate disposition {key}"
        seen.add(key)
    return disp


def precision(dispositions) -> dict:
    acc = sum(1 for d in dispositions if d["disposition"] == "accepted")
    rej = sum(1 for d in dispositions if d["disposition"] == "rejected")
    reasons = {}
    for d in dispositions:
        if d["disposition"] == "rejected":
            reasons[d["reason"]] = reasons.get(d["reason"], 0) + 1
    return {"accepted": acc, "rejected": rej, "denominator": acc + rej,
            "precision": (acc / (acc + rej)) if acc + rej else "unmeasured",
            "rejection_reasons": reasons}


def debt_trend(reg: dict, history: list, today: datetime.date) -> dict:
    """Council 305 I2: debt age/direction for the night audio + capsule.
    Age from each entry's opened date; direction from committed history
    snapshots (added vs burned), never from memory."""
    ages, expired = {}, 0
    for e in reg.get("orphan_burn", []):
        opened = datetime.date.fromisoformat(e["opened"])
        ages[e["subject"]] = (today - opened).days
        if today > datetime.date.fromisoformat(e["review_date"]):
            expired += 1
    semi = sum(1 for e in reg.get("orphan_burn", [])
               if e["kind"] == "semi-orphan-part")
    none = sum(1 for e in reg.get("orphan_burn", [])
               if e["kind"] == "none-link")
    first = history[0] if history else {"semi_orphan": semi, "none_link": none,
                                        "burned_total": 0}
    burned = history[-1].get("burned_total", 0) if history else 0
    delta = (semi + none) - (first["semi_orphan"] + first["none_link"])
    ordered = sorted(ages.values())
    median = ordered[len(ordered) // 2] if ordered else 0
    return {"semi_orphan": semi, "none_link": none, "ages_days": ages,
            "median_days": median,
            "trend_label": "trend" if len(history) >= 2 else "age only - no trend yet",
            "oldest_days": max(ages.values(), default=0), "expired": expired,
            "burned_total": burned, "net_delta_since_first": delta}


def load_history(path: pathlib.Path = HISTORY) -> list:
    if not path.is_file():
        return []
    rows = [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]
    dates = [r["date"] for r in rows]
    assert dates == sorted(set(dates)), "debt history must be append-only, dates increasing"
    return rows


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
    assert scan(mut)["zzqqxww"]["candidates"] == [], "scanner invented a candidate"
    # Council 305 I1: rejected-with-reason is never re-proposed; the
    # suppression is counted, not silent; precision is measured.
    real_disp = validate_dispositions(json.loads(DISP.read_text(encoding="utf-8")))
    assert real_disp, "first real dispositions must exist (council 332)"
    subj = next(s for s, v in result.items() if v["candidates"])
    site = result[subj]["candidates"][0]["site"]
    _path, _, _line = site.rpartition(":")
    _hash = hashlib.sha256((ROOT / _path).read_text(
        encoding="utf-8", errors="ignore").splitlines()[int(_line) - 1]
        .strip().encode()).hexdigest()[:16]
    fake = [{"subject": subj, "site": site, "disposition": "rejected",
             "reason": "mention only, not a caller", "date": "2026-12-17",
             "review_by": "2027-01-16", "line_hash": _hash},
            {"subject": subj, "site": "apps/x/src/main.rs:1",
             "disposition": "accepted", "reason": "real production caller",
             "date": "2026-12-17", "review_by": "2027-01-16",
             "line_hash": "0" * 16}]
    validate_dispositions({"dispositions": fake})
    after = scan(reg, dispositions=fake)
    assert site not in {h["site"] for h in after[subj]["candidates"]}
    assert after[subj]["suppressed_rejected"] == 1
    assert precision(fake)["precision"] == 0.5
    assert precision([])["precision"] == "unmeasured"
    # drifted anchor resurfaces instead of suppressing a neighbour
    drifted = [dict(fake[0], line_hash="f" * 16)]
    assert scan(reg, dispositions=drifted)[subj]["stale_dispositions"] == [site]
    assert scan(reg, dispositions=drifted)[subj]["suppressed_rejected"] == 0
    for bad in ([dict(fake[0], reason="")], [fake[0], fake[0]],
                [dict(fake[0], disposition="maybe")]):
        try:
            validate_dispositions({"dispositions": bad})
            raise AssertionError(f"invalid disposition accepted: {bad}")
        except AssertionError as exc:
            assert "invalid disposition accepted" not in str(exc), exc
    # Council 305 I2: age/expiry/direction from opened dates + history.
    hist = load_history()
    assert hist, "debt history snapshot missing"
    trend = debt_trend(reg, hist, datetime.date(2026, 12, 17))
    # count derived from live registry (supervisor-contract folded
    # 2026-12-30: 3 -> 2 semi-orphans; a hardcoded count went red)
    live_semi = sum(1 for p in reg["parts"] if p.get("status") == "semi-orphan")
    assert trend["semi_orphan"] == live_semi and trend["none_link"] == 1, trend
    assert trend["oldest_days"] == 1 and trend["expired"] == 0, trend
    assert trend["trend_label"].startswith("age only"), trend
    # expiry counting on a mutant with past review dates, never on the
    # live registry (council-715 renewal moved live dates; a date-coupled
    # assertion here went red on renewal, cycle 715)
    mut_exp = json.loads(json.dumps(reg))
    for e in mut_exp["orphan_burn"]:
        e["review_date"] = "2026-12-23"
    late = debt_trend(mut_exp, hist, datetime.date(2026, 12, 24))
    assert late["expired"] == len(mut_exp["orphan_burn"]), late
    print(f"caller-candidate scanner selftest: OK "
          f"({sum(len(v['candidates']) for v in result.values())} candidates proposed, "
          f"registry untouched, no promotion)")
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    reg = json.loads(REG.read_text(encoding="utf-8"))
    disp = validate_dispositions(json.loads(DISP.read_text(encoding="utf-8")))
    result = scan(reg, dispositions=disp)
    print("Caller candidates (proposals only — never auto-promoted):")
    for subject in sorted(result):
        hits = result[subject]["candidates"]
        total = result[subject]["total_found"]
        print(f"- {subject}: {len(hits)} of {total} candidate site(s) shown"
              f" ({result[subject]['suppressed_rejected']} rejected suppressed)")
        for h in hits:
            print(f"    {h['site']}  ({h['term']})")
    prec = precision(disp)
    print(f"scanner precision: accepted={prec['accepted']} "
          f"rejected={prec['rejected']} denominator={prec['denominator']} "
          f"precision={prec['precision']} reasons={prec['rejection_reasons']}")
    trend = debt_trend(reg, load_history(), datetime.date.today())
    print(f"debt trend: semi-orphans={trend['semi_orphan']} "
          f"none-links={trend['none_link']} oldest_days={trend['oldest_days']} "
          f"expired={trend['expired']} burned_total={trend['burned_total']} "
          f"net_delta={trend['net_delta_since_first']:+d} "
          f"median_days={trend['median_days']} label={trend['trend_label']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
