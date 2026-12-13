#!/usr/bin/env python3
"""Guardian idea 9: clean independent verifier (cycle 355; council 160
fixes cycle 357, 2026-12-12).

Single file, Python standard library only, read-only, no shared code with
the guardian or its seal tools. Frozen input format: guardian-idea9-format-
contract-v1.md. Unknown format = explicit refusal (fail-closed, no guessing).
Verdict is one line: VERDICT pass|fail + named reasons. It never repairs.
Residual blindness, always named: same author/spec as the guardian.

Council 160 conditions applied here:
1. Full scope is mandatory: anchor + manifest + repo inventory + expected
   pushed commit are all required; missing any = named refusal, never a
   silent downgrade to internal-consistency pass. The anchor's repo_commit
   must equal the expected pushed commit, and the anchor's
   history_file_sha256 / history_last_entry_ts must match the actual
   history (whole file, or the anchored prefix if history grew append-only).
2. Strict parsing: duplicate JSON keys refused, bool is not int, wrong
   types refused, unknown matrix_version refused, malformed commits
   refused, missing anchor fields are a named refusal (never KeyError),
   manifest paths confined to the manifest base.
3. Inventory completeness: a tracked-but-unsealed file is refused.
Ideas 161 folded in: O1 mutation corpus (selftest), O2 verdict receipt
(--receipt), O5 this file + fixtures live in the private repo.
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, time

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX12 = re.compile(r"^[0-9a-f]{12}$")
HISTORY_REQUIRED = {"ts", "mode", "rotation", "keys", "rotations",
                    "passed", "total", "rc", "corrupt"}
HISTORY_ALLOWED = HISTORY_REQUIRED | {"matrix_version", "matrix_hash", "cells"}
HISTORY_KNOWN_VERSIONS = {1, 2, 3, 4}  # historical lines; anything else unknown
MODES = {"full", "rotation", "keys", "auto", "affected"}
COVERAGE_TOP = {"matrix_version", "matrix_hash", "updated_ts", "commit",
                "full", "rotations"}
# Frozen denominator per matrix_version (contract v1): lowering the
# denominator to fake completeness is a named refusal. A future matrix
# size is a format change: separate commit, old verifier refuses.
KNOWN_MATRIX = {4: {"full": 46, "mode": 23, "rotation": 46}}
MODE_ENTRY = {"passed", "total", "ts", "commit", "dirty", "keys_fp",
              "dirty_paths", "dirty_paths_total"}
ROTATION_ENTRY = {"passed", "total", "mode", "modes"}
ANCHOR_FIELDS = {"anchor_hash", "anchored_at", "history_file", "history_lines",
                 "history_last_entry_ts", "history_file_sha256",
                 "history_chain_head", "repo_commit", "prev_anchor_hash"}
ANCHOR_REQUIRED_LAST = ANCHOR_FIELDS  # last entry must carry repo_commit (v2)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def chain_head(raw_lines):
    head = "0" * 64
    for raw in raw_lines:
        head = sha256_hex(bytes.fromhex(head) + raw)
    return head


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def strict_loads(raw):
    """json.loads refusing duplicate keys (parser-differential guard)."""
    def hook(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj
    return json.loads(raw, object_pairs_hook=hook)


def check_history(path, reasons):
    """Returns (raw_lines, head, last_matrix_hash, last_ts_list)."""
    try:
        data = open(path, "rb").read()
    except OSError as e:
        reasons.append(f"history unreadable: {e}")
        return None, None, None, []
    raw_lines = [ln for ln in data.split(b"\n") if ln.strip()]
    if not raw_lines:
        reasons.append("history empty")
        return None, None, None, []
    last_hash, ts_list = None, []
    for i, raw in enumerate(raw_lines, 1):
        try:
            obj = strict_loads(raw)
        except ValueError as e:
            reasons.append(f"history line {i}: strict parse refused ({e})")
            return None, None, None, []
        if not isinstance(obj, dict):
            reasons.append(f"history line {i}: not an object (unknown format)")
            return None, None, None, []
        unknown = set(obj) - HISTORY_ALLOWED
        if unknown:
            reasons.append(f"history line {i}: unknown field(s) {sorted(unknown)}")
            return None, None, None, []
        missing = HISTORY_REQUIRED - set(obj)
        if missing:
            reasons.append(f"history line {i}: missing field(s) {sorted(missing)}")
            return None, None, None, []
        bad = []
        if not isinstance(obj["ts"], str):
            bad.append("ts not str")
        if obj["mode"] not in MODES:
            bad.append(f"unknown mode {obj['mode']!r}")
        if not (obj["rotation"] is None or is_int(obj["rotation"])):
            bad.append("rotation not int|null")
        if not (isinstance(obj["keys"], list)
                and all(isinstance(k, str) for k in obj["keys"])):
            bad.append("keys not list[str]")
        if not (isinstance(obj["rotations"], list)
                and all(is_int(r) for r in obj["rotations"])):
            bad.append("rotations not list[int]")
        if not (is_int(obj["passed"]) and is_int(obj["total"])
                and 0 <= obj["passed"] <= obj["total"]):
            bad.append("passed/total invalid")
        if not is_int(obj["rc"]):
            bad.append("rc not int")
        if not isinstance(obj["corrupt"], bool):
            bad.append("corrupt not bool")
        if "matrix_version" in obj and obj["matrix_version"] not in HISTORY_KNOWN_VERSIONS:
            bad.append(f"unknown matrix_version {obj['matrix_version']!r}")
        if bad:
            reasons.append(f"history line {i}: " + "; ".join(bad))
            return None, None, None, []
        ts_list.append(obj["ts"])
        if "matrix_hash" in obj:
            if not (isinstance(obj["matrix_hash"], str)
                    and HEX64.match(obj["matrix_hash"])):
                reasons.append(f"history line {i}: matrix_hash not sha256 hex")
                return None, None, None, []
            last_hash = obj["matrix_hash"]
    return raw_lines, chain_head(raw_lines), last_hash, ts_list


def check_mode_entry(name, entry, want_total, reasons):
    if not isinstance(entry, dict) or set(entry) != MODE_ENTRY:
        reasons.append(f"coverage mode {name}: unknown/missing fields "
                       f"{sorted(set(entry) ^ MODE_ENTRY) if isinstance(entry, dict) else entry!r}")
        return
    bad = []
    if not (is_int(entry["passed"]) and is_int(entry["total"])):
        bad.append("passed/total not int")
    if not isinstance(entry["ts"], str):
        bad.append("ts not str")
    if not (isinstance(entry["commit"], str) and HEX40.match(entry["commit"])):
        bad.append("commit not 40-hex")
    if not isinstance(entry["dirty"], bool):
        bad.append("dirty not bool")
    if not (isinstance(entry["keys_fp"], str) and HEX12.match(entry["keys_fp"])):
        bad.append("keys_fp not 12-hex")
    if not (isinstance(entry["dirty_paths"], list)
            and all(isinstance(p, str) for p in entry["dirty_paths"])):
        bad.append("dirty_paths not list[str]")
    if not is_int(entry["dirty_paths_total"]):
        bad.append("dirty_paths_total not int")
    if bad:
        reasons.append(f"coverage mode {name}: " + "; ".join(bad))
        return
    if entry["total"] != want_total:
        reasons.append(f"coverage mode {name}: denominator {entry['total']} "
                       f"!= frozen {want_total} (lowered denominator refused)")
    elif entry["passed"] != entry["total"]:
        reasons.append(f"coverage mode {name}: incomplete "
                       f"{entry['passed']}/{entry['total']} (no rounding)")


def check_coverage(path, last_history_hash, reasons):
    try:
        cov = strict_loads(open(path, "rb").read())
    except (OSError, ValueError) as e:
        reasons.append(f"coverage unreadable/strict parse refused: {e}")
        return
    if not isinstance(cov, dict) or set(cov) != COVERAGE_TOP:
        reasons.append(f"coverage: unknown/missing top fields "
                       f"{sorted(set(cov) ^ COVERAGE_TOP) if isinstance(cov, dict) else cov!r}")
        return
    if cov["matrix_version"] not in KNOWN_MATRIX:
        reasons.append(f"coverage: unknown matrix_version "
                       f"{cov['matrix_version']!r} (refused, no guessing)")
        return
    want = KNOWN_MATRIX[cov["matrix_version"]]
    if not (isinstance(cov["matrix_hash"], str) and HEX64.match(cov["matrix_hash"])):
        reasons.append("coverage: matrix_hash not sha256 hex")
    elif last_history_hash is not None and cov["matrix_hash"] != last_history_hash:
        reasons.append("coverage: matrix_hash != last history matrix_hash")
    if not (isinstance(cov["commit"], str) and HEX40.match(cov["commit"])):
        reasons.append("coverage: commit not 40-hex")
    if not isinstance(cov["updated_ts"], str):
        reasons.append("coverage: updated_ts not str")
    full = cov["full"]
    if not isinstance(full, dict) or set(full) != {"passed", "total", "modes"}:
        reasons.append("coverage full: unknown/missing fields")
        return
    if not (is_int(full["passed"]) and is_int(full["total"])):
        reasons.append("coverage full: passed/total not int")
    elif full["total"] != want["full"]:
        reasons.append(f"coverage full: denominator {full['total']} "
                       f"!= frozen {want['full']} (lowered denominator refused)")
    elif full["passed"] != full["total"]:
        reasons.append(f"coverage full: incomplete {full['passed']}/{full['total']} (no rounding)")
    if not isinstance(full["modes"], dict) or set(full["modes"]) != {"delete", "corrupt"}:
        reasons.append("coverage full modes unknown")
    else:
        for name, entry in full["modes"].items():
            check_mode_entry(name, entry, want["mode"], reasons)
    rots = cov["rotations"]
    if not isinstance(rots, dict) or set(rots) != {str(i) for i in range(8)}:
        reasons.append("coverage rotations: keys are not exactly 0..7")
        return
    for k, entry in sorted(rots.items()):
        if not isinstance(entry, dict) or not set(entry) <= ROTATION_ENTRY \
                or not {"passed", "total"} <= set(entry):
            reasons.append(f"coverage rotation {k}: unknown/missing fields")
            continue
        if not (is_int(entry["passed"]) and is_int(entry["total"])):
            reasons.append(f"coverage rotation {k}: passed/total not int")
            continue
        if entry["total"] != want["rotation"]:
            reasons.append(f"coverage rotation {k}: denominator {entry['total']} "
                           f"!= frozen {want['rotation']} (lowered denominator refused)")
        elif entry["passed"] != entry["total"]:
            reasons.append(f"coverage rotation {k}: incomplete "
                           f"{entry['passed']}/{entry['total']} (no rounding)")
        if "modes" in entry:
            if not isinstance(entry["modes"], dict):
                reasons.append(f"coverage rotation {k}: modes not object")
                continue
            for name, sub in entry["modes"].items():
                check_mode_entry(f"rotation {k}/{name}", sub, want["mode"], reasons)


def parse_anchor(path, reasons):
    entries, cur = [], None
    try:
        text = open(path).read()
    except OSError as e:
        reasons.append(f"anchor unreadable: {e}")
        return entries
    for line in text.splitlines():
        m = re.match(r"^- (\w+): (.+)$", line)
        if m:
            cur = {}
            entries.append(cur)
            cur[m.group(1)] = m.group(2).strip()
            continue
        m = re.match(r"^  (\w+): (.+)$", line)
        if m and cur is not None:
            if m.group(1) in cur:
                reasons.append(f"anchor entry {len(entries)}: duplicate field {m.group(1)}")
            cur[m.group(1)] = m.group(2).strip()
    if not entries:
        reasons.append("anchor: no entries")
    return entries


def check_anchor(path, raw_lines, ts_list, history_path, expected_commit, reasons):
    """Returns last anchor_hash or None."""
    entries = parse_anchor(path, reasons)
    prev = "0" * 64
    for i, e in enumerate(entries, 1):
        unknown = set(e) - ANCHOR_FIELDS
        if unknown:
            reasons.append(f"anchor entry {i}: unknown field(s) {sorted(unknown)}")
            return None
        required = ANCHOR_REQUIRED_LAST if i == len(entries) \
            else ANCHOR_FIELDS - {"repo_commit", "history_file"}
        missing = required - set(e)
        if missing:
            reasons.append(f"anchor entry {i}: missing field(s) {sorted(missing)}")
            return None
        for f in ("anchor_hash", "history_file_sha256", "history_chain_head",
                  "prev_anchor_hash"):
            if not HEX64.match(e[f]):
                reasons.append(f"anchor entry {i}: {f} not sha256 hex")
                return None
        if not e["history_lines"].isdigit():
            reasons.append(f"anchor entry {i}: history_lines not a number")
            return None
        if e["prev_anchor_hash"] != prev:
            reasons.append(f"anchor entry {i}: prev_anchor_hash breaks the chain")
            return None
        parts = [e["anchored_at"], e["history_chain_head"],
                 e["history_file_sha256"], e["history_lines"]]
        if "repo_commit" in e:  # v2; v1 entries omit it (historical only)
            if not HEX40.match(e["repo_commit"]):
                reasons.append(f"anchor entry {i}: repo_commit not 40-hex")
                return None
            parts.append(e["repo_commit"])
        parts.append(e["prev_anchor_hash"])
        if sha256_hex("|".join(parts).encode()) != e["anchor_hash"]:
            reasons.append(f"anchor entry {i}: anchor_hash does not recompute")
            return None
        prev = e["anchor_hash"]
    if not entries or raw_lines is None:
        return prev if entries else None
    last = entries[-1]
    if expected_commit is not None and last["repo_commit"] != expected_commit:
        reasons.append(f"anchor: repo_commit {last['repo_commit'][:12]}… != "
                       f"expected pushed commit {expected_commit[:12]}… "
                       f"(stale-anchor replay refused)")
    n = int(last["history_lines"])
    if n > len(raw_lines):
        reasons.append(f"anchor: history_lines {n} > actual {len(raw_lines)}")
        return prev
    prefix_head = chain_head(raw_lines[:n])
    if prefix_head != last["history_chain_head"]:
        reasons.append("anchor: history prefix chain head mismatch "
                       f"(anchored {last['history_chain_head'][:12]}…, "
                       f"recomputed {prefix_head[:12]}…) — chain broken")
    prefix_bytes = b"\n".join(raw_lines[:n]) + b"\n"
    if sha256_hex(prefix_bytes) != last["history_file_sha256"]:
        reasons.append("anchor: history_file_sha256 does not match the "
                       "anchored history prefix bytes")
    if ts_list and last["history_last_entry_ts"] != ts_list[n - 1]:
        reasons.append(f"anchor: history_last_entry_ts "
                       f"{last['history_last_entry_ts']} != actual line {n} "
                       f"ts {ts_list[n - 1]}")
    return prev


def check_manifest(manifest_path, base_dir, reasons):
    """(ج) re-hash every listed file; paths confined to base; named refusal."""
    try:
        man = strict_loads(open(manifest_path, "rb").read())
    except (OSError, ValueError) as e:
        reasons.append(f"manifest unreadable/strict parse refused: {e}")
        return {}
    if not isinstance(man, dict):
        reasons.append("manifest: not an object")
        return {}
    files = man.get("files", man)
    if not isinstance(files, dict) or not files:
        reasons.append("manifest: no files listed")
        return {}
    base = os.path.realpath(base_dir)
    for rel, spec in sorted(files.items()):
        want = spec.get("sha256") if isinstance(spec, dict) else spec
        if not (isinstance(rel, str) and rel and not os.path.isabs(rel)):
            reasons.append(f"manifest path not relative: {rel!r}")
            continue
        p = os.path.realpath(os.path.join(base, rel))
        if p != base and not p.startswith(base + os.sep):
            reasons.append(f"manifest path escapes base: {rel}")
            continue
        if not (isinstance(want, str) and HEX64.match(want)):
            reasons.append(f"manifest hash not sha256 hex: {rel}")
            continue
        if not os.path.isfile(p):
            reasons.append(f"manifest file missing: {rel}")
            continue
        got = sha256_hex(open(p, "rb").read())
        if got != want:
            reasons.append(f"manifest hash mismatch: {rel} "
                           f"(sealed {want[:12]}…, actual {got[:12]}…)")
    return files


def check_inventory(repo, sealed_relpaths, allowlist, reasons):
    """(ب) independent inventory: tracked ⊆ sealed (condition 3: tracked-
    but-unsealed refused); sealed ⊆ tracked∪allowlist; untracked outside
    the explicit allowlist refused."""
    def git(*args):
        r = subprocess.run(["git", "-C", repo, *args],
                           capture_output=True, text=True)
        return r.stdout.splitlines() if r.returncode == 0 else None
    tracked = git("ls-files")
    if tracked is None:
        reasons.append("inventory: git ls-files failed")
        return
    tracked_set, sealed_set = set(tracked), set(sealed_relpaths)
    for rel in tracked:
        if not os.path.isfile(os.path.join(repo, rel)):
            reasons.append(f"inventory: tracked file missing on disk: {rel}")
        if rel not in sealed_set:
            reasons.append(f"inventory: tracked-but-unsealed file refused: {rel}")
    for rel in sealed_relpaths:
        if rel not in tracked_set and rel not in allowlist:
            reasons.append(f"inventory: sealed file neither tracked nor "
                           f"allowlisted: {rel}")
    untracked = git("ls-files", "--others", "--exclude-standard") or []
    for rel in untracked:
        if not any(rel == a or rel.startswith(a.rstrip("/") + "/")
                   for a in allowlist):
            reasons.append(f"inventory: untracked file outside allowlist: {rel}")


def verify(history, coverage, anchor=None, manifest=None, manifest_base=".",
           repo=None, sealed_prefix="", allowlist=(), expected_commit=None):
    """Full scope mandatory (condition 1): every missing leg is a named
    refusal, so pass can never mean internal consistency only."""
    reasons = []
    for name, val in (("anchor", anchor), ("manifest", manifest),
                      ("repo inventory", repo),
                      ("expected pushed commit", expected_commit)):
        if not val:
            reasons.append(f"scope incomplete: {name} missing "
                           f"(mandatory full scope, no downgrade)")
    if expected_commit and not HEX40.match(expected_commit):
        reasons.append("expected pushed commit not 40-hex")
    raw_lines, head, last_hash, ts_list = check_history(history, reasons)
    check_coverage(coverage, last_hash, reasons)
    anchor_head = None
    if anchor:
        anchor_head = check_anchor(anchor, raw_lines, ts_list, history,
                                   expected_commit, reasons)
    files = {}
    if manifest:
        files = check_manifest(manifest, manifest_base, reasons)
    if repo:
        sealed = [os.path.join(sealed_prefix, rel) if sealed_prefix else rel
                  for rel in files]
        check_inventory(repo, sealed, allowlist, reasons)
    info = {"history_lines": len(raw_lines) if raw_lines else 0,
            "chain_head": head, "anchor_head": anchor_head}
    return reasons, info


def selftest(fixtures):
    """O1 mutation corpus: true V2–V5 attacks from council 158/160, each
    must be refused by name; the intact full-scope control must pass."""
    hist = os.path.join(fixtures, "mini-history.jsonl")
    cov = os.path.join(fixtures, "mini-coverage.json")
    man = json.load(open(os.path.join(fixtures, "golden-manifest.json")))
    results = []
    with tempfile.TemporaryDirectory() as td:
        def write(name, data):
            p = os.path.join(td, name)
            with open(p, "wb" if isinstance(data, bytes) else "w") as f:
                f.write(data)
            return p
        lines = [ln for ln in open(hist, "rb").read().split(b"\n") if ln.strip()]
        head = man["mini"]["history_chain_head"]
        assert chain_head(lines) == head
        commit = "c" * 40
        # Full-scope control rig: tiny git repo sealing every tracked file.
        repo = os.path.join(td, "repo"); os.makedirs(repo)
        subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.email", "t@t"], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.name", "t"], check=True)
        sealed = write("repo/sealed.txt", b"sealed content\n")
        subprocess.run(["git", "-C", repo, "add", "sealed.txt"], check=True)
        subprocess.run(["git", "-C", repo, "commit", "-qm", "x"], check=True)
        good_hash = sha256_hex(b"sealed content\n")
        mp = write("manifest.json", json.dumps(
            {"files": {"sealed.txt": {"sha256": good_hash}}}))
        hist_bytes = b"\n".join(lines) + b"\n"
        prev = "0" * 64
        ah = sha256_hex("|".join(["2026-01-01T03:00:00Z", head,
                                  sha256_hex(hist_bytes), "3",
                                  commit, prev]).encode())
        anchor_text = (
            f"- anchor_hash: {ah}\n  anchored_at: 2026-01-01T03:00:00Z\n"
            f"  history_file: mini-history.jsonl\n  history_lines: 3\n"
            f"  history_last_entry_ts: 2026-01-01T02:00:00Z\n"
            f"  history_file_sha256: {sha256_hex(hist_bytes)}\n"
            f"  history_chain_head: {head}\n  repo_commit: {commit}\n"
            f"  prev_anchor_hash: {prev}\n")
        ap = write("anchor.md", anchor_text)
        full = dict(anchor=ap, manifest=mp, manifest_base=repo, repo=repo,
                    expected_commit=commit)
        r, info = verify(hist, cov, **full)
        results.append(("V1 full-scope control passes (anchor+manifest+"
                        "inventory+commit)", not r, r))
        # Condition 1: dropping any leg = named refusal, never pass.
        for leg in ("anchor", "manifest", "repo", "expected_commit"):
            kw = dict(full); kw[leg] = None
            r, _ = verify(hist, cov, **kw)
            results.append((f"C1 missing {leg} refused by name",
                            any("scope incomplete" in x for x in r), r))
        r, _ = verify(hist, cov, **{**full, "expected_commit": "d" * 40})
        results.append(("C1 stale-anchor repo_commit != pushed refused",
                        any("stale-anchor" in x for x in r), r))
        # V2: flipped sealed hash.
        flipped = ("0" if good_hash[0] != "0" else "1") + good_hash[1:]
        mp2 = write("manifest2.json", json.dumps(
            {"files": {"sealed.txt": {"sha256": flipped}}}))
        r, _ = verify(hist, cov, **{**full, "manifest": mp2})
        results.append(("V2 flipped sealed hash refused, file named",
                        any("sealed.txt" in x for x in r), r))
        # V3a: consistent deletion (middle line removed, rest untouched).
        broken = write("broken.jsonl", b"\n".join([lines[0], lines[2]]) + b"\n")
        r, _ = verify(broken, cov, **full)
        results.append(("V3 consistent deletion refused (anchor)",
                        any("anchor" in x for x in r), r))
        # V3b: recomputed-chain replay — fully self-consistent rewritten
        # history (tampered line, chain recomputed by attacker) still
        # refused because the anchor pins the original prefix.
        objs = [json.loads(ln) for ln in lines]
        objs[1]["passed"] = 0
        replay = write("replay.jsonl", "\n".join(
            json.dumps(o, sort_keys=True) for o in objs) + "\n")
        r, _ = verify(replay, cov, **full)
        results.append(("V3 recomputed-chain replay refused (anchor prefix)",
                        any("prefix" in x or "history_file_sha256" in x
                            for x in r), r))
        # V4a: incomplete coverage. V4b: lowered denominator, complete at 45.
        c = json.load(open(cov)); c["full"]["passed"] = 45
        r, _ = verify(hist, write("cov45.json", json.dumps(c)), **full)
        results.append(("V4 incomplete coverage 45/46 refused",
                        any("incomplete" in x for x in r), r))
        c = json.load(open(cov))
        c["full"]["passed"] = c["full"]["total"] = 45
        r, _ = verify(hist, write("covlow.json", json.dumps(c)), **full)
        results.append(("V4 lowered denominator 45/45 refused",
                        any("denominator" in x for x in r), r))
        # V5: unknown field / duplicate key / unknown version / bool-as-int.
        o = [json.loads(ln) for ln in lines]; o[0]["future_field"] = 1
        r, _ = verify(write("unknown.jsonl",
                            "\n".join(json.dumps(x) for x in o) + "\n"),
                      cov, **full)
        results.append(("V5 unknown history field refused explicitly",
                        any("unknown field" in x for x in r), r))
        dup = write("dup.jsonl", lines[0][:-1] + b', "passed": 999}\n'
                    + b"\n".join(lines[1:]) + b"\n")
        r, _ = verify(dup, cov, **full)
        results.append(("V5 duplicate JSON key refused",
                        any("duplicate" in x for x in r), r))
        c = json.load(open(cov)); c["matrix_version"] = 99
        r, _ = verify(hist, write("cov99.json", json.dumps(c)), **full)
        results.append(("V5 unknown matrix_version refused",
                        any("unknown matrix_version" in x for x in r), r))
        o = [json.loads(ln) for ln in lines]; o[0]["passed"] = True
        r, _ = verify(write("bool.jsonl",
                            "\n".join(json.dumps(x) for x in o) + "\n"),
                      cov, **full)
        results.append(("V5 bool-as-int refused",
                        any("passed/total invalid" in x for x in r), r))
        # Condition 2: missing anchor field = named refusal, not KeyError.
        ap2 = write("anchor2.md", anchor_text.replace(
            f"  repo_commit: {commit}\n", ""))
        r, _ = verify(hist, cov, **{**full, "anchor": ap2})
        results.append(("C2 missing anchor field named refusal",
                        any("missing field" in x for x in r), r))
        # Condition 2: manifest path escape.
        mp3 = write("manifest3.json", json.dumps(
            {"files": {"../escape.txt": {"sha256": good_hash}}}))
        r, _ = verify(hist, cov, **{**full, "manifest": mp3})
        results.append(("C2 manifest path escape refused",
                        any("escapes base" in x for x in r), r))
        # Condition 3: tracked-but-unsealed refused.
        write("repo/unsealed.txt", b"rides along\n")
        subprocess.run(["git", "-C", repo, "add", "unsealed.txt"], check=True)
        subprocess.run(["git", "-C", repo, "commit", "-qm", "y"], check=True)
        r, _ = verify(hist, cov, **full)
        results.append(("C3 tracked-but-unsealed refused, file named",
                        any("tracked-but-unsealed" in x and "unsealed.txt" in x
                            for x in r), r))
    all_ok = True
    for name, ok, r in results:
        all_ok &= ok
        print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" reasons={r}" if r else ""))
    print(f"VERDICT {'pass' if all_ok else 'fail'} selftest "
          f"mutation-corpus V1-V5+C1-C3 ({len(results)} cases)")
    return 0 if all_ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--history"); ap.add_argument("--coverage")
    ap.add_argument("--anchor"); ap.add_argument("--manifest")
    ap.add_argument("--manifest-base", default=".")
    ap.add_argument("--repo"); ap.add_argument("--sealed-prefix", default="")
    ap.add_argument("--allowlist", default="",
                    help="comma-separated untracked paths/prefixes allowed")
    ap.add_argument("--expected-commit",
                    help="pushed commit the anchor must be bound to")
    ap.add_argument("--receipt", help="append a JSON verdict receipt here (O2)")
    ap.add_argument("--selftest", metavar="FIXTURES_DIR")
    a = ap.parse_args()
    if a.selftest:
        return selftest(a.selftest)
    if not a.history or not a.coverage:
        ap.error("--history and --coverage are required (or --selftest)")
    reasons, info = verify(
        a.history, a.coverage, a.anchor, a.manifest, a.manifest_base,
        a.repo, a.sealed_prefix,
        tuple(x for x in a.allowlist.split(",") if x), a.expected_commit)
    verdict = "fail" if reasons else "pass"
    if a.receipt:
        def file_hash(p):
            try:
                return sha256_hex(open(p, "rb").read())
            except (OSError, TypeError):
                return None
        receipt = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "verdict": verdict, "reasons": reasons,
            "scope": {"history": a.history, "coverage": a.coverage,
                      "anchor": a.anchor, "manifest": a.manifest,
                      "repo": a.repo, "expected_commit": a.expected_commit},
            "input_sha256": {k: file_hash(v) for k, v in
                             (("history", a.history), ("coverage", a.coverage),
                              ("anchor", a.anchor), ("manifest", a.manifest))},
            "verifier_sha256": file_hash(os.path.abspath(__file__)),
            "history_lines": info["history_lines"],
            "chain_head": info["chain_head"],
            "anchor_head": info["anchor_head"],
            "residual_blindness": "same author/spec as the guardian",
        }
        with open(a.receipt, "a") as f:
            f.write(json.dumps(receipt, sort_keys=True) + "\n")
    if reasons:
        print("VERDICT fail " + "; ".join(reasons))
        return 1
    print(f"VERDICT pass history_lines={info['history_lines']} "
          f"chain_head={info['chain_head']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
