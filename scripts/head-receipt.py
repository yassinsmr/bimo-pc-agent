#!/usr/bin/env python3
"""One-command exact-head receipt (council 323 survivor).

Consumer: every project cycle's dev log. Prints ONE line:
head=<sha7> ci=<verdict> workflows=<name:conclusion,...>
manifest_floor=<n> — reusing the exact-head classifier, never a
second implementation. Unknown/pending/red are printed as such;
this script never renders an unverified head as green.
Exit mirrors classifier: 0 green, 1 red, 2 pending, 3 unknown.

Cached receipt (council 303 survivor I1): with --cache-file, a
GREEN verdict for an exact head is stored keyed by
repo+full SHA+expected-workflow set with its timestamp; a later
call for the same key inside --cache-max-age-secs (default 86400)
prints the stored receipt (cached=1) WITHOUT re-querying GitHub.
Only green is cached: red/pending/unknown are always re-queried
(a rerun can supersede them), a corrupt/mismatched/expired cache
is ignored and re-queried, and --refresh forces a re-query. The
cache is advisory cycle bookkeeping, never branch protection; the
timestamp is printed so staleness is visible, never hidden.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load_classifier():
    spec = importlib.util.spec_from_file_location(
        "ci_head_classifier", os.path.join(HERE, "ci-head-classifier.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def manifest_floor(root=ROOT):
    try:
        with open(os.path.join(root, "integration",
                               "executed-manifest.json"),
                  encoding="utf-8") as f:
            return json.load(f).get("floor")
    except (OSError, ValueError):
        return None


def receipt_line(sha, verdict, lines, floor):
    workflows = ",".join(
        line.replace(": ", "=").replace("/", ":")
        for line in lines if ": " in line and "/" in line)
    return (f"head={sha[:7]} ci={verdict} "
            f"workflows={workflows or 'none'} manifest_floor={floor}")


CACHE_SCHEMA = "head-receipt-cache:v1"
DEFAULT_CACHE_MAX_AGE_SECS = 86400


def _cache_key(repo, sha, expect):
    return {"repo": repo, "sha": sha, "expect": sorted(expect)}


def read_cache(path, repo, sha, expect, now, max_age):
    """Stored green receipt for this exact key, or None.

    Any doubt (missing/corrupt/mismatched/non-green/expired/future
    timestamp) returns None: the caller re-queries, never trusts.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != CACHE_SCHEMA:
        return None
    if set(data) != {"schema", "key", "verdict", "lines", "timestamp"}:
        return None  # strict schema: unknown fields = untrusted
    if data.get("key") != _cache_key(repo, sha, expect):
        return None
    if data.get("verdict") != "green":
        return None
    ts = data.get("timestamp")
    if not isinstance(ts, (int, float)) or ts > now or now - ts > max_age:
        return None
    lines = data.get("lines")
    if not isinstance(lines, list) or not all(
            isinstance(x, str) for x in lines):
        return None
    return data


def write_cache(path, repo, sha, expect, verdict, lines, now):
    """Atomically store a green receipt; other verdicts never cached."""
    if verdict != "green":
        return False
    data = {"schema": CACHE_SCHEMA, "key": _cache_key(repo, sha, expect),
            "verdict": verdict, "lines": lines, "timestamp": now}
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".head-receipt-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    return True


def classify_head(clf, repo, sha, expect=(), cache_file=None,
                  max_age=DEFAULT_CACHE_MAX_AGE_SECS, refresh=False,
                  now=None):
    """(verdict, lines, cached, timestamp, error).

    Cache hit = zero network fetches. Miss/refresh/corrupt = one
    classifier fetch, and a green result is stored for next time.
    """
    now = time.time() if now is None else now
    if cache_file and not refresh:
        hit = read_cache(cache_file, repo, sha, expect, now, max_age)
        if hit is not None:
            return hit["verdict"], hit["lines"], True, hit["timestamp"], None
    runs, err = clf.fetch_runs(repo, sha)
    if runs is None:
        return "unknown", [], False, now, err
    verdict, lines = clf.classify(runs, expect)
    if cache_file:
        write_cache(cache_file, repo, sha, expect, verdict, lines, now)
    return verdict, lines, False, now, None


def selftest():
    line = receipt_line("abcdef1234567", "green",
                        ["Integration Register: completed/success"], 49)
    assert line == ("head=abcdef1 ci=green "
                    "workflows=Integration Register=completed:success "
                    "manifest_floor=49"), line
    assert "ci=unknown" in receipt_line("abcdef1", "unknown", [], None)
    assert isinstance(manifest_floor(), int)
    # Council 303 I1: cached green receipt, zero re-query on hit.
    clf = load_classifier()
    calls = {"n": 0}
    green_runs = [{"name": "A", "status": "completed",
                   "conclusion": "success", "id": 1}]
    red_runs = [{"name": "A", "status": "completed",
                 "conclusion": "failure", "id": 1}]

    class FakeClf:
        runs = green_runs

        @staticmethod
        def fetch_runs(repo, sha):
            calls["n"] += 1
            return FakeClf.runs, None

        classify = staticmethod(clf.classify)

    with tempfile.TemporaryDirectory() as td:
        cache = os.path.join(td, "receipt.json")
        v, lines, cached, ts, err = classify_head(
            FakeClf, "o/r", "a" * 40, ["A"], cache, now=1000.0)
        assert (v, cached, calls["n"]) == ("green", False, 1)
        v, lines2, cached, ts, err = classify_head(
            FakeClf, "o/r", "a" * 40, ["A"], cache, now=2000.0)
        assert (v, cached, calls["n"]) == ("green", True, 1), \
            "cache hit must not re-query"
        assert lines2 == lines and ts == 1000.0
        # Different head / different expect set / expired / refresh
        # all re-query; red is never cached.
        classify_head(FakeClf, "o/r", "b" * 40, ["A"], cache, now=2000.0)
        assert calls["n"] == 2
        classify_head(FakeClf, "o/r", "a" * 40, ["A", "B"], cache,
                      now=2000.0)
        assert calls["n"] == 3
        classify_head(FakeClf, "o/r", "a" * 40, ["A"], cache,
                      max_age=10, now=5000.0)
        assert calls["n"] == 4
        classify_head(FakeClf, "o/r", "a" * 40, ["A"], cache,
                      refresh=True, now=5001.0)
        assert calls["n"] == 5
        with open(cache, "w", encoding="utf-8") as f:
            f.write("{corrupt")
        v, _, cached, _, _ = classify_head(
            FakeClf, "o/r", "a" * 40, ["A"], cache, now=5002.0)
        assert (v, cached, calls["n"]) == ("green", False, 6)
        import json as _json
        with open(cache, "w", encoding="utf-8") as f:
            _json.dump({"schema": CACHE_SCHEMA,
                        "key": _cache_key("o/r", "a" * 40, ["A"]),
                        "verdict": "green", "lines": [],
                        "timestamp": 5002.0, "extra": 1}, f)
        v, _, cached, _, _ = classify_head(
            FakeClf, "o/r", "a" * 40, ["A"], cache, now=5002.0)
        assert (cached, calls["n"]) == (False, 7), \
            "unknown cache field must force re-query"
        FakeClf.runs = red_runs
        v, _, cached, _, _ = classify_head(
            FakeClf, "o/r", "c" * 40, ["A"], cache, now=5003.0)
        assert (v, cached) == ("red", False)
        v, _, cached, _, _ = classify_head(
            FakeClf, "o/r", "c" * 40, ["A"], cache, now=5004.0)
        assert (v, cached, calls["n"]) == ("red", False, 9), \
            "red must be re-queried, never served from cache"
    print("head_receipt_selftest: True")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    if "--head" not in argv:
        print("head=unknown ci=unknown workflows=none manifest_floor="
              f"{manifest_floor()}")
        return 3
    sha = argv[argv.index("--head") + 1]
    repo = argv[argv.index("--repo") + 1] if "--repo" in argv \
        else "yassinsmr/bimo-pc-agent"
    expect = []
    if "--expect" in argv:
        expect = [n for n in argv[argv.index("--expect") + 1].split(",")
                  if n]
    cache_file = (argv[argv.index("--cache-file") + 1]
                  if "--cache-file" in argv else None)
    max_age = (int(argv[argv.index("--cache-max-age-secs") + 1])
               if "--cache-max-age-secs" in argv
               else DEFAULT_CACHE_MAX_AGE_SECS)
    clf = load_classifier()
    verdict, lines, cached, ts, err = classify_head(
        clf, repo, sha, expect, cache_file, max_age,
        refresh="--refresh" in argv)
    if err is not None:
        print(receipt_line(sha, "unknown", [], manifest_floor())
              + f" error={err}")
        return 3
    age = max(0, int(time.time() - ts))
    print(receipt_line(sha, verdict, lines, manifest_floor())
          + f" cached={1 if cached else 0} receipt_ts={int(ts)}"
          + f" cache_age_secs={age if cached else 0}"
          + (" advisory=not_for_stacking_use_--refresh" if cached
             else ""))
    return {"green": 0, "red": 1, "pending": 2, "unknown": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
