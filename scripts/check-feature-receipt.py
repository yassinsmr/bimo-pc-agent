#!/usr/bin/env python3
"""Cargo-metadata feature-resolution receipt per shipped bin (Council 253 S1).

For each production bin exactly as CI builds it, resolve the transitive
feature closure from `cargo metadata` (features graph incl. dep:/crate/feat
syntax and dependency-declared features) and emit a hash-bound receipt.
Fails closed if: cargo/metadata unavailable or unparsable, a bin or
requested feature is missing, required-features are not in the closure, or
`self-test` appears anywhere in a production bin's closure (own feature or
via a dependency feature). The self-test bin is the positive control: its
receipt must show self-test present, proving the resolver can see it.
Consumer: arrival audit + councils. Receipt is corroboration of the build
configuration, never proof of disabled execution by itself.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (package, bin, requested features, default_features, role)
SHIPPED = [
    ("bimo-hand", "bimo-hand-supervisor", ["supervisor-bin"], True, "production"),
    ("bimo-hand", "bimo-hand-brakes-drill", ["drill-helpers"], True, "production"),
    ("bimo-hand", "bimo-recycle-spike", ["drill-helpers"], True, "production"),
    ("bimo-hand", "bimo-organize-selftest", ["drill-helpers"], True, "production"),
    ("bimo-hand", "bimo-hand-self-test", ["self-test"], True, "positive-control"),
]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def resolve(pkg, requested, default_features, packages):
    """Transitive feature closure for one package build. Returns
    (own_features:set, dep_features:set['crate/feat']) or raises ValueError."""
    feats = pkg.get("features", {})
    own, dep_feats, queue = set(), set(), list(requested)
    if default_features and "default" in feats:
        queue.append("default")
    deps = {d["name"]: d for d in pkg.get("dependencies", [])}
    # dependency-declared features are always on for non-optional deps;
    # optional deps only when enabled via dep: or implicit feature.
    enabled_deps = {n for n, d in deps.items() if not d.get("optional")}
    while queue:
        f = queue.pop()
        if f in own:
            continue
        if f not in feats:
            # implicit feature for an optional dependency of the same name
            if f in deps and deps[f].get("optional"):
                own.add(f)
                enabled_deps.add(f)
                continue
            raise ValueError(f"unknown feature {f!r} on {pkg['name']}")
        own.add(f)
        for entry in feats[f]:
            if entry.startswith("dep:"):
                enabled_deps.add(entry[4:])
            elif "/" in entry:
                dep, _, df = entry.partition("/")
                dep_feats.add(f"{dep.rstrip('?')}/{df}")
                if not dep.endswith("?"):
                    enabled_deps.add(dep)
            else:
                queue.append(entry)
    for name in enabled_deps:
        d = deps.get(name)
        if d is None:
            raise ValueError(f"feature enables unknown dependency {name!r}")
        for df in d.get("features", []):
            dep_feats.add(f"{name}/{df}")
        if d.get("uses_default_features", True):
            dep_feats.add(f"{name}/default")
    return own, dep_feats


def receipts(metadata: dict) -> list[dict]:
    packages = {p["name"]: p for p in metadata.get("packages", [])}
    out = []
    for pkg_name, bin_name, requested, default_features, role in SHIPPED:
        pkg = packages.get(pkg_name)
        if pkg is None:
            raise ValueError(f"package {pkg_name} missing from metadata")
        target = next((t for t in pkg.get("targets", [])
                       if t["name"] == bin_name and "bin" in t.get("kind", [])), None)
        if target is None:
            raise ValueError(f"bin {bin_name} missing from {pkg_name} targets")
        own, dep_feats = resolve(pkg, requested, default_features, packages)
        required = set(target.get("required-features") or [])
        if not required <= own:
            raise ValueError(f"{bin_name}: required-features {sorted(required - own)} "
                             "not in resolved closure")
        expected_own = set(requested) | ({"default"} if default_features
                                          and "default" in pkg.get("features", {}) else set())
        if own != expected_own:
            raise ValueError(f"{bin_name}: resolved own features {sorted(own)} != "
                             f"expected {sorted(expected_own)} (silent capability "
                             "growth, council 254; reviewed receipt diff required)")
        self_test = ("self-test" in own
                     or any(df.endswith("/self-test") for df in dep_feats))
        if role == "production" and self_test:
            raise ValueError(f"{bin_name}: self-test in production feature closure "
                             f"own={sorted(own)} dep={sorted(dep_feats)}")
        if role == "positive-control" and not self_test:
            raise ValueError(f"{bin_name}: positive control does not resolve "
                             "self-test (resolver blind, fail closed)")
        out.append({
            "package": pkg_name, "bin": bin_name, "role": role,
            "requested_features": requested,
            "default_features": default_features,
            "required_features": sorted(required),
            "resolved_own_features": sorted(own),
            "resolved_dep_features": sorted(dep_feats),
            "self_test_in_closure": self_test,
            "manifest_path": pkg.get("manifest_path", ""),
        })
    return out


def selftest() -> bool:
    def meta(supervisor_feats):
        return {"packages": [{
            "name": "bimo-hand", "manifest_path": "crates/bimo-hand/Cargo.toml",
            "features": {"self-test": [], "supervisor-bin": supervisor_feats,
                         "drill-helpers": []},
            "dependencies": [{"name": "serde", "optional": False,
                              "uses_default_features": True, "features": ["derive"]}],
            "targets": [
                {"name": "bimo-hand-supervisor", "kind": ["bin"],
                 "required-features": ["supervisor-bin"]},
                {"name": "bimo-hand-brakes-drill", "kind": ["bin"],
                 "required-features": ["drill-helpers"]},
                {"name": "bimo-recycle-spike", "kind": ["bin"]},
                {"name": "bimo-organize-selftest", "kind": ["bin"]},
                {"name": "bimo-hand-self-test", "kind": ["bin"],
                 "required-features": ["self-test"]},
            ]}]}
    ok = True
    good = receipts(meta([]))
    ok = ok and all(not r["self_test_in_closure"] for r in good
                    if r["role"] == "production")
    ok = ok and good[-1]["self_test_in_closure"]
    for bad, why in [(meta(["self-test"]), "transitive self-test"),
                     ({"packages": []}, "missing package"),
                     (meta(["no-such-feature"]), "unknown feature")]:
        try:
            receipts(bad)
            print("selftest FAIL: accepted", why)
            ok = False
        except ValueError:
            pass
    print("feature receipt selftest:", "OK" if ok else "FAILED")
    return ok


def main() -> int:
    if "--selftest" in sys.argv:
        return 0 if selftest() else 1
    try:
        raw = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
            cwd=ROOT, capture_output=True, timeout=120, check=True).stdout
        metadata = json.loads(raw)
    except Exception as e:  # fail closed: no metadata, no receipt, no pass
        print(f"feature receipt: cargo metadata unavailable/unparsable: {e}")
        return 1
    try:
        recs = receipts(metadata)
    except ValueError as e:
        print("feature receipt FAIL:", e)
        return 1
    lock = ROOT / "Cargo.lock"
    receipt = {
        "kind": "cargo-feature-resolution-receipt",
        "metadata_sha256": sha(raw),
        "cargo_lock_sha256": sha(lock.read_bytes()) if lock.is_file() else None,
        "bins": recs,
    }
    print(json.dumps(receipt, indent=1, ensure_ascii=False))
    print(f"feature receipt: {len(recs)} bins, production self-test absent, "
          "positive control present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
