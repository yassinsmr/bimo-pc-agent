"""Portable bundle builder + verifier (Sunday sheet item 6).

Predecessor pattern: per-file sha256 manifest (Python wheel RECORD,
Debian package checksums), one bundle hash over head + file hashes
as the reference that travels through an independent channel, the
manifest itself excluded from its own hashes. Strict verify: any
hash mismatch, extra file, or missing file refuses named -- a
folder that merely looks right proves nothing.

Shape chosen for the proof: one portable folder of visible .py
files (guardian + runner + tests), no single-file packer (unpacks
to temp, trips antivirus), no installer, no download. Build is
zero-effect on refusal: everything is preflighted before the
destination is created, manifest written last atomically.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile

MANIFEST_NAME = "manifest.json"
FORMAT = "bimo-portable-bundle/1"
_HEAD_RE = re.compile(r"[0-9a-f]{40}")
_HASH_RE = re.compile(r"[0-9a-f]{64}")
# Visible plain filenames only: no drive/colon/ADS, no newline or
# space (bundle-hash line forgery), no hidden leading dot, no
# trailing dot/space Windows would strip.
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*\.py")
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{p}{n}" for p in ("COM", "LPT") for n in range(1, 10)}
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 10000

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3


class BundleRefused(Exception):
    """Named refusal; str starts with the refusal name."""


def _sha256_file(path):
    # Hash-time check, not just list-time: a file swapped for a
    # symlink/directory between listing and hashing refuses named.
    if os.path.islink(path):
        raise BundleRefused(f"SYMLINK: {os.path.basename(path)}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        # Windows refuses os.open on a directory with
        # PermissionError instead of returning an fd fstat can
        # reject; a vanished/unreadable file is likewise a named
        # refusal, never a raw crash.
        if not os.path.isfile(path):
            raise BundleRefused(
                f"NOT_REGULAR: {os.path.basename(path)}")
        raise BundleRefused(
            f"UNREADABLE: {os.path.basename(path)}: {exc}")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BundleRefused(
                f"NOT_REGULAR: {os.path.basename(path)}")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        raise BundleRefused(
            f"UNREADABLE: {os.path.basename(path)}: {exc}")
    finally:
        os.close(fd)


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError as exc:
        raise BundleRefused(f"UNREADABLE: {path}: {exc}")


def _check_name(name):
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name) \
            or name.split(".")[0].upper() in _RESERVED:
        raise BundleRefused(f"PATH_ESCAPE: {name!r}")


def _check_case_collisions(names):
    seen = {}
    for name in names:
        folded = name.casefold()
        if folded in seen:
            raise BundleRefused(
                f"CASE_COLLISION: {seen[folded]} vs {name} "
                "(same file on Windows)")
        seen[folded] = name


def bundle_hash(head, files):
    """Reference hash over head + sorted name:hash lines."""
    lines = [FORMAT, head]
    lines += [f"{name}:{files[name]}" for name in sorted(files)]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def _check_head(head):
    if not isinstance(head, str) or not _HEAD_RE.fullmatch(head):
        raise BundleRefused(
            "BAD_HEAD: head fingerprint must be 40 lowercase hex")


def _guardian_files(src):
    names = []
    for name in sorted(_listdir(src)):
        if not name.lower().endswith(".py"):
            continue
        path = os.path.join(src, name)
        _check_name(name)
        if os.path.islink(path):
            raise BundleRefused(f"SYMLINK: {name} in source")
        if not os.path.isfile(path):
            raise BundleRefused(f"NOT_REGULAR: {name} in source")
        names.append(name)
    _check_case_collisions(names)
    if not names:
        raise BundleRefused("EMPTY_SOURCE: no .py files in source")
    return names


def build_bundle(src, dest, head):
    _check_head(head)
    src_real = os.path.realpath(src)
    dest_real = os.path.realpath(dest)
    if not os.path.isdir(src_real):
        raise BundleRefused("SOURCE_MISSING: source is not a folder")
    if dest_real == src_real or dest_real.startswith(
            src_real + os.sep):
        raise BundleRefused("DEST_INSIDE_SOURCE: dest inside source")
    if os.path.islink(dest):
        raise BundleRefused("SYMLINK: destination is a link")
    if os.path.isdir(dest) and _listdir(dest):
        raise BundleRefused("DEST_NOT_EMPTY: destination not empty")
    names = _guardian_files(src_real)
    files = {name: _sha256_file(os.path.join(src_real, name))
             for name in names}
    manifest = {"format": FORMAT, "head": head, "files": files,
                "bundle_hash": bundle_hash(head, files)}
    # Preflight done; only now create and fill the destination.
    parent = os.path.dirname(dest_real) or "."
    try:
        staging = tempfile.mkdtemp(prefix=".bundle-staging-",
                                   dir=parent)
    except OSError as exc:
        raise BundleRefused(f"BUILD_FAILED: {exc}")
    try:
        for name in names:
            shutil.copyfile(os.path.join(src_real, name),
                            os.path.join(staging, name))
            if _sha256_file(os.path.join(staging, name)) != files[name]:
                raise BundleRefused(
                    f"HASH_MISMATCH: {name} changed while copying")
        tmp_manifest = os.path.join(staging, MANIFEST_NAME + ".tmp")
        with open(tmp_manifest, "w", newline="") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_manifest, os.path.join(staging, MANIFEST_NAME))
        if os.path.isdir(dest_real):
            os.rmdir(dest_real)
        os.rename(staging, dest_real)
    except BundleRefused:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except OSError as exc:
        shutil.rmtree(staging, ignore_errors=True)
        raise BundleRefused(f"BUILD_FAILED: {exc}")
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return {"head": head, "files": len(files),
            "bundle_hash": manifest["bundle_hash"], "dest": dest_real}


def _no_dup_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _load_manifest(folder):
    path = os.path.join(folder, MANIFEST_NAME)
    if os.path.islink(path):
        raise BundleRefused("SYMLINK: manifest is a link")
    if not os.path.isfile(path):
        raise BundleRefused("MANIFEST_MISSING: no manifest.json")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise BundleRefused(f"MANIFEST_MALFORMED: {exc}")
    if size > MAX_MANIFEST_BYTES:
        raise BundleRefused("MANIFEST_TOO_LARGE: manifest over 1MiB")
    try:
        with open(path) as fh:
            manifest = json.load(
                fh, object_pairs_hook=_no_dup_keys,
                parse_constant=lambda c: (_ for _ in ()).throw(
                    ValueError(f"non-finite constant {c}")))
    except (ValueError, OSError) as exc:
        raise BundleRefused(f"MANIFEST_MALFORMED: {exc}")
    if not isinstance(manifest, dict) \
            or set(manifest) != {"format", "head", "files",
                                 "bundle_hash"} \
            or manifest.get("format") != FORMAT \
            or not isinstance(manifest.get("files"), dict) \
            or not manifest["files"] \
            or len(manifest["files"]) > MAX_FILES:
        raise BundleRefused("MANIFEST_MALFORMED: bad shape")
    _check_case_collisions(manifest["files"])
    _check_head(manifest.get("head"))
    for name, digest in manifest["files"].items():
        _check_name(name)
        if not isinstance(digest, str) \
                or not _HASH_RE.fullmatch(digest):
            raise BundleRefused(
                f"MANIFEST_MALFORMED: bad hash for {name}")
    if manifest.get("bundle_hash") != bundle_hash(
            manifest["head"], manifest["files"]):
        raise BundleRefused(
            "BUNDLE_HASH_MISMATCH: manifest body edited after build")
    return manifest


def verify_bundle(folder, expected_bundle_hash=None, expected_head=None):
    if os.path.islink(folder):
        raise BundleRefused("SYMLINK: bundle folder is a link")
    if not os.path.isdir(folder):
        raise BundleRefused("FOLDER_MISSING: not a folder")
    manifest = _load_manifest(folder)
    if expected_head is not None and manifest["head"] != expected_head:
        raise BundleRefused(
            f"HEAD_MISMATCH: bundle head {manifest['head']}")
    if expected_bundle_hash is not None \
            and manifest["bundle_hash"] != expected_bundle_hash:
        raise BundleRefused(
            "BUNDLE_HASH_MISMATCH: differs from reference hash")
    present = set()
    for name in sorted(_listdir(folder)):
        if name == MANIFEST_NAME:
            continue
        path = os.path.join(folder, name)
        if os.path.islink(path):
            raise BundleRefused(f"SYMLINK: {name} in bundle")
        present.add(name)
    for name in sorted(present - set(manifest["files"])):
        raise BundleRefused(f"EXTRA_FILE: {name} not in manifest")
    for name in sorted(set(manifest["files"]) - present):
        raise BundleRefused(f"MISSING_FILE: {name} in manifest only")
    for name, digest in sorted(manifest["files"].items()):
        if _sha256_file(os.path.join(folder, name)) != digest:
            raise BundleRefused(f"HASH_MISMATCH: {name}")
    return {"head": manifest["head"], "files": len(manifest["files"]),
            "bundle_hash": manifest["bundle_hash"]}


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", allow_abbrev=False)
    build.add_argument("--src", required=True)
    build.add_argument("--dest", required=True)
    build.add_argument("--head", required=True)
    verify = sub.add_parser("verify", allow_abbrev=False)
    verify.add_argument("--folder", required=True)
    verify.add_argument("--expected-bundle-hash")
    verify.add_argument("--expected-head")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            result = build_bundle(args.src, args.dest, args.head)
        else:
            result = verify_bundle(
                args.folder,
                expected_bundle_hash=args.expected_bundle_hash,
                expected_head=args.expected_head)
    except BundleRefused as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_REFUSED
    print(json.dumps(result, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
