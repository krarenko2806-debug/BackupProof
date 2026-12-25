"""Offline, read-only backup integrity and ZIP restore verification."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
import tempfile
import unicodedata
import zipfile
import zlib

VERSION = "0.1.0"
FORMAT = "backupproof/v1"
CHUNK = 1024 * 1024
DEFAULT_BYTES = 2 * 1024**3
DEFAULT_ENTRIES = 100_000
MANIFEST_LIMIT = 64 * 1024**2
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class InputError(Exception):
    pass


def path_name(name: str) -> str:
    """Accept only unambiguous, portable relative POSIX paths."""
    if not isinstance(name, str) or not name or "\\" in name:
        raise InputError(f"Invalid relative path: {name!r}")
    parts = name.split("/")
    for p in parts:
        if (not p or p in (".", "..") or p.endswith((" ", ".")) or
                any(ord(c) < 32 or c in '<>:"|?*' for c in p) or
                PureWindowsPath(p).is_reserved()):
            raise InputError(f"Non-portable or unsafe path: {name!r}")
    return name


def canonical(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


class Inventory:
    def __init__(self, max_entries: int, max_bytes: int):
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.files: dict[str, dict] = {}
        self.dirs: set[str] = set()
        self.seen: dict[str, str] = {}
        self.total = 0

    def _register(self, name: str) -> None:
        key = canonical(name)
        if key in self.seen and self.seen[key] != name:
            raise InputError(f"Ambiguous paths: {self.seen[key]!r}, {name!r}")
        self.seen[key] = name
        if len(self.seen) > self.max_entries:
            raise InputError("Entry limit exceeded")

    def directory(self, name: str) -> None:
        path_name(name)
        accum = []
        for part in name.split("/"):
            accum.append(part)
            p = "/".join(accum)
            if p in self.files:
                raise InputError(f"File/directory conflict: {p!r}")
            self._register(p)
            self.dirs.add(p)

    def file(self, name: str, size: int, digest=None) -> None:
        path_name(name)
        parent, _, _ = name.rpartition("/")
        if parent:
            self.directory(parent)
        if name in self.files or name in self.dirs:
            raise InputError(f"Duplicate or conflicting file: {name!r}")
        if type(size) is not int or size < 0:
            raise InputError(f"Invalid file size: {name!r}")
        self._register(name)
        self.total += size
        if self.total > self.max_bytes:
            raise InputError("Uncompressed byte limit exceeded")
        self.files[name] = {"path": name, "size": size, "sha256": digest}

    def manifest(self) -> dict:
        return {"format": FORMAT, "algorithm": "sha256",
                "directories": sorted(self.dirs),
                "files": [self.files[p] for p in sorted(self.files)]}


def hash_stream(handle, expected: int, output=None) -> str:
    digest = hashlib.sha256()
    length = 0
    while True:
        data = handle.read(CHUNK)
        if not data:
            break
        length += len(data)
        if length > expected:
            raise InputError("File grew or has inconsistent size")
        digest.update(data)
        if output is not None:
            output.write(data)
    if length != expected:
        raise InputError("File size changed or archive is truncated")
    return digest.hexdigest()


def forbidden_stat(info):
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info, "st_file_attributes", 0) &
                 getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)))


def scan_directory(root: Path, limits: tuple[int, int]) -> Inventory:
    info = root.lstat()
    if forbidden_stat(info) or not stat.S_ISDIR(info.st_mode):
        raise InputError("Source must be a regular directory")
    inv = Inventory(*limits)
    stack = [(root, "")]
    while stack:
        folder, prefix = stack.pop()
        with os.scandir(folder) as entries:
            for e in entries:
                name = prefix + e.name
                path_name(name)
                before = e.stat(follow_symlinks=False)
                if forbidden_stat(before):
                    raise InputError(f"Links and reparse points are unsupported: {name!r}")
                if stat.S_ISDIR(before.st_mode):
                    inv.directory(name)
                    stack.append((Path(e.path), name + "/"))
                elif stat.S_ISREG(before.st_mode):
                    inv.file(name, before.st_size)
                    # Refuse a final-component symlink where the OS supports it.
                    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(e.path, flags)
                    with os.fdopen(fd, "rb") as f:
                        opened = os.fstat(f.fileno())
                        if (not stat.S_ISREG(opened.st_mode) or
                            (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) !=
                            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)):
                            raise InputError(f"File changed while opening: {name!r}")
                        digest = hash_stream(f, before.st_size)
                        after = os.fstat(f.fileno())
                        if (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
                            raise InputError(f"File changed while reading: {name!r}")
                    inv.files[name]["sha256"] = digest
                else:
                    raise InputError(f"Special file is unsupported: {name!r}")
    return inv


def zip_inventory(zf: zipfile.ZipFile, limits: tuple[int, int]):
    inv = Inventory(*limits)
    explicit = set()
    regular = {}
    for item in zf.infolist():
        if item.orig_filename != item.filename:
            raise InputError("ZIP filename contains a NUL or was normalized")
        is_dir = item.is_dir()
        name = item.filename[:-1] if is_dir else item.filename
        path_name(name)
        if name in explicit:
            raise InputError(f"Duplicate ZIP entry: {name!r}")
        explicit.add(name)
        if len(explicit) > limits[0]:
            raise InputError("ZIP entry limit exceeded")
        mode = (item.external_attr >> 16) & 0xFFFF
        kind = stat.S_IFMT(mode)
        if item.create_system == 3 and kind not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG):
            raise InputError(f"Unsupported ZIP member type: {name!r}")
        if item.flag_bits & 1:
            raise InputError("Encrypted ZIP archives are unsupported")
        if is_dir:
            if item.file_size != 0:
                raise InputError(f"Nonempty directory entry: {name!r}")
            inv.directory(name)
        else:
            inv.file(name, item.file_size)
            regular[name] = item
    return inv, regular


def scan_zip(source: Path, limits: tuple[int, int], restore: Path | None = None) -> Inventory:
    with zipfile.ZipFile(source, "r") as zf:
        inv, regular = zip_inventory(zf, limits)
        if restore is not None:
            for name in sorted(inv.dirs):
                (restore / name).mkdir(parents=True, exist_ok=True)
        for name, item in sorted(regular.items()):
            with zf.open(item, "r") as handle:
                if restore is None:
                    digest = hash_stream(handle, item.file_size)
                else:
                    # All paths were validated before writing; root is private and empty.
                    with (restore / name).open("xb") as output:
                        digest = hash_stream(handle, item.file_size, output)
            inv.files[name]["sha256"] = digest
    return inv


def scan(source: Path, limits: tuple[int, int]) -> Inventory:
    info = source.lstat()
    if forbidden_stat(info):
        raise InputError("Source links/reparse points are unsupported")
    if stat.S_ISDIR(info.st_mode):
        return scan_directory(source, limits)
    if stat.S_ISREG(info.st_mode):
        return scan_zip(source, limits)
    raise InputError("Source must be a directory or ZIP archive")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def load_manifest(path: Path, limits: tuple[int, int]) -> Inventory:
    with path.open("rb") as f:
        raw = f.read(MANIFEST_LIMIT + 1)
    if len(raw) > MANIFEST_LIMIT:
        raise InputError("Manifest exceeds size limit")
    m = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(m, dict) or set(m) != {"format", "algorithm", "directories", "files"}
            or m["format"] != FORMAT or m["algorithm"] != "sha256"
            or not isinstance(m["directories"], list) or not isinstance(m["files"], list)):
        raise InputError("Invalid or unsupported manifest schema")
    inv = Inventory(*limits)
    dirs = set()
    for name in m["directories"]:
        path_name(name)
        if name in dirs:
            raise InputError(f"Duplicate manifest directory: {name!r}")
        dirs.add(name)
        inv.directory(name)
    for entry in m["files"]:
        if (not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}
                or not isinstance(entry["sha256"], str) or not HEX64.fullmatch(entry["sha256"])):
            raise InputError("Invalid manifest file record")
        inv.file(entry["path"], entry["size"], entry["sha256"])
    if inv.dirs != dirs:
        raise InputError("Manifest omits parent directories")
    return inv


def compare(expected: Inventory, actual: Inventory) -> dict:
    missing = sorted(expected.files.keys() - actual.files.keys())
    extra = sorted(actual.files.keys() - expected.files.keys())
    changed = sorted(p for p in expected.files.keys() & actual.files.keys()
                     if expected.files[p] != actual.files[p])
    missing_dirs = sorted(expected.dirs - actual.dirs)
    extra_dirs = sorted(actual.dirs - expected.dirs)
    success = not any((missing, extra, changed, missing_dirs, extra_dirs))
    return {"status": "PASS" if success else "FAIL",
            "expected_files": len(expected.files), "actual_files": len(actual.files),
            "expected_bytes": expected.total, "actual_bytes": actual.total,
            "missing_files": missing, "extra_files": extra, "changed_files": changed,
            "missing_directories": missing_dirs, "extra_directories": extra_dirs}


def create_manifest(source, target, limits):
    # Avoid adding the manifest to the source as a side effect.
    if source.is_dir() and target.resolve().is_relative_to(source.resolve()):
        raise InputError("Store the manifest outside its source directory")
    if target.exists() or target.is_symlink():
        raise InputError("Manifest output already exists; choose a new filename")
    inv = scan(source, limits)
    encoded = (json.dumps(inv.manifest(), ensure_ascii=True, indent=2) + "\n").encode()
    if len(encoded) > MANIFEST_LIMIT:
        raise InputError("Generated manifest exceeds size limit")
    with target.open("xb") as f:
        f.write(encoded)
    return {"status": "PASS", "files": len(inv.files), "directories": len(inv.dirs),
            "bytes": inv.total, "manifest": str(target)}


def positive(value):
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("manifest", "verify", "restore-check"):
        p = sub.add_parser(command)
        p.add_argument("source", type=Path)
        p.add_argument("--max-entries", type=positive, default=DEFAULT_ENTRIES)
        p.add_argument("--max-bytes", type=positive, default=DEFAULT_BYTES)
        p.add_argument("--out" if command == "manifest" else "--manifest", required=True, type=Path)
    args = parser.parse_args(argv)
    limits = (args.max_entries, args.max_bytes)
    try:
        if args.command == "manifest":
            result = create_manifest(args.source, args.out, limits)
        else:
            expected = load_manifest(args.manifest, limits)
            if args.command == "verify":
                result = compare(expected, scan(args.source, limits))
            else:
                if not stat.S_ISREG(args.source.lstat().st_mode) or forbidden_stat(args.source.lstat()):
                    raise InputError("restore-check requires a regular ZIP file")
                with tempfile.TemporaryDirectory(prefix="backupproof-") as tmp:
                    root = Path(tmp)
                    archived = scan_zip(args.source, limits, root)
                    result = compare(expected, scan_directory(root, limits))
                    result["archive_content"] = compare(expected, archived)["status"]
                    if result["archive_content"] != "PASS":
                        result["status"] = "FAIL"
                    result["temporary_restore"] = "verified" if result["status"] == "PASS" else "mismatch"
                # The result is only emitted after cleanup succeeds.
                result["temporary_restore_removed"] = True
        result["command"] = args.command
        result["version"] = VERSION
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 0 if result["status"] == "PASS" else 1
    except (InputError, OSError, ValueError, TypeError, RuntimeError, zipfile.BadZipFile,
            NotImplementedError, OverflowError, RecursionError, EOFError, zlib.error) as exc:
        print(json.dumps({"status": "ERROR", "command": args.command,
                          "version": VERSION, "error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
