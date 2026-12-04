# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage a pinned bundled MASQUE helper from an existing archive, offline.

This does not provision an identity, start a network connection, or distribute
the helper. Distribution also requires its exact corresponding source.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "licenses" / "aether-engine.lock.json"
MAX_EXPANDED = 64 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_binary(data, spec, target):
    fmt = spec["format"]
    if fmt == "pe":
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("Invalid PE image")
        off = struct.unpack_from("<I", data, 60)[0]
        if off + 24 > len(data) or data[off:off+4] != b"PE\0\0":
            raise ValueError("Invalid PE header")
        machine = struct.unpack_from("<H", data, off+4)[0]
    elif fmt == "elf":
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[5] != 1:
            raise ValueError("Invalid little-endian ELF image")
        machine = struct.unpack_from("<H", data, 18)[0]
        if struct.unpack_from("<H", data, 16)[0] not in (2, 3):
            raise ValueError("ELF is not executable or PIE")
        if target.startswith("android-"):
            if data[4] == 2:
                off = struct.unpack_from("<Q", data, 32)[0]
                size, count = struct.unpack_from("<HH", data, 54)
                form = "<IIQQQQQQ"
                indices = (2, 3, 7)
            elif data[4] == 1:
                off = struct.unpack_from("<I", data, 28)[0]
                size, count = struct.unpack_from("<HH", data, 42)
                form = "<IIIIIIII"
                indices = (1, 2, 7)
            else:
                raise ValueError("Unknown ELF class")
            if size < struct.calcsize(form) or off + size * count > len(data):
                raise ValueError("Invalid ELF program header table")
            loads = []
            for i in range(count):
                row = struct.unpack_from(form, data, off + i * size)
                if row[0] == 1:
                    fileoff, addr, align = (row[j] for j in indices)
                    loads.append(align)
                    if align < 16384 or (fileoff - addr) % align:
                        raise ValueError("Android helper lacks 16 KiB alignment")
            if not loads:
                raise ValueError("ELF has no loadable segments")
    elif fmt == "macho":
        if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
            raise ValueError("Expected thin 64-bit Mach-O")
        machine = struct.unpack_from("<I", data, 4)[0]
        if struct.unpack_from("<I", data, 12)[0] != 2:
            raise ValueError("Mach-O is not executable")
    else:
        raise ValueError("Unknown executable format")
    if machine != spec["machine"]:
        raise ValueError("Helper architecture mismatch")


def archive_files(archive, spec):
    files = {}
    seen = set()
    total = 0

    def add(name, size, read):
        nonlocal total
        if "\\" in name or ":" in name or "\x00" in name:
            raise ValueError("Unsafe archive path")
        name = name.removeprefix("./")
        parts = PurePosixPath(name).parts
        if not parts or name.startswith("/") or ".." in parts:
            raise ValueError("Unsafe archive path")
        key = "/".join(parts)
        if key.casefold() in seen:
            raise ValueError("Duplicate archive entry")
        seen.add(key.casefold())
        if key != spec["entry"] and not (
            len(parts) == 2 and parts[0] == "LICENSES"
            and re.fullmatch(r"[A-Za-z0-9._-]+\.txt", parts[1], re.IGNORECASE)
            and parts[1].split(".")[0].upper() not in {
                "CON", "PRN", "AUX", "NUL", *("COM" + str(i) for i in range(1, 10)),
                *("LPT" + str(i) for i in range(1, 10))
            }
        ):
            raise ValueError("Unexpected archive member: " + key)
        total += size
        if size < 0 or total > MAX_EXPANDED:
            raise ValueError("Expanded archive exceeds limit")
        data = read()
        if len(data) != size:
            raise ValueError("Archive member size mismatch")
        files[key] = data

    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for item in z.infolist():
                mode = (item.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError("Archive symlinks are forbidden")
                if item.is_dir():
                    if item.filename.rstrip("/") not in ("LICENSES", "./LICENSES"):
                        raise ValueError("Unexpected directory")
                    continue
                if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                    raise ValueError("Only regular archive files are allowed")
                add(item.filename, item.file_size, lambda: z.read(item))
    else:
        with tarfile.open(archive, "r:gz") as t:
            for item in t:
                if item.isdir():
                    if item.name.rstrip("/") not in ("LICENSES", "./LICENSES", "."):
                        raise ValueError("Unexpected directory")
                    continue
                if not item.isfile():
                    raise ValueError("Only regular archive files are allowed")
                add(item.name, item.size, lambda: t.extractfile(item).read())
    required = {spec["entry"], "LICENSES/aether-LICENSE.txt",
                "LICENSES/THIRD-PARTY-NOTICES.txt"}
    if not required <= files.keys() or any(not files[n] for n in required):
        raise ValueError("Executable or mandatory notices missing")
    return files


def source_pin(lock, *, preview=False):
    source = lock.get("candidateSource" if preview else "correspondingSource")
    commit = lock.get("sourceCommit", "")
    if (not isinstance(source, dict) or not re.fullmatch(r"[a-f0-9]{40}", commit)
        or source.get("sourceCommit") != commit
        or not re.fullmatch(r"aether-[A-Za-z0-9._-]+-source\.tar\.gz", source.get("asset", ""))
        or not re.fullmatch(r"[a-f0-9]{64}", source.get("sha256", ""))
        or type(source.get("bytes")) is not int or not 0 < source["bytes"] <= 9007199254740991):
        raise ValueError("Bundled WARP corresponding source is not qualified")
    return source


def qualified_files(lock, target, *, preview=False):
    source_pin(lock, preview=preview)
    spec = lock["targets"].get(target, {})
    if not preview and spec.get("origin") == "local-build-preview":
        raise ValueError("Local-only WARP engine is not distribution qualified")
    if not preview and spec.get("origin") == "local-build-release":
        source = source_pin(lock)
        build = spec.get("localBuild", {})
        name = "local-warp-" + target + (".zip" if target.startswith("windows-") else ".tar.gz")
        if (build.get("sourceSha256") != source["sha256"]
            or not re.fullmatch(r"[a-f0-9]{64}", build.get("recordSha256", ""))
            or spec.get("archive") != name):
            raise ValueError("Missing independently reviewed local WARP build provenance: " + target)
    name = "libpredator-warp.so" if target.startswith("android-") else "predator-warp.exe" if target.startswith("windows-") else "predator-warp"
    files = spec.get("previewFiles" if preview else "qualifiedFiles")
    required = {name, "LICENSES/aether-LICENSE.txt", "LICENSES/THIRD-PARTY-NOTICES.txt"}
    if (not isinstance(files, dict) or not required <= files.keys()
        or not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) for v in files.values())
        or not all(k == name or re.fullmatch(r"LICENSES/[A-Za-z0-9._-]+\.txt", k) for k in files)):
        raise ValueError("Unqualified WARP inventory: " + target)
    return files


def verify_qualified_files(lock, target, files, *, preview=False):
    if qualified_files(lock, target, preview=preview) != files:
        raise ValueError("Qualified WARP inventory or digest mismatch: " + target)


def stage(target, archive, destination, lock, *, qualified=False):
    spec = lock["targets"].get(target)
    if not spec:
        raise ValueError("No qualified engine archive for " + target)
    if archive.name != spec["archive"] or archive.stat().st_size != spec["bytes"]:
        raise ValueError("Unexpected engine archive or size")
    if digest(archive.read_bytes()) != spec["sha256"]:
        raise ValueError("Engine archive digest mismatch")
    files = archive_files(archive, spec)
    verify_binary(files[spec["entry"]], spec, target)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError("Refuse to replace an existing staged engine")
    temp = Path(tempfile.mkdtemp(prefix=".warp-stage-", dir=destination.parent))
    try:
        if target.startswith("android-"):
            name = "libpredator-warp.so"
        else:
            name = "predator-warp.exe" if target.startswith("windows-") else "predator-warp"
        staged = {name: files.pop(spec["entry"]), **files}
        for path, data in staged.items():
            f = temp / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
            if path == name:
                f.chmod(0o700)
        hashes = {p: digest(data) for p, data in staged.items()}
        if qualified:
            verify_qualified_files(lock, target, hashes)
        manifest = {
            "schema": 1, "target": target, "executable": name,
            "sourceCommit": lock["sourceCommit"],
            "archiveSha256": spec["sha256"],
            "files": hashes,
            "distributionApproved": qualified is True,
        }
        (temp / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        os.rename(temp, destination)
        return manifest
    finally:
        if temp.exists():
            shutil.rmtree(temp)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--qualified", action="store_true")
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    result = stage(args.target, args.archive,
                   ROOT / ".tools" / "warp" / args.target, lock, qualified=args.qualified)
    print(json.dumps(result, indent=2))
