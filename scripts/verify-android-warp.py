# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the WARP binary, manifest and notices as actually packaged."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
stage_warp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_warp)
ABIS = {"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}
PREFIX = "assets/licenses/warp-bundles/"
EXE = "libpredator-warp.so"
MAX_BYTES = 64 * 1024 * 1024


def verify_apk(apk, expected, lock, *, required=False, preview=False):
    if required and preview:
        raise ValueError("Local WARP preview cannot be a release")
    names = apk.namelist()
    native = {n.split("/")[1] for n in names if re.fullmatch(r"lib/[^/]+/libpredator-warp\.so", n)}
    assets = {n for n in names if n.startswith(PREFIX) and not n.endswith("/")}
    if not native and not assets and not required and not preview:
        return []
    if len(names) != len(set(names)):
        raise ValueError("Duplicate APK entries")
    expected = set(expected)
    if preview:
        expected &= {a for a in ABIS if lock["targets"].get("android-" + a, {}).get("previewFiles")}
        if not expected:
            raise ValueError("APK is missing required WARP preview architecture")
    if native != expected or not native <= ABIS:
        raise ValueError("APK is missing required WARP native architectures")
    manifests = {n[len(PREFIX):].split("/")[0] for n in assets
                 if re.fullmatch(re.escape(PREFIX) + r"[^/]+/manifest\.json", n)}
    if not native <= manifests or not manifests <= ABIS:
        raise ValueError("APK WARP manifest architectures differ")
    inventory = set()
    for abi in sorted(manifests):
        target = "android-" + abi
        spec = lock["targets"].get(target)
        if not spec:
            raise ValueError("APK has unlisted WARP architecture")
        base = PREFIX + abi + "/"
        manifest_name = base + "manifest.json"
        if apk.getinfo(manifest_name).file_size > 32768:
            raise ValueError("Oversized WARP manifest")
        manifest = json.loads(apk.read(manifest_name))
        if (manifest.get("schema") != 1 or manifest.get("target") != target
            or manifest.get("sourceCommit") != lock["sourceCommit"]
            or manifest.get("archiveSha256") != spec["sha256"]
            or manifest.get("executable") != EXE
            or (not preview and (manifest.get("distributionApproved") is not True or manifest.get("localPreviewApproved") is True))
            or (preview and (manifest.get("distributionApproved") is not False or manifest.get("localPreviewApproved") is not True))):
            raise ValueError("Unqualified WARP APK manifest")
        files = manifest.get("files")
        stage_warp.verify_qualified_files(lock, target, files, preview=preview)
        inventory.add(manifest_name)
        total = 0
        for name, digest in files.items():
            if name == EXE:
                if abi not in native:
                    continue
                entry = "lib/" + abi + "/" + EXE
            else:
                entry = base + name
                inventory.add(entry)
            total += apk.getinfo(entry).file_size
            if total > MAX_BYTES:
                raise ValueError("Oversized WARP APK bundle")
            data = apk.read(entry)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("WARP APK digest mismatch: " + entry)
            if name == EXE:
                stage_warp.verify_binary(data, spec, target)
    if assets != inventory:
        raise ValueError("Unexpected WARP APK assets")
    return sorted(native)
