# SPDX-License-Identifier: GPL-3.0-or-later
"""Package only qualified app-owned engine assets; preserve original notices."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import os

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
stage_warp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_warp)
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")


def checked_bundle(directory, target, lock, *, preview=False):
    spec = lock["targets"].get(target)
    if not spec or directory.is_symlink() or not directory.is_dir():
        raise ValueError("Invalid bundle target")
    manifest_path = directory / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > 32768:
        raise ValueError("Invalid bundle manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    executable = "libpredator-warp.so"
    if (manifest.get("schema") != 1 or manifest.get("target") != target
        or manifest.get("sourceCommit") != lock["sourceCommit"]
        or manifest.get("archiveSha256") != spec["sha256"]
        or manifest.get("executable") != executable
        or (not preview and (manifest.get("distributionApproved") is not True or manifest.get("localPreviewApproved") is True))
        or (preview and (manifest.get("distributionApproved") is not False or manifest.get("localPreviewApproved") is not True))):
        raise ValueError("Unqualified Android WARP bundle")
    # Manifest flags alone cannot authorize production packaging.
    try:
        stage_warp.verify_qualified_files(lock, target, manifest.get("files"), preview=preview)
    except ValueError as exc:
        raise ValueError("Unqualified Android WARP inventory or corresponding source") from exc
    files = manifest["files"]
    required = {executable, "LICENSES/aether-LICENSE.txt", "LICENSES/THIRD-PARTY-NOTICES.txt"}
    if not required <= files.keys():
        raise ValueError("Mandatory notices missing")
    if (directory / "LICENSES").is_symlink():
        raise ValueError("Unexpected notice directory")
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*")
              if p.is_file() or p.is_symlink()}
    if actual != set(files) | {"manifest.json"}:
        raise ValueError("Unexpected staged file inventory")
    for name, digest in files.items():
        path = directory / name
        if name != executable and not (
            len(Path(name).parts) == 2 and name.startswith("LICENSES/")
            and name.endswith(".txt") and ".." not in name
        ):
            raise ValueError("Unexpected staged path")
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 64*1024*1024:
            raise ValueError("Invalid staged file")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("Staged hash mismatch")
    stage_warp.verify_binary((directory / executable).read_bytes(), spec, target)
    return manifest


def prepare(root, destination, lock):
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix=".android-warp-", dir=destination.parent))
    installed = []
    preview = os.environ.get("PREDATOR_LOCAL_WARP_PREVIEW") == "1" and os.environ.get("PREDATOR_REQUIRE_BUNDLED_WARP") != "1"
    selected = os.environ.get("PREDATOR_LOCAL_PREVIEW_ABI")
    if selected and (not preview or selected != "arm64-v8a"):
        shutil.rmtree(temp)
        raise ValueError("Invalid local preview ABI")
    if preview:
        root = root.with_name("warp-preview")
    try:
        for abi in ((selected,) if selected else ABIS):
            target = "android-" + abi
            source = root / target
            if not source.exists():
                continue
            manifest = checked_bundle(source, target, lock, preview=preview)
            native = temp / "jniLibs" / abi
            assets = temp / "assets/licenses/warp-bundles" / abi
            native.mkdir(parents=True)
            assets.mkdir(parents=True)
            shutil.copyfile(source / manifest["executable"], native / manifest["executable"])
            shutil.copyfile(source / "manifest.json", assets / "manifest.json")
            shutil.copytree(source / "LICENSES", assets / "LICENSES")
            installed.append(abi)
        if preview and (not installed or selected and installed != [selected]):
            raise ValueError("Requested local WARP preview has no staged engine")
        if os.environ.get("PREDATOR_REQUIRE_BUNDLED_WARP") == "1" and set(installed) != set(ABIS):
            raise ValueError("Missing required Android WARP ABIs: " + ", ".join(sorted(set(ABIS) - set(installed))))
        (temp / "jniLibs").mkdir(exist_ok=True)
        (temp / "assets").mkdir(exist_ok=True)
        # Only the generated directory of this script is ever replaced.
        (temp / "predator-generated.json").write_text(json.dumps({"abis": installed}), encoding="utf-8")
        if destination.exists():
            if destination.is_symlink() or not (destination / "predator-generated.json").is_file():
                raise ValueError("Refuse to replace an unknown directory")
            shutil.rmtree(destination)
        os.rename(temp, destination)
        return installed
    finally:
        if temp.exists():
            shutil.rmtree(temp)


if __name__ == "__main__":
    lock = json.loads(stage_warp.LOCK.read_text(encoding="utf-8"))
    print("Bundled Android WARP ABIs:", prepare(ROOT / ".tools/warp", ROOT / ".tools/android-warp", lock))
