# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage a local-only, pinned preview. This never approves distribution."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)

def prepare(target, source_archive, root, lock):
    pin = stage.source_pin(lock, preview=True)
    if source_archive.name != pin["asset"] or source_archive.stat().st_size != pin["bytes"] or stage.digest(source_archive.read_bytes()) != pin["sha256"]:
        raise ValueError("Reviewed candidate source archive differs")
    candidate = root / "warp" / target
    destination = root / "warp-preview" / target
    if destination.exists() or destination.is_symlink() or candidate.is_symlink():
        raise ValueError("Refuse to replace preview or follow symlink")
    mpath = candidate / "manifest.json"
    if mpath.is_symlink() or not mpath.is_file() or mpath.stat().st_size > 32768:
        raise ValueError("Invalid candidate manifest")
    m = json.loads(mpath.read_text(encoding="utf-8"))
    ts = lock["targets"][target]
    exe = "libpredator-warp.so" if target.startswith("android-") else "predator-warp.exe" if target.startswith("windows-") else "predator-warp"
    if (m.get("schema") != 1 or m.get("target") != target or m.get("sourceCommit") != lock["sourceCommit"]
        or m.get("archiveSha256") != ts["sha256"] or m.get("executable") != exe
        or m.get("distributionApproved") is not False or m.get("localPreviewApproved") is not None):
        raise ValueError("Invalid unapproved candidate manifest")
    files = m["files"]
    stage.verify_qualified_files(lock, target, files, preview=True)
    if (candidate / "LICENSES").is_symlink():
        raise ValueError("Invalid candidate notices directory")
    actual = {p.relative_to(candidate).as_posix() for p in candidate.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != set(files) | {"manifest.json"}:
        raise ValueError("Unexpected candidate inventory")
    for name, digest in files.items():
        path = candidate / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 64*1024*1024 or stage.digest(path.read_bytes()) != digest:
            raise ValueError("Reviewed candidate payload differs: " + name)
    stage.verify_binary((candidate / exe).read_bytes(), ts, target)
    destination.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix=".warp-preview-", dir=destination.parent) as tmp:
        staged = Path(tmp) / "bundle"
        shutil.copytree(candidate, staged)
        m["localPreviewApproved"] = True
        (staged / "manifest.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
        staged.rename(destination)
    return destination

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("source_archive", type=Path)
    args = parser.parse_args()
    lock = json.loads(stage.LOCK.read_text(encoding="utf-8"))
    print(prepare(args.target, args.source_archive, ROOT / ".tools", lock))
