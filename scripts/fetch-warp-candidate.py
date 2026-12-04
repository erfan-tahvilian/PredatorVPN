# SPDX-License-Identifier: GPL-3.0-or-later
"""Fetch pinned archives; qualified packaging requires independent reviewed lock hashes. Never execute helpers."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import urllib.parse
import urllib.request
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
stage_warp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_warp)
ALLOWED_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "codeload.github.com"}


def allowed(url):
    u = urllib.parse.urlsplit(url)
    return u.scheme == "https" and u.hostname in ALLOWED_HOSTS and not u.username and not u.password and u.port in (None, 443)


class PinnedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl):
            raise ValueError("Unapproved archive redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(target, lock, destination, *, qualified=False):
    asset = lock["targets"].get(target)
    if not asset:
        raise ValueError("No pinned archive for this architecture")
    if asset.get("origin") == "local-build-preview":
        raise ValueError("Local-only engine archive: stage the independently pinned file offline")
    if qualified:
        stage_warp.qualified_files(lock, target)
    if asset.get("origin") == "local-build-release":
        if not qualified:
            raise ValueError("Reviewed local build requires qualified staging")
        vendor = ROOT / "vendor" / "warp"
        archive = vendor / asset["archive"]
        record_path = vendor / (target + "-build.json")
        if (archive.is_symlink() or record_path.is_symlink() or not archive.is_file()
            or not record_path.is_file() or record_path.stat().st_size > 32768
            or hashlib.sha256(record_path.read_bytes()).hexdigest() != asset["localBuild"]["recordSha256"]):
            raise ValueError("Local build provenance file mismatch")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if (record.get("target") != target or record.get("sourceCommit") != lock["sourceCommit"]
            or record.get("sourceSha256") != stage_warp.source_pin(lock)["sha256"]
            or record.get("archiveSha256") != asset["sha256"]
            or record.get("archiveBytes") != asset["bytes"] or record.get("archive") != asset["archive"]
            or record.get("network") != "offline"):
            raise ValueError("Local build provenance does not match release input")
        if archive.stat().st_size != asset["bytes"] or hashlib.sha256(archive.read_bytes()).hexdigest() != asset["sha256"]:
            raise ValueError("Local build archive integrity mismatch")
        files = stage_warp.archive_files(archive, asset)
        if {n: hashlib.sha256(v).hexdigest() for n, v in files.items()} != record.get("files"):
            raise ValueError("Local build record inventory mismatch")
        return stage_warp.stage(target, archive, destination, lock, qualified=True)
    repo = lock["sourceRepository"].rstrip("/")
    url = repo + "/releases/download/" + urllib.parse.quote(lock["releaseTag"], safe="") + "/" + urllib.parse.quote(asset["archive"], safe="")
    if not allowed(url):
        raise ValueError("Unapproved archive origin")
    opener = urllib.request.build_opener(PinnedRedirect())
    with tempfile.TemporaryDirectory(prefix="warp-archive-") as temp:
        archive = Path(temp) / asset["archive"]
        digest = hashlib.sha256()
        size = 0
        with opener.open(url, timeout=30) as response, archive.open("xb") as out:
            if not allowed(response.geturl()):
                raise ValueError("Unapproved final archive origin")
            while chunk := response.read(64 * 1024):
                size += len(chunk)
                if size > asset["bytes"]:
                    raise ValueError("Archive exceeds pinned size")
                digest.update(chunk)
                out.write(chunk)
        if size != asset["bytes"] or digest.hexdigest() != asset["sha256"]:
            raise ValueError("Archive integrity mismatch")
        return stage_warp.stage(target, archive, destination, lock, qualified=qualified)


def fetch_source(lock, destination):
    source = stage_warp.source_pin(lock)
    url = source.get("url", "")
    if not allowed(url):
        raise ValueError("No approved corresponding-source origin")
    if not destination.is_dir() or destination.is_symlink():
        raise ValueError("Invalid source destination")
    path = destination / source["asset"]
    if path.exists() or path.is_symlink():
        raise FileExistsError("Refuse to replace corresponding source")
    # The exact reviewed source is also tracked with the four offline
    # build inputs, so the release does not depend on a mutable download.
    local = ROOT / "vendor" / "warp" / source["asset"]
    if local.is_file() and not local.is_symlink():
        data = local.read_bytes()
        if len(data) != source["bytes"] or hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise ValueError("Bundled corresponding-source archive integrity mismatch")
        with path.open("xb") as out:
            out.write(data)
        return {"asset": source["asset"], "bytes": source["bytes"], "sha256": source["sha256"]}
    opener = urllib.request.build_opener(PinnedRedirect())
    with tempfile.TemporaryDirectory(prefix=".warp-source-", dir=destination) as temp:
        candidate = Path(temp) / source["asset"]
        digest = hashlib.sha256()
        size = 0
        with opener.open(url, timeout=30) as response, candidate.open("xb") as out:
            if not allowed(response.geturl()):
                raise ValueError("Unapproved source archive origin")
            while chunk := response.read(64 * 1024):
                size += len(chunk)
                if size > source["bytes"]:
                    raise ValueError("Source archive exceeds pinned size")
                digest.update(chunk)
                out.write(chunk)
        if size != source["bytes"] or digest.hexdigest() != source["sha256"]:
            raise ValueError("Corresponding source archive integrity mismatch")
        candidate.rename(path)
    return {"asset": source["asset"], "bytes": size, "sha256": digest.hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?")
    parser.add_argument("--qualified", action="store_true")
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    lock = json.loads(stage_warp.LOCK.read_text(encoding="utf-8"))
    if args.source is not None:
        if args.target or args.qualified:
            parser.error("--source is a separate operation")
        result = fetch_source(lock, args.source)
    else:
        if not args.target:
            parser.error("Specify a single pinned target")
        result = fetch(args.target, lock, ROOT / ".tools" / "warp" / args.target,
                       qualified=args.qualified)
    print(json.dumps(result, indent=2))
