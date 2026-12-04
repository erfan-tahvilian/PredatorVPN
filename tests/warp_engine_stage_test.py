# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import pathlib
import struct
import tempfile
import unittest
import zipfile
import json
import io
import hashlib
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class StageWarpEngineTests(unittest.TestCase):
    def make_archive(self, directory, *, machine=34404, extra=None):
        data = bytearray(256)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 60, 64)
        data[64:68] = b"PE\0\0"
        struct.pack_into("<H", data, 68, machine)
        path = directory / "fixture.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("aether.exe", data)
            z.writestr("LICENSES/aether-LICENSE.txt", "fixture license")
            z.writestr("LICENSES/THIRD-PARTY-NOTICES.txt", "fixture notices")
            if extra:
                z.writestr(extra, "not allowed")
        lock = {
            "sourceCommit": "fixture",
            "targets": {"windows-x64": {
                "archive": path.name, "bytes": path.stat().st_size,
                "sha256": mod.digest(path.read_bytes()), "entry": "aether.exe",
                "format": "pe", "machine": 34404,
            }},
        }
        return path, lock

    def test_exact_pinned_archive_staged_with_notices(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            archive, lock = self.make_archive(root)
            output = root / "engine"
            result = mod.stage("windows-x64", archive, output, lock)
            self.assertEqual(result["executable"], "predator-warp.exe")
            self.assertFalse(result["distributionApproved"])
            self.assertEqual(result["files"]["predator-warp.exe"],
                             mod.digest((output / "predator-warp.exe").read_bytes()))
            self.assertTrue((output / "LICENSES/THIRD-PARTY-NOTICES.txt").is_file())
            with self.assertRaises(FileExistsError):
                mod.stage("windows-x64", archive, output, lock)

    def test_qualified_staging_requires_independent_exact_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            archive, lock = self.make_archive(root)
            lock["sourceCommit"] = "a" * 40
            candidate = mod.stage("windows-x64", archive, root / "candidate", lock)
            with self.assertRaisesRegex(ValueError, "corresponding source"):
                mod.stage("windows-x64", archive, root / "bad", lock, qualified=True)
            self.assertFalse((root / "bad").exists())
            lock["correspondingSource"] = {"sourceCommit": lock["sourceCommit"],
                "asset": "aether-fixture-source.tar.gz", "sha256": "c" * 64, "bytes": 1024}
            lock["targets"]["windows-x64"]["qualifiedFiles"] = dict(candidate["files"])
            accepted = mod.stage("windows-x64", archive, root / "accepted", lock, qualified=True)
            self.assertTrue(accepted["distributionApproved"])
            lock["targets"]["windows-x64"]["qualifiedFiles"]["predator-warp.exe"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                mod.stage("windows-x64", archive, root / "tampered", lock, qualified=True)
            self.assertFalse((root / "tampered").exists())

    def test_reject_wrong_hash_architecture_and_unlisted_target(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            archive, lock = self.make_archive(root, machine=332)
            with self.assertRaisesRegex(ValueError, "architecture"):
                mod.stage("windows-x64", archive, root / "engine", lock)
            lock["targets"]["windows-x64"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "digest"):
                mod.stage("windows-x64", archive, root / "engine", lock)
            with self.assertRaisesRegex(ValueError, "No qualified"):
                mod.stage("windows-arm64", archive, root / "engine", lock)
            self.assertFalse((root / "engine").exists())

    def test_reject_path_traversal_and_extra_payload(self):
        for name in ("../unexpected.txt", "LICENSES/../../unexpected.txt",
                     "another.exe", "licenses/aether-LICENSE.txt",
                     "LICENSES/CON.txt", "LICENSES/aux.txt", "LICENSES/LPT1.txt", "LICENSES/space name.txt"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                archive, lock = self.make_archive(root, extra=name)
                with self.assertRaises(ValueError):
                    mod.stage("windows-x64", archive, root / "engine", lock)
                self.assertFalse((root / "engine").exists())



class PrepareWarpTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("prepare_warp", ROOT / "scripts/prepare-android-warp.py")
        self.prepare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.prepare)

    def test_strict_missing_abis_preserves_previous_generated_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            destination = root / "generated"
            destination.mkdir()
            marker = destination / "predator-generated.json"
            marker.write_text('{"abis":[]}', encoding="utf-8")
            with patch.dict("os.environ", {"PREDATOR_REQUIRE_BUNDLED_WARP": "1"}):
                with self.assertRaisesRegex(ValueError, "Missing required Android WARP ABIs"):
                    self.prepare.prepare(root / "absent", destination, {"targets": {}})
            self.assertEqual(marker.read_text(encoding="utf-8"), '{"abis":[]}')
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["generated"])

    def test_single_abi_preview_requires_requested_engine(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            destination = root / "generated"
            destination.mkdir()
            marker = destination / "predator-generated.json"
            marker.write_text('{"abis":[]}', encoding="utf-8")
            preview = root / "warp-preview"
            (preview / "android-x86_64").mkdir(parents=True)
            with patch.dict("os.environ", {"PREDATOR_REQUIRE_BUNDLED_WARP": "0",
                    "PREDATOR_LOCAL_WARP_PREVIEW": "1", "PREDATOR_LOCAL_PREVIEW_ABI": "arm64-v8a"}):
                with self.assertRaisesRegex(ValueError, "no staged engine"):
                    self.prepare.prepare(root / "warp", destination, {"targets": {}})
            self.assertEqual(marker.read_text(encoding="utf-8"), '{"abis":[]}')
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["generated", "warp-preview"])

    def test_manifest_approval_is_insufficient_without_reviewed_source_and_hashes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            target = "android-arm64-v8a"
            lock = {"sourceCommit": "a" * 40, "targets": {target: {"sha256": "b" * 64}}}
            manifest = {"schema": 1, "target": target, "sourceCommit": lock["sourceCommit"],
                        "archiveSha256": "b" * 64, "executable": "libpredator-warp.so",
                        "distributionApproved": True, "files": {}}
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unqualified Android WARP inventory"):
                self.prepare.checked_bundle(root, target, lock)
            lock["correspondingSource"] = {"sourceCommit": lock["sourceCommit"],
                "asset": "aether-fixture-source.tar.gz", "sha256": "c" * 64, "bytes": 1024}
            lock["targets"][target]["qualifiedFiles"] = {"libpredator-warp.so": "d" * 64}
            with self.assertRaisesRegex(ValueError, "Unqualified Android WARP inventory"):
                self.prepare.checked_bundle(root, target, lock)


class ApkWarpInventoryTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("apk_warp", ROOT / "scripts/verify-android-warp.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def fixture(self):
        target = "android-arm64-v8a"
        data = bytearray(16384)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<HH", data, 16, 3, 183)
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 1)
        struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0, 0, len(data), len(data), 16384)
        files = {"libpredator-warp.so": bytes(data), "LICENSES/aether-LICENSE.txt": b"fixture license",
                 "LICENSES/THIRD-PARTY-NOTICES.txt": b"fixture notice"}
        digests = {name: hashlib.sha256(value).hexdigest() for name, value in files.items()}
        commit, archive = "a" * 40, "b" * 64
        lock = {"sourceCommit": commit, "correspondingSource": {"sourceCommit": commit,
            "asset": "aether-fixture-source.tar.gz", "sha256": "c" * 64, "bytes": 1024},
            "targets": {target: {"sha256": archive, "format": "elf", "machine": 183, "qualifiedFiles": digests}}}
        base = self.mod.PREFIX + "arm64-v8a/"
        entries = {"lib/arm64-v8a/libpredator-warp.so": bytes(data),
                   base + "manifest.json": json.dumps({"schema": 1, "target": target,
                     "executable": self.mod.EXE, "sourceCommit": commit, "archiveSha256": archive,
                     "distributionApproved": True, "files": digests}).encode()}
        entries.update({base + k: v for k, v in files.items() if k != self.mod.EXE})
        return lock, entries

    def verify(self, entries, lock, required=True):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
        with zipfile.ZipFile(stream) as archive:
            return self.mod.verify_apk(archive, {"arm64-v8a"}, lock, required=required)

    def test_actual_payload_matches_pinned_binary_and_notices(self):
        lock, entries = self.fixture()
        self.assertEqual(self.verify(entries, lock), ["arm64-v8a"])
        for name in entries:
            bad = dict(entries)
            if name.endswith("manifest.json"):
                continue
            bad[name] += b"changed"
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.verify(bad, lock)
        extra = {**entries, self.mod.PREFIX + "arm64-v8a/extra.txt": b"unknown"}
        with self.assertRaisesRegex(ValueError, "Unexpected WARP APK assets"):
            self.verify(extra, lock)

    def test_local_preview_is_not_a_release(self):
        lock, entries = self.fixture()
        target = "android-arm64-v8a"
        lock["candidateSource"] = lock.pop("correspondingSource")
        lock["targets"][target]["previewFiles"] = lock["targets"][target].pop("qualifiedFiles")
        manifest = self.mod.PREFIX + "arm64-v8a/manifest.json"
        m = json.loads(entries[manifest])
        m["distributionApproved"] = False
        m["localPreviewApproved"] = True
        entries[manifest] = json.dumps(m).encode()
        def verify(entries, *, preview, required):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                for name, data in entries.items():
                    archive.writestr(name, data)
            with zipfile.ZipFile(stream) as archive:
                return self.mod.verify_apk(archive, {"arm64-v8a"}, lock, required=required, preview=preview)
        self.assertEqual(verify(entries, preview=True, required=False), ["arm64-v8a"])
        with self.assertRaisesRegex(ValueError, "Unqualified WARP APK manifest"):
            verify(entries, preview=False, required=True)
        with self.assertRaisesRegex(ValueError, "cannot be a release"):
            verify(entries, preview=True, required=True)
        with self.assertRaisesRegex(ValueError, "missing required WARP"):
            verify({}, preview=True, required=False)

    def test_missing_native_binary_is_not_a_release(self):
        lock, entries = self.fixture()
        self.assertEqual(self.verify({}, lock, required=False), [])
        with self.assertRaisesRegex(ValueError, "missing required WARP"):
            self.verify({}, lock)
        del entries["lib/arm64-v8a/libpredator-warp.so"]
        with self.assertRaisesRegex(ValueError, "missing required WARP"):
            self.verify(entries, lock)


if __name__ == "__main__":
    unittest.main()
