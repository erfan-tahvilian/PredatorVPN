# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("build_warp",ROOT/"scripts/build-warp-local.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class SourceBuildTests(unittest.TestCase):
    def archive(self,base,alias=None):
        commit="a"*40
        path=base/"source.tar.gz"
        prefix="Aether-"+commit+"/"
        files={"LICENSE":b"license","aether/Cargo.toml":b"manifest",
               "aether/Cargo.lock":b"lock","third-party-notices.py":b"script"}
        with tarfile.open(path,"w:gz") as t:
            for name,data in files.items():
                m=tarfile.TarInfo(prefix+name);m.size=len(data);t.addfile(m,io.BytesIO(data))
            if alias is not None:
                m=tarfile.TarInfo(prefix+"aether/COPYING")
                m.type=tarfile.SYMTYPE;m.linkname=alias;t.addfile(m)
        return path,commit
    def test_internal_source_alias_is_regular_file(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);archive,commit=self.archive(base,"../LICENSE");dest=base/"out";dest.mkdir()
            mod.extract_source(archive,dest,commit)
            path=dest/"aether/COPYING"
            self.assertEqual(path.read_bytes(),b"license")
            self.assertFalse(path.is_symlink())
    def test_external_or_recursive_alias_rejected(self):
        for alias in ("../../outside","/etc/passwd","C:/Windows","COPYING"):
            with self.subTest(alias=alias),tempfile.TemporaryDirectory() as d:
                base=Path(d);archive,commit=self.archive(base,alias);dest=base/"out";dest.mkdir()
                with self.assertRaises(ValueError):mod.extract_source(archive,dest,commit)
    def test_missing_targets_use_locked_offline_builds(self):
        self.assertEqual(set(mod.TARGETS),{"windows-ia32","windows-arm64","android-x86","android-armeabi-v7a"})
        for target in mod.TARGETS:
            p=mod.build_plan(target)
            self.assertIn("--locked",p["cargo"]);self.assertIn("--offline",p["cargo"])
            self.assertEqual(p["cargo"][p["cargo"].index("--bin")+1],"aether")
            self.assertEqual(p["cargo"][p["cargo"].index("--jobs")+1],"2")
            self.assertFalse(p["distributionApproved"])

    def test_windows_ndk_environment_keeps_offline_flags_and_resource_headers(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);ndk=base/'ndk';out=base/'out';source=base/'source'
            out.mkdir();(source/'aether').mkdir(parents=True)
            pre=ndk/'toolchains/llvm/prebuilt/windows-x86_64'
            (pre/'bin').mkdir(parents=True);(pre/'bin/clang.exe').write_bytes(b'fixture')
            resource=pre/'lib/clang/19/include';resource.mkdir(parents=True)
            (resource/'stddef.h').write_bytes(b'fixture')
            plan=mod.build_plan('android-x86')
            env={'PATH':'fixture','CARGO_NET_OFFLINE':'true','RUSTUP_AUTO_INSTALL':'0'}
            supplied={'CLANG_PATH':'extensionless','BINDGEN_EXTRA_CLANG_ARGS_i686_linux_android':'--sysroot=fixture'}
            with patch.object(mod.shutil,'which',return_value='local-tool'),patch.object(mod.subprocess,'run'),patch.object(mod.subprocess,'check_output',return_value=json.dumps(supplied)):
                mod.configure_windows_ndk(plan,out,source,ndk,env)
            self.assertEqual(env['CLANG_PATH'],str(pre/'bin/clang.exe'))
            self.assertIn(resource.parent.as_posix(),env['BINDGEN_EXTRA_CLANG_ARGS_i686_linux_android'])
            self.assertIn('--offline',plan['cargo']);self.assertIn('--locked',plan['cargo'])
            self.assertEqual(env['CARGO_NET_OFFLINE'],'true')
            self.assertEqual(env['RUSTUP_AUTO_INSTALL'],'0')
            self.assertIn('set(ANDROID_STL "c++_static"',(out/'android-toolchain.cmake').read_text())
            self.assertEqual(env['_CARGO_NDK_LINK_TARGET'],'--target=i686-linux-android26')
            supplied['PATH']='untrusted'
            with patch.object(mod.shutil,'which',return_value='local-tool'),patch.object(mod.subprocess,'run'),patch.object(mod.subprocess,'check_output',return_value=json.dumps(supplied)):
                with self.assertRaisesRegex(ValueError,'Unexpected cargo-ndk'):
                    mod.configure_windows_ndk(plan,out,source,ndk,env)

    def test_windows_arm64_llvm_plan_retains_locked_offline_flags(self):
        plan=mod.windows_arm64_llvm_plan(mod.build_plan('windows-arm64'))
        self.assertEqual(plan['triple'],'aarch64-pc-windows-gnullvm')
        self.assertIn('--locked',plan['cargo']);self.assertIn('--offline',plan['cargo'])
        self.assertFalse(plan['distributionApproved'])
        with self.assertRaisesRegex(ValueError,'limited'):
            mod.windows_arm64_llvm_plan(mod.build_plan('windows-ia32'))

    def test_llvm_runtime_notices_require_every_license(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);licenses=base/'aarch64-w64-mingw32/share/mingw32';licenses.mkdir(parents=True)
            (base/'LICENSE.TXT').write_bytes(b'LLVM fixture')
            with self.assertRaisesRegex(ValueError,'Missing'):
                mod.llvm_runtime_notices(base)
            for name in ['COPYING','COPYING.MinGW-w64-runtime.txt','COPYING.MinGW-w64.txt','COPYING.winpthreads.txt','COPYING.winstorecompat.txt']:
                (licenses/name).write_bytes(name.encode())
            data=mod.llvm_runtime_notices(base)
            self.assertIn(b'LLVM fixture',data)
            self.assertIn(b'COPYING.winpthreads.txt',data)

    def test_arm64_pe_imports_only_system_dlls(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            header="Machine: IMAGE_FILE_MACHINE_ARM64 (0xAA64)\n"
            valid=header+"  Name: KERNEL32.dll\n  Name: api-ms-win-crt-runtime-l1-1-0.dll\n"
            with patch.object(mod.subprocess,"run") as run:
                run.return_value.stdout=valid
                self.assertEqual(mod.verify_llvm_arm64(base/"aether.exe",base,base),
                                 ["KERNEL32.dll","api-ms-win-crt-runtime-l1-1-0.dll"])
                for name in ("libunwind.dll","libwinpthread-1.dll","unexpected.dll"):
                    run.return_value.stdout=valid+"  Name: "+name+"\n"
                    with self.assertRaisesRegex(ValueError,"non-system"):
                        mod.verify_llvm_arm64(base/"aether.exe",base,base)
                run.return_value.stdout=valid.replace("IMAGE_FILE_MACHINE_ARM64 (0xAA64)","IMAGE_FILE_MACHINE_AMD64 (0x8664)")
                with self.assertRaisesRegex(ValueError,"readback mismatch"):
                    mod.verify_llvm_arm64(base/"aether.exe",base,base)
