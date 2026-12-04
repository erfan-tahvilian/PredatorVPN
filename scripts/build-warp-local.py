# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a missing WARP architecture from the exact locally pinned source.

Offline, no tool installation, no release or lock edits. Outputs a candidate
archive and evidence only. A candidate is not a trusted package resource.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("stage_warp", ROOT / "scripts/stage-warp-engine.py")
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)

# Android NDK r28+ supports 16 KiB by default; explicitly request alignment
# and verify the resulting image rather than treating compiler flags as proof.
TARGETS = {
    "windows-ia32": ("i686-pc-windows-msvc", "aether.exe", "pe", 0x14c, None),
    "windows-arm64": ("aarch64-pc-windows-msvc", "aether.exe", "pe", 0xaa64, None),
    "android-x86": ("i686-linux-android", "aether", "elf", 3, "x86"),
    "android-armeabi-v7a": ("armv7-linux-androideabi", "aether", "elf", 40, "armeabi-v7a"),
}
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_FILES = 10000

def source_check(archive, lock):
    pin = stage.source_pin(lock, preview=True)
    if (archive.is_symlink() or not archive.is_file() or archive.name != pin["asset"]
        or archive.stat().st_size != pin["bytes"] or archive.stat().st_size > MAX_SOURCE_BYTES
        or stage.digest(archive.read_bytes()) != pin["sha256"]):
        raise ValueError("Pinned source archive mismatch")
    return pin

def extract_source(archive, dest, commit):
    prefix = "Aether-" + commit
    count, total, seen, links = 0, 0, set(), []
    with tarfile.open(archive, "r:gz") as t:
        for member in t:
            name = member.name
            raw = PurePosixPath(name)
            parts = raw.parts
            if (not parts or parts[0] != prefix or raw.is_absolute() or "\\" in name
                or ":" in name or "\x00" in name or ".." in parts):
                raise ValueError("Unexpected source archive path")
            if len(parts) == 1 and member.isdir():
                continue
            relative = PurePosixPath(*parts[1:]).as_posix()
            if any(part.endswith((" ", ".")) or part.split(".")[0].upper() in
                   {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}
                   for part in parts[1:]):
                raise ValueError("Nonportable source path")
            key = relative.casefold()
            if key in seen:
                raise ValueError("Duplicate source path")
            seen.add(key)
            count += 1
            total += member.size
            if count > MAX_FILES or total > MAX_SOURCE_BYTES:
                raise ValueError("Source archive exceeds extraction limit")
            path = dest.joinpath(*parts[1:])
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                path.parent.mkdir(parents=True, exist_ok=True)
                with t.extractfile(member) as r, path.open("xb") as w:
                    shutil.copyfileobj(r,w)
                if path.stat().st_size != member.size:
                    raise ValueError("Source member truncated")
            elif member.issym():
                # Git's pinned archive contains vendored license/README and
                # fuzz corpus aliases. Materialize only internal aliases after
                # extraction, never create a symlink or follow an OS path.
                link = member.linkname
                target = posixpath.normpath(posixpath.join(posixpath.dirname(relative),link))
                if (not link or link.startswith("/") or "\\" in link or ":" in link or "\x00" in link
                    or target in ("",".","..") or target.startswith("../")):
                    raise ValueError("Source link leaves pinned tree")
                links.append((relative,target))
            else:
                raise ValueError("Source hardlinks or special files forbidden")
    aliases={a.casefold() for a,_ in links}
    for alias,target in links:
        # Alias chains and recursive directory copies are not supported.
        if (any(target.casefold()==a or target.casefold().startswith(a+"/") or a.startswith(target.casefold()+"/") for a in aliases)
            or alias.startswith(target+"/")):
            raise ValueError("Recursive or chained source alias")
        source=dest.joinpath(*PurePosixPath(target).parts)
        destination=dest.joinpath(*PurePosixPath(alias).parts)
        if destination.exists() or not source.exists() or source.is_symlink():
            raise ValueError("Invalid source alias target")
        destination.parent.mkdir(parents=True,exist_ok=True)
        if source.is_file():
            total+=source.stat().st_size
            count+=1
            if count>MAX_FILES or total>MAX_SOURCE_BYTES:raise ValueError("Source alias exceeds limit")
            shutil.copyfile(source,destination)
        elif source.is_dir():
            items=list(source.rglob("*"))
            count+=len(items)
            total+=sum(p.stat().st_size for p in items if p.is_file())
            if count>MAX_FILES or total>MAX_SOURCE_BYTES or any(p.is_symlink() for p in items):
                raise ValueError("Invalid or oversized source directory alias")
            shutil.copytree(source,destination)
        else:
            raise ValueError("Source alias is not a regular file or directory")
    for required in ("LICENSE","aether/Cargo.toml","aether/Cargo.lock","third-party-notices.py"):
        if not (dest / required).is_file():
            raise ValueError("Missing source build input " + required)
    return count, total

def build_plan(target):
    triple, entry, fmt, machine, abi = TARGETS[target]
    # Keep upstream defaults: no Tor feature or optional external transport.
    cargo = ["cargo", "build", "--release", "--locked", "--offline", "--bin", "aether", "--jobs", "2", "--target", triple]
    if abi:
        cargo = ["cargo","ndk","-t",abi,"--platform","26","build","--release","--locked","--offline","--bin","aether","--jobs","2"]
    return {"target":target,"triple":triple,"entry":entry,"format":fmt,"machine":machine,
            "android_abi":abi,"cargo":cargo,
            "distributionApproved":False,"network":"offline"}

def run_checked(argv,cwd,env,log,timeout=1800):
    with log.open("ab") as f:
        f.write(("\nCOMMAND "+json.dumps(argv)+"\n").encode())
        result=subprocess.run(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                              stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
    if result.returncode:
        raise RuntimeError("Local tool failed: "+argv[0]+". See build.log")

def environment(plan, output, ndk):
    env = dict(os.environ)
    for name in list(env):
        upper = name.upper()
        if (upper in {"RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER",
                      "RUSTC","RUSTDOC","RUSTUP_TOOLCHAIN","CARGO_BUILD_TARGET","CARGO_TARGET_DIR",
                      "HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","CARGO_NET_OFFLINE"}
            or upper.startswith(("CARGO_TARGET_", "CARGO_PROFILE_", "BORING_BSSL_",
                                 "CMAKE_", "BINDGEN_EXTRA_CLANG_ARGS", "CC_", "CXX_", "AR_", "RANLIB_", "CFLAGS_", "CXXFLAGS_"))
            or upper in {"CC","CXX","AR","RANLIB","CFLAGS","CXXFLAGS","CLANG_PATH","RUSTFMT",
                         "_CARGO_NDK_LINK_TARGET","_CARGO_NDK_LINK_CLANG"}):
            del env[name]
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    env["CARGO_TARGET_DIR"] = str(output / "cargo-target")
    if plan["android_abi"]:
        if ndk is None or not ndk.is_absolute() or not (ndk / "source.properties").is_file():
            raise ValueError("An existing local Android NDK r28+ is required")
        properties=(ndk / "source.properties").read_text(encoding="utf-8")
        match=re.search(r"Pkg\.Revision\s*=\s*(\d+)\.",properties)
        if not match or int(match.group(1)) < 28:
            raise ValueError("Android NDK r28+ required")
        env["ANDROID_NDK_HOME"]=env["ANDROID_NDK_ROOT"]=str(ndk)
        under=plan["triple"].replace("-","_")
        env["BORING_BSSL_RUST_CPPLIB_"+under]="static:-bundle=c++"
        env["RUSTFLAGS"]="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
    return env


def configure_windows_ndk(plan, output, source, ndk, env):
    """Use cargo-ndk's own environment but supply the real Windows Clang path.

    cargo-ndk 4.1.2 exposes an extensionless CLANG_PATH on Windows. The
    BoringSSL generator also needs Clang resource headers and working rustfmt.
    Nothing here downloads tools or modifies vendored dependency source.
    """
    if not shutil.which("ninja", path=env.get("PATH")) or not shutil.which("rustfmt", path=env.get("PATH")):
        raise ValueError("Local Ninja and rustfmt are required for Android builds on Windows")
    subprocess.run(["rustfmt", "--version"], env=env, check=True, capture_output=True, timeout=20)
    prebuilt=ndk/"toolchains"/"llvm"/"prebuilt"/"windows-x86_64"
    clang=prebuilt/"bin"/"clang.exe"
    resource_candidates=list((prebuilt/"lib"/"clang").glob("*/include/stddef.h"))
    if not clang.is_file() or len(resource_candidates)!=1:
        raise ValueError("Unique NDK Clang resource directory required")
    resource=resource_candidates[0].parent.parent
    under=plan["triple"].replace("-","_")
    raw=subprocess.check_output(["cargo","ndk-env","-t",plan["android_abi"],"-P","26","--json"],
                                cwd=source/"aether",env=env,text=True,timeout=20)
    ndk_env=json.loads(raw)
    if not isinstance(ndk_env,dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in ndk_env.items()):
        raise ValueError("Invalid cargo-ndk environment")
    allowed_prefix=("AR_","CC_","CXX_","CFLAGS_","CXXFLAGS_","RANLIB_","BINDGEN_EXTRA_CLANG_ARGS_",
                    "CARGO_NDK_SYSROOT_","CARGO_TARGET_")
    if any(k!="CLANG_PATH" and not k.startswith(allowed_prefix) for k in ndk_env):
        raise ValueError("Unexpected cargo-ndk environment entry")
    args_key="BINDGEN_EXTRA_CLANG_ARGS_"+under
    if args_key not in ndk_env:
        raise ValueError("Missing NDK bindgen environment")
    env.update(ndk_env)
    env["CLANG_PATH"]=str(clang)
    env[args_key]+=' -resource-dir="'+resource.as_posix()+'" -fno-color-diagnostics'
    env["RUSTFMT"]=shutil.which("rustfmt",path=env.get("PATH"))
    clang_target={"android-x86":"i686-linux-android26","android-armeabi-v7a":"armv7a-linux-androideabi26"}[plan["target"]]
    env["_CARGO_NDK_LINK_TARGET"]="--target="+clang_target
    env["_CARGO_NDK_LINK_CLANG"]=str(clang)
    cmake=output/"android-toolchain.cmake"
    cmake.write_text('set(ANDROID_ABI "'+plan["android_abi"]+'" CACHE STRING "" FORCE)\n'
                     'set(ANDROID_PLATFORM "android-26" CACHE STRING "" FORCE)\n'
                     'set(ANDROID_STL "c++_static" CACHE STRING "" FORCE)\n'
                     'set(BUILD_TESTING OFF CACHE BOOL "" FORCE)\n'
                     'include("'+(ndk/"build/cmake/android.toolchain.cmake").as_posix()+'")\n',encoding="utf-8")
    env["CMAKE_TOOLCHAIN_FILE_"+under]=str(cmake)
    env["CMAKE_GENERATOR"]="Ninja"
    env["CMAKE_BUILD_PARALLEL_LEVEL"]="2"
    plan["cargo"]=["cargo","build","--release","--locked","--offline","--bin","aether","--jobs","2","--target",plan["triple"]]
    plan["ndkEnvSource"]="cargo ndk-env; explicit Windows Clang resource directory; local rustfmt; Ninja"




def windows_arm64_llvm_plan(plan):
    if plan["target"]!="windows-arm64":
        raise ValueError("LLVM-MinGW alternative is limited to Windows ARM64")
    plan["triple"]="aarch64-pc-windows-gnullvm"
    plan["cargo"]=["cargo","build","--release","--locked","--offline","--bin","aether","--jobs","2","--target",plan["triple"]]
    plan["toolchain"]="local LLVM-MinGW UCRT / Rust gnullvm"
    return plan


def llvm_runtime_notices(llvm):
    """Preserve the actual bundled LLVM and MinGW runtime license texts."""
    paths=["LICENSE.TXT",
           "aarch64-w64-mingw32/share/mingw32/COPYING",
           "aarch64-w64-mingw32/share/mingw32/COPYING.MinGW-w64-runtime.txt",
           "aarch64-w64-mingw32/share/mingw32/COPYING.MinGW-w64.txt",
           "aarch64-w64-mingw32/share/mingw32/COPYING.winpthreads.txt",
           "aarch64-w64-mingw32/share/mingw32/COPYING.winstorecompat.txt"]
    parts=[b"LLVM-MinGW runtime licenses; corresponding source and redistribution review required.\n"]
    for name in paths:
        f=llvm/name
        if not f.is_file() or f.is_symlink() or f.stat().st_size>1024*1024:
            raise ValueError("Missing or invalid LLVM-MinGW license: "+name)
        text=f.read_bytes()
        if not text:raise ValueError("Empty LLVM-MinGW license")
        parts.extend([b"\n===== "+name.encode("ascii")+b" =====\n",text,b"\n"])
    return b"".join(parts)


def configure_windows_arm64_llvm(plan, output, source, llvm, env):
    """Configured and verified local toolchain only; no network or install."""
    if plan["target"]!="windows-arm64" or plan["triple"]!="aarch64-pc-windows-gnullvm" or not llvm.is_absolute():
        raise ValueError("Invalid LLVM-MinGW ARM64 build configuration")
    binary=llvm/"bin";sysroot=llvm/"aarch64-w64-mingw32"
    clang=binary/"aarch64-w64-mingw32-clang.exe";cpp=binary/"aarch64-w64-mingw32-clang++.exe"
    ar=binary/"llvm-ar.exe";ranlib=binary/"llvm-ranlib.exe"
    tools=[clang,cpp,ar,ranlib,binary/"clang.exe",binary/"llvm-readobj.exe",
           sysroot/"lib/libkernel32.a",sysroot/"lib/libc++.a",sysroot/"lib/libc++abi.a",
           sysroot/"lib/libunwind.a",sysroot/"lib/libwinpthread.a"]
    if any(not f.is_file() or f.is_symlink() for f in tools):
        raise ValueError("Incomplete LLVM-MinGW ARM64 toolchain")
    llvm_runtime_notices(llvm)
    if not shutil.which("ninja",path=env.get("PATH")) or not shutil.which("rustfmt",path=env.get("PATH")):
        raise ValueError("Local Ninja and rustfmt are required")
    subprocess.run(["rustfmt","--version"],env=env,check=True,capture_output=True,timeout=20)
    env["PATH"]=str(binary)+os.pathsep+env["PATH"]
    under=plan["triple"].replace("-","_")
    env["CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER"]=str(clang)
    for k,v in [("CC",clang),("CXX",cpp),("AR",ar),("RANLIB",ranlib)]:
        env[k+"_"+under]=str(v)
    env["CMAKE_GENERATOR"]="Ninja";env["CMAKE_BUILD_PARALLEL_LEVEL"]="2"
    env["BORING_BSSL_RUST_CPPLIB_"+under]="static:-bundle=c++"
    static_libs=llvm/"aarch64-w64-mingw32/lib"
    archives=[static_libs/name for name in ("libc++abi.a","libunwind.a","libwinpthread.a")]
    if not all(p.is_file() for p in archives):
        raise ValueError("Missing static LLVM-MinGW ARM64 runtime archives")
    env["CARGO_ENCODED_RUSTFLAGS"]="\x1f".join(["-C","target-feature=+crt-static"]+[arg for p in archives for arg in ("-C","link-arg="+p.as_posix())])
    env["CLANG_PATH"]=str(binary/"clang.exe")
    env["RUSTFMT"]=shutil.which("rustfmt",path=env.get("PATH"))
    probe=subprocess.run([str(clang),"-E","-v","-x","c","-"],input="",text=True,capture_output=True,check=True,env=env,timeout=20)
    (output/"clang-include-search.txt").write_text(probe.stderr,encoding="utf-8")
    section=probe.stderr.split("#include <...> search starts here:")[1].split("End of search list.")[0]
    dirs=[Path(v.strip()).resolve() for v in section.splitlines() if v.strip() and Path(v.strip()).is_dir()]
    if not dirs or any(not d.is_relative_to(llvm) for d in dirs):
        raise ValueError("Unexpected LLVM-MinGW include directory")
    env["BINDGEN_EXTRA_CLANG_ARGS_"+under]="--target=aarch64-w64-windows-gnu -nostdinc "+" ".join('-isystem "'+d.as_posix()+'"' for d in dirs)
    cmake=output/"windows-arm64-toolchain.cmake"
    cmake.write_text('set(CMAKE_SYSTEM_NAME Windows)\nset(CMAKE_SYSTEM_PROCESSOR ARM64)\n'
                     'set(CMAKE_C_COMPILER "'+clang.as_posix()+'")\n'
                     'set(CMAKE_CXX_COMPILER "'+cpp.as_posix()+'")\n'
                     'set(CMAKE_AR "'+ar.as_posix()+'")\n'
                     'set(CMAKE_RANLIB "'+ranlib.as_posix()+'")\n'
                     'set(OPENSSL_NO_ASM YES CACHE BOOL "" FORCE)\n'
                     'set(BUILD_TESTING OFF CACHE BOOL "" FORCE)\n',encoding="utf-8")
    env["CMAKE_TOOLCHAIN_FILE_"+under]=str(cmake)


def verify_llvm_arm64(binary, llvm, output):
    result=subprocess.run([str(llvm/"bin/llvm-readobj.exe"),"--file-headers","--coff-imports",str(binary)],
                          capture_output=True,check=True,text=True,timeout=30)
    (output/"pe-readback.txt").write_text(result.stdout,encoding="utf-8")
    if "IMAGE_FILE_MACHINE_ARM64 (0xAA64)" not in result.stdout:
        raise ValueError("Windows ARM64 PE readback mismatch")
    imports=re.findall(r"^\s*Name: ([^\r\n]+\.dll)\s*$",result.stdout,re.M|re.I)
    system_names={"kernel32.dll","bcryptprimitives.dll","ntdll.dll","ws2_32.dll","bcrypt.dll",
                  "advapi32.dll","ucrtbase.dll","userenv.dll","crypt32.dll","secur32.dll",
                  "iphlpapi.dll","dnsapi.dll","user32.dll","shell32.dll","ole32.dll"}
    if not imports or any(v.lower() not in system_names and not re.fullmatch(r"api-ms-win-(?:core|crt)-[a-z0-9-]+\.dll",v.lower()) for v in imports):
        raise ValueError("Unexpected non-system Windows ARM64 DLL import")
    return imports


def package(output, plan, source, binary, notice, pin, extra_notices=None):
    data=binary.read_bytes()
    if not data or len(data)>stage.MAX_EXPANDED:
        raise ValueError("Unexpected local binary size")
    stage.verify_binary(data,plan,plan["target"])
    # The static libc++ requirement is additionally checked using NDK readelf
    # before packaging; do not strip/modify an already reviewed binary.
    files={plan["entry"]:data,"LICENSES/aether-LICENSE.txt":(source/"LICENSE").read_bytes(),
           "LICENSES/THIRD-PARTY-NOTICES.txt":notice.read_bytes()}
    for name,payload in (extra_notices or {}).items():
        if name in files or not re.fullmatch(r"LICENSES/[A-Za-z0-9._-]+\.txt",name) or not isinstance(payload,bytes) or not payload:
            raise ValueError("Invalid additional runtime notice")
        files[name]=payload
    if not all(files.values()):
        raise ValueError("Missing notices")
    suffix=".zip" if plan["format"]=="pe" else ".tar.gz"
    archive=output/("local-warp-"+plan["target"]+suffix)
    if suffix==".zip":
        with zipfile.ZipFile(archive,"x",zipfile.ZIP_DEFLATED) as z:
            for name,payload in files.items():z.writestr(name,payload)
    else:
        import io
        with tarfile.open(archive,"x:gz") as t:
            for name,payload in files.items():
                info=tarfile.TarInfo(name);info.size=len(payload);info.mode=0o700 if name==plan["entry"] else 0o600
                t.addfile(info,io.BytesIO(payload))
    readback=stage.archive_files(archive,plan)
    if readback!=files:raise ValueError("Local archive readback differs")
    record={**plan,"sourceCommit":pin["sourceCommit"],"sourceSha256":pin["sha256"],
            "archive":archive.name,"archiveBytes":archive.stat().st_size,
            "archiveSha256":stage.digest(archive.read_bytes()),
            "files":{name:stage.digest(payload) for name,payload in files.items()}}
    (output/"candidate.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(record,indent=2))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target",choices=TARGETS)
    parser.add_argument("source_archive",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--ndk",type=Path)
    parser.add_argument("--llvm-mingw",type=Path,help="Existing verified UCRT LLVM-MinGW toolchain for Windows ARM64")
    parser.add_argument("--plan",action="store_true",help="Verify source and print build plan; never build")
    args=parser.parse_args()
    lock=json.loads(stage.LOCK.read_text(encoding="utf-8"))
    archive=args.source_archive.resolve(strict=True)
    pin=source_check(archive,lock);plan=build_plan(args.target)
    if args.llvm_mingw:
        windows_arm64_llvm_plan(plan)
        args.llvm_mingw=args.llvm_mingw.resolve(strict=True)
    if args.plan:
        print(json.dumps({**plan,"sourceSha256":pin["sha256"],"cargo_available":bool(shutil.which("cargo")),
                          "rustc_available":bool(shutil.which("rustc"))},indent=2));return
    if not args.output or args.output.exists() or args.output.is_symlink():
        parser.error("--output must be a new local directory")
    if not shutil.which("cargo") or not shutil.which("rustc"):
        raise SystemExit("Local Rust toolchain missing. No download attempted.")
    if plan["format"]=="pe" and os.name!="nt":
        raise SystemExit("Windows MSVC builds require a configured Windows host")
    output=args.output.resolve();source=output/"source"
    env=environment(plan,output,args.ndk)
    output.mkdir(parents=False);source.mkdir()
    extract_source(archive,source,pin["sourceCommit"])
    if plan["android_abi"] and os.name=="nt":
        configure_windows_ndk(plan,output,source,args.ndk,env)
    if args.llvm_mingw:
        configure_windows_arm64_llvm(plan,output,source,args.llvm_mingw,env)
    log=output/"build.log"
    cargo_lock=source/"aether/Cargo.lock"
    lock_digest=stage.digest(cargo_lock.read_bytes())
    run_checked(plan["cargo"],source/"aether",env,log)
    binary=output/"cargo-target"/plan["triple"]/"release"/plan["entry"]
    if plan["android_abi"]:
        prebuilt=args.ndk/"toolchains"/"llvm"/"prebuilt"
        candidates=list(prebuilt.glob("*/bin/llvm-readelf"+(".exe" if os.name=="nt" else "")))
        if len(candidates)!=1:raise ValueError("Unique NDK readelf required")
        result=subprocess.run([str(candidates[0]),"-d",str(binary)],capture_output=True,check=True,timeout=20,text=True)
        if "libc++_shared.so" in result.stdout:raise ValueError("Unexpected dynamic libc++ dependency")
    notice=output/"THIRD-PARTY-NOTICES.txt"
    run_checked([sys.executable,str(source/"third-party-notices.py"),"--target",plan["triple"],
                 "--output",str(notice)],source/"aether",env,log,timeout=180)
    if stage.digest(cargo_lock.read_bytes())!=lock_digest:
        raise ValueError("Pinned Cargo.lock changed during build or notice generation")
    extra_notices=None
    if args.llvm_mingw:
        plan["peImports"]=verify_llvm_arm64(binary,args.llvm_mingw,output)
        extra_notices={"LICENSES/LLVM-MinGW-RUNTIME.txt":llvm_runtime_notices(args.llvm_mingw)}
    package(output,plan,source,binary,notice,pin,extra_notices)

if __name__=="__main__":
    main()
