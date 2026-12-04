# Bundled WARP build inputs

These archives preserve the reviewed engine source and four architecture-specific
builds. All original notices in the engine archives and source archive are
retained verbatim. The exact source tree was checked against its pinned Git
commit (2,230 blobs, no missing files or submodules). Seven other engine archives
are fetched from their pinned release during CI; the four local archives are
used directly, with their original offline build records.

The source archive contains the license, Cargo manifests and lockfile, upstream
build workflows, vendored transport source and notice generator. Build tooling
for the four additional architectures is in scripts/build-warp-local.py.
The local builds used Rust 1.100.1, MSVC for Windows x86, Android NDK
28.0.13004108 and cargo-ndk 4.1.2 for Android, and LLVM-MinGW 20260616 UCRT
for Windows ARM64. Fetch exact locked dependencies before rebuilding offline.
The source archive is included as a separate versioned release asset.

The reviewed hashes establish source and package identity only. They are not
a certification of live provider connectivity, arbitrary UDP transport,
or leak prevention.
