# Building Predator VPN

## Prerequisites

- Node.js 22 or later.
- Git and network access.
- A compatible native Windows, macOS or Linux build host.
- Go 1.26 or later for the desktop HTTP/3 transport.

Release builds use the npm lockfile. Build output is written to `dist/`.

## Windows

```powershell
npm ci
node scripts/prepare-electron.cjs
npm run engine
cd desktop/h3
go test ./...
$env:GOARCH="amd64" # 386 for x86, arm64 for ARM64
$env:CGO_ENABLED="0"
go build -trimpath -ldflags "-s -w" -o ../../engine/x64/fox-h3.exe .
cd ../..
npm test
npm run check
npm start
npm run dist
```

Match the helper output directory to the selected target (`engine/x64`, `engine/ia32` or `engine/arm64`). HTTP/3 uses TLS-verified QUIC streams; Automatic mode falls back to HTTP/2 when UDP is unavailable. A TCP upstream proxy requires HTTP/2.

Set `FOX_TARGET_ARCH` to `x64`, `ia32` or `arm64` before preparing dependencies and building. Run smoke and engine checks on a compatible host. The CI matrix uses x64 Windows hosts for x64/x86 and a native Windows ARM64 host for ARM64.

Run the development shell as Administrator to test system VPN, or use proxy-only mode.

The engine preparation script downloads sing-box 1.12.0 and verifies its GitHub release SHA-256 digest. Wintun 0.14.1 is verified against a pinned checksum. Packaging validates matching PE architectures.

Windows x86 uses Electron 43.7.9; x64 and ARM64 use Electron 44.7.0. Electron 44 does not provide Windows x86 packages. See [Electron platform support](https://www.electronjs.org/blog/electron-43-0).

## macOS

Build on the matching native Intel or Apple Silicon host:

```sh
npm ci
npm run engine:mac
(cd desktop/h3 && go build -trimpath -ldflags "-s -w" -o ../../engine/mac/$(node -p "process.arch")/fox-h3 .)
npm test
npm run check
node scripts/validate-engine.cjs
npm run smoke
npm run dist:mac
node scripts/validate-mac-package.cjs
```

CI uses `macos-15-intel` for x64 and `macos-15` for ARM64. Packages include the matching Mach-O engine and are ad-hoc signed unless release signing credentials are configured.

The app remains unprivileged. A separate engine requests administrator authorization to manage utun routing. Its supervisor stops the engine when the app exits. Split tunneling uses process names.

## Linux

Build on native x64 or ARM64 Linux with Node 22+, Go 1.26+, Ruby/fpm, rpm tooling and the desktop libraries required by Electron. See `.github/workflows/linux.yml` for the reproducible Ubuntu dependency set.

```sh
npm ci
npm run engine:linux
(cd desktop/h3 && go build -trimpath -ldflags "-s -w" -o ../../engine/linux/$(node -p "process.arch")/fox-h3 .)
npm test
npm run check
npm run smoke
npm run dist:linux
node scripts/validate-linux-package.cjs
```

Packages are AppImage, DEB and RPM. A Secret Service keyring is required; the application rejects Electron's insecure `basic_text` storage backend. `pkexec` authorizes the separate sing-box supervisor, while Electron remains unprivileged. Linux integration CI opens and closes a real TUN adapter without changing the runner's default route, and exercises encrypted account storage with a real session keyring. Desktop launchers supply application names and icons; wrapper-launched Flatpak/Snap apps may need manual process names.

## Architecture

The Electron main process owns authentication, encrypted storage, network streams and engine lifecycle. The sandboxed renderer has no Node.js access. A restricted preload interface exposes validated actions.

Electron `safeStorage` protects session credentials and proxy passwords using Windows DPAPI, macOS Keychain or a Linux Secret Service keyring. The account password is never persisted.

The local SOCKS5 bridge carries authenticated CONNECT streams over HTTP/1.1, HTTP/2 or HTTP/3 on Windows, macOS, Linux and Android. The desktop HTTP/3 helper receives credentials through its private stdin pipe and accepts only authenticated loopback connections. DNS uses the configured tunneled resolver. Provider-limited application UDP uses authenticated CONNECT-UDP on the selected H3 edge, or a separate H2 session for H1/H2. Unsupported ports remain blocked; HTTP/3 transport alone does not establish general UDP support. Local/private traffic, excluded applications and control-plane requests may use the direct network according to the active configuration. LAN proxy access requires the configured authentication policy; default binding is loopback only.

## Verification

`npm test` exercises authentication, token lifecycle, fragmented SOCKS5 handshakes and real local TLS/HTTP2 CONNECT fixtures.

`npm run smoke` verifies renderer isolation, navigation, appearance and application startup using isolated profiles. Reports and screenshots are written to `test-results/`.

Platform CI validates generated engine configurations, packaged resources and binary architectures. macOS CI also exercises privileged utun creation and cleanup without changing the runner's default route.


## Android

Build on Linux with Go 1.26.9, JDK 17, Node.js and the Android SDK. The project uses Gradle 8.11.1, Android Gradle Plugin 8.10.1, SDK 36, Build Tools 35.0.0 and NDK 28.0.13004108. Minimum Android version is API 26.

Install the required SDK components:

```sh
sdkmanager 'platforms;android-36' 'build-tools;35.0.0' 'ndk;28.0.13004108'
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.0.13004108"
```

Prepare the combined native library:

```sh
cd android/core
go mod download
go test -race -timeout 90s ./mobile
go install github.com/sagernet/gomobile/cmd/gomobile
go install github.com/sagernet/gomobile/cmd/gobind
export PATH="$(go env GOPATH)/bin:$PATH"
gomobile init
mkdir -p ../app/libs
gomobile bind -target android -androidapi 26 -javapkg=com.foxvpn.nativebridge -libname=foxvpn -trimpath -tags with_gvisor,with_clash_api,with_conntrack -ldflags '-X github.com/sagernet/sing-box/constant.Version=1.12.0 -s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384' -o ../app/libs/foxvpn.aar ./mobile github.com/sagernet/sing-box/experimental/libbox
cd ../..
node scripts/prepare-android.cjs
node scripts/android-notices.cjs
android/gradlew -p android :app:assembleRelease :app:lintRelease
python scripts/validate-android.py
```

The build produces unsigned release APKs for arm64-v8a, armeabi-v7a, x86_64, x86 and all four ABIs in a universal APK. Sign release APKs with a persistent project signing key. Never distribute unsigned APKs or substitute the debug certificate.

The project release workflow builds and tests APKs in CI, then signs them locally on the maintainer's Windows computer using `scripts/sign-android.ps1 -RunId <successful-run-id>`. The private key and its DPAPI-protected password remain in the ignored local tools directory. The public certificate SHA-256 fingerprint is recorded in `android/signing-certificate.sha256`.

### Android packaging

Release APKs compress native libraries and extract them at installation time (`useLegacyPackaging true`). This packaging was confirmed on a Daria Bond II after its installer rejected the previous direct-mapped APKs. Native 64-bit libraries retain 16 KB ELF load-segment alignment. CI validates all ABIs; published signed packages are also checked by the manual API 36 installation workflow.

### Android runtime

Android uses a permission-protected `VpnService`, the same HTML interface with a mobile layout, and one native Go library containing the authentication/HTTP2 bridge and sing-box libbox. The WebView loads packaged HTTPS assets only; it cannot browse external pages or read local files. Named actions cross the native bridge. Android Keystore protects local session encryption keys.

Split tunneling excludes Android package names through the platform VPN builder. Quick Settings and the foreground notification read the core connection state. VPN consent is required before the first system connection. The debug-only integration service creates a real TUN interface without changing the default route; it is excluded from release APKs.

The Android service selects the gVisor userspace TCP stack before starting libbox. The application's UID is excluded from VPN routing; using kernel TCP in the mixed stack can send its replies outside the TUN on affected Android devices. Debug builds expose native engine diagnostics through the `PredatorVPNEngine` logcat tag. Release builds do not emit those traffic logs.

Predator VPN application code on Windows, macOS and Android is licensed under [GPL-3.0-or-later](LICENSE). Independent dependency notices and licenses are preserved. The native library's dependency notices and exact module versions are included in APK assets; Go dependencies are pinned in `android/core/go.mod` and `go.sum`.

## Bundled WARP release qualification (2.1.0)

The local preview may omit WARP; no external WARP installation or runtime engine
download is supported. Official build workflows set
PREDATOR_REQUIRE_BUNDLED_WARP=1 and fail closed unless all eleven native
targets are qualified. Local-build previews are separate from release qualification:
the candidate-source and preview inventories cannot authorize distribution.
Windows ARM64 can also use an explicitly provisioned and verified LLVM-MinGW
UCRT toolchain with the Rust aarch64-pc-windows-gnullvm target. A locally built
candidate must pass native architecture and runtime dependency inspection. The release corresponding-source and qualified payload pins remain
unapproved.

Inspect an existing archive offline with
python scripts/stage-warp-engine.py TARGET PATH_TO_PINNED_ARCHIVE. This creates
a candidate only; it is not permitted in production. Review the exact binary,
architecture, executable behavior, license and complete corresponding source
before recording the independently reviewed qualifiedFiles digests and
correspondingSource pin in the engine lock. The corresponding source pin records
the actual source commit, asset name, byte size, SHA-256 and approved HTTPS
origin. Do not edit a generated manifest to approve a candidate. Only qualified
staging with an exact lock match can produce a distribution bundle. The
--qualified staging option is inert without the reviewed pins.

After a legitimate lock update, regenerate and check Android's compiled pins
with python scripts/generate-android-warp-pins.py and
python scripts/generate-android-warp-pins.py --check. The desktop package
verifiers and the Android APK validator check the actual bundled binary and
notices against the lock. The publication workflow includes the corresponding
source archive only after verifying its exact size and hash.

The pinned MASQUE HTTP/2 mode is TCP-only; SOCKS UDP ASSOCIATE does not prove
general UDP transport. Native protection and provider interoperability remain
separate acceptance gates. Do not publish preview packages.

### Local WARP preview (not distributable)

The CP61 lock records the reviewed source archive and exact preview inventories
for all seven validated upstream candidates (Windows x64, Android arm64-v8a and x86_64, Linux x64 and arm64, macOS x64 and arm64). These are not
the release qualification pins. Stage a local preview using
python scripts/stage-warp-preview.py TARGET PATH_TO_REVIEWED_SOURCE_ARCHIVE
after the ordinary pinned archive staging step. Set
PREDATOR_LOCAL_WARP_PREVIEW=1 only in the local development build environment.
Use a clearly labelled local output directory; do not upload these binaries.
The manifest explicitly retains distributionApproved=false and the release
validators reject it. Android's generated pins must be refreshed before the
native AAR is built. No external runtime installation is needed for either
preview. Provider connectivity and physical Android testing remain outstanding.

### Missing WARP targets (offline local build)

Use python scripts/build-warp-local.py TARGET PATH_TO_REVIEWED_SOURCE_ARCHIVE --plan
to verify the pinned source and print the toolchain plan for Windows ia32,
Windows arm64, Android x86, or Android armeabi-v7a. The latter upstream
archive was rejected for ELF 16 KiB alignment. To actually build, provision
the corresponding Rust target, local dependency cache, MSVC toolchain for
Windows or cargo-ndk and an existing Android NDK r28+ for Android, then
replace --plan with --output NEW_DIRECTORY (and --ndk ABSOLUTE_NDK_PATH on
Android). On Windows, Android builds also need local Ninja, libclang, and the
Rustfmt component matching the installed Rust toolchain. The builder uses
cargo ndk-env for the target linker environment and the real NDK clang.exe
and resource headers. It does not patch BoringSSL or Cargo.lock. Cargo operates with --locked --offline; no tool installation or
network fetch is attempted by the script. It verifies architecture, 16 KiB
alignment, static libc++ dependency on Android, and emits original notices
and a candidate inventory. These locally built archives must be independently
reviewed and pinned before packaging; they cannot satisfy release approval
on their own.

For the alternative Windows ARM64 build, supply --llvm-mingw ABSOLUTE_PATH
with a verified UCRT LLVM-MinGW distribution, the matching local Rust GNU LLVM
target, Ninja, libclang, Rustfmt and a cached Cargo.lock dependency graph.
The script requires static non-system runtime archives, checks PE imports, and
preserves the LLVM-MinGW runtime notices. No external runtime installer is used.
Native ARM64 execution and provider acceptance are still required.

Native guard session recovery now writes an ownership/transition record
before native mutations. The root-owned Linux/macOS journal and isolated
Windows HKLM journal, WFP ownership inventory and protected session lease
have local fixture coverage. Production Windows service, installer integration,
actual elevated ACL and packet leak validation remain prerequisites. Never treat
a recovered tunnel-stage policy as proof that traffic is blocked or that a VPN
is connected.


### Windows owned process containment

The Windows package includes predator-supervisor.exe for its exact PE target.
The Windows builder compiles it from desktop/h3/cmd/windows-supervisor using
the cached Go modules with GOPROXY=off and GOTOOLCHAIN=local. It atomically
assigns each TUN or bundled WARP process to an unnamed Windows Job Object at
creation, with kill-on-close and an explicit parent lifetime pipe. Only fixed
app-owned executable paths are accepted. No external supervisor installation
or extra elevation is introduced. Normal disconnect closes the pipe and waits
for verified empty-job completion; an unknown exit requires cleanup recovery.
This process containment alone is not a Kill Switch.

Run go test -mod=readonly ./... in desktop/h3 on a Windows host. For a matching
native Node architecture, node scripts/test-windows-supervisor.cjs
PATH_TO_BUILT_SUPERVISOR runs the actual native supervisor against harmless
temporary child processes and a loopback-only SOCKS fixture. It does not
activate the real tunnel, WARP provider or Windows firewall.
