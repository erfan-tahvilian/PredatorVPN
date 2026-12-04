**Version 2.1.0:** See the [release page](https://github.com/erfan-tahvilian/PredatorVPN/releases/tag/v2.1.0) for published downloads. [Previous versions](https://github.com/erfan-tahvilian/PredatorVPN/releases) remain independently available.

<p align="center"><strong>English</strong> &nbsp; | &nbsp; <a href="README.fa.md">فارسی</a> &nbsp; | &nbsp; <a href="README.ja.md">日本語</a></p>

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo-light.png"><img src="assets/logo.png" width="152" alt="Predator VPN logo"></picture></p>

<p align="center">
  <img src="docs/readme/badge-version.svg" alt="Version 2.1.0" height="22">
  <img src="docs/readme/badge-windows.svg" alt="Windows: x64, x86 and ARM64" height="22">
  <img src="docs/readme/badge-macos.svg" alt="macOS: Intel and Apple Silicon" height="22">
  <img src="docs/readme/badge-linux.svg" alt="Linux: x64 and ARM64" height="22">
  <img src="docs/readme/badge-android.svg" alt="Android: ARM and x86" height="22">
</p>

<p align="center">
  <a href="#download"><strong>Download v2.1.0</strong></a> &nbsp; · &nbsp;
  <a href="#the-workspace">Explore the app</a> &nbsp; · &nbsp;
  <a href="#get-connected">Get connected</a> &nbsp; · &nbsp;
  <a href="#support-the-project">Support the project</a>
</p>

**A familiar workspace for a more private connection.** Predator VPN brings system VPN, app-based routing and connection controls to your desktop and phone, with English, Persian (RTL) and Japanese interfaces and light, dark and system appearance.

**v2.1.0** expands routing, diagnostics, connection reliability and interface controls, and includes built-in WARP fallback.

## PredatorVPN

### What's new in v2.1.0

- **Connection reliability and diagnostics:** Bounded connection checks, network-change handling, clearer health indicators and privacy-filtered diagnostic exports. A successful tunnel HTTPS check is not a leak test.
- **Flexible routing and connection controls:** Quick connection modes, app-list transfer, domain and CIDR exceptions, LAN preferences, IPv4/IPv6 preferences, local HTTP proxy and upstream proxy checks.
- **Locations, accounts and traffic history:** Favorites, recent verified locations, preferred countries, account sorting, allowance alerts and local daily traffic and transfer-rate history.
- **Encrypted backup and update verification:** Transfer selected preferences and account addresses in encrypted backups without session tokens. Verify update file integrity; Android also checks APK identity and signing certificate.
- **Quick settings and multilingual interface:** Quick settings and English, Persian and Japanese interfaces, including Persian RTL. Some native dialogs, provider errors and detailed diagnostics remain untranslated.
- **Desktop workspace and startup options:** Optional compact window, startup preferences, keyboard shortcuts and localized tray controls. A desktop kill switch is not available.
- **Android integration:** Home widget, Quick Settings tile, TV directional navigation and system-managed Always-on VPN and Block connections without VPN.
- **Built-in WARP fallback:** Integrated companion engine on Windows, macOS, Linux and Android. No separate WARP client installation is needed.

**Current limits:** HTTP/1.1, HTTP/2 and HTTP/3 support authenticated connections and protocol-specific automatic fallback. Limited UDP uses authenticated CONNECT-UDP on the selected HTTP/3 edge, or a separate HTTP/2 session for H1/H2, on ports 80, 443, 3478, 8080, 8443 and 49152-65534, subject to provider acceptance. Other UDP is blocked except configured bypasses and the DNS relay. The built-in WARP H2 fallback carries TCP, not general UDP. Android lockdown is managed by the operating system. Dedicated desktop Kill Switch is deferred. Connectivity can vary by network and provider; this release does not certify leak prevention on every device. Existing screenshots may depict an earlier workspace.

Sign in with a service account to get started. Service eligibility, availability and data allowances apply. Predator VPN is an independent client and is not affiliated with the external service provider.

<a name="download"></a>

## 📥 Download

**v2.1.0** · [Release notes & all files](https://github.com/erfan-tahvilian/PredatorVPN/releases/tag/v2.1.0) · [SHA-256 checksums](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/SHA256SUMS.txt)

Choose the package that matches your operating system and processor. Installers and portable archives are available for desktop; Android packages are signed APKs.

Desktop installers, macOS disk images and Linux AppImages use compact packaging while retaining the complete application and VPN engine. Portable ZIP archives can be larger.

<p align="center">
  <a href="https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-x64.exe"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/download-windows-dark.svg"><img src="docs/readme/download-windows-light.svg" width="300" alt="Windows x64 installer"></picture></a> &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-macOS-arm64.dmg"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/download-macos-dark.svg"><img src="docs/readme/download-macos-light.svg" width="300" alt="macOS Apple Silicon"></picture></a>
</p>
<p align="center">
  <a href="https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-x86_64.AppImage"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/download-linux-dark.svg"><img src="docs/readme/download-linux-light.svg" width="300" alt="Linux x64 AppImage"></picture></a> &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-arm64-v8a.apk"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/download-android-dark.svg"><img src="docs/readme/download-android-light.svg" width="300" alt="Android ARM64 APK"></picture></a>
</p>

Quick downloads for common devices. **Every supported architecture is listed below.**

<!-- predatorvpn-downloads:start -->

| Platform | Processor | Packages | Best fit |
| :--- | :---: | :--- | :--- |
| **Windows**<br><sub>Windows 10+</sub> | **x64** | [![Windows setup x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-x64-setup.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-x64.exe) &nbsp; [![Windows portable x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-x64-portable.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-x64.zip) | Most Intel / AMD PCs |
|  | **x86** | [![Windows setup x86](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-x86-setup.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-x86.exe) &nbsp; [![Windows portable x86](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-x86-portable.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-x86.zip) | 32-bit Windows PCs |
|  | **ARM64** | [![Windows setup ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-arm64-setup.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-arm64.exe) &nbsp; [![Windows portable ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Windows-arm64-portable.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Windows-arm64.zip) | Windows 11 on ARM |
| **macOS**<br><sub>macOS 13+</sub> | **Apple Silicon** | [![macOS dmg Apple Silicon](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/macOS-arm64-dmg.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-macOS-arm64.dmg) &nbsp; [![macOS zip Apple Silicon](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/macOS-arm64-zip.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-macOS-arm64.zip) | M-series Macs |
|  | **Intel x64** | [![macOS dmg Intel x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/macOS-x64-dmg.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-macOS-x64.dmg) &nbsp; [![macOS zip Intel x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/macOS-x64-zip.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-macOS-x64.zip) | Intel-based Macs |
| **Linux**<br><sub>64-bit desktop</sub> | **x64** | [![Linux appimage x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-x64-appimage.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-x86_64.AppImage) &nbsp; [![Linux deb x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-x64-deb.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Linux-x64.deb) &nbsp; [![Linux rpm x64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-x64-rpm.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Linux-x64.rpm) | Intel / AMD Linux desktops |
|  | **ARM64** | [![Linux appimage ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-arm64-appimage.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-aarch64.AppImage) &nbsp; [![Linux deb ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-arm64-deb.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Linux-arm64.deb) &nbsp; [![Linux rpm ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Linux-arm64-rpm.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Linux-arm64.rpm) | 64-bit ARM Linux desktops |
| **Android**<br><sub>Android 8+</sub> | **ARM64** | [![Android apk ARM64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Android-arm64-v8a-apk.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-arm64-v8a.apk) | Most current Android phones |
|  | **Universal** | [![Android apk Universal](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Android-universal-apk.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-universal.apk) | All supported architectures; larger file |
|  | **ARMv7** | [![Android apk ARMv7](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Android-armeabi-v7a-apk.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-armeabi-v7a.apk) | 32-bit ARM devices |
|  | **x86_64** | [![Android apk x86_64](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Android-x86_64-apk.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-x86_64.apk) | 64-bit Intel devices / emulators |
|  | **x86** | [![Android apk x86](https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/readme/download-badges/Android-x86-apk.svg)](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/PredatorVPN-2.1.0-Android-x86.apk) | 32-bit Intel devices / emulators |

<!-- predatorvpn-downloads:end -->

**Requirements:** Windows 10+ for x64/x86 or Windows 11 for ARM64; macOS 13+; a current 64-bit Linux desktop with a system keyring and polkit; Android 8+ with a current Android System WebView. Architecture-specific APKs are smaller; choose Universal if you are unsure.

<details>
<summary><strong>Before you install: package trust & verification</strong></summary>

Compare your download's SHA-256 hash with [SHA256SUMS.txt](https://github.com/erfan-tahvilian/PredatorVPN/releases/latest).

- **Windows:** Packages are currently unsigned. System VPN requires administrator access.
- **macOS:** Packages are ad-hoc signed and are not notarized. Verify your download before approving first launch in **System Settings → Privacy & Security → Open Anyway**.
- **Linux:** System VPN uses polkit authorization. Keep your desktop keyring unlocked so accounts can be saved securely.
- **Android:** APK updates use the project's persistent signing identity. See the [public signing certificate fingerprint](android/signing-certificate.sha256).

</details>

<a name="the-workspace"></a>

## 🖥️ The workspace

A focused overview of your connection, chosen location, monthly data allowance and session activity.

**Your accounts, one workspace.** Save multiple service accounts, choose the active account and switch automatically when a confirmed allowance is exhausted. One account carries the connection at a time. Last-session traffic and cumulative device totals remain available after you disconnect or restart. Available on Windows, macOS, Linux and Android.

A clear connection dashboard, multi-account management, allowances and network details in light and dark appearance.


<p align="center">
  <img src="docs/readme/workspace-v205-cinematic.png" width="1440" alt="Predator VPN desktop and mobile interfaces in a cinematic laptop and phone showcase.">
</p>
<a name="traffic-on-your-terms"></a>

## 🔀 Traffic on your terms

Decide which applications use the VPN. Split tunneling offers two routing modes, with a searchable app picker and application icons.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/readme/routing-dark-mobile.svg">
  <source media="(max-width: 600px)" srcset="docs/readme/routing-light-mobile.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/routing-dark.svg">
  <img src="docs/readme/routing-light.svg" width="1440" loading="lazy" alt="Only selected: selected apps use the VPN and other apps connect directly. Exclude selected: selected apps connect directly and other apps use the VPN.">
</picture>

Desktop routing follows application process names; macOS includes app helper processes. Linux app discovery uses desktop launchers; sandboxed or wrapper-launched apps may require entering their actual process names manually. Android routing follows application packages. Local network access is configurable; explicit routing exceptions may bypass the tunnel. See [network support](#network-support) for protocol coverage.

Update checks start when the app opens and refresh when it returns to the foreground. New stable releases appear with a direct download matched to your device. Release highlights appear once after each update. On Android, location checks run without blocking location selection or connecting, and Back returns to Overview before leaving the app.

### More ways to stay in control

| Find your connection | Make it your own |
| :--- | :--- |
| **🌍 Location choice** - use a recommended endpoint or choose a country manually. | **💾 Saved preferences** - settings, downloaded locations and your preferred location order persist between sessions. |
| **⚡ Latency checks** - measure an HTTPS response through the authenticated VPN tunnel for one location or all locations; sort by real delay or name. | **⚙️ Connection options** - use system VPN or a local SOCKS5 proxy, with HTTP / SOCKS5 upstream support. |
| **📊 At-a-glance activity** - view connection statistics and export diagnostic logs. | **🔐 Local credential protection** - encrypted session storage, configurable DNS and service account email verification and authenticator codes. |

**Android:** Connect or disconnect from Quick Settings, with an active-state tile and persistent notification controls. **Desktop:** Keep Predator VPN available in the system tray when its window is closed.

<a name="get-connected"></a>

## 🚀 Get connected

### 1. Install for your device

<details open>
<summary><strong>Windows</strong></summary>

Run the installer, or extract the **complete** portable ZIP and launch **Predator VPN.exe**. Approve the administrator request for system VPN.

</details>

<details>
<summary><strong>macOS</strong></summary>

Open the DMG and drag **Predator VPN** into **Applications**, or extract the complete app bundle from the ZIP. If Gatekeeper blocks first launch, verify the download and approve it in **System Settings → Privacy & Security → Open Anyway**. System VPN requests administrator authorization when connecting.

</details>

<details>
<summary><strong>Android</strong></summary>

Install the APK and allow installation from your browser or file manager when prompted. Approve the system VPN request on your first connection. Allow notifications to keep connection controls visible.

After signing in and approving the first VPN connection, edit your Quick Settings panel and add **Predator VPN**. Tap the tile to connect or disconnect; its highlighted state indicates an active connection.

</details>

<details>
<summary><strong>Linux</strong></summary>

Choose **DEB** for Debian/Ubuntu or **RPM** for Fedora and compatible distributions. For a standalone package, make the **AppImage** executable and launch it. Use a current desktop with a Secret Service keyring, polkit and a working authorization agent. Approve the polkit request when connecting; the interface itself runs without root access.

</details>

### 2. Sign in, choose a location and connect

A valid existing account with the external connection service is required. This project does not offer account registration.

1. Open **My account** and sign in with your service account.
2. Enter the email verification or authenticator code if requested.
3. Choose a location and press the connect button.

Add additional accounts in **My account** and use **Use account** to choose one. Keep **Automatic switching** enabled to move to another saved account when the active account has no data remaining. Allowances are checked separately; saving accounts does not combine them into one subscription.

Press the connect button again to disconnect. On desktop, use **Quit** from the tray to exit the app completely. On Android, the connection stays active in the background.

<details>
<summary><strong>Connect an application through the local proxy</strong></summary>

Enable **Proxy-only mode** in Settings. Configure your application to use `socks5h://127.0.0.1:1080`, or your chosen port. Only applications configured to use this proxy are covered; system routes stay unchanged.

Keep the default loopback binding unless you intend to share the proxy on a trusted network. Binding to all interfaces exposes an unauthenticated proxy to that network.

</details>

<a name="network-support"></a>

## 🌐 Network support

Predator VPN is an independent client built on third-party VPN infrastructure, with connections carried by remote VPN edge servers. Account eligibility, regional availability and data allowances are determined by the service.

| Supported | Boundaries to know |
| :--- | :--- |
| TCP and DNS through the tunnel; limited UDP subject to provider acceptance | General application UDP, including browser QUIC and gaming, is not yet qualified. |
| HTTP/1.1, HTTP/2 over TLS or HTTP/3 over QUIC between Predator VPN and the edge | HTTP/3 requires outbound UDP. Automatic selects a path using certificate-verified HTTPS checks; protocol choice does not guarantee sustained download speed. |
| Configurable tunneled DNS and upstream proxies | Local network traffic and apps routed directly bypass the tunnel. |
| App-based routing and proxy-only connections | A persistent kill switch is not available. |


Service verification happens before account authentication. A service verification error does not, by itself, mean your password is incorrect. When reporting a sign-in problem, include the exact error and your operating system; never share passwords, verification codes or session tokens.

<a name="built-in-the-open"></a>

## 🛠️ Built in the open

Predator VPN is licensed under the **[GNU General Public License, version 3 or later](LICENSE)** across Windows, macOS, Linux and Android. See the [copyright notice](COPYRIGHT). Independent dependencies retain their original licenses and notices.

| For developers | For contributors |
| :--- | :--- |
| [Build from source](BUILDING.md) - platform prerequisites and build instructions. | [Report a problem](https://github.com/erfan-tahvilian/PredatorVPN/issues) - include your OS, architecture and steps to reproduce. |
| [Changelog](CHANGELOG.md) - release history. | [Release notes](RELEASE_NOTES.md) - installation and release information. |

Remove account details, tokens, IP addresses and other sensitive information before sharing diagnostic logs.

<details>
<summary><strong>Third-party software & corresponding source</strong></summary>

- **sing-box** - GPL-3.0-or-later with its upstream naming condition. The exact corresponding source is included as [sing-box-1.12.0-source.tar.gz](https://github.com/erfan-tahvilian/PredatorVPN/releases/download/v2.1.0/sing-box-1.12.0-source.tar.gz). See the [notice](licenses/sing-box-NOTICE.txt) and [source build instructions](https://sing-box.sagernet.org/installation/build-from-source/).
- **Wintun** - redistributed under the license included with Windows packages. See [Wintun](https://www.wintun.net/).
- **Electron, Chromium, Node.js and npm dependencies** - notices are included in desktop distributions. Native Android dependency notices are included in APK assets.
- **HTTP/3 transport** - quic-go, qpack and Go dependencies retain their MIT/BSD notices. See the [transport notice](licenses/http3-NOTICE.txt).
- **flag-icons** - MIT; see the [license notice](licenses/flag-icons-MIT.txt).

</details>

<a name="support-the-project"></a>

## 🧡 Support the project

Help sustain Predator VPN's development and maintenance.

<a href="https://buymeacoffee.com/ErfanTahvilian">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/support-dark.svg">
    <img src="docs/readme/support-light.svg" width="288" alt="Support Predator VPN on Buy Me a Coffee.">
  </picture>
</a>

<details>
<summary><strong>Support with cryptocurrency</strong></summary>

**Tron · TRX**

```text
TL8WyZLLGu8UraHAT8dCoeMsnzGpX2oAYn
```

**Binance Coin · BNB · BEP20**

```text
0xeC4F61F21238685cC842bC236D86684e5fc2Bc57
```

**Bitcoin · BTC**

```text
bc1q2y9m8y02fqgsr4c6533duwmqtmrhadc8k8mkt4
```

</details>

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/readme/signature-dark-mobile.svg">
  <source media="(max-width: 600px)" srcset="docs/readme/signature-light-mobile.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/signature-dark.svg">
  <img src="docs/readme/signature-light.svg" width="1440" alt="Predator VPN. Made for your freedom.">
</picture>

[Exact release source and dependency source](SOURCES.md).
