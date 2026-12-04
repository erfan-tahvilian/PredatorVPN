# Changelog

## v2.1.0

- **Connection reliability and diagnostics:** Bounded connection checks, network-change handling, clearer health indicators and privacy-filtered diagnostic exports. A successful tunnel HTTPS check is not a leak test.
- **Flexible routing and connection controls:** Quick connection modes, app-list transfer, domain and CIDR exceptions, LAN preferences, IPv4/IPv6 preferences, local HTTP proxy and upstream proxy checks.
- **Locations, accounts and traffic history:** Favorites, recent verified locations, preferred countries, account sorting, allowance alerts and local daily traffic and transfer-rate history.
- **Encrypted backup and update verification:** Transfer selected preferences and account addresses in encrypted backups without session tokens. Verify update file integrity; Android also checks APK identity and signing certificate.
- **Quick settings and multilingual interface:** Quick settings and English, Persian and Japanese interfaces, including Persian RTL. Some native dialogs, provider errors and detailed diagnostics remain untranslated.
- **Desktop workspace and startup options:** Optional compact window, startup preferences, keyboard shortcuts and localized tray controls. A desktop kill switch is not available.
- **Android integration:** Home widget, Quick Settings tile, TV directional navigation and system-managed Always-on VPN and Block connections without VPN.
- **Built-in WARP fallback:** Integrated companion engine on Windows, macOS, Linux and Android. No separate WARP client installation is needed.

**Current limits:** HTTP/1.1, HTTP/2 and HTTP/3 support authenticated connections and protocol-specific automatic fallback. Limited UDP uses authenticated CONNECT-UDP on the selected HTTP/3 edge, or a separate HTTP/2 session for H1/H2, on ports 80, 443, 3478, 8080, 8443 and 49152-65534, subject to provider acceptance. Other UDP is blocked except configured bypasses and the DNS relay. The built-in WARP H2 fallback carries TCP, not general UDP. Android lockdown is managed by the operating system. Dedicated desktop Kill Switch is deferred. Connectivity can vary by network and provider; this release does not certify leak prevention on every device. Existing screenshots may depict an earlier workspace.

## v2.0.2 - 2026-11-09

- Windows profile migration falls back to copy when rename is blocked (fixes EPERM startup crash when the previous profile folder is locked).
- Clearer handling when the VPN service API rejects the network location (HTTP 451); Guardian calls use the system proxy path when available.
- Keeps the 2.0.1 desktop sign-in helper, image CAPTCHA fallback, and macOS legacy-profile retirement.

## v2.0.1 - 2026-11-09

- Desktop account sign-in uses a browser-matching TLS helper so login and OAuth token exchange are accepted by the account provider (fixes HTTP 406 after verification).
- When the account provider requires an image CAPTCHA, sign-in falls back to the in-app CAPTCHA form and still completes token exchange with the TLS helper.
- Profile migration retires leftover legacy directories so macOS restarts after Command-Q no longer fail when both profile folders exist.
- Challenge recovery, cookie handling, and OAuth fallbacks for edge checks on desktop.

## v2.0.0 - 2026-11-06

- Redesigned desktop and Android interfaces.
- Ten accent palettes and refreshed connection controls.

## v1.0.3 - 2026-11-05

- Improved connection reliability when proxy-pass renewal is temporarily unavailable.
- Automatic, bounded recovery after unexpected Windows tunnel engine termination.
- Clearer Windows connection warnings that do not disclose destination traffic.

## v1.0.2 - 2026-10-31

- Theme-matched dialogs, app pickers and desktop tray surfaces.
- Stronger compatible ZIP and APK compression with full payload verification.
- Native GitHub source archives replace the redundant custom source archive; sing-box source and both checksum manifests remain available.

## v1.0.1 - 2026-10-31

### Package maintenance update

- Smaller Windows installers, macOS disk images and Linux AppImages with the complete application payload retained.

### Navigation maintenance update

- Open Overview at the top after selecting a location on desktop and Android.

### Release features

- Device-matched update notifications with direct downloads.
- One-time release highlights after installing a new version.
- Responsive Android location selection and connection during latency checks.
- Android back navigation through dialogs and Overview.
- Complete, versioned releases with only the latest binary downloads retained.

## v1.0.0 - 2026-10-11

### Maintenance update - 2026-10-29

- Improved service account service verification and sign-in reliability.
- Preserved email and authenticator verification during sign-in.

Initial release for Windows, macOS and Android.

