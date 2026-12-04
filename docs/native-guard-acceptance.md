# Native Kill Switch ? qualification and release gate (CP68)

The Windows service, guarded connection coordinator and UI are implemented as
a local candidate. The qualification inventory intentionally contains no
approved architectures. A candidate is not a verified leak-prevention feature.

## Reproducible candidate build (CP69)
- Build guard-journal.cpp with MSVC C++17 /MT; build kill-switch-check.cpp
  with PREDATOR_GUARD_SERVICE_CANDIDATE. Run only the non-mutating self-tests
  on the development machine.
- Compile desktop/h3/cmd/windows-guard-watchdog with Go 1.26 offline, embedding
  SHA-256 digests of the two exact native helpers using linker -X values
  main.journalSHA256 and main.wfpSHA256. Check machine type and file digests.
- All three Windows candidate architectures compile offline using
  scripts/build-windows-guard-candidate.ps1. ARM64 uses the generated
  declarations from an explicitly selected local SDK, and 84 size, alignment
  and offset assertions against the x64 SDK reference. ARM64 is not executed.
- Never put unqualified guard-worker or watchdog binaries into the distributable
  application. The installed qualification inventory and service must both
  be verified before the GUI can expose native protection.

## Required isolated acceptance
1. Use a disposable Windows VM with console access and snapshot/rollback,
   an independent network observer, and Administrator rights. Do not use
   a remote development host whose access would be interrupted by WFP.
2. Verify protected install paths and SCM ACL before any elevated execution.
   Register/start/stop/delete only the exact candidate service in isolation.
   Prove installer upgrade/uninstall fails safely on retained or uncertain
   firewall state, and never invokes an untrusted executable. CP69 adds a
   read-only SCM/registry gate in installer initialization and uninstallation.
   Explicit disable inside a qualified app removes its exact verified rules,
   closes its lease, unregisters the verified service and clears only an empty
   journal. The installer will not invoke an old executable or remove rules.
   Native installation, maintenance, race/rollback and upgrade tests remain required.
3. Exercise default-off, standard and advanced modes. Observe packets on
   physical interfaces for TCP, UDP, IPv4, IPv6, DNS, already-open flows,
   alternate interfaces, sleep/resume and network changes.
4. Force termination of GUI, engine, supervisor and service separately.
   Confirm retained bootstrap policy and journal transitions independently.
   Include lost acknowledgements and concurrent/abandoned lease cases.
5. Test cold boot and pre-BFE traffic. Persistent WFP filters alone do not
   prove that the boot interval is protected.
6. Confirm explicit disable with exact owned-rule readback; unknown rules
   must never be guessed or deleted. Test failed installation and rollback.
7. Prove a protected authenticated bootstrap after restart/expiry. CP68
   intentionally retains the block if a fresh authenticated pass cannot be
   obtained without opening an unguarded path. CP69 stores a scoped VPN pass
   and exact resolved plan in the existing OS-encrypted vault, for restart
   recovery only when it is still valid and the native bootstrap matches.
   No portable backup or renderer data contains the pass. WARP and routing
   exceptions are currently incompatible with guarded mode.
8. Repeat on each supported Windows architecture. Linux nftables/macOS PF
   remain separate unqualified native candidates; Android uses its system
   VPN lockdown mechanism and requires device acceptance independently.

Only after independent evidence exists should the reviewed per-architecture
qualification record be updated. No environment override or fixture is
sufficient. Do not equate successful compilation with packet-level proof.


## CP70 Unix lifecycle candidates

The root-side Unix coordinator shares DesktopGuardSession with Windows.
It checks independent native namespace and root-owned journal inventories,
uses distinct successor ownership, and reconciles a two-stage crash only
when the recorded manifests match. It prefers a verified bootstrap block
and never recovers a tunnel permit as a healthy connection. A missing
session record cannot hide orphaned native rules or owner metadata.
Unknown/modified rules and unfinished native transaction directories remain
uncertain and require isolated operator recovery.

Build desktop/h3/cmd/unix-guard-lease for linux/darwin amd64/arm64 using
cached Go tools. The lease is held by the kernel flock on a fixed root-owned
0600 file, never unlinked, with the private parent pipe as lifetime.
All four candidate helpers and test binaries compile. Linux amd64 lease
tests were executed on an independent Linux container from matching source
hashes (Go 1.23.2); the remote cross-build uses the project's cached Go.
This is lock testing, not native packet acceptance.

The isolated root operator recovery script requires a trusted, already
provisioned helper at /usr/libexec/predatorvpn/unix-guard-lease (Linux) or
/Library/PrivilegedHelperTools/com.predatorvpn.guard-lease (macOS), and the
existing root-only journal directories. The older isolated lab entrypoints
also require the same lease. No helper installation is performed by CP70.
Do not mix low-level lab policy experiments with the session coordinator.
A production privilege broker/installation and GUI integration are still
required. No actual nftables or PF enforcement was run. PF ordering,
existing states and boot handling, and Linux peer/interface attribution
must be independently validated before enabling either platform.
