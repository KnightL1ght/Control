# Control Architecture

## Workspace Crates
- `crates/dl-core`: 100% OS-agnostic pure-Rust engine (state model, repeat/schedule/usage/instant/indefinite evaluator, mask-before-match keyword exception matcher, staged GitHub community list parser + anti-brick filter + diff cache, one-way immutability gatekeeper, forward/backward clock-tamper guard, HMAC-SHA256 tamper-evident store with symlink rejection, `EnforcerBackend` & `KernelDriverHook` traits).
- `crates/dl-win`: Windows kernel-backed enforcer (`windows-sys`), implementing WFP filters, IFEO + PE `VERSIONINFO` reinstall/rename-proof process termination, searchable installed-app discovery, managed `hosts` + DoH & exception-aware `URLBlocklist` policy suppression, Windows UI Automation (`uia_tabs.rs`) silent active/background tab closing + cross-browser `window_guard.rs`, WinHTTP native HTTPS fetcher (SSRF-hardened, no redirects), SDDL process & service DACL hardening, dual-service SCM watchdog, SNTP check, 1-click installer, and `KernelDriverHook` IOCTL bridge.
- `crates/dl-linux`: Linux root-backed enforcer implementing `systemd` dual-unit watchdog (`control.service` + `control-guard.service`), `nftables` (`inet control_lockout`) DoT/DoH + IPv4 firewall, `chattr +i` immutable `/etc/hosts` + Chromium/Edge/Brave/Firefox managed policy JSONs, `/proc` process scanner + `.desktop` searchable app picker, `/proc/uptime` monotonic clock + SNTP.
- `crates/dl-macos`: macOS root-backed enforcer implementing `LaunchDaemon` dual-service watchdog (`com.control.daemon` + `com.control.guard`), `pf` anchor (`com.control.lockout`) firewall, `chflags schg` immutable `/etc/hosts` + `/Library/Managed Preferences` Chromium/Edge/Brave plists, `/Applications` searchable app picker, `ps`/`kill -9` process guard + SNTP.
- `crates/dl-android-ffi`: Android C-ABI/JNI bridge (`rlib` + `cdylib` → `libdl_android_ffi.so`) exposing `dl-core` state/immutability/exceptions/staged-lists plus pure-Rust RFC-1035 DNS query parser & NXDOMAIN synthesizer, TLS ClientHello SNI extractor, DoH IP blocklist, and Android Settings tamper detector.
- `android/`: Native Android Kotlin + NDK/CMake app (`com.control.app`) linking `libdl_android_ffi.so` via `jni_bridge.c` and implementing Device Owner DPC, Accessibility Guard, Local VPN DNS/SNI filter, direct-boot `BootReceiver`, and SSRF-hardened GitHub list syncer.
- `crates/dl-daemon`: Single self-contained binary (`control` / `Control.exe`) providing double-click launcher, CLI, OS service entrypoints, 500ms enforcement runtime loop, background GitHub list syncer, zero-clone `std::net::TcpListener` HTTP/1.1 API (256-bit `X-Control-Token`, strict `Host`/`Sec-Fetch-Site`/CSP, 32-conn cap), and embedded offline Warm Obsidian / Alabaster Web UI (`include_str!`).

## State Machine & One-Way Immutability
All state mutations pass through `dl_core::immutability::apply_mutation(state, snapshot, now_utc, cmd)`:
- When `snapshot.is_locked == true` (or target rule/list is active or `always_on`):
  - **Denied (`LockedImmutable`):** delete/disable active rules or community lists, remove blocked apps/domains/keywords, add keyword exceptions, add apps to active allowlist, shorten instant lock, weaken repeat pattern, shrink schedule window, raise daily usage limit, weaken hardcore flags, change community list URL, uninstall.
  - **Allowed:** start new timer-first instant lock, extend or promote active instant lock to `∞ Indefinite`, tighten active locks/schedules (add apps/domains/keywords), remove keyword exceptions, subscribe to new community lists, approve/reject staged list diffs (monotonic union while locked), enable stricter hardcore flags.
- No snooze/pause command exists in `StateCommand`.

## Staged GitHub Community Lists (`remote_lists.rs`, `http_fetch.rs`, `runtime.rs`)
- Subscriptions store lightweight metadata + `content_sha256` inside HMAC-signed `state.json`; entries cache in `<data_dir>/lists/<id>.json`.
- Every upstream sync stages to `<id>.pending.json`, strips essential domains (Google, Microsoft, GitHub, banking/auth) and short/broad keywords (`<4` chars or `bank`/`login`/etc.), and presents a diff preview in the UI for explicit manual Approve or Reject.
- On Windows, fetches run over `winhttp.dll` (no redirects, DNS pre-resolution SSRF guard, 8 MB cap, CRLF-free `If-None-Match`). On Linux/macOS, fetches run over `/usr/bin/curl` with identical `--proto =https`, `--max-redirs 0`, `--max-filesize 8388608`, and Rust DNS pre-resolution SSRF checks.
- **Fail-closed:** network failures or unexpected 0-entry upstream responses preserve existing cached entries.

## Clock-Manipulation Defense (`clock.rs`)
Both backward and forward clock jumps are neutralized via persisted `high_water_utc`, OS monotonic uptime deltas (`GetTickCount64` on Windows, `/proc/uptime` on Linux, `Instant` on macOS), per-lock monotonic `remaining_secs`, and UDP/123 SNTP cross-checks.

## Platform Enforcement Backends
### Windows (`dl-win`)
1. **WFP (`wfp.rs`):** Dedicated `PROVIDER_GUID` + high-weight `SUBLAYER_GUID` (`0xFFFF`) with `FWPM_FILTER_FLAG_PERSISTENT`.
2. **DNS, Hosts, UIA Tabs & Keywords (`dns_guard.rs`, `uia_tabs.rs`, `window_guard.rs`):** Atomic marker-delimited `hosts` block, exception-aware Chromium `URLBlocklist`, silent UIA active+background tab close without closing the browser, plus cross-browser window-title guard.
3. **Reinstall/Rename-Proof Process & IFEO (`process.rs`, `protected.rs`):** PE `VERSIONINFO` (`OriginalFilename`/`InternalName`/`ProductName`) matching + `TerminateProcess` + `ControlManaged=1` IFEO keys.
4. **DACL Hardening & Peer Watchdog (`security.rs`, `watchdog.rs`, `service.rs`):** Kernel process DACL (`LOCKED_PROCESS_SDDL`) keeps Task Manager usable while preventing termination of `Control.exe`, paired with `ControlSvc` + `ControlGuard` (or standalone hidden `guardian`).
5. **Future `.sys` Kernel Driver Protocol (`driver_hook.rs`):** `WindowsKernelDriverBridge` (`\\.\ControlDrv`) versioned IOCTLs ready for an EV-signed WDK minifilter / `ObRegisterCallbacks` driver.

### Linux (`dl-linux`)
1. **Firewall (`nftables`):** Dedicated `inet control_lockout` table blocking outbound DoT (853), public DoH IPv4/443 endpoints, and resolved blocked IPs (loopback/RFC1918 protected).
2. **Hosts & Browser Policies:** Marker-delimited `/etc/hosts` locked with `chattr +i` while active, plus managed JSON policies for Chrome, Chromium, Brave, Edge, and Firefox.
3. **Processes & Services:** `/proc` scanner + `SIGKILL` (`kill -9`), `.desktop` app discovery, and dual `systemd` services (`control.service` + `control-guard.service`).

### macOS (`dl-macos`)
1. **Firewall (`pf`):** Dedicated `/etc/pf.anchors/com.control.lockout` anchor loaded via `pfctl`.
2. **Hosts & Browser Policies:** Marker-delimited `/etc/hosts` locked with `chflags schg` while active, plus `/Library/Managed Preferences` plists for Chrome, Edge, and Brave.
3. **Processes & Services:** `ps`/`kill -9` process guard, `/Applications` `.app` bundle discovery, and dual `LaunchDaemons` (`com.control.daemon` + `com.control.guard`).

### Android (`dl-android-ffi` + `android/`)
1. **Device Owner DPC (`DeviceOwnerController.kt`):** `setUninstallBlocked`, OS-level `setPackagesSuspended`, always-on VPN lockdown, and `DISALLOW_UNINSTALL_APPS` / `DISALLOW_CONFIG_VPN` / `DISALLOW_CONFIG_DATE_TIME` / `DISALLOW_SAFE_BOOT` / `DISALLOW_ADD_USER`.
2. **Accessibility Service (`ControlAccessibilityService.kt`):** Foreground package blocking, multi-browser URL bar inspection with mask-before-match keyword exceptions, and Android Settings tamper screen defense.
3. **Local VPN Filter (`ControlVpnService.kt` + `packet.rs`):** TUN interface routing DNS UDP/53 into Rust `control_engine_inspect_dns` for instant RFC-1035 NXDOMAIN responses, dropping TCP/853 DoT and public DoH IPv4/443 endpoints, and inspecting TLS ClientHello SNI via Rust `control_extract_tls_sni`.
