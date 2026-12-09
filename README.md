# Control

Free, open-source, tamper-resistant lockout & distraction blocker for **Windows, Linux, macOS, and Android**. Zero paywalls, zero "5 more minutes" snooze, zero edit/uninstall while locked.

## Core Guarantees
- **One-way immutability:** Active lockouts cannot be deleted, disabled, shortened, or weakened. Only tightening actions (add targets, extend duration, promote to `∞ Indefinite`, enable hardcore) are allowed.
- **Safe timer-first indefinite locks & flexible repeats:** New locks start on a timer first so you can verify rules before promoting to `∞ Indefinite`, plus `Always 24/7`, `Daily`, `Weekly`, `Every N Days`, `Monthly`, `All Day`, and overnight schedule windows.
- **Keyword exceptions (mask-before-match):** Allow false-positive words (e.g. `spornic` when blocking `porn`) with one-way immutability (cannot add new exceptions while locked; removing exceptions is allowed).
- **Staged GitHub Community Lists (anti-brick diff review):** Subscribe to any GitHub raw/blob blocklist (hosts, Adblock `||domain^`, plain domains, or `kw:` keywords). Upstream updates are staged to `.pending.json`, filtered against essential domains (Google, Microsoft, GitHub, banking/auth) and overly broad keywords, and require explicit manual approval before taking effect.
- **No snooze:** Snooze / emergency 5-minute bypass does not exist in the codebase.
- **Cross-platform kernel-backed enforcement:**
  - **Windows (`dl-win`):** WFP (`tcpip.sys` / BFE) persistent filters, managed `hosts` + DoH & `URLBlocklist` policies, Windows UI Automation silent tab closing (kills existing + background matching tabs without closing the browser), reinstall/rename-proof PE `VERSIONINFO` app blocking + searchable app picker, Task Manager allowed open while Control is unkillable via kernel process DACL + peer watchdog (`ControlSvc` + `ControlGuard`).
  - **Linux (`dl-linux`):** Dual `systemd` root services (`control.service` + `control-guard.service`), `nftables` (`inet control_lockout`) DoT/DoH & resolved IP firewall, `chattr +i` immutable `/etc/hosts` + Chromium/Edge/Brave/Firefox managed policy JSONs, `/proc` process scanner + `.desktop` searchable app picker, `/proc/uptime` monotonic clock + SNTP.
  - **macOS (`dl-macos`):** Dual `LaunchDaemons` (`com.control.daemon` + `com.control.guard`), `pf` anchor (`com.control.lockout`) firewall, `chflags schg` immutable `/etc/hosts` + `/Library/Managed Preferences` browser plists, `/Applications` searchable app picker, `ps`/`kill -9` process guard + SNTP.
  - **Android (`dl-android-ffi` + `android/`):** Shared Rust FFI core (`libdl_android_ffi.so`), Device Owner DPC (`setUninstallBlocked`, OS-level `setPackagesSuspended`, always-on VPN lockdown, `DISALLOW_CONFIG_DATE_TIME` / `DISALLOW_SAFE_BOOT`) with Shizuku fallback, Accessibility Service (foreground app blocker, multi-browser URL/keyword+exception guard, Settings tamper blocker), and local `VpnService` DNS NXDOMAIN + TLS SNI + DoH/DoT packet filter.
  - **Anti-tamper & HTTP hardening:** HMAC-SHA256 tamper-evident state + shadow backup, symlink rejection, forward + backward clock-manipulation defense, zero-clone HTTP/1.1 server on `127.0.0.1:47821` with per-session 256-bit `X-Control-Token`, strict `Host` / `Sec-Fetch-Site` / CSP checks.

## Threat Model (Honest)
- **Stops:** Impulse bypasses, Task Manager / Activity Monitor / `kill` attempts, `sc stop` / `systemctl stop` / `launchctl bootout`, editing config/hosts, reinstalling/renaming blocked apps, switching browsers/DoH, rolling PC clock backward OR forward, malicious upstream GitHub list hijacks, uninstalling during lockouts.
- **Does not stop:** Physical BIOS/UEFI access, Safe Mode / single-user recovery offline, Linux live USB, or OS reinstall. Raising bypass cost from seconds to 30+ minutes of offline recovery kills impulse relapses while keeping 1-click install.

## Quickstart

### Windows
- **Double-click:** Launch `Control.exe` → starts standalone daemon and opens `http://127.0.0.1:47821`.
- **1-Click Full SYSTEM Install (Recommended):** Run elevated PowerShell:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
  ```
- **Uninstall (Only Works When Unlocked):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
  ```

### Linux & macOS
```sh
cargo build --workspace --release
sudo ./scripts/install-unix.sh
# Dashboard: http://127.0.0.1:47821
# Uninstall (only works when unlocked):
sudo ./scripts/uninstall-unix.sh
```

### Build & Test From Source
```sh
# Production hardened binary (no dev-bypass compiled in)
cargo build --workspace --release

# Run all unit & integration tests across all crates (non-destructive)
cargo test --workspace

# Local dry-run testing (dev-bypass opt-in, never touches host firewall/services/hosts)
cargo run -p dl-daemon --features dev-bypass -- run --dry-run --port 47821
```

### Android
- Install the APK built by CI (`control-android-debug-apk`) or build from `android/`.
- Provision **Device Owner** (recommended for true anti-uninstall & OS-level app suspension):
  ```powershell
  .\scripts\android-setup-device-owner.ps1
  # Linux / macOS:
  ./scripts/android-setup-device-owner.sh
  ```
- Enable **Control Lockout Guard** in Android Accessibility Settings and allow the **Local VPN** filter.

## Cross-Platform Roadmap
- **Stage 1 (Done):** Windows 10/11 (`dl-core` + `dl-win` + `dl-daemon` → `Control.exe`).
- **Stage 2 (Done):** Linux (`dl-linux`: `systemd` + `nftables` + `chattr +i`) & macOS (`dl-macos`: `LaunchDaemon` + `pf` + `chflags schg`).
- **Stage 3 (Done):** Android (`dl-android-ffi` Rust C-ABI/JNI + Device Owner DPC + Accessibility + local VPN DNS/SNI filter).
- **Stage 4 (Planned):** iOS (Family Controls / Screen Time API + self-hosted Supervised MDM profile generator).

## License
MIT
