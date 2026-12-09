# Control

Free, open-source, tamper-resistant lockout & distraction blocker. Zero paywalls, zero "5 more minutes" snooze, zero edit/uninstall while locked.

## Core Guarantees
- **One-way immutability:** Active lockouts cannot be deleted, disabled, shortened, or weakened. Only tightening actions (add targets, extend duration, enable hardcore) allowed.
- **Indefinite (∞) & flexible repeats:** Block websites/keywords/apps indefinitely (`∞ Forever` lock or `Always 24/7` schedule) or on repeats (`Daily`, `Weekly`, `Every N Days`, `Monthly`, `All Day`, overnight windows).
- **Auto-updating GitHub Community Lists:** Subscribe to any GitHub raw/blob blocklist (hosts, Adblock `||domain^`, plain domains, or `kw:` keywords — e.g. StevenBlack Porn, BlockListProject, or `community-lists/` in this repo). Auto-syncs over native Windows HTTPS (`winhttp.dll`), fail-closed if offline, immutable while locked.
- **No snooze:** Snooze / emergency 5-minute bypass does not exist in the codebase.
- **Kernel-backed Windows enforcement (zero Secure Boot / test-signing friction):**
  - **WFP (`tcpip.sys` / BFE):** Persistent kernel-level network filters survive reboots; blocks resolved IPs & public DoH/DoT providers.
  - **Browser DoH policy lock + managed `hosts`:** Forces browsers to use OS DNS + locks `hosts` file ACL to `SYSTEM` during lockouts.
  - **Website keyword blocking:** Unified Websites & Keywords list (`youtube.com`, `shorts`, `*reels*`, `kw:gambling`) enforced via Chromium/Edge/Brave `URLBlocklist` policy (`*/*<kw>*`, `*?<kw>*` over HTTPS/Incognito) + cross-browser window-title guard (self-protected so Control UI never closes).
  - **App blocker:** Process termination + IFEO launch blocking + daily usage limits (auto-locks when quota hits 0).
  - **Anti-tamper:** Dual `NT AUTHORITY\SYSTEM` Windows Services (`ControlSvc` + `ControlGuard`) with stripped Admin DACLs (`DENY` stop/pause/delete/edit while locked), HMAC-SHA256 tamper-evident state + shadow backup, and forward + backward clock-manipulation defense (monotonic uptime + high-water mark + SNTP).
  - **Hardcore mode:** Optional block on Task Manager, Regedit, Services/MMC, Settings, installers, and shells during active lockouts.
  - **Future `.sys` kernel driver hook:** Modular `KernelDriverHook` (`\\.\ControlDrv`) ready for an EV-signed WDK minifilter / `ObRegisterCallbacks` driver.

## Threat Model (Honest)
- **Stops:** Impulse bypasses, Task Manager kills, `sc stop`/`net stop`, editing config/hosts, switching browsers/DoH, rolling PC clock backward OR forward, uninstalling during lockouts.
- **Does not stop:** Physical BIOS/UEFI access, Safe Mode recovery + taking SYSTEM ownership offline, Linux live USB, or OS reinstall. Raising bypass cost from seconds to 30+ minutes of offline recovery kills impulse relapses while keeping 1-click install.

## Quickstart (Windows)

### Standalone Double-Click
Double-click `Control.exe` → starts standalone daemon and opens `http://127.0.0.1:47821` automatically.

### 1-Click Full SYSTEM Install (Recommended)
Run elevated PowerShell:
```powershell
.\scripts\install.ps1
```
Open dashboard: `http://127.0.0.1:47821`

### Uninstall (Only Works When Unlocked)
```powershell
.\scripts\uninstall.ps1
```

### Build From Source
```powershell
# Production hardened binary (no dev-bypass compiled in)
cargo build --workspace --release

# Run all unit & integration tests (non-destructive)
cargo test --workspace

# Local dry-run testing (dev-bypass opt-in, never touches host WFP/services/hosts)
cargo run -p dl-daemon --features dev-bypass -- run --dry-run --port 47821
```

## Cross-Platform Roadmap
- **Phase 1 (Current):** Windows 10/11 (`dl-core` + `dl-win` + `dl-daemon` → `Control.exe`).
- **Phase 2:** Linux (`systemd` root daemon + `nftables`/eBPF + `chattr +i`) & macOS (`LaunchDaemon` + `pf`/NetworkExtension).
- **Phase 3:** Android (Accessibility + Device Owner DPC via ADB/Shizuku for true anti-uninstall + local VPN filter).
- **Phase 4:** iOS (Family Controls / Screen Time API + self-hosted Supervised MDM profile generator).

## License
MIT
