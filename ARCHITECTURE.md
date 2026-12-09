# Control Architecture

## Workspace Crates
- `crates/dl-core`: 100% OS-agnostic pure-Rust engine (state model, repeat/schedule/usage/instant/indefinite evaluator, GitHub community list parser & cache, one-way immutability gatekeeper, forward/backward clock-tamper guard, HMAC-SHA256 tamper-evident store, `EnforcerBackend` & `KernelDriverHook` traits). Designed for reuse across Windows, Linux, macOS, and mobile FFI.
- `crates/dl-win`: Windows kernel-backed enforcer (`windows-sys`), implementing WFP filters, IFEO + process termination, managed `hosts` + DoH & `URLBlocklist` policy suppression, cross-browser window-title keyword guard, WinHTTP native HTTPS community list fetcher, SDDL DACL hardening, dual-service SCM watchdog, SNTP check, 1-click installer, and `KernelDriverHook` IOCTL bridge.
- `crates/dl-daemon`: Single self-contained binary (`control.exe` / `Control.exe`) providing double-click launcher, CLI, Windows Service entrypoints, 500ms enforcement runtime loop, background GitHub list syncer, loopback-hardened REST API (`tiny_http`), and embedded offline Warm Obsidian / Alabaster Web UI (`include_str!`).

## State Machine & One-Way Immutability
All state mutations pass through `dl_core::immutability::apply_mutation(state, snapshot, now_utc, cmd)`:
- When `snapshot.is_locked == true` (or target rule/list is active or `always_on`):
  - **Denied (`LockedImmutable`):** delete/disable active rules or community lists, remove blocked apps/domains/keywords, add apps to active allowlist, shorten instant lock, weaken repeat pattern, shrink schedule window, raise daily usage limit, weaken hardcore flags, change community list URL, uninstall.
  - **Allowed:** start new instant/indefinite lock, extend active instant lock, tighten active locks/schedules (add apps/domains/keywords), subscribe to new community lists, enable stricter hardcore flags.
- No snooze/pause command exists in `StateCommand`.

## GitHub Community Lists (`remote_lists.rs`, `http_fetch.rs`)
- Subscriptions store lightweight metadata + `content_sha256` inside HMAC-signed `state.json`.
- Parsed entries (`domains`, `keywords`) are cached separately in `<data_dir>/lists/<id>.json` so 50,000-domain lists (e.g. StevenBlack Porn) never bloat `state.json` or `/api/status` polling.
- Fetches run off-thread over native Windows `winhttp.dll` (TLS 1.3, 10s timeout, 8 MB body cap, `If-None-Match` ETag support, HTTPS-only, loopback/RFC1918 rejected).
- **Fail-closed:** network failures or unexpected 0-entry upstream responses preserve existing cached entries.

## Clock-Manipulation Defense (`clock.rs`)
Both backward and forward clock jumps are neutralized via persisted `high_water_utc`, monotonic uptime deltas (`GetTickCount64`), per-lock monotonic `remaining_secs`, and UDP/123 SNTP cross-checks.

## Windows Kernel-Backed Enforcement (`dl-win`)
1. **WFP (`wfp.rs`):** Dedicated `PROVIDER_GUID` + high-weight `SUBLAYER_GUID` (`0xFFFF`) with `FWPM_FILTER_FLAG_PERSISTENT`. Blocks outbound DoT (853) and public DoH IPv4/443 endpoints plus optional strict resolved IPs (capped to 200 domains, never loopback/RFC1918).
2. **DNS, Hosts & Website Keywords (`dns_guard.rs`, `window_guard.rs`):** Atomic marker-delimited `hosts` block (`0.0.0.0` + `::`), `DnsFlushResolverCache`, Chromium/Edge/Brave/Firefox DoH suppression, Chromium `URLBlocklist` keyword patterns (`*/*<kw>*`, `*?<kw>*`), and cross-browser `EnumWindows` title-keyword killer (`WM_CLOSE`, self-protected for Control UI).
3. **Process & IFEO (`process.rs`, `protected.rs`):** Fast `CreateToolhelp32Snapshot` scan + `TerminateProcess` + `HKLM\...\Image File Execution Options\<exe>\Debugger` (tagged `ControlManaged=1`). Hardcoded `CRITICAL_PROTECTED_EXES` list prevents self-kill or OS bricking.
4. **DACL Hardening (`security.rs`):** Restrictive SDDL on `ControlSvc`, `ControlGuard`, `%ProgramData%\Control`, and `hosts` while locked; cleanly restored when unlocked.
5. **Dual Watchdog (`watchdog.rs`, `service.rs`):** `ControlSvc` and `ControlGuard` mutually monitor and restart/recreate each other while locked, backed by SCM `SC_ACTION_RESTART` failure actions. Service control handler returns `ERROR_ACCESS_DENIED` on `STOP`/`PAUSE` while locked.

## Future `.sys` Kernel Driver Protocol (`driver_hook.rs`)
`WindowsKernelDriverBridge` probes `\\.\ControlDrv` and exposes versioned `DeviceIoControl` codes (`IOCTL_DL_GET_VERSION`, `IOCTL_DL_SET_POLICY`, `IOCTL_DL_CLEAR_POLICY`) ready for a future EV-signed WDK minifilter / `ObRegisterCallbacks` driver.
