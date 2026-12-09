# Security Policy & Architecture

**Control** runs with elevated privileges (`Administrator` or `NT AUTHORITY\SYSTEM`) to enforce tamper-resistant lockouts. It is specifically designed so it **cannot be abused to execute arbitrary commands or escalate privileges**.

## Hardening Guarantees

1. **Zero Arbitrary Command Execution**
   - Control never invokes a shell (`cmd.exe`, `powershell.exe`) or executes user-supplied paths/commands.
   - Subprocess calls are strictly limited to:
     - `%SystemRoot%\System32\rundll32.exe` with a verified `http://127.0.0.1:<port>` URL to open the local dashboard.
     - `std::env::current_exe()` (its own binary) for the self-healing peer guardian.
   - IFEO launch blocks always point to the absolute `%SystemRoot%\System32\systray.exe` path and strictly validate executable basenames (`[a-z0-9._-]` ending in `.exe`, max 128 chars, no `..`).

2. **DLL Search-Order Hijacking Prevention**
   - `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` is called at startup before any dynamic loads.
   - Dynamic system library loads (`dnsapi.dll`) use `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.

3. **Local Web UI & API Isolation (`127.0.0.1:47821`)**
   - Binds strictly to loopback `127.0.0.1` (never `0.0.0.0`).
   - Enforces a required `Host` header (`127.0.0.1:<port>` or `localhost:<port>`) to block DNS rebinding.
   - Rejects cross-site browser requests via `Sec-Fetch-Site` and `Origin` checks.
   - Requires a 256-bit per-startup random `X-Control-Token` (injected into the local UI page and verified in constant time) on all `POST`/`PUT`/`DELETE` routes.
   - Emits strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` headers.
   - Caps concurrent HTTP connections (32 max) and request sizes (64 KiB headers, 4 MiB body).

4. **Strict Input Allowlists (`hosts` & Registry Injection Prevention)**
   - Domains are validated against strict RFC-1035 hostname characters (`[a-z0-9.-]`, max 253 chars, no control chars or whitespace), preventing `hosts` file or policy injection.
   - Keywords and exceptions reject control characters and cap length at 100 chars.

5. **SSRF & Redirect Defenses (Community GitHub Blocklists)**
   - HTTPS-only on port 443; rejects userinfo (`@`), IPv6 literals, control chars, and private/loopback/CGNAT/link-local hosts.
   - Pre-resolves DNS before `WinHttpConnect` and rejects any host resolving to loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local, or private IPv6 (`fc00::/7`, `fe80::/10`, `::1`).
   - Disables automatic HTTP redirects (`WINHTTP_OPTION_REDIRECT_POLICY_NEVER`) and strips CRLF from `If-None-Match` ETags.

6. **Secret Isolation, Symlink Defense, & Production Hardening**
   - `C:\ProgramData\Control` (holding `.dl_secret` and `state.json`) uses a `SYSTEM` + `Administrators`-only DACL (standard users `BU` have no read access).
   - `StateStore` refuses symlinks / NTFS reparse points on state and secret files.
   - Production `Control.exe` is built without the `dev-bypass` feature (`dev-unlock` and `--dry-run` are compiled out completely).

## Reporting a Vulnerability

If you discover a security issue, please open a private security advisory on GitHub (or report it responsibly to the repository maintainer) rather than posting an exploit publicly.
