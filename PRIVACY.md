# Privacy Policy — Control

**Effective Date:** December 2026  
**Application:** Control (`io.github.knightl1ght.control`)  
**Source Code:** https://github.com/KnightL1ght/Control

## 1. Zero Data Collection (100% On-Device)
Control is a free, open-source, self-hosted distraction blocker and lockout tool. **Control does not collect, store, sell, share, or transmit any personal data, browsing history, screen content, analytics, or telemetry to any developer or third-party server.**

All lockout schedules, blocked apps, domains, keywords, exceptions, and audit logs are stored exclusively on your own device in local app-private storage.

## 2. Sensitive Android Permissions Explained
Control requests the following Android permissions strictly to provide its core user-initiated blocking functionality:

- **AccessibilityService (`BIND_ACCESSIBILITY_SERVICE`):**
  - Used strictly on-device to detect the active foreground app package name, read the active browser address bar URL/title against your blocked websites/keywords (respecting your keyword exceptions), and prevent tampering with Control's Settings screens while an active lockout timer is running.
  - No screen text, keystrokes, passwords, or URLs are ever logged to disk or sent over the network.
- **Local VpnService (`BIND_VPN_SERVICE`):**
  - Creates a **local, on-device** TUN interface strictly to inspect DNS queries and TLS SNI hostnames against your local blocklist and drop blocked domains with instant local `NXDOMAIN` responses.
  - Control does **not** route your traffic through any remote VPN server. Allowed DNS queries are forwarded directly to standard public DNS (`1.1.1.1`).
- **Installed Apps (`QUERY_ALL_PACKAGES`):**
  - Used strictly on-device to populate the searchable app picker so you can choose which installed apps to block. The list of installed apps never leaves your device.
- **Device Admin / Optional Device Owner (`BIND_DEVICE_ADMIN`):**
  - Optional tamper-resistance feature provisioned by the user over ADB to prevent uninstalling Control or altering system clock/VPN settings during an active lockout.

## 3. Optional GitHub Community Lists
If you explicitly subscribe to a public HTTPS blocklist URL (for example, a GitHub community list), Control performs a direct HTTPS `GET` request from your device to that URL only to download the text list for your manual diff review. No personal or device identifiers are included in these requests.

## 4. Children's Privacy & Contact
Control does not collect personal information from anyone, including children under 13. For questions or security reports, please open an issue at https://github.com/KnightL1ght/Control/issues.
