# Google Play Console — Complete Copy-Paste Store Listing

Everything below is formatted to exact Google Play Console character limits and policy requirements.

---

## 1. "Create App" Screen
- **App name:** `Control — App & Site Blocker` *(28 / 30 chars)*
- **Default language:** `English (United States)`
- **App or game:** `App`
- **Free or paid:** `Free`
- **Declarations:** Check both *Developer Program Policies* and *US export laws*.

---

## 2. Main Store Listing
- **App name (max 30 chars):**
  ```
  Control — App & Site Blocker
  ```
- **Short description (max 80 chars — 79 chars):**
  ```
  Free, tamper-resistant app, website & keyword blocker. Zero paywalls or snooze.
  ```
- **Full description (max 4,000 chars):**
  ```
  Control is a free, open-source, tamper-resistant app, website, and keyword blocker built for people who want real digital boundaries — with zero paywalls, zero subscriptions, and zero "5 more minutes" snooze buttons.

  CORE GUARANTEES
  • One-Way Immutability: Once a lockout starts, active rules cannot be deleted, disabled, shortened, or weakened. You can only tighten rules, extend the timer (+1h), or promote a tested timer to ∞ Indefinite.
  • Timer-First Safety: New lockouts start on a timer first so you can verify your rules safely before promoting to ∞ Indefinite.
  • Smart Keyword Blocking + Exceptions: Block distracting websites and search keywords across major mobile browsers while whitelisting harmless false-positive words (mask-before-match). Adding new exceptions is disabled while locked so rules can never be bypassed.
  • Searchable Installed App Picker: Quickly select distracting apps to block during active lockouts. Critical system, phone, dialer, emergency, and keyboard packages are always protected.
  • Local On-Device DNS/SNI Filter: Uses Android's local VpnService to block domains instantly on-device with local NXDOMAIN responses — no remote VPN server, no traffic logging, no slowdowns.
  • Staged GitHub Community Lists: Subscribe to open-source community blocklists. Every upstream update is filtered against essential domains and staged for manual diff review before taking effect.
  • Optional Device Owner Anti-Uninstall: Provision over ADB for OS-level app suspension, always-on VPN lockdown, and anti-uninstall protection while locked.

  100% ON-DEVICE PRIVACY
  Control runs a shared open-source Rust core entirely on your device. Zero accounts, zero ads, zero analytics, and zero browsing history ever leaves your phone.

  PERMISSIONS DISCLOSURE
  • AccessibilityService: Used strictly on-device to detect blocked foreground apps, inspect browser address bars against your website/keyword rules, and protect Control settings during active lockouts.
  • VpnService: Used strictly as a local on-device DNS/SNI filter to enforce your domain blocklist. No traffic is routed to any remote server.
  • Query All Packages: Used strictly on-device to show your installed apps in the searchable app picker.
  ```

- **App category:** `Productivity`
- **Tags:** `Productivity`, `Tools`, `Digital Wellbeing`
- **Website:** `https://github.com/KnightL1ght/Control`
- **Privacy Policy URL:** `https://github.com/KnightL1ght/Control/blob/main/PRIVACY.md`

---

## 3. Exact Upload File Map
| Play Console Upload Field | Exact File to Drag & Drop | Dimensions |
|---|---|---|
| **App icon** | `android/store-assets/app-icon-512x512.png` | 512 × 512 px |
| **Feature graphic** | `android/store-assets/feature-graphic-1024x500.png` | 1024 × 500 px |
| **Phone screenshot 1** | `android/store-assets/screenshot-1-dashboard-1080x1920.png` | 1080 × 1920 px |
| **Phone screenshot 2** | `android/store-assets/screenshot-2-exceptions-1080x1920.png` | 1080 × 1920 px |
| **Phone screenshot 3** | `android/store-assets/screenshot-3-community-lists-1080x1920.png` | 1080 × 1920 px |
| **Release App Bundle (`.aab`)** | `Control-PlayStore-Signed.aab` *(in repo root)* | Signed R8 `.aab` |

---

## 4. App Content & Policy Declarations (Copy-Paste Answers)
- **Privacy Policy:** `https://github.com/KnightL1ght/Control/blob/main/PRIVACY.md`
- **App Access:** *All functionality in my app is available without any access restrictions.*
- **Ads:** *No, my app does not contain ads.*
- **Content Rating (IARC):** Utility / Productivity app, no violence/sexual content/gambling/user-generated social feeds → **Everyone / PEGI 3**.
- **Target Audience:** `18 and over` (or `13+`), *Not designed for children*.
- **News / COVID-19 / Financial / Health:** *No / None of the above*.
- **Data Safety:**
  - *Does your app collect or share any of the required user data types?* → **No**
- **AccessibilityService Declaration:**
  - *Why does your app need AccessibilityService?*
    > Control is a user-initiated digital wellbeing and distraction blocker. After showing an explicit in-app Prominent Disclosure dialog, AccessibilityService is used strictly on-device to detect blocked foreground apps, inspect active browser URL bars against user-configured websites/keywords (with keyword exceptions), and prevent tampering with Control settings while a lockout timer is active. Zero screen content or browsing data is logged or transmitted off-device.
  - *Video demo:* Record a 20-second screen recording showing the in-app **Accessibility Service Disclosure** dialog → toggling **Control Lockout Guard** ON → opening a blocked app/site and getting blocked. Upload as Unlisted on YouTube and paste the link.
- **VpnService Declaration:**
  - *Why does your app need VpnService?*
    > Control creates a strictly local on-device TUN interface to filter DNS UDP/53 queries and TLS ClientHello SNI hostnames against the user's local domain blocklist, returning local NXDOMAIN responses for blocked domains. No user traffic is routed through any remote VPN server, and no traffic data is collected or monetized.
- **QUERY_ALL_PACKAGES Declaration:**
  - *Why does your app need QUERY_ALL_PACKAGES?*
    > Core app-blocking functionality: Control displays a searchable list of installed user apps so the user can choose which apps to block during focus lockouts. The app list is processed strictly on-device and never transmitted.
