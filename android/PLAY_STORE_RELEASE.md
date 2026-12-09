# Google Play Console Release Guide — Control

## 1. Generate Your Permanent Upload Keystore (One-Time)
Google Play requires every `.aab` to be signed with your permanent Upload Keystore. Run on Windows PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\android-generate-keystore.ps1
```
Then add the 4 printed secrets in **GitHub → Settings → Secrets and variables → Actions**:
- `ANDROID_KEYSTORE_BASE64`
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS` (`control-upload`)
- `ANDROID_KEY_PASSWORD`

Delete `control-upload-key.jks.base64.txt` after pasting, and back up `control-upload-key.jks` safely offline.

## 2. Build & Download the Signed `.aab`
Re-run the **CI** workflow (or push a commit). Under **Artifacts**, download **`control-android-release-aab`** (`app-release.aab`).

## 3. Fast Install on Your Own Phone via Internal Testing (5 Minutes, Zero Testers Needed)
1. Open [Google Play Console](https://play.google.com/console) → **Create app** (`Control`, Free, App).
2. Under **App content → Privacy policy**, enter:
   `https://github.com/KnightL1ght/Control/blob/main/PRIVACY.md`
3. Under **Testing → Internal testing → Create new release**:
   - Let Google manage your **Play App Signing** key.
   - Upload **`app-release.aab`** (`io.github.knightl1ght.control`).
   - Add your own Google email under **Testers**, copy the **Join on Android** opt-in link, open it on your phone, and install straight from the Google Play Store (zero Play Protect warnings!).

## 4. Play Console Policy Declarations (Copy-Paste Reference)
- **Data Safety:** *No data collected, no data shared with third parties.*
- **AccessibilityService (`BIND_ACCESSIBILITY_SERVICE`):**
  - Core purpose: Digital wellbeing & user-initiated app/website/keyword blocker.
  - Prominent disclosure is displayed in-app (`MainActivity.showAccessibilityProminentDisclosure`) before opening Android Accessibility Settings.
  - Record a short 20-second screen recording showing the disclosure dialog → enabling Control Lockout Guard → blocking a selected app/site, and attach the unlisted YouTube link in Play Console.
- **VpnService (`BIND_VPN_SERVICE`):**
  - Strictly local on-device DNS/SNI packet filter; no remote VPN server, no ad-blocking monetization, no traffic logging.
- **QUERY_ALL_PACKAGES:**
  - Core app-blocker functionality allowing the user to pick which installed apps to lock.
