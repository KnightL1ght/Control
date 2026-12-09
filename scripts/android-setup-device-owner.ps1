<#
.SYNOPSIS
  Provisions Control as Android Device Owner (DPC) over ADB for true anti-uninstall,
  OS-level app suspension, always-on VPN lockdown, and clock tamper protection.
.NOTES
  Android requires that no Google/work accounts are signed in temporarily when running
  `dpm set-device-owner` (you can sign back in immediately afterwards).
#>
param(
    [switch]$Clear
)

$ErrorActionPreference = "Stop"
$component = "io.github.knightl1ght.control/com.control.app.admin.ControlDeviceAdminReceiver"

if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
    Write-Error "adb not found in PATH. Install Android Platform-Tools first."
    exit 1
}

Write-Host "Checking connected Android device..."
adb devices

if ($Clear) {
    Write-Host "Removing Control Device Owner (only succeeds when unlocked)..."
    adb shell dpm remove-active-admin $component
    exit $LASTEXITCODE
}

Write-Host "Setting Control as Device Owner ($component)..."
adb shell dpm set-device-owner $component
if ($LASTEXITCODE -eq 0) {
    Write-Host "SUCCESS: Control is now Device Owner. You may sign back into your accounts." -ForegroundColor Green
} else {
    Write-Warning "Failed setting Device Owner. Ensure all accounts are temporarily removed in Settings -> Accounts, or use Shizuku fallback."
    exit $LASTEXITCODE
}
