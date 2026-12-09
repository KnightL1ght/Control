#!/bin/sh
set -eu

COMPONENT="io.github.knightl1ght.control/com.control.app.admin.ControlDeviceAdminReceiver"

if ! command -v adb >/dev/null 2>&1; then
    echo "adb not found in PATH. Install Android Platform-Tools first." >&2
    exit 1
fi

adb devices

if [ "${1:-}" = "--clear" ]; then
    echo "Removing Control Device Owner (only succeeds when unlocked)..."
    adb shell dpm remove-active-admin "$COMPONENT"
    exit $?
fi

echo "Provisioning Control as Android Device Owner ($COMPONENT)..."
echo "Note: Android requires temporarily removing signed-in accounts before running dpm set-device-owner."
adb shell dpm set-device-owner "$COMPONENT"
echo "SUCCESS: Control is now Device Owner."
