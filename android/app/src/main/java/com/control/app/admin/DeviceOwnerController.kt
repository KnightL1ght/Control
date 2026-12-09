package com.control.app.admin

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.os.UserManager

/**
 * Enforces Android Device Owner (DPC) tamper-resistance policies while locked
 * and cleanly releases them when unlocked.
 */
object DeviceOwnerController {
    private var lastSuspended: Set<String> = emptySet()

    fun isDeviceOwner(context: Context): Boolean {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return false
        return dpm.isDeviceOwnerApp(context.packageName)
    }

    fun syncPolicy(
        context: Context,
        isLocked: Boolean,
        hardcore: Boolean,
        blockedPackages: List<String>,
        enableAlwaysOnVpn: Boolean,
    ) {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return
        if (!dpm.isDeviceOwnerApp(context.packageName)) return
        val admin = ControlDeviceAdminReceiver.componentName(context)

        // 1. Anti-uninstall protection for Control itself while locked
        runCatching {
            dpm.setUninstallBlocked(admin, context.packageName, isLocked)
        }

        // 2. OS-level restrictions preventing bypasses during active lockouts
        val baseRestrictions = listOf(
            UserManager.DISALLOW_UNINSTALL_APPS,
            UserManager.DISALLOW_CONFIG_VPN,
            UserManager.DISALLOW_CONFIG_DATE_TIME,
            UserManager.DISALLOW_SAFE_BOOT,
            UserManager.DISALLOW_ADD_USER,
        )
        for (restriction in baseRestrictions) {
            runCatching {
                if (isLocked) dpm.addUserRestriction(admin, restriction)
                else dpm.clearUserRestriction(admin, restriction)
            }
        }
        runCatching {
            if (isLocked && hardcore) {
                dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            } else {
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            }
        }

        // 3. OS-level package suspension (grays out & blocks launching blocked apps immediately)
        val desired = if (isLocked) {
            blockedPackages.filter { it != context.packageName }.toSet()
        } else {
            emptySet()
        }
        val toUnsuspend = (lastSuspended - desired).toTypedArray()
        val toSuspend = (desired - lastSuspended).toTypedArray()
        if (toUnsuspend.isNotEmpty()) {
            runCatching { dpm.setPackagesSuspended(admin, toUnsuspend, false) }
        }
        if (toSuspend.isNotEmpty()) {
            runCatching { dpm.setPackagesSuspended(admin, toSuspend, true) }
        }
        lastSuspended = desired

        // 4. Always-on lockdown VPN while website rules are active
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                if (isLocked && enableAlwaysOnVpn) {
                    dpm.setAlwaysOnVpnPackage(admin, context.packageName, false)
                } else {
                    dpm.setAlwaysOnVpnPackage(admin, null, false)
                }
            }
        }
    }

    /**
     * Generates ADB/Shizuku shell fallback commands for devices where full Device Owner
     * provisioning was not performed yet.
     */
    fun shizukuFallbackCommands(blockedPackages: List<String>, suspend: Boolean): List<String> {
        val verb = if (suspend) "suspend" else "unsuspend"
        return blockedPackages.map { pkg -> "pm $verb --user 0 $pkg" }
    }
}
