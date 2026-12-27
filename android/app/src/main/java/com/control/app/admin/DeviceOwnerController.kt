package com.control.app.admin

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.os.UserManager
import com.control.app.NativeEngine
import java.io.File

/**
 * Enforces Android Device Owner (DPC) tamper-resistance policies while locked
 * and cleanly releases them when unlocked.
 *
 * - Persists suspended package names to Device-Protected storage so a reboot
 *   never leaves previously blocked apps permanently grayed out on unlock.
 * - Caches the last applied policy tuple to avoid redundant 1 Hz Binder IPCs.
 * - Exposes [relinquishDeviceOwner] gated strictly by [NativeEngine.canUninstall].
 */
object DeviceOwnerController {
    private data class PolicySnapshot(
        val isLocked: Boolean,
        val hardcore: Boolean,
        val blockedPackages: Set<String>,
        val enableAlwaysOnVpn: Boolean,
    )

    private var lastAppliedPolicy: PolicySnapshot? = null
    private var lastSuspended: Set<String>? = null

    private fun suspendedFile(context: Context): File {
        val appCtx = context.applicationContext
        val storageCtx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            appCtx.createDeviceProtectedStorageContext()
        } else {
            appCtx
        }
        val dir = File(storageCtx.filesDir, "control_state")
        dir.mkdirs()
        return File(dir, "suspended_pkgs.txt")
    }

    private fun loadPersistedSuspended(context: Context): Set<String> {
        val f = suspendedFile(context)
        if (!f.exists()) return emptySet()
        return runCatching {
            f.readLines()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .toSet()
        }.getOrDefault(emptySet())
    }

    private fun savePersistedSuspended(context: Context, pkgs: Set<String>) {
        val f = suspendedFile(context)
        runCatching {
            if (pkgs.isEmpty()) {
                if (f.exists()) f.delete()
            } else {
                f.writeText(pkgs.joinToString("\n"))
            }
        }
    }

    fun isDeviceOwner(context: Context): Boolean {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return false
        return dpm.isDeviceOwnerApp(context.packageName)
    }

    @Synchronized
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

        val desired = if (isLocked) {
            blockedPackages.filter { it != context.packageName }.toSet()
        } else {
            emptySet()
        }
        val nextPolicy = PolicySnapshot(isLocked, hardcore, desired, enableAlwaysOnVpn)
        if (nextPolicy == lastAppliedPolicy) {
            return
        }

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
        val hardcoreRestrictions = listOf(
            UserManager.DISALLOW_DEBUGGING_FEATURES,
            UserManager.DISALLOW_APPS_CONTROL,
        )
        for (restriction in hardcoreRestrictions) {
            runCatching {
                if (isLocked && hardcore) dpm.addUserRestriction(admin, restriction)
                else dpm.clearUserRestriction(admin, restriction)
            }
        }

        // 3. OS-level package suspension with reboot-safe recovery
        val previous = lastSuspended ?: loadPersistedSuspended(context)
        val extraCurrentlySuspended = if (!isLocked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                val pm = context.packageManager
                pm.getInstalledApplications(0)
                    .asSequence()
                    .map { it.packageName }
                    .filter { it != context.packageName && runCatching { pm.isPackageSuspended(it) }.getOrDefault(false) }
                    .toSet()
            }.getOrDefault(emptySet())
        } else {
            emptySet()
        }
        val effectivePrevious = previous + extraCurrentlySuspended
        val toUnsuspend = (effectivePrevious - desired).toTypedArray()
        val toSuspend = (desired - previous).toTypedArray()
        if (toUnsuspend.isNotEmpty()) {
            runCatching { dpm.setPackagesSuspended(admin, toUnsuspend, false) }
        }
        if (toSuspend.isNotEmpty()) {
            runCatching { dpm.setPackagesSuspended(admin, toSuspend, true) }
        }
        lastSuspended = desired
        savePersistedSuspended(context, desired)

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

        lastAppliedPolicy = nextPolicy
    }

    /**
     * Cleanly relinquishes Device Owner privilege so the user can uninstall Control,
     * strictly gated by [NativeEngine.canUninstall] (only permitted when unlocked).
     */
    @Synchronized
    fun relinquishDeviceOwner(context: Context): Boolean {
        if (!NativeEngine.canUninstall(context)) return false
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return false
        if (!dpm.isDeviceOwnerApp(context.packageName)) return true

        // Force full cleanup of all restrictions, suspended packages, and always-on VPN first
        lastAppliedPolicy = null
        syncPolicy(
            context = context,
            isLocked = false,
            hardcore = false,
            blockedPackages = emptyList(),
            enableAlwaysOnVpn = false,
        )
        return runCatching {
            @Suppress("DEPRECATION")
            dpm.clearDeviceOwnerApp(context.packageName)
            lastAppliedPolicy = null
            lastSuspended = emptySet()
            true
        }.getOrDefault(false)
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
