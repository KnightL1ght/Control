package com.control.app

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import java.io.File
import java.util.TimeZone
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Thread-safe JNI singleton wrapping the Rust `dl-android-ffi` engine (`libcontrol_jni.so`).
 *
 * Uses a [ReentrantReadWriteLock] so concurrent read-only checks from the Accessibility Service
 * and VPN tunnel never serialize against each other, while mutations/ticks hold the write lock.
 * Also maintains lock-free `@Volatile` flags (`isLockedFast`, `hasWebRulesFast`) for zero-IPC
 * fast paths when unlocked.
 */
object NativeEngine {
    init {
        System.loadLibrary("control_jni")
    }

    @Volatile
    private var handle: Long = 0L

    @Volatile
    var isLockedFast: Boolean = false
        private set

    @Volatile
    var hasWebRulesFast: Boolean = false
        private set

    private val rwLock = ReentrantReadWriteLock()

    private fun refreshFastFlagsLocked(h: Long) {
        if (h == 0L) return
        isLockedFast = nativeIsLocked(h)
        hasWebRulesFast = nativeHasWebRules(h)
    }

    private fun ByteArray?.decodeUtf8(): String? = this?.toString(Charsets.UTF_8)

    fun ensureInitialized(context: Context): Long {
        val current = handle
        if (current != 0L) return current
        return rwLock.write {
            if (handle == 0L) {
                val appCtx = context.applicationContext
                val storageCtx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    appCtx.createDeviceProtectedStorageContext()
                } else {
                    appCtx
                }
                val dir = File(storageCtx.filesDir, "control_state")
                dir.mkdirs()

                // Persist the initial device salt inside Device-Protected storage so Direct Boot
                // vs post-unlock ANDROID_ID reads never diverge and invalidate the HMAC state.
                val saltFile = File(dir, ".device_salt")
                val salt = runCatching {
                    if (saltFile.exists()) {
                        saltFile.readText().trim().ifBlank { null }
                    } else {
                        null
                    }
                }.getOrNull() ?: run {
                    val fresh = runCatching {
                        Settings.Secure.getString(appCtx.contentResolver, Settings.Secure.ANDROID_ID)
                    }.getOrNull().orEmpty().ifBlank { "${Build.BRAND}-${Build.MODEL}" }
                    runCatching { saltFile.writeText(fresh) }
                    fresh
                }

                val bootCount = runCatching {
                    Settings.Global.getInt(appCtx.contentResolver, Settings.Global.BOOT_COUNT, 0).toLong()
                }.getOrDefault(0L)

                handle = nativeInit(dir.absolutePath, salt, SystemClock.elapsedRealtime(), bootCount)
                if (handle != 0L) {
                    val offsetSecs = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
                    nativeSetTzOffset(handle, offsetSecs)
                    refreshFastFlagsLocked(handle)
                }
            }
            handle
        }
    }

    fun tick(context: Context, foregroundPkg: String? = null, ntpUtc: Long = 0L): String {
        val h = ensureInitialized(context)
        return rwLock.write {
            val offsetSecs = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
            nativeSetTzOffset(h, offsetSecs)
            val res = nativeTick(h, SystemClock.elapsedRealtime(), foregroundPkg, ntpUtc).decodeUtf8() ?: "{}"
            refreshFastFlagsLocked(h)
            res
        }
    }

    fun statusJson(context: Context): String {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeStatusJson(h).decodeUtf8() ?: "{}"
        }
    }

    fun stateJson(context: Context): String {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeStateJson(h).decodeUtf8() ?: "{}"
        }
    }

    fun applyCommand(context: Context, cmdJson: String): String {
        val h = ensureInitialized(context)
        return rwLock.write {
            val res = nativeApplyCommand(h, cmdJson).decodeUtf8()
                ?: """{"ok":false,"error":"native error"}"""
            refreshFastFlagsLocked(h)
            res
        }
    }

    fun stageRemoteList(context: Context, listId: String, body: String, etag: String?): String {
        val h = ensureInitialized(context)
        return rwLock.write {
            val res = nativeStageRemoteList(h, listId, body, etag).decodeUtf8()
                ?: """{"ok":false,"error":"native error"}"""
            refreshFastFlagsLocked(h)
            res
        }
    }

    fun canUninstall(context: Context): Boolean {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeCanUninstall(h)
        }
    }

    fun checkPackage(context: Context, pkg: String): Boolean {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeCheckPackage(h, pkg)
        }
    }

    fun checkUrl(context: Context, urlOrTitle: String): String? {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeCheckUrl(h, urlOrTitle).decodeUtf8()
        }
    }

    fun checkDomain(context: Context, domain: String): Boolean {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeCheckDomain(h, domain)
        }
    }

    fun checkSettingsTamper(context: Context, pkg: String, screenText: String): Boolean {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeCheckSettingsTamper(h, pkg, screenText)
        }
    }

    fun inspectDns(context: Context, queryBytes: ByteArray): ByteArray? {
        val h = ensureInitialized(context)
        return rwLock.read {
            nativeInspectDns(h, queryBytes)
        }
    }

    fun extractTlsSni(payloadBytes: ByteArray): String? =
        nativeExtractTlsSni(payloadBytes).decodeUtf8()

    fun isBlockedDohIpv4(a: Int, b: Int, c: Int, d: Int): Boolean =
        nativeIsBlockedDohIpv4(a, b, c, d)

    fun querySntpUtc(): Long = nativeQuerySntpUtc()

    @JvmStatic private external fun nativeInit(dataDir: String, deviceSalt: String, uptimeMs: Long, bootCount: Long): Long
    @JvmStatic private external fun nativeFree(handle: Long)
    @JvmStatic private external fun nativeSetTzOffset(handle: Long, offsetSecs: Int)
    @JvmStatic private external fun nativeTick(handle: Long, uptimeMs: Long, foregroundPkg: String?, ntpUtc: Long): ByteArray?
    @JvmStatic private external fun nativeStatusJson(handle: Long): ByteArray?
    @JvmStatic private external fun nativeStateJson(handle: Long): ByteArray?
    @JvmStatic private external fun nativeApplyCommand(handle: Long, cmdJson: String): ByteArray?
    @JvmStatic private external fun nativeStageRemoteList(handle: Long, listId: String, body: String, etag: String?): ByteArray?
    @JvmStatic private external fun nativeIsLocked(handle: Long): Boolean
    @JvmStatic private external fun nativeHasWebRules(handle: Long): Boolean
    @JvmStatic private external fun nativeCanUninstall(handle: Long): Boolean
    @JvmStatic private external fun nativeCheckPackage(handle: Long, pkg: String): Boolean
    @JvmStatic private external fun nativeCheckUrl(handle: Long, urlOrTitle: String): ByteArray?
    @JvmStatic private external fun nativeCheckDomain(handle: Long, domain: String): Boolean
    @JvmStatic private external fun nativeCheckSettingsTamper(handle: Long, pkg: String, screenText: String): Boolean
    @JvmStatic private external fun nativeInspectDns(handle: Long, queryBytes: ByteArray): ByteArray?
    @JvmStatic private external fun nativeExtractTlsSni(payloadBytes: ByteArray): ByteArray?
    @JvmStatic private external fun nativeIsBlockedDohIpv4(a: Int, b: Int, c: Int, d: Int): Boolean
    @JvmStatic private external fun nativeQuerySntpUtc(): Long
}
