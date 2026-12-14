package com.control.app

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import java.io.File
import java.util.TimeZone

/**
 * Thread-safe JNI singleton wrapping the Rust `dl-android-ffi` engine (`libdl_android_ffi.so`).
 */
object NativeEngine {
    init {
        System.loadLibrary("control_jni")
    }

    @Volatile
    private var handle: Long = 0L
    private val lock = Any()

    fun ensureInitialized(context: Context): Long {
        val current = handle
        if (current != 0L) return current
        synchronized(lock) {
            if (handle == 0L) {
                val appCtx = context.applicationContext
                val storageCtx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    appCtx.createDeviceProtectedStorageContext()
                } else {
                    appCtx
                }
                val dir = File(storageCtx.filesDir, "control_state")
                dir.mkdirs()
                val salt = runCatching {
                    Settings.Secure.getString(appCtx.contentResolver, Settings.Secure.ANDROID_ID)
                }.getOrNull().orEmpty().ifBlank { "${Build.BRAND}-${Build.MODEL}" }
                handle = nativeInit(dir.absolutePath, salt, SystemClock.elapsedRealtime())
                if (handle != 0L) {
                    val offsetSecs = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
                    nativeSetTzOffset(handle, offsetSecs)
                }
            }
            return handle
        }
    }

    fun tick(context: Context, foregroundPkg: String? = null, ntpUtc: Long = 0L): String {
        val h = ensureInitialized(context)
        synchronized(lock) {
            val offsetSecs = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
            nativeSetTzOffset(h, offsetSecs)
            return nativeTick(h, SystemClock.elapsedRealtime(), foregroundPkg, ntpUtc) ?: "{}"
        }
    }

    fun statusJson(context: Context): String {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeStatusJson(h) ?: "{}"
        }
    }

    fun stateJson(context: Context): String {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeStateJson(h) ?: "{}"
        }
    }

    fun applyCommand(context: Context, cmdJson: String): String {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeApplyCommand(h, cmdJson) ?: """{"ok":false,"error":"native error"}"""
        }
    }

    fun stageRemoteList(context: Context, listId: String, body: String, etag: String?): String {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeStageRemoteList(h, listId, body, etag)
                ?: """{"ok":false,"error":"native error"}"""
        }
    }

    fun checkPackage(context: Context, pkg: String): Boolean {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeCheckPackage(h, pkg)
        }
    }

    fun checkUrl(context: Context, urlOrTitle: String): String? {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeCheckUrl(h, urlOrTitle)
        }
    }

    fun checkDomain(context: Context, domain: String): Boolean {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeCheckDomain(h, domain)
        }
    }

    fun checkSettingsTamper(context: Context, pkg: String, screenText: String): Boolean {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeCheckSettingsTamper(h, pkg, screenText)
        }
    }

    fun inspectDns(context: Context, queryBytes: ByteArray): ByteArray? {
        val h = ensureInitialized(context)
        synchronized(lock) {
            return nativeInspectDns(h, queryBytes)
        }
    }

    fun extractTlsSni(payloadBytes: ByteArray): String? = nativeExtractTlsSni(payloadBytes)

    fun isBlockedDohIpv4(a: Int, b: Int, c: Int, d: Int): Boolean =
        nativeIsBlockedDohIpv4(a, b, c, d)

    @JvmStatic private external fun nativeInit(dataDir: String, deviceSalt: String, uptimeMs: Long): Long
    @JvmStatic private external fun nativeFree(handle: Long)
    @JvmStatic private external fun nativeSetTzOffset(handle: Long, offsetSecs: Int)
    @JvmStatic private external fun nativeTick(handle: Long, uptimeMs: Long, foregroundPkg: String?, ntpUtc: Long): String?
    @JvmStatic private external fun nativeStatusJson(handle: Long): String?
    @JvmStatic private external fun nativeStateJson(handle: Long): String?
    @JvmStatic private external fun nativeApplyCommand(handle: Long, cmdJson: String): String?
    @JvmStatic private external fun nativeStageRemoteList(handle: Long, listId: String, body: String, etag: String?): String?
    @JvmStatic private external fun nativeCheckPackage(handle: Long, pkg: String): Boolean
    @JvmStatic private external fun nativeCheckUrl(handle: Long, urlOrTitle: String): String?
    @JvmStatic private external fun nativeCheckDomain(handle: Long, domain: String): Boolean
    @JvmStatic private external fun nativeCheckSettingsTamper(handle: Long, pkg: String, screenText: String): Boolean
    @JvmStatic private external fun nativeInspectDns(handle: Long, queryBytes: ByteArray): ByteArray?
    @JvmStatic private external fun nativeExtractTlsSni(payloadBytes: ByteArray): String?
    @JvmStatic private external fun nativeIsBlockedDohIpv4(a: Int, b: Int, c: Int, d: Int): Boolean
}
