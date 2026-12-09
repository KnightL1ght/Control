package com.control.app.net

import android.content.Context
import com.control.app.NativeEngine
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * SSRF-hardened HTTPS-only GitHub community list fetcher.
 * - Rejects non-HTTPS URLs and redirects.
 * - Pre-resolves DNS and rejects loopback, RFC1918, link-local, CGNAT, and IPv6 ULA addresses.
 * - Caps response body at 8 MB and stages into Rust `stageRemoteList` (never auto-activates).
 */
object RemoteListFetcher {
    private const val MAX_BYTES = 8 * 1024 * 1024

    fun fetchAndStage(context: Context, listId: String, rawUrl: String, etag: String? = null): String {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("https://") || urlStr.contains('\r') || urlStr.contains('\n')) {
            return """{"ok":false,"error":"Only clean https:// URLs are allowed"}"""
        }
        val url = URL(urlStr)
        val host = url.host
        if (host.isNullOrBlank()) {
            return """{"ok":false,"error":"Invalid host"}"""
        }

        // DNS pre-resolution SSRF check
        val resolved = try {
            InetAddress.getAllByName(host)
        } catch (e: Exception) {
            return """{"ok":false,"error":"DNS failed: ${e.message}"}"""
        }
        if (resolved.isEmpty() || resolved.any { isNonPublicIp(it) }) {
            return """{"ok":false,"error":"Blocked private/non-public IP for $host"}"""
        }

        val conn = (url.openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = 10_000
            readTimeout = 15_000
            requestMethod = "GET"
            if (!etag.isNullOrBlank() && !etag.contains('\r') && !etag.contains('\n')) {
                setRequestProperty("If-None-Match", etag)
            }
        }
        return try {
            val code = conn.responseCode
            if (code == 304) {
                return """{"ok":true,"status":"not_modified"}"""
            }
            if (code != 200) {
                return """{"ok":false,"error":"Upstream HTTP $code"}"""
            }
            val newEtag = conn.getHeaderField("ETag")
            val out = ByteArrayOutputStream()
            conn.inputStream.use { input ->
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_BYTES) {
                        return """{"ok":false,"error":"List exceeds 8 MB safety limit"}"""
                    }
                    out.write(buf, 0, n)
                }
            }
            val body = out.toString("UTF-8")
            NativeEngine.stageRemoteList(context, listId, body, newEtag)
        } catch (e: Exception) {
            """{"ok":false,"error":"Fetch failed: ${e.message}"}"""
        } finally {
            conn.disconnect()
        }
    }

    private fun isNonPublicIp(addr: InetAddress): Boolean {
        if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return true
        }
        if (addr is Inet4Address) {
            val b = addr.address
            val o0 = b[0].toInt() and 0xFF
            val o1 = b[1].toInt() and 0xFF
            // CGNAT 100.64.0.0/10
            if (o0 == 100 && o1 in 64..127) return true
        } else if (addr is Inet6Address) {
            val b = addr.address
            val first = b[0].toInt() and 0xFF
            // ULA fc00::/7
            if ((first and 0xFE) == 0xFC) return true
        }
        return false
    }
}
