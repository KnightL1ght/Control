package com.control.app.net

import android.content.Context
import com.control.app.NativeEngine
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/**
 * SSRF-hardened HTTPS-only GitHub community list fetcher.
 * - Normalizes `github.com/<org>/<repo>/blob/<ref>/<path>` URLs to `raw.githubusercontent.com`.
 * - Rejects non-HTTPS URLs and redirects.
 * - Rejects all private/reserved IPv4 & IPv6 CIDRs both pre-connect AND on the actually
 *   connected socket peer address (prevents DNS rebinding).
 * - Caps response body at 8 MB and stages into Rust `stageRemoteList` (never auto-activates).
 */
object RemoteListFetcher {
    private const val MAX_BYTES = 8 * 1024 * 1024

    fun normalizeGithubUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        val match = Regex("^https://github\\.com/([^/]+)/([^/]+)/blob/(.+)$").matchEntire(trimmed)
        return if (match != null) {
            val (owner, repo, rest) = match.destructured
            "https://raw.githubusercontent.com/$owner/$repo/$rest"
        } else {
            trimmed
        }
    }

    fun fetchAndStage(context: Context, listId: String, rawUrl: String, etag: String? = null): String {
        val urlStr = normalizeGithubUrl(rawUrl)
        if (!urlStr.startsWith("https://") || urlStr.contains('\r') || urlStr.contains('\n')) {
            return """{"ok":false,"error":"Only clean https:// URLs are allowed"}"""
        }
        val url = try {
            URL(urlStr)
        } catch (e: Exception) {
            return """{"ok":false,"error":"Invalid URL: ${e.message}"}"""
        }
        val host = url.host
        if (host.isNullOrBlank()) {
            return """{"ok":false,"error":"Invalid host"}"""
        }

        // Pre-resolution SSRF check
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
            sslSocketFactory = PublicOnlySslSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory())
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

    private fun isNonPublicIpv4Bytes(b: ByteArray, offset: Int = 0): Boolean {
        val o0 = b[offset].toInt() and 0xFF
        val o1 = b[offset + 1].toInt() and 0xFF
        val o2 = b[offset + 2].toInt() and 0xFF
        return when {
            o0 == 0 -> true // 0.0.0.0/8
            o0 == 10 -> true // RFC1918
            o0 == 100 && o1 in 64..127 -> true // CGNAT 100.64.0.0/10
            o0 == 127 -> true // Loopback
            o0 == 169 && o1 == 254 -> true // Link-local
            o0 == 172 && o1 in 16..31 -> true // RFC1918
            o0 == 192 && o1 == 0 && o2 == 0 -> true // IETF protocol assignments
            o0 == 192 && o1 == 168 -> true // RFC1918
            o0 == 198 && (o1 == 18 || o1 == 19) -> true // Benchmarking 198.18.0.0/15
            o0 >= 224 -> true // Multicast 224.0.0.0/4 + Reserved 240.0.0.0/4
            else -> false
        }
    }

    internal fun isNonPublicIp(addr: InetAddress): Boolean {
        if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return true
        }
        if (addr is Inet4Address) {
            return isNonPublicIpv4Bytes(addr.address)
        } else if (addr is Inet6Address) {
            val b = addr.address
            val first = b[0].toInt() and 0xFF
            // ULA fc00::/7
            if ((first and 0xFE) == 0xFC) return true
            // IPv4-mapped ::ffff:0:0/96
            val isV4Mapped = (0 until 10).all { b[it].toInt() == 0 } &&
                (b[10].toInt() and 0xFF) == 0xFF &&
                (b[11].toInt() and 0xFF) == 0xFF
            if (isV4Mapped) return isNonPublicIpv4Bytes(b, 12)
            // NAT64 well-known prefix 64:ff9b::/96
            val isNat64 = (b[0].toInt() and 0xFF) == 0x00 &&
                (b[1].toInt() and 0xFF) == 0x64 &&
                (b[2].toInt() and 0xFF) == 0xFF &&
                (b[3].toInt() and 0xFF) == 0x9B &&
                (4 until 12).all { b[it].toInt() == 0 }
            if (isNat64) return isNonPublicIpv4Bytes(b, 12)
        }
        return false
    }

    private class PublicOnlySslSocketFactory(
        private val delegate: SSLSocketFactory,
    ) : SSLSocketFactory() {
        private fun verifyPeer(sock: Socket): Socket {
            val peer = sock.inetAddress
            if (peer == null || isNonPublicIp(peer)) {
                runCatching { sock.close() }
                throw IOException("Blocked connection to non-public peer IP: ${peer?.hostAddress}")
            }
            return sock
        }

        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
        override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
            verifyPeer(delegate.createSocket(s, host, port, autoClose))
        override fun createSocket(host: String?, port: Int): Socket =
            verifyPeer(delegate.createSocket(host, port))
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            verifyPeer(delegate.createSocket(host, port, localHost, localPort))
        override fun createSocket(host: InetAddress?, port: Int): Socket =
            verifyPeer(delegate.createSocket(host, port))
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            verifyPeer(delegate.createSocket(address, port, localAddress, localPort))
    }
}
