package com.control.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.control.app.NativeEngine
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local Android VpnService that intercepts DNS UDP/53 (IPv4 + IPv6) traffic via Rust `dl-android-ffi`:
 * - Blocked domains (and DoH bootstrap domains when web rules are active) receive an instant
 *   RFC-1035 NXDOMAIN response directly from Rust.
 * - Allowed queries are forwarded asynchronously on a bounded 8-thread pool over `protect()`ed
 *   UDP sockets to the active network's upstream DNS (fallback 1.1.1.1 / 8.8.8.8).
 * - Public DoH IPv4/IPv6 TCP/443 and DoT TCP/853 packets receive an immediate TCP RST when locked
 *   with web rules so browsers fall back to local DNS instantly instead of hanging for 30s.
 */
class ControlVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var workerThread: Thread? = null
    private var dnsExecutor: ExecutorService? = null
    private val writeLock = Any()

    companion object {
        const val ACTION_START = "com.control.app.vpn.START"
        const val ACTION_STOP = "com.control.app.vpn.STOP"

        private const val CHANNEL_ID = "control_vpn_channel"
        private const val NOTIF_ID = 47822

        private const val VPN_ADDRESS_V4 = "10.215.173.1"
        private const val VPN_DNS_V4 = "10.215.173.2"
        private const val VPN_ADDRESS_V6 = "fd00:c047:726f:6c::1"
        private const val VPN_DNS_V6 = "fd00:c047:726f:6c::2"

        private val DOH_BLOCKLIST_IPV4 = listOf(
            "1.1.1.1", "1.0.0.1",
            "8.8.8.8", "8.8.4.4",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220",
            "94.140.14.14", "94.140.15.15",
            "76.76.2.0", "76.76.10.0",
            "45.90.28.0", "45.90.30.0",
            "185.228.168.168",
        )

        private val DOH_BLOCKLIST_IPV6 = listOf(
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2620:fe::fe",
            "2620:fe::9",
        )

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        promoteToForeground()
        startVpn()
        return START_STICKY
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun promoteToForeground() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Control Local DNS Filter",
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("Control DNS Filter")
            .setContentText("Filtering blocked websites locally")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForeground(NOTIF_ID, notif)
            }
        }
    }

    private fun startVpn() {
        if (running.getAndSet(true)) return
        NativeEngine.ensureInitialized(this)

        val builder = Builder()
            .setSession("Control Local DNS Filter")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS_V4, 32)
            .addDnsServer(VPN_DNS_V4)
            .addRoute(VPN_DNS_V4, 32)

        for (ip in DOH_BLOCKLIST_IPV4) {
            runCatching { builder.addRoute(ip, 32) }
        }

        // IPv6 ULA TUN + DNS + major public IPv6 DoH endpoints
        runCatching {
            builder.addAddress(VPN_ADDRESS_V6, 128)
            builder.addDnsServer(VPN_DNS_V6)
            builder.addRoute(VPN_DNS_V6, 128)
            for (ip6 in DOH_BLOCKLIST_IPV6) {
                runCatching { builder.addRoute(ip6, 128) }
            }
        }

        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish()
        if (pfd == null) {
            running.set(false)
            return
        }
        tunInterface = pfd
        isRunning = true
        dnsExecutor = Executors.newFixedThreadPool(8)
        workerThread = Thread({ runTunLoop(pfd) }, "ControlVpnTun").apply { start() }
    }

    private fun stopVpn() {
        running.set(false)
        isRunning = false
        runCatching { tunInterface?.close() }
        tunInterface = null
        workerThread?.interrupt()
        workerThread = null
        runCatching { dnsExecutor?.shutdownNow() }
        dnsExecutor = null
    }

    private fun resolveUpstreamDns(): InetAddress {
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            val props = if (active != null) cm.getLinkProperties(active) else null
            val candidate = props?.dnsServers?.firstOrNull { addr ->
                val host = addr.hostAddress
                addr is Inet4Address && host != VPN_DNS_V4 && host != VPN_ADDRESS_V4
            }
            if (candidate != null) return candidate
        }
        return runCatching { InetAddress.getByName("1.1.1.1") }
            .getOrElse { InetAddress.getByName("8.8.8.8") }
    }

    private fun writeTun(output: FileOutputStream, data: ByteArray) {
        synchronized(writeLock) {
            runCatching { output.write(data) }
        }
    }

    private fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val packet = ByteArray(32767)

        while (running.get()) {
            val len = try {
                input.read(packet)
            } catch (_: Exception) {
                break
            }
            if (len < 20) continue
            val version = (packet[0].toInt() ushr 4) and 0x0F
            when (version) {
                4 -> handleIpv4Packet(packet, len, output)
                6 -> handleIpv6Packet(packet, len, output)
            }
        }
    }

    private fun handleIpv4Packet(packet: ByteArray, len: Int, output: FileOutputStream) {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return
        val proto = packet[9].toInt() and 0xFF

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val dstA = dstIp[0].toInt() and 0xFF
        val dstB = dstIp[1].toInt() and 0xFF
        val dstC = dstIp[2].toInt() and 0xFF
        val dstD = dstIp[3].toInt() and 0xFF

        // TCP (DoT / DoH / SNI) -> send immediate TCP RST when locked with web rules
        if (proto == 6 && len >= ihl + 20) {
            if (!NativeEngine.isLockedFast || !NativeEngine.hasWebRulesFast) return
            val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
            val tcpFlags = packet[ihl + 13].toInt() and 0xFF
            if ((tcpFlags and 0x04) != 0) return // ignore incoming RST

            var shouldReset = dstPort == 853 ||
                (dstPort == 443 && NativeEngine.isBlockedDohIpv4(dstA, dstB, dstC, dstD))
            if (!shouldReset) {
                val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadOffset = ihl + tcpHeaderLen
                if (tcpHeaderLen >= 20 && payloadOffset < len) {
                    val sni = NativeEngine.extractTlsSni(packet.copyOfRange(payloadOffset, len))
                    if (sni != null && NativeEngine.checkDomain(this, sni)) {
                        shouldReset = true
                    }
                }
            }
            if (shouldReset) {
                val seqNum = readUint32(packet, ihl + 4)
                val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadLen = (len - (ihl + tcpHeaderLen)).coerceAtLeast(0)
                val synFinBump = if ((tcpFlags and 0x03) != 0) 1L else 0L
                val ackNum = (seqNum + payloadLen + synFinBump) and 0xFFFFFFFFL
                val rst = buildIpv4TcpRst(dstIp, srcIp, dstPort, srcPort, ackNum)
                writeTun(output, rst)
            }
            return
        }

        // UDP/53 DNS
        if (proto == 17) {
            val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
            if (dstPort != 53) return

            val udpTotalLen = ((packet[ihl + 4].toInt() and 0xFF) shl 8) or (packet[ihl + 5].toInt() and 0xFF)
            val dnsOffset = ihl + 8
            if (dnsOffset >= len || udpTotalLen < 8) return
            val clampedDnsLen = minOf(len - dnsOffset, udpTotalLen - 8)
            if (clampedDnsLen <= 0) return
            val dnsQuery = packet.copyOfRange(dnsOffset, dnsOffset + clampedDnsLen)

            val nxdomain = NativeEngine.inspectDns(this, dnsQuery)
            if (nxdomain != null) {
                writeTun(output, buildIpv4UdpResponse(dstIp, srcIp, dstPort, srcPort, nxdomain))
                return
            }

            dnsExecutor?.execute {
                val upstream = resolveUpstreamDns()
                val reply = forwardDnsUpstream(dnsQuery, upstream) ?: return@execute
                writeTun(output, buildIpv4UdpResponse(dstIp, srcIp, dstPort, srcPort, reply))
            }
        }
    }

    private fun handleIpv6Packet(packet: ByteArray, len: Int, output: FileOutputStream) {
        if (len < 48) return
        val nextHeader = packet[6].toInt() and 0xFF
        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        val hdrOffset = 40

        // TCP/443 or TCP/853 to routed IPv6 DoH endpoints -> instant TCP RST
        if (nextHeader == 6 && len >= hdrOffset + 20) {
            if (!NativeEngine.isLockedFast || !NativeEngine.hasWebRulesFast) return
            val srcPort = ((packet[hdrOffset].toInt() and 0xFF) shl 8) or (packet[hdrOffset + 1].toInt() and 0xFF)
            val dstPort = ((packet[hdrOffset + 2].toInt() and 0xFF) shl 8) or (packet[hdrOffset + 3].toInt() and 0xFF)
            val tcpFlags = packet[hdrOffset + 13].toInt() and 0xFF
            if ((tcpFlags and 0x04) != 0) return
            if (dstPort == 853 || dstPort == 443) {
                val seqNum = readUint32(packet, hdrOffset + 4)
                val tcpHeaderLen = ((packet[hdrOffset + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadLen = (len - (hdrOffset + tcpHeaderLen)).coerceAtLeast(0)
                val synFinBump = if ((tcpFlags and 0x03) != 0) 1L else 0L
                val ackNum = (seqNum + payloadLen + synFinBump) and 0xFFFFFFFFL
                val rst = buildIpv6TcpRst(dstIp, srcIp, dstPort, srcPort, ackNum)
                writeTun(output, rst)
            }
            return
        }

        // UDP/53 IPv6 DNS
        if (nextHeader == 17) {
            val srcPort = ((packet[hdrOffset].toInt() and 0xFF) shl 8) or (packet[hdrOffset + 1].toInt() and 0xFF)
            val dstPort = ((packet[hdrOffset + 2].toInt() and 0xFF) shl 8) or (packet[hdrOffset + 3].toInt() and 0xFF)
            if (dstPort != 53) return

            val udpTotalLen = ((packet[hdrOffset + 4].toInt() and 0xFF) shl 8) or (packet[hdrOffset + 5].toInt() and 0xFF)
            val dnsOffset = hdrOffset + 8
            if (dnsOffset >= len || udpTotalLen < 8) return
            val clampedDnsLen = minOf(len - dnsOffset, udpTotalLen - 8)
            if (clampedDnsLen <= 0) return
            val dnsQuery = packet.copyOfRange(dnsOffset, dnsOffset + clampedDnsLen)

            val nxdomain = NativeEngine.inspectDns(this, dnsQuery)
            if (nxdomain != null) {
                writeTun(output, buildIpv6UdpResponse(dstIp, srcIp, dstPort, srcPort, nxdomain))
                return
            }

            dnsExecutor?.execute {
                val upstream = resolveUpstreamDns()
                val reply = forwardDnsUpstream(dnsQuery, upstream) ?: return@execute
                writeTun(output, buildIpv6UdpResponse(dstIp, srcIp, dstPort, srcPort, reply))
            }
        }
    }

    private fun forwardDnsUpstream(query: ByteArray, upstream: InetAddress): ByteArray? {
        val sock = DatagramSocket()
        return try {
            if (!protect(sock)) return null
            sock.soTimeout = 2000
            sock.send(DatagramPacket(query, query.size, upstream, 53))
            val respBuf = ByteArray(1500)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            sock.receive(respPkt)
            respBuf.copyOf(respPkt.length)
        } catch (_: Exception) {
            null
        } finally {
            sock.close()
        }
    }

    private fun readUint32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    private fun onesComplementChecksum(vararg chunks: ByteArray): Int {
        var sum = 0L
        for (chunk in chunks) {
            var i = 0
            while (i + 1 < chunk.size) {
                sum += ((chunk[i].toInt() and 0xFF) shl 8) or (chunk[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < chunk.size) {
                sum += (chunk[i].toInt() and 0xFF) shl 8
            }
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun buildIpv4TcpRst(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        ackNum: Long,
    ): ByteArray {
        val totalLen = 20 + 20
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(6.toByte())
        buf.putShort(0)
        buf.put(srcIp)
        buf.put(dstIp)

        val tcp = ByteBuffer.allocate(20)
        tcp.putShort(srcPort.toShort())
        tcp.putShort(dstPort.toShort())
        tcp.putInt(0)
        tcp.putInt(ackNum.toInt())
        tcp.put(0x50.toByte()) // 20-byte TCP header
        tcp.put(0x14.toByte()) // RST | ACK
        tcp.putShort(0)
        tcp.putShort(0)
        tcp.putShort(0)
        val tcpArr = tcp.array()

        val pseudo = ByteBuffer.allocate(12).apply {
            put(srcIp)
            put(dstIp)
            put(0.toByte())
            put(6.toByte())
            putShort(20.toShort())
        }.array()
        val tcpCsum = onesComplementChecksum(pseudo, tcpArr)
        tcpArr[16] = (tcpCsum ushr 8).toByte()
        tcpArr[17] = (tcpCsum and 0xFF).toByte()

        buf.put(tcpArr)
        val arr = buf.array()
        val ipCsum = onesComplementChecksum(arr.copyOfRange(0, 20))
        arr[10] = (ipCsum ushr 8).toByte()
        arr[11] = (ipCsum and 0xFF).toByte()
        return arr
    }

    private fun buildIpv6TcpRst(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        ackNum: Long,
    ): ByteArray {
        val tcp = ByteBuffer.allocate(20)
        tcp.putShort(srcPort.toShort())
        tcp.putShort(dstPort.toShort())
        tcp.putInt(0)
        tcp.putInt(ackNum.toInt())
        tcp.put(0x50.toByte())
        tcp.put(0x14.toByte()) // RST | ACK
        tcp.putShort(0)
        tcp.putShort(0)
        tcp.putShort(0)
        val tcpArr = tcp.array()

        val pseudo = ByteBuffer.allocate(40).apply {
            put(srcIp)
            put(dstIp)
            putInt(20)
            put(0.toByte()); put(0.toByte()); put(0.toByte()); put(6.toByte())
        }.array()
        val tcpCsum = onesComplementChecksum(pseudo, tcpArr)
        tcpArr[16] = (tcpCsum ushr 8).toByte()
        tcpArr[17] = (tcpCsum and 0xFF).toByte()

        val buf = ByteBuffer.allocate(40 + 20)
        buf.putInt(0x60000000)
        buf.putShort(20.toShort())
        buf.put(6.toByte())
        buf.put(64.toByte())
        buf.put(srcIp)
        buf.put(dstIp)
        buf.put(tcpArr)
        return buf.array()
    }

    private fun buildIpv4UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray,
    ): ByteArray {
        val totalLen = 20 + 8 + udpPayload.size
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        buf.put(srcIp)
        buf.put(dstIp)

        val arr = buf.array()
        val ipCsum = onesComplementChecksum(arr.copyOfRange(0, 20))
        arr[10] = (ipCsum ushr 8).toByte()
        arr[11] = (ipCsum and 0xFF).toByte()

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((8 + udpPayload.size).toShort())
        buf.putShort(0)
        buf.put(udpPayload)
        return arr
    }

    private fun buildIpv6UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray,
    ): ByteArray {
        val udpLen = 8 + udpPayload.size
        val udp = ByteBuffer.allocate(udpLen)
        udp.putShort(srcPort.toShort())
        udp.putShort(dstPort.toShort())
        udp.putShort(udpLen.toShort())
        udp.putShort(0)
        udp.put(udpPayload)
        val udpArr = udp.array()

        val pseudo = ByteBuffer.allocate(40).apply {
            put(srcIp)
            put(dstIp)
            putInt(udpLen)
            put(0.toByte()); put(0.toByte()); put(0.toByte()); put(17.toByte())
        }.array()
        var udpCsum = onesComplementChecksum(pseudo, udpArr)
        if (udpCsum == 0) udpCsum = 0xFFFF
        udpArr[6] = (udpCsum ushr 8).toByte()
        udpArr[7] = (udpCsum and 0xFF).toByte()

        val buf = ByteBuffer.allocate(40 + udpLen)
        buf.putInt(0x60000000)
        buf.putShort(udpLen.toShort())
        buf.put(17.toByte())
        buf.put(64.toByte())
        buf.put(srcIp)
        buf.put(dstIp)
        buf.put(udpArr)
        return buf.array()
    }
}
