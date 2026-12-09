package com.control.app.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.control.app.NativeEngine
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local Android VpnService that intercepts DNS UDP/53 traffic via Rust `dl-android-ffi`:
 * - Blocked domains receive an instant RFC-1035 NXDOMAIN response directly from Rust.
 * - Allowed queries are forwarded over a `protect()`ed UDP socket to upstream DNS.
 * - Public DoH IPv4/443 endpoints and DoT TCP/853 packets are dropped when locked.
 */
class ControlVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var workerThread: Thread? = null

    companion object {
        const val ACTION_START = "com.control.app.vpn.START"
        const val ACTION_STOP = "com.control.app.vpn.STOP"

        private const val VPN_ADDRESS = "10.215.173.1"
        private const val VPN_DNS = "10.215.173.2"
        private const val UPSTREAM_DNS = "1.1.1.1"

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
        startVpn()
        return START_STICKY
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn() {
        if (running.getAndSet(true)) return
        NativeEngine.ensureInitialized(this)

        val builder = Builder()
            .setSession("Control Local DNS Filter")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS)
            // Route our virtual DNS server plus well-known public DoH/DoT endpoints into TUN
            .addRoute(VPN_DNS, 32)
            .addRoute("1.1.1.1", 32)
            .addRoute("1.0.0.1", 32)
            .addRoute("8.8.8.8", 32)
            .addRoute("8.8.4.4", 32)
            .addRoute("9.9.9.9", 32)

        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish()
        if (pfd == null) {
            running.set(false)
            return
        }
        tunInterface = pfd
        isRunning = true

        workerThread = Thread({ runTunLoop(pfd) }, "ControlVpnTun").apply { start() }
    }

    private fun stopVpn() {
        running.set(false)
        isRunning = false
        runCatching { tunInterface?.close() }
        tunInterface = null
        workerThread?.interrupt()
        workerThread = null
    }

    private fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val packet = ByteArray(32767)
        val upstreamAddr = InetAddress.getByName(UPSTREAM_DNS)

        while (running.get()) {
            val len = try {
                input.read(packet)
            } catch (_: Exception) {
                break
            }
            if (len < 20) continue
            val version = (packet[0].toInt() ushr 4) and 0x0F
            if (version != 4) continue

            val ihl = (packet[0].toInt() and 0x0F) * 4
            if (ihl < 20 || len < ihl + 8) continue
            val proto = packet[9].toInt() and 0xFF

            val dstA = packet[16].toInt() and 0xFF
            val dstB = packet[17].toInt() and 0xFF
            val dstC = packet[18].toInt() and 0xFF
            val dstD = packet[19].toInt() and 0xFF

            // Drop TCP/853 (DoT) and TCP/443 to public DoH endpoints
            if (proto == 6 && len >= ihl + 20) {
                val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
                if (dstPort == 853 || (dstPort == 443 && NativeEngine.isBlockedDohIpv4(dstA, dstB, dstC, dstD))) {
                    continue
                }
                // Inspect TLS ClientHello SNI if TCP payload exists
                val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadOffset = ihl + tcpHeaderLen
                if (payloadOffset < len) {
                    val tlsPayload = packet.copyOfRange(payloadOffset, len)
                    val sni = NativeEngine.extractTlsSni(tlsPayload)
                    if (sni != null && NativeEngine.checkDomain(this, sni)) {
                        continue
                    }
                }
                continue
            }

            // Handle UDP/53 DNS queries
            if (proto == 17) {
                val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
                val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
                if (dstPort != 53) continue

                val dnsOffset = ihl + 8
                if (dnsOffset >= len) continue
                val dnsQuery = packet.copyOfRange(dnsOffset, len)

                // Ask Rust engine: returns NXDOMAIN bytes if blocked, null if allowed
                val nxdomain = NativeEngine.inspectDns(this, dnsQuery)
                val dnsReply = nxdomain ?: forwardDnsUpstream(dnsQuery, upstreamAddr) ?: continue

                val ipResp = buildIpv4UdpResponse(
                    srcIp = packet.copyOfRange(16, 20),
                    dstIp = packet.copyOfRange(12, 16),
                    srcPort = dstPort,
                    dstPort = srcPort,
                    udpPayload = dnsReply,
                )
                runCatching { output.write(ipResp) }
            }
        }
    }

    private fun forwardDnsUpstream(query: ByteArray, upstream: InetAddress): ByteArray? {
        val sock = DatagramSocket()
        return try {
            protect(sock)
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
        buf.putShort(0) // IP checksum placeholder
        buf.put(srcIp)
        buf.put(dstIp)

        // Compute IPv4 header checksum
        val arr = buf.array()
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val csum = sum.inv() and 0xFFFF
        arr[10] = (csum ushr 8).toByte()
        arr[11] = (csum and 0xFF).toByte()

        // UDP header (checksum 0 is valid in IPv4 UDP)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((8 + udpPayload.size).toShort())
        buf.putShort(0)
        buf.put(udpPayload)
        return arr
    }
}
