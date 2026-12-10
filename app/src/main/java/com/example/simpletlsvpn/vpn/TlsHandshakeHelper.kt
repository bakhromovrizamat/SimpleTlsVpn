package com.example.simpletlsvpn.vpn

import android.net.VpnService
import com.example.simpletlsvpn.model.TunnelMode
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object TlsHandshakeHelper {

    data class HostAndPort(
        val host: String,
        val parsedPort: Int?
    )

    data class ConnectionInfo(
        val socket: Socket,
        val targetAddress: String,
        val sniUsed: String,
        val effectivePort: Int,
        val latencyMs: Long,
        val protocol: String,
        val cipherSuite: String,
        val isTls: Boolean,
        val hasSeparateServer: Boolean
    )

    private fun isIpv4Literal(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        return parts.all { part ->
            val num = part.toIntOrNull()
            num != null && num in 0..255
        }
    }

    fun parseHostAndPort(raw: String): HostAndPort {
        var h = raw.trim()
        if (h.startsWith("https://", ignoreCase = true)) {
            h = h.substring(8)
        } else if (h.startsWith("http://", ignoreCase = true)) {
            h = h.substring(7)
        }
        val slashIdx = h.indexOf('/')
        if (slashIdx >= 0) {
            h = h.substring(0, slashIdx)
        }
        var parsedPort: Int? = null
        val colonIdx = h.indexOf(':')
        if (colonIdx >= 0) {
            val portStr = h.substring(colonIdx + 1).trim()
            val p = portStr.toIntOrNull()
            if (p != null && p in 1..65535) {
                parsedPort = p
            }
            h = h.substring(0, colonIdx)
        }
        return HostAndPort(h.trim(), parsedPort)
    }

    fun sanitizeHost(raw: String): String = parseHostAndPort(raw).host

    fun resolveIpv4(vpnService: VpnService?, host: String): Inet4Address {
        val clean = sanitizeHost(host)
        if (clean.isEmpty()) {
            throw IOException("Host manzili bo'sh")
        }

        if (isIpv4Literal(clean)) {
            val addr = InetAddress.getByName(clean)
            if (addr is Inet4Address) return addr
        }

        try {
            val all = InetAddress.getAllByName(clean)
            val ipv4 = all.firstOrNull { it is Inet4Address } as? Inet4Address
            if (ipv4 != null) {
                return ipv4
            }
        } catch (_: Exception) {
        }

        val dnsServers = listOf("8.8.8.8", "1.1.1.1", "9.9.9.9")
        for (dns in dnsServers) {
            val queried = queryIpv4OverUdpDns(vpnService, clean, dns)
            if (queried != null) {
                return queried
            }
        }

        throw IOException("IPv4 DNS xatosi: '$clean' uchun IPv4 manzil topilmadi")
    }

    private fun queryIpv4OverUdpDns(
        vpnService: VpnService?,
        domain: String,
        dnsServerIp: String
    ): Inet4Address? {
        var udp: DatagramSocket? = null
        return try {
            udp = DatagramSocket()
            vpnService?.protect(udp)
            udp.soTimeout = 2000

            val query = buildDnsARecordQuery(domain)
            val serverAddr = InetAddress.getByName(dnsServerIp)
            udp.send(DatagramPacket(query, query.size, serverAddr, 53))

            val buf = ByteArray(1024)
            val respPacket = DatagramPacket(buf, buf.size)
            udp.receive(respPacket)

            parseDnsARecordResponse(domain, buf, respPacket.length)
        } catch (_: Exception) {
            null
        } finally {
            try {
                udp?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun buildDnsARecordQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x24)
        out.write(0x42)
        out.write(0x01)
        out.write(0x00)
        out.write(0x00)
        out.write(0x01)
        out.write(byteArrayOf(0, 0, 0, 0, 0, 0))

        for (label in domain.split(".")) {
            if (label.isNotEmpty()) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                out.write(bytes.size and 0xFF)
                out.write(bytes)
            }
        }
        out.write(0x00)
        out.write(0x00)
        out.write(0x01)
        out.write(0x00)
        out.write(0x01)
        return out.toByteArray()
    }

    private fun parseDnsARecordResponse(domain: String, resp: ByteArray, len: Int): Inet4Address? {
        if (len < 12) return null
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        if (anCount <= 0) return null

        var offset = 12
        while (offset < len) {
            val b = resp[offset].toInt() and 0xFF
            if (b == 0) {
                offset += 1
                break
            }
            if ((b and 0xC0) == 0xC0) {
                offset += 2
                break
            }
            offset += 1 + b
        }
        offset += 4

        for (i in 0 until anCount) {
            if (offset >= len) break
            val nameByte = resp[offset].toInt() and 0xFF
            if ((nameByte and 0xC0) == 0xC0) {
                offset += 2
            } else {
                while (offset < len) {
                    val b = resp[offset].toInt() and 0xFF
                    if (b == 0) {
                        offset += 1
                        break
                    }
                    offset += 1 + b
                }
            }

            if (offset + 10 > len) break
            val rType = ((resp[offset].toInt() and 0xFF) shl 8) or (resp[offset + 1].toInt() and 0xFF)
            val rdLen = ((resp[offset + 8].toInt() and 0xFF) shl 8) or (resp[offset + 9].toInt() and 0xFF)
            offset += 10

            if (rType == 1 && rdLen == 4 && offset + 4 <= len) {
                val ipBytes = resp.copyOfRange(offset, offset + 4)
                val addr = InetAddress.getByAddress(domain, ipBytes)
                if (addr is Inet4Address) {
                    return addr
                }
            }
            offset += rdLen
        }
        return null
    }

    private fun createTrustAllSslContext(): SSLContext {
        val trustAll = arrayOf<TrustManager>(
            object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
        )
        return SSLContext.getInstance("TLS").apply {
            init(null, trustAll, SecureRandom())
        }
    }

    fun shouldUseTls(port: Int, mode: TunnelMode): Boolean {
        return when (mode) {
            TunnelMode.TLS_SNI_TUNNEL -> true
            TunnelMode.HTTP_SNI_PROXY -> false
            TunnelMode.AUTO_SNI -> port != 80 && port != 8080 && port != 3128
        }
    }

    fun openTunnelSocket(
        vpnService: VpnService?,
        serverIp: String,
        sniHost: String,
        port: Int,
        mode: TunnelMode,
        timeoutMs: Int = 6000
    ): ConnectionInfo {
        val parsedServer = parseHostAndPort(serverIp)
        val parsedSni = parseHostAndPort(sniHost)

        val cleanServer = parsedServer.host
        val cleanSni = parsedSni.host
        val hasSeparateServer = cleanServer.isNotEmpty()
        val connectTarget = if (hasSeparateServer) cleanServer else cleanSni
        val effectivePort = parsedServer.parsedPort ?: parsedSni.parsedPort ?: port

        if (connectTarget.isEmpty()) {
            throw IOException("SNI Host yoki Server IP kiritilmagan")
        }

        val start = System.currentTimeMillis()
        val ipv4Address = resolveIpv4(vpnService, connectTarget)
        val resolvedIp = ipv4Address.hostAddress ?: connectTarget

        val rawSocket = Socket()
        vpnService?.protect(rawSocket)
        rawSocket.tcpNoDelay = true
        rawSocket.keepAlive = true

        try {
            rawSocket.connect(InetSocketAddress(ipv4Address, effectivePort), timeoutMs)
        } catch (_: SocketTimeoutException) {
            try { rawSocket.close() } catch (_: Exception) {}
            throw IOException("IPv4 Timeout: $resolvedIp:$effectivePort javob bermadi")
        } catch (_: ConnectException) {
            try { rawSocket.close() } catch (_: Exception) {}
            throw IOException("IPv4 Port yopiq: $resolvedIp:$effectivePort rad etdi")
        }

        val effectiveSni = if (cleanSni.isNotEmpty()) cleanSni else connectTarget
        val useTls = shouldUseTls(effectivePort, mode)

        if (!useTls) {
            val latencyMs = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            rawSocket.soTimeout = 0
            return ConnectionInfo(
                socket = rawSocket,
                targetAddress = resolvedIp,
                sniUsed = effectiveSni,
                effectivePort = effectivePort,
                latencyMs = latencyMs,
                protocol = "IPv4 HTTP ($effectivePort)",
                cipherSuite = "SNI-HOST-HEADER",
                isTls = false,
                hasSeparateServer = hasSeparateServer
            )
        }

        return try {
            val sslContext = createTrustAllSslContext()
            val sslSocket = sslContext.socketFactory.createSocket(
                rawSocket,
                effectiveSni,
                effectivePort,
                true
            ) as SSLSocket

            sslSocket.soTimeout = timeoutMs
            val params = SSLParameters().apply {
                serverNames = listOf(SNIHostName(effectiveSni))
            }
            sslSocket.sslParameters = params
            sslSocket.startHandshake()

            val latencyMs = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            val session = sslSocket.session
            val protocol = session.protocol ?: "TLS"
            val cipher = session.cipherSuite ?: "UNKNOWN"

            sslSocket.soTimeout = 0

            ConnectionInfo(
                socket = sslSocket,
                targetAddress = resolvedIp,
                sniUsed = effectiveSni,
                effectivePort = effectivePort,
                latencyMs = latencyMs,
                protocol = "IPv4 $protocol",
                cipherSuite = cipher,
                isTls = true,
                hasSeparateServer = hasSeparateServer
            )
        } catch (e: SSLException) {
            try { rawSocket.close() } catch (_: Exception) {}
            throw IOException("TLS/SNI xatosi ($effectivePort-port): ${e.message ?: "80-portni sinang"}")
        }
    }
}
