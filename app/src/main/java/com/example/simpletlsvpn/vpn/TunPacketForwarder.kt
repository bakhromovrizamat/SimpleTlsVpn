package com.example.simpletlsvpn.vpn

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.simpletlsvpn.model.TunnelMode
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class TunPacketForwarder(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val serverIp: String,
    private val sniHost: String,
    private val port: Int,
    private val mode: TunnelMode,
    private val onLog: (String) -> Unit
) {

    companion object {
        private const val PROTO_TCP = 6
        private const val PROTO_UDP = 17
        private const val TCP_FIN = 0x01
        private const val TCP_SYN = 0x02
        private const val TCP_RST = 0x04
        private const val TCP_PSH = 0x08
        private const val TCP_ACK = 0x10
        private const val CR = 13
        private const val LF = 10
        // Strictly under 1400 MTU (20 IP + 20 TCP + 1340 payload = 1380 bytes)
        private const val MAX_TCP_SEGMENT_PAYLOAD = 1340
    }

    private val running = AtomicBoolean(false)
    private val executor = Executors.newCachedThreadPool()
    private val sessions = ConcurrentHashMap<String, TcpSession>()
    private val writeLock = Any()
    private val warnedNoServer = AtomicBoolean(false)

    val downlinkBytes = AtomicLong(0L)
    val uplinkBytes = AtomicLong(0L)

    private var tunIn: FileInputStream? = null
    private var tunOut: FileOutputStream? = null

    private class TcpSession(
        val key: String,
        val srcIp: ByteArray,
        val srcPort: Int,
        val dstIp: ByteArray,
        val dstPort: Int,
        @Volatile var clientNextSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var socket: Socket? = null,
        @Volatile var closed: Boolean = false,
        @Volatile var firstPayloadSent: Boolean = false
    )

    fun start() {
        if (!running.compareAndSet(false, true)) return
        tunIn = FileInputStream(tunFd.fileDescriptor)
        tunOut = FileOutputStream(tunFd.fileDescriptor)

        val readerThread = Thread({
            val input = tunIn ?: return@Thread
            val buffer = ByteArray(32767)
            try {
                while (running.get()) {
                    val length = input.read(buffer)
                    if (length > 0) {
                        handleIpPacket(buffer, length)
                    } else if (length < 0) {
                        break
                    }
                }
            } catch (_: Exception) {
            } finally {
                stop()
            }
        }, "TunPacketReader")
        readerThread.isDaemon = true
        readerThread.start()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        sessions.values.forEach { closeSession(it) }
        sessions.clear()
        try { tunIn?.close() } catch (_: Exception) {}
        try { tunOut?.close() } catch (_: Exception) {}
        tunIn = null
        tunOut = null
        try {
            executor.shutdownNow()
        } catch (_: Exception) {
        }
    }

    private fun handleIpPacket(packet: ByteArray, length: Int) {
        if (length < 20) return
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (length < ihl) return
        val protocol = packet[9].toInt() and 0xFF
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        if (protocol == PROTO_UDP) {
            if (length < ihl + 8) return
            val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
            if (dstPort == 53 && length > ihl + 8) {
                val dnsQuery = packet.copyOfRange(ihl + 8, length)
                forwardDnsQuery(srcIp, srcPort, dstIp, dstPort, dnsQuery)
            }
            return
        }

        if (protocol != PROTO_TCP) return
        if (length < ihl + 20) return

        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)

        val seqNum = readUInt32(packet, ihl + 4)
        val tcpDataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        val flags = packet[ihl + 13].toInt() and 0xFF

        val payloadOffset = ihl + tcpDataOffset
        if (length < payloadOffset) return
        val payloadLen = length - payloadOffset

        val key = "${ipToString(srcIp)}:$srcPort->${ipToString(dstIp)}:$dstPort"

        if ((flags and TCP_RST) != 0) {
            sessions.remove(key)?.let { closeSession(it) }
            return
        }

        if ((flags and TCP_SYN) != 0 && (flags and TCP_ACK) == 0) {
            sessions.remove(key)?.let { closeSession(it) }
            val session = TcpSession(
                key = key,
                srcIp = srcIp,
                srcPort = srcPort,
                dstIp = dstIp,
                dstPort = dstPort,
                clientNextSeq = (seqNum + 1) and 0xFFFFFFFFL,
                serverSeq = 1000L
            )
            sessions[key] = session
            connectSessionUpstream(session)
            return
        }

        val session = sessions[key] ?: return
        if (session.closed) return

        if (payloadLen > 0) {
            // Deduplicate TCP retransmissions from Android kernel
            if (seqNum != session.clientNextSeq) {
                sendTcpPacket(session = session, flags = TCP_ACK, payload = ByteArray(0))
                return
            }

            val rawPayload = packet.copyOfRange(payloadOffset, length)
            session.clientNextSeq = (seqNum + payloadLen) and 0xFFFFFFFFL
            uplinkBytes.addAndGet(payloadLen.toLong())

            sendTcpPacket(
                session = session,
                flags = TCP_ACK,
                payload = ByteArray(0)
            )

            val outgoingPayload = if (!session.firstPayloadSent) {
                session.firstPayloadSent = true
                injectSniHostIfPlainHttp(rawPayload)
            } else {
                rawPayload
            }

            executor.execute {
                try {
                    val out = session.socket?.outputStream
                    if (out != null && !session.closed) {
                        synchronized(out) {
                            out.write(outgoingPayload)
                            out.flush()
                        }
                    }
                } catch (_: Exception) {
                    closeSession(session)
                }
            }
        }

        if ((flags and TCP_FIN) != 0) {
            session.clientNextSeq = (session.clientNextSeq + 1) and 0xFFFFFFFFL
            sendTcpPacket(session, TCP_FIN or TCP_ACK, ByteArray(0))
            sessions.remove(key)
            closeSession(session)
        }
    }

    private fun injectSniHostIfPlainHttp(payload: ByteArray): ByteArray {
        val cleanSni = TlsHandshakeHelper.sanitizeHost(sniHost)
        if (cleanSni.isEmpty()) return payload
        val text = try {
            String(payload, Charsets.ISO_8859_1)
        } catch (_: Exception) {
            return payload
        }
        val isHttpMethod = text.startsWith("GET ") ||
            text.startsWith("POST ") ||
            text.startsWith("HEAD ") ||
            text.startsWith("PUT ") ||
            text.startsWith("OPTIONS ")
        if (!isHttpMethod) return payload

        val headerEnd = text.indexOf("\r\n\r\n")
        if (headerEnd <= 0) return payload

        val headersPart = text.substring(0, headerEnd)
        val bodyPart = payload.copyOfRange(headerEnd + 4, payload.size)

        val lines = headersPart.split("\r\n").toMutableList()
        var replacedHost = false
        for (i in 1 until lines.size) {
            if (lines[i].startsWith("Host:", ignoreCase = true)) {
                lines[i] = "Host: $cleanSni"
                replacedHost = true
            }
        }
        if (!replacedHost) {
            lines.add("Host: $cleanSni")
        }
        lines.add("X-Online-Host: $cleanSni")
        lines.add("X-Forwarded-Host: $cleanSni")

        val rebuiltHeaders = (lines.joinToString("\r\n") + "\r\n\r\n").toByteArray(Charsets.ISO_8859_1)
        val out = ByteArrayOutputStream(rebuiltHeaders.size + bodyPart.size)
        out.write(rebuiltHeaders)
        out.write(bodyPart)
        return out.toByteArray()
    }

    private fun forwardDnsQuery(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        dnsQuery: ByteArray
    ) {
        executor.execute {
            // 1. Direct IPv4 UDP DNS (8.8.8.8, 1.1.1.1, 9.9.9.9)
            val udpServers = listOf(
                byteArrayOf(8, 8, 8, 8),
                byteArrayOf(1, 1, 1, 1),
                byteArrayOf(9, 9, 9, 9)
            )
            for (srvBytes in udpServers) {
                var udpSocket: DatagramSocket? = null
                try {
                    udpSocket = DatagramSocket()
                    vpnService.protect(udpSocket)
                    udpSocket.soTimeout = 1500

                    val dnsServer = InetAddress.getByAddress(srvBytes) as Inet4Address
                    val outPacket = DatagramPacket(dnsQuery, dnsQuery.size, dnsServer, 53)
                    udpSocket.send(outPacket)

                    val respBuf = ByteArray(1500)
                    val inPacket = DatagramPacket(respBuf, respBuf.size)
                    udpSocket.receive(inPacket)

                    val dnsResp = respBuf.copyOfRange(0, inPacket.length)
                    sendUdpPacket(srcIp = dstIp, srcPort = dstPort, dstIp = srcIp, dstPort = srcPort, payload = dnsResp)
                    return@execute
                } catch (_: Exception) {
                } finally {
                    try { udpSocket?.close() } catch (_: Exception) {}
                }
            }

            // 2. Fallback: DNS-over-TCP (port 53) when operator blocks UDP 53
            for (srvIp in listOf("8.8.8.8", "1.1.1.1")) {
                var tcpSock: Socket? = null
                try {
                    tcpSock = Socket()
                    vpnService.protect(tcpSock)
                    tcpSock.connect(InetSocketAddress(srvIp, 53), 2000)
                    tcpSock.soTimeout = 2000

                    val out = tcpSock.outputStream
                    out.write((dnsQuery.size ushr 8) and 0xFF)
                    out.write(dnsQuery.size and 0xFF)
                    out.write(dnsQuery)
                    out.flush()

                    val inp = tcpSock.inputStream
                    val hi = inp.read()
                    val lo = inp.read()
                    if (hi >= 0 && lo >= 0) {
                        val respLen = (hi shl 8) or lo
                        if (respLen in 12..1400) {
                            val respBytes = ByteArray(respLen)
                            var offset = 0
                            while (offset < respLen) {
                                val r = inp.read(respBytes, offset, respLen - offset)
                                if (r <= 0) break
                                offset += r
                            }
                            if (offset == respLen) {
                                sendUdpPacket(srcIp = dstIp, srcPort = dstPort, dstIp = srcIp, dstPort = srcPort, payload = respBytes)
                                return@execute
                            }
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    try { tcpSock?.close() } catch (_: Exception) {}
                }
            }
        }
    }

    private fun sendUdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ) {
        val out = tunOut ?: return
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + payload.size
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00
        pkt[5] = 0x02
        pkt[6] = 0x40.toByte()
        pkt[7] = 0x00
        pkt[8] = 64.toByte()
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)

        val ipChecksum = computeIpChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipChecksum and 0xFF).toByte()

        val udpOffset = ipHeaderLen
        val udpLen = udpHeaderLen + payload.size
        pkt[udpOffset] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[udpOffset + 1] = (srcPort and 0xFF).toByte()
        pkt[udpOffset + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[udpOffset + 3] = (dstPort and 0xFF).toByte()
        pkt[udpOffset + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[udpOffset + 5] = (udpLen and 0xFF).toByte()
        pkt[udpOffset + 6] = 0x00
        pkt[udpOffset + 7] = 0x00

        System.arraycopy(payload, 0, pkt, udpOffset + udpHeaderLen, payload.size)

        synchronized(writeLock) {
            try {
                out.write(pkt)
                out.flush()
            } catch (_: Exception) {
            }
        }
    }

    private fun connectSessionUpstream(session: TcpSession) {
        executor.execute {
            try {
                val info = TlsHandshakeHelper.openTunnelSocket(
                    vpnService = vpnService,
                    serverIp = serverIp,
                    sniHost = sniHost,
                    port = port,
                    mode = mode,
                    timeoutMs = 5000
                )
                val sock = info.socket
                session.socket = sock

                val useHttpConnect = info.hasSeparateServer || mode == TunnelMode.HTTP_SNI_PROXY
                if (useHttpConnect) {
                    val targetHost = "${ipToString(session.dstIp)}:${session.dstPort}"
                    val cleanSni = info.sniUsed
                    val connectReq = "CONNECT $targetHost HTTP/1.1\r\n" +
                        "Host: $cleanSni\r\n" +
                        "X-Online-Host: $cleanSni\r\n" +
                        "X-Forwarded-Host: $cleanSni\r\n" +
                        "Proxy-Connection: Keep-Alive\r\n\r\n"
                    val out: OutputStream = sock.outputStream
                    out.write(connectReq.toByteArray(Charsets.UTF_8))
                    out.flush()

                    val statusLine = readHttpHeaderBlock(sock.inputStream)
                    if (!statusLine.contains("200")) {
                        if (!info.hasSeparateServer && warnedNoServer.compareAndSet(false, true)) {
                            onLog("ESLATMA: '$cleanSni' proxy server emas ($statusLine). Barcha ilovalar ishlashi uchun 1-maydonga Proxy/Server IP kiriting.")
                        }
                        throw IllegalStateException("Host CONNECT rad etdi: $statusLine")
                    }
                }

                sendTcpPacket(
                    session = session,
                    flags = TCP_SYN or TCP_ACK,
                    payload = ByteArray(0)
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL

                val inStream = sock.inputStream
                val buf = ByteArray(MAX_TCP_SEGMENT_PAYLOAD)
                while (running.get() && !session.closed) {
                    val read = inStream.read(buf)
                    if (read <= 0) break
                    val chunk = buf.copyOfRange(0, read)
                    downlinkBytes.addAndGet(read.toLong())

                    sendTcpPacket(
                        session = session,
                        flags = TCP_PSH or TCP_ACK,
                        payload = chunk
                    )
                    session.serverSeq = (session.serverSeq + read) and 0xFFFFFFFFL
                }

                if (!session.closed) {
                    sendTcpPacket(session, TCP_FIN or TCP_ACK, ByteArray(0))
                    session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
                }
            } catch (_: Exception) {
                sendTcpPacket(session, TCP_RST or TCP_ACK, ByteArray(0))
            } finally {
                sessions.remove(session.key)
                closeSession(session)
            }
        }
    }

    private fun readHttpHeaderBlock(input: InputStream): String {
        val sb = StringBuilder()
        var prev1 = 0
        var prev2 = 0
        var prev3 = 0
        while (sb.length < 4096) {
            val b = input.read()
            if (b == -1) break
            sb.append(b.toChar())
            if (prev3 == CR && prev2 == LF && prev1 == CR && b == LF) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }
        return sb.toString().lineSequence().firstOrNull().orEmpty()
    }

    private fun sendTcpPacket(session: TcpSession, flags: Int, payload: ByteArray) {
        val out = tunOut ?: return
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payload.size
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00
        pkt[5] = 0x01
        pkt[6] = 0x40.toByte()
        pkt[7] = 0x00
        pkt[8] = 64.toByte()
        pkt[9] = PROTO_TCP.toByte()
        System.arraycopy(session.dstIp, 0, pkt, 12, 4)
        System.arraycopy(session.srcIp, 0, pkt, 16, 4)

        val ipChecksum = computeIpChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipChecksum and 0xFF).toByte()

        val tcpOffset = ipHeaderLen
        pkt[tcpOffset] = ((session.dstPort ushr 8) and 0xFF).toByte()
        pkt[tcpOffset + 1] = (session.dstPort and 0xFF).toByte()
        pkt[tcpOffset + 2] = ((session.srcPort ushr 8) and 0xFF).toByte()
        pkt[tcpOffset + 3] = (session.srcPort and 0xFF).toByte()

        writeUInt32(pkt, tcpOffset + 4, session.serverSeq)
        writeUInt32(pkt, tcpOffset + 8, session.clientNextSeq)

        pkt[tcpOffset + 12] = 0x50.toByte()
        pkt[tcpOffset + 13] = (flags and 0xFF).toByte()
        pkt[tcpOffset + 14] = 0xFF.toByte()
        pkt[tcpOffset + 15] = 0xFF.toByte()

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, tcpOffset + tcpHeaderLen, payload.size)
        }

        val tcpChecksum = computeTcpChecksum(
            srcIp = session.dstIp,
            dstIp = session.srcIp,
            tcpSegment = pkt,
            tcpOffset = tcpOffset,
            tcpLen = tcpHeaderLen + payload.size
        )
        pkt[tcpOffset + 16] = ((tcpChecksum ushr 8) and 0xFF).toByte()
        pkt[tcpOffset + 17] = (tcpChecksum and 0xFF).toByte()

        synchronized(writeLock) {
            try {
                out.write(pkt)
                out.flush()
            } catch (_: Exception) {
            }
        }
    }

    private fun closeSession(session: TcpSession) {
        session.closed = true
        try {
            session.socket?.close()
        } catch (_: Exception) {
        }
        session.socket = null
    }

    private fun computeIpChecksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + len) {
            if (i == offset + 10) {
                i += 2
                continue
            }
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeTcpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        tcpSegment: ByteArray,
        tcpOffset: Int,
        tcpLen: Int
    ): Int {
        var sum = 0L
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += PROTO_TCP.toLong()
        sum += tcpLen.toLong()

        var i = 0
        while (i < tcpLen) {
            if (i == 16) {
                i += 2
                continue
            }
            val b1 = tcpSegment[tcpOffset + i].toInt() and 0xFF
            val b2 = if (i + 1 < tcpLen) (tcpSegment[tcpOffset + i + 1].toInt() and 0xFF) else 0
            sum += (b1 shl 8) or b2
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ByteBuffer.wrap(buf, offset, 4).int.toLong() and 0xFFFFFFFFL
    }

    private fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    private fun ipToString(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"
}
