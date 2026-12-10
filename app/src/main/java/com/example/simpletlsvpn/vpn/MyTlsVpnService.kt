package com.example.simpletlsvpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.simpletlsvpn.MainActivity
import com.example.simpletlsvpn.R
import com.example.simpletlsvpn.model.TunnelMode
import java.net.Socket
import java.util.concurrent.Executors

class MyTlsVpnService : VpnService() {

    companion object {
        init {
            System.setProperty("java.net.preferIPv4Stack", "true")
            System.setProperty("java.net.preferIPv6Addresses", "false")
        }

        const val ACTION_START = "com.example.simpletlsvpn.START"
        const val ACTION_STOP = "com.example.simpletlsvpn.STOP"
        const val EXTRA_SERVER_IP = "SERVER_IP"
        const val EXTRA_SNI_HOST = "SNI_HOST"
        const val EXTRA_PORT = "PORT"
        const val EXTRA_MODE = "MODE"

        const val BROADCAST_VPN_STATE = "com.example.simpletlsvpn.VPN_STATE"
        const val EXTRA_IS_CONNECTED = "IS_CONNECTED"
        const val EXTRA_LOG_MESSAGE = "LOG_MESSAGE"
        const val EXTRA_DOWN_BYTES_PER_SEC = "DOWN_BPS"
        const val EXTRA_UP_BYTES_PER_SEC = "UP_BPS"
        const val EXTRA_TLS_META = "TLS_META"

        private const val CHANNEL_ID = "tls_vpn_channel"
        private const val NOTIFICATION_ID = 101

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var controlSocket: Socket? = null
    private var packetForwarder: TunPacketForwarder? = null

    private val connectExecutor = Executors.newSingleThreadExecutor()
    private val statsHandler = Handler(Looper.getMainLooper())

    private var lastDown = 0L
    private var lastUp = 0L

    private val statsRunnable = object : Runnable {
        override fun run() {
            if (!isRunning) return
            val fwd = packetForwarder
            val totalDown = fwd?.downlinkBytes?.get() ?: 0L
            val totalUp = fwd?.uplinkBytes?.get() ?: 0L

            val downBps = (totalDown - lastDown).coerceAtLeast(0L)
            val upBps = (totalUp - lastUp).coerceAtLeast(0L)
            lastDown = totalDown
            lastUp = totalUp

            val intent = Intent(BROADCAST_VPN_STATE).apply {
                setPackage(packageName)
                putExtra(EXTRA_IS_CONNECTED, true)
                putExtra(EXTRA_DOWN_BYTES_PER_SEC, downBps)
                putExtra(EXTRA_UP_BYTES_PER_SEC, upBps)
            }
            sendBroadcast(intent)
            statsHandler.postDelayed(this, 1000)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val serverIp = intent.getStringExtra(EXTRA_SERVER_IP).orEmpty().trim()
                val sniHost = intent.getStringExtra(EXTRA_SNI_HOST).orEmpty().trim()
                val port = intent.getIntExtra(EXTRA_PORT, 443)
                val mode = TunnelMode.fromId(intent.getStringExtra(EXTRA_MODE))
                if (serverIp.isEmpty() && sniHost.isEmpty()) {
                    sendLog("XATOLIK: SNI Host yoki Server IP kiriting.")
                    return START_NOT_STICKY
                }
                startDirectNetworkVpn(serverIp, sniHost, port, mode)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun startDirectNetworkVpn(serverIp: String, sniHost: String, port: Int, mode: TunnelMode) {
        if (isRunning) {
            stopVpnInternal(keepForeground = true)
        }

        val displayTarget = if (serverIp.isNotEmpty()) "$serverIp:$port (SNI: $sniHost)" else "$sniHost:$port"
        createNotificationChannel()
        startForegroundCompat(buildNotification("IPv4 ulanmoqda: $displayTarget"))
        sendLog("IPv4 tunnel boshlanmoqda: $displayTarget ...")

        connectExecutor.execute {
            try {
                val info = TlsHandshakeHelper.openTunnelSocket(
                    vpnService = this,
                    serverIp = serverIp,
                    sniHost = sniHost,
                    port = port,
                    mode = mode,
                    timeoutMs = 6000
                )
                controlSocket = info.socket

                val builder = Builder()
                    .setSession("TLS IPv4 SNI Tunnel")
                    .setMtu(1400)
                    .addAddress("172.19.0.1", 30)
                    .addDnsServer("8.8.8.8")
                    .addDnsServer("1.1.1.1")
                    .addRoute("0.0.0.0", 0)
                    .addDisallowedApplication(packageName)

                val pfd = builder.establish()
                if (pfd == null) {
                    sendLog("XATOLIK: TUN interfeysini ochib bo'lmadi.")
                    stopVpn()
                    return@execute
                }
                vpnInterface = pfd

                lastDown = 0L
                lastUp = 0L
                val forwarder = TunPacketForwarder(
                    vpnService = this,
                    tunFd = pfd,
                    serverIp = serverIp,
                    sniHost = sniHost,
                    port = info.effectivePort,
                    mode = mode,
                    onLog = { msg -> sendLog(msg) }
                )
                forwarder.start()
                packetForwarder = forwarder
                isRunning = true

                val nm = getSystemService(NotificationManager::class.java)
                nm.notify(
                    NOTIFICATION_ID,
                    buildNotification("${info.targetAddress}:${info.effectivePort} • SNI: ${info.sniUsed}")
                )

                val meta = "${info.protocol} • ${info.targetAddress} • ${info.latencyMs}ms"
                sendStateBroadcast(connected = true, tlsMeta = meta)
                sendLog("ULANDI! IPv4: ${info.targetAddress}:${info.effectivePort} | SNI: ${info.sniUsed} (${info.latencyMs}ms)")
                if (!info.hasSeparateServer) {
                    sendLog("Rejim: To'g'ridan-to'g'ri SNI Host (${info.sniUsed}).")
                } else {
                    sendLog("Rejim: Server (${info.targetAddress}) + SNI (${info.sniUsed}).")
                }

                statsHandler.removeCallbacks(statsRunnable)
                statsHandler.postDelayed(statsRunnable, 1000)
            } catch (e: Exception) {
                sendLog("ULANISH XATOSI: ${e.message ?: "Host javob bermadi"}")
                stopVpn()
            }
        }
    }

    private fun stopVpnInternal(keepForeground: Boolean) {
        isRunning = false
        statsHandler.removeCallbacks(statsRunnable)

        try {
            packetForwarder?.stop()
        } catch (_: Exception) {
        }
        packetForwarder = null

        try {
            controlSocket?.close()
        } catch (_: Exception) {
        }
        controlSocket = null

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        if (!keepForeground) {
            sendStateBroadcast(connected = false, tlsMeta = "IPv4 Tayyor")
            sendLog("Tunnel uzildi.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun stopVpn() {
        stopVpnInternal(keepForeground = false)
    }

    private fun sendStateBroadcast(connected: Boolean, tlsMeta: String? = null) {
        val intent = Intent(BROADCAST_VPN_STATE).apply {
            setPackage(packageName)
            putExtra(EXTRA_IS_CONNECTED, connected)
            if (tlsMeta != null) putExtra(EXTRA_TLS_META, tlsMeta)
        }
        sendBroadcast(intent)
    }

    private fun sendLog(message: String) {
        val intent = Intent(BROADCAST_VPN_STATE).apply {
            setPackage(packageName)
            putExtra(EXTRA_IS_CONNECTED, isRunning)
            putExtra(EXTRA_LOG_MESSAGE, message)
        }
        sendBroadcast(intent)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "TLS IPv4 SNI Tunneli",
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, MyTlsVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setSmallIcon(R.drawable.ic_shield_lock)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Uzish", stopIntent)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal(keepForeground = true)
        connectExecutor.shutdownNow()
        super.onDestroy()
    }
}
