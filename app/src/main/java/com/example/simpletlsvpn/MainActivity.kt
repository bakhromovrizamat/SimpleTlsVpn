package com.example.simpletlsvpn

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.example.simpletlsvpn.databinding.ActivityMainBinding
import com.example.simpletlsvpn.model.NetworkPort
import com.example.simpletlsvpn.model.NetworkPresets
import com.example.simpletlsvpn.model.TunnelMode
import com.example.simpletlsvpn.vpn.MyTlsVpnService
import com.example.simpletlsvpn.vpn.TlsHandshakeHelper
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    companion object {
        init {
            System.setProperty("java.net.preferIPv4Stack", "true")
            System.setProperty("java.net.preferIPv6Addresses", "false")
        }
    }

    private lateinit var binding: ActivityMainBinding
    private var connectedSeconds = 0
    private val timerHandler = Handler(Looper.getMainLooper())
    private val pingExecutor = Executors.newSingleThreadExecutor()

    private val timerRunnable = object : Runnable {
        override fun run() {
            if (MyTlsVpnService.isRunning) {
                connectedSeconds++
                val hrs = connectedSeconds / 3600
                val mins = (connectedSeconds % 3600) / 60
                val secs = connectedSeconds % 60
                binding.tvTimer.text = String.format(Locale.US, "%02d:%02d:%02d", hrs, mins, secs)
                timerHandler.postDelayed(this, 1000)
            }
        }
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        } else {
            appendLog("VPN ruxsati berilmadi.")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    private val vpnStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val isConnected = intent?.getBooleanExtra(MyTlsVpnService.EXTRA_IS_CONNECTED, false) ?: false
            val logMessage = intent?.getStringExtra(MyTlsVpnService.EXTRA_LOG_MESSAGE)
            val downBps = intent?.getLongExtra(MyTlsVpnService.EXTRA_DOWN_BYTES_PER_SEC, -1L) ?: -1L
            val upBps = intent?.getLongExtra(MyTlsVpnService.EXTRA_UP_BYTES_PER_SEC, -1L) ?: -1L
            val tlsMeta = intent?.getStringExtra(MyTlsVpnService.EXTRA_TLS_META)

            updateUiState(isConnected)

            if (!tlsMeta.isNullOrBlank()) {
                binding.tvTlsMeta.text = tlsMeta
            }

            if (isConnected && downBps >= 0 && upBps >= 0) {
                binding.tvSpeedDown.text = "↓ ${formatRate(downBps)}"
                binding.tvSpeedUp.text = "↑ ${formatRate(upBps)}"
            }

            if (!logMessage.isNullOrBlank()) {
                appendLog(logMessage)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        requestNotificationPermissionIfNeeded()
        setupSpinnersAndSavedValues()
        setupSniPresets()
        setupClickListeners()

        updateUiState(MyTlsVpnService.isRunning)
        appendLog("Tayyor (v5.0 IPv4). SNI Host kiriting va Tekshirish yoki ULANISH ni bosing.")
    }

    private fun setupSpinnersAndSavedValues() {
        val saved = NetworkPresets.load(this)
        binding.etServerIp.setText(saved.serverIp)
        binding.etSniHost.setText(saved.sniHost)

        val portAdapter = ArrayAdapter(
            this,
            R.layout.item_spinner_compact,
            NetworkPresets.ports
        ).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_compact)
        }
        binding.spinnerPorts.adapter = portAdapter
        val portIdx = NetworkPresets.ports.indexOfFirst { it.port == saved.port }
        if (portIdx >= 0) binding.spinnerPorts.setSelection(portIdx)

        val modes = TunnelMode.values().toList()
        val modeAdapter = ArrayAdapter(
            this,
            R.layout.item_spinner_compact,
            modes
        ).apply {
            setDropDownViewResource(R.layout.item_spinner_dropdown_compact)
        }
        binding.spinnerMode.adapter = modeAdapter
        val modeIdx = modes.indexOf(saved.mode)
        if (modeIdx >= 0) binding.spinnerMode.setSelection(modeIdx)
    }

    private fun setupSniPresets() {
        binding.chipYoutube.setOnClickListener { binding.etSniHost.setText("m.youtube.com") }
        binding.chipCloudflare.setOnClickListener { binding.etSniHost.setText("cdn.cloudflare.net") }
        binding.chipGoogle.setOnClickListener { binding.etSniHost.setText("www.google.com") }
        binding.chipTelegram.setOnClickListener { binding.etSniHost.setText("web.telegram.org") }
    }

    private fun setupClickListeners() {
        binding.btnPower.setOnClickListener {
            if (MyTlsVpnService.isRunning) {
                stopVpnService()
            } else {
                prepareAndStartVpn()
            }
        }

        binding.btnTestTls.setOnClickListener {
            testDirectServer()
        }

        binding.btnClearLog.setOnClickListener {
            binding.tvLogs.text = "[Tizim] Jurnal tozalandi."
        }
    }

    private fun syncInputsAndGetPort(): Triple<String, String, Int> {
        val parsedServer = TlsHandshakeHelper.parseHostAndPort(binding.etServerIp.text.toString())
        val parsedSni = TlsHandshakeHelper.parseHostAndPort(binding.etSniHost.text.toString())

        binding.etServerIp.setText(parsedServer.host)
        binding.etSniHost.setText(parsedSni.host)

        val inlinePort = parsedServer.parsedPort ?: parsedSni.parsedPort
        if (inlinePort != null) {
            val idx = NetworkPresets.ports.indexOfFirst { it.port == inlinePort }
            if (idx >= 0) {
                binding.spinnerPorts.setSelection(idx)
            }
        }
        val selectedPort = inlinePort ?: (binding.spinnerPorts.selectedItem as NetworkPort).port
        return Triple(parsedServer.host, parsedSni.host, selectedPort)
    }

    private fun testDirectServer() {
        val (serverIp, sniHost, port) = syncInputsAndGetPort()
        val mode = binding.spinnerMode.selectedItem as TunnelMode
        if (serverIp.isEmpty() && sniHost.isEmpty()) {
            Toast.makeText(this, "SNI Host yoki Server IP ni kiriting", Toast.LENGTH_SHORT).show()
            return
        }

        binding.btnTestTls.isEnabled = false
        binding.btnTestTls.text = "..."
        val label = if (serverIp.isNotEmpty()) "$serverIp:$port (SNI: $sniHost)" else "$sniHost:$port"
        appendLog("IPv4 Tekshiruv: $label ...")

        pingExecutor.execute {
            try {
                val info = TlsHandshakeHelper.openTunnelSocket(
                    vpnService = null,
                    serverIp = serverIp,
                    sniHost = sniHost,
                    port = port,
                    mode = mode,
                    timeoutMs = 5000
                )
                info.socket.close()

                runOnUiThread {
                    binding.btnTestTls.isEnabled = true
                    binding.btnTestTls.text = "⚡ Tekshirish"
                    binding.tvTlsMeta.text = "${info.protocol} • ${info.targetAddress} • ${info.latencyMs}ms"
                    appendLog("OK (IPv4)! ${info.targetAddress}:${info.effectivePort} | SNI: ${info.sniUsed} (${info.latencyMs}ms)")
                }
            } catch (e: Exception) {
                runOnUiThread {
                    binding.btnTestTls.isEnabled = true
                    binding.btnTestTls.text = "⚡ Tekshirish"
                    appendLog("XATO ($label): ${e.message ?: "Hostga ulanib bo'lmadi"}")
                }
            }
        }
    }

    private fun prepareAndStartVpn() {
        val (serverIp, sniHost, _) = syncInputsAndGetPort()
        if (serverIp.isEmpty() && sniHost.isEmpty()) {
            Toast.makeText(this, "SNI Host yoki Server IP ni kiriting", Toast.LENGTH_SHORT).show()
            return
        }

        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val (serverIp, sniHost, selectedPort) = syncInputsAndGetPort()
        val selectedMode = binding.spinnerMode.selectedItem as TunnelMode

        NetworkPresets.save(this, serverIp, sniHost, selectedPort, selectedMode)

        val serviceIntent = Intent(this, MyTlsVpnService::class.java).apply {
            action = MyTlsVpnService.ACTION_START
            putExtra(MyTlsVpnService.EXTRA_SERVER_IP, serverIp)
            putExtra(MyTlsVpnService.EXTRA_SNI_HOST, sniHost)
            putExtra(MyTlsVpnService.EXTRA_PORT, selectedPort)
            putExtra(MyTlsVpnService.EXTRA_MODE, selectedMode.id)
        }

        ContextCompat.startForegroundService(this, serviceIntent)
    }

    private fun stopVpnService() {
        val serviceIntent = Intent(this, MyTlsVpnService::class.java).apply {
            action = MyTlsVpnService.ACTION_STOP
        }
        startService(serviceIntent)
    }

    private fun updateUiState(isConnected: Boolean) {
        binding.etServerIp.isEnabled = !isConnected
        binding.etSniHost.isEnabled = !isConnected
        binding.spinnerPorts.isEnabled = !isConnected
        binding.spinnerMode.isEnabled = !isConnected

        if (isConnected) {
            binding.btnPower.setBackgroundResource(R.drawable.bg_power_ring_on)
            binding.tvPowerLabel.text = "UZISH"
            binding.tvPowerLabel.setTextColor(ContextCompat.getColor(this, R.color.status_connected))
            binding.tvStatus.text = "● IPv4 SNI TUNNEL ULANGAN"
            binding.tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_connected))
            if (connectedSeconds == 0) {
                timerHandler.removeCallbacks(timerRunnable)
                timerHandler.postDelayed(timerRunnable, 1000)
            }
        } else {
            binding.btnPower.setBackgroundResource(R.drawable.bg_power_ring_off)
            binding.tvPowerLabel.text = "ULANISH"
            binding.tvPowerLabel.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan))
            binding.tvStatus.text = "● UZILGAN"
            binding.tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_disconnected))
            timerHandler.removeCallbacks(timerRunnable)
            connectedSeconds = 0
            binding.tvTimer.text = "00:00:00"
            binding.tvSpeedDown.text = "↓ 0 B/s"
            binding.tvSpeedUp.text = "↑ 0 B/s"
        }
    }

    private fun formatRate(bytesPerSec: Long): String {
        return when {
            bytesPerSec >= 1024 * 1024 -> String.format(Locale.US, "%.1f MB/s", bytesPerSec / (1024.0 * 1024.0))
            bytesPerSec >= 1024 -> String.format(Locale.US, "%d KB/s", bytesPerSec / 1024)
            else -> "$bytesPerSec B/s"
        }
    }

    private fun appendLog(message: String) {
        val time = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val current = binding.tvLogs.text.toString()
        binding.tvLogs.text = "$current\n[$time] $message"
        binding.scrollLogs.post {
            binding.scrollLogs.fullScroll(android.view.View.FOCUS_DOWN)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(MyTlsVpnService.BROADCAST_VPN_STATE)
        ContextCompat.registerReceiver(
            this,
            vpnStateReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    override fun onStop() {
        super.onStop()
        unregisterReceiver(vpnStateReceiver)
    }

    override fun onDestroy() {
        super.onDestroy()
        pingExecutor.shutdownNow()
    }
}
