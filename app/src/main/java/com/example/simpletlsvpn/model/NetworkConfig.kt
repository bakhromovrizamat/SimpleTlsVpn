package com.example.simpletlsvpn.model

import android.content.Context

enum class TunnelMode(val id: String, val title: String) {
    AUTO_SNI("auto_sni", "Avto IPv4 (80 HTTP + SNI / 443 TLS + SNI)"),
    HTTP_SNI_PROXY("http_sni_proxy", "HTTP CONNECT + SNI Host (80 / 8080 / 3128)"),
    TLS_SNI_TUNNEL("tls_sni_tunnel", "TLS + SNI Spoof Tunnel (443 / 8443)");

    override fun toString(): String = title

    companion object {
        fun fromId(id: String?): TunnelMode =
            values().firstOrNull { it.id == id } ?: AUTO_SNI
    }
}

data class NetworkPort(
    val port: Int,
    val label: String
) {
    override fun toString(): String = "$port ($label)"
}

object NetworkPresets {
    private const val PREFS_NAME = "sni_tunnel_v5_prefs"
    private const val KEY_SERVER_IP = "server_ip"
    private const val KEY_SNI_HOST = "sni_host"
    private const val KEY_PORT = "port"
    private const val KEY_MODE = "mode"

    val ports = listOf(
        NetworkPort(80, "HTTP / SNI"),
        NetworkPort(443, "TLS Asosiy"),
        NetworkPort(8080, "HTTP Proxy"),
        NetworkPort(8443, "TLS Muqobil"),
        NetworkPort(3128, "Squid Proxy"),
        NetworkPort(2053, "CF TLS"),
        NetworkPort(2083, "CF2 TLS"),
        NetworkPort(2096, "Fast TLS")
    )

    data class SavedSettings(
        val serverIp: String,
        val sniHost: String,
        val port: Int,
        val mode: TunnelMode
    )

    fun load(context: Context): SavedSettings {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return SavedSettings(
            serverIp = prefs.getString(KEY_SERVER_IP, "") ?: "",
            sniHost = prefs.getString(KEY_SNI_HOST, "m.youtube.com") ?: "m.youtube.com",
            port = prefs.getInt(KEY_PORT, 443),
            mode = TunnelMode.fromId(prefs.getString(KEY_MODE, TunnelMode.AUTO_SNI.id))
        )
    }

    fun save(context: Context, serverIp: String, sniHost: String, port: Int, mode: TunnelMode) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SERVER_IP, serverIp.trim())
            .putString(KEY_SNI_HOST, sniHost.trim())
            .putInt(KEY_PORT, port)
            .putString(KEY_MODE, mode.id)
            .apply()
    }
}
