package com.anglesgirl.ech

import android.content.Context
import echproxy.Echproxy
import java.io.File
import java.net.ServerSocket

/** Minimal lifecycle facade over the gomobile ECH runtime. */
object Ech {
    private const val DEFAULT_DOH = "https://pieqllv9i7.cloudflare-gateway.com/dns-query"
    private const val CACHE_FILE = "ech-config-cache.json"

    private val lock = Any()
    private var activePort: Int = -1

    @JvmStatic
    fun start(context: Context, config: EchConfig = EchConfig()): Result<EchStatus> = synchronized(lock) {
        if (activePort > 0) return@synchronized Result.success(statusLocked())

        val port = findFreePort()
        val doh = config.dohEndpoints.firstOrNull { it.isNotBlank() } ?: DEFAULT_DOH
        val cachePath = File(context.applicationContext.filesDir, CACHE_FILE).absolutePath

        return@synchronized runCatching {
            Echproxy.start(
                "127.0.0.1:$port",
                "",
                "",
                doh,
                config.edgeIpCandidates.joinToString(","),
                cachePath,
                config.insecure,
            )
            activePort = port
            statusLocked()
        }
    }

    @JvmStatic
    fun stop() = synchronized(lock) {
        if (activePort <= 0) return@synchronized
        runCatching { Echproxy.stop() }
        activePort = -1
    }

    @JvmStatic
    fun isRunning(): Boolean = synchronized(lock) { activePort > 0 }

    @JvmStatic
    fun status(): EchStatus = synchronized(lock) { statusLocked() }

    private fun statusLocked(): EchStatus = EchStatus(
        running = activePort > 0,
        port = activePort,
        detail = runCatching { Echproxy.lastStatus() }.getOrDefault("status unavailable"),
    )

    private fun findFreePort(): Int = ServerSocket(0).use { it.localPort }
}

data class EchConfig(
    val dohEndpoints: List<String> = emptyList(),
    val edgeIpCandidates: List<String> = emptyList(),
    val insecure: Boolean = false,
)

data class EchStatus(
    val running: Boolean,
    val port: Int,
    val detail: String,
)
