package com.throne.plugin.aether

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Process
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

class AetherPluginService : Service() {

    companion object {
        const val ACTION_START = "com.throne.plugin.aether.START"
        const val ACTION_STOP = "com.throne.plugin.aether.STOP"

        const val EXTRA_PROTOCOL = "protocol"   // "wg" or "masque"
        const val EXTRA_PSIPHON = "psiphon"     // "chain", "only", or "off"
        const val EXTRA_REGION = "region"       // "AUTO" or ISO code like "US", "DE"
        const val EXTRA_PORT = "port"           // default 10808

        private const val CHANNEL_ID = "aether_plugin_channel"
        private const val NOTIF_ID = 7001

        private const val PSIPHON_OVERLAY =
            """{"DNSResolverAlternateServers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]}"""

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var statusText: String = "Stopped"
            private set

        private val logs = CopyOnWriteArrayList<String>()
        var onUpdate: (() -> Unit)? = null

        fun getLogText(): String = logs.joinToString("\n")

        private fun appendLog(line: String) {
            if (logs.size > 180) {
                repeat(40) { if (logs.isNotEmpty()) logs.removeAt(0) }
            }
            logs.add(line)
            onUpdate?.invoke()
        }

        private fun setStatus(text: String) {
            statusText = text
            onUpdate?.invoke()
        }
    }

    @Volatile
    private var process: java.lang.Process? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopCore()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: "wg"
                val psiphon = intent.getStringExtra(EXTRA_PSIPHON) ?: "chain"
                val region = intent.getStringExtra(EXTRA_REGION) ?: "AUTO"
                val port = intent.getIntExtra(EXTRA_PORT, 10808)
                startForegroundCompat("Starting on 127.0.0.1:$port...")
                startCore(protocol, psiphon, region, port)
                return START_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopCore()
        super.onDestroy()
    }

    private fun startForegroundCompat(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Aether Plugin",
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AetherPluginService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("Throne Aether Plugin")
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "Stop",
                    stopIntent,
                ).build()
            )
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun startCore(protocol: String, psiphon: String, region: String, port: Int) {
        stopCore()
        logs.clear()

        val nativeDir = File(applicationInfo.nativeLibraryDir)
        val aetherBin = File(nativeDir, "libaether.so")
        val psiphonBin = File(nativeDir, "libpsiphon-tunnel-core.so")
        if (!aetherBin.exists()) {
            setStatus("Error: libaether.so missing")
            appendLog("Missing binary: ${aetherBin.absolutePath}")
            return
        }

        val workDir = File(filesDir, "aether").apply { mkdirs() }
        val psiphonDir = File(filesDir, "psiphon").apply { mkdirs() }
        val overlayFile = File(workDir, "psiphon-overlay.json").apply {
            if (!isFile || readText() != PSIPHON_OVERLAY) writeText(PSIPHON_OVERLAY)
        }
        val entriesFile = File(workDir, "psiphon_servers.dat")
        if (!entriesFile.exists() || entriesFile.length() == 0L) {
            runCatching {
                assets.open("psiphon_servers.dat").use { input ->
                    entriesFile.outputStream().use { output -> input.copyTo(output) }
                }
            }.onFailure {
                appendLog("Failed to extract psiphon_servers.dat: ${it.message}")
            }
        }

        val args = mutableListOf(
            aetherBin.absolutePath,
            "--bind", "127.0.0.1:$port",
            "--protocol", protocol,
            "--scan", "turbo",
            "--quick-reconnect",
        )
        when (psiphon) {
            "chain" -> {
                args.add("--psiphon")
                if (entriesFile.isFile && entriesFile.length() > 0L) {
                    args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                }
                if (region.isNotBlank() && region != "AUTO") {
                    args.addAll(listOf("--psiphon-region", region))
                }
            }
            "only" -> {
                args.add("--psiphon-only")
                if (entriesFile.isFile && entriesFile.length() > 0L) {
                    args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                }
                if (region.isNotBlank() && region != "AUTO") {
                    args.addAll(listOf("--psiphon-region", region))
                }
            }
        }

        val certDirs = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
            .filter { File(it).isDirectory }
            .joinToString(":")

        appendLog("Starting: ${args.drop(1).joinToString(" ")}")
        val pb = ProcessBuilder(args)
            .directory(workDir)
            .redirectErrorStream(true)
        pb.environment().apply {
            put("PATTNG_AETHER_OWNER", Process.myPid().toString())
            put("PATTNG_AETHER_SESSION", "1")
            if (psiphonBin.exists()) {
                put("AETHER_PSIPHON_BIN", psiphonBin.absolutePath)
            }
            if (certDirs.isNotEmpty()) {
                put("SSL_CERT_DIR", certDirs)
            }
            put("AETHER_PSIPHON_CONFIG", overlayFile.absolutePath)
            put("AETHER_PSIPHON_DIR", psiphonDir.absolutePath)
            put("HOME", workDir.absolutePath)
            put("TMPDIR", cacheDir.absolutePath)
            put("AETHER_CONFIG", File(workDir, "config.json").absolutePath)
            put("AETHER_MASQUE_CONFIG", File(workDir, "masque.json").absolutePath)
            put("AETHER_WG_CONFIG", File(workDir, "wg.json").absolutePath)
        }

        thread(name = "aether-plugin-proc", isDaemon = true) {
            try {
                val proc = pb.start()
                process = proc
                isRunning = true
                setStatus("Running • SOCKS5 127.0.0.1:$port")
                BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        appendLog(line ?: "")
                    }
                }
                val code = proc.waitFor()
                appendLog("Process exited with code $code")
            } catch (e: Exception) {
                appendLog("Error: ${e.message}")
            } finally {
                isRunning = false
                process = null
                setStatus("Stopped")
            }
        }
    }

    private fun stopCore() {
        val p = process
        process = null
        isRunning = false
        if (p != null) {
            runCatching { p.destroy() }
            runCatching { p.destroyForcibly() }
            appendLog("Stopped core process.")
        }
        setStatus("Stopped")
    }
}
