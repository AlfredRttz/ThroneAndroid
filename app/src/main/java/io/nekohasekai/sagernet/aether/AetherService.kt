package io.nekohasekai.sagernet.aether

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Process
import io.nekohasekai.sagernet.ktx.Logs
import io.nekohasekai.sagernet.outbound.types.Aether
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.zip.InflaterInputStream
import org.json.JSONObject
import kotlin.concurrent.thread

class AetherService : Service() {

    companion object {
        const val ACTION_START = "io.nekohasekai.sagernet.aether.START"
        const val ACTION_STOP = "io.nekohasekai.sagernet.aether.STOP"

        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_PSIPHON = "psiphon"
        const val EXTRA_REGION = "region"
        const val EXTRA_PORT = "port"

        private const val CHANNEL_ID = "throne_aether_test"
        private const val NOTIF_ID = 7011
        private const val LOG_FILE_NAME = "alfredcore.log"
        private const val PSIPHON_OVERLAY =
            """{"DNSResolverAlternateServers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]}"""

        private val IP_PORT_REGEX = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b""")

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var statusText: String = "Stopped"
            private set

        @Volatile
        private var activeProcess: java.lang.Process? = null

        @Volatile
        private var shouldKeepAlive: Boolean = false

        @Volatile
        private var lastAppCtx: Context? = null

        @Volatile
        private var lastArgs: List<String>? = null

        @Volatile
        private var lastEnv: Map<String, String>? = null

        @Volatile
        private var lastWorkDir: File? = null

        @Volatile
        private var lastPort: Int = 10808

        @Volatile
        private var restartCount: Int = 0

        @Volatile
        private var logFile: File? = null

        private val logs = CopyOnWriteArrayList<String>()
        var onUpdate: (() -> Unit)? = null

        fun getLogText(filesDir: File? = null): String {
            if (filesDir != null) {
                val f = File(File(filesDir, "aether"), LOG_FILE_NAME)
                if (f.isFile && f.length() > 0L) {
                    return runCatching { f.readText().takeLast(8000) }.getOrDefault("")
                }
            }
            return logs.joinToString("\n")
        }

        private fun resetLogFile(workDir: File) {
            val f = File(workDir, LOG_FILE_NAME)
            logFile = f
            runCatching { f.writeText("") }
        }

        fun readKeysSummary(filesDir: File): String {
            val workDir = File(filesDir, "aether")
            val sb = StringBuilder()
            for (name in listOf("wg.json", "masque.json", "config.json")) {
                val f = File(workDir, name)
                if (f.isFile && f.length() > 0L) {
                    sb.append("=== ").append(name).append(" ===\n")
                    sb.append(f.readText().take(2000)).append("\n\n")
                }
            }
            return if (sb.isEmpty()) "No keys enrolled yet. Connect an Alfred profile once to auto-register keys." else sb.toString()
        }

        private fun appendLog(line: String) {
            if (logs.size > 180) {
                repeat(40) { if (logs.isNotEmpty()) logs.removeAt(0) }
            }
            logs.add(line)
            logFile?.let { f -> runCatching { f.appendText(line + "\n") } }
            onUpdate?.invoke()
        }

        private fun setStatus(text: String) {
            statusText = text
            onUpdate?.invoke()
        }

        private fun ensurePsiphonEntries(ctx: Context, workDir: File): File? {
            val entriesFile = File(workDir, "psiphon-servers.txt")
            if (entriesFile.isFile && entriesFile.length() > 100L) {
                val hasContent = runCatching { entriesFile.useLines { seq -> seq.any { it.trim().length > 20 } } }.getOrDefault(false)
                if (hasContent) return entriesFile
            }
            return runCatching {
                val packed = ctx.assets.open("psiphon_servers.dat").use { it.readBytes() }
                val jsonText = InflaterInputStream(ByteArrayInputStream(packed)).use { it.readBytes() }.toString(Charsets.UTF_8)
                val data = JSONObject(jsonText).getString("data")
                if (data.isBlank()) error("empty server list data")
                entriesFile.writeText(data)
                entriesFile
            }.onFailure {
                Logs.w("aether: failed to unpack psiphon_servers.dat: ${it.message}")
            }.getOrNull()
        }

        private fun buildEnv(ctx: Context, workDir: File, psiphonDir: File, overlayFile: File, psiphonBin: File): Map<String, String> {
            val certDirs = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
                .filter { File(it).isDirectory }
                .joinToString(":")
            return buildMap {
                put("PATTNG_AETHER_OWNER", Process.myPid().toString())
                put("PATTNG_AETHER_SESSION", "1")
                if (psiphonBin.exists()) {
                    put("ALFRED_PSIPHON_BIN", psiphonBin.absolutePath)
                    put("AETHER_PSIPHON_BIN", psiphonBin.absolutePath)
                }
                if (certDirs.isNotEmpty()) put("SSL_CERT_DIR", certDirs)
                put("AETHER_PSIPHON_CONFIG", overlayFile.absolutePath)
                put("AETHER_PSIPHON_DIR", psiphonDir.absolutePath)
                put("HOME", workDir.absolutePath)
                put("TMPDIR", ctx.cacheDir.absolutePath)
                put("AETHER_CONFIG", File(workDir, "config.json").absolutePath)
                put("AETHER_MASQUE_CONFIG", File(workDir, "masque.json").absolutePath)
                put("AETHER_WG_CONFIG", File(workDir, "wg.json").absolutePath)
            }
        }

        private fun launchCoreProcess(
            ctx: Context,
            protocol: String,
            psiphon: String,
            region: String,
            scanMode: String,
            port: Int,
            peerHost: String = "",
            peerPort: Int = 0,
            obfsMode: String = "auto",
            serverPubkey: String = "",
        ): java.lang.Process {
            stopNow()
            logs.clear()

            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val coreBin = File(nativeDir, "libalfredcore.so")
            val psiphonBin = File(nativeDir, "libpsiphon-tunnel-core.so")
            if (!coreBin.exists()) error("libalfredcore.so missing at ${coreBin.absolutePath}")
            if (psiphon != "off" && psiphon != "wow" && !psiphonBin.exists()) {
                error("Psiphon is only bundled for arm64-v8a. Set Psiphon to Off (WARP only), WARP-in-WARP, or AlfredProto v2 on this device.")
            }

            val workDir = File(ctx.filesDir, "aether").apply { mkdirs() }
            resetLogFile(workDir)
            val psiphonDir = File(ctx.filesDir, "psiphon").apply { mkdirs() }
            val overlayFile = File(workDir, "psiphon-overlay.json").apply {
                if (!isFile || readText() != PSIPHON_OVERLAY) writeText(PSIPHON_OVERLAY)
            }
            val entriesFile = if (psiphon == "chain" || psiphon == "only") ensurePsiphonEntries(ctx, workDir) else null

            // AlfredCore v0.9.1 CLI (high-BDP 512KB/256KB TCP, batched WG, dual-stack UDP/TCP, automatic UDP-over-WARP).
            val dialsPsiphon = psiphon == "chain"
            val ownPort = if (dialsPsiphon) {
                if (port >= 65535) port - 1 else port + 1
            } else {
                port
            }
            val args = mutableListOf(
                coreBin.absolutePath,
                "--bind", "127.0.0.1:$ownPort",
                "--work-dir", workDir.absolutePath,
            )
            if (psiphon != "only") {
                val cleanProto = protocol.ifEmpty { "wg" }
                if (cleanProto.equals("alfred", ignoreCase = true) && serverPubkey.isBlank()) {
                    error("AlfredProto v2 requires your own VPS running alfredcore-server v0.9.8+ and its Server Public Key. For Cloudflare WARP, choose 'WireGuard Turbo (WARP)'.")
                }
                args.addAll(
                    listOf(
                        "--protocol", cleanProto,
                        "--scan", scanMode.ifEmpty { "turbo" },
                        "--ip", "both",
                        "--obfs", obfsMode.ifEmpty { "auto" },
                        "--mtu", "1280",
                    )
                )
                if (cleanProto.equals("alfred", ignoreCase = true) && serverPubkey.isNotBlank()) {
                    args.addAll(listOf("--server-pubkey", serverPubkey.trim()))
                }
                if (peerHost.isNotBlank() && peerPort in 1..65535) {
                    val isWg = cleanProto.equals("wg", ignoreCase = true) || cleanProto.equals("auto", ignoreCase = true)
                    if (peerPort == 443 && isWg) {
                        appendLog("Ignoring legacy TCP-only port 443 ($peerHost:$peerPort) for WireGuard; auto-racing UDP endpoints.")
                    } else {
                        args.addAll(listOf("--peer", "$peerHost:$peerPort"))
                    }
                }
            }
            when (psiphon) {
                "chain" -> {
                    args.add("--psiphon")
                    args.addAll(listOf("--psiphon-bind", "127.0.0.1:$port"))
                    args.addAll(listOf("--psiphon-mode", "auto"))
                    if (region.isNotBlank() && region != "AUTO") {
                        args.addAll(listOf("--psiphon-region", region.trim().uppercase()))
                    }
                    if (entriesFile != null) {
                        args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                    }
                }
                "wow" -> {
                    args.add("--wow")
                }
                "only" -> {
                    args.add("--psiphon-only")
                    args.addAll(listOf("--psiphon-mode", "auto"))
                    if (region.isNotBlank() && region != "AUTO") {
                        args.addAll(listOf("--psiphon-region", region.trim().uppercase()))
                    }
                    if (entriesFile != null) {
                        args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                    }
                }
            }
            args.addAll(listOf("--log-level", "info"))

            val envMap = buildEnv(ctx, workDir, psiphonDir, overlayFile, psiphonBin)
            lastAppCtx = ctx.applicationContext
            lastArgs = args.toList()
            lastEnv = envMap
            lastWorkDir = workDir
            lastPort = port
            restartCount = 0
            shouldKeepAlive = true
            return spawnSupervised(args, workDir, envMap, port)
        }

        private fun spawnSupervised(
            args: List<String>,
            workDir: File,
            envMap: Map<String, String>,
            port: Int,
        ): java.lang.Process {
            val pb = ProcessBuilder(args).directory(workDir).redirectErrorStream(true)
            pb.environment().putAll(envMap)

            val startedAt = System.currentTimeMillis()
            val proc = pb.start()
            activeProcess = proc
            isRunning = true
            setStatus("Running • 127.0.0.1:$port")
            appendLog("Starting: ${args.drop(1).joinToString(" ")}")

            thread(name = "alfred-core-log", isDaemon = true) {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val s = line ?: ""
                            appendLog(s)
                            Logs.i("aether: $s")
                        }
                    }
                    val code = proc.waitFor()
                    appendLog("Process exited with code $code")
                } catch (e: Exception) {
                    appendLog("Log reader error: ${e.message}")
                } finally {
                    if (activeProcess === proc) {
                        activeProcess = null
                        isRunning = false
                        if (shouldKeepAlive) {
                            val uptime = System.currentTimeMillis() - startedAt
                            if (uptime > 30_000L) restartCount = 0
                            val delayMs = when (restartCount++) {
                                0 -> 1_500L
                                1 -> 3_000L
                                2 -> 5_000L
                                else -> 10_000L
                            }
                            setStatus("Restarting • 127.0.0.1:$port...")
                            appendLog("Alfred exited unexpectedly; auto-restarting in ${delayMs / 1000}s")
                            runCatching { Thread.sleep(delayMs) }
                            val rArgs = lastArgs
                            val rEnv = lastEnv
                            val rDir = lastWorkDir
                            if (shouldKeepAlive && rArgs != null && rEnv != null && rDir != null) {
                                runCatching { spawnSupervised(rArgs, rDir, rEnv, lastPort) }
                                    .onFailure { appendLog("Auto-restart failed: ${it.message}") }
                            }
                        } else {
                            setStatus("Stopped")
                        }
                    }
                }
            }
            return proc
        }

        /** Called automatically by ProxyInstance.init() when connecting a native AlfredCore profile. */
        fun startForProfile(ctx: Context, aether: Aether) {
            val port = aether.localPort.takeIf { it in 1024..65535 } ?: 10808
            val ownPort = if (aether.psiphonMode == "chain") {
                if (port >= 65535) port - 1 else port + 1
            } else {
                port
            }
            launchCoreProcess(
                ctx = ctx,
                protocol = aether.protocol,
                psiphon = aether.psiphonMode,
                region = aether.psiphonRegion,
                scanMode = aether.scanMode,
                port = port,
                peerHost = aether.server,
                peerPort = aether.serverPort,
                obfsMode = aether.obfsMode,
                serverPubkey = aether.serverPubkey,
            )
            // Wait for the local SOCKS5 port(s) to bind before sing-box starts dialing them.
            val deadline = System.currentTimeMillis() + 25_000L
            setStatus("Waiting for 127.0.0.1:$port...")
            while (System.currentTimeMillis() < deadline && activeProcess?.isAlive == true) {
                val mainOk = runCatching {
                    Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 300) }
                }.isSuccess
                val wgOk = (ownPort == port) || runCatching {
                    Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", ownPort), 300) }
                }.isSuccess
                if (mainOk && wgOk) {
                    setStatus("Ready • 127.0.0.1:$port")
                    return
                }
                Thread.sleep(300)
            }
            if (activeProcess?.isAlive != true) {
                val tail = getLogText(ctx.filesDir).lines().filter { it.isNotBlank() }.takeLast(4).joinToString(" | ")
                stopNow()
                Logs.w("aether: process exited before binding 127.0.0.1:$port: $tail")
                throw IllegalStateException(
                    if (tail.isNotBlank()) "Alfred failed to start: $tail"
                    else "Alfred exited before binding 127.0.0.1:$port"
                )
            } else {
                Logs.w("aether: timed out waiting for 127.0.0.1:$port")
                stopNow()
                throw IllegalStateException("Alfred timed out binding 127.0.0.1:$port")
            }
        }

        private fun waitForProcess(proc: java.lang.Process, timeoutMs: Long): Boolean {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                return runCatching { proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            }
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                try {
                    proc.exitValue()
                    return true
                } catch (_: IllegalThreadStateException) {
                    Thread.sleep(50)
                }
            }
            return false
        }

        /** Called automatically by ProxyInstance.init() when UDP-over-AlfredCore is enabled alongside VLESS/Workers/etc. */
        fun startUdpSidecar(ctx: Context, port: Int, mode: String) {
            val cleanMode = if (mode == "wow") "wow" else "off"
            launchCoreProcess(
                ctx = ctx,
                protocol = "wg",
                psiphon = cleanMode,
                region = "",
                scanMode = "turbo",
                port = port,
                obfsMode = "auto",
            )
            val deadline = System.currentTimeMillis() + 20_000L
            setStatus("Starting UDP sidecar • 127.0.0.1:$port...")
            while (System.currentTimeMillis() < deadline && activeProcess?.isAlive == true) {
                val ok = runCatching {
                    Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 300) }
                }.isSuccess
                if (ok) {
                    setStatus("UDP Sidecar Ready • 127.0.0.1:$port")
                    return
                }
                Thread.sleep(250)
            }
            if (activeProcess?.isAlive != true) {
                val tail = getLogText(ctx.filesDir).lines().filter { it.isNotBlank() }.takeLast(4).joinToString(" | ")
                stopNow()
                throw IllegalStateException(
                    if (tail.isNotBlank()) "Alfred UDP sidecar failed: $tail"
                    else "Alfred UDP sidecar exited before binding 127.0.0.1:$port"
                )
            } else {
                stopNow()
                throw IllegalStateException("Alfred UDP sidecar timed out binding 127.0.0.1:$port")
            }
        }

        /** Called automatically by ProxyInstance.close() when disconnecting. */
        fun stopNow() {
            shouldKeepAlive = false
            val p = activeProcess
            activeProcess = null
            isRunning = false
            if (p != null) {
                // Send SIGTERM first so AlfredCore cleanly kills its Psiphon child and frees port 10808.
                runCatching { p.destroy() }
                val exited = waitForProcess(p, 1000L)
                if (!exited) {
                    runCatching { p.destroyForcibly() }
                    waitForProcess(p, 500L)
                }
                appendLog("Stopped Alfred process.")
            }
            setStatus("Stopped")
        }

        /** Runs a fast endpoint scan with libalfredcore.so (--scan-only) and returns the best IP:port. */
        fun scanEndpoint(ctx: Context, protocol: String, scanMode: String): Pair<String, Int>? {
            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val coreBin = File(nativeDir, "libalfredcore.so")
            if (!coreBin.exists()) return null
            val workDir = File(ctx.filesDir, "aether").apply { mkdirs() }
            val args = listOf(
                coreBin.absolutePath,
                "--work-dir", workDir.absolutePath,
                "--protocol", protocol.ifEmpty { "wg" },
                "--scan", scanMode.ifEmpty { "turbo" },
                "--ip", "v4",
                "--scan-only",
            )
            var found: Pair<String, Int>? = null
            val proc = try {
                ProcessBuilder(args)
                    .directory(workDir)
                    .redirectErrorStream(false)
                    .start()
            } catch (_: Exception) {
                return null
            }
            try {
                val outBuf = StringBuilder()
                val outThread = thread(name = "alfredcore-scan-out", isDaemon = true) {
                    runCatching {
                        BufferedReader(InputStreamReader(proc.inputStream)).use { r ->
                            outBuf.append(r.readText())
                        }
                    }
                }
                val errThread = thread(name = "alfredcore-scan-err", isDaemon = true) {
                    runCatching {
                        BufferedReader(InputStreamReader(proc.errorStream)).use { r ->
                            while (r.readLine() != null) { /* drain stderr to prevent pipe deadlock */ }
                        }
                    }
                }
                val finished = waitForProcess(proc, 25_000L)
                if (!finished) {
                    runCatching { proc.destroyForcibly() }
                }
                outThread.join(1000)
                errThread.join(500)
                val m = IP_PORT_REGEX.find(outBuf.toString())
                if (m != null) {
                    val ip = m.groupValues[1]
                    val prt = m.groupValues[2].toIntOrNull() ?: 0
                    if (!ip.startsWith("127.") && !ip.startsWith("172.16.") && prt in 1..65535 && prt != 443) {
                        found = ip to prt
                    }
                }
            } finally {
                runCatching { proc.destroy() }
                runCatching { proc.destroyForcibly() }
            }
            return found
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopNow()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: "wg"
                val psiphon = intent.getStringExtra(EXTRA_PSIPHON) ?: "chain"
                val region = intent.getStringExtra(EXTRA_REGION) ?: "AUTO"
                val port = intent.getIntExtra(EXTRA_PORT, 10808)
                startForegroundCompat("Running Alfred on 127.0.0.1:$port")
                launchCoreProcess(this, protocol, psiphon, region, "turbo", port)
                return START_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopNow()
        super.onDestroy()
    }

    private fun startForegroundCompat(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Alfred", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, io.nekohasekai.sagernet.ui.MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, AetherService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION") Notification.Builder(this)
        }
        val notif = builder
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("Alfred (WireGuard + Psiphon)")
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}
