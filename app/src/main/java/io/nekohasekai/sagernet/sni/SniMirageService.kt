package io.nekohasekai.sagernet.sni

import android.content.Context
import android.os.Build
import io.nekohasekai.sagernet.ktx.Logs
import io.nekohasekai.sagernet.outbound.types.SniMirage
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Lifecycle manager for Throne's standalone libsnimirage.so (~12 KB native C proxy). */
object SniMirageService {
    private const val LOG_FILE_NAME = "snimirage.log"

    @Volatile
    private var activeProcess: java.lang.Process? = null

    @Volatile
    private var logFile: File? = null

    fun getLogText(filesDir: File): String {
        val f = File(File(filesDir, "snimirage"), LOG_FILE_NAME)
        return if (f.isFile && f.length() > 0L) {
            runCatching { f.readText().takeLast(6000) }.getOrDefault("")
        } else {
            ""
        }
    }

    private fun appendLog(line: String) {
        logFile?.let { f -> runCatching { f.appendText(line + "\n") } }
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

    fun startForProfile(ctx: Context, cfg: SniMirage) {
        stopNow()
        val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
        val bin = File(nativeDir, "libsnimirage.so")
        if (!bin.exists()) error("libsnimirage.so missing at ${bin.absolutePath}")

        val workDir = File(ctx.filesDir, "snimirage").apply { mkdirs() }
        val lf = File(workDir, LOG_FILE_NAME)
        logFile = lf
        runCatching { lf.writeText("") }

        val port = cfg.localPort.takeIf { it in 1024..65535 } ?: 10820
        val ttl = cfg.decoyTtl.takeIf { it in 1..32 } ?: 6
        val sni = cfg.fakeSni.trim().ifEmpty { "www.google.com" }

        val args = listOf(
            bin.absolutePath,
            "--port", port.toString(),
            "--sni", sni,
            "--ttl", ttl.toString(),
            "--work-dir", workDir.absolutePath,
        )
        val proc = ProcessBuilder(args)
            .directory(workDir)
            .redirectErrorStream(true)
            .start()
        activeProcess = proc
        appendLog("Starting: ${args.drop(1).joinToString(" ")}")

        thread(name = "snimirage-log", isDaemon = true) {
            try {
                BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        val s = line ?: ""
                        appendLog(s)
                        Logs.i("snimirage: $s")
                    }
                }
                appendLog("Exited with code ${proc.waitFor()}")
            } catch (e: Exception) {
                appendLog("Log error: ${e.message}")
            } finally {
                if (activeProcess === proc) activeProcess = null
            }
        }

        val deadline = System.currentTimeMillis() + 5_000L
        while (System.currentTimeMillis() < deadline && activeProcess?.isAlive == true) {
            val ok = runCatching {
                Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 250) }
            }.isSuccess
            if (ok) return
            Thread.sleep(150)
        }
        if (activeProcess?.isAlive != true) {
            val tail = getLogText(ctx.filesDir).lines().filter { it.isNotBlank() }.takeLast(3).joinToString(" | ")
            throw IllegalStateException("SniMirage failed to start: $tail")
        }
    }

    fun stopNow() {
        val p = activeProcess
        activeProcess = null
        if (p != null) {
            runCatching { p.destroy() }
            if (!waitForProcess(p, 500L)) {
                runCatching { p.destroyForcibly() }
                waitForProcess(p, 300L)
            }
            appendLog("Stopped SniMirage.")
        }
    }
}
