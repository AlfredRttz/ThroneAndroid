package io.nekohasekai.sagernet.outbound.types

import io.nekohasekai.sagernet.outbound.BuildContext
import io.nekohasekai.sagernet.outbound.BuildResult
import io.nekohasekai.sagernet.outbound.Outbound
import io.nekohasekai.sagernet.outbound.SecurityInfo
import io.nekohasekai.sagernet.outbound.SecurityLevel
import io.nekohasekai.sagernet.outbound.json.JsonObject
import io.nekohasekai.sagernet.validation.Issue

/**
 * Native AlfredCore outbound (WireGuard Turbo / MASQUE + Psiphon All Regions).
 * Runs libalfredcore.so locally via AetherService on 127.0.0.1:[localPort] and emits a sing-box SOCKS5 outbound.
 */
class Aether : Outbound("aether") {
    @JvmField var protocol: String = "wg"          // "wg", "alfred", or "masque"
    @JvmField var serverPubkey: String = ""        // X25519 base64 server pubkey (only for protocol="alfred")
    @JvmField var scanMode: String = "turbo"       // "turbo", "balanced", "thorough", "verified"
    @JvmField var psiphonMode: String = "chain"    // "chain", "only", "off"
    @JvmField var psiphonRegion: String = ""       // empty = All Regions (AUTO), or ISO code like "SE", "NL", "DE"
    @JvmField var obfsMode: String = "auto"        // "auto", "full", "mimic-quic", "off"
    @JvmField var udpOverWarp: Boolean = true      // route UDP (Telegram calls/games/QUIC) via WARP in chain mode
    @JvmField var localPort: Int = 10808

    override fun parseFromJson(obj: JsonObject): Boolean {
        if (obj.isEmpty() || obj.string("type") != "aether") return false
        super.parseFromJson(obj)
        if (obj.contains("protocol")) protocol = obj.string("protocol").ifEmpty { "wg" }
        if (obj.contains("server_pubkey")) serverPubkey = obj.string("server_pubkey").trim()
        if (obj.contains("scan_mode")) scanMode = obj.string("scan_mode").ifEmpty { "turbo" }
        if (obj.contains("psiphon_mode")) psiphonMode = obj.string("psiphon_mode").ifEmpty { "chain" }
        if (obj.contains("psiphon_region")) psiphonRegion = obj.string("psiphon_region").trim().uppercase()
        if (obj.contains("obfs_mode")) obfsMode = obj.string("obfs_mode").ifEmpty { "auto" }
        if (obj.contains("udp_over_warp")) udpOverWarp = obj.bool("udp_over_warp")
        if (obj.contains("local_port")) localPort = obj.int("local_port").takeIf { it in 1024..65535 } ?: 10808
        return true
    }

    override fun exportToJson(): JsonObject {
        val obj = JsonObject()
        obj["type"] = "aether"
        obj.merge(baseExportToJson())
        obj["protocol"] = protocol.ifEmpty { "wg" }
        if (serverPubkey.isNotBlank()) obj["server_pubkey"] = serverPubkey.trim()
        obj["scan_mode"] = scanMode.ifEmpty { "turbo" }
        obj["psiphon_mode"] = psiphonMode.ifEmpty { "chain" }
        if (psiphonRegion.isNotBlank()) obj["psiphon_region"] = psiphonRegion.trim().uppercase()
        obj["obfs_mode"] = obfsMode.ifEmpty { "auto" }
        obj["udp_over_warp"] = udpOverWarp
        obj["local_port"] = localPort.takeIf { it in 1024..65535 } ?: 10808
        return obj
    }

    override fun build(ctx: BuildContext): BuildResult {
        val port = localPort.takeIf { it in 1024..65535 } ?: 10808
        val obj = JsonObject()
        obj["type"] = "socks"
        obj["tag"] = name.ifEmpty { "proxy" }
        obj["server"] = "127.0.0.1"
        obj["server_port"] = port
        obj["version"] = "5"
        return BuildResult(obj)
    }

    override fun displayType(): String = when (psiphonMode) {
        "only" -> "AlfredCore·Psiphon"
        "chain" -> "AlfredCore·${protocol.uppercase()}+Psiphon"
        else -> "AlfredCore·${protocol.uppercase()}"
    }

    override fun displayAddress(): String {
        val base = if (server.isNotBlank() && serverPort > 0) "$server:$serverPort" else "auto-scan ($scanMode)"
        val reg = psiphonRegion.trim().uppercase().ifEmpty { "ALL" }
        return if (psiphonMode == "off") base else "$base · $reg"
    }

    override fun security(): SecurityInfo =
        SecurityInfo(
            label = if (protocol == "masque") "MASQUE" else "WireGuard",
            transport = if (psiphonMode == "off") "WARP" else "Psiphon",
            level = SecurityLevel.Secure,
        )

    override fun serverAddressOptional(): Boolean = true

    override fun validate(issues: MutableList<Issue>, ctx: BuildContext) {
        // Endpoint address/port are optional because libaether.so scans automatically when left blank.
    }
}
