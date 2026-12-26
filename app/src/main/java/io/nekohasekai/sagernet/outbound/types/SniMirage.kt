package io.nekohasekai.sagernet.outbound.types

import io.nekohasekai.sagernet.outbound.BuildContext
import io.nekohasekai.sagernet.outbound.BuildResult
import io.nekohasekai.sagernet.outbound.Outbound
import io.nekohasekai.sagernet.outbound.SecurityInfo
import io.nekohasekai.sagernet.outbound.SecurityLevel
import io.nekohasekai.sagernet.outbound.json.JsonObject
import io.nekohasekai.sagernet.validation.Issue

/**
 * Standalone experimental SniMirage outbound (separate from AlfredCore).
 * Runs libsnimirage.so (~12 KB C binary) locally on 127.0.0.1:[localPort] and emits a sing-box SOCKS5 outbound.
 */
class SniMirage : Outbound("snimirage") {
    @JvmField var fakeSni: String = "www.google.com"
    @JvmField var decoyTtl: Int = 6
    @JvmField var localPort: Int = 10820

    override fun parseFromJson(obj: JsonObject): Boolean {
        if (obj.isEmpty() || obj.string("type") != "snimirage") return false
        super.parseFromJson(obj)
        if (obj.contains("fake_sni")) fakeSni = obj.string("fake_sni").trim().ifEmpty { "www.google.com" }
        if (obj.contains("decoy_ttl")) decoyTtl = obj.int("decoy_ttl").takeIf { it in 1..32 } ?: 6
        if (obj.contains("local_port")) localPort = obj.int("local_port").takeIf { it in 1024..65535 } ?: 10820
        return true
    }

    override fun exportToJson(): JsonObject {
        val obj = JsonObject()
        obj["type"] = "snimirage"
        obj.merge(baseExportToJson())
        obj["fake_sni"] = fakeSni.trim().ifEmpty { "www.google.com" }
        obj["decoy_ttl"] = decoyTtl.takeIf { it in 1..32 } ?: 6
        obj["local_port"] = localPort.takeIf { it in 1024..65535 } ?: 10820
        return obj
    }

    override fun build(ctx: BuildContext): BuildResult {
        val port = localPort.takeIf { it in 1024..65535 } ?: 10820
        val obj = JsonObject()
        obj["type"] = "socks"
        obj["tag"] = name.ifEmpty { "proxy" }
        obj["server"] = "127.0.0.1"
        obj["server_port"] = port
        obj["version"] = "5"
        return BuildResult(obj)
    }

    override fun displayType(): String = "SniMirage"

    override fun displayAddress(): String = "${fakeSni.ifBlank { "www.google.com" }} (TTL $decoyTtl)"

    override fun security(): SecurityInfo =
        SecurityInfo(
            label = "TLS Decoy",
            transport = "TCP",
            level = SecurityLevel.Weak,
        )

    override fun serverAddressOptional(): Boolean = true

    override fun validate(issues: MutableList<Issue>, ctx: BuildContext) {
        // Standalone local SOCKS5 proxy; no server address required.
    }
}
