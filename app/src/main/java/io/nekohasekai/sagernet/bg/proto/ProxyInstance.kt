package io.nekohasekai.sagernet.bg.proto

import io.nekohasekai.sagernet.aether.AetherService
import io.nekohasekai.sagernet.bg.BaseService
import io.nekohasekai.sagernet.database.DataStore
import io.nekohasekai.sagernet.ktx.app
import io.nekohasekai.sagernet.outbound.types.Aether
import io.nekohasekai.sagernet.outbound.types.SniMirage
import io.nekohasekai.sagernet.sni.SniMirageService
import io.nekohasekai.sagernet.bg.ServiceNotification
import io.nekohasekai.sagernet.bg.VpnAuthRuntime
import io.nekohasekai.sagernet.bg.XrayGeoAssets
import io.nekohasekai.sagernet.bg.autoselector.AutoSelectorRuntime
import io.nekohasekai.sagernet.database.ProxyEntity
import io.nekohasekai.sagernet.database.SagerDatabase
import io.nekohasekai.sagernet.ktx.Logs
import io.nekohasekai.sagernet.outbound.config.AutoSelectorBuild
import io.nekohasekai.sagernet.outbound.config.GeneratedConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject

class ProxyInstance(profile: ProxyEntity, var service: BaseService.Interface? = null) :
    BoxInstance(profile) {

    var displayProfileName = ServiceNotification.genTitle(profile)

    // for TrafficLooper
    @Volatile
    var looper: TrafficLooper? = null

    /**
     * Outbound tag -> the profiles whose traffic it carries: the `proxy` exit accounts for the started profile. An
     * auto-selector credits each member's `pool-<i>-0` to itself and the member (generate.cpp:1723-1724), a chain
     * around one to the chain, the selector and the member; under WARP or behind the chain's hops below the selector
     * every byte lands on `proxy`, which then accounts for the started profile and the selector.
     */
    val trafficMap: Map<String, List<ProxyEntity>>
        get() = selectorTraffic ?: mapOf(CoreConfig.TAG_PROXY to listOf(profile))

    @Volatile
    private var selectorTraffic: Map<String, List<ProxyEntity>>? = null

    private fun shouldUseAlfredCoreUdpSidecar(): Boolean {
        if (!DataStore.alfredcoreUdpFallback) return false
        val ob = profile.outbound
        return ob !is Aether && ob !is SniMirage && ob.type != "direct"
    }

    override fun buildConfig() {
        super.buildConfig()
        // Always route UDP (Telegram calls, VoIP, games, QUIC) over WARP WireGuard in WG+Psiphon mode.
        val aether = profile.outbound as? Aether
        if (aether != null && aether.psiphonMode == "chain" && !aether.protocol.equals("alfred", ignoreCase = true) && config.ok && config.coreConfig.isNotBlank()) {
            val port = aether.localPort.takeIf { it in 1024..65535 } ?: 10808
            val ownPort = if (port >= 65535) port - 1 else port + 1
            config = injectAlfredCoreUdpRoute(config, ownPort)
        } else if (shouldUseAlfredCoreUdpSidecar() && config.ok && config.coreConfig.isNotBlank()) {
            // Keep VLESS / Workers / Trojan for TCP while routing UDP via the auto-started AlfredCore WARP sidecar.
            config = injectAlfredCoreUdpRoute(config, SIDECAR_UDP_PORT)
        }
        selectorTraffic = config.autoSelector?.let(::selectorTrafficMap)
        Logs.d(config.coreConfig)
        if (config.needXray) Logs.d(config.xrayConfig ?: "")
        config.autoSelector?.rejected?.forEach { (id, reason) -> Logs.w("auto selector: member $id left out: $reason") }
    }

    /**
     * Route general UDP traffic directly through AlfredCore's WARP WireGuard SOCKS5 port (TCP+UDP).
     */
    private fun injectAlfredCoreUdpRoute(src: GeneratedConfig, udpPort: Int): GeneratedConfig {
        return runCatching {
            val root = JSONObject(src.coreConfig)
            val outbounds = root.optJSONArray("outbounds") ?: return src
            outbounds.put(
                JSONObject().apply {
                    put("type", "socks")
                    put("tag", "alfredcore-udp")
                    put("server", "127.0.0.1")
                    put("server_port", udpPort)
                    put("version", "5")
                }
            )
            val route = root.optJSONObject("route") ?: JSONObject().also { root.put("route", it) }
            val rules = route.optJSONArray("rules") ?: JSONArray().also { route.put("rules", it) }
            // Insert after sniff/resolve/hijack-dns/direct/block rules, but BEFORE any rule routing
            // to the TCP proxy (e.g., Telegram/geosite -> proxy) so Worker/Psiphon cannot swallow UDP.
            var insertAt = rules.length()
            for (i in 0 until rules.length()) {
                val r = rules.optJSONObject(i) ?: continue
                val action = r.optString("action")
                val outbound = r.optString("outbound")
                if (action == "sniff" || action == "resolve" || action == "hijack-dns" || action == "reject") continue
                if (outbound.isEmpty() || outbound == "direct" || outbound == "block" || outbound == "dns-out") continue
                if (r.has("inbound") && r.optString("inbound").startsWith("bridge-")) continue
                insertAt = i
                break
            }
            val injected = listOf(
                // Block QUIC / UDP 443 & 80 so Google, Gemini, Chrome, and apps requiring a consistent
                // non-Iran IP stay on TCP (Psiphon / VLESS / Workers) instead of leaking over WARP UDP.
                JSONObject().apply {
                    put("network", JSONArray().put("udp"))
                    put("port", JSONArray().put(443).put(80))
                    put("action", "reject")
                    put("no_drop", true)
                },
                JSONObject().apply {
                    put("protocol", JSONArray().put("quic"))
                    put("action", "reject")
                    put("no_drop", true)
                },
                // Remaining UDP (Telegram calls, WhatsApp, Discord, STUN/TURN, games) goes via WARP WireGuard.
                JSONObject().apply {
                    put("network", JSONArray().put("udp"))
                    put("action", "route")
                    put("outbound", "alfredcore-udp")
                },
            )
            val newRules = JSONArray()
            for (i in 0 until insertAt) newRules.put(rules.get(i))
            for (r in injected) newRules.put(r)
            for (i in insertAt until rules.length()) newRules.put(rules.get(i))
            route.put("rules", newRules)
            GeneratedConfig(
                coreConfig = root.toString(),
                xrayConfig = src.xrayConfig,
                needXray = src.needXray,
                xrayDnsStrategy = src.xrayDnsStrategy,
                xrayFullConfigs = src.xrayFullConfigs,
                outboundTags = src.outboundTags,
                tagToProfileId = src.tagToProfileId,
                fullConfigs = src.fullConfigs,
                skipped = src.skipped,
                tunIPv4Cidr = src.tunIPv4Cidr,
                error = src.error,
                involvedProfileIds = src.involvedProfileIds,
                autoSelector = src.autoSelector,
                routeRuleOrigins = src.routeRuleOrigins,
                outboundNames = src.outboundNames,
            )
        }.onFailure {
            Logs.w("alfredcore: failed to inject UDP-over-WARP route: ${it.message}")
        }.getOrDefault(src)
    }

    private fun selectorTrafficMap(selector: AutoSelectorBuild): Map<String, List<ProxyEntity>>? {
        val hop = if (selector.selectorId == profile.id) null else SagerDatabase.proxyDao.getById(selector.selectorId)
        if (selector.landsOnProxy) return hop?.let { mapOf(CoreConfig.TAG_PROXY to listOf(profile, it)) }
        val members = SagerDatabase.proxyDao.getEntities(selector.memberIds).associateBy { it.id }
        val map = LinkedHashMap<String, List<ProxyEntity>>()
        // TrafficLooper keeps one item per profile id and reads a tag's speed off its last profile: the member goes last.
        for ((tag, id) in selector.members) map[tag] = listOfNotNull(profile, hop, members[id])
        return map
    }

    override suspend fun init() {
        (profile.outbound as? Aether)?.let { aether ->
            AetherService.startForProfile(app, aether)
        }
        if (shouldUseAlfredCoreUdpSidecar()) {
            AetherService.startUdpSidecar(app, SIDECAR_UDP_PORT, DataStore.alfredcoreUdpMode)
        }
        (profile.outbound as? SniMirage)?.let { sm ->
            SniMirageService.startForProfile(app, sm)
        }
        AutoSelectorRuntime.beforeStart(this)
        super.init()
    }

    override suspend fun onAssetProgress(progress: XrayGeoAssets.Progress?) {
        service?.data?.notification?.postStartProgress(progress?.let(XrayGeoAssets::progressText), progress?.percent ?: -1)
    }

    override fun launch() {
        super.launch() // start box
        AutoSelectorRuntime.onStarted(this)
        VpnAuthRuntime.onStarted(this)
        // Set before launch returns, on the thread close runs on: a close right after the start always finds it.
        looper = service?.let { TrafficLooper(it.data, CoroutineScope(Dispatchers.Default)) }
        looper?.start()
    }

    override fun close() {
        var closeError: Throwable? = null
        try {
            if (profile.outbound is Aether || shouldUseAlfredCoreUdpSidecar()) {
                AetherService.stopNow()
            }
            if (profile.outbound is SniMirage) {
                SniMirageService.stopNow()
            }
        } catch (error: Throwable) {
            closeError = error
        }
        try {
            AutoSelectorRuntime.onClosed(this)
        } catch (error: Throwable) {
            if (closeError == null) {
                closeError = error
            } else {
                closeError?.addSuppressed(error)
            }
        }
        try {
            VpnAuthRuntime.onClosed(this)
        } catch (error: Throwable) {
            if (closeError == null) {
                closeError = error
            } else {
                closeError?.addSuppressed(error)
            }
        }
        try {
            super.close()
        } catch (error: Throwable) {
            if (closeError == null) {
                closeError = error
            } else if (closeError !== error) {
                closeError?.addSuppressed(error)
            }
        }
        try {
            runBlocking {
                looper?.stop()
                looper = null
            }
        } catch (error: Throwable) {
            if (closeError == null) {
                closeError = error
            } else if (closeError !== error) {
                closeError?.addSuppressed(error)
            }
        }
        closeError?.let { throw it }
    }

    companion object {
        private const val SIDECAR_UDP_PORT = 10819
    }
}
