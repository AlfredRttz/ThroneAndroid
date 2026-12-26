package io.nekohasekai.sagernet.ui.profile

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.preference.EditTextPreference
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import io.nekohasekai.sagernet.R
import io.nekohasekai.sagernet.aether.AetherService
import io.nekohasekai.sagernet.database.DataStore
import io.nekohasekai.sagernet.outbound.types.Aether
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AetherSettingsActivity : BindingSettingsActivity<Aether>() {

    override fun createEntity() = Aether()
    override val preferencesResource = R.xml.aether_preferences

    init {
        pbm.text("name")
        pbm.text("protocol")
        pbm.text("server")
        pbm.int("serverPort")
        pbm.text("serverPubkey")
        pbm.text("psiphonMode")
        pbm.text("psiphonRegion")
        pbm.bool("udpOverWarp")
        pbm.text("obfsMode")
        pbm.text("scanMode")
        pbm.int("localPort")
    }

    override fun Aether.writeUnboundToCache() {
        val store = DataStore.profileCacheStore
        store.putString("protocol", protocol.ifEmpty { "wg" })
        store.putString("psiphonMode", psiphonMode.ifEmpty { "chain" })
        store.putString("obfsMode", obfsMode.ifEmpty { "auto" })
        store.putString("scanMode", scanMode.ifEmpty { "turbo" })
        if (localPort !in 1024..65535) store.putString("localPort", "10808")
        if (serverPort <= 0) store.putString("serverPort", "")
    }

    override fun Aether.readUnboundFromCache() {
        protocol = protocol.ifEmpty { "wg" }
        psiphonMode = psiphonMode.ifEmpty { "chain" }
        obfsMode = obfsMode.ifEmpty { "auto" }
        scanMode = scanMode.ifEmpty { "turbo" }
        psiphonRegion = psiphonRegion.trim().uppercase()
        if (localPort !in 1024..65535) localPort = 10808
    }

    override fun PreferenceFragmentCompat.onPreferencesCreated() {
        numberInput("serverPort", "localPort")

        findPreference<Preference>("scan_endpoint")?.setOnPreferenceClickListener { pref ->
            val store = DataStore.profileCacheStore
            val proto = store.getString("protocol")?.ifEmpty { "wg" } ?: "wg"
            val mode = store.getString("scanMode")?.ifEmpty { "turbo" } ?: "turbo"
            pref.isEnabled = false
            pref.summary = "Scanning ($proto / $mode)..."
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    AetherService.scanEndpoint(this@AetherSettingsActivity, proto, mode)
                }
                pref.isEnabled = true
                if (result != null) {
                    val (host, port) = result
                    store.putString("server", host)
                    store.putString("serverPort", port.toString())
                    findPreference<EditTextPreference>("server")?.text = host
                    findPreference<EditTextPreference>("serverPort")?.text = port.toString()
                    pref.summary = "Found: $host:$port"
                    Toast.makeText(this@AetherSettingsActivity, "Found endpoint: $host:$port", Toast.LENGTH_LONG).show()
                } else {
                    pref.summary = "No endpoint found (leave blank to auto-scan on connect)"
                    Toast.makeText(this@AetherSettingsActivity, "Scan found no endpoint", Toast.LENGTH_LONG).show()
                }
            }
            true
        }

        findPreference<Preference>("show_keys")?.setOnPreferenceClickListener {
            val keys = AetherService.readKeysSummary(filesDir)
            getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("AlfredCore Keys", keys))
            AlertDialog.Builder(this@AetherSettingsActivity)
                .setTitle("AlfredCore Keys (Copied)")
                .setMessage(keys)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            true
        }

        findPreference<Preference>("show_logs")?.setOnPreferenceClickListener {
            val logTxt = AetherService.getLogText(filesDir).ifBlank { "No AlfredCore logs yet. Connect the profile first." }
            getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("AlfredCore Logs", logTxt))
            AlertDialog.Builder(this@AetherSettingsActivity)
                .setTitle("AlfredCore Logs (Copied)")
                .setMessage(logTxt)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            true
        }
    }
}
