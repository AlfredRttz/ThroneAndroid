package io.nekohasekai.sagernet.ui.profile

import android.content.ClipData
import android.content.ClipboardManager
import androidx.appcompat.app.AlertDialog
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import io.nekohasekai.sagernet.R
import io.nekohasekai.sagernet.database.DataStore
import io.nekohasekai.sagernet.outbound.types.SniMirage
import io.nekohasekai.sagernet.sni.SniMirageService

class SniMirageSettingsActivity : BindingSettingsActivity<SniMirage>() {

    override fun createEntity() = SniMirage()
    override val preferencesResource = R.xml.snimirage_preferences

    init {
        pbm.text("name")
        pbm.text("fakeSni")
        pbm.int("decoyTtl")
        pbm.int("localPort")
    }

    override fun SniMirage.writeUnboundToCache() {
        val store = DataStore.profileCacheStore
        store.putString("fakeSni", fakeSni.ifEmpty { "www.google.com" })
        if (decoyTtl !in 1..32) store.putString("decoyTtl", "6")
        if (localPort !in 1024..65535) store.putString("localPort", "10820")
    }

    override fun SniMirage.readUnboundFromCache() {
        fakeSni = fakeSni.trim().ifEmpty { "www.google.com" }
        if (decoyTtl !in 1..32) decoyTtl = 6
        if (localPort !in 1024..65535) localPort = 10820
    }

    override fun PreferenceFragmentCompat.onPreferencesCreated() {
        numberInput("decoyTtl", "localPort")

        findPreference<Preference>("show_logs")?.setOnPreferenceClickListener {
            val logTxt = SniMirageService.getLogText(filesDir)
                .ifBlank { "No SniMirage logs yet. Connect the profile first." }
            getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("SniMirage Logs", logTxt))
            AlertDialog.Builder(this@SniMirageSettingsActivity)
                .setTitle("SniMirage Logs (Copied)")
                .setMessage(logTxt)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            true
        }
    }
}
