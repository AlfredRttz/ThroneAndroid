package com.throne.plugin.aether

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView

class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var logView: TextView
    private lateinit var toggleBtn: Button

    private val protocols = listOf(
        "WireGuard Turbo (wg)" to "wg",
        "MASQUE" to "masque",
    )
    private val psiphonModes = listOf(
        "WireGuard + Psiphon (All Regions)" to "chain",
        "Psiphon Only" to "only",
        "Off (Warp Only)" to "off",
    )
    private val regions = listOf(
        "All Regions (AUTO)" to "AUTO",
        "United States (US)" to "US",
        "Germany (DE)" to "DE",
        "Netherlands (NL)" to "NL",
        "United Kingdom (GB)" to "GB",
        "France (FR)" to "FR",
        "Canada (CA)" to "CA",
        "Singapore (SG)" to "SG",
        "Japan (JP)" to "JP",
        "Switzerland (CH)" to "CH",
        "Sweden (SE)" to "SE",
        "Finland (FI)" to "FI",
        "Poland (PL)" to "PL",
        "Turkey (TR)" to "TR",
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#111318"))
            setPadding(36, 48, 36, 36)
        }

        val title = TextView(this).apply {
            text = "Throne Aether Plugin (Test)"
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
        }
        val subtitle = TextView(this).apply {
            text = "Add a SOCKS5 profile in Throne pointing to 127.0.0.1:<port>"
            textSize = 12f
            setTextColor(Color.parseColor("#9BA3B4"))
            setPadding(0, 6, 0, 24)
        }
        statusView = TextView(this).apply {
            text = "Status: ${AetherPluginService.statusText}"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#7CC4FF"))
            setPadding(0, 0, 0, 18)
        }

        val protoSpinner = makeSpinner(protocols.map { it.first })
        val psiphonSpinner = makeSpinner(psiphonModes.map { it.first })
        val regionSpinner = makeSpinner(regions.map { it.first })

        val portInput = EditText(this).apply {
            setText("10808")
            inputType = InputType.TYPE_CLASS_NUMBER
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setBackgroundColor(Color.parseColor("#1C2029"))
            setPadding(24, 18, 24, 18)
        }

        toggleBtn = Button(this).apply {
            text = if (AetherPluginService.isRunning) "Stop" else "Start"
            setBackgroundColor(Color.parseColor("#3B82F6"))
            setTextColor(Color.WHITE)
            setOnClickListener {
                if (AetherPluginService.isRunning) {
                    startService(Intent(this@MainActivity, AetherPluginService::class.java).setAction(AetherPluginService.ACTION_STOP))
                } else {
                    val proto = protocols[protoSpinner.selectedItemPosition].second
                    val psi = psiphonModes[psiphonSpinner.selectedItemPosition].second
                    val reg = regions[regionSpinner.selectedItemPosition].second
                    val port = portInput.text.toString().toIntOrNull()?.takeIf { it in 1024..65535 } ?: 10808
                    val intent = Intent(this@MainActivity, AetherPluginService::class.java)
                        .setAction(AetherPluginService.ACTION_START)
                        .putExtra(AetherPluginService.EXTRA_PROTOCOL, proto)
                        .putExtra(AetherPluginService.EXTRA_PSIPHON, psi)
                        .putExtra(AetherPluginService.EXTRA_REGION, reg)
                        .putExtra(AetherPluginService.EXTRA_PORT, port)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(intent)
                    } else {
                        startService(intent)
                    }
                }
            }
        }

        logView = TextView(this).apply {
            text = AetherPluginService.getLogText()
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#D1D5DB"))
            setBackgroundColor(Color.parseColor("#0B0D11"))
            setPadding(20, 20, 20, 20)
        }
        val scroll = ScrollView(this).apply {
            addView(logView)
        }

        root.addView(title)
        root.addView(subtitle)
        root.addView(statusView)
        root.addView(label("Protocol"))
        root.addView(protoSpinner)
        root.addView(label("Psiphon Mode"))
        root.addView(psiphonSpinner)
        root.addView(label("Psiphon Region"))
        root.addView(regionSpinner)
        root.addView(label("Local SOCKS5 Port"))
        root.addView(portInput)
        val btnParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 24; bottomMargin = 20 }
        root.addView(toggleBtn, btnParams)
        root.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f),
        )

        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        AetherPluginService.onUpdate = { runOnUiThread { refreshUi() } }
        refreshUi()
    }

    override fun onPause() {
        AetherPluginService.onUpdate = null
        super.onPause()
    }

    private fun refreshUi() {
        statusView.text = "Status: ${AetherPluginService.statusText}"
        toggleBtn.text = if (AetherPluginService.isRunning) "Stop" else "Start"
        logView.text = AetherPluginService.getLogText()
    }

    private fun label(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 12f
        setTextColor(Color.parseColor("#CBD5E1"))
        setPadding(0, 16, 0, 6)
        gravity = Gravity.START
    }

    private fun makeSpinner(items: List<String>): Spinner = Spinner(this).apply {
        adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, items)
        setBackgroundColor(Color.parseColor("#1C2029"))
        setPadding(12, 8, 12, 8)
    }
}
