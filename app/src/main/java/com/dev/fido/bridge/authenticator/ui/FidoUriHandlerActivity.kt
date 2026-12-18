package com.dev.fido.bridge.authenticator.ui

import android.graphics.Typeface
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.Menu
import android.view.MenuItem
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.credentials.CredentialManager
import com.dev.fido.bridge.core.security.TunnelConfigManager
import com.dev.fido.bridge.core.ui.BridgeUiTheme
import com.dev.fido.bridge.core.ui.BridgeUiTheme.createCardBackground
import com.dev.fido.bridge.core.ui.BridgeUiTheme.dp

/**
 * Launcher and CredentialProvider settings Activity (referenced by res/xml/provider.xml).
 */
class FidoUriHandlerActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val tv = TextView(this).apply {
            text = "Ready to scan FIDO QR code.\n\n➜ Enable Client Provider\n  Tap ⋮ in the top-right menu."
            textSize = 14f
            typeface = Typeface.MONOSPACE
            setTextColor(BridgeUiTheme.COLOR_TEXT_TERMINAL)
            gravity = Gravity.START or Gravity.TOP
            setLineSpacing(dp(6).toFloat(), 1.1f)
            val padCard = dp(20)
            setPadding(padCard, padCard, padCard, padCard)
            val r = dp(14).toFloat()
            background = createCardBackground(FloatArray(8) { r })
        }

        val scrollContainer = ScrollView(this).apply {
            clipToPadding = false
            setBackgroundColor(BridgeUiTheme.COLOR_TERMINAL_BG)
            addView(tv, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT
            ))
        }

        ViewCompat.setOnApplyWindowInsetsListener(scrollContainer) { view, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val pad = dp(16)
            view.setPadding(
                insets.left + pad,
                insets.top + pad,
                insets.right + pad,
                insets.bottom + pad
            )
            windowInsets
        }

        setContentView(scrollContainer)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Group all actions inside the overflow menu with paired leading icons for vertical text alignment
        menu.add(Menu.NONE, 2, Menu.NONE, "🔑 Enable Client Provider")
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        menu.add(Menu.NONE, 1, Menu.NONE, "⚙ Extended Domain Settings")
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == 1) {
            showTunnelSettingsDialog()
            return true
        } else if (item.itemId == 2) {
            try {
                val pendingIntent = CredentialManager.create(this).createSettingsPendingIntent()
                // Launch system credential provider settings directly without deprecated result tracking
                startIntentSender(pendingIntent.intentSender, null, 0, 0, 0)
            } catch (e: Exception) {
                Toast.makeText(this, "Open Settings > Passwords & passkeys to enable LibreCaBLE", Toast.LENGTH_LONG).show()
            }
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private fun showTunnelSettingsDialog() {
        val customId = TunnelConfigManager.getCustomTunnelId()
        val statusView = TextView(this).apply {
            text = if (customId != null) "Custom configuration active" else "Currently using default configuration"
            textSize = 14f
            setPadding(0, 0, 0, dp(8))
        }
        val inputField = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(5))
            hint = "0 or 256 - 65535"
            customId?.let {
                setText(it.toString())
                setSelection(text.length)
            }
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val hPad = dp(24)
            setPadding(hPad, dp(16), hPad, dp(4))
            addView(statusView)
            addView(inputField)
        }

        val dialog = AlertDialog.Builder(this)
            .setTitle("Extended Domain Settings")
            .setView(container)
            .setPositiveButton("Confirm", null)
            .setNeutralButton("Delete") { _, _ ->
                TunnelConfigManager.clearCustomTunnelId()
                Toast.makeText(this, "Default configuration restored (applies on next scan)", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).isEnabled = (customId != null)
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val parsed = inputField.text.toString().trim().toIntOrNull()
                if (parsed == null || !TunnelConfigManager.isValidTunnelId(parsed)) {
                    inputField.error = "Enter 0 or a number between 256 and 65535"
                } else {
                    TunnelConfigManager.setCustomTunnelId(parsed)
                    Toast.makeText(this, "Custom configuration saved (applies on next scan)", Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                }
            }
        }
        dialog.show()
    }
}