package io.github.gn998.librecable.authenticator.ui

import android.Manifest
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.InputFilter
import android.text.InputType
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.credentials.CredentialManager
import io.github.gn998.librecable.R
import io.github.gn998.librecable.client.provider.BridgeCredentialProviderService
import io.github.gn998.librecable.core.security.TunnelConfigManager
import io.github.gn998.librecable.core.ui.BridgeUiTheme
import io.github.gn998.librecable.core.ui.BridgeUiTheme.createCardBackground
import io.github.gn998.librecable.core.ui.BridgeUiTheme.dp

/**
 * Launcher and CredentialProvider settings Activity (referenced by res/xml/provider.xml).
 */
class FidoUriHandlerActivity : AppCompatActivity() {

    companion object {
        private const val STATE_CAN_SHOW_BLE_RATIONALE = "can_show_ble_rationale"
        private const val PRIVACY_POLICY_URL = "https://github.com/GN998/LibreCaBLE/blob/main/PRIVACY.md"

        // Unify both authenticator (advertise/connect) and client (scan/connect) NEARBY_DEVICES permissions at a single boundary
        private val BLE_PERMISSIONS = arrayOf(
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT
        )
    }

    private lateinit var blePermissionView: TextView
    private lateinit var clientProviderView: TextView
    private var tunnelSettingsDialog: AlertDialog? = null
    private var canShowBleRationale = false

    private val blePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        refreshStatusUi()
        val stillMissing = missingBlePermissions()
        // Redirect to App Info only when Android suppressed the system dialog (rationale false both before and after a non-cancelled grant result)
        if (results.isNotEmpty() && stillMissing.isNotEmpty() &&
            !canShowBleRationale && stillMissing.none(::shouldShowRequestPermissionRationale)
        ) {
            try {
                startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.fromParts("package", packageName, null)
                    )
                )
            } catch (e: Exception) {
                Toast.makeText(this, R.string.toast_enable_nearby_permission_in_settings, Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Restore pre-request rationale snapshot across configuration changes while the system permission dialog is open
        canShowBleRationale = savedInstanceState?.getBoolean(STATE_CAN_SHOW_BLE_RATIONALE, false) == true

        val selectableBgRes = TypedValue().let { tv ->
            if (theme.resolveAttribute(android.R.attr.selectableItemBackground, tv, true)) tv.resourceId else 0
        }

        blePermissionView = createDashboardRow("", selectableBgRes, ::requestOrVerifyBlePermissions)
        clientProviderView = createDashboardRow("", selectableBgRes, ::openCredentialProviderSettings)

        val dashboardContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(createCardGroup(blePermissionView, clientProviderView))
            addView(
                createCardGroup(
                    createDashboardRow(
                        getString(R.string.title_extended_domain_settings),
                        selectableBgRes,
                        ::showTunnelSettingsDialog
                    )
                ),
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(16) }
            )
        }

        val scrollContainer = ScrollView(this).apply {
            clipToPadding = false
            setBackgroundColor(BridgeUiTheme.COLOR_TERMINAL_BG)
            addView(dashboardContainer, FrameLayout.LayoutParams(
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

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_CAN_SHOW_BLE_RATIONALE, canShowBleRationale)
    }

    override fun onResume() {
        super.onResume()
        // Resync permission and credential provider indicators on initial display and when returning from system settings
        refreshStatusUi()
    }

    override fun onDestroy() {
        // Dismiss active settings dialog before window teardown to prevent WindowLeaked on configuration changes
        tunnelSettingsDialog?.setOnDismissListener(null)
        tunnelSettingsDialog?.dismiss()
        tunnelSettingsDialog = null
        super.onDestroy()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(Menu.NONE, 2, Menu.NONE, R.string.title_enable_client_provider)
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        menu.add(Menu.NONE, 1, Menu.NONE, R.string.title_extended_domain_settings)
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        menu.add(Menu.NONE, 3, Menu.NONE, R.string.menu_privacy_policy)
            .setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean = when (item.itemId) {
        1 -> {
            showTunnelSettingsDialog()
            true
        }
        2 -> {
            openCredentialProviderSettings()
            true
        }
        3 -> {
            openPrivacyPolicy()
            true
        }
        else -> super.onOptionsItemSelected(item)
    }

    private fun createCardGroup(vararg rows: View): LinearLayout {
        val r = dp(14).toFloat()
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            // Set uniform cornerRadius so Outline.setRoundRect clips child touch ripples inside each card border
            background = createCardBackground(FloatArray(8) { r }).apply { cornerRadius = r }
            clipToOutline = true
            rows.forEachIndexed { index, row ->
                if (index > 0) {
                    addView(
                        View(context).apply { setBackgroundColor(BridgeUiTheme.COLOR_CARD_BORDER) },
                        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1).coerceAtLeast(1))
                    )
                }
                addView(row)
            }
        }
    }

    private fun createDashboardRow(label: String, selectableBgRes: Int, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            textSize = 14f
            typeface = Typeface.MONOSPACE
            setTextColor(BridgeUiTheme.COLOR_TEXT_TERMINAL)
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            setLineSpacing(dp(4).toFloat(), 1.05f)
            val hPad = dp(20)
            val vPad = dp(16)
            setPadding(hPad, vPad, hPad, vPad)
            if (selectableBgRes != 0) setBackgroundResource(selectableBgRes)
            setOnClickListener { onClick() }
        }

    private fun missingBlePermissions(): List<String> = BLE_PERMISSIONS.filter {
        ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
    }

    private fun refreshStatusUi() {
        blePermissionView.setRowStatus(
            getString(R.string.title_bluetooth_permissions),
            missingBlePermissions().isEmpty()
        )
        clientProviderView.setRowStatus(getString(R.string.title_enable_client_provider), isClientProviderEnabled())
    }

    // Guard against platform NullPointerException on API 34 devices when the system credential service is absent
    private fun isClientProviderEnabled(): Boolean = runCatching {
        getSystemService(android.credentials.CredentialManager::class.java)
            ?.isEnabledCredentialProviderService(ComponentName(this, BridgeCredentialProviderService::class.java)) == true
    }.getOrDefault(false)

    private fun TextView.setRowStatus(title: String, enabled: Boolean) {
        val status = getString(if (enabled) R.string.status_enabled else R.string.status_not_enabled)
        val full = "$title\n$status"
        val start = full.length - status.length
        val color = if (enabled) BridgeUiTheme.COLOR_BADGE_SUCCESS else BridgeUiTheme.COLOR_ERROR
        text = SpannableString(full).apply {
            // Scale subtitle relative to the 14sp row text size to respect system font-size preferences
            setSpan(RelativeSizeSpan(12f / 14f), start, full.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            setSpan(ForegroundColorSpan(color), start, full.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
    }

    private fun requestOrVerifyBlePermissions() {
        val missing = missingBlePermissions()
        if (missing.isEmpty()) {
            Toast.makeText(this, R.string.toast_bluetooth_permissions_complete, Toast.LENGTH_SHORT).show()
            return
        }
        canShowBleRationale = missing.any(::shouldShowRequestPermissionRationale)
        blePermissionLauncher.launch(missing.toTypedArray())
    }

    private fun openCredentialProviderSettings() {
        try {
            val pendingIntent = CredentialManager.create(this).createSettingsPendingIntent()
            // Launch system credential provider settings directly without deprecated result tracking
            startIntentSender(pendingIntent.intentSender, null, 0, 0, 0)
        } catch (e: Exception) {
            Toast.makeText(this, R.string.toast_open_credential_settings, Toast.LENGTH_LONG).show()
        }
    }

    private fun openPrivacyPolicy() {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(PRIVACY_POLICY_URL)))
        } catch (e: Exception) {
            // Fall back to showing the URL on stripped AOSP profiles without an installed browser handler
            Toast.makeText(this, PRIVACY_POLICY_URL, Toast.LENGTH_LONG).show()
        }
    }

    private fun showTunnelSettingsDialog() {
        if (tunnelSettingsDialog?.isShowing == true) return
        val customId = TunnelConfigManager.getCustomTunnelId()
        val statusView = TextView(this).apply {
            text = getString(
                if (customId != null) R.string.tunnel_status_custom_active
                else R.string.tunnel_status_default_active
            )
            textSize = 14f
            setPadding(0, 0, 0, dp(8))
        }
        val inputField = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(5))
            hint = getString(R.string.tunnel_input_hint)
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
            .setTitle(R.string.title_extended_domain_settings)
            .setView(container)
            .setPositiveButton(R.string.action_confirm, null)
            .setNeutralButton(R.string.action_delete) { _, _ ->
                TunnelConfigManager.clearCustomTunnelId()
                Toast.makeText(this, R.string.toast_tunnel_default_restored, Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton(R.string.action_cancel, null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).isEnabled = (customId != null)
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val parsed = inputField.text.toString().trim().toIntOrNull()
                if (parsed == null || !TunnelConfigManager.isValidTunnelId(parsed)) {
                    inputField.error = getString(R.string.tunnel_input_error)
                } else {
                    TunnelConfigManager.setCustomTunnelId(parsed)
                    Toast.makeText(this, R.string.toast_tunnel_custom_saved, Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                }
            }
        }
        // Clear retained reference on normal dismissal so the closed dialog view tree can be garbage-collected
        dialog.setOnDismissListener {
            if (tunnelSettingsDialog === dialog) tunnelSettingsDialog = null
        }
        tunnelSettingsDialog = dialog
        dialog.show()
    }
}