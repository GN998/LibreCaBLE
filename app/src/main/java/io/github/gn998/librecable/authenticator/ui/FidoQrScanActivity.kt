package io.github.gn998.librecable.authenticator.ui

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.github.gn998.librecable.R
import io.github.gn998.librecable.authenticator.qr.HybridQrParser
import io.github.gn998.librecable.authenticator.session.BridgeSessionController
import io.github.gn998.librecable.authenticator.transport.TransportManager
import io.github.gn998.librecable.authenticator.transport.TransportStatus
import io.github.gn998.librecable.authenticator.transport.ble.HybridBleAdvertiser
import io.github.gn998.librecable.core.ui.BridgeUiTheme
import io.github.gn998.librecable.core.ui.BridgeUiTheme.createBottomSheetLayout
import java.util.Locale

/**
 * Transient translucent bottom-sheet Activity dedicated to FIDO:/ QR code proximity sessions.
 */
class FidoQrScanActivity : AppCompatActivity() {

    private lateinit var sheet: BridgeUiTheme.BottomSheetViews
    private lateinit var sessionController: BridgeSessionController
    private var activeFidoUri: String? = null

    private val bluetoothAdapter: BluetoothAdapter?
        get() = (getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    companion object {
        private const val PERMISSION_REQUEST_CODE = 1001
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        sheet = createBottomSheetLayout(
            title = getString(R.string.auth_title_sign_in_nearby),
            initialStatus = getString(R.string.auth_status_connecting_nearby),
            onDismiss = ::finishAndRemoveTask
        )
        setContentView(sheet.root)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                finishAndRemoveTask()
            }
        })

        val hybridBleAdvertiser = HybridBleAdvertiser(
            advertiserProvider = { bluetoothAdapter?.bluetoothLeAdvertiser },
            adapterProvider = { bluetoothAdapter }
        )
        val transportManager = TransportManager(
            bleAdvertiser = hybridBleAdvertiser,
            adapterProvider = { bluetoothAdapter },
            isNetworkAvailable = ::isTunnelNetworkAvailable
        )
        sessionController = BridgeSessionController(this, transportManager).apply {
            onStatusUpdate = ::renderTransportStatus
            onSessionTerminated = {
                activeFidoUri = null
                finishAndRemoveTask()
            }
        }

        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == PERMISSION_REQUEST_CODE) {
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                handleIntent(intent)
            } else {
                failBeforeSession(getString(R.string.auth_error_bluetooth_permission_required))
            }
        }
    }

    private fun handleIntent(intent: Intent?) {
        // Enforce explicit ACTION_VIEW and reject historical task replays at the single exported entry boundary
        val uriString = intent?.takeIf {
            it.action == Intent.ACTION_VIEW &&
                (it.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0
        }?.dataString ?: run {
            finishAndRemoveTask()
            return
        }
        val normalizedUri = HybridQrParser.normalizeUri(uriString)
        // Deduplicate against canonical uppercase FIDO:/ URI so lowercase scheme normalizations do not abort active prompts
        if (normalizedUri != null && normalizedUri == activeFidoUri) {
            Log.d("FidoQrScan", "Ignoring duplicate FIDO URI intent")
            return
        }

        val qrData = normalizedUri?.let(HybridQrParser::parse)
        if (qrData == null) {
            failBeforeSession(getString(R.string.auth_error_invalid_fido_qr))
            return
        }
        // Reflect QR CBOR Key 5 flow hint with explicit cross-device proximity wording per CTAP 2.3 §11.5.1 & WebAuthn L3 §13.2
        sheet.titleView.text = getString(
            if (qrData.operationHint == "mc") R.string.auth_title_create_passkey_nearby
            else R.string.auth_title_sign_in_nearby
        )
        sheet.showProgress(getString(R.string.auth_status_connecting_nearby))
        // Keep the screen awake during active proximity handshake and verification
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val missing = arrayOf(
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT
        ).filter { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), PERMISSION_REQUEST_CODE)
            return
        }

        if (bluetoothAdapter?.isEnabled != true) {
            failBeforeSession(getString(R.string.auth_error_enable_bluetooth))
            return
        }

        activeFidoUri = normalizedUri
        try {
            sessionController.onQrCodeScanned(
                peerPublicKey = qrData.publicKey,
                psk = qrData.secret,
                domainId = qrData.tunnelServerId,
                supportedTransports = qrData.supportedTransports
            )
        } catch (e: Exception) {
            Log.e("FidoQrScan", "Error starting session", e)
            failBeforeSession(getString(R.string.auth_error_connection_failed))
        }
    }

    // Drive bottom-sheet badge and localized copy strictly from typed transport states
    private fun renderTransportStatus(status: TransportStatus) {
        when (status) {
            TransportStatus.Connected -> sheet.showProgress(getString(R.string.auth_status_connected))
            TransportStatus.Verifying -> sheet.showProgress(getString(R.string.auth_status_verifying))
            TransportStatus.Completed -> sheet.showSuccess(getString(R.string.auth_status_completed))
            is TransportStatus.Cancelled -> sheet.showError(
                getString(
                    R.string.auth_status_cancelled_code,
                    "0x%02X".format(Locale.ROOT, status.statusCode)
                )
            )
            TransportStatus.Failed -> sheet.showError(getString(R.string.auth_error_connection_failed))
        }
    }

    // Check active internet capability without requiring NET_CAPABILITY_VALIDATED so GMS-Free AOSP ROMs and VPN tunnels are not falsely skipped
    private fun isTunnelNetworkAvailable(): Boolean = runCatching {
        val cm = applicationContext.getSystemService(ConnectivityManager::class.java) ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork ?: return false) ?: return false
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
    }.getOrDefault(true)

    private fun failBeforeSession(message: String) {
        // Release screen-on lock when parking on a static pre-session error sheet without a watchdog
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        if (activeFidoUri != null) {
            activeFidoUri = null
            sessionController.stopSession()
        }
        sheet.showError(message)
    }

    override fun onStop() {
        super.onStop()
        // Abort in-flight sessions immediately on user dismissal without re-stopping completed ceremonies
        if (isFinishing && activeFidoUri != null) {
            activeFidoUri = null
            sessionController.stopSession()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        activeFidoUri = null
        sessionController.stopSession()
    }
}