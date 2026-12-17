package com.dev.fido.bridge.client.ui

import android.Manifest
import android.app.ForegroundServiceStartNotAllowedException
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialCustomException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCustomException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.ConstraintError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import com.dev.fido.bridge.client.ctap.ClientWebAuthnAssembler
import com.dev.fido.bridge.client.ctap.PreparedClientCeremony
import com.dev.fido.bridge.client.provider.BridgeCredentialProviderService
import com.dev.fido.bridge.client.provider.PrivilegedAllowlist
import com.dev.fido.bridge.client.qr.HybridQrGenerator
import com.dev.fido.bridge.client.qr.QrBitmapRenderer
import com.dev.fido.bridge.client.transport.ClientTransportManager
import com.dev.fido.bridge.client.transport.ble.HybridBleScanner
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.CtapStatus
import com.dev.fido.bridge.core.session.BridgeForegroundService
import com.dev.fido.bridge.core.ui.BridgeUiTheme
import com.dev.fido.bridge.core.ui.BridgeUiTheme.createBottomSheetBackground
import com.dev.fido.bridge.core.ui.BridgeUiTheme.createSheetStatusTextView
import com.dev.fido.bridge.core.ui.BridgeUiTheme.createSheetTitleTextView
import com.dev.fido.bridge.core.ui.BridgeUiTheme.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Translucent bottom-sheet Activity invoked by Android CredentialManager when the user selects
 * LibreCaBLE as the credential provider. Displays the FIDO:/ QR code and orchestrates the
 * PXP client session.
 */
class ClientQrPromptActivity : AppCompatActivity() {

    private lateinit var rootScrim: FrameLayout
    private lateinit var titleView: TextView
    private lateinit var qrImageView: ImageView
    private lateinit var connectedCheckView: TextView
    private lateinit var statusView: TextView
    private lateinit var transportManager: ClientTransportManager
    private lateinit var serviceIntent: Intent
    private lateinit var authorizeCeremony: suspend () -> PreparedClientCeremony
    private val ceremonyScope = CoroutineScope(Dispatchers.Main.immediate + SupervisorJob())

    private var isCreateMode = false
    private var isAuthorizing = false
    private var isResultSettled = false
    private val PERMISSION_REQ_CODE = 2001

    private val bluetoothAdapter: BluetoothAdapter?
        get() = (getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block screenshots, screen recording, and non-secure display capture to protect the ephemeral FIDO:/ QR secret
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setTranslucent(true)
        supportActionBar?.hide()

        serviceIntent = Intent(this, BridgeForegroundService::class.java)
        transportManager = ClientTransportManager(
            HybridBleScanner(
                scannerProvider = { bluetoothAdapter?.bluetoothLeScanner },
                adapterProvider = { bluetoothAdapter }
            )
        ).apply {
            onStatusUpdate = { status ->
                runOnUiThread { statusView.text = status }
            }
            onPeerConnected = {
                runOnUiThread {
                    qrImageView.visibility = View.INVISIBLE
                    connectedCheckView.visibility = View.VISIBLE
                }
            }
        }

        // Lock request mode and payload at the entry boundary so pre-ceremony failures and back gestures emit type-matched exceptions
        isCreateMode = intent?.action == BridgeCredentialProviderService.ACTION_CLIENT_CREATE_PASSKEY
        authorizeCeremony = try {
            resolveCeremony()
        } catch (e: Exception) {
            Log.e("ClientQrPrompt", "Failed to parse CredentialProvider request", e)
            failCeremony(e.message ?: "Invalid WebAuthn request")
            return
        } ?: run {
            failCeremony("No valid PublicKeyCredential request found in intent.")
            return
        }

        // Pre-populate a type-matched cancellation result so any system-driven dismissal avoids returning an empty RESULT_CANCELED
        setExceptionResult(
            CreateCredentialCancellationException("User dismissed QR code prompt"),
            GetCredentialCancellationException("User dismissed QR code prompt")
        )
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                cancelCeremony()
            }
        })

        buildBottomSheetUi()
        checkPermissionsAndStartCeremony()
    }

    private fun buildBottomSheetUi() {
        titleView = createSheetTitleTextView().apply {
            text = if (isCreateMode) "Create Passkey" else "Sign In"
        }

        val qrSize = dp(230)
        val qrPadding = dp(12)
        qrImageView = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(qrPadding, qrPadding, qrPadding, qrPadding)
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(16).toFloat()
            }
            visibility = View.INVISIBLE
        }

        connectedCheckView = TextView(this).apply {
            text = "✓"
            textSize = 48f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(BridgeUiTheme.COLOR_BADGE_SUCCESS)
            }
            visibility = View.GONE
        }

        // Overlay the connected checkmark badge on the QR frame so the bottom sheet height stays fixed upon connection
        val qrContainer = FrameLayout(this).apply {
            addView(qrImageView, FrameLayout.LayoutParams(qrSize, qrSize, Gravity.CENTER))
            val badgeSize = dp(96)
            addView(connectedCheckView, FrameLayout.LayoutParams(badgeSize, badgeSize, Gravity.CENTER))
        }

        statusView = createSheetStatusTextView("Preparing...").apply {
            setPadding(0, dp(16), 0, 0)
        }

        val cardContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            val pad = dp(24)
            setPadding(pad, pad, pad, pad)
            background = createBottomSheetBackground()
            // Consume clicks on the card so tapping inside does not trigger scrim cancellation
            setOnClickListener { }

            addView(titleView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(20) })

            addView(qrContainer, LinearLayout.LayoutParams(qrSize, qrSize))

            addView(statusView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ))
        }

        rootScrim = FrameLayout(this).apply {
            setBackgroundColor(BridgeUiTheme.COLOR_SCRIM)
            setOnClickListener { cancelCeremony() }
            addView(cardContainer, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM
            ))
        }

        ViewCompat.setOnApplyWindowInsetsListener(rootScrim) { _, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val sheetPad = dp(24)
            cardContainer.setPadding(
                sheetPad + insets.left,
                sheetPad,
                sheetPad + insets.right,
                sheetPad + insets.bottom
            )
            windowInsets
        }

        setContentView(rootScrim)
    }

    private fun checkPermissionsAndStartCeremony() {
        val missing = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT
        ).filter { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }

        if (missing.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), PERMISSION_REQ_CODE)
        } else {
            startCeremonyFromIntent()
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == PERMISSION_REQ_CODE) {
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                startCeremonyFromIntent()
            } else {
                failCeremony("Bluetooth Scan permission is required to detect the nearby authenticator.")
            }
        }
    }

    private fun startCeremonyFromIntent() {
        if (bluetoothAdapter?.isEnabled != true) {
            failCeremony("Bluetooth is turned off. Please enable Bluetooth and try again.")
            return
        }

        ceremonyScope.launch {
            isAuthorizing = true
            val prepared = try {
                authorizeCeremony()
            } catch (e: CancellationException) {
                throw e
            } catch (e: SecurityException) {
                Log.w("ClientQrPrompt", "Caller origin verification rejected: ${e.message}")
                failCeremony(e.message ?: "Caller origin verification failed", isSecurityError = true)
                return@launch
            } catch (e: Exception) {
                Log.e("ClientQrPrompt", "Failed to parse CredentialProvider request", e)
                failCeremony(e.message ?: "Invalid WebAuthn request")
                return@launch
            } finally {
                isAuthorizing = false
            }

            if (isFinishing || isDestroyed) return@launch

            val adapter = bluetoothAdapter?.takeIf { it.isEnabled } ?: run {
                failCeremony("Bluetooth is turned off. Please enable Bluetooth and try again.")
                return@launch
            }

            val qrSession = HybridQrGenerator.generateQrSession(
                operationHint = prepared.operationHint,
                supportBleL2cap = adapter.isLeExtendedAdvertisingSupported
            )

            // Dispatch physical BLE scanning first before rendering the 230dp QR bitmap
            transportManager.startClientSession(
                qrSession = qrSession,
                ctapRequest = prepared.ctapRequest,
                onSuccess = { ctapResponse ->
                    runOnUiThread {
                        handleCtapResponse(prepared, ctapResponse)
                    }
                },
                onError = { errorMsg ->
                    runOnUiThread {
                        failCeremony(errorMsg)
                    }
                }
            )

            try {
                startForegroundService(serviceIntent)
            } catch (e: ForegroundServiceStartNotAllowedException) {
                // Abort the session if AMS moved the process to background before onStop() arrived
                Log.w("ClientQrPrompt", "Foreground service start rejected in background", e)
                cancelCeremony()
                return@launch
            }

            // Render the QR matrix off the main thread so window transition and BLE startup are never blocked
            val qrSizePx = dp(230)
            Thread {
                val qrBitmap = QrBitmapRenderer.render(qrSession.fidoUri, qrSizePx)
                runOnUiThread {
                    if (!isFinishing && !isDestroyed && connectedCheckView.visibility != View.VISIBLE) {
                        qrImageView.setImageBitmap(qrBitmap)
                        qrImageView.visibility = View.VISIBLE
                    }
                }
            }.start()
        }
    }

    private fun resolveCeremony(): (suspend () -> PreparedClientCeremony)? {
        PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.let { createReq ->
            isCreateMode = true
            val create = createReq.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
            return {
                PrivilegedAllowlist.authorizeAndPrepare(this, createReq.callingAppInfo, create.clientDataHash) { origin, hash, pkg ->
                    ClientWebAuthnAssembler.prepareMakeCredential(create.requestJson, origin, hash, pkg)
                }
            }
        }

        PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.let { getReq ->
            isCreateMode = false
            val option = getReq.credentialOptions
                .filterIsInstance<GetPublicKeyCredentialOption>()
                .firstOrNull() ?: return null
            return {
                PrivilegedAllowlist.authorizeAndPrepare(this, getReq.callingAppInfo, option.clientDataHash) { origin, hash, pkg ->
                    ClientWebAuthnAssembler.prepareGetAssertion(option.requestJson, origin, hash, pkg)
                }
            }
        }

        return null
    }

    private fun handleCtapResponse(prepared: PreparedClientCeremony, response: Ctap2Response) {
        if (isResultSettled) return
        stopService(serviceIntent)

        when (response) {
            is Ctap2Response.GetAssertionResponse -> {
                isResultSettled = true
                val getAssertReq = prepared.ctapRequest as? Ctap2Request.GetAssertion
                val responseJson = ClientWebAuthnAssembler.buildGetAssertionResponseJson(
                    response = response,
                    clientDataJsonBytes = prepared.clientDataJsonBytes,
                    fallbackAllowList = getAssertReq?.allowList,
                    prfRequested = getAssertReq?.prf != null
                )
                val resultIntent = Intent()
                PendingIntentHandler.setGetCredentialResponse(
                    resultIntent,
                    GetCredentialResponse(PublicKeyCredential(responseJson))
                )
                setResult(RESULT_OK, resultIntent)
                finish()
            }
            is Ctap2Response.MakeCredentialResponse -> {
                isResultSettled = true
                val makeCredReq = prepared.ctapRequest as? Ctap2Request.MakeCredential
                val responseJson = ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                    response = response,
                    clientDataJsonBytes = prepared.clientDataJsonBytes,
                    attestationPreference = prepared.attestationPreference,
                    credPropsRequested = prepared.credPropsRequested,
                    prfRequested = makeCredReq?.prf != null
                )
                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialResponse(
                    resultIntent,
                    CreatePublicKeyCredentialResponse(responseJson)
                )
                setResult(RESULT_OK, resultIntent)
                finish()
            }
            is Ctap2Response.ErrorResponse -> {
                val statusHex = "0x%02X".format(response.errorCode)
                Log.w("ClientQrPrompt", "Authenticator returned CTAP error status: $statusHex")
                // Map CTAP 2.3 §6 status codes to W3C WebAuthn Level 3 §5.1.3–5.1.4 DOM exceptions
                // (reserve NotSupportedError strictly for 0x26 algorithm mismatch; map 0x2B rk/uv constraint failures to ConstraintError on create and NotAllowedError on get)
                finishWithError(
                    when (response.errorCode) {
                        CtapStatus.ERR_OPERATION_DENIED -> CreateCredentialCancellationException("Operation denied on authenticator ($statusHex)")
                        CtapStatus.ERR_CREDENTIAL_EXCLUDED -> CreatePublicKeyCredentialDomException(InvalidStateError(), "Credential excluded ($statusHex)")
                        CtapStatus.ERR_UNSUPPORTED_ALGORITHM -> CreatePublicKeyCredentialDomException(NotSupportedError(), "Unsupported algorithm ($statusHex)")
                        CtapStatus.ERR_UNSUPPORTED_OPTION -> CreatePublicKeyCredentialDomException(ConstraintError(), "Unsupported authenticator option ($statusHex)")
                        else -> CreateCredentialUnknownException("Authenticator returned CTAP error $statusHex")
                    },
                    when (response.errorCode) {
                        CtapStatus.ERR_NO_CREDENTIALS -> NoCredentialException("No matching credentials on authenticator")
                        CtapStatus.ERR_OPERATION_DENIED -> GetCredentialCancellationException("Operation denied on authenticator ($statusHex)")
                        CtapStatus.ERR_UNSUPPORTED_ALGORITHM -> GetPublicKeyCredentialDomException(NotSupportedError(), "Unsupported algorithm ($statusHex)")
                        CtapStatus.ERR_UNSUPPORTED_OPTION -> GetPublicKeyCredentialDomException(NotAllowedError(), "Required user verification unavailable ($statusHex)")
                        else -> GetCredentialUnknownException("Authenticator returned CTAP error $statusHex")
                    }
                )
            }
            else -> failCeremony("Unexpected CTAP response type")
        }
    }

    private fun setExceptionResult(
        createException: CreateCredentialException,
        getException: GetCredentialException
    ) {
        val resultIntent = Intent()
        if (isCreateMode) {
            PendingIntentHandler.setCreateCredentialException(resultIntent, createException)
        } else {
            PendingIntentHandler.setGetCredentialException(resultIntent, getException)
        }
        setResult(RESULT_OK, resultIntent)
    }

    private fun finishWithError(
        createException: CreateCredentialException,
        getException: GetCredentialException
    ) {
        if (isResultSettled) return
        isResultSettled = true
        ceremonyScope.cancel()
        transportManager.stopSession()
        stopService(serviceIntent)
        setExceptionResult(createException, getException)
        finish()
    }

    private fun cancelCeremony() = finishWithError(
        CreateCredentialCancellationException("User dismissed QR code prompt"),
        GetCredentialCancellationException("User dismissed QR code prompt")
    )

    private fun failCeremony(message: String, isSecurityError: Boolean = false) = finishWithError(
        if (isSecurityError) CreatePublicKeyCredentialDomException(SecurityError(), message)
        else CreateCredentialCustomException("com.dev.fido.bridge.CLIENT_ERROR", message),
        if (isSecurityError) GetPublicKeyCredentialDomException(SecurityError(), message)
        else GetCredentialCustomException("com.dev.fido.bridge.CLIENT_ERROR", message)
    )

    override fun onStop() {
        super.onStop()
        // Cancel in-flight caller authorization if the prompt leaves the foreground before FGS promotion
        if (isAuthorizing && !isFinishing) {
            cancelCeremony()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        ceremonyScope.cancel()
        transportManager.stopSession()
        stopService(serviceIntent)
    }
}