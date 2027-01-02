package io.github.gn998.librecable.client.ui

import android.Manifest
import android.app.ForegroundServiceStartNotAllowedException
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.ConstraintError
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import io.github.gn998.librecable.R
import io.github.gn998.librecable.client.ctap.ClientWebAuthnAssembler
import io.github.gn998.librecable.client.ctap.PreparedClientCeremony
import io.github.gn998.librecable.client.ctap.WebAuthnDomException
import io.github.gn998.librecable.client.provider.BridgeCredentialProviderService
import io.github.gn998.librecable.client.provider.PrivilegedAllowlist
import io.github.gn998.librecable.client.qr.HybridQrGenerator
import io.github.gn998.librecable.client.qr.QrBitmapRenderer
import io.github.gn998.librecable.client.transport.ClientTransportManager
import io.github.gn998.librecable.client.transport.ClientTransportStatus
import io.github.gn998.librecable.client.transport.ble.HybridBleScanner
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import io.github.gn998.librecable.core.session.BridgeForegroundService
import io.github.gn998.librecable.core.ui.BridgeUiTheme
import io.github.gn998.librecable.core.ui.BridgeUiTheme.SHEET_STAGE_SIZE_DP
import io.github.gn998.librecable.core.ui.BridgeUiTheme.createBottomSheetLayout
import io.github.gn998.librecable.core.ui.BridgeUiTheme.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Translucent bottom-sheet Activity invoked by Android CredentialManager when the user selects
 * LibreCaBLE as the credential provider. Displays the FIDO:/ QR code and orchestrates the
 * PXP client session.
 */
class ClientQrPromptActivity : AppCompatActivity() {

    private lateinit var sheet: BridgeUiTheme.BottomSheetViews
    private lateinit var qrImageView: ImageView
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
        // Block non-secure display capture of the QR secret and keep the screen awake during cross-device scanning
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        serviceIntent = Intent(this, BridgeForegroundService::class.java)
        transportManager = ClientTransportManager(
            HybridBleScanner(
                scannerProvider = { bluetoothAdapter?.bluetoothLeScanner },
                adapterProvider = { bluetoothAdapter }
            )
        ).apply {
            onStatusUpdate = { status ->
                runOnUiThread {
                    sheet.statusView.text = getString(
                        when (status) {
                            ClientTransportStatus.WaitingForScan -> R.string.client_status_scan_with_other_device
                            ClientTransportStatus.Connecting -> R.string.client_status_connecting
                            ClientTransportStatus.VerifyingOnPeer -> R.string.client_status_verify_on_other_device
                        }
                    )
                }
            }
            onPeerConnected = {
                runOnUiThread {
                    qrImageView.visibility = View.INVISIBLE
                    sheet.showSuccess()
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
        sheet = createBottomSheetLayout(
            title = getString(if (isCreateMode) R.string.client_title_create_passkey else R.string.client_title_sign_in),
            initialStatus = getString(R.string.client_status_preparing),
            onDismiss = ::cancelCeremony
        )

        val qrSize = dp(SHEET_STAGE_SIZE_DP)
        qrImageView = ImageView(this).apply {
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(16).toFloat()
            }
            visibility = View.INVISIBLE
        }
        sheet.stageContainer.addView(qrImageView, 0, FrameLayout.LayoutParams(qrSize, qrSize, Gravity.CENTER))

        setContentView(sheet.root)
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
                failCeremony(e.message ?: "Caller origin verification failed", SecurityError())
                return@launch
            } catch (e: Exception) {
                Log.e("ClientQrPrompt", "Failed to parse CredentialProvider request", e)
                failCeremony(e.message ?: "Invalid WebAuthn request", (e as? WebAuthnDomException)?.domError)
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
                        // Map transport disconnects, timeouts, and protocol aborts to WebAuthn NotAllowedError per W3C WebAuthn L3 §5.1.3-5.1.4
                        failCeremony(errorMsg, NotAllowedError())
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

            // Render the QR matrix off the main thread under structured concurrency after BLE scan starts
            val qrBitmap = withContext(Dispatchers.Default) {
                QrBitmapRenderer.render(qrSession.fidoUri, dp(SHEET_STAGE_SIZE_DP))
            }
            sheet.hideIndicators()
            qrImageView.setImageBitmap(qrBitmap)
            qrImageView.visibility = View.VISIBLE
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
                        // Surface 0x2E as WebAuthn NotAllowedError per WebAuthn L3 §5.1.4 so Chromium CredManHelper does not fall back to legacy GMS FIDO2
                        CtapStatus.ERR_NO_CREDENTIALS -> GetPublicKeyCredentialDomException(NotAllowedError(), "No matching credentials on authenticator ($statusHex)")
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

    // Emit a type-matched *PublicKeyCredentialDomException when a WebAuthn DomError is resolved, or *UnknownException otherwise
    private fun failCeremony(message: String, domError: DomError? = null) = finishWithError(
        if (domError != null) CreatePublicKeyCredentialDomException(domError, message)
        else CreateCredentialUnknownException(message),
        if (domError != null) GetPublicKeyCredentialDomException(domError, message)
        else GetCredentialUnknownException(message)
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