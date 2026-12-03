package com.dev.fido.bridge.client.ui

import android.Manifest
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
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.domerrors.SyntaxError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.CallingAppInfo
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
import org.json.JSONException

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

    private var isCreateMode = false
    private val PERMISSION_REQ_CODE = 2001

    private val bluetoothAdapter: BluetoothAdapter?
        get() = (getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block screenshots, screen recording, and non-secure display capture to protect the ephemeral FIDO:/ QR secret
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setTranslucent(true)
        supportActionBar?.hide()

        // Resolve ceremony mode upfront so early permission, Bluetooth, or scrim exits bind the matching exception type
        isCreateMode = intent?.action == BridgeCredentialProviderService.ACTION_CLIENT_CREATE_PASSKEY ||
            intent?.let { PendingIntentHandler.retrieveProviderCreateCredentialRequest(it) } != null

        serviceIntent = Intent(this, BridgeForegroundService::class.java)
        transportManager = ClientTransportManager(
            HybridBleScanner { bluetoothAdapter?.bluetoothLeScanner }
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

        buildBottomSheetUi()
        checkPermissionsAndStartCeremony()
    }

    private fun buildBottomSheetUi() {
        titleView = createSheetTitleTextView()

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
        val adapter = bluetoothAdapter
        if (adapter == null || !adapter.isEnabled) {
            failCeremony("Bluetooth is turned off. Please enable Bluetooth and try again.")
            return
        }

        val prepared = try {
            extractAndPrepareCeremony()
        } catch (e: CreateCredentialException) {
            Log.w("ClientQrPrompt", "Rejected CreateCredential request: ${e.message}")
            finishWithException({ e }, { GetCredentialUnknownException(e.message) })
            return
        } catch (e: GetCredentialException) {
            Log.w("ClientQrPrompt", "Rejected GetCredential request: ${e.message}")
            finishWithException({ CreateCredentialUnknownException(e.message) }, { e })
            return
        } catch (e: SecurityException) {
            Log.w("ClientQrPrompt", "Rejected untrusted caller origin: ${e.message}")
            val msg = e.message ?: "Untrusted caller origin"
            finishWithException(
                { CreatePublicKeyCredentialDomException(SecurityError(), msg) },
                { GetPublicKeyCredentialDomException(SecurityError(), msg) }
            )
            return
        } catch (e: Exception) {
            // Redact raw JSONTokener input from unstripped release logs to avoid leaking WebAuthn PII
            Log.w("ClientQrPrompt", "Failed to parse CredentialProvider request (${e.javaClass.simpleName})")
            if (e is JSONException || e is IllegalArgumentException) {
                finishWithException(
                    { CreatePublicKeyCredentialDomException(SyntaxError(), "Invalid WebAuthn request options") },
                    { GetPublicKeyCredentialDomException(SyntaxError(), "Invalid WebAuthn request options") }
                )
            } else {
                failCeremony("Invalid WebAuthn request")
            }
            return
        }

        if (prepared == null) {
            failCeremony("No valid PublicKeyCredential request found in intent.")
            return
        }

        titleView.text = if (isCreateMode) "Create Passkey" else "Sign In"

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

        startForegroundService(serviceIntent)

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

    private fun extractAndPrepareCeremony(): PreparedClientCeremony? {
        val getReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        if (getReq != null) {
            isCreateMode = false
            val pubKeyOption = getReq.credentialOptions
                .filterIsInstance<GetPublicKeyCredentialOption>()
                .firstOrNull() ?: return null

            val origin = resolveCallerOrigin(getReq.callingAppInfo)
            val isPrivileged = getReq.callingAppInfo.isOriginPopulated()

            // Honor external clientDataHash exclusively for allowlisted privileged callers per Android CredentialProvider spec
            return ClientWebAuthnAssembler.prepareGetAssertion(
                requestJson = pubKeyOption.requestJson,
                origin = origin,
                providedClientDataHash = if (isPrivileged) pubKeyOption.clientDataHash else null,
                packageName = if (isPrivileged) null else getReq.callingAppInfo.packageName
            )
        }

        val createReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        if (createReq != null) {
            isCreateMode = true
            val pubKeyCreate = createReq.callingRequest as? CreatePublicKeyCredentialRequest ?: return null

            val origin = resolveCallerOrigin(createReq.callingAppInfo)
            val isPrivileged = createReq.callingAppInfo.isOriginPopulated()

            // Honor external clientDataHash exclusively for allowlisted privileged callers per Android CredentialProvider spec
            return ClientWebAuthnAssembler.prepareMakeCredential(
                requestJson = pubKeyCreate.requestJson,
                origin = origin,
                providedClientDataHash = if (isPrivileged) pubKeyCreate.clientDataHash else null,
                packageName = if (isPrivileged) null else createReq.callingAppInfo.packageName
            )
        }

        return null
    }

    // Isolate allowlist and APK-signer resolution failures from requestJson parsing errors so untrusted callers map to SecurityError
    private fun resolveCallerOrigin(callingAppInfo: CallingAppInfo): String = try {
        PrivilegedAllowlist.resolveOrigin(this, callingAppInfo)
    } catch (e: Exception) {
        throw SecurityException(e.message ?: "Untrusted caller origin", e)
    }

    private fun handleCtapResponse(prepared: PreparedClientCeremony, response: Ctap2Response) {
        stopService(serviceIntent)

        when (response) {
            is Ctap2Response.GetAssertionResponse -> {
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
                val makeCredReq = prepared.ctapRequest as? Ctap2Request.MakeCredential
                val isDiscoverableKey = makeCredReq?.options?.get("rk") == true
                val responseJson = ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                    response = response,
                    clientDataJsonBytes = prepared.clientDataJsonBytes,
                    attestationPreference = prepared.attestationPreference,
                    credPropsRequested = prepared.credPropsRequested,
                    isDiscoverableKey = isDiscoverableKey,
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
                // Translate CTAP2 protocol errors back into standard WebAuthn DOMExceptions per W3C WebAuthn §6.3.2
                finishWithException(
                    createException = {
                        when (response.errorCode) {
                            CtapStatus.ERR_OPERATION_DENIED -> CreateCredentialCancellationException("Operation denied on authenticator ($statusHex)")
                            CtapStatus.ERR_CREDENTIAL_EXCLUDED -> CreatePublicKeyCredentialDomException(InvalidStateError(), "Credential excluded ($statusHex)")
                            CtapStatus.ERR_UNSUPPORTED_ALGORITHM -> CreatePublicKeyCredentialDomException(NotSupportedError(), "Unsupported algorithm ($statusHex)")
                            else -> CreateCredentialUnknownException("Authenticator returned CTAP error $statusHex")
                        }
                    },
                    getException = {
                        when (response.errorCode) {
                            CtapStatus.ERR_NO_CREDENTIALS -> NoCredentialException("No matching credentials on authenticator")
                            CtapStatus.ERR_OPERATION_DENIED -> GetCredentialCancellationException("Operation denied on authenticator ($statusHex)")
                            CtapStatus.ERR_UNSUPPORTED_ALGORITHM -> GetPublicKeyCredentialDomException(NotSupportedError(), "Unsupported algorithm ($statusHex)")
                            else -> GetCredentialUnknownException("Authenticator returned CTAP error $statusHex")
                        }
                    }
                )
            }
            else -> failCeremony("Unexpected CTAP response type")
        }
    }

    private fun cancelCeremony() {
        finishWithException(
            createException = { CreateCredentialCancellationException("User dismissed QR code prompt") },
            getException = { GetCredentialCancellationException("User dismissed QR code prompt") }
        )
    }

    private fun failCeremony(message: String) {
        // Report standard UnknownException instead of CustomException reserved for custom credential SDKs
        finishWithException(
            createException = { CreateCredentialUnknownException(message) },
            getException = { GetCredentialUnknownException(message) }
        )
    }

    private fun finishWithException(
        createException: () -> CreateCredentialException,
        getException: () -> GetCredentialException
    ) {
        transportManager.stopSession()
        stopService(serviceIntent)
        val resultIntent = Intent()
        if (isCreateMode) {
            PendingIntentHandler.setCreateCredentialException(resultIntent, createException())
        } else {
            PendingIntentHandler.setGetCredentialException(resultIntent, getException())
        }
        setResult(RESULT_OK, resultIntent)
        finish()
    }

    override fun onDestroy() {
        super.onDestroy()
        transportManager.stopSession()
        stopService(serviceIntent)
    }
}