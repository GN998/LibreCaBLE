package io.github.gn998.librecable.client.transport

import android.util.Log
import io.github.gn998.librecable.client.ctap.ClientCtapCodec
import io.github.gn998.librecable.client.qr.ClientQrSessionData
import io.github.gn998.librecable.client.transport.ble.ClientL2capChannel
import io.github.gn998.librecable.client.transport.ble.HybridBleScanner
import io.github.gn998.librecable.client.transport.noise.ClientNoiseSession
import io.github.gn998.librecable.client.transport.websocket.ClientTunnelWebsocket
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.ctap.codec.CtapCodecException
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import io.github.gn998.librecable.core.security.DomainDerivation
import io.github.gn998.librecable.core.transport.PxpDataChannel
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Locale-agnostic client session progress states resolved into string resources at the Activity boundary.
 */
sealed interface ClientTransportStatus {
    data object WaitingForScan : ClientTransportStatus
    data object Connecting : ClientTransportStatus
    data object VerifyingOnPeer : ClientTransportStatus
}

class ClientTransportManager(
    private val bleScanner: HybridBleScanner
) {
    companion object {
        // Bound blocking L2CAP socket connect to 2.0s when a tunnel route exists
        private const val L2CAP_CONNECT_TIMEOUT_MS = 2_000L
    }

    private val transportScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    @Volatile
    private var activeChannel: PxpDataChannel? = null

    private var activeNoiseSession: ClientNoiseSession? = null

    @Volatile
    private var sessionTimeoutJob: Job? = null

    @Volatile
    var onStatusUpdate: ((ClientTransportStatus) -> Unit)? = null

    @Volatile
    var onPeerConnected: (() -> Unit)? = null

    private fun clearActiveSession(channel: PxpDataChannel?): Boolean = synchronized(this) {
        if (channel == null || activeChannel === channel) {
            sessionTimeoutJob?.cancel()
            sessionTimeoutJob = null
            activeChannel = null
            activeNoiseSession = null
            true
        } else {
            false
        }
    }

    /**
     * Start a QR-initiated client transaction: scan for the authenticator's BLE EID advertisement,
     * connect over BLE L2CAP CoC (or fallback to the authenticator-selected WebSocket tunnel domain),
     * complete the Noise KNpsk0 initiator handshake, negotiate rk/uv/PRF/transports from Post-Handshake GetInfo,
     * and exchange the CTAP2 command/response per PXP §6.1-6.2.
     */
    @Synchronized
    fun startClientSession(
        qrSession: ClientQrSessionData,
        ctapRequest: Ctap2Request,
        onSuccess: (Ctap2Response) -> Unit,
        onError: (String) -> Unit
    ) {
        stopSession()

        // Offload HKDF key derivation and BLE binder registration from the UI thread
        transportScope.launch {
            val eidKey = CryptoHelper.hkdf(
                ikm = qrSession.qrSecret,
                salt = ByteArray(0),
                info = byteArrayOf(1, 0, 0, 0),
                length = 64
            )
            val tunnelId = CryptoHelper.hkdf(
                ikm = qrSession.qrSecret,
                salt = ByteArray(0),
                info = byteArrayOf(2, 0, 0, 0),
                length = 16
            )

            ensureActive()

            val scanStarted = bleScanner.startScanning(
                eidKey = eidKey,
                onAdvertMatched = { advert ->
                    transportScope.launch {
                        connectTunnelAndExecuteCeremony(
                            qrSession = qrSession,
                            tunnelId = tunnelId,
                            advert = advert,
                            ctapRequest = ctapRequest,
                            onSuccess = onSuccess,
                            onError = onError
                        )
                    }
                },
                onFailure = { errorCode ->
                    stopSession()
                    onError("BLE scan failed (code $errorCode).")
                }
            )

            if (!scanStarted) {
                onError("Failed to start BLE scanner. Check Bluetooth state and permissions.")
                return@launch
            }

            onStatusUpdate?.invoke(ClientTransportStatus.WaitingForScan)

            // Enforce a 90-second overall ceremony timeout while waiting for QR scan and user verification
            synchronized(this@ClientTransportManager) {
                sessionTimeoutJob?.cancel()
                sessionTimeoutJob = transportScope.launch {
                    delay(90_000)
                    stopSession()
                    onError("Transaction timed out.")
                }
            }
        }
    }

    private fun connectTunnelAndExecuteCeremony(
        qrSession: ClientQrSessionData,
        tunnelId: ByteArray,
        advert: io.github.gn998.librecable.core.transport.noise.DecryptedBleAdvert,
        ctapRequest: Ctap2Request,
        onSuccess: (Ctap2Response) -> Unit,
        onError: (String) -> Unit
    ) {
        onStatusUpdate?.invoke(ClientTransportStatus.Connecting)

        // Derive 32-byte Noise PSK (purpose = 3) using the decrypted 16-byte BLE advert plaintext as salt
        val psk = CryptoHelper.hkdf(
            ikm = qrSession.qrSecret,
            salt = advert.plaintext,
            info = byteArrayOf(3, 0, 0, 0),
            length = 32
        )

        val noiseSession = ClientNoiseSession(
            identityPrivateKey = qrSession.identityPrivateKey,
            uncompressedIdentityPubKey = qrSession.uncompressedIdentityPublicKey
        )
        val completed = AtomicBoolean(false)
        val negotiatedCommand = AtomicReference<ClientCtapCodec.NegotiatedCommand?>(null)
        val commandByte: Byte = when (ctapRequest) {
            is Ctap2Request.MakeCredential -> 0x01
            is Ctap2Request.GetAssertion -> 0x02
            is Ctap2Request.GetInfo -> 0x04
            is Ctap2Request.Selection -> 0x0B
        }

        fun sendEncryptedFrame(targetChannel: PxpDataChannel, plaintext: ByteArray) {
            synchronized(noiseSession) {
                targetChannel.sendFrame(noiseSession.encrypt(plaintext))
            }
        }

        fun onChannelConnected(sourceChannel: PxpDataChannel) {
            if (activeChannel === sourceChannel) {
                // Build a fresh KNpsk0 ClientHello per connection attempt so fallback channels never reuse mutated handshake state
                negotiatedCommand.set(null)
                val clientHello = noiseSession.startHandshakeAndBuildClientHello(psk)
                sourceChannel.sendFrame(clientHello)
            }
        }

        fun onChannelMessage(sourceChannel: PxpDataChannel, frame: ByteArray) {
            if (activeChannel !== sourceChannel) return
            try {
                val currentNegotiated = negotiatedCommand.get()
                if (!noiseSession.isHandshakeComplete) {
                    noiseSession.processServerHello(frame)
                } else if (currentNegotiated == null) {
                    val postHandshakeBytes = noiseSession.decrypt(frame)
                    // Enforce canonical CBOR and verify peer "ctap" feature support (defaulting absent Key 3 to ["ctap"]) per CTAP 2.3 §11.5.1.2 & §7.6.1
                    val postMap = CtapCodec.SimpleCbor.read(postHandshakeBytes) as? Map<*, *>
                        ?: throw IllegalArgumentException("Invalid post-handshake CBOR map")
                    val features = postMap[3L]?.let { raw ->
                        (raw as? List<*>)?.takeIf { list -> list.all { it is String } }
                            ?: throw IllegalArgumentException("Invalid post-handshake supported features (key 3)")
                    }
                    require(features == null || "ctap" in features) { "Peer does not support CTAP over hybrid transport" }
                    val getInfoBytes = postMap[1L] as? ByteArray
                        ?: throw IllegalArgumentException("Post-handshake message missing getInfo (key 1)")

                    // Negotiate rk, built-in UV, PRF, and peer transports from GetInfo capabilities per CTAP 2.3 §6.4
                    val negotiated = ClientCtapCodec.encodeRequest(ctapRequest, getInfoBytes)
                    negotiatedCommand.set(negotiated)

                    // Send framed CTAP command (0x01 = typeCTAP || commandByte || CBOR) before hiding QR and updating UI per PXP v1.0 §6.2
                    sendEncryptedFrame(sourceChannel, byteArrayOf(0x01) + negotiated.payload)
                    onPeerConnected?.invoke()
                    onStatusUpdate?.invoke(ClientTransportStatus.VerifyingOnPeer)
                } else {
                    val decrypted = noiseSession.decrypt(frame)

                    when (val msgType = decrypted[0].toInt() and 0xFF) {
                        0x01 -> {
                            // typeCTAP response from authenticator
                            val rawCtapResp = decrypted.copyOfRange(1, decrypted.size)
                            val parsedResp = ClientCtapCodec.decodeResponse(commandByte, rawCtapResp, currentNegotiated)

                            if (completed.compareAndSet(false, true) && clearActiveSession(sourceChannel)) {
                                // Send typeShutdown (0x00) to close the hybrid transaction cleanly per PXP §6.2
                                runCatching { sendEncryptedFrame(sourceChannel, byteArrayOf(0x00)) }
                                sourceChannel.close()
                                onSuccess(parsedResp)
                            }
                        }
                        0x02 -> {
                            // Validate canonical CBOR map framing on optional update messages while ignoring linking data in stateless mode per PXP §6.2
                            val updateCbor = decrypted.copyOfRange(1, decrypted.size)
                            require(CtapCodec.SimpleCbor.read(updateCbor) is Map<*, *>) { "Update frame must contain a canonical CBOR map" }
                            Log.d("ClientTransport", "Ignored optional typeUpdate (0x02) frame")
                        }
                        else -> {
                            throw IllegalArgumentException("Unexpected hybrid frame type: 0x${"%02X".format(msgType)}")
                        }
                    }
                }
            } catch (e: CtapCodecException) {
                Log.w("ClientTransport", "Rejected CTAP negotiation or response (0x${"%02X".format(e.statusCode)}): ${e.message}")
                if (completed.compareAndSet(false, true) && clearActiveSession(sourceChannel)) {
                    // Close cleanly with typeShutdown (0x00) and surface standard WebAuthn DOM error when peer capabilities cannot satisfy required rk/uv or algorithms
                    if (e.statusCode == CtapStatus.ERR_UNSUPPORTED_OPTION || e.statusCode == CtapStatus.ERR_UNSUPPORTED_ALGORITHM) {
                        runCatching { sendEncryptedFrame(sourceChannel, byteArrayOf(0x00)) }
                        sourceChannel.close()
                        onSuccess(Ctap2Response.ErrorResponse(e.statusCode))
                    } else {
                        sourceChannel.cancel()
                        onError("Protocol error: ${e.message}")
                    }
                }
            } catch (e: Exception) {
                Log.e("ClientTransport", "Client transport error", e)
                if (completed.compareAndSet(false, true) && clearActiveSession(sourceChannel)) {
                    sourceChannel.cancel()
                    onError("Protocol error: ${e.message}")
                }
            }
        }

        fun onChannelDisconnected(sourceChannel: PxpDataChannel) {
            if (!completed.get() && clearActiveSession(sourceChannel)) {
                onError("Connection closed before authentication completed.")
            }
        }

        fun startWebsocketTransport(expectedPriorChannel: PxpDataChannel?) {
            val domain = DomainDerivation.resolveDomainOrNull(advert.encodedTunnelServerDomain)
            if (domain == null) {
                if (clearActiveSession(expectedPriorChannel)) {
                    expectedPriorChannel?.cancel()
                    onError("Authenticator requested unsupported tunnel domain ID: ${advert.encodedTunnelServerDomain}")
                }
                return
            }
            lateinit var ws: ClientTunnelWebsocket
            ws = ClientTunnelWebsocket(
                domain = domain,
                routingId = advert.routingId,
                tunnelId = tunnelId,
                onConnected = { onChannelConnected(ws) },
                onMessageReceived = { frame -> onChannelMessage(ws, frame) },
                onStatusUpdate = null,
                onDisconnected = { onChannelDisconnected(ws) }
            )
            // Bind the WebSocket channel only if the session was not cancelled while L2CAP was attempting to connect
            val shouldConnect = synchronized(this@ClientTransportManager) {
                if (expectedPriorChannel == null || activeChannel === expectedPriorChannel) {
                    expectedPriorChannel?.cancel()
                    activeChannel = ws
                    activeNoiseSession = noiseSession
                    true
                } else {
                    false
                }
            }
            if (shouldConnect) {
                ws.connect()
            }
        }

        // Prefer direct BLE L2CAP CoC when the authenticator advertises a server PSM in the suffix per PXP §6.1.2,
        // falling back to WebSockets only if the authenticator also provided a non-zero tunnel routing ID.
        val psm = advert.serverPsm
        val device = advert.bluetoothDevice
        if (psm != null && device != null) {
            // Allow WebSocket fallback only when the advert encodes both a resolvable tunnel domain and a non-zero routing ID
            val hasValidTunnelRoute = DomainDerivation.resolveDomainOrNull(advert.encodedTunnelServerDomain) != null &&
                advert.routingId.any { it != 0.toByte() }
            Log.d("ClientTransport", "Authenticator advertised L2CAP PSM $psm; connecting over BLE CoC")
            lateinit var l2cap: ClientL2capChannel
            l2cap = ClientL2capChannel(
                device = device,
                psm = psm,
                onConnected = { onChannelConnected(l2cap) },
                onMessageReceived = { frame -> onChannelMessage(l2cap, frame) },
                onConnectFailed = { err ->
                    if (hasValidTunnelRoute) {
                        Log.w("ClientTransport", "L2CAP connection failed; falling back to WebSocket tunnel")
                        startWebsocketTransport(expectedPriorChannel = l2cap)
                    } else if (clearActiveSession(l2cap)) {
                        onError("BLE L2CAP connection failed: ${err.message ?: "I/O error"}")
                    }
                },
                onDisconnected = {
                    if (!noiseSession.isHandshakeComplete && hasValidTunnelRoute) {
                        Log.w("ClientTransport", "L2CAP disconnected pre-handshake; falling back to WebSocket tunnel")
                        startWebsocketTransport(expectedPriorChannel = l2cap)
                    } else {
                        onChannelDisconnected(l2cap)
                    }
                },
                connectTimeoutMs = if (hasValidTunnelRoute) L2CAP_CONNECT_TIMEOUT_MS else 0L
            )
            synchronized(this) {
                activeChannel = l2cap
                activeNoiseSession = noiseSession
            }
            l2cap.connect()
        } else {
            startWebsocketTransport(expectedPriorChannel = null)
        }
    }

    @Synchronized
    fun stopSession() {
        sessionTimeoutJob?.cancel()
        sessionTimeoutJob = null
        transportScope.coroutineContext.cancelChildren()
        bleScanner.stopScanning()
        val channel = activeChannel
        val noise = activeNoiseSession
        activeChannel = null
        activeNoiseSession = null
        // Send encrypted typeShutdown (0x00) and drain cleanly on post-handshake user cancellation per PXP v1.0 §6.2
        val sentShutdown = if (channel != null && noise != null) {
            synchronized(noise) {
                noise.isHandshakeComplete &&
                    runCatching { channel.sendFrame(noise.encrypt(byteArrayOf(0x00))) }.isSuccess
            }
        } else {
            false
        }
        if (sentShutdown) channel?.close() else channel?.cancel()
    }
}