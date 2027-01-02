package io.github.gn998.librecable.authenticator.transport

import android.bluetooth.BluetoothAdapter
import android.util.Log
import io.github.gn998.librecable.authenticator.transport.ble.HybridBleAdvertiser
import io.github.gn998.librecable.authenticator.transport.noise.NoiseSession
import io.github.gn998.librecable.core.ctap.AuthenticatorInfo
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import io.github.gn998.librecable.core.transport.PxpDataChannel
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Locale-agnostic authenticator transport states emitted to UI boundaries without leaking Android Context into I/O layers.
 */
sealed interface TransportStatus {
    data object Connected : TransportStatus
    data object Verifying : TransportStatus
    data object Completed : TransportStatus
    data class Cancelled(val statusCode: Byte) : TransportStatus
    data object Failed : TransportStatus
}

class TransportManager(
    private val bleAdvertiser: HybridBleAdvertiser,
    private val adapterProvider: () -> BluetoothAdapter? = { null },
    private val isNetworkAvailable: () -> Boolean = { true }
) {
    companion object {
        // Pre-serialize immutable post-handshake CBOR payload once to eliminate encoding overhead during handshake
        private val CACHED_POST_HANDSHAKE_MSG: ByteArray by lazy {
            // Share canonical AuthenticatorInfo CBOR map to prevent capability drift between pre-flight and 0x04 GetInfo
            val getInfoBytes = CtapCodec.SimpleCbor.write(AuthenticatorInfo.toCborMap())
            // Advertise only "ctap" support in Key 3 so clients do not send unimplemented typeJSON (0x03) Digital Credentials frames per CTAP 2.3 §11.5.1.2 & §7.6.1 / PXP v1.0 §6.2 & §7.1
            val postHandshakeMap = mapOf(
                1L to getInfoBytes,
                3L to listOf("ctap")
            )
            CtapCodec.SimpleCbor.write(postHandshakeMap)
        }
    }

    @Volatile
    private var activeChannel: PxpDataChannel? = null
    private var activeSessionCloser: ((PxpDataChannel) -> Unit)? = null
    private val transportScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    @Volatile
    private var handshakeTimeoutJob: Job? = null
    @Volatile
    private var activeCtapJob: Job? = null

    @Volatile
    var onStatusUpdate: ((TransportStatus) -> Unit)? = null
    // Notify controller when a transaction finishes or the tunnel closes to decouple control flow from log strings
    @Volatile
    var onSessionTerminated: (() -> Unit)? = null

    /**
     * Atomically clear active session references if owned by [channel] so concurrent
     * callbacks and stopSession() never double-close or leak watchdog jobs.
     */
    private fun clearActiveSession(channel: PxpDataChannel): Boolean = synchronized(this) {
        if (activeChannel === channel) {
            handshakeTimeoutJob?.cancel()
            handshakeTimeoutJob = null
            // Cancel in-flight CTAP job immediately so Android CredentialManager dismisses its active prompt
            activeCtapJob?.cancel()
            activeCtapJob = null
            activeChannel = null
            activeSessionCloser = null
            true
        } else {
            false
        }
    }

    // Synchronize session startup with stopSession() so rapid consecutive scans cancel prior setup coroutines before launching new ones
    @Synchronized
    fun startSession(
        peerPublicKey: ByteArray,
        psk: ByteArray,
        domainId: Int,
        supportedTransports: Set<Int> = setOf(0),
        onRequestReceived: suspend (ByteArray) -> ByteArray
    ) {
        // Terminate any lingering transport channel, BLE advertisement, or coroutine job
        // from a prior scan before starting a new hybrid transport session.
        stopSession()

        // Offload session setup from the UI thread while validating and setting the peer public key
        // prior to opening the channel to prevent race conditions with onConnected and avoid socket leaks.
        transportScope.launch {
            // Instantiate a dedicated NoiseSession and busy guard per transport session to prevent cross-session state races
            val sessionNoise = try {
                val uncompressedPeerKey = CryptoHelper.decompressECKey(peerPublicKey)
                NoiseSession(uncompressedPeerKey)
            } catch (e: Exception) {
                Log.e("TransportManager", "Invalid peer public key", e)
                onStatusUpdate?.invoke(TransportStatus.Failed)
                onSessionTerminated?.invoke()
                return@launch
            }
            val isProcessingCtap = AtomicBoolean(false)
            val hasPendingCtapRequest = AtomicBoolean(false)
            var isHandshakeReady = false

            // Pre-derive the 64-byte EID key before connecting so BLE advertising can start immediately
            val eidKey = CryptoHelper.hkdf(
                ikm = psk,
                salt = ByteArray(0),
                info = byteArrayOf(1, 0, 0, 0),
                length = 64
            )

            // Synchronize frame encryption and channel enqueueing under sessionNoise monitor to prevent
            // out-of-order AES-GCM write nonces when reader-thread 0x06 busy replies race with IO-thread CTAP responses.
            fun sendEncryptedFrame(channel: PxpDataChannel, plaintext: ByteArray) {
                synchronized(sessionNoise) {
                    channel.sendFrame(sessionNoise.encrypt(plaintext))
                }
            }

            // Reply with ERR_OPERATION_DENIED (0x27) for any unresponded CTAP command and drain cleanly on user dismissal
            val sessionCloser: (PxpDataChannel) -> Unit = { ch ->
                if (isHandshakeReady) {
                    if (hasPendingCtapRequest.compareAndSet(true, false)) {
                        Log.d("TransportManager", "Session stopped with pending CTAP request; sending ERR_OPERATION_DENIED (0x27)")
                        runCatching {
                            sendEncryptedFrame(ch, byteArrayOf(0x01, CtapStatus.ERR_OPERATION_DENIED))
                        }
                    }
                    ch.close()
                } else {
                    ch.cancel()
                }
            }

            // Enforce a 60-second handshake deadline under monitor lock while verifying session ownership after BLE dispatch
            fun armHandshakeWatchdogOrAbort(channel: PxpDataChannel): Boolean = synchronized(this@TransportManager) {
                if (activeChannel !== channel) {
                    false
                } else {
                    if (!sessionNoise.isHandshakeComplete && handshakeTimeoutJob == null) {
                        handshakeTimeoutJob = transportScope.launch {
                            delay(60_000)
                            if (!sessionNoise.isHandshakeComplete && clearActiveSession(channel)) {
                                Log.w("TransportManager", "Handshake timed out waiting for ClientHello; closing session.")
                                onStatusUpdate?.invoke(TransportStatus.Failed)
                                bleAdvertiser.stopAdvertising()
                                channel.cancel()
                                onSessionTerminated?.invoke()
                            }
                        }
                    }
                    true
                }
            }

            fun completeNoiseHandshake(sourceChannel: PxpDataChannel, serverHello: ByteArray) {
                if (activeChannel !== sourceChannel) return
                bleAdvertiser.stopAdvertising()

                // Enqueue ServerHello and Post-Handshake frames atomically before enabling graceful session close
                val completed = synchronized(this@TransportManager) {
                    if (activeChannel !== sourceChannel) {
                        false
                    } else {
                        handshakeTimeoutJob?.cancel()
                        handshakeTimeoutJob = null
                        sourceChannel.sendFrame(serverHello)
                        sendEncryptedFrame(sourceChannel, CACHED_POST_HANDSHAKE_MSG)
                        isHandshakeReady = true
                        true
                    }
                }
                if (!completed) return

                Log.d("TransportManager", "Noise KNpsk0 Handshake Success! Sent Post-Handshake Message.")
                onStatusUpdate?.invoke(TransportStatus.Connected)
            }

            fun handleInboundFrame(sourceChannel: PxpDataChannel, encryptedFrame: ByteArray) {
                if (activeChannel !== sourceChannel) return
                try {
                    val decrypted = sessionNoise.decrypt(encryptedFrame)
                    val frameType = decrypted[0].toInt() and 0xFF
                    when (frameType) {
                        0x01 -> {
                            // Reject overlapping CTAP commands with ERR_CHANNEL_BUSY (0x06) per CTAP 2.3 §6 to prevent concurrent UI prompts
                            if (!isProcessingCtap.compareAndSet(false, true)) {
                                Log.w("TransportManager", "Channel busy; rejecting concurrent CTAP request with 0x06")
                                sendEncryptedFrame(sourceChannel, byteArrayOf(0x01, CtapStatus.ERR_CHANNEL_BUSY))
                                return
                            }
                            val accepted = synchronized(this@TransportManager) {
                                (activeChannel === sourceChannel).also { if (it) hasPendingCtapRequest.set(true) }
                            }
                            if (!accepted) {
                                isProcessingCtap.set(false)
                                return
                            }

                            val ctapReq = decrypted.copyOfRange(1, decrypted.size)
                            // Avoid coercing empty CTAP payloads into a fake 0x00 command byte so logs reflect actual wire data
                            val commandByte = ctapReq.firstOrNull()
                            val cmdLabel = commandByte?.let { "0x%02X".format(it) } ?: "EMPTY"
                            Log.d("TransportManager", "Received CTAP Request ($cmdLabel)!")
                            onStatusUpdate?.invoke(TransportStatus.Verifying)

                            // Dispatch CTAP request asynchronously so transport reader thread remains responsive
                            val ctapJob = transportScope.launch {
                                try {
                                    val response = onRequestReceived(ctapReq)
                                    // Ensure coroutine was not cancelled and claim the reply slot atomically against user dismissal
                                    ensureActive()
                                    val framedResponse = byteArrayOf(0x01) + response
                                    val sent = synchronized(this@TransportManager) {
                                        if (activeChannel === sourceChannel && hasPendingCtapRequest.compareAndSet(true, false)) {
                                            sendEncryptedFrame(sourceChannel, framedResponse)
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    if (!sent) return@launch

                                    // Close the channel cleanly after a MakeCredential (0x01) or GetAssertion (0x02) ceremony
                                    // unless it was a silent pre-flight probe (up=false), where the client expects the channel
                                    // to remain open for a subsequent interactive request per CTAP 2.3 §6.2.2.
                                    if (commandByte == 0x01.toByte() || commandByte == 0x02.toByte()) {
                                        val statusByte = response[0]
                                        val isSilentPreFlight = commandByte == 0x02.toByte() &&
                                            statusByte == CtapStatus.ERR_NO_CREDENTIALS &&
                                            runCatching {
                                                val req = CtapCodec.decodeRequest(ctapReq)
                                                req is io.github.gn998.librecable.core.ctap.model.Ctap2Request.GetAssertion && !req.userPresence
                                            }.getOrDefault(false)

                                        if (!isSilentPreFlight) {
                                            // Skip terminal status emission on silent pre-flight probes (up=false) per CTAP 2.3 §6.2.2
                                            onStatusUpdate?.invoke(
                                                if (statusByte == CtapStatus.SUCCESS) TransportStatus.Completed
                                                else TransportStatus.Cancelled(statusByte)
                                            )
                                            // Defer teardown on SUCCESS until peer typeShutdown (0x00) or EOF confirms delivery of large PQC responses
                                            // per PXP v1.0 §6.2 (3s fallback watchdog); keep 360ms fallback for 1-byte errors when browsers hold UI open.
                                            delay(if (statusByte == CtapStatus.SUCCESS) 3_000L else 360L)
                                            if (clearActiveSession(sourceChannel)) {
                                                sourceChannel.close()
                                                onSessionTerminated?.invoke()
                                            }
                                        }
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    hasPendingCtapRequest.set(false)
                                    Log.e("TransportManager", "Error processing CTAP request", e)
                                    onStatusUpdate?.invoke(TransportStatus.Failed)
                                    // Cancel the underlying channel on fatal CTAP dispatch errors to prevent orphaned keep-alive pings
                                    if (clearActiveSession(sourceChannel)) {
                                        sourceChannel.cancel()
                                        onSessionTerminated?.invoke()
                                    }
                                } finally {
                                    isProcessingCtap.set(false)
                                }
                            }
                            synchronized(this@TransportManager) {
                                if (activeChannel === sourceChannel) activeCtapJob = ctapJob else ctapJob.cancel()
                            }
                        }
                        0x00 -> {
                            // Enforce 1-byte shutdown message format before closing cleanly per CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2
                            require(decrypted.size == 1) { "Shutdown frame must be 1 byte, got ${decrypted.size}" }
                            Log.d("TransportManager", "Received Shutdown message (0x00), closing channel.")
                            bleAdvertiser.stopAdvertising()
                            val wasProcessing = isProcessingCtap.get()
                            if (clearActiveSession(sourceChannel)) {
                                // Preserve any terminal status (e.g., Cancelled) already set by a finishing ceremony
                                if (!wasProcessing) {
                                    onStatusUpdate?.invoke(TransportStatus.Completed)
                                }
                                sourceChannel.close()
                                onSessionTerminated?.invoke()
                            }
                        }
                        0x02 -> {
                            // Validate canonical CBOR map framing on optional update messages while ignoring linking data in stateless mode per PXP v1.0 §6.2
                            val updateCbor = decrypted.copyOfRange(1, decrypted.size)
                            require(CtapCodec.SimpleCbor.read(updateCbor) is Map<*, *>) { "Update frame must contain a canonical CBOR map" }
                            Log.d("TransportManager", "Ignored optional typeUpdate (0x02) frame")
                        }
                        else -> {
                            // Abort session on unadvertised typeJSON (0x03) or unknown PXP frame types per CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2
                            throw IllegalArgumentException("Unsupported hybrid frame type: 0x${"%02X".format(frameType)}")
                        }
                    }
                } catch (e: Exception) {
                    val msg = "Error: ${e.message}"
                    Log.e("TransportManager", msg, e)
                    bleAdvertiser.stopAdvertising()
                    // Cancel the channel when frame decryption fails so the session does not remain open indefinitely
                    if (clearActiveSession(sourceChannel)) {
                        sourceChannel.cancel()
                        onStatusUpdate?.invoke(TransportStatus.Failed)
                        onSessionTerminated?.invoke()
                    }
                }
            }

            suspend fun launchSessionWithTransports(
                transports: Set<Int>,
                priorChannel: PxpDataChannel? = null
            ) {
                lateinit var dualChannel: DualPxpChannel
                dualChannel = DualPxpChannel(
                    domainId = domainId,
                    ephemeralTunnelIdProvider = {
                        CryptoHelper.hkdf(
                            ikm = psk,
                            salt = ByteArray(0),
                            info = byteArrayOf(2, 0, 0, 0),
                            length = 16
                        )
                    },
                    adapterProvider = adapterProvider,
                    onAuthenticateClientHello = { clientHello ->
                        check(activeChannel === dualChannel) { "Session inactive" }
                        Log.d("TransportManager", "Received ClientHello, processing Noise KNpsk0 handshake...")
                        sessionNoise.processClientHelloAndGenerateServerHello(clientHello)
                    },
                    onHandshakeCompleted = { serverHello ->
                        completeNoiseHandshake(dualChannel, serverHello)
                    },
                    onMessageReceived = { frame ->
                        handleInboundFrame(dualChannel, frame)
                    },
                    onStatusUpdate = { wsError ->
                        if (activeChannel === dualChannel) {
                            onStatusUpdate?.invoke(wsError)
                        }
                    },
                    onDisconnected = { handshakeFailed ->
                        if (clearActiveSession(dualChannel)) {
                            bleAdvertiser.stopAdvertising()
                            if (handshakeFailed) {
                                onStatusUpdate?.invoke(TransportStatus.Failed)
                            }
                            onSessionTerminated?.invoke()
                        }
                    },
                    isNetworkAvailable = isNetworkAvailable
                )

                // Register activeChannel before suspending on prepare() so stopSession() cancels in-flight sockets without leaks
                val bound = synchronized(this@TransportManager) {
                    ensureActive()
                    if (priorChannel == null || activeChannel === priorChannel) {
                        handshakeTimeoutJob?.cancel()
                        handshakeTimeoutJob = null
                        priorChannel?.cancel()
                        activeChannel = dualChannel
                        activeSessionCloser = sessionCloser
                        true
                    } else {
                        false
                    }
                }
                if (!bound) return

                bleAdvertiser.stopAdvertising()

                val prepared = dualChannel.prepare(
                    supportedTransports = transports,
                    isExtendedAdvSupported = bleAdvertiser.isExtendedAdvertisingSupported()
                )
                if (prepared == null) {
                    if (clearActiveSession(dualChannel)) {
                        dualChannel.cancel()
                        if (0 !in transports) {
                            Log.w("TransportManager", "BLE L2CAP unavailable and WebSocket not supported by QR")
                            onStatusUpdate?.invoke(TransportStatus.Failed)
                        }
                        onSessionTerminated?.invoke()
                    }
                    return
                }
                if (activeChannel !== dualChannel) {
                    dualChannel.cancel()
                    return
                }

                // 1. Generate the single 16-byte advertPlaintext seed (containing nonce, routingId, domainId)
                val advertPlaintext = CryptoHelper.generateSeed(prepared.routingId, prepared.effectiveDomainId)

                // 2. Encrypt the EXACT advertPlaintext seed to 20-byte BLE EID using pre-derived eidKey
                val finalEid = CryptoHelper.generateEid(eidKey, advertPlaintext)

                // 3. Derive 32-byte Noise PSK and initialize KNpsk0 state machine before starting radio advertising
                val noisePsk = CryptoHelper.hkdf(
                    ikm = psk,
                    salt = advertPlaintext,
                    info = byteArrayOf(3, 0, 0, 0),
                    length = 32
                )
                sessionNoise.initializeHandshake(noisePsk)

                fun failAdvertising() {
                    if (clearActiveSession(dualChannel)) {
                        dualChannel.cancel()
                        onStatusUpdate?.invoke(TransportStatus.Failed)
                        onSessionTerminated?.invoke()
                    }
                }

                fun startLegacyEidAdvertising(): Boolean {
                    if (activeChannel !== dualChannel) return false
                    val started = bleAdvertiser.startAdvertising(finalEid, serverPsm = null) { _ ->
                        failAdvertising()
                    }
                    if (!started) return false
                    if (!armHandshakeWatchdogOrAbort(dualChannel)) {
                        bleAdvertiser.stopAdvertising()
                        return false
                    }
                    return true
                }

                fun onExtendedAdvertFailed(errorCode: Int) {
                    when (dualChannel.downgradeToLegacyWebsocket()) {
                        DualPxpChannel.DowngradeResult.KEEP_EXISTING_WS -> {
                            Log.w("TransportManager", "Extended BLE advert failed ($errorCode); reusing connected WebSocket with legacy advert")
                            if (!startLegacyEidAdvertising() && activeChannel === dualChannel) {
                                failAdvertising()
                            }
                        }
                        DualPxpChannel.DowngradeResult.NEED_FRESH_WS -> {
                            Log.w("TransportManager", "Extended BLE advert failed ($errorCode); falling back to WebSocket")
                            if (0 in transports) {
                                transportScope.launch {
                                    launchSessionWithTransports(
                                        transports = transports - 1,
                                        priorChannel = dualChannel
                                    )
                                }
                            } else {
                                failAdvertising()
                            }
                        }
                        DualPxpChannel.DowngradeResult.IGNORED -> Unit
                    }
                }

                if (prepared.serverPsm != null) {
                    if (activeChannel !== dualChannel) return
                    val dispatched = bleAdvertiser.startAdvertising(finalEid, prepared.serverPsm) { errorCode ->
                        onExtendedAdvertFailed(errorCode)
                    }
                    if (dispatched) {
                        if (!armHandshakeWatchdogOrAbort(dualChannel)) {
                            bleAdvertiser.stopAdvertising()
                            return
                        }
                    } else {
                        onExtendedAdvertFailed(-1)
                    }
                } else {
                    if (!startLegacyEidAdvertising() && activeChannel === dualChannel) {
                        failAdvertising()
                    }
                }
            }

            launchSessionWithTransports(supportedTransports)
        }
    }

    @Synchronized
    fun stopSession() {
        handshakeTimeoutJob?.cancel()
        handshakeTimeoutJob = null
        val channel = activeChannel
        val closer = activeSessionCloser
        activeChannel = null
        activeSessionCloser = null
        // Drain pending or newly queued 0x27 cancellation frames before cancelling coroutines
        if (channel != null) {
            if (closer != null) closer(channel) else channel.cancel()
        }
        activeCtapJob?.cancel()
        activeCtapJob = null
        transportScope.coroutineContext.cancelChildren()
        bleAdvertiser.stopAdvertising()
    }
}