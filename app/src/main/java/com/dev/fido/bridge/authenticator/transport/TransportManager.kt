package com.dev.fido.bridge.authenticator.transport

import android.bluetooth.BluetoothAdapter
import android.util.Log
import com.dev.fido.bridge.authenticator.transport.ble.HybridBleAdvertiser
import com.dev.fido.bridge.authenticator.transport.noise.NoiseSession
import com.dev.fido.bridge.core.ctap.AuthenticatorInfo
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.model.CtapStatus
import com.dev.fido.bridge.core.transport.PxpDataChannel
import com.dev.fido.bridge.core.transport.noise.CryptoHelper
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

class TransportManager(
    private val bleAdvertiser: HybridBleAdvertiser,
    private val adapterProvider: () -> BluetoothAdapter? = { null }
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
    private val transportScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    @Volatile
    private var handshakeTimeoutJob: Job? = null

    @Volatile
    var onStatusUpdate: ((String) -> Unit)? = null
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
            activeChannel = null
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
                onStatusUpdate?.invoke("Error: ${e.message}")
                onSessionTerminated?.invoke()
                return@launch
            }
            val isProcessingCtap = AtomicBoolean(false)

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
                                onStatusUpdate?.invoke("Connection timed out")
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
                // Cancel the handshake watchdog and stop BLE proximity advertising after ClientHello is authenticated
                synchronized(this@TransportManager) {
                    handshakeTimeoutJob?.cancel()
                    handshakeTimeoutJob = null
                }
                bleAdvertiser.stopAdvertising()

                // Enqueue ServerHello and Post-Handshake frames back-to-back before UI dispatch to minimize round-trip latency
                sourceChannel.sendFrame(serverHello)
                sendEncryptedFrame(sourceChannel, CACHED_POST_HANDSHAKE_MSG)

                Log.d("TransportManager", "Noise KNpsk0 Handshake Success! Sent Post-Handshake Message.")
                onStatusUpdate?.invoke("Connected")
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

                            val ctapReq = decrypted.copyOfRange(1, decrypted.size)
                            // Avoid coercing empty CTAP payloads into a fake 0x00 command byte so logs reflect actual wire data
                            val commandByte = ctapReq.firstOrNull()
                            val cmdLabel = commandByte?.let { "0x%02X".format(it) } ?: "EMPTY"
                            Log.d("TransportManager", "Received CTAP Request ($cmdLabel)!")
                            onStatusUpdate?.invoke("Verifying...")

                            // Dispatch CTAP request asynchronously so transport reader thread remains responsive
                            transportScope.launch {
                                try {
                                    val response = onRequestReceived(ctapReq)
                                    // Ensure coroutine was not cancelled and session was not replaced while awaiting UI prompt
                                    ensureActive()
                                    if (activeChannel !== sourceChannel) return@launch

                                    val framedResponse = byteArrayOf(0x01) + response
                                    sendEncryptedFrame(sourceChannel, framedResponse)

                                    // Close the channel cleanly after a MakeCredential (0x01) or GetAssertion (0x02) ceremony
                                    // unless it was a silent pre-flight probe (up=false), where the client expects the channel
                                    // to remain open for a subsequent interactive request per CTAP 2.3 §6.2.2.
                                    if (commandByte == 0x01.toByte() || commandByte == 0x02.toByte()) {
                                        val statusByte = response[0]
                                        val isSilentPreFlight = commandByte == 0x02.toByte() &&
                                            statusByte == CtapStatus.ERR_NO_CREDENTIALS &&
                                            runCatching {
                                                val req = CtapCodec.decodeRequest(ctapReq)
                                                req is com.dev.fido.bridge.core.ctap.model.Ctap2Request.GetAssertion && !req.userPresence
                                            }.getOrDefault(false)

                                        if (!isSilentPreFlight) {
                                            val msg = if (statusByte == CtapStatus.SUCCESS) {
                                                "Completed"
                                            } else {
                                                "Cancelled (0x${"%02X".format(statusByte)})"
                                            }
                                            onStatusUpdate?.invoke(msg)
                                            // Keep ForegroundService priority and activeChannel alive briefly so the async
                                            // writer thread flushes the final frame or receives peer typeShutdown (0x00)
                                            // before OEM power managers freeze the backgrounded process.
                                            delay(360)
                                            if (clearActiveSession(sourceChannel)) {
                                                sourceChannel.close()
                                                onSessionTerminated?.invoke()
                                            }
                                        } else if (statusByte != CtapStatus.SUCCESS) {
                                            onStatusUpdate?.invoke("Cancelled (0x${"%02X".format(statusByte)})")
                                        }
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    Log.e("TransportManager", "Error processing CTAP request", e)
                                    onStatusUpdate?.invoke("Error: ${e.message}")
                                    // Cancel the underlying channel on fatal CTAP dispatch errors to prevent orphaned keep-alive pings
                                    if (clearActiveSession(sourceChannel)) {
                                        sourceChannel.cancel()
                                        onSessionTerminated?.invoke()
                                    }
                                } finally {
                                    isProcessingCtap.set(false)
                                }
                            }
                        }
                        0x00 -> {
                            // Enforce 1-byte shutdown message format before closing cleanly per CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2
                            require(decrypted.size == 1) { "Shutdown frame must be 1 byte, got ${decrypted.size}" }
                            Log.d("TransportManager", "Received Shutdown message (0x00), closing channel.")
                            bleAdvertiser.stopAdvertising()
                            if (clearActiveSession(sourceChannel)) {
                                // Preserve any terminal status (e.g., Cancelled) already set by a finishing ceremony
                                if (!isProcessingCtap.get()) {
                                    onStatusUpdate?.invoke("Completed")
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
                        onStatusUpdate?.invoke(msg)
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
                    onDisconnected = { errorMsg ->
                        if (clearActiveSession(dualChannel)) {
                            bleAdvertiser.stopAdvertising()
                            if (errorMsg != null) {
                                onStatusUpdate?.invoke("Error: $errorMsg")
                            }
                            onSessionTerminated?.invoke()
                        }
                    }
                )

                // Register activeChannel before suspending on prepare() so stopSession() cancels in-flight sockets without leaks
                val bound = synchronized(this@TransportManager) {
                    ensureActive()
                    if (priorChannel == null || activeChannel === priorChannel) {
                        handshakeTimeoutJob?.cancel()
                        handshakeTimeoutJob = null
                        priorChannel?.cancel()
                        activeChannel = dualChannel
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
                            onStatusUpdate?.invoke("BLE L2CAP unavailable and WebSocket not supported by QR")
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

                fun failAdvertising(message: String) {
                    if (clearActiveSession(dualChannel)) {
                        dualChannel.cancel()
                        onStatusUpdate?.invoke(message)
                        onSessionTerminated?.invoke()
                    }
                }

                fun startLegacyEidAdvertising(): Boolean {
                    if (activeChannel !== dualChannel) return false
                    val started = bleAdvertiser.startAdvertising(finalEid, serverPsm = null) { legacyErr ->
                        failAdvertising("BLE advertising failed ($legacyErr)")
                    }
                    if (!started) return false
                    if (!armHandshakeWatchdogOrAbort(dualChannel)) {
                        bleAdvertiser.stopAdvertising()
                        return false
                    }
                    onStatusUpdate?.invoke("Connecting...")
                    return true
                }

                fun onExtendedAdvertFailed(errorCode: Int) {
                    when (dualChannel.downgradeToLegacyWebsocket()) {
                        DualPxpChannel.DowngradeResult.KEEP_EXISTING_WS -> {
                            Log.w("TransportManager", "Extended BLE advert failed ($errorCode); reusing connected WebSocket with legacy advert")
                            if (!startLegacyEidAdvertising() && activeChannel === dualChannel) {
                                failAdvertising("Failed to start BLE advertising")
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
                                failAdvertising("BLE advertising failed ($errorCode)")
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
                        onStatusUpdate?.invoke("Connecting...")
                    } else {
                        onExtendedAdvertFailed(-1)
                    }
                } else {
                    if (!startLegacyEidAdvertising() && activeChannel === dualChannel) {
                        failAdvertising("Failed to start BLE advertising")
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
        transportScope.coroutineContext.cancelChildren()
        bleAdvertiser.stopAdvertising()
        activeChannel?.cancel()
        activeChannel = null
    }
}