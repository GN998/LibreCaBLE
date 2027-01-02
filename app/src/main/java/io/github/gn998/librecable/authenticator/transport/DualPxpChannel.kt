package io.github.gn998.librecable.authenticator.transport

import android.bluetooth.BluetoothAdapter
import android.util.Log
import io.github.gn998.librecable.authenticator.transport.ble.AuthenticatorL2capChannel
import io.github.gn998.librecable.authenticator.transport.websocket.TunnelWebsocket
import io.github.gn998.librecable.core.transport.PxpDataChannel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Composite PXP data transfer channel per PXP v1.0 §6.1 / CTAP 2.3 §11.5.1.1.
 * Prepares intersected BLE L2CAP CoC and WebSocket candidate channels concurrently for a single unified BLE advertisement,
 * locks onto the first candidate that authenticates a valid Noise KNpsk0 ClientHello, and discards the remaining channel.
 */
class DualPxpChannel(
    private val domainId: Int,
    private val ephemeralTunnelIdProvider: () -> ByteArray,
    private val adapterProvider: () -> BluetoothAdapter?,
    private val onAuthenticateClientHello: (ByteArray) -> ByteArray,
    private val onHandshakeCompleted: (ByteArray) -> Unit,
    private val onMessageReceived: (ByteArray) -> Unit,
    private val onStatusUpdate: (TransportStatus) -> Unit,
    private val onDisconnected: (Boolean) -> Unit,
    private val isNetworkAvailable: () -> Boolean = { true }
) : PxpDataChannel {

    companion object {
        // Bound pre-advertising WebSocket setup to 3.9s when BLE L2CAP is ready so unreachable tunnels do not miss the client's low-latency BLE scan window
        private const val WS_PRE_ADVERT_TIMEOUT_MS = 3_900L
        // Cap WebSocket-only setup (including system DNS resolution and TLS upgrade) when L2CAP is unavailable
        private const val WS_ONLY_CONNECT_TIMEOUT_MS = 8_000L
    }

    data class PreparedAdvertParams(
        val routingId: ByteArray,
        val effectiveDomainId: Int,
        val serverPsm: Int?
    )

    enum class DowngradeResult {
        KEEP_EXISTING_WS,
        NEED_FRESH_WS,
        IGNORED
    }

    private val stateLock = Any()
    private val handshakeLock = Any()

    private var l2capCandidate: AuthenticatorL2capChannel? = null
    private var wsCandidate: TunnelWebsocket? = null
    private var wsConnectDeferred: CompletableDeferred<ByteArray?>? = null
    private var winner: PxpDataChannel? = null
    private var isPreparing = false
    private var isStopped = false
    private var notifiedDisconnect = false

    /**
     * Prepare intersected candidate transports and resolve unified BLE advertisement routing parameters.
     */
    suspend fun prepare(
        supportedTransports: Set<Int>,
        isExtendedAdvSupported: Boolean
    ): PreparedAdvertParams? {
        synchronized(stateLock) {
            if (isStopped) return null
            isPreparing = true
        }
        try {
            var assignedPsm: Int? = null
            if (1 in supportedTransports && isExtendedAdvSupported) {
                lateinit var l2cap: AuthenticatorL2capChannel
                l2cap = AuthenticatorL2capChannel(
                    adapterProvider = adapterProvider,
                    onMessageReceived = { frame -> onChildMessage(l2cap, frame) },
                    onDisconnected = { onChildDisconnected(l2cap) }
                )
                val registered = synchronized(stateLock) {
                    if (isStopped) {
                        false
                    } else {
                        l2capCandidate = l2cap
                        true
                    }
                }
                if (!registered) {
                    l2cap.cancel()
                    return null
                }
                assignedPsm = l2cap.startServer()
                if (assignedPsm == null) {
                    synchronized(stateLock) {
                        if (l2capCandidate === l2cap) l2capCandidate = null
                    }
                    l2cap.cancel()
                }
            }

            // Skip WebSocket allocation immediately when offline or behind a captive portal per PXP v1.0 §6.1 channel availability intersection
            if (0 !in supportedTransports || !isNetworkAvailable()) {
                if (0 in supportedTransports && assignedPsm == null && synchronized(stateLock) { !isStopped }) {
                    Log.w("DualPxpChannel", "WebSocket Error: Network unavailable")
                    onStatusUpdate(TransportStatus.Failed)
                }
                return finishL2capOnlyPreparation(assignedPsm)
            }

            val wsReady = CompletableDeferred<ByteArray?>()
            lateinit var ws: TunnelWebsocket
            ws = TunnelWebsocket(
                domainId = domainId,
                ephemeralTunnelId = ephemeralTunnelIdProvider(),
                onConnected = { routingId -> wsReady.complete(routingId) },
                onMessageReceived = { frame -> onChildMessage(ws, frame) },
                onStatusUpdate = { event ->
                    // Filter candidate WebSocket errors via typed event guard instead of English prefix matching
                    when (event) {
                        TunnelWebsocket.Event.Error if shouldForwardWsError(ws) -> onStatusUpdate(TransportStatus.Failed)
                        else -> Unit
                    }
                },
                onDisconnected = {
                    wsReady.complete(null)
                    onChildDisconnected(ws)
                }
            )
            val registeredWs = synchronized(stateLock) {
                if (isStopped) {
                    false
                } else {
                    wsCandidate = ws
                    wsConnectDeferred = wsReady
                    true
                }
            }
            if (!registeredWs) {
                ws.cancel()
                cancel()
                return null
            }
            ws.connect()

            // Apply the 3.9s pre-advert deadline when L2CAP is ready, or bound full DNS+TLS setup to 8s when WebSocket is the sole candidate
            var routingId = if (assignedPsm != null) {
                withTimeoutOrNull(WS_PRE_ADVERT_TIMEOUT_MS) { wsReady.await() }
            } else {
                withTimeoutOrNull(WS_ONLY_CONNECT_TIMEOUT_MS) { wsReady.await() }
            }

            // Await the remaining WebSocket connect window if L2CAP closed unexpectedly during the short timeout
            if (routingId == null && assignedPsm != null && !wsReady.isCompleted) {
                val l2capAlive = synchronized(stateLock) { l2capCandidate != null }
                if (!l2capAlive) {
                    routingId = withTimeoutOrNull(WS_ONLY_CONNECT_TIMEOUT_MS - WS_PRE_ADVERT_TIMEOUT_MS) {
                        wsReady.await()
                    }
                }
            }
            if (routingId == null && !wsReady.isCompleted && shouldForwardWsError(ws)) {
                Log.w("DualPxpChannel", "WebSocket Error: Connection timed out")
                onStatusUpdate(TransportStatus.Failed)
            }

            return finalizeDualPreparation(assignedPsm, routingId, ws)
        } catch (e: CancellationException) {
            cancel()
            throw e
        } catch (t: Throwable) {
            Log.e("DualPxpChannel", "Unexpected error preparing transport channels", t)
            cancel()
            return null
        }
    }

    /**
     * Drop the L2CAP candidate when BLE Extended Advertising fails at the controller layer,
     * preserving any already-open WebSocket tunnel so Legacy 20-byte advertising can start without reconnecting.
     */
    fun downgradeToLegacyWebsocket(): DowngradeResult {
        var dropL2cap: AuthenticatorL2capChannel? = null
        val result = synchronized(stateLock) {
            if (isStopped || winner != null) {
                DowngradeResult.IGNORED
            } else {
                dropL2cap = l2capCandidate
                l2capCandidate = null
                if (wsCandidate != null) {
                    DowngradeResult.KEEP_EXISTING_WS
                } else {
                    isStopped = true
                    DowngradeResult.NEED_FRESH_WS
                }
            }
        }
        dropL2cap?.cancel()
        return result
    }

    private fun finishL2capOnlyPreparation(assignedPsm: Int?): PreparedAdvertParams? {
        val alive = synchronized(stateLock) {
            isPreparing = false
            if (!isStopped && assignedPsm != null && l2capCandidate != null) {
                true
            } else {
                isStopped = true
                false
            }
        }
        if (!alive) {
            cancel()
            return null
        }
        return PreparedAdvertParams(
            routingId = ByteArray(3),
            effectiveDomainId = 0,
            serverPsm = assignedPsm
        )
    }

    private fun finalizeDualPreparation(
        assignedPsm: Int?,
        routingId: ByteArray?,
        ws: TunnelWebsocket
    ): PreparedAdvertParams? {
        var dropWs: TunnelWebsocket? = null
        val params = synchronized(stateLock) {
            wsConnectDeferred = null
            isPreparing = false
            if (isStopped) {
                null
            } else if (routingId != null && wsCandidate === ws) {
                val livePsm = if (l2capCandidate != null) assignedPsm else null
                PreparedAdvertParams(
                    routingId = routingId,
                    effectiveDomainId = domainId,
                    serverPsm = livePsm
                )
            } else {
                if (wsCandidate === ws) {
                    wsCandidate = null
                    dropWs = ws
                }
                if (assignedPsm != null && l2capCandidate != null) {
                    PreparedAdvertParams(
                        routingId = ByteArray(3),
                        effectiveDomainId = 0,
                        serverPsm = assignedPsm
                    )
                } else {
                    isStopped = true
                    null
                }
            }
        }
        dropWs?.cancel()
        if (params == null) {
            cancel()
        }
        return params
    }

    private fun shouldForwardWsError(ws: TunnelWebsocket): Boolean = synchronized(stateLock) {
        !isStopped && (winner === ws || (winner == null && wsCandidate === ws && l2capCandidate == null))
    }

    private fun onChildMessage(source: PxpDataChannel, frame: ByteArray) {
        val isLockedWinner = synchronized(stateLock) {
            if (isStopped) return
            when {
                winner === source -> true
                winner != null -> return
                source === l2capCandidate || source === wsCandidate -> false
                else -> return
            }
        }

        if (isLockedWinner) {
            onMessageReceived(frame)
            return
        }

        // Serialize candidate ClientHello verification so only an authenticated peer can promote a channel and discard the alternative
        synchronized(handshakeLock) {
            val stillCandidate = synchronized(stateLock) {
                !isStopped && winner == null && (source === l2capCandidate || source === wsCandidate)
            }
            if (!stillCandidate) return

            val serverHello = try {
                onAuthenticateClientHello(frame)
            } catch (e: Exception) {
                Log.w("DualPxpChannel", "Rejected invalid ClientHello on candidate channel: ${e.message}")
                var terminateWithFailure = false
                synchronized(stateLock) {
                    if (l2capCandidate === source) l2capCandidate = null
                    if (wsCandidate === source) wsCandidate = null
                    if (!isStopped && !isPreparing &&
                        winner == null && l2capCandidate == null && wsCandidate == null &&
                        !notifiedDisconnect
                    ) {
                        notifiedDisconnect = true
                        terminateWithFailure = true
                    }
                }
                source.cancel()
                if (terminateWithFailure) {
                    onDisconnected(true)
                }
                return
            }

            var loser: PxpDataChannel? = null
            val promoted = synchronized(stateLock) {
                if (isStopped) {
                    false
                } else {
                    winner = source
                    loser = if (source === l2capCandidate) wsCandidate else l2capCandidate
                    l2capCandidate = null
                    wsCandidate = null
                    true
                }
            }
            if (!promoted) {
                source.cancel()
                return
            }

            // Discard the unused candidate channel immediately upon establishing a connection per PXP v1.0 §6.1
            loser?.cancel()
            onHandshakeCompleted(serverHello)
        }
    }

    private fun onChildDisconnected(source: PxpDataChannel) {
        var shouldNotify = false
        synchronized(stateLock) {
            wsConnectDeferred?.let { deferred ->
                if (source === wsCandidate && !deferred.isCompleted) {
                    deferred.complete(null)
                }
            }
            val removedActive = when {
                winner === source -> {
                    winner = null
                    true
                }
                l2capCandidate === source -> {
                    l2capCandidate = null
                    true
                }
                wsCandidate === source -> {
                    wsCandidate = null
                    true
                }
                else -> false
            }
            if (removedActive && !isStopped && !isPreparing &&
                winner == null && l2capCandidate == null && wsCandidate == null &&
                !notifiedDisconnect
            ) {
                notifiedDisconnect = true
                shouldNotify = true
            }
        }
        if (shouldNotify) {
            onDisconnected(false)
        }
    }

    override fun sendFrame(data: ByteArray) {
        val target = synchronized(stateLock) { winner }
        target?.sendFrame(data)
    }

    override fun close() {
        val (win, l2cap, ws) = detachAllChannels()
        win?.close()
        l2cap?.cancel()
        ws?.cancel()
    }

    override fun cancel() {
        val (win, l2cap, ws) = detachAllChannels()
        win?.cancel()
        l2cap?.cancel()
        ws?.cancel()
    }

    private fun detachAllChannels(): Triple<PxpDataChannel?, AuthenticatorL2capChannel?, TunnelWebsocket?> {
        return synchronized(stateLock) {
            isStopped = true
            wsConnectDeferred?.complete(null)
            wsConnectDeferred = null
            val snapshot = Triple(winner, l2capCandidate, wsCandidate)
            winner = null
            l2capCandidate = null
            wsCandidate = null
            snapshot
        }
    }
}