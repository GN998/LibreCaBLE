package io.github.gn998.librecable.authenticator.transport.websocket

import android.util.Log
import io.github.gn998.librecable.core.security.DomainDerivation
import io.github.gn998.librecable.core.security.hexToByteArray
import io.github.gn998.librecable.core.security.toHex
import io.github.gn998.librecable.core.transport.PxpDataChannel
import io.github.gn998.librecable.core.transport.SharedHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

class TunnelWebsocket(
    private val domainId: Int,
    private val ephemeralTunnelId: ByteArray,
    private val onConnected: (ByteArray) -> Unit,
    private val onMessageReceived: (ByteArray) -> Unit,
    private val onStatusUpdate: ((Event) -> Unit)? = null,
    private val onDisconnected: (() -> Unit)? = null
) : PxpDataChannel {

    sealed interface Event {
        data object Connected : Event
        data class Closed(val code: Int) : Event
        data object Error : Event
    }

    private var webSocket: WebSocket? = null

    // Track intentional client close so peer TCP resets after receiving the final CTAP response do not trigger false error logs
    @Volatile
    private var isClientClosed = false

    fun connect() {
        val domain = DomainDerivation.deriveDomainForTunnelId(domainId)
        val tunnelIdHex = ephemeralTunnelId.toHex()

        val url = "wss://$domain/cable/new/$tunnelIdHex"

        val request = Request.Builder()
            .url(url)
            .header("Sec-WebSocket-Protocol", "fido.cable")
            .build()

        webSocket = SharedHttpClient.sharedClient.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                // Reject tunnel connections that omit or mismatch the mandatory "fido.cable" subprotocol per CTAP 2.3 §11.5.1.1.1 & PXP v1.0 §6.1.1
                val negotiatedSubprotocol = response.header("Sec-WebSocket-Protocol")
                if (!negotiatedSubprotocol.equals("fido.cable", ignoreCase = true)) {
                    Log.w("TunnelWebsocket", "Missing or unexpected WebSocket subprotocol: $negotiatedSubprotocol")
                    isClientClosed = true
                    webSocket.close(1002, "Invalid subprotocol")
                    onStatusUpdate?.invoke(Event.Error)
                    onDisconnected?.invoke()
                    return
                }

                // Omit derived tunnel hostname from UI and logs to prevent exposing custom relay infrastructure
                Log.d("TunnelWebsocket", "WebSocket Tunnel Connected!")
                onStatusUpdate?.invoke(Event.Connected)

                // Extract 3-byte Routing ID from HTTP response header "X-Cable-Routing-Id"
                val routingIdHeader = response.header("X-Cable-Routing-Id")
                val routingId = try {
                    val trimmed = routingIdHeader?.trim()
                    when {
                        trimmed.isNullOrEmpty() -> ByteArray(3)
                        trimmed.length == 6 -> trimmed.hexToByteArray()
                        else -> trimmed.toByteArray(Charsets.ISO_8859_1).copyOf(3)
                    }
                } catch (e: Exception) {
                    Log.w("TunnelWebsocket", "Failed to parse X-Cable-Routing-Id header: $routingIdHeader", e)
                    ByteArray(3)
                }
                onConnected(routingId)
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                if (isClientClosed) return
                // Abort tunnel immediately on empty or >1 MiB frames before heap copy per CTAP 2.3 §11.5.1.2 & PXP v1.0 §6.2
                if (bytes.size !in 1..PxpDataChannel.MAX_FRAME_BYTES) {
                    Log.w("TunnelWebsocket", "Rejected out-of-bounds binary frame: ${bytes.size} bytes")
                    isClientClosed = true
                    webSocket.cancel()
                    onStatusUpdate?.invoke(Event.Error)
                    onDisconnected?.invoke()
                    return
                }
                onMessageReceived(bytes.toByteArray())
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                // Reject non-binary WebSocket frames per CTAP 2.3 §11.5.1.1.1; lifecycle callbacks handle cleanup
                Log.w("TunnelWebsocket", "Received unsupported text frame, closing connection.")
                webSocket.close(1003, "Binary frames required")
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                // Acknowledge peer close handshake so the socket transitions to onClosed cleanly
                webSocket.close(code, reason)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                // Notify upper layer when the peer or relay closes the WebSocket without a 0x00 frame
                Log.d("TunnelWebsocket", "WebSocket Closed ($code)")
                onStatusUpdate?.invoke(Event.Closed(code))
                onDisconnected?.invoke()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (isClientClosed) {
                    Log.d("TunnelWebsocket", "WebSocket closed after client-initiated shutdown.")
                    onDisconnected?.invoke()
                    return
                }
                // Redact derived hostname from network exception messages (e.g., DNS resolution failures)
                val sanitizedError = t.message?.replace(domain, "***", ignoreCase = true) ?: "Connection failed"
                Log.e("TunnelWebsocket", "WebSocket Error: $sanitizedError")
                onStatusUpdate?.invoke(Event.Error)
                onDisconnected?.invoke()
            }
        })
    }

    override fun sendFrame(data: ByteArray) {
        // Convert ByteArray via Okio extension to avoid redundant array cloning from Kotlin's vararg spread operator
        webSocket?.send(data.toByteString())
    }

    override fun close() {
        isClientClosed = true
        webSocket?.close(1000, "Closed by client")
    }

    /**
     * Immediately abort the underlying TCP/TLS call and release socket resources when tearing down
     * an incomplete or superseded session where flushing outbound frames is not required.
     */
    override fun cancel() {
        isClientClosed = true
        webSocket?.cancel()
    }
}