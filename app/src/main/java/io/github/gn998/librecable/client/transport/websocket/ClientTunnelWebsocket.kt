package io.github.gn998.librecable.client.transport.websocket

import android.util.Log
import io.github.gn998.librecable.core.security.toHex
import io.github.gn998.librecable.core.transport.PxpDataChannel
import io.github.gn998.librecable.core.transport.SharedHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * WebSocket client for the caBLE v2 / PXP §6.1.1 client platform endpoint (/cable/connect/<routingId>/<tunnelId>).
 */
class ClientTunnelWebsocket(
    private val domain: String,
    private val routingId: ByteArray,
    private val tunnelId: ByteArray,
    private val onConnected: () -> Unit,
    private val onMessageReceived: (ByteArray) -> Unit,
    private val onStatusUpdate: ((String) -> Unit)? = null,
    private val onDisconnected: (() -> Unit)? = null
) : PxpDataChannel {
    private var webSocket: WebSocket? = null

    @Volatile
    private var isClientClosed = false

    fun connect() {
        val routingIdHex = routingId.toHex(uppercase = false)
        val tunnelIdHex = tunnelId.toHex(uppercase = false)
        val url = "wss://$domain/cable/connect/$routingIdHex/$tunnelIdHex"

        val request = Request.Builder()
            .url(url)
            .header("Sec-WebSocket-Protocol", "fido.cable")
            .build()

        webSocket = SharedHttpClient.sharedClient.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                // Reject tunnel connections that omit or mismatch the mandatory "fido.cable" subprotocol per CTAP 2.3 §11.5.1.1.1 & PXP v1.0 §6.1.1
                val negotiatedSubprotocol = response.header("Sec-WebSocket-Protocol")
                if (!negotiatedSubprotocol.equals("fido.cable", ignoreCase = true)) {
                    Log.w("ClientTunnelWs", "Missing or unexpected WebSocket subprotocol: $negotiatedSubprotocol")
                    isClientClosed = true
                    webSocket.close(1002, "Invalid subprotocol")
                    onStatusUpdate?.invoke("WebSocket Error: Invalid subprotocol")
                    onDisconnected?.invoke()
                    return
                }
                Log.d("ClientTunnelWs", "Client WebSocket Tunnel Connected!")
                onStatusUpdate?.invoke("Tunnel connected, performing Noise handshake...")
                onConnected()
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                if (isClientClosed) return
                // Abort tunnel immediately on empty or >1 MiB frames before heap copy per CTAP 2.3 §11.5.1.2 & PXP v1.0 §6.2
                if (bytes.size !in 1..PxpDataChannel.MAX_FRAME_BYTES) {
                    Log.w("ClientTunnelWs", "Rejected out-of-bounds binary frame: ${bytes.size} bytes")
                    isClientClosed = true
                    webSocket.cancel()
                    onStatusUpdate?.invoke("WebSocket Error: Frame size out of bounds")
                    onDisconnected?.invoke()
                    return
                }
                onMessageReceived(bytes.toByteArray())
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                Log.w("ClientTunnelWs", "Received unsupported text frame, closing connection.")
                webSocket.close(1003, "Binary frames required")
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(code, reason)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                Log.d("ClientTunnelWs", "Client WebSocket Closed ($code)")
                onDisconnected?.invoke()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (isClientClosed) {
                    onDisconnected?.invoke()
                    return
                }
                val sanitizedError = t.message?.replace(domain, "***", ignoreCase = true) ?: "Connection failed"
                val msg = "WebSocket Error: $sanitizedError"
                Log.e("ClientTunnelWs", msg)
                onStatusUpdate?.invoke(msg)
                onDisconnected?.invoke()
            }
        })
    }

    override fun sendFrame(data: ByteArray) {
        webSocket?.send(data.toByteString())
    }

    override fun close() {
        isClientClosed = true
        webSocket?.close(1000, "Closed by client")
    }

    override fun cancel() {
        isClientClosed = true
        webSocket?.cancel()
    }
}