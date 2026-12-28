package io.github.gn998.librecable.core.transport

/**
 * Unified physical transport frame channel abstraction per PXP §6.1.
 * Decouples upper-layer Noise handshakes and CTAP2 state machines from underlying WebSocket or BLE L2CAP sockets.
 */
interface PxpDataChannel {
    companion object {
        // Cap inbound PXP transport frames to 1 MiB per CTAP 2.3 §11.5.1.2 & PXP v1.0 §6.2
        const val MAX_FRAME_BYTES = 1 shl 20
    }

    fun sendFrame(data: ByteArray)
    fun close()
    fun cancel()
}