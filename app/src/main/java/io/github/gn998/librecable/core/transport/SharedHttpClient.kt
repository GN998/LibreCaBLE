package io.github.gn998.librecable.core.transport

import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory
import java.util.concurrent.TimeUnit

/**
 * Shared OkHttpClient singleton and cold-start crypto/TLS warmer used by both authenticator and client WebSocket tunnels.
 */
object SharedHttpClient {
    // Initialize OkHttpClient lazily so referencing this object in Application.onCreate()
    // does not synchronously load the system X509TrustManager and SSLContext on the main thread.
    // OkHttp 5.x enables RFC 8305 Happy Eyeballs (fastFallback) by default so unreachable IPv6
    // routes fall back to IPv4 within 250ms instead of blocking for the full 4s connectTimeout.
    val sharedClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            // Disable Nagle's algorithm so back-to-back handshake frames flush without waiting for TCP ACK
            .socketFactory(TcpNoDelaySocketFactory())
            .connectTimeout(4, TimeUnit.SECONDS)
            // Bound TLS and HTTP 101 upgrade reads; OkHttp clears idle timeouts after WebSocket upgrade
            .readTimeout(5, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .pingInterval(15, TimeUnit.SECONDS)
            .build()
    }

    // Override all createSocket overloads, including the 0-arg variant OkHttp uses before connect() and TLS wrapping
    private class TcpNoDelaySocketFactory(
        private val delegate: SocketFactory = SocketFactory.getDefault()
    ) : SocketFactory() {
        override fun createSocket(): Socket =
            delegate.createSocket().apply { tcpNoDelay = true }
 
        override fun createSocket(host: String?, port: Int): Socket =
            delegate.createSocket(host, port).apply { tcpNoDelay = true }
 
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            delegate.createSocket(host, port, localHost, localPort).apply { tcpNoDelay = true }
 
        override fun createSocket(host: InetAddress?, port: Int): Socket =
            delegate.createSocket(host, port).apply { tcpNoDelay = true }
 
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            delegate.createSocket(address, port, localAddress, localPort).apply { tcpNoDelay = true }
    }

    /**
     * Pre-initialize the OkHttp TLS engine and JCA P-256 curve parameters on a background IO thread
     * during cold start to eliminate classloading and trust-store overhead without emitting network traffic.
     */
    fun warmupLocalCryptoAndTls() {
        CoroutineScope(Dispatchers.IO).launch {
            sharedClient
            CryptoHelper.warmup()
        }
    }
}