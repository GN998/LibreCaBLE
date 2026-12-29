package io.github.gn998.librecable.transport

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.PeriodicAdvertisingParameters
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanRecord
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.ParcelUuid
import io.github.gn998.librecable.authenticator.qr.HybridQrParser
import io.github.gn998.librecable.authenticator.transport.DualPxpChannel
import io.github.gn998.librecable.authenticator.transport.TransportManager
import io.github.gn998.librecable.authenticator.transport.ble.HybridBleAdvertiser
import io.github.gn998.librecable.client.qr.HybridQrGenerator
import io.github.gn998.librecable.client.transport.ClientTransportManager
import io.github.gn998.librecable.client.transport.ble.HybridBleScanner
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@RunWith(RobolectricTestRunner::class)
@Config(
    shadows = [
        HybridTransportLifecycleTest.LoopbackShadowBluetoothAdapter::class,
        HybridTransportLifecycleTest.LoopbackShadowBluetoothDevice::class,
        HybridTransportLifecycleTest.LoopbackShadowBluetoothServerSocket::class,
        HybridTransportLifecycleTest.LoopbackShadowBluetoothSocket::class,
        HybridTransportLifecycleTest.LoopbackShadowBleAdvertiser::class,
        HybridTransportLifecycleTest.LoopbackShadowBleScanner::class
    ]
)
class HybridTransportLifecycleTest {

    companion object {
        private val FIDO_SERVICE_UUID = ParcelUuid(UUID.fromString("0000fff9-0000-1000-8000-00805f9b34fb"))
    }

    /**
     * Thread-safe byte queue stream that drains buffered bytes before returning EOF (-1) on close()
     * so graceful L2CAP frame flushes (0x27 / 0x00) behave identically to kernel sockets without thread-affinity errors.
     */
    private class BytePipe {
        private val lock = Object()
        private val buffer = ArrayDeque<Byte>()
        private var closed = false

        val inputStream = object : InputStream() {
            override fun read(): Int = synchronized(lock) {
                while (buffer.isEmpty() && !closed) {
                    lock.wait()
                }
                if (buffer.isNotEmpty()) buffer.removeFirst().toInt() and 0xFF else -1
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int = synchronized(lock) {
                if (len == 0) return 0
                while (buffer.isEmpty() && !closed) {
                    lock.wait()
                }
                if (buffer.isEmpty()) return -1
                val count = minOf(len, buffer.size)
                for (i in 0 until count) {
                    b[off + i] = buffer.removeFirst()
                }
                count
            }

            override fun close() = closePipe()
        }

        val outputStream = object : OutputStream() {
            override fun write(b: Int) = synchronized(lock) {
                if (closed) throw IOException("L2CAP pipe closed")
                buffer.addLast(b.toByte())
                lock.notifyAll()
            }

            override fun write(b: ByteArray, off: Int, len: Int) = synchronized(lock) {
                if (closed) throw IOException("L2CAP pipe closed")
                for (i in 0 until len) {
                    buffer.addLast(b[off + i])
                }
                lock.notifyAll()
            }

            override fun close() = closePipe()
        }

        fun closePipe() = synchronized(lock) {
            if (!closed) {
                closed = true
                lock.notifyAll()
            }
        }
    }

    internal class ServerSlot(val psm: Int) {
        private val lock = Object()
        private val accepted = ArrayDeque<BluetoothSocket>()
        private var closed = false

        fun enqueue(serverSideSocket: BluetoothSocket): Boolean = synchronized(lock) {
            if (closed) return false
            accepted.addLast(serverSideSocket)
            lock.notifyAll()
            true
        }

        fun accept(): BluetoothSocket = synchronized(lock) {
            while (accepted.isEmpty() && !closed) {
                lock.wait()
            }
            if (accepted.isNotEmpty()) accepted.removeFirst() else throw IOException("L2CAP server socket closed")
        }

        fun close() = synchronized(lock) {
            if (!closed) {
                closed = true
                lock.notifyAll()
            }
        }
    }

    private object LoopbackRadio {
        private val psmCounter = AtomicInteger(0x008A)
        private val radioLock = Any()
        private val serverSlots = HashMap<Int, ServerSlot>()
        private var callbackExecutor: ExecutorService = newCallbackExecutor()

        @Volatile
        var extendedAdvertisingSupported = true

        @Volatile
        var lastScanFilters: List<ScanFilter>? = null

        @Volatile
        var lastScanSettings: ScanSettings? = null

        val stopScanCount = AtomicInteger(0)
        val stopAdvertCount = AtomicInteger(0)

        private var activeScanCallback: ScanCallback? = null
        private var activeServiceData: ByteArray? = null

        // Dispatch simulated BLE callbacks off the caller stack so @Synchronized startScan/startAdvertising assign active callbacks before reentry
        private fun newCallbackExecutor(): ExecutorService =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "LoopbackBleCallback").apply { isDaemon = true }
            }

        fun reset() {
            val previousExecutor = synchronized(radioLock) {
                serverSlots.values.forEach { it.close() }
                serverSlots.clear()
                activeScanCallback = null
                activeServiceData = null
                val old = callbackExecutor
                callbackExecutor = newCallbackExecutor()
                old
            }
            previousExecutor.shutdownNow()
            psmCounter.set(0x008A)
            extendedAdvertisingSupported = true
            lastScanFilters = null
            lastScanSettings = null
            stopScanCount.set(0)
            stopAdvertCount.set(0)
        }

        fun allocateServerSlot(): ServerSlot {
            val slot = ServerSlot(psmCounter.getAndIncrement())
            synchronized(radioLock) {
                serverSlots[slot.psm] = slot
            }
            return slot
        }

        fun removeServerSlot(psm: Int) {
            synchronized(radioLock) {
                serverSlots.remove(psm)?.close()
            }
        }

        fun connectToServer(psm: Int, clientShadow: LoopbackShadowBluetoothSocket) {
            val slot = synchronized(radioLock) { serverSlots[psm] }
                ?: throw IOException("No L2CAP server listening on PSM $psm")

            val clientToServer = BytePipe()
            val serverToClient = BytePipe()
            val closeBoth = {
                clientToServer.closePipe()
                serverToClient.closePipe()
            }

            clientShadow.bindStreams(clientToServer.outputStream, serverToClient.inputStream, closeBoth)

            val acceptedSocket = Shadow.newInstanceOf(BluetoothSocket::class.java)
            val serverSocketShadow = Shadow.extract<LoopbackShadowBluetoothSocket>(acceptedSocket)
            serverSocketShadow.bindStreams(serverToClient.outputStream, clientToServer.inputStream, closeBoth)

            if (!slot.enqueue(acceptedSocket)) {
                closeBoth()
                throw IOException("L2CAP server on PSM $psm already closed")
            }
        }

        fun onScanStarted(filters: List<ScanFilter>?, settings: ScanSettings?, callback: ScanCallback?) {
            lastScanFilters = filters
            lastScanSettings = settings
            synchronized(radioLock) {
                activeScanCallback = callback
                val data = activeServiceData
                if (callback != null && data != null) {
                    callbackExecutor.execute { deliverScanResult(callback, data) }
                }
            }
        }

        fun onScanStopped(callback: ScanCallback?) {
            stopScanCount.incrementAndGet()
            synchronized(radioLock) {
                if (activeScanCallback === callback) {
                    activeScanCallback = null
                }
            }
        }

        fun onAdvertStarted(data: AdvertiseData?, onStarted: () -> Unit) {
            val serviceData = data?.serviceData?.get(FIDO_SERVICE_UUID)
            synchronized(radioLock) {
                if (serviceData != null) {
                    activeServiceData = serviceData
                }
                val cb = activeScanCallback
                callbackExecutor.execute {
                    onStarted()
                    if (cb != null && serviceData != null) {
                        deliverScanResult(cb, serviceData)
                    }
                }
            }
        }

        fun onAdvertStopped() {
            stopAdvertCount.incrementAndGet()
            synchronized(radioLock) {
                activeServiceData = null
            }
        }

        private fun deliverScanResult(callback: ScanCallback, serviceData: ByteArray) {
            // Drop queued scan events if the scanner was stopped or superseded before async delivery
            if (synchronized(radioLock) { activeScanCallback !== callback }) return
            // Frame AD Type 0x16 (16-bit Service Data for 0xFFF9 in little-endian) for AOSP ScanRecord.parseFromBytes
            val rawAd = byteArrayOf(
                (3 + serviceData.size).toByte(),
                0x16,
                0xF9.toByte(),
                0xFF.toByte()
            ) + serviceData
            val scanRecord = ScanRecord::class.java
                .getDeclaredMethod("parseFromBytes", ByteArray::class.java)
                .invoke(null, rawAd) as ScanRecord
            val device = Shadow.newInstanceOf(BluetoothDevice::class.java)
            val result = ScanResult(device, 0x10, BluetoothDevice.PHY_LE_1M, 0, 0, 0, -45, 0, scanRecord, 0L)
            callback.onScanResult(ScanSettings.CALLBACK_TYPE_ALL_MATCHES, result)
        }
    }

    @Implements(BluetoothAdapter::class)
    class LoopbackShadowBluetoothAdapter {
        @Implementation
        fun isLeExtendedAdvertisingSupported(): Boolean = LoopbackRadio.extendedAdvertisingSupported

        @Implementation
        fun listenUsingInsecureL2capChannel(): BluetoothServerSocket {
            val serverSocket = Shadow.newInstanceOf(BluetoothServerSocket::class.java)
            Shadow.extract<LoopbackShadowBluetoothServerSocket>(serverSocket)
                .bindSlot(LoopbackRadio.allocateServerSlot())
            return serverSocket
        }
    }

    @Implements(BluetoothDevice::class)
    class LoopbackShadowBluetoothDevice {
        @Implementation
        fun getAddress(): String = "AA:BB:CC:DD:EE:01"

        @Implementation
        fun createInsecureL2capChannel(psm: Int): BluetoothSocket {
            val socket = Shadow.newInstanceOf(BluetoothSocket::class.java)
            Shadow.extract<LoopbackShadowBluetoothSocket>(socket).targetPsm = psm
            return socket
        }
    }

    @Implements(BluetoothServerSocket::class)
    class LoopbackShadowBluetoothServerSocket {
        private lateinit var slot: ServerSlot

        internal fun bindSlot(serverSlot: ServerSlot) {
            slot = serverSlot
        }

        @Implementation
        fun getPsm(): Int = slot.psm

        @Implementation
        fun accept(): BluetoothSocket = slot.accept()

        @Implementation
        fun close() {
            LoopbackRadio.removeServerSlot(slot.psm)
            slot.close()
        }
    }

    @Implements(BluetoothSocket::class)
    class LoopbackShadowBluetoothSocket {
        var targetPsm: Int = 0
        private var outStream: OutputStream? = null
        private var inStream: InputStream? = null
        private var onClose: (() -> Unit)? = null

        @Volatile
        private var closed = false

        fun bindStreams(out: OutputStream, input: InputStream, closeAction: () -> Unit) {
            outStream = out
            inStream = input
            onClose = closeAction
        }

        @Implementation
        fun connect() {
            if (closed) throw IOException("Socket already closed")
            LoopbackRadio.connectToServer(targetPsm, this)
        }

        @Implementation
        fun getInputStream(): InputStream = checkNotNull(inStream) { "Socket not connected" }

        @Implementation
        fun getOutputStream(): OutputStream = checkNotNull(outStream) { "Socket not connected" }

        @Implementation
        fun close() {
            closed = true
            onClose?.invoke()
        }
    }

    @Implements(BluetoothLeAdvertiser::class)
    class LoopbackShadowBleAdvertiser {
        @Implementation
        fun startAdvertisingSet(
            parameters: AdvertisingSetParameters?,
            advertiseData: AdvertiseData?,
            scanResponse: AdvertiseData?,
            periodicParameters: PeriodicAdvertisingParameters?,
            periodicData: AdvertiseData?,
            duration: Int,
            maxExtendedAdvertisingEvents: Int,
            callback: AdvertisingSetCallback?
        ) {
            val txPower = parameters?.txPowerLevel ?: 0
            LoopbackRadio.onAdvertStarted(advertiseData) {
                callback?.onAdvertisingSetStarted(null, txPower, AdvertisingSetCallback.ADVERTISE_SUCCESS)
            }
        }

        @Implementation
        fun stopAdvertisingSet(callback: AdvertisingSetCallback?) {
            LoopbackRadio.onAdvertStopped()
        }

        @Implementation
        fun startAdvertising(
            settings: AdvertiseSettings?,
            advertiseData: AdvertiseData?,
            callback: AdvertiseCallback?
        ) {
            LoopbackRadio.onAdvertStarted(advertiseData) {
                callback?.onStartSuccess(settings)
            }
        }

        @Implementation
        fun stopAdvertising(callback: AdvertiseCallback?) {
            LoopbackRadio.onAdvertStopped()
        }
    }

    @Implements(BluetoothLeScanner::class)
    class LoopbackShadowBleScanner {
        @Implementation
        fun startScan(filters: List<ScanFilter>?, settings: ScanSettings?, callback: ScanCallback?) {
            LoopbackRadio.onScanStarted(filters, settings, callback)
        }

        @Implementation
        fun stopScan(callback: ScanCallback?) {
            LoopbackRadio.onScanStopped(callback)
        }
    }

    private val activeAuthManagers = mutableListOf<TransportManager>()
    private val activeClientManagers = mutableListOf<ClientTransportManager>()

    private fun newAdapter(): BluetoothAdapter = Shadow.newInstanceOf(BluetoothAdapter::class.java)
    private fun newAdvertiser(): BluetoothLeAdvertiser = Shadow.newInstanceOf(BluetoothLeAdvertiser::class.java)
    private fun newScanner(): BluetoothLeScanner = Shadow.newInstanceOf(BluetoothLeScanner::class.java)

    @Before
    fun setUp() {
        LoopbackRadio.reset()
    }

    @After
    fun tearDown() {
        activeClientManagers.forEach { it.stopSession() }
        activeClientManagers.clear()
        activeAuthManagers.forEach { it.stopSession() }
        activeAuthManagers.clear()
        LoopbackRadio.reset()
    }

    @Test
    fun hybridBleScanner_enforces20ByteZeroMaskAndExtendedLe1mPhySettings() {
        val adapter = newAdapter()
        val scanner = HybridBleScanner(
            scannerProvider = ::newScanner,
            adapterProvider = { adapter }
        )

        LoopbackRadio.extendedAdvertisingSupported = true
        assertTrue(scanner.startScanning(ByteArray(64), onAdvertMatched = {}))

        val filters = checkNotNull(LoopbackRadio.lastScanFilters)
        assertEquals(2, filters.size)
        assertEquals(FIDO_SERVICE_UUID, filters[0].serviceDataUuid)
        assertArrayEquals(ByteArray(20), filters[0].serviceData)
        assertArrayEquals(ByteArray(20), filters[0].serviceDataMask)
        assertEquals(FIDO_SERVICE_UUID, filters[1].serviceUuid)

        val extSettings = checkNotNull(LoopbackRadio.lastScanSettings)
        assertEquals(ScanSettings.SCAN_MODE_LOW_LATENCY, extSettings.scanMode)
        assertFalse(extSettings.legacy)
        assertEquals(BluetoothDevice.PHY_LE_1M, extSettings.phy)

        LoopbackRadio.extendedAdvertisingSupported = false
        assertTrue(scanner.startScanning(ByteArray(64), onAdvertMatched = {}))
        assertTrue(checkNotNull(LoopbackRadio.lastScanSettings).legacy)
        scanner.stopScanning()
    }

    @Test
    fun dualPxpChannel_skipsWebsocketAllocationImmediatelyWhenOffline() = runTest {
        val adapter = newAdapter()
        val statuses = CopyOnWriteArrayList<String>()

        // Fail fast with explicit network error when offline and QR only supports WebSockets (0)
        val wsOnlyChannel = DualPxpChannel(
            domainId = 0,
            ephemeralTunnelIdProvider = { ByteArray(16) },
            adapterProvider = { adapter },
            onAuthenticateClientHello = { ByteArray(0) },
            onHandshakeCompleted = {},
            onMessageReceived = {},
            onStatusUpdate = statuses::add,
            onDisconnected = {},
            isNetworkAvailable = { false }
        )
        assertNull(wsOnlyChannel.prepare(supportedTransports = setOf(0), isExtendedAdvSupported = true))
        assertEquals(listOf("WebSocket Error: Network unavailable"), statuses)

        // Bypass WebSocket immediately and return zeroed routingId + allocated L2CAP PSM when offline with L2CAP support
        statuses.clear()
        val dualOfflineChannel = DualPxpChannel(
            domainId = 256,
            ephemeralTunnelIdProvider = { ByteArray(16) },
            adapterProvider = { adapter },
            onAuthenticateClientHello = { ByteArray(0) },
            onHandshakeCompleted = {},
            onMessageReceived = {},
            onStatusUpdate = statuses::add,
            onDisconnected = {},
            isNetworkAvailable = { false }
        )
        val prepared = dualOfflineChannel.prepare(supportedTransports = setOf(0, 1), isExtendedAdvSupported = true)
        assertNotNull(prepared)
        assertArrayEquals(ByteArray(3), prepared!!.routingId)
        assertEquals(0, prepared.effectiveDomainId)
        assertEquals(0x008A, prepared.serverPsm)
        assertTrue(statuses.isEmpty())
        dualOfflineChannel.cancel()
    }

    @Test
    fun authenticatorDismissal_withPendingCtapRequest_sends0x27AndDrainsToClient() {
        val adapter = newAdapter()
        val authManager = TransportManager(
            bleAdvertiser = HybridBleAdvertiser(::newAdvertiser, { adapter }),
            adapterProvider = { adapter },
            isNetworkAvailable = { false }
        ).also(activeAuthManagers::add)

        val clientManager = ClientTransportManager(
            bleScanner = HybridBleScanner(::newScanner, { adapter })
        ).also(activeClientManagers::add)

        val qrSession = HybridQrGenerator.generateQrSession(operationHint = "ga", supportBleL2cap = true)
        val parsedQr = checkNotNull(HybridQrParser.parse(qrSession.fidoUri))

        val ctapEntered = CountDownLatch(1)
        val ctapJobCancelled = CountDownLatch(1)
        val clientFinished = CountDownLatch(1)
        val clientResponse = AtomicReference<Ctap2Response?>(null)
        val clientError = AtomicReference<String?>(null)

        clientManager.startClientSession(
            qrSession = qrSession,
            ctapRequest = Ctap2Request.GetAssertion(
                rpId = "example.com",
                clientDataHash = ByteArray(32) { 0x22 },
                userVerification = "preferred"
            ),
            onSuccess = { resp ->
                clientResponse.set(resp)
                clientFinished.countDown()
            },
            onError = { err ->
                clientError.set(err)
                clientFinished.countDown()
            }
        )

        authManager.startSession(
            peerPublicKey = parsedQr.publicKey,
            psk = parsedQr.secret,
            domainId = parsedQr.tunnelServerId,
            supportedTransports = parsedQr.supportedTransports
        ) {
            ctapEntered.countDown()
            try {
                CompletableDeferred<ByteArray>().await()
            } catch (e: CancellationException) {
                ctapJobCancelled.countDown()
                throw e
            }
        }

        assertTrue("Timed out waiting for CTAP request over offline L2CAP", ctapEntered.await(5, TimeUnit.SECONDS))

        // Simulate user tapping outside FidoQrScanActivity while CredentialManager prompt is pending
        authManager.stopSession()

        assertTrue("Authenticator CTAP job was not cancelled on stopSession", ctapJobCancelled.await(5, TimeUnit.SECONDS))
        assertTrue("Client did not receive terminal response after authenticator dismissal", clientFinished.await(5, TimeUnit.SECONDS))
        assertNull("Expected clean 0x27 CTAP response rather than transport error: ${clientError.get()}", clientError.get())
        assertEquals(
            Ctap2Response.ErrorResponse(CtapStatus.ERR_OPERATION_DENIED),
            clientResponse.get()
        )
    }

    @Test
    fun clientCancellation_postHandshake_sendsTypeShutdown0x00AndCancelsAuthenticatorCtapJob() {
        val adapter = newAdapter()
        val authTerminated = CountDownLatch(1)
        val authManager = TransportManager(
            bleAdvertiser = HybridBleAdvertiser(::newAdvertiser, { adapter }),
            adapterProvider = { adapter },
            isNetworkAvailable = { false }
        ).apply {
            onSessionTerminated = { authTerminated.countDown() }
        }.also(activeAuthManagers::add)

        val clientManager = ClientTransportManager(
            bleScanner = HybridBleScanner(::newScanner, { adapter })
        ).also(activeClientManagers::add)

        val qrSession = HybridQrGenerator.generateQrSession(operationHint = "ga", supportBleL2cap = true)
        val parsedQr = checkNotNull(HybridQrParser.parse(qrSession.fidoUri))

        val ctapEntered = CountDownLatch(1)
        val authCtapCancelled = CountDownLatch(1)

        clientManager.startClientSession(
            qrSession = qrSession,
            ctapRequest = Ctap2Request.GetAssertion(
                rpId = "example.com",
                clientDataHash = ByteArray(32) { 0x33 },
                userVerification = "preferred"
            ),
            onSuccess = {},
            onError = {}
        )

        authManager.startSession(
            peerPublicKey = parsedQr.publicKey,
            psk = parsedQr.secret,
            domainId = parsedQr.tunnelServerId,
            supportedTransports = parsedQr.supportedTransports
        ) {
            ctapEntered.countDown()
            try {
                CompletableDeferred<ByteArray>().await()
            } catch (e: CancellationException) {
                authCtapCancelled.countDown()
                throw e
            }
        }

        assertTrue("Timed out waiting for CTAP request over offline L2CAP", ctapEntered.await(5, TimeUnit.SECONDS))

        // Simulate user dismissing ClientQrPromptActivity after CTAP request is in-flight
        clientManager.stopSession()

        assertTrue(
            "Authenticator in-flight CTAP job was not cancelled by client typeShutdown (0x00)",
            authCtapCancelled.await(5, TimeUnit.SECONDS)
        )
        assertTrue(
            "Authenticator session did not terminate cleanly after client typeShutdown (0x00)",
            authTerminated.await(5, TimeUnit.SECONDS)
        )
    }
}