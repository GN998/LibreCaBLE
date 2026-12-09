package com.dev.fido.bridge.transport.noise

import android.app.Application
import com.dev.fido.bridge.authenticator.transport.noise.NoiseSession
import com.dev.fido.bridge.client.transport.noise.ClientNoiseSession
import com.dev.fido.bridge.core.transport.noise.CryptoHelper
import com.dev.fido.bridge.core.transport.noise.NoiseCrypter
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.GeneralSecurityException
import javax.crypto.Cipher

/**
 * JVM loopback regression tests for Noise KNpsk0 initiator/responder state machines and AEAD transport padding.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class NoiseHandshakeLoopbackTest {

    @Test
    fun knpsk0Loopback_splitsDirectionalKeysAndRoundTripsAcrossPaddingBoundaries() {
        val (clientPub, clientPriv) = CryptoHelper.generateEcKeyPair()
        val compressedPub = CryptoHelper.compressECKey(clientPub)
        val uncompressedPub = CryptoHelper.uncompressECKey(clientPub)
        val psk = ByteArray(32) { (it + 1).toByte() }

        val initiator = ClientNoiseSession(clientPriv, uncompressedPub)
        val responder = NoiseSession(CryptoHelper.decompressECKey(compressedPub))
        responder.initializeHandshake(psk)

        val clientHello = initiator.startHandshakeAndBuildClientHello(psk)
        val serverHello = responder.processClientHelloAndGenerateServerHello(clientHello)
        initiator.processServerHello(serverHello)

        assertTrue(initiator.isHandshakeComplete)
        assertTrue(responder.isHandshakeComplete)

        // Verify 1-byte shutdown frame, 31/32/33-byte block boundaries, and multi-block payloads
        val payloads = listOf(
            byteArrayOf(0x00),
            ByteArray(31) { 0x5A },
            ByteArray(32) { 0xA5.toByte() },
            ByteArray(33) { (it xor 0x3C).toByte() },
            ByteArray(512) { (it and 0xFF).toByte() }
        )

        var lastClientToAuthCt: ByteArray? = null
        for (msg in payloads) {
            val ctClientToAuth = initiator.encrypt(msg)
            assertArrayEquals(msg, responder.decrypt(ctClientToAuth))
            lastClientToAuthCt = ctClientToAuth

            val ctAuthToClient = responder.encrypt(msg)
            assertArrayEquals(msg, initiator.decrypt(ctAuthToClient))
        }

        // Reject replayed ciphertext after the loop so monotonic rCtr progression is verified without desynchronizing earlier frames
        val replayedCt = checkNotNull(lastClientToAuthCt)
        assertThrows(GeneralSecurityException::class.java) {
            responder.decrypt(replayedCt)
        }
    }

    @Test
    fun responder_survivesInvalidCandidateClientHelloWithoutTaintingValidChannel() {
        // Ensure unauthenticated frames on one DualPxpChannel candidate do not corrupt handshake state for the other
        val (clientPub, clientPriv) = CryptoHelper.generateEcKeyPair()
        val uncompressedPub = CryptoHelper.uncompressECKey(clientPub)
        val validPsk = ByteArray(32) { 0x11 }
        val wrongPsk = ByteArray(32) { 0x22 }

        val responder = NoiseSession(uncompressedPub)
        responder.initializeHandshake(validPsk)

        val rogueInitiator = ClientNoiseSession(clientPriv, uncompressedPub)
        val badClientHello = rogueInitiator.startHandshakeAndBuildClientHello(wrongPsk)
        assertThrows(GeneralSecurityException::class.java) {
            responder.processClientHelloAndGenerateServerHello(badClientHello)
        }
        assertFalse(responder.isHandshakeComplete)

        val genuineInitiator = ClientNoiseSession(clientPriv, uncompressedPub)
        val validClientHello = genuineInitiator.startHandshakeAndBuildClientHello(validPsk)
        val serverHello = responder.processClientHelloAndGenerateServerHello(validClientHello)
        genuineInitiator.processServerHello(serverHello)

        assertTrue(responder.isHandshakeComplete)
        assertArrayEquals(
            byteArrayOf(0x01, 0x04),
            responder.decrypt(genuineInitiator.encrypt(byteArrayOf(0x01, 0x04)))
        )
    }

    @Test
    fun completedSessions_rejectDuplicateHandshakeMessages() {
        val (clientPub, clientPriv) = CryptoHelper.generateEcKeyPair()
        val uncompressedPub = CryptoHelper.uncompressECKey(clientPub)
        val psk = ByteArray(32) { 0x42 }

        val initiator = ClientNoiseSession(clientPriv, uncompressedPub)
        val responder = NoiseSession(uncompressedPub)
        responder.initializeHandshake(psk)

        val clientHello = initiator.startHandshakeAndBuildClientHello(psk)
        val serverHello = responder.processClientHelloAndGenerateServerHello(clientHello)
        initiator.processServerHello(serverHello)

        assertThrows(IllegalStateException::class.java) {
            responder.processClientHelloAndGenerateServerHello(clientHello)
        }
        assertThrows(IllegalStateException::class.java) {
            initiator.processServerHello(serverHello)
        }
    }

    @Test
    fun noiseCrypter_acceptsNonZeroArbitraryPeerPaddingAndRejectsZeroPlaintextPadding() {
        val key = ByteArray(32) { (it + 7).toByte() }
        val zeroNonce = ByteArray(12)

        // Simulate a compliant peer using arbitrary padding granularity with non-zero fill bytes per PXP v1.0 §6.2
        val customPadded = byteArrayOf(
            0x01, 0x00, 0xAA.toByte(), 0xBB.toByte(),
            0xCC.toByte(), 0xDD.toByte(), 0xEE.toByte(), 0x05
        )
        val validCt = CryptoHelper.aesGcm(Cipher.ENCRYPT_MODE, key, zeroNonce, customPadded)
        val decrypter1 = NoiseCrypter(rKey = key, wKey = key)
        assertArrayEquals(byteArrayOf(0x01, 0x00), decrypter1.decrypt(validCt))

        // Reject forged padding claiming all 32 bytes are padding (0-byte unpadded payload) per PXP v1.0 §6.2
        val emptyPayloadPadded = ByteArray(32).apply { this[31] = 31 }
        val invalidCt = CryptoHelper.aesGcm(Cipher.ENCRYPT_MODE, key, zeroNonce, emptyPayloadPadded)
        val decrypter2 = NoiseCrypter(rKey = key, wKey = key)
        assertThrows(GeneralSecurityException::class.java) {
            decrypter2.decrypt(invalidCt)
        }
    }
}