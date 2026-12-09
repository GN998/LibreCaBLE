package com.dev.fido.bridge.qr

import android.app.Application
import com.dev.fido.bridge.authenticator.qr.HybridQrParser
import com.dev.fido.bridge.client.qr.HybridQrGenerator
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.security.DomainDerivation
import com.dev.fido.bridge.core.security.TunnelConfigManager
import com.dev.fido.bridge.core.transport.noise.CryptoHelper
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
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * JVM regression tests for PXP v1.0 17-digit QR URI encoding/parsing, BLE EID trial decryption, and tunnel domain derivation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class HybridQrAndBleCryptoTest {

    @Before
    fun setUp() {
        TunnelConfigManager.init(RuntimeEnvironment.getApplication())
        TunnelConfigManager.clearCustomTunnelId()
    }

    @Test
    fun qrGeneratorAndParser_roundTripKeysHintsAndTransportLists() {
        val mcSession = HybridQrGenerator.generateQrSession(operationHint = "mc", supportBleL2cap = true)
        assertTrue(mcSession.fidoUri.startsWith("FIDO:/"))

        val parsedMc = HybridQrParser.parse(mcSession.fidoUri)
        assertNotNull(parsedMc)
        parsedMc!!
        assertArrayEquals(mcSession.uncompressedIdentityPublicKey, CryptoHelper.decompressECKey(parsedMc.publicKey))
        assertArrayEquals(mcSession.qrSecret, parsedMc.secret)
        assertEquals("mc", parsedMc.operationHint)
        assertEquals(setOf(0, 1), parsedMc.supportedTransports)

        val gaSession = HybridQrGenerator.generateQrSession(operationHint = "ga", supportBleL2cap = false)
        val parsedGa = HybridQrParser.parse(gaSession.fidoUri.lowercase())!!
        assertEquals("ga", parsedGa.operationHint)
        assertEquals(setOf(0), parsedGa.supportedTransports)
    }

    @Test
    fun qrParser_toleratesUnknownDiscoveryHintsAndRejectsMalformedPayloads() {
        val (pub, _) = CryptoHelper.generateEcKeyPair()
        val pubBytes = CryptoHelper.compressECKey(pub)
        val secret = ByteArray(16) { 0x55 }

        // Tolerate byte-string Key 5 unknown hint (-> "ga") and ignore unknown Key 6 transport IDs
        val tolerantCbor = CtapCodec.SimpleCbor.write(
            mapOf(
                0L to pubBytes,
                1L to secret,
                2L to 2L,
                5L to "unknown_hint".toByteArray(Charsets.UTF_8),
                6L to listOf(1L, 99L)
            )
        )
        val parsedTolerant = HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(tolerantCbor))!!
        assertEquals("ga", parsedTolerant.operationHint)
        assertEquals(setOf(1), parsedTolerant.supportedTransports)

        // Default absent Key 6 to WebSockets (0) per PXP v1.0 §5.3.1
        val absentKey6Cbor = CtapCodec.SimpleCbor.write(mapOf(0L to pubBytes, 1L to secret, 2L to 0L))
        val parsedDefaultTransports = HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(absentKey6Cbor))!!
        assertEquals(setOf(0), parsedDefaultTransports.supportedTransports)

        // Reject bad prefix, invalid digit chunk remainder, 7-byte integer overflow, wrong secret size, missing Key 2, and empty transport intersection
        assertNull(HybridQrParser.parse("https://example.com"))
        assertNull(HybridQrParser.parse("FIDO:/12"))
        assertNull(HybridQrParser.parse("FIDO:/99999999999999999"))

        val wrongSecretCbor = CtapCodec.SimpleCbor.write(mapOf(0L to pubBytes, 1L to ByteArray(15), 2L to 2L))
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(wrongSecretCbor)))

        val missingKey2Cbor = CtapCodec.SimpleCbor.write(mapOf(0L to pubBytes, 1L to secret))
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(missingKey2Cbor)))

        val disjointTransportsCbor = CtapCodec.SimpleCbor.write(
            mapOf(0L to pubBytes, 1L to secret, 2L to 2L, 6L to listOf(77L))
        )
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(disjointTransportsCbor)))
    }

    @Test
    fun bleEid_roundTripsLegacyAndExtendedL2capSuffixWhileRejectingTampering() {
        val eidKey = ByteArray(64) { (it * 3).toByte() }
        val routingId = byteArrayOf(0x12, 0x34, 0x56)
        val seed = CryptoHelper.generateSeed(routingId, domainId = 256)
        val eid = CryptoHelper.generateEid(eidKey, seed)
        assertEquals(20, eid.size)

        // Legacy 20-byte EID
        val legacyDecrypted = CryptoHelper.trialDecryptEid(eidKey, eid)!!
        assertArrayEquals(seed, legacyDecrypted.plaintext)
        assertArrayEquals(routingId, legacyDecrypted.routingId)
        assertEquals(256, legacyDecrypted.encodedTunnelServerDomain)
        assertNull(legacyDecrypted.serverPsm)

        // Extended EID with canonical CBOR suffix {1: 0x0085} and ignored unknown metadata key
        val suffix = CtapCodec.SimpleCbor.write(mapOf(1L to 0x0085L, 99L to true))
        val extendedDecrypted = CryptoHelper.trialDecryptEid(eidKey, eid + suffix)!!
        assertEquals(0x0085, extendedDecrypted.serverPsm)

        // Reject tampered HMAC tag and non-zero reserved flags byte (plaintext[0] != 0x00)
        val tamperedTag = eid.copyOf().apply { this[19] = (this[19].toInt() xor 0x01).toByte() }
        assertNull(CryptoHelper.trialDecryptEid(eidKey, tamperedTag))

        val badFlagsSeed = seed.copyOf().apply { this[0] = 0x01 }
        val badFlagsEid = CryptoHelper.generateEid(eidKey, badFlagsSeed)
        assertNull(CryptoHelper.trialDecryptEid(eidKey, badFlagsEid))
    }

    @Test
    fun domainDerivationAndTunnelConfig_enforceAssignedAndHashedDomainBoundaries() {
        // Client resolution MUST support assigned domains 0 (Google) and 1 (Apple), reject 2..255, and derive 256..65535
        assertEquals("cable.ua5v.com", DomainDerivation.resolveDomainOrNull(0))
        assertEquals("cable.auth.com", DomainDerivation.resolveDomainOrNull(1))
        assertNull(DomainDerivation.resolveDomainOrNull(2))
        assertNull(DomainDerivation.resolveDomainOrNull(255))
        assertNull(DomainDerivation.resolveDomainOrNull(-1))
        assertNull(DomainDerivation.resolveDomainOrNull(65536))

        val hashed = DomainDerivation.resolveDomainOrNull(256)
        assertNotNull(hashed)
        assertTrue(hashed!!.startsWith("cable."))
        assertEquals(hashed, DomainDerivation.resolveDomainOrNull(256))

        // Local authenticator configuration permits 0 and 256..65535 while blocking Apple-only domain 1
        assertTrue(TunnelConfigManager.isValidTunnelId(0))
        assertFalse(TunnelConfigManager.isValidTunnelId(1))
        assertFalse(TunnelConfigManager.isValidTunnelId(255))
        assertTrue(TunnelConfigManager.isValidTunnelId(256))
        assertTrue(TunnelConfigManager.isValidTunnelId(65535))
        assertFalse(TunnelConfigManager.isValidTunnelId(65536))
    }
}