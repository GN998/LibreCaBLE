package io.github.gn998.librecable.pxp

import io.github.gn998.librecable.authenticator.qr.HybridQrParser
import io.github.gn998.librecable.authenticator.transport.noise.NoiseSession
import io.github.gn998.librecable.client.qr.HybridQrGenerator
import io.github.gn998.librecable.client.transport.noise.ClientNoiseSession
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.security.DomainDerivation
import io.github.gn998.librecable.core.security.TunnelConfigManager
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import io.github.gn998.librecable.core.transport.noise.NoiseCrypter
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.security.GeneralSecurityException
import javax.crypto.Cipher

@RunWith(RobolectricTestRunner::class)
class PxpCryptoAndDiscoveryTest {

    @After
    fun tearDown() {
        TunnelConfigManager.clearCustomTunnelId()
    }

    @Test
    fun qrDigitCodec_coversAllChunkRemaindersAndToleratesUnknownDiscoveryMetadata() {
        val (pub, _) = CryptoHelper.generateEcKeyPair()
        val compressedPub = CryptoHelper.compressECKey(pub)
        val secret = ByteArray(16) { (it + 1).toByte() }

        // Vary ignored CBOR key 99 across 7 consecutive lengths to hit all 0..6 modulo-7 byte remainders per PXP v1.0 §5.1
        val seenRemainders = mutableSetOf<Int>()
        for (padLen in 0..6) {
            val cbor = CtapCodec.SimpleCbor.write(
                mapOf(
                    0L to compressedPub,
                    1L to secret,
                    2L to DomainDerivation.NUM_ASSIGNED_DOMAINS,
                    99L to ByteArray(padLen) { it.toByte() }
                )
            )
            seenRemainders.add(cbor.size % 7)
            val parsed = HybridQrParser.parse("fido:/" + HybridQrGenerator.encodeDigitPayload(cbor))
            assertNotNull(parsed)
            assertArrayEquals(compressedPub, parsed!!.publicKey)
            assertArrayEquals(secret, parsed.secret)
            assertEquals("ga", parsed.operationHint)
            assertEquals(setOf(0), parsed.supportedTransports)
        }
        assertEquals((0..6).toSet(), seenRemainders)

        // Verify Key 5 byte-string/unknown fallback and Key 6 unknown transport filtering per PXP v1.0 §5.3.1
        val tolerantCbor = CtapCodec.SimpleCbor.write(
            mapOf(
                0L to compressedPub,
                1L to secret,
                2L to 2L,
                5L to "mc".toByteArray(Charsets.UTF_8),
                6L to listOf(0L, 1L, 99L, "future_transport")
            )
        )
        val tolerantParsed = HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(tolerantCbor))!!
        assertEquals("mc", tolerantParsed.operationHint)
        assertEquals(setOf(0, 1), tolerantParsed.supportedTransports)

        val unknownHintCbor = CtapCodec.SimpleCbor.write(
            mapOf(0L to compressedPub, 1L to secret, 2L to 0L, 5L to "dc")
        )
        assertEquals(
            "ga",
            HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(unknownHintCbor))!!.operationHint
        )

        // Reject empty Key 6 transport intersection, wrong secret size, or missing Key 2 (numAssignedDomains)
        val emptyIntersection = CtapCodec.SimpleCbor.write(
            mapOf(0L to compressedPub, 1L to secret, 2L to 2L, 6L to listOf(99L))
        )
        val shortSecret = CtapCodec.SimpleCbor.write(
            mapOf(0L to compressedPub, 1L to ByteArray(15), 2L to 2L)
        )
        val missingKey2 = CtapCodec.SimpleCbor.write(
            mapOf(0L to compressedPub, 1L to secret)
        )
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(emptyIntersection)))
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(shortSecret)))
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(missingKey2)))
    }

    @Test
    fun domainDerivationAndTunnelConfig_enforceAssignedAndHashedBoundaries() {
        assertEquals("cable.ua5v.com", DomainDerivation.resolveDomainOrNull(0))
        assertEquals("cable.auth.com", DomainDerivation.resolveDomainOrNull(1))
        assertNull(DomainDerivation.resolveDomainOrNull(2))
        assertNull(DomainDerivation.resolveDomainOrNull(255))
        assertNull(DomainDerivation.resolveDomainOrNull(-1))
        assertNull(DomainDerivation.resolveDomainOrNull(65536))

        val hashedDomain = DomainDerivation.resolveDomainOrNull(256)
        assertNotNull(hashedDomain)
        assertTrue(hashedDomain!!.matches(Regex("^cable\\.[a-z2-7]+\\.(com|org|net|info)$")))
        assertEquals(hashedDomain, DomainDerivation.deriveDomainForTunnelId(256))

        // Block Apple-only ID 1 and unallocated 2..255 on local authenticator overrides while permitting 0 and 256..65535
        assertTrue(TunnelConfigManager.isValidTunnelId(0))
        assertFalse(TunnelConfigManager.isValidTunnelId(1))
        assertFalse(TunnelConfigManager.isValidTunnelId(255))
        assertTrue(TunnelConfigManager.isValidTunnelId(256))
        assertTrue(TunnelConfigManager.isValidTunnelId(65535))

        TunnelConfigManager.setCustomTunnelId(512)
        val session = HybridQrGenerator.generateQrSession(operationHint = "mc", supportBleL2cap = false)
        val parsed = HybridQrParser.parse(session.fidoUri)!!
        assertEquals(512, parsed.tunnelServerId)
        assertEquals(setOf(0), parsed.supportedTransports)
    }

    @Test
    fun sec1PointValidation_rejectsOutOfFieldAndOffCurveCoordinates() {
        val (pub, _) = CryptoHelper.generateEcKeyPair()
        assertArrayEquals(
            CryptoHelper.uncompressECKey(pub),
            CryptoHelper.decompressECKey(CryptoHelper.compressECKey(pub))
        )

        // Reject zero X coordinate and prefix mismatch
        assertThrows(IllegalArgumentException::class.java) {
            CryptoHelper.decompressECKey(ByteArray(33).apply { this[0] = 0x02 })
        }
        assertThrows(IllegalArgumentException::class.java) {
            CryptoHelper.decompressECKey(ByteArray(33).apply { this[0] = 0x04; this[32] = 1 })
        }

        // Verify non-residue X coordinates on secp256r1 are rejected rather than silently coerced
        var rejectedOffCurve = 0
        for (xCandidate in 1..32) {
            val encoded = ByteArray(33).apply {
                this[0] = 0x02
                this[32] = xCandidate.toByte()
            }
            val point = runCatching { CryptoHelper.decompressECKey(encoded) }.getOrNull()
            if (point == null) rejectedOffCurve++ else assertEquals(65, point.size)
        }
        assertTrue(rejectedOffCurve > 0)
    }

    @Test
    fun eidAndNoiseKnpsk0_completeDualEndHandshakeAndIsolateCandidateFailures() {
        val qrSession = HybridQrGenerator.generateQrSession(operationHint = "ga", supportBleL2cap = true)
        val parsedQr = HybridQrParser.parse(qrSession.fidoUri)!!

        val eidKey = CryptoHelper.hkdf(parsedQr.secret, ByteArray(0), byteArrayOf(1, 0, 0, 0), 64)
        val routingId = byteArrayOf(0x0A, 0x0B, 0x0C)
        val advertSeed = CryptoHelper.generateSeed(routingId, domainId = 256)
        val eid = CryptoHelper.generateEid(eidKey, advertSeed)

        // Append extended BLE L2CAP PSM suffix alongside an unknown future CBOR key per PXP v1.0 §5.4.1 & §6.1.2
        val suffix = CtapCodec.SimpleCbor.write(mapOf(1L to 0x0085L, 42L to true))
        val extendedServiceData = eid + suffix

        val decryptedAdvert = CryptoHelper.trialDecryptEid(eidKey, extendedServiceData)!!
        assertArrayEquals(advertSeed, decryptedAdvert.plaintext)
        assertArrayEquals(routingId, decryptedAdvert.routingId)
        assertEquals(256, decryptedAdvert.encodedTunnelServerDomain)
        assertEquals(0x0085, decryptedAdvert.serverPsm)

        // Reject tampered HMAC tag or non-zero reserved flags byte (byte 0)
        val tamperedTag = eid.copyOf().apply { this[19] = (this[19].toInt() xor 0x01).toByte() }
        assertNull(CryptoHelper.trialDecryptEid(eidKey, tamperedTag))
        val nonZeroFlagSeed = advertSeed.copyOf().apply { this[0] = 0x01 }
        assertNull(CryptoHelper.trialDecryptEid(eidKey, CryptoHelper.generateEid(eidKey, nonZeroFlagSeed)))

        // Derive Noise PSK strictly from the 16-byte decrypted advertPlaintext (not 20B EID or extended suffix)
        val authPsk = CryptoHelper.hkdf(parsedQr.secret, advertSeed, byteArrayOf(3, 0, 0, 0), 32)
        val clientPsk = CryptoHelper.hkdf(qrSession.qrSecret, decryptedAdvert.plaintext, byteArrayOf(3, 0, 0, 0), 32)
        assertArrayEquals(authPsk, clientPsk)

        val authNoise = NoiseSession(CryptoHelper.decompressECKey(parsedQr.publicKey)).apply {
            initializeHandshake(authPsk)
        }
        val clientNoise = ClientNoiseSession(
            identityPrivateKey = qrSession.identityPrivateKey,
            uncompressedIdentityPubKey = qrSession.uncompressedIdentityPublicKey
        )

        val clientHello = clientNoise.startHandshakeAndBuildClientHello(clientPsk)
        assertEquals(81, clientHello.size)

        // Verify unauthenticated noise on one candidate transport does not taint responder state for the real peer
        val corruptedHello = clientHello.copyOf().apply { this[80] = (this[80].toInt() xor 0xFF).toByte() }
        assertThrows(GeneralSecurityException::class.java) {
            authNoise.processClientHelloAndGenerateServerHello(corruptedHello)
        }
        assertFalse(authNoise.isHandshakeComplete)

        val serverHello = authNoise.processClientHelloAndGenerateServerHello(clientHello)
        assertEquals(81, serverHello.size)
        clientNoise.processServerHello(serverHello)
        assertTrue(authNoise.isHandshakeComplete)
        assertTrue(clientNoise.isHandshakeComplete)

        // Verify bidirectional transport encryption keeps GCM counters aligned across 0x02 update and 0x01 CTAP frames
        val updateFrame = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(emptyMap<Long, Any>())
        assertArrayEquals(updateFrame, authNoise.decrypt(clientNoise.encrypt(updateFrame)))

        val ctapReq = byteArrayOf(0x01, 0x04)
        assertArrayEquals(ctapReq, authNoise.decrypt(clientNoise.encrypt(ctapReq)))

        val ctapResp = byteArrayOf(0x01, 0x00)
        assertArrayEquals(ctapResp, clientNoise.decrypt(authNoise.encrypt(ctapResp)))
    }

    @Test
    fun noiseCrypter_acceptsArbitraryValidAeadPaddingUpTo256BytesAndRejectsEmptyPlaintext() {
        val keyA = ByteArray(32) { (it + 1).toByte() }
        val keyB = ByteArray(32) { (it + 0x41).toByte() }
        val tx = NoiseCrypter(rKey = keyA, wKey = keyB)
        val rx = NoiseCrypter(rKey = keyB, wKey = keyA)

        // Counter 0: standard 32-byte block padding emitted by NoiseCrypter.encrypt
        val msg0 = byteArrayOf(0x01, 0x02)
        assertArrayEquals(msg0, rx.decrypt(tx.encrypt(msg0)))

        // Counter 1: non-32-byte total size (13B) with non-zero padding bytes per PXP v1.0 §6.2 receiver rules
        val unaligned = byteArrayOf(0x01, 10, 20, 30, 40, 7, 7, 7, 7, 7, 7, 7, 0x07)
        val ct1 = CryptoHelper.aesGcm(
            Cipher.ENCRYPT_MODE,
            keyB,
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            unaligned
        )
        assertArrayEquals(byteArrayOf(0x01, 10, 20, 30, 40), rx.decrypt(ct1))

        // Counter 2: maximum 256-byte padding (1B shutdown payload + 255B non-zero pad + 0xFF padLen byte)
        val maxPadded = ByteArray(257) { 0x5A }.apply {
            this[0] = 0x00
            this[lastIndex] = 0xFF.toByte()
        }
        val ct2 = CryptoHelper.aesGcm(
            Cipher.ENCRYPT_MODE,
            keyB,
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2),
            maxPadded
        )
        assertArrayEquals(byteArrayOf(0x00), rx.decrypt(ct2))

        // Counter 3: reject 0-byte unpadded payload (32B block declaring 32B padding via trailing 0x1F)
        val emptyPayloadBlock = ByteArray(32).apply { this[lastIndex] = 0x1F }
        val ct3 = CryptoHelper.aesGcm(
            Cipher.ENCRYPT_MODE,
            keyB,
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3),
            emptyPayloadBlock
        )
        assertThrows(GeneralSecurityException::class.java) {
            rx.decrypt(ct3)
        }
    }

    @Test
    fun hybridQrParser_enforcesBoundedAsciiDigitsOnCurveKey0AndNegativeGreaseKeys() {
        val (pub, _) = CryptoHelper.generateEcKeyPair()
        val compressedPub = CryptoHelper.compressECKey(pub)
        val secret = ByteArray(16) { (it + 0x21).toByte() }
        val baseMap = mapOf<Long, Any>(
            0L to compressedPub,
            1L to secret,
            2L to DomainDerivation.NUM_ASSIGNED_DOMAINS
        )
        val validDigits = HybridQrGenerator.encodeDigitPayload(CtapCodec.SimpleCbor.write(baseMap))

        // Normalize mixed-case ASCII FIDO:/ prefixes while rejecting authority slashes, empty payloads, and non-ASCII lookalikes
        assertEquals("FIDO:/$validDigits", HybridQrParser.normalizeUri("fido:/$validDigits"))
        assertEquals("FIDO:/$validDigits", HybridQrParser.normalizeUri("FiDo:/$validDigits"))
        assertNull(HybridQrParser.normalizeUri("FIDO:/"))
        assertNull(HybridQrParser.normalizeUri("FIDO://$validDigits"))
        assertNull(HybridQrParser.normalizeUri("F\u0130DO:/$validDigits"))

        // Reject leading signs and non-ASCII Unicode digits accepted by String.toLongOrNull() per PXP v1.0 §5.1
        for (badPayload in listOf(
            "+${validDigits.substring(1)}",
            "-0000000000000000",
            "+00",
            "-00",
            "\uFF10\uFF10\uFF10"
        )) {
            assertNull(HybridQrParser.normalizeUri("FIDO:/$badPayload"))
            assertNull(HybridQrParser.parse("FIDO:/$badPayload"))
        }

        // Enforce 4096-digit main-thread DoS ceiling on exported BROWSABLE intents
        assertNotNull(HybridQrParser.normalizeUri("FIDO:/" + "0".repeat(4096)))
        assertNull(HybridQrParser.normalizeUri("FIDO:/" + "0".repeat(4097)))
        assertNull(HybridQrParser.parse("FIDO:/" + "0".repeat(4097)))

        // Reject invalid modulo-17 digit remainders and out-of-range uint56 / trailing chunk values per PXP v1.0 §5.1
        for (badRemainder in listOf(1, 2, 4, 6, 7, 9, 11, 12, 14, 16)) {
            assertNull(HybridQrParser.parse("FIDO:/" + "0".repeat(badRemainder)))
        }
        assertNull(HybridQrParser.parse("FIDO:/99999999999999999"))
        assertNull(HybridQrParser.parse("FIDO:/256"))

        // Reject uncompressed, truncated, bad-prefix, and off-curve Key 0 points synchronously before session setup
        val offCurvePub = (1..32).map { x ->
            ByteArray(33).apply {
                this[0] = 0x02
                this[32] = x.toByte()
            }
        }.first { candidate ->
            runCatching { CryptoHelper.decompressECKey(candidate) }.isFailure
        }
        for (malformedKey in listOf(
            CryptoHelper.uncompressECKey(pub),
            compressedPub.copyOf(32),
            compressedPub.copyOf().apply { this[0] = 0x04 },
            offCurvePub
        )) {
            val badKeyCbor = CtapCodec.SimpleCbor.write(baseMap + (0L to malformedKey))
            assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(badKeyCbor)))
        }

        // Preserve extensibility for negative (< -256) and positive (> 255) GREASE integer keys per PXP v1.0 §5.3.1
        val greaseCbor = CtapCodec.SimpleCbor.write(
            baseMap + mapOf(
                -65535L to "grease_neg",
                -257L to 0L,
                256L to byteArrayOf(1),
                65535L to true
            )
        )
        val greaseParsed = HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(greaseCbor))
        assertNotNull(greaseParsed)
        assertArrayEquals(compressedPub, greaseParsed!!.publicKey)
        assertArrayEquals(secret, greaseParsed.secret)
    }
}