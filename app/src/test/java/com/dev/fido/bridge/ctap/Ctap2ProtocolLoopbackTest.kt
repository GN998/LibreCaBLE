package com.dev.fido.bridge.ctap

import android.app.Application
import com.dev.fido.bridge.client.ctap.ClientCtapCodec
import com.dev.fido.bridge.core.ctap.AuthenticatorInfo
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.codec.CtapCodecException
import com.dev.fido.bridge.core.ctap.model.CredentialDescriptor
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.CtapStatus
import com.dev.fido.bridge.core.ctap.model.PrfExtensionInput
import com.dev.fido.bridge.core.ctap.model.PrfExtensionOutput
import com.dev.fido.bridge.core.ctap.model.PrfValues
import com.dev.fido.bridge.core.security.CryptoUtils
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
import org.robolectric.annotation.Config

/**
 * JVM regression tests for dual-end CTAP 2.3 CBOR encoding/decoding, status codes, and authenticatorData invariants.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class Ctap2ProtocolLoopbackTest {

    private val defaultGetInfoBytes = CtapCodec.SimpleCbor.write(AuthenticatorInfo.toCborMap())
    private val sampleHash = ByteArray(32) { (it + 1).toByte() }
    private val sampleCredId = ByteArray(16) { (it + 0x20).toByte() }

    private fun buildAttestedAuthData(
        rpId: String = "example.com",
        flags: Int = 0x45,
        credId: ByteArray = sampleCredId,
        trailingBytes: ByteArray = ByteArray(0)
    ): ByteArray {
        val rpIdHash = CryptoUtils.sha256(rpId.toByteArray(Charsets.UTF_8))
        val signCount = byteArrayOf(0, 0, 0, 1)
        val aaguid = ByteArray(16) { 0xAA.toByte() }
        val credLen = byteArrayOf(
            ((credId.size ushr 8) and 0xFF).toByte(),
            (credId.size and 0xFF).toByte()
        )
        val coseKey = CtapCodec.SimpleCbor.write(
            mapOf(
                1L to 2L,
                3L to -7L,
                -1L to 1L,
                -2L to ByteArray(32) { 1 },
                -3L to ByteArray(32) { 2 }
            )
        )
        return rpIdHash + byteArrayOf(flags.toByte()) + signCount + aaguid + credLen + credId + coseKey + trailingBytes
    }

    private fun buildAssertionAuthData(
        rpId: String = "example.com",
        flags: Int = 0x05
    ): ByteArray {
        val rpIdHash = CryptoUtils.sha256(rpId.toByteArray(Charsets.UTF_8))
        return rpIdHash + byteArrayOf(flags.toByte()) + byteArrayOf(0, 0, 0, 2)
    }

    @Test
    fun makeCredentialAndGetAssertion_roundTripBetweenClientAndAuthenticatorCodecs() {
        val salt1 = ByteArray(32) { 0x31 }
        val prfOutBytes = ByteArray(32) { 0x77 }

        // 1. MakeCredential request & response (PRF unsignedExtensionOutputs at Key 6)
        val mcReq = Ctap2Request.MakeCredential(
            clientDataHash = sampleHash,
            rpId = "example.com",
            rpName = "Example",
            userId = byteArrayOf(1, 2, 3, 4),
            userName = "alice",
            userDisplayName = "Alice",
            pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L)),
            prf = PrfExtensionInput(eval = PrfValues(first = salt1)),
            residentKey = "required",
            userVerification = "required"
        )
        val negotiatedMc = ClientCtapCodec.encodeRequest(mcReq, defaultGetInfoBytes)
        val decodedMc = CtapCodec.decodeRequest(negotiatedMc.payload) as Ctap2Request.MakeCredential
        assertEquals("example.com", decodedMc.rpId)
        assertEquals(true, decodedMc.options?.get("rk"))
        assertEquals(true, decodedMc.options?.get("uv"))
        assertArrayEquals(salt1, decodedMc.prf?.eval?.first)

        val rawMcResp = CtapCodec.encodeResponse(
            Ctap2Response.MakeCredentialResponse(
                fmt = "none",
                authData = buildAttestedAuthData(),
                attStmt = emptyMap<String, Any>(),
                prf = PrfExtensionOutput(enabled = true, results = PrfValues(first = prfOutBytes))
            )
        )
        val clientMcResp = ClientCtapCodec.decodeResponse(
            commandByte = 0x01.toByte(),
            rawResponse = rawMcResp,
            negotiated = negotiatedMc
        ) as Ctap2Response.MakeCredentialResponse
        assertTrue(clientMcResp.rk)
        assertArrayEquals(sampleCredId, clientMcResp.credentialId)
        assertEquals(true, clientMcResp.prf?.enabled)
        assertArrayEquals(prfOutBytes, clientMcResp.prf?.results?.first)

        // 2. GetAssertion request & response (PRF unsignedExtensionOutputs at Key 8)
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(sampleCredId)
        val gaReq = Ctap2Request.GetAssertion(
            rpId = "example.com",
            clientDataHash = sampleHash,
            allowList = listOf(CredentialDescriptor("public-key", sampleCredId)),
            userVerification = "required",
            prf = PrfExtensionInput(evalByCredential = mapOf(credIdB64 to PrfValues(first = salt1)))
        )
        val negotiatedGa = ClientCtapCodec.encodeRequest(gaReq, defaultGetInfoBytes)
        val decodedGa = CtapCodec.decodeRequest(negotiatedGa.payload) as Ctap2Request.GetAssertion
        assertArrayEquals(salt1, decodedGa.prf?.evalByCredential?.get(credIdB64)?.first)

        val rawGaResp = CtapCodec.encodeResponse(
            Ctap2Response.GetAssertionResponse(
                credentialId = sampleCredId,
                authenticatorData = buildAssertionAuthData(),
                signature = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01),
                userHandle = byteArrayOf(9, 9),
                userSelected = true,
                prf = PrfExtensionOutput(results = PrfValues(first = prfOutBytes))
            )
        )
        val clientGaResp = ClientCtapCodec.decodeResponse(
            commandByte = 0x02.toByte(),
            rawResponse = rawGaResp,
            negotiated = negotiatedGa
        ) as Ctap2Response.GetAssertionResponse
        assertArrayEquals(sampleCredId, clientGaResp.credentialId)
        assertTrue(clientGaResp.userSelected)
        assertArrayEquals(prfOutBytes, clientGaResp.prf?.results?.first)
    }

    @Test
    fun authenticatorCtapCodec_enforcesCtap23OptionPinUvAndParameterStatusCodes() {
        // MakeCredential with options.up = false MUST fail with 0x2C (ERR_INVALID_OPTION) per CTAP 2.3 §6.1.2 Step 5
        val mcUpFalse = byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(
            mapOf(
                1L to sampleHash,
                2L to mapOf("id" to "example.com"),
                3L to mapOf("id" to byteArrayOf(1)),
                4L to listOf(mapOf("type" to "public-key", "alg" to -7L)),
                7L to mapOf("up" to false)
            )
        )
        val mcUpEx = assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(mcUpFalse) }
        assertEquals(CtapStatus.ERR_INVALID_OPTION, mcUpEx.statusCode)

        // MakeCredential with no supported COSE algorithm MUST fail with 0x26 (ERR_UNSUPPORTED_ALGORITHM) per CTAP 2.3 §6.1.2 Step 3
        val mcUnsupportedAlg = byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(
            mapOf(
                1L to sampleHash,
                2L to mapOf("id" to "example.com"),
                3L to mapOf("id" to byteArrayOf(1)),
                4L to listOf(mapOf("type" to "public-key", "alg" to -999999L))
            )
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_ALGORITHM,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(mcUnsupportedAlg) }.statusCode
        )

        // GetAssertion with options.rk MUST fail with 0x2B (ERR_UNSUPPORTED_OPTION) per CTAP 2.3 §6.2.2 Step 4.4
        val gaWithRk = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(
                1L to "example.com",
                2L to sampleHash,
                5L to mapOf("rk" to true)
            )
        )
        val gaRkEx = assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(gaWithRk) }
        assertEquals(CtapStatus.ERR_UNSUPPORTED_OPTION, gaRkEx.statusCode)

        // GetAssertion with options.up = false MUST parse cleanly for silent pre-flight interception
        val gaSilent = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(
                1L to "example.com",
                2L to sampleHash,
                5L to mapOf("up" to false)
            )
        )
        val parsedSilent = CtapCodec.decodeRequest(gaSilent) as Ctap2Request.GetAssertion
        assertFalse(parsedSilent.userPresence)

        // pinUvAuthParam without pinUvAuthProtocol MUST return 0x14; unsupported protocol MUST return 0x02 in Step 2
        // even when options["uv"] = true is also present (never misclassifying as 0x2C option conflict)
        val gaMissingPinProto = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to sampleHash, 6L to byteArrayOf(1, 2))
        )
        assertEquals(
            CtapStatus.ERR_MISSING_PARAMETER,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(gaMissingPinProto) }.statusCode
        )
        val gaUnsupportedPinProto = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(
                1L to "example.com",
                2L to sampleHash,
                5L to mapOf("uv" to true),
                6L to byteArrayOf(1, 2),
                7L to 2L
            )
        )
        assertEquals(
            CtapStatus.ERR_INVALID_PARAMETER,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(gaUnsupportedPinProto) }.statusCode
        )

        // Invalid clientDataHash length (0x03) and malformed rpId injection/IPv4 literal (0x02)
        val badHashLen = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to ByteArray(16))
        )
        assertEquals(
            CtapStatus.ERR_INVALID_LENGTH,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(badHashLen) }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_INVALID_PARAMETER,
            assertThrows(CtapCodecException::class.java) {
                Ctap2Request.GetAssertion(
                    rpId = "192.168.1.1",
                    clientDataHash = sampleHash,
                    userVerification = "preferred"
                )
            }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_INVALID_PARAMETER,
            assertThrows(CtapCodecException::class.java) {
                Ctap2Request.GetAssertion(
                    rpId = "evil.com/path",
                    clientDataHash = sampleHash,
                    userVerification = "preferred"
                )
            }.statusCode
        )
    }

    @Test
    fun clientCtapCodec_negotiatesPeerCapabilitiesAndValidatesAuthDataInvariants() {
        // Peer without rk, uv, or prf capabilities
        val minimalPeerGetInfo = CtapCodec.SimpleCbor.write(
            mapOf(
                1L to listOf("FIDO_2_0"),
                3L to ByteArray(16),
                4L to mapOf("rk" to false, "uv" to false)
            )
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.encodeRequest(
                    Ctap2Request.GetAssertion("example.com", sampleHash, userVerification = "required"),
                    minimalPeerGetInfo
                )
            }.statusCode
        )

        // Omit PRF extension when unadvertised by peer so hardware security keys never hit 5-level CBOR depth
        val gaWithPrf = Ctap2Request.GetAssertion(
            rpId = "example.com",
            clientDataHash = sampleHash,
            userVerification = "preferred",
            prf = PrfExtensionInput(eval = PrfValues(first = ByteArray(32) { 1 }))
        )
        val negotiatedNoPrf = ClientCtapCodec.encodeRequest(gaWithPrf, minimalPeerGetInfo)
        val decodedNoPrf = CtapCodec.decodeRequest(negotiatedNoPrf.payload) as Ctap2Request.GetAssertion
        assertNull(decodedNoPrf.prf)

        // Preserve empty {"prf": {}} during MakeCredential when peer supports PRF to trigger hmac-secret creation
        val mcEmptyPrf = Ctap2Request.MakeCredential(
            clientDataHash = sampleHash,
            rpId = "example.com",
            rpName = "Example",
            userId = byteArrayOf(1),
            userName = "u",
            userDisplayName = "U",
            pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L)),
            prf = PrfExtensionInput()
        )
        val negotiatedEmptyPrf = ClientCtapCodec.encodeRequest(mcEmptyPrf, defaultGetInfoBytes)
        val decodedEmptyPrf = CtapCodec.decodeRequest(negotiatedEmptyPrf.payload) as Ctap2Request.MakeCredential
        assertNotNull(decodedEmptyPrf.prf)

        // Reject rpIdHash mismatch, illegal backup state (BE=0, BS=1 -> 0x10), missing UV (0x2B), and trailing bytes
        val negotiatedUvReq = ClientCtapCodec.encodeRequest(
            Ctap2Request.GetAssertion("example.com", sampleHash, userVerification = "required"),
            defaultGetInfoBytes
        )
        val sig = byteArrayOf(1, 2, 3)

        val wrongRpResp = CtapCodec.encodeResponse(
            Ctap2Response.GetAssertionResponse(sampleCredId, buildAssertionAuthData(rpId = "other.com"), sig)
        )
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x02.toByte(), wrongRpResp, negotiatedUvReq)
        }

        val badBackupFlagsResp = CtapCodec.encodeResponse(
            Ctap2Response.GetAssertionResponse(sampleCredId, buildAssertionAuthData(flags = 0x15), sig)
        )
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x02.toByte(), badBackupFlagsResp, negotiatedUvReq)
        }

        val missingUvResp = CtapCodec.encodeResponse(
            Ctap2Response.GetAssertionResponse(sampleCredId, buildAssertionAuthData(flags = 0x01), sig)
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.decodeResponse(0x02.toByte(), missingUvResp, negotiatedUvReq)
            }.statusCode
        )

        val trailingBytesMcResp = CtapCodec.encodeResponse(
            Ctap2Response.MakeCredentialResponse(
                fmt = "none",
                authData = buildAttestedAuthData(trailingBytes = byteArrayOf(0x00)),
                attStmt = emptyMap<String, Any>()
            )
        )
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x01.toByte(), trailingBytesMcResp, negotiatedEmptyPrf)
        }
    }

    @Test
    fun simpleCbor_enforcesCanonicalKeyOrderMinimalIntegersDuplicateKeysAndDepthLimits() {
        // Canonical CBOR orders keys bytewise: shorter text string "b" (0x61 0x62) precedes "aa" (0x62 0x61 0x61)
        val encodedMap = CtapCodec.SimpleCbor.write(linkedMapOf("aa" to 1L, "b" to 2L))
        assertArrayEquals(
            byteArrayOf(
                0xA2.toByte(),
                0x61, 'b'.code.toByte(), 0x02,
                0x62, 'a'.code.toByte(), 'a'.code.toByte(), 0x01
            ),
            encodedMap
        )

        // Reject non-canonical 2-byte encoding of integer 5 (0x18 0x05) in strict mode, allow in non-strict mode
        assertThrows(CtapCodecException::class.java) {
            CtapCodec.SimpleCbor.read(byteArrayOf(0x18, 0x05), strict = true)
        }
        assertEquals(5L, CtapCodec.SimpleCbor.read(byteArrayOf(0x18, 0x05), strict = false))

        // Reject duplicate map keys {1: true, 1: false} and trailing bytes
        assertThrows(CtapCodecException::class.java) {
            CtapCodec.SimpleCbor.read(byteArrayOf(0xA2.toByte(), 0x01, 0xF5.toByte(), 0x01, 0xF4.toByte()))
        }
        assertThrows(CtapCodecException::class.java) {
            CtapCodec.SimpleCbor.read(byteArrayOf(0xA0.toByte(), 0x00))
        }

        // Reject 6 nested arrays (depth 5 >= maxDepth 5) in strict mode
        val sixNestedArrays = byteArrayOf(
            0x81.toByte(), 0x81.toByte(), 0x81.toByte(), 0x81.toByte(), 0x81.toByte(), 0x80.toByte()
        )
        assertThrows(CtapCodecException::class.java) {
            CtapCodec.SimpleCbor.read(sixNestedArrays, strict = true)
        }
    }
}