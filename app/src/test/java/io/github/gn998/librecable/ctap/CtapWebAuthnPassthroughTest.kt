package io.github.gn998.librecable.ctap

import io.github.gn998.librecable.authenticator.proxy.CtapMapper
import io.github.gn998.librecable.authenticator.qr.HybridQrParser
import io.github.gn998.librecable.authenticator.transport.noise.NoiseSession
import io.github.gn998.librecable.client.ctap.ClientCtapCodec
import io.github.gn998.librecable.client.ctap.ClientWebAuthnAssembler
import io.github.gn998.librecable.client.ctap.WebAuthnDomException
import io.github.gn998.librecable.client.qr.HybridQrGenerator
import io.github.gn998.librecable.client.transport.noise.ClientNoiseSession
import io.github.gn998.librecable.core.ctap.AuthenticatorInfo
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.ctap.codec.CtapCodecException
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import io.github.gn998.librecable.core.ctap.model.PrfExtensionInput
import io.github.gn998.librecable.core.security.CryptoUtils
import io.github.gn998.librecable.core.security.DomainDerivation
import io.github.gn998.librecable.core.security.toFixedLengthBytes
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import io.github.gn998.librecable.core.transport.noise.NoiseCrypter
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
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

@RunWith(RobolectricTestRunner::class)
class CtapWebAuthnPassthroughTest {

    private val defaultGetInfoBytes: ByteArray by lazy {
        CtapCodec.encodeResponse(AuthenticatorInfo.getInfo())
    }

    @Test
    fun makeCredential_preservesUnknownAndPqcAlgorithmsNonStrictAttestationAndAaguid() {
        val rawHash = ByteArray(32) { (it + 1).toByte() }
        val userId = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        // Include an unknown COSE probe (-65535), PQC ML-DSA-65 (-49), and ES256 (-7) with empty {"prf": {}}
        val clientReqJson = JSONObject().apply {
            put("challenge", CryptoUtils.encodeBase64UrlNoPadding(ByteArray(16) { 0x0A }))
            put("rp", JSONObject().put("id", "example.com").put("name", "Example"))
            put("user", JSONObject()
                .put("id", CryptoUtils.encodeBase64UrlNoPadding(userId))
                .put("name", "alice@example.com")
                .put("displayName", "Alice"))
            put("pubKeyCredParams", JSONArray()
                .put(JSONObject().put("type", "public-key").put("alg", -65535))
                .put(JSONObject().put("type", "public-key").put("alg", -49))
                .put(JSONObject().put("type", "public-key").put("alg", -7)))
            put("attestation", "none")
            put("extensions", JSONObject()
                .put("credProps", true)
                .put("prf", JSONObject()))
        }.toString()

        val prepared = ClientWebAuthnAssembler.prepareMakeCredential(
            requestJson = clientReqJson,
            origin = "https://login.example.com",
            providedClientDataHash = rawHash
        )
        // Verify raw browser clientDataHash is forwarded verbatim without re-hashing placeholder clientDataJSON
        assertEquals("{}", String(prepared.clientDataJsonBytes, Charsets.UTF_8))

        val negotiated = ClientCtapCodec.encodeRequest(prepared.ctapRequest, defaultGetInfoBytes)
        val authDecoded = CtapCodec.decodeRequest(negotiated.payload) as Ctap2Request.MakeCredential
        assertArrayEquals(rawHash, authDecoded.clientDataHash)
        // Verify omitted GetInfo Key 10 preserves unknown and post-quantum COSE algorithms end-to-end
        assertEquals(listOf(-65535L, -49L, -7L), authDecoded.pubKeyCredParams.map { it["alg"] })

        val providerCreateJson = JSONObject(CtapMapper.toWebAuthnCreateCredentialJson(authDecoded))
        val authSel = providerCreateJson.getJSONObject("authenticatorSelection")
        // Enforce rk="discouraged" when omitted to protect hardware security key slots, and upgrade UV under alwaysUv
        assertEquals("discouraged", authSel.getString("residentKey"))
        assertFalse(authSel.getBoolean("requireResidentKey"))
        assertEquals("required", authSel.getString("userVerification"))
        // Ignore bare {"prf": {}} probes without evaluation inputs on the authenticator side to avoid YubiKey errors
        assertFalse(providerCreateJson.has("extensions"))
        assertEquals("direct", providerCreateJson.getString("attestation"))
        assertFalse(providerCreateJson.has("attestationFormats"))

        // Build an ML-DSA-65 (kty=7, alg=-49, 1952-byte pub) authData with a non-zero 16-byte AAGUID
        val rpIdHash = CryptoUtils.sha256("example.com".toByteArray(Charsets.UTF_8))
        val aaguid = ByteArray(16) { (it + 0x21).toByte() }
        val credId = ByteArray(32) { (it + 0x51).toByte() }
        val mldsaPub = ByteArray(1952) { (it and 0xFF).toByte() }
        val coseKeyBytes = CtapCodec.SimpleCbor.write(mapOf(1L to 7L, 3L to -49L, -1L to mldsaPub))
        val authData = rpIdHash + byteArrayOf(0x45, 0, 0, 0, 1) + aaguid +
            byteArrayOf(0x00, credId.size.toByte()) + credId + coseKeyBytes

        // Wrap attestationObject with a non-canonical 2-byte CBOR map header (0xB8, 0x03) to verify non-strict provider parsing
        val canonicalAttObj = CtapCodec.SimpleCbor.write(
            mapOf(
                "fmt" to "packed",
                "authData" to authData,
                "attStmt" to mapOf("alg" to -49L, "sig" to byteArrayOf(1, 2, 3, 4))
            )
        )
        val nonCanonicalAttObj = byteArrayOf(0xB8.toByte(), 0x03) + canonicalAttObj.copyOfRange(1, canonicalAttObj.size)
        assertThrows(CtapCodecException::class.java) {
            CtapCodec.SimpleCbor.read(nonCanonicalAttObj, strict = true)
        }

        val providerRespJson = JSONObject().apply {
            put("response", JSONObject().put("attestationObject", CryptoUtils.encodeBase64UrlNoPadding(nonCanonicalAttObj)))
            put("clientExtensionResults", JSONObject().put("prf", JSONObject().put("enabled", true)))
        }.toString()

        val authResp = CtapMapper.parseMakeCredentialResponseJson(providerRespJson)
        val wireResp = CtapCodec.encodeResponse(authResp)
        val clientDecoded = ClientCtapCodec.decodeResponse(0x01, wireResp, negotiated) as Ctap2Response.MakeCredentialResponse

        val finalJson = JSONObject(
            ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                response = clientDecoded,
                clientDataJsonBytes = prepared.clientDataJsonBytes,
                attestationPreference = prepared.attestationPreference,
                credPropsRequested = prepared.credPropsRequested,
                prfRequested = true
            )
        )
        val finalRespObj = finalJson.getJSONObject("response")
        assertEquals(-49L, finalRespObj.getLong("publicKeyAlgorithm"))
        // RFC 9881 ML-DSA-65 SPKI = 22-byte DER header + 1952-byte raw key
        assertEquals(1974, CryptoUtils.decodeBase64Url(finalRespObj.getString("publicKey")).size)
        assertFalse(finalJson.getJSONObject("clientExtensionResults").getJSONObject("credProps").getBoolean("rk"))
        assertTrue(finalJson.getJSONObject("clientExtensionResults").getJSONObject("prf").getBoolean("enabled"))

        // Verify attestation="none" strips fmt/attStmt while retaining the 16-byte AAGUID per WebAuthn L3 §5.1.3
        val clientAttObj = CtapCodec.SimpleCbor.read(
            CryptoUtils.decodeBase64Url(finalRespObj.getString("attestationObject")),
            strict = false
        ) as Map<*, *>
        assertEquals("none", clientAttObj["fmt"])
        assertTrue((clientAttObj["attStmt"] as Map<*, *>).isEmpty())
        val finalAuthData = clientAttObj["authData"] as ByteArray
        assertArrayEquals(aaguid, finalAuthData.copyOfRange(37, 53))
    }

    @Test
    fun getAssertion_handlesFiveLevelPrfNullUserHandleDiscoverableLookupAndCcdEscaping() {
        val credA = ByteArray(16) { (it + 0x10).toByte() }
        val credAB64 = CryptoUtils.encodeBase64UrlNoPadding(credA)
        // Test 0-byte ("") and non-empty PRF evaluation salts under 5-level evalByCredential nesting
        val getReqJson = JSONObject().apply {
            put("rpId", "sub.example.co.uk")
            put("challenge", "Y2hhbGxlbmdl")
            put("allowCredentials", JSONArray().put(JSONObject().put("type", "public-key").put("id", credAB64)))
            put("extensions", JSONObject().put("prf", JSONObject().put(
                "evalByCredential",
                JSONObject().put(credAB64, JSONObject().put("first", "").put("second", "c2FsdDI"))
            )))
        }.toString()

        val prepared = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = getReqJson,
            origin = "https://sub.example.co.uk/login\"test",
            providedClientDataHash = null,
            packageName = "com.example.app"
        )
        // Verify deterministic WebAuthn L3 §5.8.1.1 CCDToString key order and slash/quote escaping
        val ccd = String(prepared.clientDataJsonBytes, Charsets.UTF_8)
        assertEquals(
            "{\"type\":\"webauthn.get\",\"challenge\":\"Y2hhbGxlbmdl\",\"origin\":\"https://sub.example.co.uk/login\\\"test\",\"crossOrigin\":false,\"androidPackageName\":\"com.example.app\"}",
            ccd
        )

        // Verify ClientCtapCodec omits PRF extension when talking to a legacy hardware key without "prf" in GetInfo
        val legacyInfoBytes = CtapCodec.SimpleCbor.write(
            AuthenticatorInfo.toCborMap(AuthenticatorInfo.getInfo().copy(extensions = emptyList()))
        )
        val legacyNegotiated = ClientCtapCodec.encodeRequest(prepared.ctapRequest, legacyInfoBytes)
        val legacyDecoded = CtapCodec.decodeRequest(legacyNegotiated.payload) as Ctap2Request.GetAssertion
        assertNull(legacyDecoded.prf)

        // Verify full 5-level evalByCredential round-trip when peer advertises "prf", mapping solely to prfAlreadyHashed on Android
        val negotiated = ClientCtapCodec.encodeRequest(prepared.ctapRequest, defaultGetInfoBytes)
        val authDecoded = CtapCodec.decodeRequest(negotiated.payload) as Ctap2Request.GetAssertion
        val expectedFirstHash = CryptoUtils.sha256("WebAuthn PRF\u0000".toByteArray(Charsets.UTF_8))
        assertArrayEquals(expectedFirstHash, authDecoded.prf!!.evalByCredential!![credAB64]!!.first)

        val mappedGetJson = JSONObject(CtapMapper.toWebAuthnGetCredentialJson(authDecoded))
        assertTrue(mappedGetJson.getJSONObject("extensions").has("prfAlreadyHashed"))

        // Verify JSONObject.NULL userHandle from non-discoverable hardware keys is not coerced into literal "null" bytes
        val rpIdHash = CryptoUtils.sha256("sub.example.co.uk".toByteArray(Charsets.UTF_8))
        val authData = rpIdHash + byteArrayOf(0x05, 0, 0, 0, 9)
        val prfOutFirst = ByteArray(32) { 0x77 }
        val providerAssertJson = JSONObject().apply {
            put("id", credAB64)
            put("rawId", credAB64)
            put("response", JSONObject()
                .put("authenticatorData", CryptoUtils.encodeBase64UrlNoPadding(authData))
                .put("signature", CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(0x30, 0x06, 1, 2, 3, 4, 5, 6)))
                .put("userHandle", JSONObject.NULL))
            put("clientExtensionResults", JSONObject().put("prf", JSONObject().put(
                "results",
                JSONObject().put("first", CryptoUtils.encodeBase64UrlNoPadding(prfOutFirst))
            )))
        }.toString()

        val parsedAssert = CtapMapper.parseAssertionResponseJson(providerAssertJson, authDecoded.allowList)
        assertNull(parsedAssert.userHandle)
        assertFalse(parsedAssert.userSelected)

        val clientAssert = ClientCtapCodec.decodeResponse(
            0x02,
            CtapCodec.encodeResponse(parsedAssert),
            negotiated
        ) as Ctap2Response.GetAssertionResponse
        val finalAssertJson = JSONObject(
            ClientWebAuthnAssembler.buildGetAssertionResponseJson(
                response = clientAssert,
                clientDataJsonBytes = prepared.clientDataJsonBytes,
                fallbackAllowList = authDecoded.allowList,
                prfRequested = true
            )
        )
        assertFalse(finalAssertJson.getJSONObject("response").has("userHandle"))
        assertFalse(finalAssertJson.getJSONObject("clientExtensionResults").has("prfAlreadyHashed"))
        assertArrayEquals(
            prfOutFirst,
            CryptoUtils.decodeBase64Url(
                finalAssertJson.getJSONObject("clientExtensionResults")
                    .getJSONObject("prf")
                    .getJSONObject("results")
                    .getString("first")
            )
        )

        // Verify empty allowList is omitted in WebAuthn JSON and marks userSelected=true on discoverable response
        val discoverableReq = authDecoded.copy(allowList = emptyList(), prf = PrfExtensionInput())
        val discoverableJson = JSONObject(CtapMapper.toWebAuthnGetCredentialJson(discoverableReq))
        assertFalse(discoverableJson.has("allowCredentials"))
        assertFalse(discoverableJson.has("extensions"))
        assertTrue(CtapMapper.parseAssertionResponseJson(providerAssertJson, discoverableReq.allowList).userSelected)

        // Reject unallowed or padded Base64URL keys in client prf.evalByCredential per WebAuthn L3 §10.1.4
        val badPrfJson = JSONObject(getReqJson).apply {
            getJSONObject("extensions").getJSONObject("prf")
                .put("evalByCredential", JSONObject().put("unallowed_id", JSONObject().put("first", "")))
        }.toString()
        assertThrows(WebAuthnDomException::class.java) {
            ClientWebAuthnAssembler.prepareGetAssertion(badPrfJson, "https://sub.example.co.uk", null)
        }
    }

    @Test
    fun securityAndCtapGuardrails_enforceRpIdHashLengthsOptionCodesAndAuthDataLayout() {
        val validHash = ByteArray(32) { 1 }

        // Enforce canonical lowercase domain syntax at Ctap2Model boundary to block privileged origin injection
        for (badRpId in listOf("", "Example.com", "example.com/evil", "example.com:443", "192.168.1.1", "-bad.com", "bad-.com")) {
            val ex = assertThrows(CtapCodecException::class.java) {
                Ctap2Request.GetAssertion(rpId = badRpId, clientDataHash = validHash, userVerification = "preferred")
            }
            assertEquals(CtapStatus.ERR_INVALID_PARAMETER, ex.statusCode)
        }

        // Enforce 32-byte clientDataHash on both Authenticator CBOR and Client privileged hash entrypoints
        val shortHashReq = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to ByteArray(31))
        )
        assertEquals(
            CtapStatus.ERR_INVALID_LENGTH,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(shortHashReq) }.statusCode
        )
        assertThrows(IllegalArgumentException::class.java) {
            ClientWebAuthnAssembler.prepareGetAssertion(
                """{"rpId":"example.com","challenge":"AAAA"}""",
                "https://example.com",
                ByteArray(16)
            )
        }

        // Enforce CTAP 2.3 up=false asymmetry: 0x2C on MakeCredential vs silent pre-flight flag on GetAssertion
        val baseMcMap = mapOf(
            1L to validHash,
            2L to mapOf("id" to "example.com"),
            3L to mapOf("id" to byteArrayOf(1), "name" to "u"),
            4L to listOf(mapOf("type" to "public-key", "alg" to -7L))
        )
        val mcUpFalse = byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(baseMcMap + (7L to mapOf("up" to false)))
        assertEquals(
            CtapStatus.ERR_INVALID_OPTION,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(mcUpFalse) }.statusCode
        )

        // Normalize and forward MakeCredential attestationFormatsPreference (0x0B) per CTAP 2.3 §6.1.2 Step 19
        fun decodeAndMapMc(attFormats: Any): Pair<Ctap2Request.MakeCredential, JSONObject> {
            val req = CtapCodec.decodeRequest(
                byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(baseMcMap + (11L to attFormats))
            ) as Ctap2Request.MakeCredential
            return req to JSONObject(CtapMapper.toWebAuthnCreateCredentialJson(req))
        }
        val (emptyFmtReq, emptyFmtJson) = decodeAndMapMc(emptyList<String>())
        assertNull(emptyFmtReq.attestationFormats)
        assertEquals("direct", emptyFmtJson.getString("attestation"))
        assertFalse(emptyFmtJson.has("attestationFormats"))

        val (_, noneFmtJson) = decodeAndMapMc(listOf("none"))
        assertEquals("none", noneFmtJson.getString("attestation"))
        assertFalse(noneFmtJson.has("attestationFormats"))

        val (_, directFmtJson) = decodeAndMapMc(listOf("packed", "fido-u2f"))
        assertEquals("direct", directFmtJson.getString("attestation"))
        assertEquals(
            listOf("packed", "fido-u2f"),
            directFmtJson.getJSONArray("attestationFormats").let { arr -> List(arr.length()) { idx -> arr.getString(idx) } }
        )
        assertEquals(
            CtapStatus.ERR_CBOR_UNEXPECTED_TYPE,
            assertThrows(CtapCodecException::class.java) { decodeAndMapMc(listOf(1L)) }.statusCode
        )

        val gaUpFalse = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to validHash, 5L to mapOf("up" to false))
        )
        assertFalse((CtapCodec.decodeRequest(gaUpFalse) as Ctap2Request.GetAssertion).userPresence)

        // Reject "rk" in GetAssertion with 0x2B and prioritize Step 2 pinUvAuthProtocol errors (0x14 / 0x02) over 0x2C
        val gaWithRk = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to validHash, 5L to mapOf("rk" to true))
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(gaWithRk) }.statusCode
        )

        val pinMissingProto = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "example.com", 2L to validHash, 6L to byteArrayOf(1, 2))
        )
        assertEquals(
            CtapStatus.ERR_MISSING_PARAMETER,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(pinMissingProto) }.statusCode
        )

        val pinUnsupportedWithUv = byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(
            baseMcMap + mapOf(7L to mapOf("uv" to true), 8L to byteArrayOf(1, 2), 9L to 1L)
        )
        assertEquals(
            CtapStatus.ERR_INVALID_PARAMETER,
            assertThrows(CtapCodecException::class.java) { CtapCodec.decodeRequest(pinUnsupportedWithUv) }.statusCode
        )

        // Enforce WebAuthn L3 §6.1 client authData checks: rpIdHash, BE=0/BS=1 (0x10), UP/UV flags, and credId <= 1023B
        val expectedRpHash = CryptoUtils.sha256("example.com".toByteArray(Charsets.UTF_8))
        val negotiatedGa = ClientCtapCodec.NegotiatedCommand(
            payload = byteArrayOf(0x02),
            expectedRpIdHash = expectedRpHash,
            requireUp = true,
            requireUv = true
        )
        fun wrapGaResponse(authData: ByteArray): ByteArray =
            byteArrayOf(CtapStatus.SUCCESS) + CtapCodec.SimpleCbor.write(
                mapOf(2L to authData, 3L to byteArrayOf(0x01))
            )

        // Impossible backup state BE=0, BS=1 (0x15 = UP|UV|BS)
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x02, wrapGaResponse(expectedRpHash + byteArrayOf(0x15, 0, 0, 0, 0)), negotiatedGa)
        }
        // Wrong rpIdHash
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x02, wrapGaResponse(ByteArray(32) + byteArrayOf(0x05, 0, 0, 0, 0)), negotiatedGa)
        }
        // Missing required UV flag (0x01 = UP only) -> ERR_UNSUPPORTED_OPTION (0x2B)
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.decodeResponse(0x02, wrapGaResponse(expectedRpHash + byteArrayOf(0x01, 0, 0, 0, 0)), negotiatedGa)
            }.statusCode
        )
        // Credential ID > 1023 bytes (1024 = 0x0400) in MakeCredential
        val oversizedMcAuthData = expectedRpHash + byteArrayOf(0x45, 0, 0, 0, 0) + ByteArray(16) +
            byteArrayOf(0x04, 0x00) + ByteArray(1024) + CtapCodec.SimpleCbor.write(mapOf(1L to 2L, 3L to -7L))
        val oversizedMcResp = byteArrayOf(CtapStatus.SUCCESS) + CtapCodec.SimpleCbor.write(
            mapOf(1L to "none", 2L to oversizedMcAuthData, 3L to emptyMap<String, Any>())
        )
        assertThrows(CtapCodecException::class.java) {
            ClientCtapCodec.decodeResponse(0x01, oversizedMcResp, negotiatedGa)
        }

        // Reject container-typed (array/map) CBOR map keys in both strict and non-strict modes to prevent hash-collision DoS
        val listKeyCbor = byteArrayOf(0xA1.toByte(), 0x81.toByte(), 0x01, 0x01)
        val mapKeyCbor = byteArrayOf(0xA1.toByte(), 0xA0.toByte(), 0x01)
        for (containerKeyPayload in listOf(listKeyCbor, mapKeyCbor)) {
            for (strictMode in listOf(true, false)) {
                assertEquals(
                    CtapStatus.ERR_INVALID_CBOR,
                    assertThrows(CtapCodecException::class.java) {
                        CtapCodec.SimpleCbor.read(containerKeyPayload, strict = strictMode)
                    }.statusCode
                )
            }
        }
    }

    @Test
    fun prfPhaseIsolation_omitsDisabledRegistrationAndStripsAssertionEnabledLeak() {
        val rpIdHash = CryptoUtils.sha256("example.com".toByteArray(Charsets.UTF_8))
        val credId = ByteArray(16) { (it + 1).toByte() }
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(credId)
        val coseKeyBytes = CtapCodec.SimpleCbor.write(
            mapOf(1L to 1L, 3L to -8L, -1L to 6L, -2L to ByteArray(32) { 2 })
        )
        val mcAuthData = rpIdHash + byteArrayOf(0x45, 0, 0, 0, 1) + ByteArray(16) +
            byteArrayOf(0x00, credId.size.toByte()) + credId + coseKeyBytes
        val attObjB64 = CryptoUtils.encodeBase64UrlNoPadding(
            CtapCodec.SimpleCbor.write(
                mapOf("fmt" to "none", "authData" to mcAuthData, "attStmt" to emptyMap<String, Any>())
            )
        )
        val negotiatedMc = ClientCtapCodec.NegotiatedCommand(
            payload = byteArrayOf(0x01),
            expectedRpIdHash = rpIdHash,
            requireUp = true,
            requireUv = true
        )

        // Omit CTAP2 Key 6 when provider returns enabled=false without results to avoid GMS/Chromium empty {"prf":{}} rejection
        val disabledMcProviderJson = JSONObject().apply {
            put("response", JSONObject().put("attestationObject", attObjB64))
            put("clientExtensionResults", JSONObject().put("prf", JSONObject().put("enabled", false)))
        }.toString()
        val disabledMcResp = CtapMapper.parseMakeCredentialResponseJson(disabledMcProviderJson)
        assertNull(disabledMcResp.prf)

        val disabledMcWire = CtapCodec.encodeResponse(disabledMcResp)
        val disabledMcWireMap = CtapCodec.SimpleCbor.read(
            disabledMcWire.copyOfRange(1, disabledMcWire.size)
        ) as Map<*, *>
        assertFalse(disabledMcWireMap.containsKey(6L))

        val clientMcDecoded = ClientCtapCodec.decodeResponse(0x01, disabledMcWire, negotiatedMc)
            as Ctap2Response.MakeCredentialResponse
        val clientMcPrf = JSONObject(
            ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                response = clientMcDecoded,
                clientDataJsonBytes = "{}".toByteArray(Charsets.UTF_8),
                prfRequested = true
            )
        ).getJSONObject("clientExtensionResults").getJSONObject("prf")
        assertFalse(clientMcPrf.getBoolean("enabled"))
        assertFalse(clientMcPrf.has("results"))

        // Infer enabled=true during registration when provider returns 32-byte PRF results without an explicit boolean
        val prfFirst = ByteArray(32) { 0x33 }
        val prfFirstB64 = CryptoUtils.encodeBase64UrlNoPadding(prfFirst)
        val inferredMcJson = JSONObject().apply {
            put("response", JSONObject().put("attestationObject", attObjB64))
            put("clientExtensionResults", JSONObject().put(
                "prf",
                JSONObject().put("results", JSONObject().put("first", prfFirstB64))
            ))
        }.toString()
        val inferredMcResp = CtapMapper.parseMakeCredentialResponseJson(inferredMcJson)
        assertEquals(true, inferredMcResp.prf?.enabled)
        assertArrayEquals(prfFirst, inferredMcResp.prf?.results?.first)

        // Strip leaked "enabled" booleans from GetAssertion outputs per WebAuthn L3 §10.1.4
        val gaResponseObj = JSONObject()
            .put("authenticatorData", CryptoUtils.encodeBase64UrlNoPadding(rpIdHash + byteArrayOf(0x05, 0, 0, 0, 2)))
            .put("signature", CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(1, 2)))
        val leakedTrueGaJson = JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("response", gaResponseObj)
            put("clientExtensionResults", JSONObject().put(
                "prf",
                JSONObject()
                    .put("enabled", true)
                    .put("results", JSONObject().put("first", prfFirstB64))
            ))
        }.toString()
        val leakedTrueGaResp = CtapMapper.parseAssertionResponseJson(leakedTrueGaJson)
        assertNull(leakedTrueGaResp.prf?.enabled)
        assertArrayEquals(prfFirst, leakedTrueGaResp.prf?.results?.first)

        val gaWire = CtapCodec.encodeResponse(leakedTrueGaResp)
        val gaWireMap = CtapCodec.SimpleCbor.read(gaWire.copyOfRange(1, gaWire.size)) as Map<*, *>
        val gaPrfMap = (gaWireMap[8L] as Map<*, *>)["prf"] as Map<*, *>
        assertFalse(gaPrfMap.containsKey("enabled"))

        // Omit CTAP2 Key 8 completely when provider returns enabled=false without results during GetAssertion
        val leakedFalseGaJson = JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("response", gaResponseObj)
            put("clientExtensionResults", JSONObject().put("prf", JSONObject().put("enabled", false)))
        }.toString()
        val leakedFalseGaResp = CtapMapper.parseAssertionResponseJson(leakedFalseGaJson)
        assertNull(leakedFalseGaResp.prf)

        val emptyGaWire = CtapCodec.encodeResponse(leakedFalseGaResp)
        val emptyGaWireMap = CtapCodec.SimpleCbor.read(emptyGaWire.copyOfRange(1, emptyGaWire.size)) as Map<*, *>
        assertFalse(emptyGaWireMap.containsKey(8L))

        val negotiatedGa = ClientCtapCodec.NegotiatedCommand(
            payload = byteArrayOf(0x02),
            expectedRpIdHash = rpIdHash,
            requireUp = true,
            requireUv = true
        )
        val clientGaDecoded = ClientCtapCodec.decodeResponse(0x02, emptyGaWire, negotiatedGa)
            as Ctap2Response.GetAssertionResponse
        val clientGaPrf = JSONObject(
            ClientWebAuthnAssembler.buildGetAssertionResponseJson(
                response = clientGaDecoded,
                clientDataJsonBytes = "{}".toByteArray(Charsets.UTF_8),
                prfRequested = true
            )
        ).getJSONObject("clientExtensionResults").getJSONObject("prf")
        assertEquals(0, clientGaPrf.length())
    }

    @Test
    fun pxpHybridProtocol_roundTripsQrEidSuffixDomainsNoiseAndArbitraryPadding() {
        // Verify PXP v1.0 §5.1 & §5.3.1 17-digit QR URI round-trip and case-insensitive scheme parsing
        val qrSession = HybridQrGenerator.generateQrSession(operationHint = "mc", supportBleL2cap = true)
        val parsedQr = HybridQrParser.parse(qrSession.fidoUri.lowercase())
        assertNotNull(parsedQr)
        assertEquals("mc", parsedQr!!.operationHint)
        assertEquals(setOf(0, 1), parsedQr.supportedTransports)
        assertArrayEquals(qrSession.qrSecret, parsedQr.secret)

        val decompressedPub = CryptoHelper.decompressECKey(parsedQr.publicKey)
        assertArrayEquals(qrSession.uncompressedIdentityPublicKey, decompressedPub)

        // Tolerate byte-string Key 5 unknown hints (fallback to "ga") and ignore unknown Key 6 transport IDs per PXP §5.3.1 & §6.1
        val tolerantQrBytes = CtapCodec.SimpleCbor.write(
            mapOf(
                0L to parsedQr.publicKey,
                1L to parsedQr.secret,
                2L to 0L,
                5L to "unknown_op".toByteArray(Charsets.UTF_8),
                6L to listOf(1L, 99L)
            )
        )
        val tolerantParsed = HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(tolerantQrBytes))!!
        assertEquals("ga", tolerantParsed.operationHint)
        assertEquals(setOf(1), tolerantParsed.supportedTransports)

        val noCommonTransportBytes = CtapCodec.SimpleCbor.write(
            mapOf(0L to parsedQr.publicKey, 1L to parsedQr.secret, 2L to 0L, 6L to listOf(99L))
        )
        assertNull(HybridQrParser.parse("FIDO:/" + HybridQrGenerator.encodeDigitPayload(noCommonTransportBytes)))

        // Enforce PXP §6.1.1 assigned tunnel domains (0, 1), unallocated block (2..255), and hashed range (256..65535)
        assertEquals("cable.ua5v.com", DomainDerivation.resolveDomainOrNull(0))
        assertEquals("cable.auth.com", DomainDerivation.resolveDomainOrNull(1))
        assertNull(DomainDerivation.resolveDomainOrNull(2))
        assertNull(DomainDerivation.resolveDomainOrNull(255))
        assertTrue(DomainDerivation.resolveDomainOrNull(256)!!.startsWith("cable."))
        assertNull(DomainDerivation.resolveDomainOrNull(65536))

        // Slice 20-byte EID before parsing extended advertising suffix {1: server_psm} and reject non-zero flags per PXP §5.4.1
        val eidKey = CryptoHelper.hkdf(qrSession.qrSecret, ByteArray(0), byteArrayOf(1, 0, 0, 0), 64)
        val routingId = byteArrayOf(0x0A, 0x0B, 0x0C)
        val seed = CryptoHelper.generateSeed(routingId, domainId = 256)
        val eid = CryptoHelper.generateEid(eidKey, seed)
        val extendedAdvert = eid + CtapCodec.SimpleCbor.write(mapOf(1L to 0x0081L, 99L to "ignored"))

        val decryptedAdvert = CryptoHelper.trialDecryptEid(eidKey, extendedAdvert)!!
        assertArrayEquals(seed, decryptedAdvert.plaintext)
        assertArrayEquals(routingId, decryptedAdvert.routingId)
        assertEquals(256, decryptedAdvert.encodedTunnelServerDomain)
        assertEquals(0x0081, decryptedAdvert.serverPsm)

        val badFlagsEid = CryptoHelper.generateEid(eidKey, seed.copyOf().also { it[0] = 0x01 })
        assertNull(CryptoHelper.trialDecryptEid(eidKey, badFlagsEid))

        // Salt Noise KNpsk0 PSK strictly with the 16-byte decrypted advertPlaintext per CTAP 2.3 §11.5.1.2 / PXP §6.2
        val psk = CryptoHelper.hkdf(qrSession.qrSecret, decryptedAdvert.plaintext, byteArrayOf(3, 0, 0, 0), 32)
        val clientNoise = ClientNoiseSession(qrSession.identityPrivateKey, qrSession.uncompressedIdentityPublicKey)
        val authNoise = NoiseSession(decompressedPub).apply { initializeHandshake(psk) }

        val clientHello = clientNoise.startHandshakeAndBuildClientHello(psk)
        assertEquals(81, clientHello.size)
        val serverHello = authNoise.processClientHelloAndGenerateServerHello(clientHello)
        assertEquals(81, serverHello.size)
        clientNoise.processServerHello(serverHello)

        // Enforce parameterless 0x04 GetInfo / 0x0B Selection commands and verify encrypted PXP frame round-trip
        assertEquals(Ctap2Request.Selection, CtapCodec.decodeRequest(byteArrayOf(0x0B)))
        assertEquals(
            CtapStatus.ERR_INVALID_CBOR,
            assertThrows(CtapCodecException::class.java) {
                CtapCodec.decodeRequest(byteArrayOf(0x0B, 0xA0.toByte()))
            }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_INVALID_CBOR,
            assertThrows(CtapCodecException::class.java) {
                CtapCodec.decodeRequest(byteArrayOf(0x04, 0xA0.toByte()))
            }.statusCode
        )

        val encryptedCmd = clientNoise.encrypt(byteArrayOf(0x01, 0x0B))
        assertArrayEquals(byteArrayOf(0x01, 0x0B), authNoise.decrypt(encryptedCmd))
        val encryptedReply = authNoise.encrypt(
            byteArrayOf(0x01) + CtapCodec.encodeResponse(Ctap2Response.SelectionResponse)
        )
        val decryptedReply = clientNoise.decrypt(encryptedReply)
        assertEquals(
            Ctap2Response.SelectionResponse,
            ClientCtapCodec.decodeResponse(0x0B, decryptedReply.copyOfRange(1, decryptedReply.size))
        )

        // Accept non-32-byte granularity and non-zero padding bytes while rejecting 0-byte unpadded frames per PXP §6.2
        val aeadKey = ByteArray(32) { 0x42 }
        val crypter = NoiseCrypter(rKey = aeadKey, wKey = aeadKey)
        val arbitraryPadded = byteArrayOf(0x01, 0x00, 0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0x03)
        val validCt = CryptoHelper.aesGcm(Cipher.ENCRYPT_MODE, aeadKey, ByteArray(12), arbitraryPadded)
        assertArrayEquals(byteArrayOf(0x01, 0x00), crypter.decrypt(validCt))

        val emptyPlaintextCt = CryptoHelper.aesGcm(
            Cipher.ENCRYPT_MODE,
            aeadKey,
            ByteArray(12).also { it[11] = 1 },
            byteArrayOf(0xFF.toByte(), 0x01)
        )
        assertThrows(GeneralSecurityException::class.java) {
            crypter.decrypt(emptyPlaintextCt)
        }
    }

    @Test
    fun clientWebAuthnAssembler_preservesDescriptorOrderTransportsDefaultsAndFailFast() {
        val id1 = byteArrayOf(0x01, 0x02)
        val id2 = byteArrayOf(0x03, 0x04, 0x05)
        val id3 = byteArrayOf(0x06)

        val createJson = JSONObject().apply {
            put("challenge", "Y2hhbGxlbmdl")
            put("rp", JSONObject().put("id", "example.com").put("name", "Example"))
            put(
                "user",
                JSONObject()
                    .put("id", CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(0x09)))
                    .put("name", "alice")
                    .put("displayName", "Alice")
            )
            put(
                "pubKeyCredParams",
                JSONArray()
                    .put(JSONObject().put("type", "public-key").put("alg", -8))
                    .put(JSONObject().put("type", "public-key").put("alg", -7))
                    .put(JSONObject().put("type", "public-key").put("alg", -257))
            )
            put(
                "excludeCredentials",
                JSONArray()
                    .put(
                        JSONObject()
                            .put("type", "public-key")
                            .put("id", CryptoUtils.encodeBase64UrlNoPadding(id1))
                            .put("transports", JSONArray(listOf("usb", "nfc")))
                    )
                    // Omit "type" and "transports" to verify default "public-key" and null transports
                    .put(JSONObject().put("id", CryptoUtils.encodeBase64UrlNoPadding(id2)))
                    .put(
                        JSONObject()
                            .put("type", "public-key")
                            .put("id", CryptoUtils.encodeBase64UrlNoPadding(id3))
                            .put("transports", JSONArray())
                    )
            )
        }.toString()

        val preparedMc = ClientWebAuthnAssembler.prepareMakeCredential(
            requestJson = createJson,
            origin = "https://example.com",
            providedClientDataHash = null,
            packageName = "com.ex\u0001\u001f"
        )
        // Guard WebAuthn L3 §5.8.1.1 lowercase \u00xx control-char escaping in untouched appendCcdString
        assertTrue(String(preparedMc.clientDataJsonBytes, Charsets.UTF_8).contains("com.ex\\u0001\\u001f"))

        val mcReq = preparedMc.ctapRequest as Ctap2Request.MakeCredential
        assertEquals(
            listOf(
                mapOf<String, Any>("type" to "public-key", "alg" to -8L),
                mapOf<String, Any>("type" to "public-key", "alg" to -7L),
                mapOf<String, Any>("type" to "public-key", "alg" to -257L)
            ),
            mcReq.pubKeyCredParams
        )

        val exclude = checkNotNull(mcReq.excludeList)
        assertEquals(3, exclude.size)
        assertEquals("public-key", exclude[0].type)
        assertArrayEquals(id1, exclude[0].id)
        assertEquals(listOf("usb", "nfc"), exclude[0].transports)

        assertEquals("public-key", exclude[1].type)
        assertArrayEquals(id2, exclude[1].id)
        assertNull(exclude[1].transports)

        assertEquals("public-key", exclude[2].type)
        assertArrayEquals(id3, exclude[2].id)
        assertEquals(emptyList<String>(), exclude[2].transports)

        // Verify empty allowCredentials maps to an empty list rather than null
        val emptyAllowGet = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = """{"rpId":"example.com","challenge":"AAAA","allowCredentials":[]}""",
            origin = "https://example.com",
            providedClientDataHash = ByteArray(32) { 1 }
        ).ctapRequest as Ctap2Request.GetAssertion
        assertNotNull(emptyAllowGet.allowList)
        assertTrue(emptyAllowGet.allowList!!.isEmpty())

        // Verify missing required fields in pubKeyCredParams and descriptors still fail fast with JSONException
        assertThrows(JSONException::class.java) {
            ClientWebAuthnAssembler.prepareGetAssertion(
                requestJson = """{"rpId":"example.com","challenge":"AAAA","allowCredentials":[{"type":"public-key"}]}""",
                origin = "https://example.com",
                providedClientDataHash = ByteArray(32) { 1 }
            )
        }
        val badAlgJson = JSONObject(createJson).apply {
            put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key")))
        }.toString()
        assertThrows(JSONException::class.java) {
            ClientWebAuthnAssembler.prepareMakeCredential(badAlgJson, "https://example.com", ByteArray(32) { 1 })
        }
    }

    @Test
    fun clientCodecAndAssembler_negotiatePeerCapabilitiesAndEncodeStandardSpkiKeys() {
        val hash = ByteArray(32) { 0x12 }
        val rpIdHash = CryptoUtils.sha256("example.com".toByteArray(Charsets.UTF_8))
        val credId = ByteArray(16) { (it + 1).toByte() }

        // Simulate a roaming security key without rk/uv/prf that restricts algorithms and reports unsorted transports
        val restrictedInfoMap = AuthenticatorInfo.toCborMap(
            AuthenticatorInfo.getInfo().copy(
                extensions = emptyList(),
                options = mapOf("plat" to false, "rk" to false, "uv" to false, "up" to true),
                algorithms = listOf(
                    mapOf("type" to "public-key", "alg" to -7L),
                    mapOf("type" to "public-key", "alg" to -35L),
                    mapOf("type" to "public-key", "alg" to -36L),
                    mapOf("type" to "public-key", "alg" to -8L),
                    mapOf("type" to "public-key", "alg" to -257L)
                )
            )
        ) + (9L to listOf("usb", "usb", "", "ble"))
        val restrictedInfoBytes = CtapCodec.SimpleCbor.write(restrictedInfoMap)

        val baseMc = Ctap2Request.MakeCredential(
            clientDataHash = hash,
            rpId = "example.com",
            rpName = "Example",
            userId = byteArrayOf(1, 2, 3),
            userName = "alice",
            userDisplayName = "Alice",
            pubKeyCredParams = listOf(
                mapOf("type" to "public-key", "alg" to -65535L),
                mapOf("type" to "public-key", "alg" to -7L)
            ),
            residentKey = "preferred",
            userVerification = "preferred"
        )

        // Fail fast with 0x2B when rk or uv is "required" but unsupported, and 0x26 when Key 10 has no common algorithm
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.encodeRequest(baseMc.copy(residentKey = "required"), restrictedInfoBytes)
            }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.encodeRequest(baseMc.copy(userVerification = "required"), restrictedInfoBytes)
            }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_OPTION,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.encodeRequest(
                    Ctap2Request.GetAssertion(rpId = "example.com", clientDataHash = hash, userVerification = "required"),
                    restrictedInfoBytes
                )
            }.statusCode
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_ALGORITHM,
            assertThrows(CtapCodecException::class.java) {
                ClientCtapCodec.encodeRequest(
                    baseMc.copy(pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -65535L))),
                    restrictedInfoBytes
                )
            }.statusCode
        )

        // Downgrade "preferred" rk/uv by omitting options map, filter algorithms against Key 10, and sort/deduplicate Key 9 transports
        val negotiatedMc = ClientCtapCodec.encodeRequest(baseMc, restrictedInfoBytes)
        assertFalse(negotiatedMc.effectiveRk)
        assertFalse(negotiatedMc.requireUv)
        assertEquals(listOf("ble", "hybrid", "usb"), negotiatedMc.peerTransports)

        val mcWireMap = CtapCodec.SimpleCbor.read(
            negotiatedMc.payload.copyOfRange(1, negotiatedMc.payload.size)
        ) as Map<*, *>
        assertFalse(mcWireMap.containsKey(7L))
        assertEquals(listOf(mapOf("type" to "public-key", "alg" to -7L)), mcWireMap[4L])

        val negotiatedGa = ClientCtapCodec.encodeRequest(
            Ctap2Request.GetAssertion(rpId = "example.com", clientDataHash = hash, userVerification = "preferred"),
            restrictedInfoBytes
        )
        val gaWireMap = CtapCodec.SimpleCbor.read(
            negotiatedGa.payload.copyOfRange(1, negotiatedGa.payload.size)
        ) as Map<*, *>
        assertFalse(gaWireMap.containsKey(5L))

        fun verifySpkiOutput(
            coseAlg: Long,
            coseKey: Map<Long, Any>,
            jcaAlgorithm: String,
            expectedSpki: ByteArray? = null,
            expectedSize: Int? = null
        ): ByteArray {
            val authData = rpIdHash + byteArrayOf(0x41, 0, 0, 0, 1) + ByteArray(16) +
                byteArrayOf(0x00, credId.size.toByte()) + credId + CtapCodec.SimpleCbor.write(coseKey)
            val wireResp = byteArrayOf(CtapStatus.SUCCESS) + CtapCodec.SimpleCbor.write(
                mapOf(1L to "none", 2L to authData, 3L to emptyMap<String, Any>())
            )
            val decoded = ClientCtapCodec.decodeResponse(0x01, wireResp, negotiatedMc)
                as Ctap2Response.MakeCredentialResponse
            val respObj = JSONObject(
                ClientWebAuthnAssembler.buildMakeCredentialResponseJson(decoded, "{}".toByteArray(Charsets.UTF_8))
            ).getJSONObject("response")

            assertEquals(coseAlg, respObj.getLong("publicKeyAlgorithm"))
            val transportsJson = respObj.getJSONArray("transports")
            assertEquals(listOf("ble", "hybrid", "usb"), List(transportsJson.length()) { transportsJson.getString(it) })

            val spkiBytes = CryptoUtils.decodeBase64Url(respObj.getString("publicKey"))
            if (expectedSpki != null) assertArrayEquals(expectedSpki, spkiBytes)
            if (expectedSize != null) assertEquals(expectedSize, spkiBytes.size)
            assertNotNull(KeyFactory.getInstance(jcaAlgorithm).generatePublic(X509EncodedKeySpec(spkiBytes)))
            return spkiBytes
        }

        // Verify EC2 (P-256, P-384, P-521) COSE_Key -> DER SPKI conversion per WebAuthn L3 §5.2.1.1 & §5.8.5
        fun verifyEcCurve(crvId: Long, curveName: String, coordLen: Int, coseAlg: Long, spkiLen: Int) {
            val kp = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec(curveName))
            }.generateKeyPair()
            val ecPub = kp.public as ECPublicKey
            val coseMap = mapOf<Long, Any>(
                1L to 2L,
                3L to coseAlg,
                -1L to crvId,
                -2L to ecPub.w.affineX.toFixedLengthBytes(coordLen),
                -3L to ecPub.w.affineY.toFixedLengthBytes(coordLen)
            )
            verifySpkiOutput(coseAlg, coseMap, "EC", expectedSpki = ecPub.encoded, expectedSize = spkiLen)
        }
        verifyEcCurve(crvId = 1L, curveName = "secp256r1", coordLen = 32, coseAlg = -7L, spkiLen = 91)
        verifyEcCurve(crvId = 2L, curveName = "secp384r1", coordLen = 48, coseAlg = -35L, spkiLen = 120)
        verifyEcCurve(crvId = 3L, curveName = "secp521r1", coordLen = 66, coseAlg = -36L, spkiLen = 158)

        // Verify OKP Ed25519 (kty=1, crv=6, alg=-8) -> 44-byte RFC 8410 SPKI
        val rawEd25519 = ByteArray(32) { (it + 7).toByte() }
        val edSpki = verifySpkiOutput(
            coseAlg = -8L,
            coseKey = mapOf(1L to 1L, 3L to -8L, -1L to 6L, -2L to rawEd25519),
            jcaAlgorithm = "Ed25519",
            expectedSize = 44
        )
        assertArrayEquals(rawEd25519, edSpki.copyOfRange(12, 44))

        // Verify RSA RS256 (kty=3, alg=-257) -> DER SPKI without stochastic prime-generation latency
        val modulusBytes = ByteArray(256) { (0xA0 or (it and 0x1F)).toByte() }.apply {
            this[0] = 0xD3.toByte()
            this[lastIndex] = 0x01
        }
        val rsaPub = KeyFactory.getInstance("RSA").generatePublic(
            RSAPublicKeySpec(BigInteger(1, modulusBytes), BigInteger.valueOf(65537L))
        ) as RSAPublicKey
        verifySpkiOutput(
            coseAlg = -257L,
            coseKey = mapOf(1L to 3L, 3L to -257L, -1L to modulusBytes, -2L to byteArrayOf(0x01, 0x00, 0x01)),
            jcaAlgorithm = "RSA",
            expectedSpki = rsaPub.encoded
        )
    }

    @Test
    fun simpleCbor_enforcesCanonicalKeyOrderDuplicateByteKeysAndDepthBounds() {
        // Verify CTAP 2.3 §8 canonical map key sorting: Major Type (0 < 1 < 2 < 3), then shorter length, then unsigned lexical bytes
        val unsortedMap = linkedMapOf<Any, Any>(
            "aa" to 0L,
            "b" to 0L,
            byteArrayOf(0x00, 0x00) to 0L,
            byteArrayOf(0xFF.toByte()) to 0L,
            byteArrayOf(0x02) to 0L,
            -100L to 0L,
            -1L to 0L,
            100L to 0L,
            10L to 0L
        )
        val expectedCanonical = byteArrayOf(
            0xA9.toByte(),
            0x0A, 0x00,
            0x18, 0x64, 0x00,
            0x20, 0x00,
            0x38, 0x63, 0x00,
            0x41, 0x02, 0x00,
            0x41, 0xFF.toByte(), 0x00,
            0x42, 0x00, 0x00, 0x00,
            0x61, 0x62, 0x00,
            0x62, 0x61, 0x61, 0x00
        )
        assertArrayEquals(expectedCanonical, CtapCodec.SimpleCbor.write(unsortedMap))

        // Reject duplicate scalar keys (including distinct ByteArray instances with equal content), trailing bytes, and indefinite lengths
        val malformedPayloads = listOf(
            byteArrayOf(0xA2.toByte(), 0x01, 0x01, 0x01, 0x02),
            byteArrayOf(0xA2.toByte(), 0x42, 0x01, 0x02, 0x01, 0x42, 0x01, 0x02, 0x02),
            byteArrayOf(0xA0.toByte(), 0x00),
            byteArrayOf(0xBF.toByte(), 0xFF.toByte()),
            byteArrayOf(0x9F.toByte(), 0xFF.toByte())
        )
        for (payload in malformedPayloads) {
            for (strict in listOf(true, false)) {
                assertEquals(
                    CtapStatus.ERR_INVALID_CBOR,
                    assertThrows(CtapCodecException::class.java) {
                        CtapCodec.SimpleCbor.read(payload, strict = strict)
                    }.statusCode
                )
            }
        }

        // Enforce 5-level strict request nesting ceiling and 8-level non-strict response nesting ceiling
        fun nestedCborArray(levels: Int): ByteArray = ByteArray(levels) { 0x81.toByte() } + byteArrayOf(0x00)

        assertNotNull(CtapCodec.SimpleCbor.read(nestedCborArray(5), strict = true))
        assertEquals(
            CtapStatus.ERR_INVALID_CBOR,
            assertThrows(CtapCodecException::class.java) {
                CtapCodec.SimpleCbor.read(nestedCborArray(6), strict = true)
            }.statusCode
        )
        assertNotNull(CtapCodec.SimpleCbor.read(nestedCborArray(6), strict = false))
        assertNotNull(CtapCodec.SimpleCbor.read(nestedCborArray(8), strict = false))
        assertEquals(
            CtapStatus.ERR_INVALID_CBOR,
            assertThrows(CtapCodecException::class.java) {
                CtapCodec.SimpleCbor.read(nestedCborArray(9), strict = false)
            }.statusCode
        )
    }
}