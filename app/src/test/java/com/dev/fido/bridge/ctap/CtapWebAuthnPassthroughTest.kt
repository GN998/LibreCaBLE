package com.dev.fido.bridge.ctap

import com.dev.fido.bridge.authenticator.proxy.CtapMapper
import com.dev.fido.bridge.client.ctap.ClientCtapCodec
import com.dev.fido.bridge.client.ctap.ClientWebAuthnAssembler
import com.dev.fido.bridge.client.ctap.WebAuthnDomException
import com.dev.fido.bridge.core.ctap.AuthenticatorInfo
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.codec.CtapCodecException
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.CtapStatus
import com.dev.fido.bridge.core.ctap.model.PrfExtensionInput
import com.dev.fido.bridge.core.security.CryptoUtils
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

        val authResp = CtapMapper.parseMakeCredentialResponseJson(providerRespJson, authDecoded.prf)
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
    }
}