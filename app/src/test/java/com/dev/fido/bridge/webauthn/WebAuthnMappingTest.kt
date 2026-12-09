package com.dev.fido.bridge.webauthn

import android.app.Application
import com.dev.fido.bridge.authenticator.proxy.CtapMapper
import com.dev.fido.bridge.client.ctap.ClientWebAuthnAssembler
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.model.CredentialDescriptor
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.PrfExtensionInput
import com.dev.fido.bridge.core.ctap.model.PrfValues
import com.dev.fido.bridge.core.security.CryptoUtils
import com.dev.fido.bridge.core.security.toFixedLengthBytes
import com.dev.fido.bridge.core.transport.noise.CryptoHelper
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec

/**
 * JVM regression tests for authenticator CtapMapper and client ClientWebAuthnAssembler JSON translations.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class WebAuthnMappingTest {

    private val sampleHash = ByteArray(32) { (it + 3).toByte() }

    @Test
    fun ctapMapper_handlesEmptyAllowListNullUserHandleAndWindowsPrfProbes() {
        // Omit empty allowCredentials and ignore bare {"prf": {}} probes without evaluation inputs
        val gaJson = JSONObject(
            CtapMapper.toWebAuthnGetCredentialJson(
                Ctap2Request.GetAssertion(
                    rpId = "example.com",
                    clientDataHash = sampleHash,
                    allowList = emptyList(),
                    userVerification = "required"
                )
            )
        )
        assertFalse(gaJson.has("allowCredentials"))

        val mcBarePrfJson = JSONObject(
            CtapMapper.toWebAuthnCreateCredentialJson(
                Ctap2Request.MakeCredential(
                    clientDataHash = sampleHash,
                    rpId = "example.com",
                    rpName = "Example",
                    userId = byteArrayOf(1, 2),
                    userName = "alice",
                    userDisplayName = "Alice",
                    pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L)),
                    options = mapOf("uv" to false),
                    prf = PrfExtensionInput()
                )
            )
        )
        assertFalse(mcBarePrfJson.has("extensions"))
        assertEquals("direct", mcBarePrfJson.getString("attestation"))
        assertEquals(
            "required",
            mcBarePrfJson.getJSONObject("authenticatorSelection").getString("userVerification")
        )

        // Emit synthetic prfAlreadyHashed when pre-hashed 32-byte CTAP2 salts are present
        val preHashedSalt = ByteArray(32) { 0x44 }
        val mcEvalPrfJson = JSONObject(
            CtapMapper.toWebAuthnCreateCredentialJson(
                Ctap2Request.MakeCredential(
                    clientDataHash = sampleHash,
                    rpId = "example.com",
                    rpName = "Example",
                    userId = byteArrayOf(1, 2),
                    userName = "alice",
                    userDisplayName = "Alice",
                    pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L)),
                    prf = PrfExtensionInput(eval = PrfValues(first = preHashedSalt))
                )
            )
        )
        assertEquals(
            CryptoUtils.encodeBase64UrlNoPadding(preHashedSalt),
            mcEvalPrfJson.getJSONObject("extensions")
                .getJSONObject("prfAlreadyHashed")
                .getJSONObject("eval")
                .getString("first")
        )

        // Guard against org.json JSONObject.NULL turning null userHandle into literal "null" bytes
        val authDataB64 = CryptoUtils.encodeBase64UrlNoPadding(ByteArray(37) { 1 })
        val sigB64 = CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(1, 2, 3))
        val credB64 = CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(9, 8, 7))
        val assertionJson = """
            {
              "id": "$credB64",
              "rawId": "$credB64",
              "response": {
                "authenticatorData": "$authDataB64",
                "signature": "$sigB64",
                "userHandle": null
              },
              "clientExtensionResults": {}
            }
        """.trimIndent()
        val parsedAssertion = CtapMapper.parseAssertionResponseJson(assertionJson, allowList = null)
        assertNull(parsedAssertion.userHandle)
        assertTrue(parsedAssertion.userSelected)

        // Omit unsignedExtensionOutputs["prf"] when provider returns no PRF results
        val attObjB64 = CryptoUtils.encodeBase64UrlNoPadding(
            CtapCodec.SimpleCbor.write(
                mapOf("fmt" to "none", "authData" to ByteArray(37) { 2 }, "attStmt" to emptyMap<String, Any>())
            )
        )
        val regJson = """{"response":{"attestationObject":"$attObjB64"},"clientExtensionResults":{}}"""
        val parsedReg = CtapMapper.parseMakeCredentialResponseJson(regJson)
        assertNull(parsedReg.prf)
    }

    @Test
    fun clientWebAuthnAssembler_buildsDeterministicCcdHashesPrfAndPreservesAaguidOnNoneAttestation() {
        val rawSalt = byteArrayOf(10, 20, 30)
        val rawSaltB64 = CryptoUtils.encodeBase64UrlNoPadding(rawSalt)
        val browserHash = ByteArray(32) { 0x5E }

        val getReqJson = """
            {
              "rpId": "example.com",
              "challenge": "Y2hhbGxlbmdl",
              "extensions": { "prf": { "eval": { "first": "$rawSaltB64" } } }
            }
        """.trimIndent()
        val preparedGa = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = getReqJson,
            origin = "https://login.example.com",
            providedClientDataHash = browserHash
        )
        val gaReq = preparedGa.ctapRequest as Ctap2Request.GetAssertion

        // Verify browser-provided clientDataHash passthrough and WebAuthn L3 §5.8.1.1 field ordering without escaped '/'
        assertArrayEquals(browserHash, gaReq.clientDataHash)
        assertEquals(
            """{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl","origin":"https://login.example.com","crossOrigin":false}""",
            String(preparedGa.clientDataJsonBytes, Charsets.UTF_8)
        )
        val expectedPrfSalt = CryptoUtils.sha256("WebAuthn PRF\u0000".toByteArray(Charsets.UTF_8) + rawSalt)
        assertArrayEquals(expectedPrfSalt, gaReq.prf?.eval?.first)

        // Verify CCDToString escapes quotes, backslashes, and < 0x20 control chars while leaving '/' unescaped per WebAuthn L3 §5.8.1.1
        val trickyOrigin = "https://login.example.com/a\"b\\c\n\u001f"
        val escapedGa = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = """{"rpId":"example.com","challenge":"Y2hhbGxlbmdl"}""",
            origin = trickyOrigin,
            providedClientDataHash = null
        )
        val rawEscapedCcd = String(escapedGa.clientDataJsonBytes, Charsets.UTF_8)
        assertTrue(rawEscapedCcd.contains("\"origin\":\"https://login.example.com/a\\\"b\\\\c\\u000a\\u001f\""))
        assertEquals(trickyOrigin, JSONObject(rawEscapedCcd).getString("origin"))

        // Verify fallback allowList credential ID resolution and empty prf dictionary when requested in GetAssertion
        val fallbackId = byteArrayOf(0x11, 0x22, 0x33)
        val gaRespJson = JSONObject(
            ClientWebAuthnAssembler.buildGetAssertionResponseJson(
                response = Ctap2Response.GetAssertionResponse(
                    credentialId = ByteArray(0),
                    authenticatorData = ByteArray(37) { 1 },
                    signature = byteArrayOf(4, 5, 6),
                    prf = null
                ),
                clientDataJsonBytes = preparedGa.clientDataJsonBytes,
                fallbackAllowList = listOf(CredentialDescriptor("public-key", fallbackId)),
                prfRequested = true
            )
        )
        assertEquals(CryptoUtils.encodeBase64UrlNoPadding(fallbackId), gaRespJson.getString("id"))
        assertEquals(0, gaRespJson.getJSONObject("clientExtensionResults").getJSONObject("prf").length())

        // Verify native Android packageName serialization and requireResidentKey fallback in prepareMakeCredential
        val createReqJson = """
            {
              "challenge": "Y2hhbGxlbmdl",
              "rp": { "id": "example.com", "name": "Example" },
              "user": { "id": "AQID", "name": "alice", "displayName": "Alice" },
              "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
              "authenticatorSelection": { "requireResidentKey": true },
              "extensions": { "credProps": true }
            }
        """.trimIndent()
        val preparedMc = ClientWebAuthnAssembler.prepareMakeCredential(
            requestJson = createReqJson,
            origin = "android:apk-key-hash:abc",
            providedClientDataHash = null,
            packageName = "com.example.app"
        )
        val mcReq = preparedMc.ctapRequest as Ctap2Request.MakeCredential
        assertEquals("required", mcReq.residentKey)
        assertTrue(preparedMc.credPropsRequested)
        assertTrue(String(preparedMc.clientDataJsonBytes, Charsets.UTF_8).contains("\"androidPackageName\":\"com.example.app\""))

        // Verify attestation="none" strips fmt/attStmt while retaining the 16-byte AAGUID in authData per WebAuthn L3 §5.1.3
        val nonZeroAaguid = ByteArray(16) { 0x7F }
        val authData = ByteArray(32) { 1 } + byteArrayOf(0x45) + ByteArray(4) + nonZeroAaguid + byteArrayOf(0, 4, 1, 2, 3, 4)
        val (ecPub, _) = CryptoHelper.generateEcKeyPair()
        val ecCoseKey = mapOf(
            1L to 2L,
            3L to -7L,
            -1L to 1L,
            -2L to ecPub.w.affineX.toFixedLengthBytes(32),
            -3L to ecPub.w.affineY.toFixedLengthBytes(32)
        )

        val makeRespJson = JSONObject(
            ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                response = Ctap2Response.MakeCredentialResponse(
                    fmt = "packed",
                    authData = authData,
                    attStmt = mapOf("sig" to byteArrayOf(1, 2, 3)),
                    prf = null,
                    rk = true,
                    credentialId = byteArrayOf(1, 2, 3, 4),
                    coseAlgorithm = -7L,
                    coseKey = ecCoseKey
                ),
                clientDataJsonBytes = preparedMc.clientDataJsonBytes,
                attestationPreference = "none",
                credPropsRequested = true,
                prfRequested = true
            )
        )

        val respObj = makeRespJson.getJSONObject("response")
        val decodedAttMap = CtapCodec.SimpleCbor.read(
            CryptoUtils.decodeBase64Url(respObj.getString("attestationObject")),
            strict = false
        ) as Map<*, *>
        assertEquals("none", decodedAttMap["fmt"])
        assertTrue((decodedAttMap["attStmt"] as Map<*, *>).isEmpty())
        val outAuthData = decodedAttMap["authData"] as ByteArray
        assertArrayEquals(nonZeroAaguid, outAuthData.copyOfRange(37, 53))

        val extResults = makeRespJson.getJSONObject("clientExtensionResults")
        assertTrue(extResults.getJSONObject("credProps").getBoolean("rk"))
        assertFalse(extResults.getJSONObject("prf").getBoolean("enabled"))

        // Validate EC P-256 SPKI output parses cleanly via JCA KeyFactory
        val ecSpki = CryptoUtils.decodeBase64Url(respObj.getString("publicKey"))
        assertNotNull(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(ecSpki)))
    }

    @Test
    fun clientWebAuthnAssembler_convertsEd25519AndRsaCoseKeysToValidSpki() {
        val dummyAuthData = ByteArray(37)
        val dummyCcd = "{}".toByteArray(Charsets.UTF_8)

        // Ed25519 (OKP kty=1, crv=6) -> 44-byte RFC 8410 SPKI
        val edRawKey = ByteArray(32) { (it + 5).toByte() }
        val edJson = JSONObject(
            ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                response = Ctap2Response.MakeCredentialResponse(
                    fmt = "none",
                    authData = dummyAuthData,
                    attStmt = emptyMap<String, Any>(),
                    credentialId = byteArrayOf(1),
                    coseAlgorithm = -8L,
                    coseKey = mapOf(1L to 1L, 3L to -8L, -1L to 6L, -2L to edRawKey)
                ),
                clientDataJsonBytes = dummyCcd
            )
        )
        val edSpki = CryptoUtils.decodeBase64Url(edJson.getJSONObject("response").getString("publicKey"))
        assertEquals(44, edSpki.size)
        assertArrayEquals(edRawKey, edSpki.copyOfRange(12, 44))

        // RSA (kty=3, RS256) -> valid DER SPKI parsed by JCA RSA KeyFactory
        val rsaPub = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public as RSAPublicKey
        val nUnsigned = rsaPub.modulus.toByteArray().let {
            if (it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it
        }
        val eUnsigned = rsaPub.publicExponent.toByteArray().let {
            if (it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it
        }

        val rsaJson = JSONObject(
            ClientWebAuthnAssembler.buildMakeCredentialResponseJson(
                response = Ctap2Response.MakeCredentialResponse(
                    fmt = "none",
                    authData = dummyAuthData,
                    attStmt = emptyMap<String, Any>(),
                    credentialId = byteArrayOf(2),
                    coseAlgorithm = -257L,
                    coseKey = mapOf(1L to 3L, 3L to -257L, -1L to nUnsigned, -2L to eUnsigned)
                ),
                clientDataJsonBytes = dummyCcd
            )
        )
        val rsaSpki = CryptoUtils.decodeBase64Url(rsaJson.getJSONObject("response").getString("publicKey"))
        val parsedRsa = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(rsaSpki)) as RSAPublicKey
        assertEquals(rsaPub.modulus, parsedRsa.modulus)
        assertEquals(rsaPub.publicExponent, parsedRsa.publicExponent)
    }
}