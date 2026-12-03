package com.dev.fido.bridge.client.ctap

import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SyntaxError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.model.CredentialDescriptor
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.PrfExtensionInput
import com.dev.fido.bridge.core.ctap.model.PrfExtensionOutput
import com.dev.fido.bridge.core.ctap.model.PrfValues
import com.dev.fido.bridge.core.security.CryptoUtils
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPublicKeySpec

/**
 * Holds the prepared CTAP2 request alongside the synthesized clientDataJSON (when not overridden by a browser's raw clientDataHash).
 */
data class PreparedClientCeremony(
    val ctapRequest: Ctap2Request,
    val clientDataJsonBytes: ByteArray,
    val operationHint: String,
    val attestationPreference: String = "none",
    // Track whether the Relying Party requested the WebAuthn §10.1.3 credProps extension during registration
    val credPropsRequested: Boolean = false
)

object ClientWebAuthnAssembler {

    private val PRF_HASH_PREFIX = "WebAuthn PRF\u0000".toByteArray(Charsets.UTF_8)

    /**
     * Convert Android CredentialProvider GetPublicKeyCredentialOption JSON into a CTAP2 GetAssertion request.
     * If the privileged caller (e.g., Edge) supplies [providedClientDataHash], forward it directly per Android CredentialProvider spec.
     */
    fun prepareGetAssertion(
        requestJson: String,
        origin: String,
        providedClientDataHash: ByteArray?,
        packageName: String? = null
    ): PreparedClientCeremony {
        val json = JSONObject(requestJson)
        val rpId = json.getString("rpId")
        val challengeB64 = json.getString("challenge")
        val uv = json.optString("userVerification", "preferred")

        val clientDataBytes = buildClientDataJson(
            type = "webauthn.get",
            challengeBase64Url = challengeB64,
            origin = origin,
            packageName = packageName
        )
        val effectiveHash = providedClientDataHash?.takeIf { it.size == 32 }
            ?: CryptoUtils.sha256(clientDataBytes)

        val allowList = json.optJSONArray("allowCredentials")?.toDescriptorList()
        val prfInput = json.optJSONObject("extensions")?.optJSONObject("prf")?.let { prfObj ->
            parseAndHashPrfInput(prfObj, allowList = allowList, isRegistration = false)
        }

        val ctapReq = Ctap2Request.GetAssertion(
            rpId = rpId,
            clientDataHash = effectiveHash,
            allowList = allowList,
            userVerification = uv,
            userPresence = true,
            prf = prfInput
        )
        return PreparedClientCeremony(
            ctapRequest = ctapReq,
            clientDataJsonBytes = clientDataBytes,
            operationHint = "ga"
        )
    }

    /**
     * Convert Android CredentialProvider CreatePublicKeyCredentialRequest JSON into a CTAP2 MakeCredential request.
     */
    fun prepareMakeCredential(
        requestJson: String,
        origin: String,
        providedClientDataHash: ByteArray?,
        packageName: String? = null
    ): PreparedClientCeremony {
        val json = JSONObject(requestJson)
        val challengeB64 = json.getString("challenge")
        val attestationPref = json.optString("attestation", "none")

        val rpObj = json.getJSONObject("rp")
        val rpId = rpObj.getString("id")
        val rpName = rpObj.optString("name", rpId)

        val userObj = json.getJSONObject("user")
        val userId = CryptoUtils.decodeBase64Url(userObj.getString("id"))
        val userName = userObj.optString("name", "")
        val userDisplayName = userObj.optString("displayName", userName)

        val paramsArray = json.getJSONArray("pubKeyCredParams")
        val pubKeyCredParams = mutableListOf<Map<String, Any>>()
        for (i in 0 until paramsArray.length()) {
            val item = paramsArray.getJSONObject(i)
            pubKeyCredParams.add(
                mapOf(
                    "type" to item.getString("type"),
                    "alg" to item.getLong("alg")
                )
            )
        }

        val excludeList = json.optJSONArray("excludeCredentials")?.toDescriptorList()

        val authSel = json.optJSONObject("authenticatorSelection")
        val residentKeyStr = authSel?.optString("residentKey", "") ?: ""
        val requireRk = authSel?.optBoolean("requireResidentKey", false) ?: false
        val rk = requireRk || residentKeyStr == "required" || residentKeyStr == "preferred"
        val uvStr = authSel?.optString("userVerification", "preferred") ?: "preferred"

        val extObj = json.optJSONObject("extensions")
        // Extract WebAuthn §10.1.3 credProps extension input if requested by the Relying Party
        val credPropsRequested = extObj?.optBoolean("credProps", false) == true
        val prfInput = extObj?.optJSONObject("prf")?.let { prfObj ->
            parseAndHashPrfInput(prfObj, allowList = null, isRegistration = true)
        }

        val options = buildMap<String, Boolean> {
            if (rk) put("rk", true)
            if (uvStr == "required" || uvStr == "preferred") put("uv", true)
        }

        val clientDataBytes = buildClientDataJson(
            type = "webauthn.create",
            challengeBase64Url = challengeB64,
            origin = origin,
            packageName = packageName
        )
        val effectiveHash = providedClientDataHash?.takeIf { it.size == 32 }
            ?: CryptoUtils.sha256(clientDataBytes)

        val ctapReq = Ctap2Request.MakeCredential(
            clientDataHash = effectiveHash,
            rpId = rpId,
            rpName = rpName,
            userId = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            pubKeyCredParams = pubKeyCredParams,
            excludeList = excludeList,
            options = options,
            prf = prfInput
        )
        return PreparedClientCeremony(
            ctapRequest = ctapReq,
            clientDataJsonBytes = clientDataBytes,
            operationHint = "mc",
            attestationPreference = attestationPref,
            credPropsRequested = credPropsRequested
        )
    }

    /**
     * Parse WebAuthn PRF extension JSON, validate registration/assertion constraints, and domain-hash
     * raw evaluation points into 32-byte salts per WebAuthn Level 3 §10.1.4.
     */
    private fun parseAndHashPrfInput(
        prfObj: JSONObject,
        allowList: List<CredentialDescriptor>?,
        isRegistration: Boolean
    ): PrfExtensionInput {
        val evalByCredential = if (!prfObj.isNull("evalByCredential")) {
            // Reject evalByCredential during registration per WebAuthn Level 3 §10.1.4
            if (isRegistration) {
                throw prfDomException(true, NotSupportedError(), "PRF evalByCredential is not supported during registration")
            }
            val evalByCredObj = prfObj.optJSONObject("evalByCredential")
                ?: throw prfDomException(false, SyntaxError(), "PRF evalByCredential must be a JSON object")
            if (evalByCredObj.length() > 0) {
                // Require non-empty allowCredentials when evalByCredential has entries per WebAuthn Level 3 §10.1.4
                if (allowList.isNullOrEmpty()) {
                    throw prfDomException(false, NotSupportedError(), "PRF evalByCredential requires non-empty allowCredentials")
                }
                // Match against canonical unpadded base64url allowList IDs to reject empty, padded/malformed, or unallowed keys in O(1)
                val allowedIdsB64 = allowList.mapTo(HashSet()) { CryptoUtils.encodeBase64UrlNoPadding(it.id) }
                buildMap<String, PrfValues> {
                    for (key in evalByCredObj.keys()) {
                        if (key.isEmpty() || key !in allowedIdsB64) {
                            throw prfDomException(false, SyntaxError(), "PRF evalByCredential key must match allowCredentials")
                        }
                        val valObj = evalByCredObj.optJSONObject(key)
                            ?: throw prfDomException(false, SyntaxError(), "PRF evaluation input must be a JSON object")
                        put(key, hashPrfValuesJson(valObj, isRegistration = false))
                    }
                }
            } else {
                null
            }
        } else {
            null
        }

        val eval = if (!prfObj.isNull("eval")) {
            val evalObj = prfObj.optJSONObject("eval")
                ?: throw prfDomException(isRegistration, SyntaxError(), "PRF eval must be a JSON object")
            hashPrfValuesJson(evalObj, isRegistration)
        } else {
            null
        }

        return PrfExtensionInput(eval = eval, evalByCredential = evalByCredential)
    }

    /**
     * Extract and hash 'first' and optional 'second' PRF evaluation inputs while preserving valid 0-byte salts ("").
     */
    private fun hashPrfValuesJson(valObj: JSONObject, isRegistration: Boolean): PrfValues {
        // Check string presence directly instead of non-empty length so valid 0-byte salts ("") are preserved
        val firstStr = valObj.opt("first") as? String
            ?: throw prfDomException(isRegistration, SyntaxError(), "PRF evaluation input missing 'first'")
        val firstBytes = decodeAndHashPrfSalt(firstStr, isRegistration)
        val secondBytes = if (!valObj.isNull("second")) {
            val secondStr = valObj.opt("second") as? String
                ?: throw prfDomException(isRegistration, SyntaxError(), "PRF evaluation input invalid 'second'")
            decodeAndHashPrfSalt(secondStr, isRegistration)
        } else {
            null
        }
        return PrfValues(first = firstBytes, second = secondBytes)
    }

    /**
     * Strictly decode canonical unpadded Base64URL PRF input bytes and compute SHA-256("WebAuthn PRF\x00" || input).
     */
    private fun decodeAndHashPrfSalt(b64Url: String, isRegistration: Boolean): ByteArray {
        // Verify round-trip canonical encoding since Android Base64.decode silently skips invalid characters
        val rawBytes = try {
            CryptoUtils.decodeBase64Url(b64Url)
        } catch (_: IllegalArgumentException) {
            null
        }?.takeIf { CryptoUtils.encodeBase64UrlNoPadding(it) == b64Url }
            ?: throw prfDomException(isRegistration, SyntaxError(), "Invalid base64url in PRF evaluation input")
        return CryptoUtils.sha256(PRF_HASH_PREFIX + rawBytes)
    }

    /**
     * Map WebAuthn PRF input validation failures directly to standard CredentialManager DOMExceptions.
     */
    private fun prfDomException(isRegistration: Boolean, domError: DomError, message: String): Exception =
        if (isRegistration) {
            CreatePublicKeyCredentialDomException(domError, message)
        } else {
            GetPublicKeyCredentialDomException(domError, message)
        }

    private fun PrfExtensionOutput.toClientExtensionJson(isRegistration: Boolean): JSONObject = JSONObject().apply {
        // Populate "enabled" exclusively during registration per WebAuthn Level 3 §10.1.4
        if (isRegistration) {
            put("enabled", enabled ?: (results != null))
        }
        results?.let { res ->
            put("results", JSONObject().apply {
                put("first", CryptoUtils.encodeBase64UrlNoPadding(res.first))
                res.second?.let { put("second", CryptoUtils.encodeBase64UrlNoPadding(res.second)) }
            })
        }
    }

    /**
     * Assemble WebAuthn AuthenticationResponseJSON string from a CTAP2 GetAssertionResponse per WebAuthn §5.1.
     */
    fun buildGetAssertionResponseJson(
        response: Ctap2Response.GetAssertionResponse,
        clientDataJsonBytes: ByteArray,
        fallbackAllowList: List<CredentialDescriptor>? = null,
        prfRequested: Boolean = false
    ): String {
        val effectiveCredId = response.credentialId.takeIf { it.isNotEmpty() }
            ?: fallbackAllowList?.firstOrNull()?.id
            ?: ByteArray(0)
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(effectiveCredId)

        val clientExtensionResults = JSONObject().apply {
            // Initialize "prf" to an empty dictionary when requested in GetAssertion per WebAuthn Level 3 §10.1.4
            if (response.prf != null) {
                put("prf", response.prf.toClientExtensionJson(isRegistration = false))
            } else if (prfRequested) {
                put("prf", JSONObject())
            }
        }

        return JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("type", "public-key")
            put("authenticatorAttachment", "cross-platform")
            put("response", JSONObject().apply {
                put("clientDataJSON", CryptoUtils.encodeBase64UrlNoPadding(clientDataJsonBytes))
                put("authenticatorData", CryptoUtils.encodeBase64UrlNoPadding(response.authenticatorData))
                put("signature", CryptoUtils.encodeBase64UrlNoPadding(response.signature))
                response.userHandle?.takeIf { it.isNotEmpty() }?.let { uh ->
                    put("userHandle", CryptoUtils.encodeBase64UrlNoPadding(uh))
                }
            })
            put("clientExtensionResults", clientExtensionResults)
        }.toString()
    }

    /**
     * Assemble WebAuthn RegistrationResponseJSON string from a CTAP2 MakeCredentialResponse per WebAuthn §5.1.
     * Strip attestation statement while retaining the 16-byte AAGUID when [attestationPreference] is "none" per WebAuthn Level 3 §5.1.3,
     * and populate authenticatorData, publicKeyAlgorithm, SPKI publicKey, and optional credProps/prf clientExtensionResults.
     */
    fun buildMakeCredentialResponseJson(
        response: Ctap2Response.MakeCredentialResponse,
        clientDataJsonBytes: ByteArray,
        attestationPreference: String = "none",
        credPropsRequested: Boolean = false,
        isDiscoverableKey: Boolean = false,
        prfRequested: Boolean = false
    ): String {
        val stripAttestation = attestationPreference == "none"
        // Retain the 16-byte AAGUID in authData when attestation conveyance is "none" per WebAuthn Level 3 §5.1.3.
        val effectiveAuthData = response.authData

        val parsedAuthData = parseAttestedAuthData(effectiveAuthData)
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(parsedAuthData.credentialId)

        val attestationObjectMap = mapOf(
            "fmt" to if (stripAttestation) "none" else response.fmt,
            "authData" to effectiveAuthData,
            "attStmt" to if (stripAttestation) emptyMap<Any, Any>() else response.attStmt
        )
        val attestationObjectBytes = CtapCodec.SimpleCbor.write(attestationObjectMap)

        val clientExtensionResults = JSONObject().apply {
            // Populate WebAuthn §10.1.3 CredentialPropertiesOutput ("rk" boolean) when requested by the Relying Party
            if (credPropsRequested) {
                put("credProps", JSONObject().put("rk", isDiscoverableKey))
            }
            if (response.prf != null) {
                put("prf", response.prf.toClientExtensionJson(isRegistration = true))
            } else if (prfRequested) {
                // Report enabled=false when the Relying Party requested PRF at registration but the authenticator does not support it per WebAuthn Level 3 §10.1.4
                put("prf", JSONObject().put("enabled", false))
            }
        }

        return JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("type", "public-key")
            put("authenticatorAttachment", "cross-platform")
            put("response", JSONObject().apply {
                put("clientDataJSON", CryptoUtils.encodeBase64UrlNoPadding(clientDataJsonBytes))
                put("authenticatorData", CryptoUtils.encodeBase64UrlNoPadding(effectiveAuthData))
                put("attestationObject", CryptoUtils.encodeBase64UrlNoPadding(attestationObjectBytes))
                // Include hardware and platform transports matching AuthenticatorInfo so relying parties permit subsequent USB, NFC, or hybrid assertions
                put("transports", JSONArray(listOf("hybrid", "internal", "nfc", "usb")))
                put("publicKeyAlgorithm", parsedAuthData.coseAlgorithm)
                parsedAuthData.spkiPublicKeyBytes?.let { spki ->
                    put("publicKey", CryptoUtils.encodeBase64UrlNoPadding(spki))
                }
            })
            put("clientExtensionResults", clientExtensionResults)
        }.toString()
    }

    private data class ParsedAttestedAuthData(
        val credentialId: ByteArray,
        val coseAlgorithm: Long,
        val spkiPublicKeyBytes: ByteArray?
    )

    /**
     * Extract credentialId, COSEAlgorithmIdentifier (key 3), and DER SubjectPublicKeyInfo from authenticatorData
     * per WebAuthn §6.1 & §6.5.1:
     * rpIdHash (32) + flags (1) + signCount (4) + aaguid (16) + credIdLen (2, big-endian) + credentialId (L) + credentialPublicKey (CBOR).
     */
    private fun parseAttestedAuthData(authData: ByteArray): ParsedAttestedAuthData {
        if (authData.size < 55) {
            return ParsedAttestedAuthData(ByteArray(0), -7L, null)
        }
        val flags = authData[32].toInt() and 0xFF
        val hasAttestedCredData = (flags and 0x40) != 0
        if (!hasAttestedCredData) {
            return ParsedAttestedAuthData(ByteArray(0), -7L, null)
        }

        val credIdLen = ByteBuffer.wrap(authData, 53, 2).short.toInt() and 0xFFFF
        val coseKeyOffset = 55 + credIdLen
        if (authData.size < coseKeyOffset) {
            return ParsedAttestedAuthData(ByteArray(0), -7L, null)
        }

        val credentialId = authData.copyOfRange(55, coseKeyOffset)
        if (authData.size == coseKeyOffset) {
            return ParsedAttestedAuthData(credentialId, -7L, null)
        }

        val coseSlice = authData.copyOfRange(coseKeyOffset, authData.size)
        val coseMap = runCatching {
            CtapCodec.SimpleCbor.read(coseSlice, strict = false, allowTrailingBytes = true) as? Map<*, *>
        }.getOrNull()

        val alg = (coseMap?.get(3L) as? Number)?.toLong() ?: -7L
        val spkiBytes = runCatching { coseMap?.let(::convertCoseKeyToSpki) }.getOrNull()

        return ParsedAttestedAuthData(
            credentialId = credentialId,
            coseAlgorithm = alg,
            spkiPublicKeyBytes = spkiBytes
        )
    }

    /**
     * Convert COSE_Key map into DER-encoded SubjectPublicKeyInfo (SPKI) bytes per WebAuthn §5.2.1.1.
     */
    private fun convertCoseKeyToSpki(coseMap: Map<*, *>): ByteArray? {
        val kty = (coseMap[1L] as? Number)?.toInt() ?: return null
        return when (kty) {
            2 -> {
                // EC2 uncompressed public keys per WebAuthn §5.8.5:
                // crv 1 = P-256 (32B), crv 2 = P-384 (48B), crv 3 = P-521 (66B)
                val crv = (coseMap[-1L] as? Number)?.toInt() ?: return null
                val xBytes = coseMap[-2L] as? ByteArray ?: return null
                val yBytes = coseMap[-3L] as? ByteArray ?: return null
                val (curveName, coordLen) = when (crv) {
                    1 -> "secp256r1" to 32
                    2 -> "secp384r1" to 48
                    3 -> "secp521r1" to 66
                    else -> return null
                }
                if (xBytes.size != coordLen || yBytes.size != coordLen) return null

                val params = AlgorithmParameters.getInstance("EC").apply {
                    init(ECGenParameterSpec(curveName))
                }.getParameterSpec(ECParameterSpec::class.java)
                val point = ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes))
                KeyFactory.getInstance("EC")
                    .generatePublic(ECPublicKeySpec(point, params))
                    .encoded
            }
            1 -> {
                // OKP (Ed25519 / EdDSA: crv = 6, x = -2) -> RFC 8410 12-byte SPKI header + 32-byte raw key
                val crv = (coseMap[-1L] as? Number)?.toInt()
                val xBytes = coseMap[-2L] as? ByteArray ?: return null
                if (crv != 6 || xBytes.size != 32) return null
                byteArrayOf(0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00) + xBytes
            }
            3 -> {
                // RSA (RS256: n = -1, e = -2)
                val nBytes = coseMap[-1L] as? ByteArray ?: return null
                val eBytes = coseMap[-2L] as? ByteArray ?: return null
                val spec = RSAPublicKeySpec(BigInteger(1, nBytes), BigInteger(1, eBytes))
                KeyFactory.getInstance("RSA").generatePublic(spec).encoded
            }
            else -> null
        }
    }

    private fun buildClientDataJson(
        type: String,
        challengeBase64Url: String,
        origin: String,
        packageName: String?
    ): ByteArray {
        val obj = JSONObject().apply {
            put("type", type)
            put("challenge", challengeBase64Url)
            put("origin", origin)
            put("crossOrigin", false)
            if (!packageName.isNullOrEmpty()) {
                put("androidPackageName", packageName)
            }
        }
        // Unescape forward slashes escaped by Android's JSONObject so serialized origin URLs comply with WebAuthn §5.8.1.1 CCDToString rules
        return obj.toString().replace("\\/", "/").toByteArray(Charsets.UTF_8)
    }

    private fun JSONArray.toDescriptorList(): List<CredentialDescriptor> {
        val list = mutableListOf<CredentialDescriptor>()
        for (i in 0 until length()) {
            val item = getJSONObject(i)
            val idBytes = CryptoUtils.decodeBase64Url(item.getString("id"))
            val typeStr = item.optString("type", "public-key")
            val transports = item.optJSONArray("transports")?.let { tArr ->
                List(tArr.length()) { idx -> tArr.getString(idx) }
            }
            list.add(CredentialDescriptor(type = typeStr, id = idBytes, transports = transports))
        }
        return list
    }
}