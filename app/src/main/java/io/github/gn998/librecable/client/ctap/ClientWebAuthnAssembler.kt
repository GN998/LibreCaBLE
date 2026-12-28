package io.github.gn998.librecable.client.ctap

import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SyntaxError
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.ctap.model.CredentialDescriptor
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.PrfExtensionInput
import io.github.gn998.librecable.core.ctap.model.PrfExtensionOutput
import io.github.gn998.librecable.core.ctap.model.PrfValues
import io.github.gn998.librecable.core.security.CryptoUtils
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPublicKeySpec

internal class WebAuthnDomException(val domError: DomError, message: String) : IllegalArgumentException(message)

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
    private val PLACEHOLDER_CLIENT_DATA_JSON = "{}".toByteArray(Charsets.UTF_8)

    // Coerce JSON null and unknown userVerification strings to "preferred" per WebAuthn Level 3 §2.1.1 & §5.4
    private fun JSONObject?.optUserVerification(): String =
        (this?.opt("userVerification") as? String)
            ?.takeIf { it == "required" || it == "discouraged" }
            ?: "preferred"

    // Normalize residentKey against valid enum values before falling back to requireResidentKey per WebAuthn Level 3 §5.1.3 & §5.4.4
    private fun JSONObject?.optResidentKey(): String =
        (this?.opt("residentKey") as? String)
            ?.takeIf { it == "required" || it == "preferred" || it == "discouraged" }
            ?: if (this?.optBoolean("requireResidentKey", false) == true) "required" else "discouraged"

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
        val uv = json.optUserVerification()

        val (clientDataBytes, effectiveHash) =
            resolveClientData("webauthn.get", challengeB64, origin, providedClientDataHash, packageName)

        val allowList = json.optJSONArray("allowCredentials")?.toDescriptorList()
        val prfInput = json.optJSONObject("extensions")?.optJSONObject("prf")?.let { prfObj ->
            parseAndHashPrfInput(prfObj, allowList.orEmpty())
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
        // Coerce JSON null and unknown attestation conveyance strings to "none" per WebAuthn Level 3 §5.1.3 & §5.4.7
        val attestationPref = (json.opt("attestation") as? String)
            ?.takeIf { it == "indirect" || it == "direct" || it == "enterprise" }
            ?: "none"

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
        val rkReq = authSel.optResidentKey()
        val uvReq = authSel.optUserVerification()

        val extObj = json.optJSONObject("extensions")
        // Extract WebAuthn §10.1.3 credProps extension input if requested by the Relying Party
        val credPropsRequested = extObj?.optBoolean("credProps", false) == true
        val prfInput = extObj?.optJSONObject("prf")?.let { prfObj ->
            parseAndHashPrfInput(prfObj, allowList = null)
        }

        val (clientDataBytes, effectiveHash) =
            resolveClientData("webauthn.create", challengeB64, origin, providedClientDataHash, packageName)

        val ctapReq = Ctap2Request.MakeCredential(
            clientDataHash = effectiveHash,
            rpId = rpId,
            rpName = rpName,
            userId = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            pubKeyCredParams = pubKeyCredParams,
            excludeList = excludeList,
            prf = prfInput,
            residentKey = rkReq,
            userVerification = uvReq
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
     * Parse WebAuthn PRF extension JSON and domain-hash raw evaluation points into 32-byte salts
     * per WebAuthn Level 3 §10.1.4. Pass null [allowList] during registration and non-null during authentication.
     */
    private fun parseAndHashPrfInput(
        prfObj: JSONObject,
        allowList: List<CredentialDescriptor>?
    ): PrfExtensionInput {
        val eval = prfObj.optJSONObject("eval")?.let(::hashPrfValuesJson)
        if (prfObj.isNull("evalByCredential")) return PrfExtensionInput(eval = eval)

        val evalByCredObj = prfObj.getJSONObject("evalByCredential")
        // Reject registration evalByCredential or non-empty evalByCredential without allowCredentials per WebAuthn L3 §10.1.4
        if (allowList == null || (evalByCredObj.length() > 0 && allowList.isEmpty())) {
            throw WebAuthnDomException(NotSupportedError(), "prf.evalByCredential is not supported without allowCredentials")
        }
        if (evalByCredObj.length() == 0) return PrfExtensionInput(eval = eval)

        val allowedIdsB64 = allowList.mapNotNullTo(HashSet(allowList.size)) { desc ->
            desc.id.takeIf { it.isNotEmpty() }?.let(CryptoUtils::encodeBase64UrlNoPadding)
        }
        val evalByCredential = buildMap<String, PrfValues> {
            for (key in evalByCredObj.keys()) {
                // Match against canonical unpadded Base64URL IDs to reject empty, padded ('='), malformed, or unallowed keys per WebAuthn L3 §3 & §10.1.4
                if (key !in allowedIdsB64) {
                    throw WebAuthnDomException(SyntaxError(), "Invalid or unallowed prf.evalByCredential key")
                }
                hashPrfValuesJson(evalByCredObj.getJSONObject(key))?.let { put(key, it) }
            }
        }.takeIf { it.isNotEmpty() }

        return PrfExtensionInput(eval = eval, evalByCredential = evalByCredential)
    }

    private fun hashPrfValuesJson(valObj: JSONObject): PrfValues? {
        // Match raw String values so 0-byte ("") PRF inputs hash per WebAuthn L3 §10.1.4 while ignoring absent or JSONObject.NULL fields
        fun hashSalt(key: String) = (valObj.opt(key) as? String)
            ?.let { CryptoUtils.sha256(PRF_HASH_PREFIX + CryptoUtils.decodeBase64Url(it)) }
        return hashSalt("first")?.let { PrfValues(first = it, second = hashSalt("second")) }
    }

    private fun PrfExtensionOutput.toClientExtensionJson(isRegistration: Boolean): JSONObject = JSONObject().apply {
        // Populate "enabled" exclusively during registration per WebAuthn Level 3 §10.1.4
        if (isRegistration) {
            put("enabled", enabled ?: (results != null))
        }
        results?.let { res ->
            put("results", JSONObject().apply {
                put("first", CryptoUtils.encodeBase64UrlNoPadding(res.first))
                res.second?.let { put("second", CryptoUtils.encodeBase64UrlNoPadding(it)) }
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
        prfRequested: Boolean = false
    ): String {
        val stripAttestation = attestationPreference == "none"
        // Retain the 16-byte AAGUID in authData when attestation conveyance is "none" per WebAuthn Level 3 §5.1.3.
        val effectiveAuthData = response.authData
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(response.credentialId)

        val attestationObjectMap = mapOf(
            "fmt" to if (stripAttestation) "none" else response.fmt,
            "authData" to effectiveAuthData,
            "attStmt" to if (stripAttestation) emptyMap<Any, Any>() else response.attStmt
        )
        val attestationObjectBytes = CtapCodec.SimpleCbor.write(attestationObjectMap)

        val clientExtensionResults = JSONObject().apply {
            // Populate WebAuthn §10.1.3 CredentialPropertiesOutput ("rk" boolean) when requested by the Relying Party
            if (credPropsRequested) {
                put("credProps", JSONObject().put("rk", response.rk))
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
                // Report the peer authenticator's advertised GetInfo transports merged with "hybrid" per WebAuthn Level 3 §5.1.3 & §5.2.1.1
                put("transports", JSONArray(response.transports))
                put("publicKeyAlgorithm", response.coseAlgorithm)
                runCatching { response.coseKey?.let(::convertCoseKeyToSpki) }.getOrNull()?.let { spki ->
                    put("publicKey", CryptoUtils.encodeBase64UrlNoPadding(spki))
                }
            })
            put("clientExtensionResults", clientExtensionResults)
        }.toString()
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
            7 -> {
                // AKP (ML-DSA-44 = -48, ML-DSA-65 = -49, ML-DSA-87 = -50: alg = 3, pub = -1) ->
                // RFC 9881 22-byte SPKI header (OID 2.16.840.1.101.3.4.3.{17..19}, absent parameters) + FIPS 204 key
                val pubBytes = coseMap[-1L] as? ByteArray ?: return null
                val (oidLeaf, keyLen) = when ((coseMap[3L] as? Number)?.toLong()) {
                    -48L -> 0x11 to 1312
                    -49L -> 0x12 to 1952
                    -50L -> 0x13 to 2592
                    else -> return null
                }
                if (pubBytes.size != keyLen) return null
                val seqLen = keyLen + 18
                val bitLen = keyLen + 1
                byteArrayOf(
                    0x30, 0x82.toByte(), (seqLen ushr 8).toByte(), seqLen.toByte(),
                    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidLeaf.toByte(),
                    0x03, 0x82.toByte(), (bitLen ushr 8).toByte(), bitLen.toByte(), 0x00
                ) + pubBytes
            }
            else -> null
        }
    }

    private fun resolveClientData(
        type: String,
        challengeBase64Url: String,
        origin: String,
        providedClientDataHash: ByteArray?,
        packageName: String?
    ): Pair<ByteArray, ByteArray> {
        if (providedClientDataHash != null) {
            // Fail closed on invalid privileged clientDataHash and emit a JSON placeholder per Android CredentialProvider guidance
            require(providedClientDataHash.size == 32) { "clientDataHash must be 32 bytes" }
            return PLACEHOLDER_CLIENT_DATA_JSON to providedClientDataHash
        }
        val clientDataBytes = buildString(128) {
            // Serialize CollectedClientData with deterministic field order and CCDToString escaping per WebAuthn Level 3 §5.8.1.1
            append("{\"type\":")
            appendCcdString(type)
            append(",\"challenge\":")
            appendCcdString(challengeBase64Url)
            append(",\"origin\":")
            appendCcdString(origin)
            append(",\"crossOrigin\":false")
            if (!packageName.isNullOrEmpty()) {
                append(",\"androidPackageName\":")
                appendCcdString(packageName)
            }
            append('}')
        }.toByteArray(Charsets.UTF_8)
        return clientDataBytes to CryptoUtils.sha256(clientDataBytes)
    }

    private fun StringBuilder.appendCcdString(value: String) {
        append('"')
        for (ch in value) {
            when {
                ch == '"' -> append("\\\"")
                ch == '\\' -> append("\\\\")
                ch < ' ' -> {
                    val hex = "0123456789abcdef"
                    append("\\u00")
                    append(hex[ch.code ushr 4])
                    append(hex[ch.code and 0x0F])
                }
                else -> append(ch)
            }
        }
        append('"')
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