package com.dev.fido.bridge.client.ctap

import com.dev.fido.bridge.core.ctap.codec.CtapCodec
import com.dev.fido.bridge.core.ctap.codec.CtapCodec.requireField
import com.dev.fido.bridge.core.ctap.codec.CtapCodecException
import com.dev.fido.bridge.core.ctap.model.CredentialDescriptor
import com.dev.fido.bridge.core.ctap.model.Ctap2Request
import com.dev.fido.bridge.core.ctap.model.Ctap2Response
import com.dev.fido.bridge.core.ctap.model.CtapStatus
import com.dev.fido.bridge.core.ctap.model.PrfExtensionInput
import com.dev.fido.bridge.core.ctap.model.PrfValues
import com.dev.fido.bridge.core.security.CryptoUtils
import java.util.Arrays

/**
 * Client-side CTAP2 encoder (for outbound commands) and decoder (for inbound authenticator responses)
 * per CTAP 2.3 §6 & §8.
 */
object ClientCtapCodec {

    data class NegotiatedCommand(
        val payload: ByteArray,
        val expectedRpIdHash: ByteArray? = null,
        val requireUp: Boolean = true,
        val requireUv: Boolean = false,
        val effectiveRk: Boolean = false,
        val peerTransports: List<String> = listOf("hybrid")
    )

    private class ValidatedAuthData(
        val credentialId: ByteArray = ByteArray(0),
        val coseAlgorithm: Long = 0L,
        val coseKey: Map<*, *>? = null
    )

    private fun decodeGetInfoMap(getInfoBytes: ByteArray): Map<*, *>? = runCatching {
        val cborSlice = if (getInfoBytes.isNotEmpty() && getInfoBytes[0] == CtapStatus.SUCCESS) {
            getInfoBytes.copyOfRange(1, getInfoBytes.size)
        } else {
            getInfoBytes
        }
        CtapCodec.SimpleCbor.read(cborSlice, strict = false) as? Map<*, *>
    }.getOrNull()

    /**
     * Negotiate peer rk/uv options (key 4), PRF extension (key 2), transports (key 9), and advertised
     * algorithms (key 10) in a single GetInfo CBOR pass and serialize the outbound CTAP2 command per CTAP 2.3 §6.1.1, §6.2.1 & §6.4.
     */
    fun encodeRequest(request: Ctap2Request, getInfoBytes: ByteArray): NegotiatedCommand {
        val infoMap = decodeGetInfoMap(getInfoBytes)
        val optionsInfo = infoMap?.get(4L) as? Map<*, *>
        val supportsRk = optionsInfo?.get("rk") == true
        val supportsBuiltInUv = optionsInfo?.get("uv") == true
        val supportsPrf = (infoMap?.get(2L) as? List<*>)?.contains("prf") == true
        val peerTransports = buildSet {
            add("hybrid")
            (infoMap?.get(9L) as? List<*>)?.forEach { item ->
                (item as? String)?.takeIf { it.isNotEmpty() }?.let(::add)
            }
        }.sorted()

        return when (request) {
            is Ctap2Request.GetInfo -> NegotiatedCommand(byteArrayOf(0x04))
            is Ctap2Request.Selection -> NegotiatedCommand(byteArrayOf(0x0B))
            is Ctap2Request.MakeCredential -> {
                if (request.residentKey == "required" && !supportsRk) {
                    throw CtapCodecException(CtapStatus.ERR_UNSUPPORTED_OPTION, "Authenticator does not support discoverable credentials")
                }
                if (request.userVerification == "required" && !supportsBuiltInUv) {
                    throw CtapCodecException(CtapStatus.ERR_UNSUPPORTED_OPTION, "Authenticator does not support built-in user verification")
                }
                // Filter pubKeyCredParams against integer COSE algorithms in peer GetInfo (key 10) when advertised
                val effectiveParams = (infoMap?.get(10L) as? List<*>)?.takeIf { it.isNotEmpty() }?.let { rawAlgs ->
                    val peerAlgs = rawAlgs.mapNotNullTo(HashSet()) { entry ->
                        (entry as? Map<*, *>)?.takeIf { it["type"] == "public-key" }?.get("alg") as? Long
                    }
                    request.pubKeyCredParams.filter { it["type"] == "public-key" && (it["alg"] as? Long) in peerAlgs }
                        .ifEmpty { throw CtapCodecException(CtapStatus.ERR_UNSUPPORTED_ALGORITHM, "No common public-key algorithm") }
                } ?: request.pubKeyCredParams
                val effectiveRk = supportsRk && (request.residentKey == "required" || request.residentKey == "preferred")
                val effectiveUv = supportsBuiltInUv && (request.userVerification == "required" || request.userVerification == "preferred")
                val map = buildMap<Long, Any> {
                    put(1L, request.clientDataHash)
                    put(2L, buildMap<String, Any> {
                        put("id", request.rpId)
                        if (request.rpName.isNotEmpty()) put("name", request.rpName)
                    })
                    put(3L, buildMap<String, Any> {
                        put("id", request.userId)
                        if (request.userName.isNotEmpty()) put("name", request.userName)
                        if (request.userDisplayName.isNotEmpty()) put("displayName", request.userDisplayName)
                    })
                    put(4L, effectiveParams)
                    request.excludeList?.takeIf { it.isNotEmpty() }?.let { list ->
                        put(5L, list.map { it.toCborMap() })
                    }
                    // Preserve empty {"prf": {}} maps when the peer advertises PRF so RPs without immediate
                    // registration eval salts still trigger hmac-secret creation per WebAuthn Level 3 §10.1.4.
                    if (request.prf != null && supportsPrf) {
                        put(6L, mapOf("prf" to request.prf.toCborMap()))
                    }
                    val optionsMap = buildMap<String, Boolean> {
                        if (effectiveRk) put("rk", true)
                        if (effectiveUv) put("uv", true)
                    }
                    if (optionsMap.isNotEmpty()) {
                        put(7L, optionsMap)
                    }
                }
                NegotiatedCommand(
                    payload = byteArrayOf(0x01) + CtapCodec.SimpleCbor.write(map),
                    expectedRpIdHash = CryptoUtils.sha256(request.rpId.toByteArray(Charsets.UTF_8)),
                    requireUp = true,
                    requireUv = request.userVerification == "required",
                    effectiveRk = effectiveRk,
                    peerTransports = peerTransports
                )
            }
            is Ctap2Request.GetAssertion -> {
                if (request.userVerification == "required" && !supportsBuiltInUv) {
                    throw CtapCodecException(CtapStatus.ERR_UNSUPPORTED_OPTION, "Authenticator does not support built-in user verification")
                }
                val map = buildMap<Long, Any> {
                    put(1L, request.rpId)
                    put(2L, request.clientDataHash)
                    request.allowList?.takeIf { it.isNotEmpty() }?.let { list ->
                        put(3L, list.map { it.toCborMap() })
                    }
                    // Omit PRF extension when unadvertised in peer GetInfo to avoid 5-level CBOR depth rejections
                    if (supportsPrf) {
                        request.prf?.toCborMap()?.takeIf { it.isNotEmpty() }?.let { prfCbor ->
                            put(4L, mapOf("prf" to prfCbor))
                        }
                    }
                    val optionsMap = buildMap<String, Boolean> {
                        if (!request.userPresence) put("up", false)
                        val wantsUv = request.userVerification == "required" || request.userVerification == "preferred"
                        if (wantsUv && supportsBuiltInUv) {
                            put("uv", true)
                        }
                    }
                    if (optionsMap.isNotEmpty()) {
                        put(5L, optionsMap)
                    }
                }
                NegotiatedCommand(
                    payload = byteArrayOf(0x02) + CtapCodec.SimpleCbor.write(map),
                    expectedRpIdHash = CryptoUtils.sha256(request.rpId.toByteArray(Charsets.UTF_8)),
                    requireUp = request.userPresence,
                    requireUv = request.userVerification == "required"
                )
            }
        }
    }

    private fun PrfExtensionInput.toCborMap(): Map<String, Any> = buildMap {
        eval?.let { put("eval", it.toCborMap()) }
        // Encode evalByCredential keys as raw credential ID byte strings per hybrid CTAP2 wire format
        evalByCredential?.mapNotNull { (credIdB64, vals) ->
            val credIdBytes = CryptoUtils.decodeBase64Url(credIdB64).takeIf { it.isNotEmpty() }
                ?: return@mapNotNull null
            credIdBytes to vals.toCborMap()
        }?.takeIf { it.isNotEmpty() }?.let { entries ->
            put("evalByCredential", entries.toMap())
        }
    }

    private fun PrfValues.toCborMap(): Map<String, Any> = buildMap {
        put("first", first)
        second?.let { put("second", it) }
    }

    private fun CredentialDescriptor.toCborMap(): Map<String, Any> = buildMap {
        put("type", type)
        put("id", id)
        transports?.takeIf { it.isNotEmpty() }?.let { put("transports", it) }
    }

    /**
     * Decode a raw CTAP2 response payload (1-byte status code followed by optional CBOR map)
     * given the originating [commandByte] (0x01 MakeCredential, 0x02 GetAssertion, or 0x0B Selection).
     */
    fun decodeResponse(
        commandByte: Byte,
        rawResponse: ByteArray,
        negotiated: NegotiatedCommand? = null
    ): Ctap2Response {
        if (rawResponse.isEmpty()) {
            throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Empty CTAP response payload")
        }
        val status = rawResponse[0]
        if (status != CtapStatus.SUCCESS) {
            return Ctap2Response.ErrorResponse(status)
        }
        if (commandByte == 0x0B.toByte()) {
            if (rawResponse.size != 1) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Selection response must not contain CBOR payload")
            }
            return Ctap2Response.SelectionResponse
        }

        val cborBytes = if (rawResponse.size > 1) rawResponse.copyOfRange(1, rawResponse.size) else ByteArray(0)
        // Use non-strict CBOR decoding for responses so authenticators with X.509 attestation certificates
        // or deeper extension structures do not fail the 4-level request depth check.
        val map = CtapCodec.SimpleCbor.read(cborBytes, strict = false) as? Map<*, *>
            ?: throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "CTAP response must be a CBOR map")

        return when (commandByte) {
            0x01.toByte() -> {
                val fmt: String = map.requireField(1L, "MakeCredential.fmt")
                val authData: ByteArray = map.requireField(2L, "MakeCredential.authData")
                val attStmt: Map<*, *> = map.requireField(3L, "MakeCredential.attStmt")
                val parsedAuth = validateAuthData(authData, expectAttestedCredData = true, negotiated = negotiated)
                Ctap2Response.MakeCredentialResponse(
                    fmt = fmt,
                    authData = authData,
                    attStmt = attStmt,
                    prf = CtapCodec.decodePrfExtensionOutput(map[6L]),
                    transports = negotiated?.peerTransports ?: listOf("hybrid"),
                    rk = negotiated?.effectiveRk == true,
                    credentialId = parsedAuth.credentialId,
                    coseAlgorithm = parsedAuth.coseAlgorithm,
                    coseKey = parsedAuth.coseKey
                )
            }
            0x02.toByte() -> {
                val credMap = map[1L] as? Map<*, *>
                val credentialId = (credMap?.get("id") as? ByteArray) ?: ByteArray(0)
                val authData: ByteArray = map.requireField(2L, "GetAssertion.authData")
                val signature: ByteArray = map.requireField(3L, "GetAssertion.signature")
                if (signature.isEmpty()) {
                    throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Empty GetAssertion signature")
                }
                validateAuthData(authData, expectAttestedCredData = false, negotiated = negotiated)
                val userMap = map[4L] as? Map<*, *>
                val userHandle = userMap?.get("id") as? ByteArray
                val userSelected = map[6L] == true
                // Extract unsignedExtensionOutputs from key 8 per CTAP 2.3 §6.2
                val prfOut = CtapCodec.decodePrfExtensionOutput(map[8L])
                Ctap2Response.GetAssertionResponse(
                    credentialId = credentialId,
                    authenticatorData = authData,
                    signature = signature,
                    userHandle = userHandle,
                    userSelected = userSelected,
                    prf = prfOut
                )
            }
            else -> throw CtapCodecException(CtapStatus.ERR_INVALID_COMMAND, "Unsupported response command context: $commandByte")
        }
    }

    /**
     * Validate authenticatorData layout, rpIdHash, flags, attestedCredentialData, and extension boundaries
     * per WebAuthn Level 3 §6.1, §6.1.3 & §6.5.1 before surfacing the response to upper layers.
     */
    private fun validateAuthData(
        authData: ByteArray,
        expectAttestedCredData: Boolean,
        negotiated: NegotiatedCommand?
    ): ValidatedAuthData {
        if (authData.size < 37) {
            throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "authData shorter than 37 bytes")
        }
        negotiated?.expectedRpIdHash?.let { expectedHash ->
            if (!Arrays.equals(authData, 0, 32, expectedHash, 0, 32)) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "authData rpIdHash mismatch")
            }
        }

        val flags = authData[32].toInt() and 0xFF
        // Reject impossible backup state (BE=0 with BS=1) and mismatched AT flag per WebAuthn L3 §6.1 & §6.1.3
        if ((flags and 0x18) == 0x10 || ((flags and 0x40) != 0) != expectAttestedCredData) {
            throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Invalid authData flags: 0x${"%02X".format(flags)}")
        }

        var cursor = 37
        var credentialId = ByteArray(0)
        var coseAlg = 0L
        var coseMap: Map<*, *>? = null

        if (expectAttestedCredData) {
            if (authData.size < 55) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Truncated attestedCredentialData")
            }
            val credIdLen = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
            val coseOffset = 55 + credIdLen
            if (credIdLen !in 1..1023 || authData.size <= coseOffset) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Invalid credentialIdLength: $credIdLen")
            }
            credentialId = authData.copyOfRange(55, coseOffset)

            val (rawCose, afterCose) = CtapCodec.SimpleCbor.readAt(authData, coseOffset, strict = false)
            val keyMap = rawCose as? Map<*, *>
                ?: throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "credentialPublicKey must be a CBOR map")
            // Enforce integer COSE kty (1) and 32-bit COSEAlgorithmIdentifier alg (3) per RFC 9052 §7 & WebAuthn L3 §6.5.1
            val alg = keyMap[3L] as? Long
            if (keyMap[1L] !is Long || alg == null || alg !in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Invalid COSE_Key kty or alg")
            }
            coseMap = keyMap
            coseAlg = alg
            cursor = afterCose
        }

        // Enforce exact byte consumption against ED flag (0x80) per WebAuthn L3 §6.1
        if ((flags and 0x80) != 0) {
            val (extObj, afterExt) = CtapCodec.SimpleCbor.readAt(authData, cursor, strict = false)
            if (extObj !is Map<*, *> || afterExt != authData.size) {
                throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Invalid authData extensions")
            }
        } else if (cursor != authData.size) {
            throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Unexpected trailing bytes in authData")
        }

        // Check UP/UV after structural validation so malformed payloads never masquerade as ERR_UNSUPPORTED_OPTION
        if (negotiated?.requireUp != false && (flags and 0x01) == 0) {
            throw CtapCodecException(CtapStatus.ERR_INVALID_CBOR, "Required UP flag missing in authData")
        }
        if (negotiated?.requireUv == true && (flags and 0x04) == 0) {
            throw CtapCodecException(CtapStatus.ERR_UNSUPPORTED_OPTION, "Required UV flag missing in authData")
        }

        return ValidatedAuthData(credentialId, coseAlg, coseMap)
    }
}