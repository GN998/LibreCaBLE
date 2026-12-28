package io.github.gn998.librecable.core.ctap.model

import io.github.gn998.librecable.core.ctap.codec.CtapCodecException

/**
 * Represent a pair of 32-byte pre-hashed PRF evaluation salts or outputs per WebAuthn Level 3 §10.1.4.
 */
data class PrfValues(
    val first: ByteArray,
    val second: ByteArray? = null
)

/**
 * Represent CTAP2/WebAuthn PRF extension request inputs (eval and optional evalByCredential map keyed by Base64URL credential ID).
 */
data class PrfExtensionInput(
    val eval: PrfValues? = null,
    val evalByCredential: Map<String, PrfValues>? = null
)

/**
 * Represent CTAP2/WebAuthn PRF extension response outputs carried in unsignedExtensionOutputs["prf"].
 */
data class PrfExtensionOutput(
    val enabled: Boolean? = null,
    val results: PrfValues? = null
)

sealed class Ctap2Request {
    // Use singleton data objects to avoid allocating dummy fields for stateless GetInfo and Selection requests
    data object GetInfo : Ctap2Request()
    data object Selection : Ctap2Request()

    data class GetAssertion(
        val rpId: String,
        val clientDataHash: ByteArray,
        val allowList: List<CredentialDescriptor>? = null,
        val userVerification: String,
        // Default "up" to true per CTAP 2.3 §6.2.2 Step 4.5; false indicates a silent pre-flight probe
        val userPresence: Boolean = true,
        val prf: PrfExtensionInput? = null
    ) : Ctap2Request() {
        init {
            requireValidRpId(rpId)
        }
    }

    data class MakeCredential(
        val clientDataHash: ByteArray,
        val rpId: String,
        val rpName: String,
        val userId: ByteArray,
        val userName: String,
        val userDisplayName: String,
        val pubKeyCredParams: List<Map<String, Any>>,
        val excludeList: List<CredentialDescriptor>? = null,
        val options: Map<String, Boolean>? = null,
        val prf: PrfExtensionInput? = null,
        val attestationFormats: List<String>? = null,
        // Preserve WebAuthn tri-state requirements until peer GetInfo capability negotiation per CTAP 2.3 §6.1.1
        val residentKey: String = "discouraged",
        val userVerification: String = "preferred"
    ) : Ctap2Request() {
        init {
            requireValidRpId(rpId)
        }
    }
}

// Enforce canonical lowercase ASCII/Punycode domain syntax at the shared request boundary per WebAuthn L3 §4
// to prevent authority/path injection into privileged CredentialManager origins and reject IP literals.
private fun requireValidRpId(rpId: String) {
    if (!isValidRpId(rpId)) {
        throw CtapCodecException(CtapStatus.ERR_INVALID_PARAMETER, "Invalid rpId")
    }
}

private fun isValidRpId(rpId: String): Boolean {
    if (rpId.isEmpty() || rpId.length > 253) return false
    var labelLen = 0
    var labelStart = 0
    for (i in rpId.indices) {
        when (rpId[i]) {
            '.' -> {
                if (labelLen !in 1..63 || rpId[i - 1] == '-') return false
                labelLen = 0
                labelStart = i + 1
            }
            '-' -> {
                if (labelLen == 0) return false
                labelLen++
            }
            in 'a'..'z', in '0'..'9' -> labelLen++
            else -> return false
        }
    }
    // Require the final label (TLD or localhost) to start with an ASCII letter to reject numeric/hex IPv4 hosts
    return labelLen in 1..63 && rpId.last() != '-' && rpId[labelStart] in 'a'..'z'
}

data class CredentialDescriptor(
    val type: String,
    val id: ByteArray,
    // Preserve optional transport hints so CredentialManager providers can route credential lookups accurately
    val transports: List<String>? = null
)

sealed class Ctap2Response {
    data class GetInfoResponse(
        val versions: List<String>,
        val extensions: List<String>,
        val aaguid: ByteArray,
        val options: Map<String, Boolean>,
        val maxMsgSize: Int,
        val pinUvAuthProtocols: List<Int>,
        val algorithms: List<Map<String, Any>> = emptyList()
    ) : Ctap2Response()

    data object SelectionResponse : Ctap2Response()

    data class GetAssertionResponse(
        val credentialId: ByteArray,
        val authenticatorData: ByteArray,
        val signature: ByteArray,
        val userHandle: ByteArray? = null,
        // Indicate whether a credential was explicitly selected via the authenticator UI per CTAP 2.3 §6.2.2
        val userSelected: Boolean = false,
        val prf: PrfExtensionOutput? = null
    ) : Ctap2Response()

    data class MakeCredentialResponse(
        val fmt: String,
        val authData: ByteArray,
        val attStmt: Map<*, *>,
        val prf: PrfExtensionOutput? = null,
        val transports: List<String> = listOf("hybrid"),
        val rk: Boolean = false,
        val credentialId: ByteArray = ByteArray(0),
        val coseAlgorithm: Long = 0L,
        val coseKey: Map<*, *>? = null
    ) : Ctap2Response()

    data class ErrorResponse(val errorCode: Byte) : Ctap2Response()
}