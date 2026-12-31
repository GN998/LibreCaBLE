package io.github.gn998.librecable.client.provider

import android.content.Context
import androidx.credentials.provider.CallingAppInfo
import io.github.gn998.librecable.client.ctap.PreparedClientCeremony
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.security.CryptoUtils
import io.github.gn998.librecable.core.transport.SharedHttpClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Request
import okhttp3.Response
import org.json.JSONArray
import java.io.IOException
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resumeWithException

object PrivilegedAllowlist {

    // Accept both domain-ownership (handle_all_urls) and credential-sharing (get_login_creds) DAL relations for passkeys
    private const val RELATION_HANDLE_ALL_URLS = "delegate_permission/common.handle_all_urls"
    private const val RELATION_GET_LOGIN_CREDS = "delegate_permission/common.get_login_creds"
    private const val TARGET_NAMESPACE_ANDROID = "android_app"
    // Cap assetlinks.json at 1 MiB to prevent OOM on oversized responses
    private const val MAX_ASSETLINKS_BYTES = 1L shl 20
    // Pre-build colon-separated uppercase HexFormat to avoid per-byte boxing during DAL fingerprint checks
    private val CERT_FINGERPRINT_HEX_FORMAT = HexFormat { upperCase = true; bytes.byteSeparator = ":" }

    @Volatile
    private var cachedAllowlistJson: String? = null

    // Reuse SharedHttpClient pool/TLS while blocking redirect spoofing and bounding full body reads
    private val dalHttpClient by lazy {
        SharedHttpClient.sharedClient.newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .callTimeout(6, TimeUnit.SECONDS)
            .build()
    }

    /**
     * Load and cache privileged_apps.json from assets so browser origin checks do not repeat disk I/O.
     */
    private fun getAllowlistJson(context: Context): String {
        cachedAllowlistJson?.let { return it }
        return synchronized(this) {
            cachedAllowlistJson ?: context.applicationContext.assets
                .open("privileged_apps.json")
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
                .also { cachedAllowlistJson = it }
        }
    }

    /**
     * Authorize the CredentialProvider caller and assemble the client CTAP2 ceremony at a single boundary.
     * Validate allowlisted browsers locally without network I/O to preserve Related Origin Requests (ROR),
     * or enforce HTTPS Digital Asset Links verification for native Android apps.
     */
    suspend fun authorizeAndPrepare(
        context: Context,
        callingAppInfo: CallingAppInfo,
        rawClientDataHash: ByteArray?,
        assemble: (origin: String, clientDataHash: ByteArray?, packageName: String?) -> PreparedClientCeremony
    ): PreparedClientCeremony {
        if (callingAppInfo.isOriginPopulated()) {
            val privilegedOrigin = try {
                callingAppInfo.getOrigin(getAllowlistJson(context))
            } catch (e: Exception) {
                throw SecurityException("Failed to validate privileged caller allowlist", e)
            } ?: throw SecurityException(
                "Caller (${callingAppInfo.packageName}) requested a privileged origin but is not in privileged_apps.json"
            )
            // Forward external clientDataHash exclusively for allowlisted privileged callers per Android CredentialProvider spec
            return assemble(privilegedOrigin.removeSuffix("/"), rawClientDataHash, null)
        }

        val signers = callingAppInfo.signingInfo.apkContentsSigners?.takeIf { it.isNotEmpty() }
            ?: throw SecurityException("Caller (${callingAppInfo.packageName}) has no active signing certificates")
        val signerDigests = signers.map { CryptoUtils.sha256(it.toByteArray()) }

        // Hash the active APK signer per Android CredentialProvider guidelines so rotated v3 keys match current Digital Asset Links
        val origin = "android:apk-key-hash:${CryptoUtils.encodeBase64UrlNoPadding(signerDigests[0])}"
        // Assemble Ctap2Request first so Ctap2Model.requireValidRpId rejects malformed hosts before building the HTTPS URL
        val prepared = assemble(origin, null, callingAppInfo.packageName)
        val rpId = when (val req = prepared.ctapRequest) {
            is Ctap2Request.GetAssertion -> req.rpId
            is Ctap2Request.MakeCredential -> req.rpId
            else -> throw IllegalArgumentException("Unsupported client CTAP request")
        }
        verifyAssetLinks(rpId, callingAppInfo.packageName, signerDigests)
        return prepared
    }

    private suspend fun verifyAssetLinks(
        rpId: String,
        packageName: String,
        signerDigests: List<ByteArray>
    ) = withContext(Dispatchers.IO) {
        val requiredFingerprints = signerDigests.mapTo(HashSet(signerDigests.size)) { digest ->
            digest.toHexString(CERT_FINGERPRINT_HEX_FORMAT)
        }
        val call = dalHttpClient.newCall(
            Request.Builder().url("https://$rpId/.well-known/assetlinks.json").build()
        )
        try {
            val jsonText = suspendCancellableCoroutine { cont ->
                cont.invokeOnCancellation { call.cancel() }
                call.enqueue(object : Callback {
                    override fun onFailure(call: Call, e: IOException) {
                        if (cont.isActive) cont.resumeWithException(e)
                    }

                    override fun onResponse(call: Call, response: Response) {
                        val result = runCatching {
                            response.use { resp ->
                                check(resp.code == 200) { "HTTP ${resp.code}" }
                                val source = resp.body.source()
                                check(!source.request(MAX_ASSETLINKS_BYTES + 1L)) { "Response exceeds 1 MiB" }
                                source.readUtf8()
                            }
                        }
                        if (cont.isActive) cont.resumeWith(result)
                    }
                })
            }

            val statements = JSONArray(jsonText)
            val authorizedFingerprints = HashSet<String>()
            for (i in 0 until statements.length()) {
                val stmt = statements.optJSONObject(i) ?: continue
                if (stmt.optJSONArray("relation")?.hasAuthorizedRelation() != true) continue

                val target = stmt.optJSONObject("target") ?: continue
                if (target.optString("namespace") != TARGET_NAMESPACE_ANDROID ||
                    target.optString("package_name") != packageName
                ) continue

                val certs = target.optJSONArray("sha256_cert_fingerprints") ?: continue
                for (c in 0 until certs.length()) {
                    val fp = certs.optString(c).trim().uppercase(Locale.ROOT)
                    if (fp.isNotEmpty()) authorizedFingerprints.add(fp)
                }
                // Require every active APK signer to match when hasMultipleSigners() is true
                if (authorizedFingerprints.containsAll(requiredFingerprints)) return@withContext
            }
            throw SecurityException("Caller ($packageName) is not authorized by Digital Asset Links")
        } catch (e: CancellationException) {
            throw e
        } catch (e: SecurityException) {
            throw e
        } catch (e: Exception) {
            // Omit rpId from non-debug exception messages to avoid leaking WebAuthn RP PII via Log.w in release builds
            throw SecurityException("Digital Asset Links verification failed", e)
        }
    }

    private fun JSONArray.hasAuthorizedRelation(): Boolean {
        for (i in 0 until length()) {
            if (optString(i).let { it == RELATION_HANDLE_ALL_URLS || it == RELATION_GET_LOGIN_CREDS }) return true
        }
        return false
    }
}