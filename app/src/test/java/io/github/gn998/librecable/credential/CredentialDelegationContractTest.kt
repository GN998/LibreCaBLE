package io.github.gn998.librecable.credential

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Intent
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.CredentialProviderService.EXTRA_CREATE_CREDENTIAL_EXCEPTION
import android.service.credentials.CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST
import android.service.credentials.CredentialProviderService.EXTRA_GET_CREDENTIAL_EXCEPTION
import android.service.credentials.CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.TextView
import androidx.credentials.CreateCredentialRequest
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.ConstraintError
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import io.github.gn998.librecable.authenticator.proxy.CredentialManagerProxy
import io.github.gn998.librecable.authenticator.ui.FidoQrScanActivity
import io.github.gn998.librecable.client.ctap.ClientWebAuthnAssembler
import io.github.gn998.librecable.client.ctap.PreparedClientCeremony
import io.github.gn998.librecable.client.provider.BridgeCredentialProviderService
import io.github.gn998.librecable.client.provider.PrivilegedAllowlist
import io.github.gn998.librecable.client.qr.HybridQrGenerator
import io.github.gn998.librecable.client.ui.ClientQrPromptActivity
import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.ctap.codec.CtapCodecException
import io.github.gn998.librecable.core.ctap.model.Ctap2Request
import io.github.gn998.librecable.core.ctap.model.Ctap2Response
import io.github.gn998.librecable.core.ctap.model.CtapStatus
import io.github.gn998.librecable.core.security.CryptoUtils
import io.github.gn998.librecable.core.session.BridgeForegroundService
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import org.json.JSONArray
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
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.shadows.ShadowNetworkCapabilities
import java.lang.reflect.Proxy
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.Continuation
import kotlin.coroutines.intrinsics.startCoroutineUninterceptedOrReturn

@RunWith(RobolectricTestRunner::class)
class CredentialDelegationContractTest {

    private val app get() = RuntimeEnvironment.getApplication()
    private val sampleHash = ByteArray(32) { (it + 0x11).toByte() }

    /**
     * Build a dynamic CredentialManager stub that suspends via yield() before executing test blocks
     * so checked Jetpack exceptions resume the caller continuation directly without Proxy wrapping.
     */
    private fun fakeCredentialManager(
        onGet: suspend (GetCredentialRequest) -> GetCredentialResponse = {
            throw UnsupportedOperationException("Unexpected getCredential")
        },
        onCreate: suspend (CreateCredentialRequest) -> CreateCredentialResponse = {
            throw UnsupportedOperationException("Unexpected createCredential")
        }
    ): CredentialManager {
        lateinit var instance: CredentialManager
        instance = Proxy.newProxyInstance(
            CredentialManager::class.java.classLoader,
            arrayOf(CredentialManager::class.java)
        ) { _, method, args ->
            @Suppress("UNCHECKED_CAST")
            when (method.name) {
                "getCredential" -> {
                    val req = args[1] as GetCredentialRequest
                    val cont = args[2] as Continuation<Any?>
                    val block: suspend () -> Any? = {
                        yield()
                        onGet(req)
                    }
                    block.startCoroutineUninterceptedOrReturn(cont)
                }
                "createCredential" -> {
                    val req = args[1] as CreateCredentialRequest
                    val cont = args[2] as Continuation<Any?>
                    val block: suspend () -> Any? = {
                        yield()
                        onCreate(req)
                    }
                    block.startCoroutineUninterceptedOrReturn(cont)
                }
                "toString" -> "FakeCredentialManager"
                "hashCode" -> 0
                "equals" -> args?.firstOrNull() === instance
                else -> throw UnsupportedOperationException("Unexpected CredentialManager call: ${method.name}")
            }
        } as CredentialManager
        return instance
    }

    /**
     * Construct a provider request Intent via Android 14 framework types so Jetpack PendingIntentHandler
     * materializes a real CallingAppInfo with populated origin and SigningInfo without reflection.
     */
    private fun buildProviderGetIntent(
        packageName: String,
        certBytes: ByteArray?,
        origin: String?,
        requestJson: String = """{"rpId":"example.com","challenge":"AAAA"}""",
        clientDataHash: ByteArray? = sampleHash
    ): Intent {
        val signingInfo = SigningInfo()
        if (certBytes != null) {
            Shadows.shadowOf(signingInfo).setSignatures(arrayOf(Signature(certBytes)))
        }
        val jetpackOpt = GetPublicKeyCredentialOption(
            requestJson = requestJson,
            clientDataHash = clientDataHash
        )
        val fwOpt = android.credentials.CredentialOption.Builder(
            jetpackOpt.type,
            jetpackOpt.requestData,
            jetpackOpt.candidateQueryData
        ).setIsSystemProviderRequired(jetpackOpt.isSystemProviderRequired).build()
        val fwReq = android.service.credentials.GetCredentialRequest(
            android.service.credentials.CallingAppInfo(packageName, signingInfo, origin),
            listOf(fwOpt)
        )
        return Intent(BridgeCredentialProviderService.ACTION_CLIENT_GET_PASSKEY)
            .setPackage(app.packageName)
            .putExtra(EXTRA_GET_CREDENTIAL_REQUEST, fwReq)
    }

    /**
     * Construct a provider create-credential Intent via Android 14 framework types to exercise
     * ClientQrPromptActivity registration error and cancellation mappings.
     */
    private fun buildProviderCreateIntent(
        packageName: String = "com.android.chrome",
        certBytes: ByteArray? = ByteArray(64) { (it + 0x21).toByte() },
        origin: String? = "https://example.com",
        requestJson: String = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"u","displayName":"U"},"challenge":"AAAA","pubKeyCredParams":[{"type":"public-key","alg":-7}]}""",
        clientDataHash: ByteArray? = sampleHash
    ): Intent {
        val signingInfo = SigningInfo()
        if (certBytes != null) {
            Shadows.shadowOf(signingInfo).setSignatures(arrayOf(Signature(certBytes)))
        }
        val jetpackReq = CreatePublicKeyCredentialRequest(
            requestJson = requestJson,
            clientDataHash = clientDataHash
        )
        val fwReq = android.service.credentials.CreateCredentialRequest(
            android.service.credentials.CallingAppInfo(packageName, signingInfo, origin),
            jetpackReq.type,
            jetpackReq.credentialData
        )
        return Intent(BridgeCredentialProviderService.ACTION_CLIENT_CREATE_PASSKEY)
            .setPackage(app.packageName)
            .putExtra(EXTRA_CREATE_CREDENTIAL_REQUEST, fwReq)
    }

    private fun <R, E : Throwable> captureOutcome(block: (OutcomeReceiver<R, E>) -> Unit): Result<R> {
        var captured: Result<R>? = null
        val receiver = object : OutcomeReceiver<R, E> {
            override fun onResult(result: R) {
                captured = Result.success(result)
            }

            override fun onError(error: E) {
                captured = Result.failure(error)
            }
        }
        block(receiver)
        return checkNotNull(captured) { "OutcomeReceiver was not invoked" }
    }

    @Test
    fun credentialManagerProxy_enforcesPrivilegedOriginRawClientDataHashAndSilentPreFlight() = runTest {
        val getCalls = AtomicInteger(0)
        val rpIdHash = CryptoUtils.sha256("login.example.com".toByteArray(Charsets.UTF_8))
        val credId = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val credIdB64 = CryptoUtils.encodeBase64UrlNoPadding(credId)

        val cm = fakeCredentialManager(
            onGet = { req ->
                getCalls.incrementAndGet()
                assertEquals("https://login.example.com", req.origin)
                val opt = req.credentialOptions.single() as GetPublicKeyCredentialOption
                assertArrayEquals(sampleHash, opt.clientDataHash)
                assertEquals("login.example.com", JSONObject(opt.requestJson).getString("rpId"))

                val authData = rpIdHash + byteArrayOf(0x05, 0, 0, 0, 1)
                val respJson = JSONObject()
                    .put("id", credIdB64)
                    .put("rawId", credIdB64)
                    .put(
                        "response",
                        JSONObject()
                            .put("authenticatorData", CryptoUtils.encodeBase64UrlNoPadding(authData))
                            .put("signature", CryptoUtils.encodeBase64UrlNoPadding(byteArrayOf(0x30, 0x02, 1, 2)))
                    ).toString()
                GetCredentialResponse(PublicKeyCredential(respJson))
            },
            onCreate = { req ->
                val createReq = req as CreatePublicKeyCredentialRequest
                assertEquals("https://login.example.com", createReq.origin)
                assertArrayEquals(sampleHash, createReq.clientDataHash)
                assertFalse(createReq.preferImmediatelyAvailableCredentials)

                val coseKey = CtapCodec.SimpleCbor.write(
                    mapOf(1L to 2L, 3L to -7L, -1L to 1L, -2L to ByteArray(32), -3L to ByteArray(32))
                )
                val authData = rpIdHash + byteArrayOf(0x45, 0, 0, 0, 1) + ByteArray(16) +
                    byteArrayOf(0x00, credId.size.toByte()) + credId + coseKey
                val attObj = CtapCodec.SimpleCbor.write(
                    mapOf("fmt" to "none", "authData" to authData, "attStmt" to emptyMap<String, Any>())
                )
                val regJson = JSONObject().put(
                    "response",
                    JSONObject().put("attestationObject", CryptoUtils.encodeBase64UrlNoPadding(attObj))
                ).toString()
                CreatePublicKeyCredentialResponse(regJson)
            }
        )

        val proxy = CredentialManagerProxy(app, cm)
        assertTrue(proxy.handleCtapRequest(Ctap2Request.GetInfo) is Ctap2Response.GetInfoResponse)
        assertEquals(Ctap2Response.SelectionResponse, proxy.handleCtapRequest(Ctap2Request.Selection))

        // Intercept up=false silent pre-flight probes without invoking Android CredentialManager UI
        val silentProbe = Ctap2Request.GetAssertion(
            rpId = "login.example.com",
            clientDataHash = sampleHash,
            userVerification = "required",
            userPresence = false
        )
        assertEquals(
            Ctap2Response.ErrorResponse(CtapStatus.ERR_NO_CREDENTIALS),
            proxy.handleCtapRequest(silentProbe)
        )
        assertEquals(0, getCalls.get())

        val interactiveGet = silentProbe.copy(userPresence = true)
        val getResp = proxy.handleCtapRequest(interactiveGet) as Ctap2Response.GetAssertionResponse
        assertEquals(1, getCalls.get())
        assertArrayEquals(credId, getResp.credentialId)

        val makeReq = Ctap2Request.MakeCredential(
            clientDataHash = sampleHash,
            rpId = "login.example.com",
            rpName = "Example",
            userId = byteArrayOf(9, 9),
            userName = "alice",
            userDisplayName = "Alice",
            pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L))
        )
        val makeResp = proxy.handleCtapRequest(makeReq) as Ctap2Response.MakeCredentialResponse
        assertEquals("none", makeResp.fmt)
    }

    @Test
    fun credentialManagerProxy_mapsDomAndSecurityExceptionsAndPropagatesCancellation() = runTest {
        val getReq = Ctap2Request.GetAssertion(
            rpId = "example.com",
            clientDataHash = sampleHash,
            userVerification = "required"
        )
        val makeReq = Ctap2Request.MakeCredential(
            clientDataHash = sampleHash,
            rpId = "example.com",
            rpName = "Example",
            userId = byteArrayOf(1),
            userName = "u",
            userDisplayName = "U",
            pubKeyCredParams = listOf(mapOf("type" to "public-key", "alg" to -7L))
        )

        suspend fun statusOnGet(error: Throwable): Byte {
            val proxy = CredentialManagerProxy(app, fakeCredentialManager(onGet = { throw error }))
            return (proxy.handleCtapRequest(getReq) as Ctap2Response.ErrorResponse).errorCode
        }

        suspend fun statusOnCreate(error: Throwable): Byte {
            val proxy = CredentialManagerProxy(app, fakeCredentialManager(onCreate = { throw error }))
            return (proxy.handleCtapRequest(makeReq) as Ctap2Response.ErrorResponse).errorCode
        }

        assertEquals(CtapStatus.ERR_NO_CREDENTIALS, statusOnGet(NoCredentialException("none")))
        assertEquals(
            CtapStatus.ERR_CREDENTIAL_EXCLUDED,
            statusOnCreate(CreatePublicKeyCredentialDomException(InvalidStateError(), "excluded"))
        )
        // Restrict 0x19 ERR_CREDENTIAL_EXCLUDED strictly to MakeCredential per CTAP 2.3 §6.1-6.2
        assertEquals(
            CtapStatus.ERR_OPERATION_DENIED,
            statusOnGet(GetPublicKeyCredentialDomException(InvalidStateError(), "invalid state"))
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_ALGORITHM,
            statusOnCreate(CreatePublicKeyCredentialDomException(NotSupportedError(), "alg"))
        )
        assertEquals(
            CtapStatus.ERR_UNSUPPORTED_ALGORITHM,
            statusOnGet(GetPublicKeyCredentialDomException(NotSupportedError(), "alg"))
        )
        assertEquals(
            CtapStatus.ERR_OPERATION_DENIED,
            statusOnGet(GetPublicKeyCredentialDomException(NotAllowedError(), "denied"))
        )
        assertEquals(CtapStatus.ERR_OPERATION_DENIED, statusOnGet(SecurityException("setOrigin denied")))

        // Preserve structured concurrency by rethrowing CancellationException instead of emitting spurious CTAP error frames
        val cancellingProxy = CredentialManagerProxy(
            app,
            fakeCredentialManager(onGet = { throw CancellationException("session cancelled") })
        )
        var cancelled = false
        try {
            cancellingProxy.handleCtapRequest(getReq)
        } catch (_: CancellationException) {
            cancelled = true
        }
        assertTrue(cancelled)
    }

    @Test
    fun providerService_blocksSamePackageSelfLoopAndLocksMutablePendingIntentPackage() {
        val service = Robolectric.buildService(BridgeCredentialProviderService::class.java).create().get()
        val getOption = BeginGetPublicKeyCredentialOption(
            Bundle(),
            "opt-id",
            """{"rpId":"login.example.com","challenge":"AAAA"}"""
        )

        // Block self-looping when local Authenticator mode calls CredentialManager on the same phone
        val selfCaller = CallingAppInfo(app.packageName, SigningInfo())
        val selfGetResp = captureOutcome<BeginGetCredentialResponse, androidx.credentials.exceptions.GetCredentialException> {
            service.onBeginGetCredentialRequest(BeginGetCredentialRequest(listOf(getOption), selfCaller), CancellationSignal(), it)
        }.getOrThrow()
        assertTrue(selfGetResp.credentialEntries.isEmpty())

        val selfCreateResp = captureOutcome<BeginCreateCredentialResponse, androidx.credentials.exceptions.CreateCredentialException> {
            service.onBeginCreateCredentialRequest(
                BeginCreatePublicKeyCredentialRequest(
                    """{"rp":{"id":"login.example.com"},"challenge":"AAAA"}""",
                    selfCaller,
                    Bundle()
                ),
                CancellationSignal(),
                it
            )
        }.getOrThrow()
        assertTrue(selfCreateResp.createEntries.isEmpty())

        // Populate entries for external callers with explicit package locking on FLAG_MUTABLE PendingIntents
        val externalCaller = CallingAppInfo("com.android.chrome", SigningInfo())
        val extGetResp = captureOutcome<BeginGetCredentialResponse, androidx.credentials.exceptions.GetCredentialException> {
            service.onBeginGetCredentialRequest(BeginGetCredentialRequest(listOf(getOption), externalCaller), CancellationSignal(), it)
        }.getOrThrow()
        val getEntry = extGetResp.credentialEntries.single() as PublicKeyCredentialEntry
        assertEquals("Scan QR code", getEntry.username)
        assertEquals("login.example.com", getEntry.displayName)
        val getPendingShadow = Shadows.shadowOf(getEntry.pendingIntent)
        assertEquals(app.packageName, getPendingShadow.savedIntent.`package`)
        assertEquals(BridgeCredentialProviderService.ACTION_CLIENT_GET_PASSKEY, getPendingShadow.savedIntent.action)

        val extCreateResp = captureOutcome<BeginCreateCredentialResponse, androidx.credentials.exceptions.CreateCredentialException> {
            service.onBeginCreateCredentialRequest(
                BeginCreatePublicKeyCredentialRequest(
                    """{"rp":{"id":"login.example.com"},"challenge":"AAAA"}""",
                    externalCaller,
                    Bundle()
                ),
                CancellationSignal(),
                it
            )
        }.getOrThrow()
        val createEntry = extCreateResp.createEntries.single()
        assertEquals("Scan QR code", createEntry.accountName)
        val createPendingShadow = Shadows.shadowOf(createEntry.pendingIntent)
        assertEquals(app.packageName, createPendingShadow.savedIntent.`package`)
        assertEquals(BridgeCredentialProviderService.ACTION_CLIENT_CREATE_PASSKEY, createPendingShadow.savedIntent.action)

        val clearOutcome = captureOutcome<Void?, androidx.credentials.exceptions.ClearCredentialException> {
            service.onClearCredentialStateRequest(ProviderClearCredentialStateRequest(externalCaller), CancellationSignal(), it)
        }
        assertTrue(clearOutcome.isSuccess)
    }

    @Test
    fun privilegedAllowlistAndPromptActivity_permitRorRejectUntrustedCallersAndPopulateCancellation() {
        val testCert = ByteArray(64) { (it + 0x31).toByte() }

        // Reject untrusted browser against the real bundled assets/privileged_apps.json
        val untrustedIntent = buildProviderGetIntent(
            packageName = "com.untrusted.browser",
            certBytes = testCert,
            origin = "https://example.com"
        )
        val untrustedCaller = PendingIntentHandler.retrieveProviderGetCredentialRequest(untrustedIntent)!!.callingAppInfo
        assertThrows(SecurityException::class.java) {
            kotlinx.coroutines.runBlocking {
                PrivilegedAllowlist.authorizeAndPrepare(app, untrustedCaller, sampleHash) { origin, hash, pkg ->
                    ClientWebAuthnAssembler.prepareGetAssertion("""{"rpId":"example.com","challenge":"AAAA"}""", origin, hash, pkg)
                }
            }
        }

        // Verify client assembler accepts cross-origin Related Origin Requests (origin host != rpId) and forwards rawClientDataHash verbatim
        val preparedRor = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = """{"rpId":"auth.brand.example","challenge":"AAAA"}""",
            origin = "https://portal.brand-group.example",
            providedClientDataHash = sampleHash,
            packageName = null
        )
        val rorReq = preparedRor.ctapRequest as Ctap2Request.GetAssertion
        assertEquals("auth.brand.example", rorReq.rpId)
        assertArrayEquals(sampleHash, rorReq.clientDataHash)
        assertEquals("{}", String(preparedRor.clientDataJsonBytes, Charsets.UTF_8))

        // Reject native app caller with missing active APK signers
        val unsignedNativeCaller = CallingAppInfo("com.native.unsigned", SigningInfo())
        assertThrows(SecurityException::class.java) {
            kotlinx.coroutines.runBlocking {
                PrivilegedAllowlist.authorizeAndPrepare(app, unsignedNativeCaller, sampleHash) { origin, hash, pkg ->
                    ClientWebAuthnAssembler.prepareGetAssertion("""{"rpId":"example.com","challenge":"AAAA"}""", origin, hash, pkg)
                }
            }
        }

        // Strip rawClientDataHash for non-privileged native callers, synthesize android:apk-key-hash origin, and block malformed rpId pre-network
        val signedNativeIntent = buildProviderGetIntent(
            packageName = "com.native.app",
            certBytes = testCert,
            origin = null
        )
        val signedNativeCaller = PendingIntentHandler.retrieveProviderGetCredentialRequest(signedNativeIntent)!!.callingAppInfo
        var nativeOrigin: String? = null
        var nativeForwardedHash: ByteArray? = sampleHash
        var nativePkg: String? = null
        val expectedApkOrigin = "android:apk-key-hash:${CryptoUtils.encodeBase64UrlNoPadding(CryptoUtils.sha256(testCert))}"
        assertThrows(CtapCodecException::class.java) {
            kotlinx.coroutines.runBlocking {
                PrivilegedAllowlist.authorizeAndPrepare(app, signedNativeCaller, sampleHash) { origin, hash, pkg ->
                    nativeOrigin = origin
                    nativeForwardedHash = hash
                    nativePkg = pkg
                    ClientWebAuthnAssembler.prepareGetAssertion("""{"rpId":"evil.com/path","challenge":"AAAA"}""", origin, hash, pkg)
                }
            }
        }
        assertEquals(expectedApkOrigin, nativeOrigin)
        assertNull(nativeForwardedHash)
        assertEquals("com.native.app", nativePkg)

        // Verify ClientQrPromptActivity sets FLAG_SECURE and populates PendingIntentHandler cancellation exception on user back press
        val controller = Robolectric.buildActivity(ClientQrPromptActivity::class.java, untrustedIntent).create()
        val activity = controller.get()
        assertTrue((activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
        activity.onBackPressedDispatcher.onBackPressed()
        assertTrue(activity.isFinishing)

        val shadowActivity = Shadows.shadowOf(activity)
        assertEquals(Activity.RESULT_OK, shadowActivity.resultCode)
        val cancelException = shadowActivity.resultIntent.getParcelableExtra(
            EXTRA_GET_CREDENTIAL_EXCEPTION,
            android.credentials.GetCredentialException::class.java
        )
        assertNotNull(cancelException)
        assertEquals("User dismissed QR code prompt", cancelException?.message)
        controller.destroy()
    }

    @Test
    fun privilegedAllowlist_acceptsPasskeyDalRelationsAndRejectsUnknown() {
        val method = PrivilegedAllowlist::class.java
            .getDeclaredMethod("hasAuthorizedRelation", JSONArray::class.java)
            .apply { isAccessible = true }

        fun isRelationAuthorized(vararg relations: String): Boolean =
            method.invoke(PrivilegedAllowlist, JSONArray(relations.toList())) as Boolean

        // Accept both handle_all_urls (required for Android passkeys) and get_login_creds DAL relations
        assertTrue(isRelationAuthorized("delegate_permission/common.handle_all_urls"))
        assertTrue(isRelationAuthorized("delegate_permission/common.get_login_creds"))
        assertTrue(
            isRelationAuthorized(
                "delegate_permission/common.handle_all_urls",
                "delegate_permission/common.get_login_creds"
            )
        )

        // Reject empty and unknown DAL relations
        assertFalse(isRelationAuthorized())
        assertFalse(isRelationAuthorized("delegate_permission/common.unknown_relation", ""))
    }

    @Test
    fun fidoQrScanActivity_rejectsNonViewAndHistoryReplayIntents() {
        val validUri = Uri.parse(HybridQrGenerator.generateQrSession(operationHint = "mc").fidoUri)

        // Reject explicit launches without ACTION_VIEW or with non-VIEW actions before starting foreground services
        val blockedIntents = listOf(
            Intent(app, FidoQrScanActivity::class.java).setData(validUri),
            Intent(Intent.ACTION_MAIN, validUri),
            Intent(Intent.ACTION_VIEW, validUri).addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)
        )

        for (blockedIntent in blockedIntents) {
            val controller = Robolectric.buildActivity(FidoQrScanActivity::class.java, blockedIntent).create()
            assertTrue(controller.get().isFinishing)
            assertNull(Shadows.shadowOf(app).nextStartedService)
            controller.destroy()
        }
    }

    @Test
    fun clientQrPromptActivity_mapsCtapStatusesAndTransportDisconnectsToWebAuthnExceptions() {
        val handleRespMethod = ClientQrPromptActivity::class.java.getDeclaredMethod(
            "handleCtapResponse",
            PreparedClientCeremony::class.java,
            Ctap2Response::class.java
        ).apply { isAccessible = true }
        val failMethod = ClientQrPromptActivity::class.java.getDeclaredMethod(
            "failCeremony",
            String::class.java,
            DomError::class.java
        ).apply { isAccessible = true }

        val preparedGet = ClientWebAuthnAssembler.prepareGetAssertion(
            requestJson = """{"rpId":"example.com","challenge":"AAAA"}""",
            origin = "https://example.com",
            providedClientDataHash = sampleHash
        )
        val preparedCreate = ClientWebAuthnAssembler.prepareMakeCredential(
            requestJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"u","displayName":"U"},"challenge":"AAAA","pubKeyCredParams":[{"type":"public-key","alg":-7}]}""",
            origin = "https://example.com",
            providedClientDataHash = sampleHash
        )

        fun inspectGetExceptionType(trigger: (ClientQrPromptActivity) -> Unit): String {
            val intent = buildProviderGetIntent("com.android.chrome", ByteArray(32) { 1 }, "https://example.com")
            val controller = Robolectric.buildActivity(ClientQrPromptActivity::class.java, intent).create()
            return try {
                val activity = controller.get()
                trigger(activity)
                assertTrue(activity.isFinishing)
                val shadow = Shadows.shadowOf(activity)
                assertEquals(Activity.RESULT_OK, shadow.resultCode)
                shadow.resultIntent.getParcelableExtra(
                    EXTRA_GET_CREDENTIAL_EXCEPTION,
                    android.credentials.GetCredentialException::class.java
                )!!.type
            } finally {
                controller.destroy()
            }
        }

        fun inspectCreateExceptionType(trigger: (ClientQrPromptActivity) -> Unit): String {
            val controller = Robolectric.buildActivity(ClientQrPromptActivity::class.java, buildProviderCreateIntent()).create()
            return try {
                val activity = controller.get()
                trigger(activity)
                assertTrue(activity.isFinishing)
                val shadow = Shadows.shadowOf(activity)
                assertEquals(Activity.RESULT_OK, shadow.resultCode)
                shadow.resultIntent.getParcelableExtra(
                    EXTRA_CREATE_CREDENTIAL_EXCEPTION,
                    android.credentials.CreateCredentialException::class.java
                )!!.type
            } finally {
                controller.destroy()
            }
        }

        val notAllowedGetType = GetPublicKeyCredentialDomException(NotAllowedError(), "denied").type
        val notAllowedCreateType = CreatePublicKeyCredentialDomException(NotAllowedError(), "denied").type

        // Map 0x2E ERR_NO_CREDENTIALS and transport disconnects to NotAllowedError per WebAuthn L3 §5.1.4 & Chromium CredManHelper expectations
        assertEquals(
            notAllowedGetType,
            inspectGetExceptionType { handleRespMethod.invoke(it, preparedGet, Ctap2Response.ErrorResponse(CtapStatus.ERR_NO_CREDENTIALS)) }
        )
        assertEquals(
            notAllowedGetType,
            inspectGetExceptionType { failMethod.invoke(it, "Connection closed before authentication completed.", NotAllowedError()) }
        )
        assertEquals(
            notAllowedCreateType,
            inspectCreateExceptionType { failMethod.invoke(it, "BLE L2CAP connection failed: I/O error", NotAllowedError()) }
        )

        // Preserve user cancellation types for 0x27 ERR_OPERATION_DENIED and asymmetric ConstraintError/NotAllowedError for 0x2B
        assertEquals(
            GetCredentialCancellationException().type,
            inspectGetExceptionType { handleRespMethod.invoke(it, preparedGet, Ctap2Response.ErrorResponse(CtapStatus.ERR_OPERATION_DENIED)) }
        )
        assertEquals(
            CreateCredentialCancellationException().type,
            inspectCreateExceptionType { handleRespMethod.invoke(it, preparedCreate, Ctap2Response.ErrorResponse(CtapStatus.ERR_OPERATION_DENIED)) }
        )
        assertEquals(
            notAllowedGetType,
            inspectGetExceptionType { handleRespMethod.invoke(it, preparedGet, Ctap2Response.ErrorResponse(CtapStatus.ERR_UNSUPPORTED_OPTION)) }
        )
        assertEquals(
            CreatePublicKeyCredentialDomException(ConstraintError(), "rk").type,
            inspectCreateExceptionType { handleRespMethod.invoke(it, preparedCreate, Ctap2Response.ErrorResponse(CtapStatus.ERR_UNSUPPORTED_OPTION)) }
        )
    }

    @Test
    fun fidoQrScanActivity_isTunnelNetworkAvailable_permitsUnvalidatedInternetAndBlocksOfflineOrCaptivePortal() {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val shadowCm = Shadows.shadowOf(cm)
        val method = FidoQrScanActivity::class.java.getDeclaredMethod("isTunnelNetworkAvailable").apply {
            isAccessible = true
        }
        val controller = Robolectric.buildActivity(FidoQrScanActivity::class.java, Intent()).create()
        try {
            shadowCm.setDefaultNetworkActive(true)
            val activeNet = checkNotNull(cm.activeNetwork)

            // Permit internet-capable networks without NET_CAPABILITY_VALIDATED so GMS-Free AOSP ROMs and VPN tunnels are not skipped
            val internetCaps = ShadowNetworkCapabilities.newInstance()
            Shadows.shadowOf(internetCaps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            shadowCm.setNetworkCapabilities(activeNet, internetCaps)
            assertTrue(method.invoke(controller.get()) as Boolean)

            // Block unauthenticated captive portals and networks lacking NET_CAPABILITY_INTERNET
            Shadows.shadowOf(internetCaps).addCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            shadowCm.setNetworkCapabilities(activeNet, internetCaps)
            assertFalse(method.invoke(controller.get()) as Boolean)

            val localOnlyCaps = ShadowNetworkCapabilities.newInstance()
            shadowCm.setNetworkCapabilities(activeNet, localOnlyCaps)
            assertFalse(method.invoke(controller.get()) as Boolean)

            // Block when no active network is connected
            shadowCm.setDefaultNetworkActive(false)
            assertFalse(method.invoke(controller.get()) as Boolean)
        } finally {
            shadowCm.setDefaultNetworkActive(true)
            controller.destroy()
        }
    }

    private fun collectSheetTexts(activity: Activity): List<String> {
        val texts = mutableListOf<String>()
        fun traverse(group: ViewGroup) {
            for (i in 0 until group.childCount) {
                when (val child = group.getChildAt(i)) {
                    is TextView -> texts.add(child.text.toString())
                    is ViewGroup -> traverse(child)
                }
            }
        }
        traverse(activity.findViewById(android.R.id.content))
        return texts
    }

    @Test
    fun fidoQrScanActivity_rejectsMalformedQrBeforeStartingForegroundService() {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val shadowCm = Shadows.shadowOf(cm)
        val btAdapter = checkNotNull(app.getSystemService(BluetoothManager::class.java)?.adapter)
        val shadowApp = Shadows.shadowOf(app)

        // Grant BLE permissions and enable Bluetooth to verify malformed keys still fail closed before FGS promotion
        shadowApp.grantPermissions(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
        Shadows.shadowOf(btAdapter).apply {
            setEnabled(true)
            setState(BluetoothAdapter.STATE_ON)
        }
        shadowCm.setDefaultNetworkActive(false)

        try {
            val validUri = HybridQrGenerator.generateQrSession(operationHint = "mc").fidoUri
            val offCurvePub = (1..32).map { x ->
                ByteArray(33).apply {
                    this[0] = 0x02
                    this[32] = x.toByte()
                }
            }.first { candidate ->
                runCatching { CryptoHelper.decompressECKey(candidate) }.isFailure
            }
            val offCurveCbor = CtapCodec.SimpleCbor.write(
                mapOf(0L to offCurvePub, 1L to ByteArray(16) { 1 }, 2L to 2L)
            )
            val offCurveUri = "FIDO:/" + HybridQrGenerator.encodeDigitPayload(offCurveCbor)
            val signedChunkUri = "FIDO:/+" + validUri.substring("FIDO:/".length + 1)
            val oversizedUri = "FIDO:/" + "0".repeat(4097)

            for (malformedUri in listOf(offCurveUri, signedChunkUri, oversizedUri)) {
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(malformedUri))
                val controller = Robolectric.buildActivity(FidoQrScanActivity::class.java, intent).create()
                try {
                    val activity = controller.get()
                    assertFalse(activity.isFinishing)
                    assertTrue("Invalid FIDO QR code." in collectSheetTexts(activity))
                    assertNull(shadowApp.nextStartedService)
                } finally {
                    controller.destroy()
                }
            }
        } finally {
            shadowCm.setDefaultNetworkActive(true)
            shadowApp.denyPermissions(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
        }
    }

    @Test
    fun fidoQrScanActivity_deduplicatesCaseNormalizedUriAndReplacesActiveSession() {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val shadowCm = Shadows.shadowOf(cm)
        val btAdapter = checkNotNull(app.getSystemService(BluetoothManager::class.java)?.adapter)
        val shadowApp = Shadows.shadowOf(app)

        shadowApp.grantPermissions(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
        Shadows.shadowOf(btAdapter).apply {
            setEnabled(true)
            setState(BluetoothAdapter.STATE_ON)
        }
        // Keep ConnectivityManager offline so session startup never issues live external WebSocket requests
        shadowCm.setDefaultNetworkActive(false)

        val mcSession = HybridQrGenerator.generateQrSession(operationHint = "mc")
        val gaSession = HybridQrGenerator.generateQrSession(operationHint = "ga")
        val lowerMcIntent = Intent(Intent.ACTION_VIEW, Uri.parse(mcSession.fidoUri.lowercase()))
        val controller = Robolectric.buildActivity(FidoQrScanActivity::class.java, lowerMcIntent).create()

        try {
            val activity = controller.get()
            assertTrue("Create Passkey on Nearby Device" in collectSheetTexts(activity))
            val firstStarted = checkNotNull(shadowApp.nextStartedService)
            assertEquals(BridgeForegroundService::class.java.name, firstStarted.component?.className)
            assertNull(shadowApp.nextStartedService)

            // Ignore duplicate singleTop intent differing only in scheme case so active prompts are not restarted
            controller.newIntent(Intent(Intent.ACTION_VIEW, Uri.parse(mcSession.fidoUri)))
            assertFalse(activity.isFinishing)
            assertNull(shadowApp.nextStartedService)

            // Replace active session cleanly when a distinct valid FIDO:/ URI arrives
            controller.newIntent(Intent(Intent.ACTION_VIEW, Uri.parse(gaSession.fidoUri)))
            assertTrue("Sign In on Nearby Device" in collectSheetTexts(activity))
            val secondStarted = checkNotNull(shadowApp.nextStartedService)
            assertEquals(BridgeForegroundService::class.java.name, secondStarted.component?.className)
            assertNull(shadowApp.nextStartedService)

            // Abort active session without starting a new FGS if a subsequent singleTop intent is malformed
            controller.newIntent(Intent(Intent.ACTION_VIEW, Uri.parse("FIDO:/99999999999999999")))
            assertTrue("Invalid FIDO QR code." in collectSheetTexts(activity))
            assertNull(shadowApp.nextStartedService)
        } finally {
            controller.destroy()
            shadowCm.setDefaultNetworkActive(true)
            shadowApp.denyPermissions(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
        }
    }

    @Test
    fun privilegedAllowlist_certFingerprintHexFormat_emitsColonUppercaseIndependentOfLocale() {
        val hexFormatField = PrivilegedAllowlist::class.java
            .getDeclaredField("CERT_FINGERPRINT_HEX_FORMAT")
            .apply { isAccessible = true }
        val hexFormat = hexFormatField.get(PrivilegedAllowlist) as HexFormat

        val digest = ByteArray(32) { i ->
            when (i) {
                0 -> 0x00
                1 -> 0x09
                2 -> 0x0A
                3 -> 0x0F
                4 -> 0x7F
                5 -> 0x80.toByte()
                30 -> 0xAB.toByte()
                31 -> 0xFF.toByte()
                else -> (i * 7).toByte()
            }
        }
        val expected = digest.joinToString(":") { "%02X".format(Locale.ROOT, it) }

        val previousLocale = Locale.getDefault()
        try {
            // Verify HexFormat output stays ASCII uppercase colon-separated under non-Latin case-mapping locales
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val formatted = digest.toHexString(hexFormat)
            assertEquals(95, formatted.length)
            assertEquals(expected, formatted)
            assertFalse(formatted.startsWith(":"))
            assertFalse(formatted.endsWith(":"))
            assertEquals("", ByteArray(0).toHexString(hexFormat))
        } finally {
            Locale.setDefault(previousLocale)
        }
    }
}