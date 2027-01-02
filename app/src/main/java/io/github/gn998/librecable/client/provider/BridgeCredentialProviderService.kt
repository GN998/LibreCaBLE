package io.github.gn998.librecable.client.provider

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Log
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import io.github.gn998.librecable.R
import io.github.gn998.librecable.client.ui.ClientQrPromptActivity
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 14+ CredentialProviderService that exposes a cross-device hybrid QR code option
 * during WebAuthn getCredential and createCredential ceremonies.
 */
class BridgeCredentialProviderService : CredentialProviderService() {

    companion object {
        const val ACTION_CLIENT_GET_PASSKEY = "io.github.gn998.librecable.client.ACTION_GET_PASSKEY"
        const val ACTION_CLIENT_CREATE_PASSKEY = "io.github.gn998.librecable.client.ACTION_CREATE_PASSKEY"
        private val requestCodeGenerator = AtomicInteger(2000)
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        // Prevent self-looping when the local Authenticator mode invokes CredentialManager on the same device.
        if (request.callingAppInfo?.packageName == packageName) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        try {
            // Resolve resources via the active Service Context so system/per-app locale switches take effect immediately
            val icon = Icon.createWithResource(this, applicationInfo.icon)
            val entries = request.beginGetCredentialOptions
                .filterIsInstance<BeginGetPublicKeyCredentialOption>()
                .map { option ->
                    val rpId = runCatching {
                        JSONObject(option.requestJson).optString("rpId", "")
                    }.getOrDefault("")
                    val subtitle = rpId.ifEmpty { getString(R.string.provider_get_subtitle_fallback) }

                    val pendingIntent = buildSelectionPendingIntent(ACTION_CLIENT_GET_PASSKEY)
                    PublicKeyCredentialEntry.Builder(
                        context = this,
                        username = getString(R.string.provider_entry_scan_qr),
                        pendingIntent = pendingIntent,
                        beginGetPublicKeyCredentialOption = option
                    )
                        .setDisplayName(subtitle)
                        .setIcon(icon)
                        .build()
                }

            callback.onResult(BeginGetCredentialResponse(credentialEntries = entries))
        } catch (e: Exception) {
            Log.e("BridgeProviderService", "Failed to process onBeginGetCredentialRequest", e)
            callback.onError(GetCredentialUnknownException(e.message))
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        // Prevent self-looping when the local Authenticator mode invokes CredentialManager on the same device.
        if (request.callingAppInfo?.packageName == packageName) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }

        try {
            if (request is BeginCreatePublicKeyCredentialRequest) {
                val rpId = runCatching {
                    JSONObject(request.requestJson).optJSONObject("rp")?.optString("id", "") ?: ""
                }.getOrDefault("")
                val description = if (rpId.isNotEmpty()) {
                    getString(R.string.provider_create_description_with_rp, rpId)
                } else {
                    getString(R.string.provider_create_description)
                }

                val icon = Icon.createWithResource(this, applicationInfo.icon)
                val pendingIntent = buildSelectionPendingIntent(ACTION_CLIENT_CREATE_PASSKEY)

                val createEntry = CreateEntry.Builder(
                    accountName = getString(R.string.provider_entry_scan_qr),
                    pendingIntent = pendingIntent
                )
                    .setDescription(description)
                    .setIcon(icon)
                    .build()

                callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(createEntry)))
            } else {
                callback.onResult(BeginCreateCredentialResponse())
            }
        } catch (e: Exception) {
            Log.e("BridgeProviderService", "Failed to process onBeginCreateCredentialRequest", e)
            callback.onError(CreateCredentialUnknownException(e.message))
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) {
        // Stateless hybrid bridge maintains no persistent credential cache
        callback.onResult(null)
    }

    private fun buildSelectionPendingIntent(action: String): PendingIntent {
        val intent = Intent(applicationContext, ClientQrPromptActivity::class.java).apply {
            this.action = action
            setPackage(packageName)
        }
        return PendingIntent.getActivity(
            applicationContext,
            requestCodeGenerator.incrementAndGet(),
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }
}