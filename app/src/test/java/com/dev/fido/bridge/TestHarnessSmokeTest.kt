package com.dev.fido.bridge

import android.os.Build
import com.dev.fido.bridge.core.security.CryptoUtils
import com.dev.fido.bridge.core.security.TunnelConfigManager
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class TestHarnessSmokeTest {

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun bootstrap_initializesAppResourcesAndVirtualClock() = runTest {
        val app = RuntimeEnvironment.getApplication()
        assertTrue(app is BridgeApplication)
        assertEquals(Build.VERSION_CODES.UPSIDE_DOWN_CAKE, Build.VERSION.SDK_INT)

        // Verify BridgeApplication.onCreate() already initialized TunnelConfigManager and bundled assets
        assertEquals(BuildConfig.TUNNEL_ID, TunnelConfigManager.getEffectiveTunnelId())
        val allowlistBytes = app.assets.open("privileged_apps.json").use { it.readBytes() }
        assertTrue(allowlistBytes.isNotEmpty())

        // Verify Android Base64 execution in JVM sandbox and virtual-clock delay fast-forwarding
        val probe = byteArrayOf(0x01, 0x02, 0x03, 0xFE.toByte())
        assertArrayEquals(probe, CryptoUtils.decodeBase64Url(CryptoUtils.encodeBase64UrlNoPadding(probe)))

        delay(60_000L)
        assertEquals(60_000L, currentTime)
    }
}