package io.github.gn998.librecable.client.transport.ble

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.ParcelUuid
import android.util.Log
import io.github.gn998.librecable.core.transport.noise.CryptoHelper
import io.github.gn998.librecable.core.transport.noise.DecryptedBleAdvert
import java.util.UUID

// Resolve BluetoothLeScanner and BluetoothAdapter dynamically per session so toggling system Bluetooth does not leave stale references
class HybridBleScanner(
    private val scannerProvider: () -> BluetoothLeScanner?,
    private val adapterProvider: () -> BluetoothAdapter? = { null }
) {

    private val fidoServiceUuid = ParcelUuid(UUID.fromString("0000fff9-0000-1000-8000-00805f9b34fb"))
    private var activeCallback: ScanCallback? = null

    /**
     * Start low-latency BLE scanning for caBLE v2 service data (0xFFF9) and trial-decrypt incoming frames
     * against the 64-byte [eidKey] per PXP §5.4.1. Stop scanning immediately upon the first valid match.
     */
    @Synchronized
    fun startScanning(
        eidKey: ByteArray,
        onAdvertMatched: (DecryptedBleAdvert) -> Unit,
        onFailure: ((Int) -> Unit)? = null
    ): Boolean {
        stopScanning()

        val scanner = scannerProvider()
        if (scanner == null) {
            Log.e("HybridBleScanner", "BLE Scanner not available")
            return false
        }

        // Match both standard PXP Service Data (AD type 0x16) and legacy Service UUID (AD type 0x02/0x03) advertisements
        // Enforce a 20-byte zero mask per PXP v1.0 §5.4.1 so controller APCF filters reject <20B beacons without empty-mask firmware quirks
        val filters = listOf(
            ScanFilter.Builder()
                .setServiceData(fidoServiceUuid, ByteArray(20), ByteArray(20))
                .build(),
            ScanFilter.Builder()
                .setServiceUuid(fidoServiceUuid)
                .build()
        )

        // Enable extended advertising reception strictly on LE 1M primary PHY when supported per PXP §5.4.1
        // so L2CAP PSM suffixes (>20 bytes) are received without Coded PHY polling (curPhy=255) disrupting CoC setup.
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .apply {
                if (adapterProvider()?.isLeExtendedAdvertisingSupported == true) {
                    setLegacy(false)
                    setPhy(BluetoothDevice.PHY_LE_1M)
                }
            }
            .build()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult?) {
                val scanRecord = result?.scanRecord ?: return
                val serviceData = scanRecord.getServiceData(fidoServiceUuid) ?: return

                val decrypted = CryptoHelper.trialDecryptEid(eidKey, serviceData, result.device) ?: return

                // Stop BLE radio scanning under lock before invoking network connection on the critical path
                val wonRace = synchronized(this@HybridBleScanner) {
                    if (activeCallback === this) {
                        try {
                            scannerProvider()?.stopScan(this)
                        } catch (e: Exception) {
                            Log.w("HybridBleScanner", "Failed to stop scan after match", e)
                        }
                        activeCallback = null
                        true
                    } else {
                        false
                    }
                }

                if (wonRace) {
                    Log.d("HybridBleScanner", "Matched and decrypted caBLE v2 BLE advertisement")
                    onAdvertMatched(decrypted)
                }
            }

            override fun onScanFailed(errorCode: Int) {
                Log.e("HybridBleScanner", "BLE Scan failed with errorCode: $errorCode")
                val shouldNotify = synchronized(this@HybridBleScanner) {
                    if (activeCallback === this) {
                        activeCallback = null
                        true
                    } else {
                        false
                    }
                }
                if (shouldNotify) {
                    onFailure?.invoke(errorCode)
                }
            }
        }

        return try {
            scanner.startScan(filters, settings, callback)
            activeCallback = callback
            true
        } catch (e: SecurityException) {
            Log.e("HybridBleScanner", "SecurityException: Missing BLUETOOTH_SCAN permission", e)
            false
        } catch (e: Exception) {
            Log.e("HybridBleScanner", "Unexpected error starting BLE scan", e)
            false
        }
    }

    @Synchronized
    fun stopScanning() {
        val callback = activeCallback ?: return
        try {
            scannerProvider()?.stopScan(callback)
            Log.d("HybridBleScanner", "BLE Scanning stopped")
        } catch (e: Exception) {
            Log.w("HybridBleScanner", "Failed to stop BLE scanning", e)
        } finally {
            activeCallback = null
        }
    }
}