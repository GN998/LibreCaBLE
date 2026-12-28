/*
 * Copyright (C) 2025-2026 LibreCaBLE Contributors
 *
 * This file is part of LibreCaBLE and is licensed under the GNU General Public License v3.0
 * (SPDX-License-Identifier: GPL-3.0-only).
 *
 * Portions of this file are adapted from microG GmsCore (org.microg.gms.fido.core.hybrid):
 *   SPDX-FileCopyrightText: 2025 microG Project Team
 *   SPDX-License-Identifier: Apache-2.0
 *
 * Modified for LibreCaBLE (refactored for CTAP 2.3 / PXP v1.0 compliance and concurrency safety).
 */

package io.github.gn998.librecable.authenticator.qr

import io.github.gn998.librecable.core.ctap.codec.CtapCodec
import io.github.gn998.librecable.core.security.TunnelConfigManager
import java.nio.ByteBuffer
import java.nio.ByteOrder

// Parse FIDO caBLE v2 (CTAP 2.3 / PXP v1.0) URI and QR code payloads
object HybridQrParser {

    // Map remaining byte count (0..6) to required base-10 digit count per PXP v1.0 §5.1
    private val PARTIAL_CHUNK_DIGITS = intArrayOf(0, 3, 5, 8, 10, 13, 15)

    // Parse a FIDO URI string (FIDO:/...) into a HybridQrData instance
    fun parse(uriString: String): HybridQrData? {
        try {
            val prefix = "fido:/"
            if (!uriString.startsWith(prefix, ignoreCase = true)) {
                return null
            }

            val encoded = uriString.substring(prefix.length)
            val cborBytes = decodeDigitPayload(encoded) ?: return null

            val cborMap = CtapCodec.SimpleCbor.read(cborBytes) as? Map<*, *> ?: return null

            // Query Long keys directly since SimpleCbor always deserializes unsigned integers as Long.
            // Enforce exact 16-byte QR secret length per CTAP 2.3 §11.5.1 & PXP v1.0 §5.3.1 (publicKey is validated during SEC1 decompression).
            val publicKey = cborMap[0L] as? ByteArray ?: return null
            val secret = (cborMap[1L] as? ByteArray)?.takeIf { it.size == 16 } ?: return null

            // Enforce mandatory unsigned numAssignedDomains (Key 2) per CTAP 2.3 §11.5.1 & PXP v1.0 §5.3.1.
            if ((cborMap[2L] as? Long)?.let { it >= 0L } != true) return null

            // Extract optional epoch seconds (Key 3) and flow hint (Key 5, defaulting unknown or absent values to "ga") per CTAP 2.3 §11.5.1 & PXP v1.0 §5.3.1
            val timestampSeconds = (cborMap[3L] as? Long)?.takeIf { it > 0L }
            val operationHint = when (val rawHint = cborMap[5L]) {
                is String -> rawHint
                is ByteArray -> String(rawHint, Charsets.UTF_8)
                else -> null
            }?.let { if (it == "mc") "mc" else "ga" } ?: "ga"

            // Default absent Key 6 to WebSockets (0), or intersect list entries with supported
            // channels (0 = WebSockets, 1 = BLE L2CAP) while ignoring unknown values per PXP v1.0 §5.3.1 & §6.1.
            val supportedTransports = if (!cborMap.containsKey(6L)) {
                setOf(0)
            } else {
                (cborMap[6L] as? List<*>)
                    ?.mapNotNull { item ->
                        when (item) {
                            0L -> 0
                            1L -> 1
                            else -> null
                        }
                    }
                    ?.toSet()
                    ?.takeIf { it.isNotEmpty() }
                    ?: return null
            }

            // In CTAP 2.3 §11.5.1 & PXP v1.0 §5.3.1, QR CBOR Key 2 is numAssignedDomains, NOT the tunnel server ID.
            // Resolve tunnel server ID dynamically to support user runtime overrides alongside build-time defaults.
            val tunnelServerId = TunnelConfigManager.getEffectiveTunnelId()

            return HybridQrData(
                publicKey = publicKey,
                secret = secret,
                tunnelServerId = tunnelServerId,
                timestampSeconds = timestampSeconds,
                operationHint = operationHint,
                supportedTransports = supportedTransports
            )
        } catch (e: Exception) {
            return null
        }
    }

    // Decode 17-digit base-10 chunks into little-endian 7-byte CBOR blocks per PXP v1.0 §5.1
    private fun decodeDigitPayload(encoded: String): ByteArray? {
        val length = encoded.length
        val fullBlocks = length / 17
        val remainder = length % 17

        val remainingBytes = PARTIAL_CHUNK_DIGITS.indexOfFirst { remainder == it }
        if (remainingBytes == -1) return null

        val totalBytes = fullBlocks * 7 + remainingBytes
        val result = ByteArray(totalBytes)
        val buffer = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)

        // Decode full 17-digit blocks into 7 bytes each
        for (i in 0 until fullBlocks) {
            val digitGroup = encoded.substring(i * 17, (i + 1) * 17)
            val longValue = digitGroup.toLongOrNull() ?: return null

            buffer.rewind()
            buffer.putLong(longValue)
            buffer.rewind()
            buffer.get(result, i * 7, 7)

            if (buffer.get() != 0.toByte()) return null
        }

        // Decode trailing partial block
        if (remainder > 0) {
            val remainingDigits = encoded.substring(fullBlocks * 17)
            val longValue = remainingDigits.toLongOrNull() ?: return null

            buffer.rewind()
            buffer.putLong(longValue)
            buffer.rewind()
            buffer.get(result, totalBytes - remainingBytes, remainingBytes)

            while (buffer.hasRemaining()) {
                if (buffer.get() != 0.toByte()) return null
            }
        }

        return result
    }
}