package io.github.gn998.librecable.client.qr

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

object QrBitmapRenderer {

    /**
     * Render a FIDO:/ URI string into a square ARGB_8888 Bitmap using ZXing's matrix encoder.
     * Uppercase FIDO:/ URIs automatically leverage QR Alphanumeric mode for compact symbol density.
     */
    fun render(content: String, sizePx: Int): Bitmap {
        // Rely on ZXing's default 4-module quiet zone per ISO/IEC 18004
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M)
        val bitMatrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val width = bitMatrix.width
        val height = bitMatrix.height
        val pixels = IntArray(width * height)

        // Leave light modules transparent (0x00000000) so the host view's rounded card background shows through
        for (y in 0 until height) {
            val offset = y * width
            for (x in 0 until width) {
                if (bitMatrix.get(x, y)) pixels[offset + x] = Color.BLACK
            }
        }

        return Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888)
    }
}