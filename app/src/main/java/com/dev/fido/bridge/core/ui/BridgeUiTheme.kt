package com.dev.fido.bridge.core.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Shared programmatic UI styling constants and modal bottom-sheet factory for authenticator and client prompts.
 */
object BridgeUiTheme {
    // Use compile-time ARGB integer constants to avoid runtime Color.parseColor string parsing overhead
    const val COLOR_TERMINAL_BG = 0xFF020617.toInt()
    const val COLOR_CARD_BG = 0xFF0F172A.toInt()
    const val COLOR_SCRIM = 0x88000000.toInt()
    const val COLOR_TEXT_TITLE = 0xFFF8FAFC.toInt()
    const val COLOR_TEXT_TERMINAL = 0xFFE2E8F0.toInt()
    const val COLOR_TEXT_STATUS = 0xFF94A3B8.toInt()
    const val COLOR_BADGE_SUCCESS = 0xFF10B981.toInt()
    const val SHEET_STAGE_SIZE_DP = 230

    class BottomSheetViews(
        val root: FrameLayout,
        val titleView: TextView,
        val stageContainer: FrameLayout,
        val progressView: ProgressBar,
        val checkView: TextView,
        val statusView: TextView
    ) {
        fun showProgress() {
            checkView.visibility = View.GONE
            progressView.visibility = View.VISIBLE
        }

        fun showSuccess() {
            progressView.visibility = View.GONE
            checkView.visibility = View.VISIBLE
        }

        fun hideIndicators() {
            progressView.visibility = View.GONE
            checkView.visibility = View.GONE
        }
    }

    // Round to nearest pixel to match Android TypedValue.complexToDimensionPixelSize on fractional DPIs
    fun Context.dp(value: Int): Int = (value * resources.displayMetrics.density + 0.5f).toInt()

    /**
     * Create a dark slate card background with a translucent Material You system accent border.
     */
    fun Context.createCardBackground(radii: FloatArray): GradientDrawable = GradientDrawable().apply {
        setColor(COLOR_CARD_BG)
        cornerRadii = radii
        setStroke(dp(1).coerceAtLeast(1), getColor(android.R.color.system_accent1_400) and 0x55FFFFFF)
    }

    /**
     * Build a fixed-height modal bottom sheet with a 230dp center stage, indeterminate spinner, and "✓" badge.
     */
    fun Context.createBottomSheetLayout(
        title: String,
        initialStatus: String,
        onDismiss: () -> Unit
    ): BottomSheetViews {
        val titleView = TextView(this).apply {
            text = title
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(COLOR_TEXT_TITLE)
            gravity = Gravity.CENTER
        }

        // Tint the native RenderThread spinner explicitly so OEM themes cannot override colorAccent
        val progressView = ProgressBar(this).apply {
            indeterminateTintList = getColorStateList(android.R.color.system_accent1_300)
        }

        val checkView = TextView(this).apply {
            text = "✓"
            textSize = 48f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(COLOR_BADGE_SUCCESS)
            }
            visibility = View.GONE
        }

        val stageSize = dp(SHEET_STAGE_SIZE_DP)
        val spinnerSize = dp(48)
        val badgeSize = dp(96)
        val stageContainer = FrameLayout(this).apply {
            addView(progressView, FrameLayout.LayoutParams(spinnerSize, spinnerSize, Gravity.CENTER))
            addView(checkView, FrameLayout.LayoutParams(badgeSize, badgeSize, Gravity.CENTER))
        }

        val statusView = TextView(this).apply {
            text = initialStatus
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextColor(COLOR_TEXT_STATUS)
            gravity = Gravity.CENTER
            setPadding(0, dp(16), 0, 0)
        }

        val topRadius = dp(24).toFloat()
        val sheetPad = dp(24)
        val cardContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(sheetPad, sheetPad, sheetPad, sheetPad)
            background = createCardBackground(floatArrayOf(topRadius, topRadius, topRadius, topRadius, 0f, 0f, 0f, 0f))
            // Consume clicks inside the card so tapping it does not trigger scrim dismissal
            setOnClickListener { }

            addView(titleView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(20) })

            addView(stageContainer, LinearLayout.LayoutParams(stageSize, stageSize))

            addView(statusView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ))
        }

        val root = FrameLayout(this).apply {
            setBackgroundColor(COLOR_SCRIM)
            setOnClickListener { onDismiss() }
            addView(cardContainer, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM
            ))
        }

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            cardContainer.setPadding(
                sheetPad + insets.left,
                sheetPad,
                sheetPad + insets.right,
                sheetPad + insets.bottom
            )
            windowInsets
        }

        return BottomSheetViews(root, titleView, stageContainer, progressView, checkView, statusView)
    }
}