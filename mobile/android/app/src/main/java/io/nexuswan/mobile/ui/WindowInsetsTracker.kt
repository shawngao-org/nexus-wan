package io.nexuswan.mobile.ui

import android.app.Activity
import android.content.Context
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.util.concurrent.CopyOnWriteArraySet
import kotlin.math.max

data class SafeInsetsDp(
    val top: Float,
    val bottom: Float,
    val left: Float,
    val right: Float,
)

/**
 * Tracks real hardware safe-area insets (status bar + camera punch-hole / capsule island + gesture/3-button nav bar)
 * across Android 8..16 edge-to-edge windows and converts exact pixel values into React Native dp units.
 */
object WindowInsetsTracker {
    @Volatile
    private var latest: SafeInsetsDp? = null

    private val listeners = CopyOnWriteArraySet<(SafeInsetsDp) -> Unit>()

    fun attach(activity: Activity) {
        val decor = activity.window.decorView
        val density = activity.resources.displayMetrics.density.coerceAtLeast(1f)
        val fallbackTopDp = queryResourceDimenDp(activity, "status_bar_height", 28f)
        val fallbackBottomDp = 16f

        ViewCompat.setOnApplyWindowInsetsListener(decor) { _, windowInsets ->
            val mask = WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            val visible = windowInsets.getInsets(mask)
            val stable = windowInsets.getInsetsIgnoringVisibility(mask)

            val topPx = max(visible.top, stable.top)
            val bottomPx = visible.bottom
            val leftPx = max(visible.left, stable.left)
            val rightPx = max(visible.right, stable.right)

            val next = SafeInsetsDp(
                top = max(topPx / density, fallbackTopDp),
                bottom = (bottomPx / density).coerceAtLeast(0f),
                left = (leftPx / density).coerceAtLeast(0f),
                right = (rightPx / density).coerceAtLeast(0f),
            )
            update(next)
            windowInsets
        }

        // Seed initial reading immediately if root insets are already attached
        val rootInsets = ViewCompat.getRootWindowInsets(decor)
        if (rootInsets != null) {
            val mask = WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            val sys = rootInsets.getInsetsIgnoringVisibility(mask)
            val vis = rootInsets.getInsets(mask)
            update(
                SafeInsetsDp(
                    top = max(max(sys.top, vis.top) / density, fallbackTopDp),
                    bottom = (vis.bottom / density).coerceAtLeast(0f),
                    left = (max(sys.left, vis.left) / density).coerceAtLeast(0f),
                    right = (max(sys.right, vis.right) / density).coerceAtLeast(0f),
                ),
            )
        } else if (latest == null) {
            latest = SafeInsetsDp(
                top = fallbackTopDp,
                bottom = fallbackBottomDp,
                left = 0f,
                right = 0f,
            )
        }

        decor.post { ViewCompat.requestApplyInsets(decor) }
    }

    fun current(context: Context): SafeInsetsDp {
        latest?.let { return it }
        val topFallback = queryResourceDimenDp(context, "status_bar_height", 28f)
        val navFallback = queryResourceDimenDp(context, "navigation_bar_height", 16f).coerceAtMost(48f)
        return SafeInsetsDp(top = topFallback, bottom = navFallback, left = 0f, right = 0f)
    }

    fun addListener(cb: (SafeInsetsDp) -> Unit) {
        listeners.add(cb)
    }

    fun removeListener(cb: (SafeInsetsDp) -> Unit) {
        listeners.remove(cb)
    }

    private fun update(next: SafeInsetsDp) {
        val prev = latest
        if (prev == next) return
        latest = next
        for (cb in listeners) {
            try {
                cb(next)
            } catch (_: Throwable) {
            }
        }
    }

    private fun queryResourceDimenDp(context: Context, name: String, defaultDp: Float): Float {
        return try {
            val res = context.resources
            val resId = res.getIdentifier(name, "dimen", "android")
            if (resId > 0) {
                val px = res.getDimensionPixelSize(resId)
                val density = res.displayMetrics.density.coerceAtLeast(1f)
                max(px / density, defaultDp)
            } else {
                defaultDp
            }
        } catch (_: Throwable) {
            defaultDp
        }
    }
}
