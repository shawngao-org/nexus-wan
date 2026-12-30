package io.nexuswan.mobile.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.view.View
import androidx.core.graphics.PathParser
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.uimanager.SimpleViewManager
import com.facebook.react.uimanager.ThemedReactContext
import com.facebook.react.uimanager.annotations.ReactProp
import kotlin.math.min

class VectorIconView(context: Context) : View(context) {
    private var rawPaths: List<Path> = emptyList()
    private val scaledPaths = ArrayList<Path>()
    private val scaleMatrix = Matrix()

    private var strokeWidthUnits: Float = 2.0f
    private var isFilled: Boolean = false
    private var lastW: Int = -1
    private var lastH: Int = -1

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    fun setPathStrings(list: List<String>) {
        val parsed = ArrayList<Path>(list.size)
        for (d in list) {
            try {
                val p = PathParser.createPathFromPathData(d)
                if (p != null) parsed.add(p)
            } catch (_: Throwable) {
            }
        }
        rawPaths = parsed
        lastW = -1
        lastH = -1
        invalidate()
    }

    fun setTintHex(colorHex: String?) {
        val parsedColor = try {
            if (colorHex.isNullOrBlank()) Color.WHITE else Color.parseColor(colorHex.trim())
        } catch (_: Throwable) {
            Color.WHITE
        }
        if (paint.color != parsedColor) {
            paint.color = parsedColor
            invalidate()
        }
    }

    fun setIconStrokeWidth(units: Float) {
        val clamped = units.coerceIn(0.8f, 4.0f)
        if (strokeWidthUnits != clamped) {
            strokeWidthUnits = clamped
            invalidate()
        }
    }

    fun setIconFilled(filled: Boolean) {
        if (isFilled != filled) {
            isFilled = filled
            paint.style = if (filled) Paint.Style.FILL else Paint.Style.STROKE
            invalidate()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (rawPaths.isEmpty() || width <= 0 || height <= 0) return

        val side = min(width, height).toFloat()
        // Reserve subtle outer margin so stroke caps at coordinates 1..23 are never clipped by View bounds
        val inset = side * 0.045f
        val drawSide = (side - inset * 2f).coerceAtLeast(1f)
        val scale = drawSide / 24f
        val offsetX = (width - drawSide) * 0.5f
        val offsetY = (height - drawSide) * 0.5f

        if (width != lastW || height != lastH) {
            lastW = width
            lastH = height
            scaledPaths.clear()
            scaleMatrix.reset()
            scaleMatrix.setScale(scale, scale)
            scaleMatrix.postTranslate(offsetX, offsetY)
            for (src in rawPaths) {
                val copy = Path(src)
                copy.transform(scaleMatrix)
                scaledPaths.add(copy)
            }
        }

        paint.strokeWidth = strokeWidthUnits * scale
        for (p in scaledPaths) {
            canvas.drawPath(p, paint)
        }
    }
}

class NexusWanVectorIconViewManager : SimpleViewManager<VectorIconView>() {
    override fun getName(): String = "NexusWanVectorIcon"

    override fun createViewInstance(reactContext: ThemedReactContext): VectorIconView =
        VectorIconView(reactContext)

    @ReactProp(name = "paths")
    fun setPaths(view: VectorIconView, paths: ReadableArray?) {
        if (paths == null) {
            view.setPathStrings(emptyList())
            return
        }
        val list = ArrayList<String>(paths.size())
        for (i in 0 until paths.size()) {
            val s = paths.getString(i)
            if (!s.isNullOrBlank()) list.add(s)
        }
        view.setPathStrings(list)
    }

    @ReactProp(name = "tintColor")
    fun setTintColor(view: VectorIconView, tintColor: String?) {
        view.setTintHex(tintColor)
    }

    @ReactProp(name = "strokeWidth", defaultFloat = 2.0f)
    fun setStrokeWidth(view: VectorIconView, strokeWidth: Float) {
        view.setIconStrokeWidth(strokeWidth)
    }

    @ReactProp(name = "filled", defaultBoolean = false)
    fun setFilled(view: VectorIconView, filled: Boolean) {
        view.setIconFilled(filled)
    }
}
