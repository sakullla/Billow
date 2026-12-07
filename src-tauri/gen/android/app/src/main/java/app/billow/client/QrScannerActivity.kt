package app.billow.client

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.Image
import android.media.ImageReader
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.nio.Buffer
import java.util.Locale
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Low-memory native QR scanner backed by Camera2 + SurfaceView + ZXing Core.
 *
 * Reads only the Y luminance plane from YUV_420_888 frames into a single reused
 * byte buffer (no per-frame RGB Bitmap allocations) and releases the camera
 * immediately on first hit, pause, or destroy.
 */
class QrScannerActivity : AppCompatActivity() {
    private val cameraLock = Any()
    private val imageLock = Any()
    private val finished = AtomicBoolean(false)

    private lateinit var rootLayout: FrameLayout
    private lateinit var surfaceView: SurfaceView
    private lateinit var overlayView: ScannerOverlayView
    private lateinit var topBar: FrameLayout
    private lateinit var hintView: TextView
    private var torchButton: TextView? = null

    private var cameraId: String? = null
    private var sensorOrientation = 90
    private var hasFlash = false
    private var previewSize = Size(1280, 720)
    private var analysisSize = Size(1280, 720)
    private var availableAfModes: IntArray = IntArray(0)

    private var surfaceReady = false
    private var activityResumed = false
    @Volatile private var cameraActive = false
    @Volatile private var torchEnabled = false

    private var cameraThread: HandlerThread? = null
    private var cameraHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null

    /** Single reusable Y-plane buffer; cleared when the camera is released. */
    @Volatile private var yBuffer: ByteArray? = null
    private var lastDecodeElapsedMs = 0L
    private var decodeFrameCount = 0

    private val qrReader = QRCodeReader()
    private val decodeHints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.CHARACTER_SET to "UTF-8",
        DecodeHintType.TRY_HARDER to true,
    )

    private val surfaceCallback = object : SurfaceHolder.Callback {
        override fun surfaceCreated(holder: SurfaceHolder) {
            surfaceReady = true
            holder.setFixedSize(previewSize.width, previewSize.height)
            if (activityResumed && !finished.get()) {
                openCamera()
            }
        }

        override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
            // Fixed size is managed via previewSize; no re-open needed.
        }

        override fun surfaceDestroyed(holder: SurfaceHolder) {
            surfaceReady = false
            releaseCamera()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    deliverCancel()
                }
            },
        )

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            deliverFailure(STATUS_DENIED, "Camera permission denied")
            return
        }

        if (!resolveCameraConfiguration()) {
            deliverFailure(STATUS_UNAVAILABLE, "No camera available")
            return
        }

        buildContentView()
    }

    override fun onResume() {
        super.onResume()
        activityResumed = true
        if (surfaceReady && !finished.get()) {
            openCamera()
        }
    }

    override fun onPause() {
        activityResumed = false
        releaseCamera()
        super.onPause()
    }

    override fun onDestroy() {
        releaseCamera()
        super.onDestroy()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        if (::rootLayout.isInitialized) {
            rootLayout.post { updatePreviewLayout() }
        }
    }

    private fun resolveCameraConfiguration(): Boolean {
        val manager = getSystemService(CameraManager::class.java) ?: return false
        val ids = try {
            manager.cameraIdList
        } catch (_: CameraAccessException) {
            return false
        }
        if (ids.isEmpty()) return false

        var selectedId: String? = null
        var selectedChars: CameraCharacteristics? = null
        for (id in ids) {
            val chars = try {
                manager.getCameraCharacteristics(id)
            } catch (_: CameraAccessException) {
                continue
            }
            val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: continue
            val yuvSizes = map.getOutputSizes(ImageFormat.YUV_420_888)
            val previewSizes = map.getOutputSizes(SurfaceHolder::class.java)
            if (yuvSizes.isNullOrEmpty() || previewSizes.isNullOrEmpty()) continue

            val facing = chars.get(CameraCharacteristics.LENS_FACING)
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                selectedId = id
                selectedChars = chars
                break
            }
            if (selectedId == null) {
                selectedId = id
                selectedChars = chars
            }
        }

        val id = selectedId ?: return false
        val chars = selectedChars ?: return false
        val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return false

        cameraId = id
        sensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
        availableAfModes = chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: IntArray(0)

        val metrics = resources.displayMetrics
        val targetRatio = max(metrics.widthPixels, metrics.heightPixels).toDouble() /
            max(1, min(metrics.widthPixels, metrics.heightPixels)).toDouble()

        val previewSizes = map.getOutputSizes(SurfaceHolder::class.java) ?: return false
        previewSize = chooseBestSize(previewSizes, MAX_PREVIEW_DIM, MIN_PREVIEW_DIM, targetRatio)

        val yuvSizes = map.getOutputSizes(ImageFormat.YUV_420_888) ?: return false
        val previewRatio = previewSize.width.toDouble() / max(1, previewSize.height).toDouble()
        analysisSize = chooseBestSize(yuvSizes, MAX_ANALYSIS_DIM, MIN_ANALYSIS_DIM, previewRatio)
        return true
    }

    private fun chooseBestSize(
        sizes: Array<Size>,
        maxLongEdge: Int,
        minShortEdge: Int,
        targetRatio: Double,
    ): Size {
        val candidates = sizes.filter { size ->
            val longEdge = max(size.width, size.height)
            val shortEdge = min(size.width, size.height)
            longEdge <= maxLongEdge && shortEdge >= minShortEdge
        }.ifEmpty {
            sizes.filter { max(it.width, it.height) <= maxLongEdge }.ifEmpty { sizes.toList() }
        }

        return candidates.minWith(
            compareBy<Size> { size ->
                val ratio = max(size.width, size.height).toDouble() /
                    max(1, min(size.width, size.height)).toDouble()
                abs(ratio - targetRatio)
            }.thenByDescending { size ->
                size.width.toLong() * size.height.toLong()
            },
        )
    }

    private fun buildContentView() {
        val zh = Locale.getDefault().language.equals("zh", ignoreCase = true)

        rootLayout = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        surfaceView = SurfaceView(this).apply {
            holder.addCallback(surfaceCallback)
        }
        rootLayout.addView(
            surfaceView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.CENTER,
            ),
        )

        overlayView = ScannerOverlayView(this)
        rootLayout.addView(
            overlayView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )

        topBar = FrameLayout(this).apply {
            val padH = dp(16)
            val padV = dp(12)
            setPadding(padH, padV, padH, padV)
        }

        val closeBtn = makeActionPill(if (zh) "取消" else "Cancel").apply {
            setOnClickListener { deliverCancel() }
        }
        topBar.addView(
            closeBtn,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.START or Gravity.CENTER_VERTICAL,
            ),
        )

        if (hasFlash) {
            val torchBtn = makeActionPill(if (zh) "手电筒" else "Flash").apply {
                setOnClickListener { toggleTorch(zh) }
            }
            torchButton = torchBtn
            topBar.addView(
                torchBtn,
                FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    Gravity.END or Gravity.CENTER_VERTICAL,
                ),
            )
        }

        rootLayout.addView(
            topBar,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            ),
        )

        hintView = TextView(this).apply {
            text = if (zh) "将二维码置于框内自动扫描" else "Align QR code within frame"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(10), dp(24), dp(10))
            background = GradientDrawable().apply {
                setColor(0x66000000)
                cornerRadius = dp(999).toFloat()
            }
        }
        rootLayout.addView(
            hintView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
            ).apply {
                bottomMargin = dp(48)
            },
        )

        ViewCompat.setOnApplyWindowInsetsListener(rootLayout) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            topBar.setPadding(dp(16) + bars.left, dp(12) + bars.top, dp(16) + bars.right, dp(12))
            val hintLp = hintView.layoutParams as FrameLayout.LayoutParams
            hintLp.bottomMargin = dp(48) + bars.bottom
            hintView.layoutParams = hintLp
            insets
        }

        rootLayout.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            updatePreviewLayout()
        }

        setContentView(rootLayout)
        ViewCompat.requestApplyInsets(rootLayout)
    }

    private fun makeActionPill(label: String): TextView =
        TextView(this).apply {
            text = label
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setPadding(dp(16), dp(8), dp(16), dp(8))
            background = GradientDrawable().apply {
                setColor(0x73000000)
                cornerRadius = dp(999).toFloat()
            }
        }

    private fun currentDisplayDegrees(): Int {
        val rotation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            display?.rotation ?: Surface.ROTATION_0
        } else {
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay?.rotation ?: Surface.ROTATION_0
        }
        return when (rotation) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
    }

    private fun updatePreviewLayout() {
        val rootW = rootLayout.width
        val rootH = rootLayout.height
        if (rootW <= 0 || rootH <= 0) return

        val displayDegrees = currentDisplayDegrees()
        val relativeRotation = (sensorOrientation - displayDegrees + 360) % 360
        val swapAxes = relativeRotation == 90 || relativeRotation == 270
        val contentW = if (swapAxes) previewSize.height else previewSize.width
        val contentH = if (swapAxes) previewSize.width else previewSize.height
        if (contentW <= 0 || contentH <= 0) return

        val scale = max(rootW.toFloat() / contentW.toFloat(), rootH.toFloat() / contentH.toFloat())
        val targetW = (contentW * scale).roundToInt()
        val targetH = (contentH * scale).roundToInt()
        val lp = surfaceView.layoutParams as FrameLayout.LayoutParams
        if (lp.width != targetW || lp.height != targetH) {
            lp.width = targetW
            lp.height = targetH
            lp.gravity = Gravity.CENTER
            surfaceView.layoutParams = lp
        }
    }

    private fun toggleTorch(zh: Boolean) {
        if (!hasFlash || finished.get()) return
        torchEnabled = !torchEnabled
        torchButton?.text = if (zh) {
            if (torchEnabled) "关闭手电筒" else "手电筒"
        } else {
            if (torchEnabled) "Flash On" else "Flash"
        }
        val handler: Handler?
        synchronized(cameraLock) {
            handler = cameraHandler
        }
        handler?.post { applyRepeatingRequest() }
    }

    private fun openCamera() {
        val id = cameraId ?: return
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            deliverFailure(STATUS_DENIED, "Camera permission denied")
            return
        }

        val handler: Handler
        synchronized(cameraLock) {
            if (cameraActive || finished.get()) return
            cameraActive = true
            val thread = HandlerThread("BillowQrCamera").apply { start() }
            cameraThread = thread
            handler = Handler(thread.looper)
            cameraHandler = handler
            val reader = ImageReader.newInstance(
                analysisSize.width,
                analysisSize.height,
                ImageFormat.YUV_420_888,
                2,
            )
            reader.setOnImageAvailableListener(::onImageAvailable, handler)
            imageReader = reader
        }

        val manager = getSystemService(CameraManager::class.java)
        if (manager == null) {
            releaseCamera()
            deliverFailure(STATUS_UNAVAILABLE, "Camera service unavailable")
            return
        }

        try {
            manager.openCamera(
                id,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        val shouldUse: Boolean
                        synchronized(cameraLock) {
                            shouldUse = cameraActive && !finished.get() && !isFinishing && !isDestroyed
                            if (shouldUse) {
                                cameraDevice = camera
                            }
                        }
                        if (!shouldUse) {
                            try {
                                camera.close()
                            } catch (_: Exception) {
                            }
                            return
                        }
                        createCaptureSession(camera)
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        try {
                            camera.close()
                        } catch (_: Exception) {
                        }
                        releaseCamera()
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        try {
                            camera.close()
                        } catch (_: Exception) {
                        }
                        releaseCamera()
                        if (finished.get()) return
                        runOnUiThread {
                            deliverFailure(STATUS_UNAVAILABLE, "Camera error ($error)")
                        }
                    }
                },
                handler,
            )
        } catch (e: SecurityException) {
            releaseCamera()
            deliverFailure(STATUS_DENIED, e.message ?: "Camera permission denied")
        } catch (e: Exception) {
            releaseCamera()
            deliverFailure(STATUS_UNAVAILABLE, e.message ?: "Unable to open camera")
        }
    }

    private fun createCaptureSession(camera: CameraDevice) {
        val previewSurface: Surface? = surfaceView.holder.surface
        val readerSurface: Surface?
        val handler: Handler?
        synchronized(cameraLock) {
            if (!cameraActive || finished.get()) return
            readerSurface = imageReader?.surface
            handler = cameraHandler
        }
        if (previewSurface == null || !previewSurface.isValid || readerSurface == null || handler == null) {
            return
        }

        val sessionCallback = object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(session: CameraCaptureSession) {
                val shouldRun: Boolean
                synchronized(cameraLock) {
                    shouldRun = cameraActive && !finished.get() && cameraDevice === camera
                    if (shouldRun) {
                        captureSession = session
                    }
                }
                if (!shouldRun) {
                    try {
                        session.close()
                    } catch (_: Exception) {
                    }
                    return
                }
                applyRepeatingRequest()
            }

            override fun onConfigureFailed(session: CameraCaptureSession) {
                releaseCamera()
                if (finished.get()) return
                runOnUiThread {
                    deliverFailure(STATUS_UNAVAILABLE, "Camera session configuration failed")
                }
            }
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val outputs = listOf(
                    OutputConfiguration(previewSurface),
                    OutputConfiguration(readerSurface),
                )
                val executor = Executor { command -> handler.post(command) }
                camera.createCaptureSession(
                    SessionConfiguration(
                        SessionConfiguration.SESSION_REGULAR,
                        outputs,
                        executor,
                        sessionCallback,
                    ),
                )
            } else {
                @Suppress("DEPRECATION")
                camera.createCaptureSession(
                    listOf(previewSurface, readerSurface),
                    sessionCallback,
                    handler,
                )
            }
        } catch (e: Exception) {
            releaseCamera()
            if (finished.get()) return
            runOnUiThread {
                deliverFailure(STATUS_UNAVAILABLE, e.message ?: "Failed to start camera preview")
            }
        }
    }

    private fun applyRepeatingRequest() {
        val camera: CameraDevice
        val session: CameraCaptureSession
        val readerSurface: Surface
        val handler: Handler?
        synchronized(cameraLock) {
            if (!cameraActive || finished.get()) return
            camera = cameraDevice ?: return
            session = captureSession ?: return
            readerSurface = imageReader?.surface ?: return
            handler = cameraHandler
        }
        val previewSurface: Surface? = surfaceView.holder.surface
        if (previewSurface == null || !previewSurface.isValid) return

        try {
            val builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(previewSurface)
                addTarget(readerSurface)
                when {
                    availableAfModes.contains(CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) ->
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    availableAfModes.contains(CaptureRequest.CONTROL_AF_MODE_AUTO) ->
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_AUTO)
                }
                set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                if (hasFlash) {
                    set(
                        CaptureRequest.FLASH_MODE,
                        if (torchEnabled) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF,
                    )
                }
            }
            session.setRepeatingRequest(builder.build(), null, handler)
        } catch (_: Exception) {
            // Session may already be closing during pause/finish.
        }
    }

    private fun onImageAvailable(reader: ImageReader) {
        var decodedText: String? = null
        synchronized(imageLock) {
            if (!cameraActive || finished.get()) return
            var image: Image? = null
            try {
                image = reader.acquireLatestImage() ?: return
                val now = SystemClock.elapsedRealtime()
                if (now - lastDecodeElapsedMs < DECODE_INTERVAL_MS) return
                lastDecodeElapsedMs = now

                val decoded = decodeYPlane(image)
                if (!decoded.isNullOrEmpty() && finished.compareAndSet(false, true)) {
                    decodedText = decoded
                    try {
                        reader.setOnImageAvailableListener(null, null)
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
                // Ignore transient frame/reader errors during teardown or malformed frames.
            } finally {
                try {
                    image?.close()
                } catch (_: Exception) {
                }
            }
        }
        val text = decodedText ?: return
        runOnUiThread { deliverSuccess(text) }
    }

    /**
     * Copies only the Y luminance plane into a single reused byte buffer and decodes
     * directly with ZXing without allocating any RGB Bitmap.
     */
    private fun decodeYPlane(image: Image): String? {
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0 || image.planes.isEmpty()) return null

        val yPlane = image.planes[0]
        val buffer = yPlane.buffer
        val rowStride = yPlane.rowStride
        val pixelStride = yPlane.pixelStride
        val requiredSize = width * height

        val data = yBuffer?.takeIf { it.size == requiredSize } ?: ByteArray(requiredSize).also {
            yBuffer = it
        }

        (buffer as Buffer).rewind()
        if (pixelStride == 1 && rowStride == width) {
            if (buffer.remaining() < requiredSize) return null
            buffer.get(data, 0, requiredSize)
        } else if (pixelStride == 1) {
            val limit = buffer.limit()
            for (row in 0 until height) {
                val rowStart = row * rowStride
                if (rowStart + width > limit) return null
                (buffer as Buffer).position(rowStart)
                buffer.get(data, row * width, width)
            }
        } else {
            val limit = buffer.limit()
            var dst = 0
            for (row in 0 until height) {
                val rowStart = row * rowStride
                for (col in 0 until width) {
                    val idx = rowStart + col * pixelStride
                    if (idx >= limit) return null
                    data[dst++] = buffer.get(idx)
                }
            }
        }

        val source = PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
        decodeFrameCount += 1
        try {
            val result = qrReader.decode(BinaryBitmap(HybridBinarizer(source)), decodeHints)
            if (!result.text.isNullOrEmpty()) return result.text
        } catch (_: ReaderException) {
            // Normal frame without a standard QR code.
        } finally {
            qrReader.reset()
        }

        // Also try inverted luminance on alternating frames to handle dark-mode QR codes.
        if (decodeFrameCount % 2 == 0) {
            try {
                val inverted = qrReader.decode(BinaryBitmap(HybridBinarizer(source.invert())), decodeHints)
                if (!inverted.text.isNullOrEmpty()) return inverted.text
            } catch (_: ReaderException) {
                // No inverted QR code found.
            } finally {
                qrReader.reset()
            }
        }
        return null
    }

    private fun releaseCamera() {
        val sessionToClose: CameraCaptureSession?
        val deviceToClose: CameraDevice?
        val readerToClose: ImageReader?
        val threadToQuit: HandlerThread?

        synchronized(cameraLock) {
            cameraActive = false
            sessionToClose = captureSession
            captureSession = null
            deviceToClose = cameraDevice
            cameraDevice = null
            readerToClose = imageReader
            imageReader = null
            threadToQuit = cameraThread
            cameraThread = null
            cameraHandler = null
        }

        try {
            readerToClose?.setOnImageAvailableListener(null, null)
        } catch (_: Exception) {
        }
        try {
            sessionToClose?.close()
        } catch (_: Exception) {
        }
        try {
            deviceToClose?.close()
        } catch (_: Exception) {
        }

        if (threadToQuit != null) {
            threadToQuit.quitSafely()
            if (Thread.currentThread() !== threadToQuit) {
                try {
                    threadToQuit.join(300)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }

        synchronized(imageLock) {
            try {
                readerToClose?.close()
            } catch (_: Exception) {
            }
            yBuffer = null
        }
    }

    private fun deliverSuccess(text: String) {
        releaseCamera()
        setResult(
            RESULT_OK,
            Intent().apply {
                putExtra(EXTRA_STATUS, STATUS_OK)
                putExtra(EXTRA_TEXT, text)
            },
        )
        finish()
    }

    private fun deliverCancel() {
        if (!finished.compareAndSet(false, true)) return
        releaseCamera()
        setResult(
            RESULT_CANCELED,
            Intent().apply {
                putExtra(EXTRA_STATUS, STATUS_CANCELLED)
            },
        )
        finish()
    }

    private fun deliverFailure(status: String, error: String) {
        if (!finished.compareAndSet(false, true)) return
        releaseCamera()
        setResult(
            RESULT_CANCELED,
            Intent().apply {
                putExtra(EXTRA_STATUS, status)
                putExtra(EXTRA_ERROR, error)
            },
        )
        finish()
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).roundToInt()

    /**
     * Hardware-accelerated viewfinder overlay drawn with four translucent scrim rects
     * around the scan frame (zero extra offscreen bitmap memory).
     */
    private class ScannerOverlayView(context: Context) : View(context) {
        private val density = context.resources.displayMetrics.density
        private val scrimPaint = Paint().apply {
            color = 0x88000000.toInt()
            style = Paint.Style.FILL
        }
        private val cornerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            style = Paint.Style.STROKE
            strokeWidth = 3f * density
            strokeCap = Paint.Cap.ROUND
        }
        private val frameRect = RectF()

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            if (w <= 0f || h <= 0f) return

            val boxSize = min(min(w, h) * 0.68f, 280f * density)
            val left = (w - boxSize) / 2f
            val top = (h - boxSize) / 2f
            val right = left + boxSize
            val bottom = top + boxSize
            frameRect.set(left, top, right, bottom)

            // Scrim outside the scan box.
            canvas.drawRect(0f, 0f, w, top, scrimPaint)
            canvas.drawRect(0f, bottom, w, h, scrimPaint)
            canvas.drawRect(0f, top, left, bottom, scrimPaint)
            canvas.drawRect(right, top, w, bottom, scrimPaint)

            // Corner brackets.
            val corner = 24f * density
            // Top-left
            canvas.drawLine(left, top + corner, left, top, cornerPaint)
            canvas.drawLine(left, top, left + corner, top, cornerPaint)
            // Top-right
            canvas.drawLine(right - corner, top, right, top, cornerPaint)
            canvas.drawLine(right, top, right, top + corner, cornerPaint)
            // Bottom-left
            canvas.drawLine(left, bottom - corner, left, bottom, cornerPaint)
            canvas.drawLine(left, bottom, left + corner, bottom, cornerPaint)
            // Bottom-right
            canvas.drawLine(right - corner, bottom, right, bottom, cornerPaint)
            canvas.drawLine(right, bottom, right, bottom - corner, cornerPaint)
        }
    }

    companion object {
        const val EXTRA_STATUS = "status"
        const val EXTRA_TEXT = "text"
        const val EXTRA_ERROR = "error"

        const val STATUS_OK = "ok"
        const val STATUS_CANCELLED = "cancelled"
        const val STATUS_DENIED = "denied"
        const val STATUS_UNAVAILABLE = "unavailable"
        const val STATUS_ERROR = "error"

        private const val DECODE_INTERVAL_MS = 100L
        private const val MAX_PREVIEW_DIM = 1920
        private const val MIN_PREVIEW_DIM = 480
        private const val MAX_ANALYSIS_DIM = 1280
        private const val MIN_ANALYSIS_DIM = 480
    }
}
