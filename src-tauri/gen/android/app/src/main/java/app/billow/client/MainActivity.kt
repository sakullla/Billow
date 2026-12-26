package app.billow.client

import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.view.View
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONObject

class MainActivity : TauriActivity() {
    /** Latest insets in CSS pixels; read by the page on load and pushed on every change. */
    @Volatile private var insetsJson = "{\"top\":0,\"right\":0,\"bottom\":0,\"left\":0,\"ime\":0}"
    private var webView: WebView? = null
    private var insetsTarget: View? = null
    /** A tile or widget tap that still has to reach Rust (R41). */
    private var pendingTap = false
    private var backgroundTap = false
    private var movedToBack = false
    private var earlyBackMove = false
    private val reopenGeneration: Long
        get() = intent.getLongExtra(BillowShortcuts.EXTRA_REOPEN_GENERATION, 0L)
    private var started = false
    private var tapAttempts = 0
    private var tapping = false
    private val mainHandler = Handler(Looper.getMainLooper())
    private val tapRetry = Runnable { runPendingTap() }
    /** Last OS night mode pushed to the page; uiMode changes keep this activity alive. */
    private var lastSystemDark: Boolean? = null
    /** Guards against overlapping native QR scanner launches. */
    @Volatile private var qrScanPending = false
    /** Guards against overlapping runtime location permission requests for Wi-Fi scenes. */
    @Volatile private var wifiPermissionPending = false
    private val cameraPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!qrScanPending) return@registerForActivityResult
            if (granted) {
                launchQrScannerActivity()
            } else {
                qrScanPending = false
                pushQrResult(ok = false, status = QrScannerActivity.STATUS_DENIED)
            }
        }
    private val wifiLocationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            wifiPermissionPending = false
            val fineGranted = results[android.Manifest.permission.ACCESS_FINE_LOCATION] == true ||
                checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
            WifiSceneMonitor.onPermissionResult(this, fineGranted)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        val tapWasInFlight = savedInstanceState?.getBoolean(KEY_TAP_IN_FLIGHT) == true
        pendingTap = takeTap(intent) ||
            (!tapWasInFlight && savedInstanceState?.getBoolean(KEY_PENDING_TAP) == true)
        backgroundTap = takeBackgroundTap(intent) ||
            savedInstanceState?.getBoolean(KEY_BACKGROUND_TAP) == true
        movedToBack = backgroundTap && savedInstanceState?.getBoolean(KEY_MOVED_TO_BACK) == true
        earlyBackMove = backgroundTap &&
            !movedToBack &&
            savedInstanceState?.getBoolean(KEY_EARLY_BACK_MOVE) == true
        if (!backgroundTap) BillowTileService.cancelPendingQuickSettingsReopen()
        tapAttempts = if (pendingTap) savedInstanceState?.getInt(KEY_TAP_ATTEMPTS) ?: 0 else 0
        enableEdgeToEdge()
        // The glass tab bar draws under the navigation bar itself; the system scrim
        // for three-button navigation would paint a second, mismatched band.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
            window.isStatusBarContrastEnforced = false
        }
        // Hide before super.onCreate(): Tauri's native setup blocks the main thread,
        // and the window must stay invisible during that whole first frame.
        if (backgroundTap) {
            hideWindow()
            if (!movedToBack) {
                // Move the task back before Tauri initializes so SystemUI cancels
                // the tile launch transition early and the hidden activity stays
                // behind the launcher instead of covering Quick Settings.
                if (!earlyBackMove) {
                    earlyBackMove = moveTaskToBack(true)
                    if (earlyBackMove) {
                        @Suppress("DEPRECATION")
                        overridePendingTransition(0, 0)
                    }
                }
                if (earlyBackMove) BillowTileService.notifyBackgroundMoveDone(reopenGeneration)
            }
        }
        super.onCreate(savedInstanceState)
        if (backgroundTap) hideWindow()
        BillowVpnBridge.attach(this)
        WifiSceneMonitor.attach(this)
        if (!backgroundTap) requestNotificationPermission()
        if (pendingTap) mainHandler.post(tapRetry)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (takeBackgroundTap(intent) && (backgroundTap || !started)) {
            // A later tile tap reused the hidden (stopped) activity: stay hidden.
            backgroundTap = true
            movedToBack = false
            hideWindow()
        } else {
            backgroundTap = false
            movedToBack = false
            earlyBackMove = false
            BillowTileService.cancelPendingQuickSettingsReopen()
            restoreWindow()
        }
        if (takeTap(intent)) {
            pendingTap = true
            tapAttempts = 0
            mainHandler.removeCallbacks(tapRetry)
            mainHandler.post(tapRetry)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        val tapInFlight = tapping && pendingTap
        outState.putBoolean(KEY_BACKGROUND_TAP, backgroundTap)
        outState.putBoolean(KEY_MOVED_TO_BACK, movedToBack)
        outState.putBoolean(KEY_EARLY_BACK_MOVE, earlyBackMove)
        // A tap already handed to Rust is not replayed after recreation: toggling
        // is not idempotent, so replaying it could connect and immediately disconnect.
        outState.putBoolean(KEY_PENDING_TAP, pendingTap && !tapInFlight)
        outState.putBoolean(KEY_TAP_IN_FLIGHT, tapInFlight)
        outState.putInt(KEY_TAP_ATTEMPTS, if (tapInFlight) 0 else tapAttempts)
    }

    private fun takeBackgroundTap(intent: Intent?): Boolean {
        if (intent?.getBooleanExtra(BillowShortcuts.EXTRA_BACKGROUND_TAP, false) != true) return false
        intent.removeExtra(BillowShortcuts.EXTRA_BACKGROUND_TAP)
        return true
    }

    /** Reads the tap flag and clears it, so a configuration change cannot repeat it. */
    private fun takeTap(intent: Intent?): Boolean {
        if (intent?.getBooleanExtra(BillowShortcuts.EXTRA_TAP, false) != true) return false
        intent.removeExtra(BillowShortcuts.EXTRA_TAP)
        return true
    }

    override fun onStart() {
        super.onStart()
        started = true
        if (!backgroundTap) {
            BillowWidgetProvider.reportPresence(this)
            BillowVpnBridge.reportActivityVisible(true)
        }
    }

    override fun onStop() {
        started = false
        if (!backgroundTap) BillowVpnBridge.reportActivityVisible(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (backgroundTap) {
            if (earlyBackMove) {
                earlyBackMove = false
                movedToBack = true
                hideWindow()
            } else if (!movedToBack) {
                hideWindow()
                if (moveTaskToBack(true)) {
                    movedToBack = true
                    @Suppress("DEPRECATION")
                    overridePendingTransition(0, 0)
                    BillowTileService.notifyBackgroundMoveDone(reopenGeneration)
                } else {
                    // Never leave an invisible foreground activity behind if the
                    // platform refused to move the task back.
                    backgroundTap = false
                    BillowTileService.cancelPendingQuickSettingsReopen(reopenGeneration)
                    restoreWindow()
                    BillowWidgetProvider.reportPresence(this)
                    BillowVpnBridge.reportActivityVisible(true)
                }
            } else {
                // The user chose the hidden task in Recents: show the app normally.
                backgroundTap = false
                movedToBack = false
                earlyBackMove = false
                BillowTileService.cancelPendingQuickSettingsReopen()
                restoreWindow()
                BillowWidgetProvider.reportPresence(this)
                BillowVpnBridge.reportActivityVisible(true)
            }
        } else {
            restoreWindow()
        }
        getSystemService(PowerManager::class.java)?.let { BillowVpnBridge.reportScreenInteractive(it.isInteractive) }
        runPendingTap()
        if (!backgroundTap) BillowVpnBridge.checkHealthOnResume()
        WifiSceneMonitor.onActivityResume(this)
        if (!backgroundTap) pushSystemDark()
    }

    private fun hideWindow() {
        window.attributes = window.attributes.apply { alpha = 0f }
    }

    private fun restoreWindow() {
        if (window.attributes.alpha != 1f) {
            window.attributes = window.attributes.apply { alpha = 1f }
        }
    }

    // The manifest handles uiMode itself, so the WebView's prefers-color-scheme keeps
    // the value it started with. Report night-mode switches to the page instead.
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        pushSystemDark(newConfig)
    }

    private fun isSystemDark(config: Configuration = resources.configuration): Boolean =
        (config.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

    private fun pushSystemDark(config: Configuration = resources.configuration) {
        val dark = isSystemDark(config)
        if (dark == lastSystemDark) return
        val view = webView ?: return
        lastSystemDark = dark
        val script = "window.__billowSystemDark&&window.__billowSystemDark($dark)"
        view.post {
            if (view === webView) view.evaluateJavascript(script, null)
        }
    }

    override fun onDestroy() {
        pendingTap = false
        qrScanPending = false
        wifiPermissionPending = false
        WifiSceneMonitor.detach(this)
        mainHandler.removeCallbacks(tapRetry)
        insetsTarget?.let { ViewCompat.setOnApplyWindowInsetsListener(it, null) }
        insetsTarget = null
        webView?.removeJavascriptInterface("BillowInsets")
        webView?.removeJavascriptInterface("BillowApps")
        webView?.removeJavascriptInterface("BillowQr")
        webView = null
        super.onDestroy()
    }

    /**
     * A tile or widget tap that needed the app continues here (R41). Rust keeps
     * the tap until its runtime is up, so a cold start still reaches the same
     * toggle; a tile tap stays hidden, and the widget gets the permission dialog
     * with this activity in front.
     */
    private fun runPendingTap() {
        if (!pendingTap || tapping) return
        tapping = true
        BillowShortcuts.tap(!backgroundTap, allowOpen = !backgroundTap) { result ->
            if (isDestroyed) return@tap
            tapping = false
            when (result) {
                BillowShortcuts.HANDLED, BillowShortcuts.OPEN_APP -> pendingTap = false
                else -> {
                    tapAttempts += 1
                    if (tapAttempts > TAP_ATTEMPTS) {
                        pendingTap = false
                    } else {
                        mainHandler.postDelayed(tapRetry, TAP_RETRY_MS)
                    }
                }
            }
        }
    }

    /** Requests precise location on demand when the user enables Wi-Fi scene automation (R5). */
    internal fun requestWifiSceneLocationPermission() {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            if (checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED) {
                WifiSceneMonitor.onPermissionResult(this, true)
                return@runOnUiThread
            }
            if (wifiPermissionPending) return@runOnUiThread
            wifiPermissionPending = true
            try {
                wifiLocationPermissionLauncher.launch(
                    arrayOf(
                        android.Manifest.permission.ACCESS_FINE_LOCATION,
                        android.Manifest.permission.ACCESS_COARSE_LOCATION,
                    ),
                )
            } catch (_: Exception) {
                wifiPermissionPending = false
                WifiSceneMonitor.onPermissionResult(this, false)
            }
        }
    }

    /** The tile returns to 未连接 with a reason, which needs a notification (R41). */
    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < 33) return
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
    }

    override fun onWebViewCreate(webView: WebView) {
        this.webView = webView
        webView.settings.setSupportZoom(false)
        webView.settings.builtInZoomControls = false
        webView.isHorizontalScrollBarEnabled = false
        webView.addJavascriptInterface(InsetsBridge(), "BillowInsets")
        webView.addJavascriptInterface(AppIconBridge(), "BillowApps")
        webView.addJavascriptInterface(QrBridge(), "BillowQr")
        // Edge-to-edge windows no longer resize for the keyboard, and some WebView
        // builds report env(safe-area-inset-*) as 0. Measure the insets here, hand
        // them to CSS, and shrink the WebView by the IME height so the page layout
        // (sheets, focused inputs) stays above the keyboard.
        // The WebView is attached to the content frame only after this callback, so
        // the listener and the IME padding live on that frame instead.
        val target: View = window.decorView.findViewById<ViewGroup>(android.R.id.content)
        insetsTarget = target
        ViewCompat.setOnApplyWindowInsetsListener(target) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            val imeHeight = (ime.bottom - bars.bottom).coerceAtLeast(0)
            view.setPadding(0, 0, 0, ime.bottom)
            val density = resources.displayMetrics.density
            fun css(px: Int) = Math.round(px / density)
            insetsJson = "{\"top\":${css(bars.top)},\"right\":${css(bars.right)}," +
                "\"bottom\":${if (ime.bottom > 0) 0 else css(bars.bottom)},\"left\":${css(bars.left)}," +
                "\"ime\":${css(imeHeight)}}"
            push()
            // CSS reads these values from the bridge; consuming them keeps the
            // WebView's own env(safe-area-inset-*) from counting them twice.
            WindowInsetsCompat.CONSUMED
        }
        ViewCompat.requestApplyInsets(target)
    }

    private fun push() {
        val view = webView ?: return
        val script = "window.__billowInsets&&window.__billowInsets($insetsJson)"
        view.post {
            if (view === webView) view.evaluateJavascript(script, null)
        }
    }

    private inner class InsetsBridge {
        @JavascriptInterface
        fun get(): String = insetsJson

        @JavascriptInterface
        fun isSystemDark(): Boolean = this@MainActivity.isSystemDark()

        /** Light page → dark status/navigation icons, and the reverse. */
        @JavascriptInterface
        fun setLightBars(light: Boolean) {
            runOnUiThread {
                val controller = WindowCompat.getInsetsController(window, window.decorView)
                controller.isAppearanceLightStatusBars = light
                controller.isAppearanceLightNavigationBars = light
            }
        }
    }

    /** App icons for the access-control list, as small PNG data URLs, cached per package. */
    private inner class AppIconBridge {
        // Data URLs are UTF-16 strings. Bound retained icon bytes even on phones
        // with hundreds of installed packages; LruCache methods are synchronized.
        private val cache = object : android.util.LruCache<String, String>(2 * 1024 * 1024) {
            override fun sizeOf(key: String, value: String): Int = (value.length * 2).coerceAtLeast(1)
        }

        @JavascriptInterface
        fun icon(packageName: String): String {
            cache[packageName]?.let { return it }
            val url = try {
                val drawable = packageManager.getApplicationIcon(packageName)
                val size = (40 * resources.displayMetrics.density).toInt().coerceIn(48, 128)
                val bitmap = android.graphics.Bitmap.createBitmap(size, size, android.graphics.Bitmap.Config.ARGB_8888)
                try {
                    val canvas = android.graphics.Canvas(bitmap)
                    drawable.setBounds(0, 0, size, size)
                    drawable.draw(canvas)
                    val out = java.io.ByteArrayOutputStream()
                    bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out)
                    "data:image/png;base64," +
                        android.util.Base64.encodeToString(out.toByteArray(), android.util.Base64.NO_WRAP)
                } finally {
                    bitmap.recycle()
                }
            } catch (_: Exception) {
                ""
            }
            cache.put(packageName, url)
            return url
        }
    }

    /** Native camera QR scanner bridge backed by QrScannerActivity. */
    private inner class QrBridge {
        @JavascriptInterface
        fun isAvailable(): Boolean =
            packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)

        @JavascriptInterface
        fun scan() {
            runOnUiThread { startQrScan() }
        }
    }

    private fun startQrScan() {
        if (isFinishing || isDestroyed || qrScanPending) return
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            pushQrResult(
                ok = false,
                status = QrScannerActivity.STATUS_UNAVAILABLE,
                error = "No camera available",
            )
            return
        }
        qrScanPending = true
        if (checkSelfPermission(android.Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            launchQrScannerActivity()
        } else {
            cameraPermissionLauncher.launch(android.Manifest.permission.CAMERA)
        }
    }

    @Suppress("DEPRECATION")
    private fun launchQrScannerActivity() {
        if (isFinishing || isDestroyed) {
            qrScanPending = false
            return
        }
        try {
            startActivityForResult(Intent(this, QrScannerActivity::class.java), REQUEST_QR_SCAN)
        } catch (e: Exception) {
            qrScanPending = false
            pushQrResult(
                ok = false,
                status = QrScannerActivity.STATUS_ERROR,
                error = e.message ?: "Failed to open QR scanner",
            )
        }
    }

    private fun handleQrActivityResult(resultCode: Int, data: Intent?) {
        qrScanPending = false
        val status = data?.getStringExtra(QrScannerActivity.EXTRA_STATUS)
        val text = data?.getStringExtra(QrScannerActivity.EXTRA_TEXT)
        val error = data?.getStringExtra(QrScannerActivity.EXTRA_ERROR)
        when {
            resultCode == RESULT_OK && !text.isNullOrEmpty() ->
                pushQrResult(ok = true, status = QrScannerActivity.STATUS_OK, text = text)
            status == QrScannerActivity.STATUS_DENIED ->
                pushQrResult(ok = false, status = QrScannerActivity.STATUS_DENIED, error = error)
            status == QrScannerActivity.STATUS_UNAVAILABLE ->
                pushQrResult(ok = false, status = QrScannerActivity.STATUS_UNAVAILABLE, error = error)
            status == QrScannerActivity.STATUS_ERROR ->
                pushQrResult(ok = false, status = QrScannerActivity.STATUS_ERROR, error = error)
            else ->
                pushQrResult(ok = false, status = QrScannerActivity.STATUS_CANCELLED)
        }
    }

    private fun pushQrResult(ok: Boolean, status: String, text: String? = null, error: String? = null) {
        val view = webView ?: return
        val payload = JSONObject().apply {
            put("ok", ok)
            put("status", status)
            if (text != null) put("text", text)
            if (!error.isNullOrEmpty()) put("error", error)
        }.toString()
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        val script = "window.__billowQrCallback&&window.__billowQrCallback($payload)"
        view.post {
            if (view === webView) view.evaluateJavascript(script, null)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == BillowVpnBridge.REQUEST_CONSENT) {
            BillowVpnBridge.onActivityResult(resultCode)
            return
        }
        if (requestCode == REQUEST_QR_SCAN) {
            handleQrActivityResult(resultCode, data)
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    private companion object {
        /** 40 tries × 250 ms: long enough for the runtime to come up on a cold start. */
        const val TAP_ATTEMPTS = 40
        const val TAP_RETRY_MS = 250L
        const val REQUEST_NOTIFICATIONS = 45
        const val REQUEST_QR_SCAN = 46
        const val KEY_BACKGROUND_TAP = "billow.backgroundTap"
        const val KEY_MOVED_TO_BACK = "billow.movedToBack"
        const val KEY_EARLY_BACK_MOVE = "billow.earlyBackMove"
        const val KEY_PENDING_TAP = "billow.pendingTap"
        const val KEY_TAP_IN_FLIGHT = "billow.tapInFlight"
        const val KEY_TAP_ATTEMPTS = "billow.tapAttempts"
    }
}
