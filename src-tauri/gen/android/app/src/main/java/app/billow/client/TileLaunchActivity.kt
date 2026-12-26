package app.billow.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.ViewTreeObserver

/**
 * Zero-window trampoline for a cold Quick Settings tile tap.
 *
 * SystemUI can only start an Activity from a tile. Launching MainActivity
 * directly makes WindowManager show its starting window/splash because the
 * launch comes from the system surface (where `windowDisablePreview` is
 * ignored by validateStartingWindowTheme). This activity uses
 * Theme.billow.Translucent, so WindowManager skips the starting window. It
 * lets one transparent frame be drawn so SystemUI's tile-launch transition can
 * finish, then forwards the original tap extras to MainActivity in the same
 * task and finishes without showing anything. MainActivity now launches from
 * the app itself, hides its window, moves the task to the back and finishes
 * the tap once Tauri is ready.
 */
class TileLaunchActivity : Activity() {
    private var forwardRequested = false
    private var launchSent = false
    private val main = Handler(Looper.getMainLooper())
    private val fallback = Runnable { forwardAndFinish() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            finish()
            return
        }
        // Do not finish before the first draw: SystemUI's tile launch
        // transition waits on this window's surface, and finishing in
        // onCreate makes it stall until the BLAST timeout (~5 s). The window
        // is fully transparent, so the drawn frame is invisible.
        val decor = window.decorView
        decor.viewTreeObserver.addOnDrawListener(object : ViewTreeObserver.OnDrawListener {
            override fun onDraw() {
                if (forwardRequested) return
                forwardRequested = true
                decor.post { forwardAndFinish() }
            }
        })
        // Some OEM builds may skip drawing an empty translucent window; never
        // let that strand the tap. The draw listener normally runs first.
        main.postDelayed(fallback, FIRST_FRAME_TIMEOUT_MS)
    }

    override fun onDestroy() {
        main.removeCallbacks(fallback)
        super.onDestroy()
    }

    private fun forwardAndFinish() {
        if (launchSent) return
        launchSent = true
        main.removeCallbacks(fallback)
        if (isFinishing || isDestroyed) return
        val launch = Intent(this, MainActivity::class.java).apply {
            intent?.let { putExtras(it) }
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        }
        try {
            startActivity(launch)
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "background tap launch failed", e)
        }
        finish()
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }

    private companion object {
        const val FIRST_FRAME_TIMEOUT_MS = 250L
    }
}