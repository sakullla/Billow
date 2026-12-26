package app.billow.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log

/** A translucent first frame avoids launching MainActivity's splash from SystemUI. */
class TileLaunchActivity : Activity() {
    private val main = Handler(Looper.getMainLooper())
    private val forward = Runnable { forwardAndFinish() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            finish()
            return
        }
        // Finishing in onCreate can stall the transition waiting for a surface.
        val decor = window.decorView
        decor.viewTreeObserver.addOnDrawListener { main.post(forward) }
        // An empty translucent window may never draw.
        main.postDelayed(forward, FIRST_FRAME_TIMEOUT_MS)
    }

    override fun onDestroy() {
        main.removeCallbacks(forward)
        super.onDestroy()
    }

    private fun forwardAndFinish() {
        main.removeCallbacks(forward)
        if (isFinishing || isDestroyed) return
        val launch = Intent(this, MainActivity::class.java).apply {
            intent?.let { putExtras(it) }
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        }
        try {
            startActivity(launch)
        } catch (e: RuntimeException) {
            BillowTileService.cancelPendingQuickSettingsReopen(
                intent.getLongExtra(BillowShortcuts.EXTRA_REOPEN_GENERATION, 0L),
            )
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
