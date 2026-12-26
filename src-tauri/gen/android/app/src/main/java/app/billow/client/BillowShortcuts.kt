package app.billow.client

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper

/**
 * The ways the tile and the widget reach the connection and the app (R41).
 *
 * Rust owns the toggle, so a tap asks it first. The tile sets [allowOpen] to
 * false so it never opens a visible Billow window (a cold tap still starts the
 * runtime inside a hidden MainActivity); the widget lets the activity continue a
 * tap it cannot serve (no profile, no VPN permission, or a runtime that is not
 * loaded yet).
 */
object BillowShortcuts {
    /** Marks an activity launch that should continue a tile or widget tap. */
    const val EXTRA_TAP = "app.billow.client.extra.TAP"

    /** A tile tap on a cold process: start Tauri behind the current task and connect. */
    const val EXTRA_BACKGROUND_TAP = "app.billow.client.extra.BACKGROUND_TAP"
    const val EXTRA_REOPEN_GENERATION = "app.billow.client.extra.REOPEN_GENERATION"

    /** Rust answers a tap with: handled, the app has to show a page, or not ready yet. */
    const val HANDLED = 0
    const val OPEN_APP = 1
    const val NOT_READY = 2

    private val main = Handler(Looper.getMainLooper())

    /**
     * Runs one tap off the main thread: Rust holds its connection lock while a
     * connect or a profile switch runs, and a tap must never block the panel or
     * the launcher for that long. The answer arrives back on the main thread.
     */
    fun tap(inApp: Boolean, allowOpen: Boolean = true, callback: (Int) -> Unit) {
        Thread {
            val result = try {
                BillowVpnBridge.tap(inApp, allowOpen)
            } catch (_: Throwable) {
                NOT_READY
            }
            main.post { callback(result) }
        }.start()
    }

    /**
     * One widget mode segment (R8), off the main thread for the same reason as
     * [tap]. The answer is [HANDLED] or [NOT_READY]; a not-ready answer never
     * starts the kernel, the caller only tells the user to connect first.
     */
    fun setMode(mode: String, callback: (Int) -> Unit) {
        Thread {
            val result = try {
                BillowVpnBridge.setMode(mode)
            } catch (_: Throwable) {
                NOT_READY
            }
            main.post { callback(result) }
        }.start()
    }

    fun launchIntent(context: Context, toggle: Boolean): Intent =
        Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(EXTRA_TAP, toggle)
        }

    /**
     * A tile tap on a cold process: start Tauri in the background and connect.
     * It targets [TileLaunchActivity] rather than MainActivity directly because
     * only the translucent trampoline avoids the system starting window/splash.
     */
    fun backgroundTapIntent(context: Context): Intent =
        Intent(context, TileLaunchActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_NO_ANIMATION
            putExtra(EXTRA_TAP, true)
            putExtra(EXTRA_BACKGROUND_TAP, true)
        }
}
