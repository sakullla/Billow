package app.billow.client

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log

/**
 * Quick Settings tile: connected, disconnected or connecting, and a tap that
 * runs the same connection toggle as the tray (R41).
 *
 * A warm tap only toggles the connection. A cold tap starts Tauri via a
 * translucent activity. SystemUI can collapse the panel during that launch;
 * reopening it after the task moves back is best effort.
 */
class BillowTileService : TileService() {
    private val main = Handler(Looper.getMainLooper())
    private val tapLifecycle = TileTapLifecycle()
    private var renderedKey: String? = null
    private var pollStartedAt = 0L
    private var pollInitialState: String? = null
    private var pollSawChange = false

    private val poll = object : Runnable {
        override fun run() {
            if (!tapLifecycle.polling) return
            val status = BillowStatus.reconciled(this@BillowTileService)
            if (status.state != pollInitialState) pollSawChange = true
            val updated = render(force = false, status)
            val settled = pollSawChange &&
                (status.state == BillowStatus.CONNECTED || status.state == BillowStatus.DISCONNECTED)
            if (settled && updated) {
                tapLifecycle.finishPolling()
            } else if (SystemClock.uptimeMillis() - pollStartedAt < POLL_TIMEOUT_MS) {
                main.postDelayed(this, POLL_INTERVAL_MS)
            } else {
                tapLifecycle.finishPolling()
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        listening = this
        reopen.listening()
        render()
    }

    override fun onStopListening() {
        reopen.stoppedListening()
        // Stop UI polling only: an in-flight cold tap must still reach the runtime.
        stopPolling()
        if (listening === this) listening = null
        super.onStopListening()
    }

    override fun onDestroy() {
        stopPolling()
        tapLifecycle.destroy()
        if (listening === this) listening = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        cancelPendingQuickSettingsReopen()
        val request = startTapRefresh()
        BillowShortcuts.tap(false, allowOpen = false) { result ->
            if (!tapLifecycle.isCurrent(request)) return@tap
            render()
            if (result == BillowShortcuts.NOT_READY) {
                stopPolling()
                tapLifecycle.dispatch(request, notReady = true) { startBackgroundTap() }
            } else if (result != BillowShortcuts.HANDLED) {
                stopPolling()
            }
        }
    }

    /**
     * SystemUI normally applies a published tile update itself, but some panels
     * ignore or defer updates while the panel stays open. While a tap is
     * settling, poll the shared state briefly so the tile in place still turns
     * active as soon as Rust persists the new state.
     */
    private fun startTapRefresh(): TileTapLifecycle.Request {
        val status = BillowStatus.reconciled(this)
        pollInitialState = status.state
        pollSawChange = false
        pollStartedAt = SystemClock.uptimeMillis()
        main.removeCallbacks(poll)
        val request = tapLifecycle.startTap()
        main.postDelayed(poll, POLL_INTERVAL_MS)
        return request
    }

    private fun stopPolling() {
        tapLifecycle.stopListening()
        main.removeCallbacks(poll)
    }

    /**
     * The process was cold, so Tauri is not running yet. MainActivity hides
     * itself again and finishes the same tap once the runtime is ready.
     *
     * Android 14+ only allows the `PendingIntent` overload; Android 7–13 has
     * the original `Intent` overload, so each range needs its own call.
     */
    private fun startBackgroundTap() {
        val generation = reopen.start()
        try {
            val intent = BillowShortcuts.backgroundTapIntent(this)
                .putExtra(BillowShortcuts.EXTRA_REOPEN_GENERATION, generation)
            if (Build.VERSION.SDK_INT >= 34) {
                val pending = PendingIntent.getActivity(
                    this,
                    BACKGROUND_TAP_REQUEST_CODE,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (e: RuntimeException) {
            cancelPendingQuickSettingsReopen(generation)
            Log.w("BillowTile", "background tap start failed", e)
            return
        }
        reopenQuickSettings(generation)
    }

    // Tauri initialization can block the main thread during the transition.
    private fun reopenQuickSettings(generation: Long) {
        val appContext = applicationContext
        Thread {
            try {
                if (reopen.awaitMove(generation, QS_REOPEN_MOVE_TIMEOUT_MS) != QuickSettingsReopen.Move.MOVED) return@Thread
                SystemClock.sleep(QS_REOPEN_FIRST_DELAY_MS)
                repeat(QS_REOPEN_ATTEMPTS) { attempt ->
                    if (attempt > 0) SystemClock.sleep(QS_REOPEN_INTERVAL_MS)
                    val sent = QsPanel.expandQuickSettings(appContext) { reopen.commitAttempt(generation) }
                    if (!sent) return@Thread
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } finally {
                reopen.cancel(generation)
            }
        }.start()
    }

    private fun render(
        force: Boolean = true,
        status: BillowStatus.Status = BillowStatus.reconciled(this),
    ): Boolean {
        val tile = qsTile ?: return false
        val key = "${status.state}|${status.language}"
        if (!force && key == renderedKey) return true
        val view = BillowStatus.localized(this, status)
        val state = BillowStatus.stateText(view, status.state)
        tile.label = if (Build.VERSION.SDK_INT >= 29) {
            view.getString(R.string.tile_label)
        } else {
            // Without a subtitle the state has to travel in the label.
            "${view.getString(R.string.tile_label)} · $state"
        }
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = state
            tile.contentDescription = view.getString(R.string.tile_description, state)
        }
        tile.state = if (status.state == BillowStatus.CONNECTED) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        return try {
            tile.updateTile()
            renderedKey = key
            true
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "tile update failed", e)
            false
        }
    }

    companion object {
        private const val BACKGROUND_TAP_REQUEST_CODE = 5
        private const val POLL_INTERVAL_MS = 200L
        private const val POLL_TIMEOUT_MS = 20_000L
        private const val QS_REOPEN_MOVE_TIMEOUT_MS = 3_000L
        private const val QS_REOPEN_FIRST_DELAY_MS = 200L
        private const val QS_REOPEN_INTERVAL_MS = 100L
        private const val QS_REOPEN_ATTEMPTS = 8
        private val reopen = QuickSettingsReopen()

        /** Stops any pending Quick Settings recovery before a new user action. */
        fun cancelPendingQuickSettingsReopen(generation: Long? = null) = reopen.cancel(generation)

        fun notifyBackgroundMoveDone(generation: Long) = reopen.moved(generation)

        /** The instance the panel is listening to, so a published change is drawn at once. */
        @Volatile
        private var listening: BillowTileService? = null
        private val main = Handler(Looper.getMainLooper())

        /**
         * Called from Rust's status thread after the tile's state changed. Update
         * the live Tile directly and also ask SystemUI to re-read it: some panels
         * defer the direct update while the panel is open, and others ignore the
         * listening request until the next bind, so both routes are kept.
         */
        fun refresh(context: Context) {
            listening?.let { service ->
                main.post { if (listening === service) service.render() }
            }
            try {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, BillowTileService::class.java),
                )
            } catch (e: RuntimeException) {
                Log.w("BillowTile", "requestListeningState failed", e)
            }
        }
    }
}
