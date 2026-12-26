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
 * The tile renders the status Rust published, so it keeps showing the truth
 * after the process was restarted for the tap. In a warm process a tap only
 * toggles the connection and never leaves Quick Settings. Android has no way
 * to run Tauri without an Activity, so on a cold process the tile asks the
 * system to start the zero-window TileLaunchActivity and collapse Quick
 * Settings once it starts (API 34+ uses the PendingIntent overload, API 24–33
 * the legacy Intent overload). TileLaunchActivity forwards the tap to
 * MainActivity after the process is already running, which hides its window,
 * moves its task back early to cancel the tile launch transition and finishes
 * the same tap once the runtime is ready. SystemUI still hides the panel for
 * that transition, so the tile asks for Quick Settings to be expanded again
 * once the hidden activity is in place, keeping the user on the tile while the
 * connection starts.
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
        onQsPanelListening()
        render()
    }

    override fun onStopListening() {
        onQsPanelStoppedListening()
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
        try {
            val intent = BillowShortcuts.backgroundTapIntent(this)
            if (Build.VERSION.SDK_INT >= 34) {
                val pending = PendingIntent.getActivity(
                    this,
                    BACKGROUND_TAP_REQUEST_CODE,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pending)
                reopenQuickSettings()
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
                reopenQuickSettings()
            }
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "background tap start failed", e)
        }
    }

    /**
     * SystemUI hides Quick Settings for the tile launch transition. MainActivity
     * hides its window and moves its task back as soon as it starts; once that
     * move has been issued, try a bounded number of expand requests from a
     * worker thread (the main thread is busy starting Tauri). Wait for that
     * signal instead of counting from the tap so slow cold starts do not spend
     * their retry budget while the hidden activity is still launching. The loop
     * stops as soon as the panel reports it is listening again, a deterministic
     * platform failure is seen, or the user starts another action (tap, long
     * press, normal launch).
     */
    private fun reopenQuickSettings() {
        val generation: Int
        synchronized(qsReopenLock) {
            generation = ++qsReopenGeneration
            qsReopenActive = true
            qsReopenMoveDone = false
            qsReopenSawStop = false
            qsReopenAttempted = false
        }
        val appContext = applicationContext
        Thread {
            var attempts = 0
            try {
                if (!awaitBackgroundMove(generation)) return@Thread
                SystemClock.sleep(QS_REOPEN_FIRST_DELAY_MS)
                while (attempts < QS_REOPEN_ATTEMPTS) {
                    if (!isQuickSettingsReopenActive(generation)) return@Thread
                    synchronized(qsReopenLock) {
                        qsReopenAttempted = true
                    }
                    val ok = QsPanel.expandQuickSettings(appContext)
                    if (!ok) {
                        finishQuickSettingsReopen(generation)
                        return@Thread
                    }
                    attempts++
                    SystemClock.sleep(QS_REOPEN_INTERVAL_MS)
                }
            } finally {
                finishQuickSettingsReopen(generation)
            }
        }.start()
    }

    private fun awaitBackgroundMove(generation: Int): Boolean {
        val deadline = SystemClock.uptimeMillis() + QS_REOPEN_MOVE_TIMEOUT_MS
        synchronized(qsReopenLock) {
            while (qsReopenActive && qsReopenGeneration == generation && !qsReopenMoveDone) {
                val remaining = deadline - SystemClock.uptimeMillis()
                if (remaining <= 0) break
                try {
                    qsReopenLock.wait(remaining)
                } catch (_: InterruptedException) {
                    return false
                }
            }
            return qsReopenActive && qsReopenGeneration == generation
        }
    }

    private fun onQsPanelListening() {
        synchronized(qsReopenLock) {
            // Ignore a transient listening callback until at least one expand
            // attempt has been issued; otherwise a rebind during the launch
            // transition can cancel recovery before it ever runs.
            if (!qsReopenActive || !qsReopenSawStop || !qsReopenAttempted) return
            qsReopenGeneration++
            qsReopenActive = false
            qsReopenLock.notifyAll()
        }
    }

    private fun onQsPanelStoppedListening() {
        synchronized(qsReopenLock) {
            if (!qsReopenActive) return
            // The first stop is normally SystemUI collapsing the panel for the
            // tile launch transition. Keep recovering until the panel reports
            // listening again (or the bounded retry budget runs out).
            qsReopenSawStop = true
        }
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
        private val qsReopenLock = java.lang.Object()
        private var qsReopenGeneration = 0
        private var qsReopenActive = false
        private var qsReopenMoveDone = false
        private var qsReopenSawStop = false
        private var qsReopenAttempted = false

        private fun isQuickSettingsReopenActive(generation: Int): Boolean =
            synchronized(qsReopenLock) {
                qsReopenActive && qsReopenGeneration == generation
            }

        private fun finishQuickSettingsReopen(generation: Int) {
            synchronized(qsReopenLock) {
                if (qsReopenGeneration == generation) qsReopenActive = false
            }
        }

        /** Stops any pending Quick Settings recovery before a new user action. */
        fun cancelPendingQuickSettingsReopen() {
            synchronized(qsReopenLock) {
                if (!qsReopenActive) return
                qsReopenGeneration++
                qsReopenActive = false
                qsReopenLock.notifyAll()
            }
        }

        /**
         * MainActivity has issued its early moveTaskToBack(); start the bounded
         * Quick Settings reopen attempts from that point, tied to the transition
         * cancellation.
         */
        fun notifyBackgroundMoveDone() {
            synchronized(qsReopenLock) {
                if (!qsReopenActive) return
                qsReopenMoveDone = true
                qsReopenLock.notifyAll()
            }
        }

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