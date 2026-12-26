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
 * system to start MainActivity behind the panel and collapse Quick Settings
 * once the activity starts (API 34+ uses the PendingIntent overload, API 24–33
 * the legacy Intent overload). MainActivity hides its window, moves itself
 * behind the current task and finishes the same tap once the runtime is ready.
 */
class BillowTileService : TileService() {
    private val main = Handler(Looper.getMainLooper())
    private var renderedKey: String? = null
    private var pollStartedAt = 0L
    private var pollInitialState: String? = null
    private var pollSawChange = false

    private val poll = object : Runnable {
        override fun run() {
            val status = BillowStatus.reconciled(this@BillowTileService)
            if (status.state != pollInitialState) pollSawChange = true
            render(force = false, status)
            val settled = pollSawChange &&
                (status.state == BillowStatus.CONNECTED || status.state == BillowStatus.DISCONNECTED)
            if (!settled && SystemClock.uptimeMillis() - pollStartedAt < POLL_TIMEOUT_MS) {
                main.postDelayed(this, POLL_INTERVAL_MS)
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        listening = this
        render()
    }

    override fun onStopListening() {
        if (listening === this) listening = null
        super.onStopListening()
    }

    override fun onDestroy() {
        stopTapRefresh()
        if (listening === this) listening = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        startTapRefresh()
        BillowShortcuts.tap(false, allowOpen = false) { result ->
            render()
            if (result == BillowShortcuts.NOT_READY) {
                stopTapRefresh()
                startBackgroundTap()
            } else if (result != BillowShortcuts.HANDLED) {
                stopTapRefresh()
            }
        }
    }

    /**
     * SystemUI normally applies a published tile update itself, but some panels
     * ignore or defer updates while the panel stays open. While a tap is
     * settling, poll the shared state briefly so the tile in place still turns
     * active as soon as Rust persists the new state.
     */
    private fun startTapRefresh() {
        val status = BillowStatus.reconciled(this)
        pollInitialState = status.state
        pollSawChange = false
        pollStartedAt = SystemClock.uptimeMillis()
        main.removeCallbacks(poll)
        main.postDelayed(poll, POLL_INTERVAL_MS)
    }

    private fun stopTapRefresh() {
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
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "background tap start failed", e)
        }
    }

    private fun render(
        force: Boolean = true,
        status: BillowStatus.Status = BillowStatus.reconciled(this),
    ) {
        val tile = qsTile ?: return
        val key = "${status.state}|${status.language}"
        if (!force && key == renderedKey) return
        renderedKey = key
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
        try {
            tile.updateTile()
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "tile update failed", e)
        }
    }

    companion object {
        private const val BACKGROUND_TAP_REQUEST_CODE = 5
        private const val POLL_INTERVAL_MS = 200L
        private const val POLL_TIMEOUT_MS = 20_000L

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
            } catch (_: Exception) {
                // Not placed in the panel yet: nothing to refresh.
            }
        }
    }
}