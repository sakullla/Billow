package app.billow.client

import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import android.view.ViewConfiguration

/**
 * Quick Settings tile: connected, disconnected or connecting, and a tap that
 * runs the same connection toggle as the tray (R41).
 *
 * The process owns the tap. A bound service only owns its live tile updates.
 */
class BillowTileService : TileService() {
    private var renderedKey: String? = null
    private var pollStartedAt = 0L
    private var pollInitialState: String? = null
    private var pollSawChange = false

    private val poll = object : Runnable {
        override fun run() {
            val status = BillowStatus.reconciled(this@BillowTileService)
            if (status.state != pollInitialState) pollSawChange = true
            val updated = render(force = false, status)
            val settled = pollSawChange &&
                (status.state == BillowStatus.CONNECTED || status.state == BillowStatus.DISCONNECTED)
            if (!(settled && updated) && SystemClock.uptimeMillis() - pollStartedAt < POLL_TIMEOUT_MS) {
                main.postDelayed(this, POLL_INTERVAL_MS)
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        pendingTap.listen(this)
        render()
    }

    override fun onStopListening() {
        // Stop UI polling only: an in-flight cold tap must still reach the runtime.
        main.removeCallbacks(poll)
        pendingTap.stop(this)
        super.onStopListening()
    }

    override fun onDestroy() {
        main.removeCallbacks(poll)
        pendingTap.stop(this)
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val request = pendingTap.begin(SystemClock.uptimeMillis()) ?: return
        startTapRefresh()
        val app = application
        Thread {
            try {
                BillowVpnBridge.tileTap(app)
            } finally {
                main.post {
                    if (pendingTap.finish(request)) pendingTap.listening?.render()
                }
            }
        }.start()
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
        private const val POLL_INTERVAL_MS = 200L
        private const val POLL_TIMEOUT_MS = 20_000L
        private val pendingTap = TileTapLifecycle<BillowTileService>(ViewConfiguration.getDoubleTapTimeout().toLong())

        fun allowStartupConnect(): Boolean = pendingTap.allowStartupConnect

        private val main = Handler(Looper.getMainLooper())

        /**
         * Called from Rust's status thread after the tile's state changed. Update
         * the live Tile directly and also ask SystemUI to re-read it: some panels
         * defer the direct update while the panel is open, and others ignore the
         * listening request until the next bind, so both routes are kept.
         */
        fun refresh(context: Context) {
            pendingTap.listening?.let { service ->
                main.post { if (pendingTap.listening === service) service.render() }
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
