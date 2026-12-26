package app.billow.client

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log

/**
 * Quick Settings tile: connected, disconnected or connecting, and a tap that
 * runs the same connection toggle as the tray (R41).
 *
 * The tile renders the status Rust published, so it keeps showing the truth
 * after the process was restarted for the tap. In a warm process a tap only
 * toggles the connection and never leaves Quick Settings. In a cold process
 * Android has no way to run Tauri without an Activity, so the tile starts
 * MainActivity through `startActivityAndCollapse`, which collapses the panel:
 * MainActivity immediately moves itself behind the current task without ever
 * showing a Billow window, and finishes the same tap once the runtime is ready.
 */
class BillowTileService : TileService() {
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
        if (listening === this) listening = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        BillowShortcuts.tap(false, allowOpen = false) { result ->
            if (listening === this) render()
            if (result == BillowShortcuts.NOT_READY) startBackgroundTap()
        }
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

    private fun render() {
        val tile = qsTile ?: return
        val status = BillowStatus.reconciled(this)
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
        tile.updateTile()
    }

    companion object {
        private const val BACKGROUND_TAP_REQUEST_CODE = 5

        /** The instance the panel is listening to, so a published change is drawn at once. */
        @Volatile
        private var listening: BillowTileService? = null
        private val main = Handler(Looper.getMainLooper())

        /**
         * Called from Rust's status thread after the tile's state changed. While
         * Quick Settings is open, the system may ignore `requestListeningState`,
         * so update the live Tile directly; otherwise ask the panel to bind it
         * when it next opens.
         */
        fun refresh(context: Context) {
            val service = listening
            if (service == null) {
                try {
                    TileService.requestListeningState(
                        context,
                        ComponentName(context, BillowTileService::class.java),
                    )
                } catch (_: Exception) {
                    // Not placed in the panel yet: nothing to refresh.
                }
                return
            }
            main.post { if (listening === service) service.render() }
        }
    }
}
