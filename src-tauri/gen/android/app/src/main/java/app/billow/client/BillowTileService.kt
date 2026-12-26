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
    override fun onCreate() {
        super.onCreate()
        // An active tile can be rebound after process death without a listening
        // callback. A stale connected preference must trigger a fresh request.
        BillowStatus.reconciled(this)
    }

    override fun onStartListening() {
        super.onStartListening()
        pendingTap.listen(this)
        updates(application).run()
    }

    override fun onStopListening() {
        pendingTap.stop(this)
        super.onStopListening()
    }

    override fun onDestroy() {
        pendingTap.stop(this)
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val request = pendingTap.begin(SystemClock.uptimeMillis()) ?: return
        val app = application
        Thread {
            try {
                BillowVpnBridge.tileTap(app)
            } finally {
                main.post {
                    if (pendingTap.finish(request)) updates(app).changed()
                }
            }
        }.start()
    }

    private fun render(): Boolean {
        val tile = qsTile ?: return false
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
        return try {
            tile.updateTile()
            true
        } catch (e: RuntimeException) {
            Log.w("BillowTile", "tile update failed", e)
            false
        }
    }

    companion object {
        private val pendingTap = TileTapLifecycle<BillowTileService>(ViewConfiguration.getDoubleTapTimeout().toLong())

        fun allowStartupConnect(): Boolean = pendingTap.allowStartupConnect

        private val main = Handler(Looper.getMainLooper())

        private var delivery: TileRefresh? = null

        // Main thread only. Don't capture a service or a snapshot across rebinds.
        private fun updates(app: Context): TileRefresh = delivery ?: TileRefresh(
            render = { pendingTap.listening?.render() == true },
            requestListening = { requestUpdate(app) },
            schedule = { task, delay -> main.postDelayed(task, delay) },
            cancel = { main.removeCallbacks(it) },
        ).also { delivery = it }

        fun refresh(context: Context) {
            val app = context.applicationContext
            main.post { updates(app).changed() }
        }

        private fun requestUpdate(context: Context) {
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
