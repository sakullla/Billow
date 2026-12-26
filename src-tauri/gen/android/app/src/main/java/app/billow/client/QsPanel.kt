package app.billow.client

import android.app.StatusBarManager
import android.content.Context
import android.util.Log
import java.lang.reflect.InvocationTargetException

/**
 * SystemUI collapses Quick Settings for every tile launch
 * ([android.service.quicksettings.TileService.startActivityAndCollapse]).
 * After the hidden MainActivity moves its task back and cancels that launch
 * transition, ask the status bar to show the Quick Settings panel again so the
 * tile stays in place while the connection starts in the background.
 */
internal object QsPanel {
    private const val TAG = "BillowTile"

    fun expandQuickSettings(context: Context) {
        val manager = context.getSystemService(Context.STATUS_BAR_SERVICE) as? StatusBarManager ?: return
        try {
            manager.javaClass.getMethod("expandSettingsPanel").invoke(manager)
        } catch (e: Throwable) {
            val cause = if (e is InvocationTargetException && e.cause != null) e.cause!! else e
            Log.w(TAG, "expandSettingsPanel unavailable: ${cause.javaClass.simpleName}: ${cause.message}")
        }
    }
}