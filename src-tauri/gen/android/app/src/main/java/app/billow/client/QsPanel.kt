package app.billow.client

import android.app.StatusBarManager
import android.content.Context
import android.util.Log

/**
 * SystemUI collapses Quick Settings for every tile launch
 * ([android.service.quicksettings.TileService.startActivityAndCollapse]).
 * After the hidden MainActivity moves its task back and cancels that launch
 * transition, ask the status bar to show the Quick Settings panel again so the
 * tile stays in place while the connection starts in the background.
 */
internal object QsPanel {
    private const val TAG = "BillowTile"
    @Volatile private var unavailableLogged = false

    /**
     * Returns false when the platform does not expose a usable
     * expandSettingsPanel(); callers should then stop retrying this launch.
     */
    fun expandQuickSettings(context: Context): Boolean {
        val manager = context.getSystemService(Context.STATUS_BAR_SERVICE) as? StatusBarManager
        if (manager == null) {
            logUnavailable("status bar service unavailable")
            return false
        }
        return try {
            manager.javaClass.getMethod("expandSettingsPanel").invoke(manager)
            true
        } catch (e: ReflectiveOperationException) {
            val cause = e.cause ?: e
            logUnavailable("expandSettingsPanel unavailable: ${cause.javaClass.simpleName}: ${cause.message}")
            false
        } catch (e: SecurityException) {
            logUnavailable("expandSettingsPanel denied: ${e.message}")
            false
        }
    }

    private fun logUnavailable(message: String) {
        if (unavailableLogged) return
        unavailableLogged = true
        Log.w(TAG, message)
    }
}
