package app.billow.client

import android.app.StatusBarManager
import android.content.Context
import android.util.Log

/** Best effort: a successful call does not confirm that SystemUI expanded. */
internal object QsPanel {
    private const val TAG = "BillowTile"
    private var unavailableLogged = false

    fun expandQuickSettings(context: Context, commit: () -> Boolean): Boolean {
        return try {
            val manager = context.getSystemService(Context.STATUS_BAR_SERVICE) as? StatusBarManager
            if (manager == null) {
                logUnavailable("status bar service unavailable")
                return false
            }
            val expand = manager.javaClass.getMethod("expandSettingsPanel")
            if (!commit()) return false
            expand.invoke(manager)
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

    @Synchronized private fun logUnavailable(message: String) {
        if (unavailableLogged) return
        unavailableLogged = true
        Log.w(TAG, message)
    }
}
