package app.billow.client

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import android.widget.Toast

/**
 * Home screen widget: the connection state, the running profile's name, the
 * two rates, the current node with its delay, with a switch that toggles the
 * connection (R41) and a rule / global / direct mode switch (R8).
 *
 * The switch goes through Rust, which owns the connection and publishes
 * the shared connection state.
 */
class BillowWidgetProvider : AppWidgetProvider() {
    override fun onEnabled(context: Context) {
        super.onEnabled(context)
        BillowVpnBridge.reportWidgetPresent(true)
    }

    override fun onDisabled(context: Context) {
        super.onDisabled(context)
        BillowVpnBridge.reportWidgetPresent(false)
    }

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        if (ids.isNotEmpty()) BillowVpnBridge.reportWidgetPresent(true)
        val views = render(context)
        for (id in ids) manager.updateAppWidget(id, views)
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ACTION_TOGGLE) {
            val pending = goAsync()
            BillowShortcuts.tap(false) { result ->
                try {
                    if (result != BillowShortcuts.HANDLED) {
                        // The activity continues taps that require a profile or VPN permission.
                        context.startActivity(BillowShortcuts.launchIntent(context, true))
                    }
                } finally {
                    pending.finish()
                }
            }
            return
        }
        if (intent.action == ACTION_MODE) {
            val mode = intent.getStringExtra(EXTRA_MODE) ?: return
            val pending = goAsync()
            BillowShortcuts.setMode(mode) { result ->
                try {
                    if (result != BillowShortcuts.HANDLED) {
                        // Not connected or the runtime is not up: say so, never start the kernel.
                        val view = BillowStatus.localized(context)
                        Toast.makeText(
                            context,
                            view.getString(R.string.widget_mode_unavailable),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                } finally {
                    pending.finish()
                }
            }
            return
        }
        super.onReceive(context, intent)
    }

    companion object {
        const val ACTION_TOGGLE = "app.billow.client.action.TOGGLE"
        const val ACTION_MODE = "app.billow.client.action.MODE"
        const val EXTRA_MODE = "mode"

        private val MODE_BUTTONS = listOf(
            Triple(BillowStatus.MODE_RULE, R.id.widget_mode_rule, R.string.widget_mode_rule),
            Triple(BillowStatus.MODE_GLOBAL, R.id.widget_mode_global, R.string.widget_mode_global),
            Triple(BillowStatus.MODE_DIRECT, R.id.widget_mode_direct, R.string.widget_mode_direct),
        )

        /** Recover placements whose lifecycle callback predated the native runtime. */
        fun reportPresence(context: Context) {
            val present = try {
                val manager = AppWidgetManager.getInstance(context) ?: return
                val component = ComponentName(context, BillowWidgetProvider::class.java)
                manager.getAppWidgetIds(component).isNotEmpty()
            } catch (_: RuntimeException) {
                return
            }
            BillowVpnBridge.reportWidgetPresent(present)
        }

        /** Re-render every placed widget after Rust published a new status. */
        fun refresh(context: Context) {
            val manager = AppWidgetManager.getInstance(context) ?: return
            val component = ComponentName(context, BillowWidgetProvider::class.java)
            if (manager.getAppWidgetIds(component).isEmpty()) return
            manager.updateAppWidget(component, render(context))
        }

        private fun render(context: Context): RemoteViews {
            val status = BillowStatus.reconciled(context)
            val view = BillowStatus.localized(context, status)
            val connected = status.state == BillowStatus.CONNECTED
            val views = RemoteViews(context.packageName, R.layout.billow_widget)
            views.setTextViewText(R.id.widget_state, BillowStatus.stateText(view, status.state))
            views.setTextViewText(
                R.id.widget_profile,
                status.profile.ifEmpty { view.getString(R.string.widget_no_profile) },
            )
            // No speed while disconnected: the rates of a stopped kernel are
            // meaningless, so the row stays empty (R41).
            views.setTextViewText(
                R.id.widget_speed,
                if (connected) {
                    view.getString(
                        R.string.widget_speed,
                        BillowStatus.formatSpeed(status.down),
                        BillowStatus.formatSpeed(status.up),
                    )
                } else {
                    ""
                },
            )
            // Current node and its cached delay, only while connected (R8).
            val delay = BillowStatus.formatDelay(status.delayMs)
            views.setTextViewText(
                R.id.widget_node,
                when {
                    !connected || status.node.isEmpty() -> ""
                    delay.isEmpty() -> status.node
                    else -> view.getString(R.string.widget_node, status.node, delay)
                },
            )
            for ((index, button) in MODE_BUTTONS.withIndex()) {
                val (mode, id, label) = button
                val active = connected && status.mode == mode
                views.setTextViewText(id, view.getString(label))
                views.setInt(id, "setBackgroundResource", if (active) R.drawable.widget_button else 0)
                views.setTextColor(id, if (active) 0xFFFFFFFF.toInt() else 0xB3FFFFFF.toInt())
                views.setOnClickPendingIntent(id, modeIntent(context, mode, 6 + index))
            }
            views.setTextViewText(
                R.id.widget_toggle,
                view.getString(if (connected) R.string.widget_disconnect else R.string.widget_connect),
            )
            views.setOnClickPendingIntent(R.id.widget_root, BillowStatus.openApp(context, 4))
            views.setOnClickPendingIntent(R.id.widget_toggle, toggleIntent(context))
            return views
        }

        private fun toggleIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
            context,
            5,
            Intent(context, BillowWidgetProvider::class.java).setAction(ACTION_TOGGLE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        /** One request code per mode, so the three broadcasts keep their own extra. */
        private fun modeIntent(context: Context, mode: String, requestCode: Int): PendingIntent =
            PendingIntent.getBroadcast(
                context,
                requestCode,
                Intent(context, BillowWidgetProvider::class.java)
                    .setAction(ACTION_MODE)
                    .putExtra(EXTRA_MODE, mode),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
    }
}
