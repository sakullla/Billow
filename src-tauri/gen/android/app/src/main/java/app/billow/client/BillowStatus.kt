package app.billow.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Build
import java.util.Locale

/**
 * The connection state Rust publishes for the Quick Settings tile, the home
 * screen widget and the foreground notification (R41).
 *
 * One cached status feeds all three, so they can never disagree, and it is
 * written to the preferences because the tile and the widget can be tapped with
 * no activity around: the process then starts just for them.
 */
object BillowStatus {
    const val CONNECTED = "connected"
    const val CONNECTING = "connecting"
    const val DISCONNECTED = "disconnected"

    /** The foreground notification of [BillowVpnService]; the system expects a stable id. */
    const val VPN_CHANNEL = "vpn"
    const val VPN_NOTIFICATION = 1
    private const val ALERTS_CHANNEL = "alerts"
    private const val FAILED_NOTIFICATION = 2

    private const val PREFS = "billow-status"
    private const val KEY_STATE = "state"
    private const val KEY_PROFILE = "profile"
    private const val KEY_LANGUAGE = "language"
    private const val KEY_REASON = "reason"
    private const val KEY_ANNOUNCED = "reason-announced"
    private const val KEY_NODE = "node"
    private const val KEY_MODE = "mode"

    /** Outbound modes the widget can switch between (R8); Rust uses the same keys. */
    const val MODE_RULE = "rule"
    const val MODE_GLOBAL = "global"
    const val MODE_DIRECT = "direct"
    val MODES = listOf(MODE_RULE, MODE_GLOBAL, MODE_DIRECT)

    /**
     * [node] is the current exit node (the same one the home page shows),
     * [delayMs] its cached latency (negative = unknown) and [mode] the outbound
     * mode (R8). They default to empty so statuses stored before R8 still load.
     */
    data class Status(
        val state: String,
        val profile: String,
        val up: Long,
        val down: Long,
        val language: String,
        val reason: String,
        val node: String = "",
        val delayMs: Long = -1L,
        val mode: String = "",
    )

    @Volatile
    private var cached: Status? = null

    /** Set by [BillowVpnService] while it runs, so it can re-render its notification. */
    @Volatile
    var service: BillowVpnService? = null

    fun current(context: Context): Status = synchronized(BillowStatus::class.java) {
        currentLocked(context)
    }

    /** Caller must hold [BillowStatus]'s class lock. */
    private fun currentLocked(context: Context): Status {
        cached?.let { return it }
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val status = Status(
            // Connecting belongs to an in-process request, never a restored task.
            if (prefs.getString(KEY_STATE, DISCONNECTED) == CONNECTED) CONNECTED else DISCONNECTED,
            prefs.getString(KEY_PROFILE, "") ?: "",
            -1L,
            -1L,
            prefs.getString(KEY_LANGUAGE, defaultLanguage()) ?: defaultLanguage(),
            prefs.getString(KEY_REASON, "") ?: "",
            // Absent in preferences written before R8.
            prefs.getString(KEY_NODE, "") ?: "",
            -1L,
            prefs.getString(KEY_MODE, "") ?: "",
        )
        cached = status
        return status
    }

    /**
     * [current] reconciled with the live tunnel. A tile or widget process started
     * after the OS killed Billow's VpnService must not show the old "connected"
     * preference as lit; it has no tunnel in this process, so report disconnected.
     * While a live service is still creating its TUN, show "connecting" without
     * discarding the live snapshot; once the TUN exists, the next render sees it.
     */
    fun reconciled(context: Context): Status {
        var staleCorrected = false
        val result = synchronized(BillowStatus::class.java) {
            val status = currentLocked(context)
            if (status.state != CONNECTED || BillowVpnService.tunnelActive()) {
                return@synchronized status
            }
            val vpn = service
            if (vpn != null && vpn.isEstablishing()) {
                return@synchronized status.copy(state = CONNECTING, reason = "")
            }
            // No live tunnel: a failed or restored service must not keep an
            // active tile. Correct the shared snapshot and persisted state.
            val live = status.copy(state = DISCONNECTED, reason = "")
            cached = live
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_STATE, DISCONNECTED)
                .putString(KEY_REASON, "")
                .apply()
            staleCorrected = true
            live
        }
        if (staleCorrected) refreshTile(context)
        return result
    }

    /**
     * The context the surface renders its own text with: the language picked in
     * Billow (T1), not the system one, so a notification, a tile and a widget all
     * follow the app setting (R41, R42).
     */
    fun localized(context: Context, status: Status = current(context)): Context {
        val locale = if (status.language == "en") Locale.ENGLISH else Locale.SIMPLIFIED_CHINESE
        val configuration = Configuration(context.resources.configuration)
        configuration.setLocale(locale)
        return context.createConfigurationContext(configuration)
    }

    fun stateText(view: Context, state: String): String = view.getString(
        when (state) {
            CONNECTED -> R.string.state_connected
            CONNECTING -> R.string.state_connecting
            else -> R.string.state_disconnected
        }
    )

    fun formatSpeed(bytes: Long): String {
        return when {
            bytes < 0 -> "—"
            bytes >= 1024L * 1024L -> String.format(Locale.US, "%.1f MB/s", bytes / (1024.0 * 1024.0))
            bytes >= 1024L -> String.format(Locale.US, "%.0f KB/s", bytes / 1024.0)
            else -> String.format(Locale.US, "%d B/s", bytes)
        }
    }

    fun formatDelay(delayMs: Long): String = if (delayMs < 0) "" else "$delayMs ms"

    /**
     * The status signature published before R8. Kept so a runtime that does not
     * send the node, delay and mode yet still renders; those fields stay empty.
     */
    @JvmStatic
    fun publish(
        context: Context,
        state: String,
        profile: String,
        up: Long,
        down: Long,
        language: String,
        reason: String,
    ) = publish(context, state, profile, up, down, language, reason, "", -1L, "")

    /**
     * Called by Rust through `BillowStatus.publish` whenever the connection, the
     * profile, the two rates, the language, the current node, its delay or the
     * mode changed. It runs on a Rust thread, so nothing here touches a view.
     *
     * JNI signature: `(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;JJ
     * Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;)V`
     * with `node`, `delay_ms` (negative = unknown) and `mode` appended.
     */
    @JvmStatic
    fun publish(
        context: Context,
        state: String,
        profile: String,
        up: Long,
        down: Long,
        language: String,
        reason: String,
        node: String,
        delayMs: Long,
        mode: String,
    ) {
        var stateChanged = false
        var languageChanged = false
        var profileChanged = false
        var reasonChanged = false
        var previousState = ""
        var serviceToRender: BillowVpnService? = null
        lateinit var status: Status
        synchronized(BillowStatus::class.java) {
            val previous = currentLocked(context)
            status = Status(state, profile, up, down, language, reason, node, delayMs, mode)
            cached = status
            // Only the widget displays volatile rates. Persist fields that are still
            // meaningful after a process restart and update the other surfaces when
            // the fields they show change.
            stateChanged = previous.state != state
            languageChanged = previous.language != language
            profileChanged = previous.profile != profile
            reasonChanged = previous.reason != reason
            val nodeChanged = previous.node != node
            val modeChanged = previous.mode != mode
            if (stateChanged || languageChanged || profileChanged || reasonChanged || nodeChanged || modeChanged) {
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                    .putString(KEY_STATE, status.state)
                    .putString(KEY_PROFILE, status.profile)
                    .putString(KEY_LANGUAGE, status.language)
                    .putString(KEY_REASON, status.reason)
                    .putString(KEY_NODE, status.node)
                    .putString(KEY_MODE, status.mode)
                    .apply()
            }
            previousState = previous.state
            serviceToRender = service
        }
        // Update other surfaces outside the status lock so their callbacks can
        // never re-enter a half-updated snapshot.
        if (stateChanged || languageChanged) refreshTile(context)
        BillowWidgetProvider.refresh(context)
        if (stateChanged || profileChanged || languageChanged) serviceToRender?.render(status)
        if (stateChanged || reasonChanged) announceFailure(context, previousState, status)
    }

    fun ensureChannel(context: Context, channel: String, name: String, importance: Int) {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(NotificationChannel(channel, name, importance))
    }

    fun builder(context: Context, channel: String): Notification.Builder =
        if (Build.VERSION.SDK_INT >= 26) Notification.Builder(context, channel) else Notification.Builder(context)

    fun openApp(context: Context, requestCode: Int): PendingIntent = PendingIntent.getActivity(
        context,
        requestCode,
        Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        },
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun defaultLanguage(): String = if (Locale.getDefault().language == "zh") "zh-CN" else "en"

    private fun refreshTile(context: Context) {
        BillowTileService.refresh(context)
    }

    /** A TUN just became live; redraw surfaces that may have rendered "connecting". */
    internal fun refreshSurfaces(context: Context) {
        refreshTile(context)
        BillowWidgetProvider.refresh(context)
    }

    /**
     * A failed connect leaves no foreground service behind, so the reason the
     * tile returned to 未连接 gets its own notification (R41). Only a connect
     * that just failed announces: a reason left over from an earlier run is not
     * a new failure, and the same reason is never announced twice.
     */
    private fun announceFailure(context: Context, previousState: String, status: Status) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (status.state != DISCONNECTED || status.reason.isEmpty()) {
            manager.cancel(FAILED_NOTIFICATION)
            prefs.edit().remove(KEY_ANNOUNCED).apply()
            return
        }
        if (previousState != CONNECTING) return
        if (prefs.getString(KEY_ANNOUNCED, "") == status.reason) return
        prefs.edit().putString(KEY_ANNOUNCED, status.reason).apply()
        val view = localized(context, status)
        ensureChannel(
            context,
            ALERTS_CHANNEL,
            view.getString(R.string.notify_channel_alerts),
            NotificationManager.IMPORTANCE_DEFAULT,
        )
        val notification = builder(context, ALERTS_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_billow)
            .setContentTitle(view.getString(R.string.notify_failed))
            .setContentText(status.reason)
            .setStyle(Notification.BigTextStyle().bigText(status.reason))
            .setContentIntent(openApp(context, 2))
            .setAutoCancel(true)
            .build()
        manager.notify(FAILED_NOTIFICATION, notification)
    }
}
