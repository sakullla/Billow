package app.billow.client

import android.app.Activity
import android.app.Notification
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock

/**
 * System VpnService. Rust calls prepare, then start with an app filter: either
 * the packages that bypass the VPN, or (allowlist) the only packages that use it.
 * This class opens the TUN, tracks underlying physical networks and Doze exits
 * so the tunnel survives network roaming and idle sleep, and renders the
 * foreground notification from Rust state (R41).
 */
class BillowVpnService : VpnService() {
    private data class Tunnel(val request: Long, val descriptor: ParcelFileDescriptor)

    @Volatile
    private var tunnel: Tunnel? = null
    private var ownerLookup: ConnectionOwnerLookup? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var networkCallback: DefaultNetworkCallback? = null
    private var idleReceiver: BroadcastReceiver? = null

    /**
     * Kill Switch (R5): the kernel crashed or is reloading, and the tunnel stays
     * open with nothing forwarding it, so traffic is blocked instead of leaking
     * onto the physical network. Cleared when a kernel adopts the tunnel again
     * or the tunnel closes.
     */
    @Volatile
    private var blocking = false

    /** True while Builder.establish() / native fd handoff is in progress. */
    @Volatile
    private var establishing = false

    private fun enterForeground(status: BillowStatus.Status) {
        val notif = notification(status)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                BillowStatus.VPN_NOTIFICATION,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(BillowStatus.VPN_NOTIFICATION, notif)
        }
    }

    override fun onCreate() {
        super.onCreate()
        // The background toggle and the revoke path need this instance to update
        // the notification the moment Rust publishes (R41).
        // publish() is static and synchronized; a newer state must render after startForeground.
        synchronized(BillowStatus::class.java) {
            val current = BillowStatus.current(this)
            val starting = if (current.state == BillowStatus.DISCONNECTED) {
                current.copy(state = BillowStatus.CONNECTING)
            } else current
            enterForeground(starting)
            BillowStatus.service = this
        }
        BillowWidgetProvider.reportPresence(this)
    }

    override fun onDestroy() {
        val closed = closeTunnel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        synchronized(BillowStatus::class.java) {
            if (BillowStatus.service === this) BillowStatus.service = null
        }
        if (closed != null) {
            BillowVpnBridge.reportServiceDestroyed(closed)
        }
        super.onDestroy()
    }

    @Synchronized
    internal fun processLookupSocket(): String? {
        if (Build.VERSION.SDK_INT < 29 || tunnel == null) return null
        return try {
            (ownerLookup ?: ConnectionOwnerLookup(applicationContext).also { ownerLookup = it }).name
        } catch (_: java.io.IOException) {
            null
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        synchronized(BillowStatus::class.java) {
            val current = BillowStatus.current(this)
            val active = if (current.state == BillowStatus.DISCONNECTED) {
                current.copy(state = BillowStatus.CONNECTING)
            } else current
            enterForeground(active)
            BillowStatus.service = this
        }
        // System restarts or Always-on VPN probes carry no Billow extras; never
        // clobber a live tunnel or open an orphan TUN without the core.
        if (intent == null || intent.action == VpnService.SERVICE_INTERFACE) {
            stopIfNoTunnel(startId)
            return START_NOT_STICKY
        }
        val request = intent.getLongExtra(EXTRA_REQUEST, 0L)
        if (!BillowVpnBridge.expectsTun(request)) {
            stopIfNoTunnel(startId)
            return START_NOT_STICKY
        }
        val packages = intent.getStringArrayListExtra(EXTRA_EXCLUDED) ?: arrayListOf()
        val only = intent.getBooleanExtra(EXTRA_ONLY, false)
        val captureIpv6 = intent.getBooleanExtra(EXTRA_CAPTURE_IPV6, false)
        val established = try {
            establishTun(packages, only, captureIpv6, request)
        } catch (_: RuntimeException) {
            false
        }
        if (!established) {
            BillowVpnBridge.reportFd(request, -1)
            stopIfNoTunnel(startId)
        } else {
            // A CONNECTED publish can race the fd handoff. Redraw once the TUN
            // is adopted so the tile reflects the live tunnel even then.
            BillowStatus.refreshSurfaces(this)
        }
        return START_NOT_STICKY
    }

    @Synchronized
    private fun stopIfNoTunnel(startId: Int) {
        if (tunnel == null) stopSelf(startId)
    }

    override fun onRevoke() {
        // Close the tunnel first so onDestroy can distinguish revocation from
        // system teardown. Rust then updates the shared connection state (R41).
        val closed = closeTunnel()
        BillowVpnBridge.reportConsent(false)
        if (closed != null) BillowVpnBridge.reportRevoked(closed)
        stopSelf()
    }

    /**
     * Keep the tunnel open while the kernel is down (Kill Switch, R5). Returns
     * false when there is no tunnel to hold; the caller then stops as usual.
     */
    @Synchronized
    internal fun holdTunnel(): Boolean {
        if (tunnel == null) return false
        if (!blocking) {
            blocking = true
            mainHandler.post { render(BillowStatus.current(this)) }
        }
        return true
    }

    /** A restarted kernel adopted the held tunnel: it forwards traffic again. */
    @Synchronized
    internal fun resumeTunnel() {
        if (!blocking) return
        blocking = false
        mainHandler.post { render(BillowStatus.current(this)) }
    }

    internal fun isBlocking(): Boolean = blocking

    /** True while this process owns a live TUN; false after revoke or process death. */
    internal fun hasTunnel(): Boolean = tunnel != null

    /** True while the live service is still creating its TUN. */
    internal fun isEstablishing(): Boolean = establishing

    /** Re-render the foreground notification after Rust published a new status. */
    fun render(status: BillowStatus.Status) {
        // 未连接 means this service is being torn down; the notification goes with
        // it, unless the Kill Switch still holds the tunnel to block traffic.
        if (status.state == BillowStatus.DISCONNECTED && !blocking) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(BillowStatus.VPN_NOTIFICATION, notification(status))
    }

    private fun notification(status: BillowStatus.Status): Notification {
        val view = BillowStatus.localized(this, status)
        BillowStatus.ensureChannel(
            this,
            BillowStatus.VPN_CHANNEL,
            view.getString(R.string.notify_channel_vpn),
            NotificationManager.IMPORTANCE_LOW,
        )
        val text = if (blocking) view.getString(R.string.notify_kill_switch_blocking) else when (status.state) {
            BillowStatus.CONNECTED -> if (status.profile.isEmpty()) {
                view.getString(R.string.notify_connected)
            } else {
                view.getString(R.string.notify_connected_profile, status.profile)
            }
            BillowStatus.CONNECTING -> view.getString(R.string.state_connecting)
            else -> view.getString(R.string.state_disconnected)
        }
        return BillowStatus.builder(this, BillowStatus.VPN_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_billow)
            .setContentTitle(view.getString(R.string.notify_title))
            .setContentText(text)
            .setContentIntent(BillowStatus.openApp(this, 0))
            .setOngoing(true)
            .build()
    }

    @Synchronized
    fun closeTunnel(): Long? {
        ownerLookup?.close()
        ownerLookup = null
        unregisterNetworkMonitors()
        blocking = false
        val opened = tunnel ?: return null
        tunnel = null
        BillowVpnBridge.reportClosed(opened.request)
        runCatching { opened.descriptor.close() }
        return opened.request
    }

    @Synchronized
    private fun establishTun(packages: List<String>, only: Boolean, captureIpv6: Boolean, request: Long): Boolean {
        establishing = true
        return try {
            establishTunLocked(packages, only, captureIpv6, request)
        } finally {
            establishing = false
        }
    }

    @Synchronized
    private fun establishTunLocked(packages: List<String>, only: Boolean, captureIpv6: Boolean, request: Long): Boolean {
        val builder = Builder()
            .setSession("Billow")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")
        if (captureIpv6) {
            builder.addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0)
        }
        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false)
        }
        // The core shares our UID; its upstream sockets must not re-enter its own VPN.
        if (!only) builder.addDisallowedApplication(packageName)
        // Allowed and disallowed lists cannot be mixed on one Builder.
        var hasAllowedApp = false
        for (packageName in packages.filter { it != this.packageName }) {
            try {
                if (only) {
                    builder.addAllowedApplication(packageName)
                    hasAllowedApp = true
                } else builder.addDisallowedApplication(packageName)
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                // Rust still owns the list when a package is not installed (yet).
            }
        }
        // An empty Builder allowlist would tunnel every UID, including the core.
        if (only && !hasAllowedApp) return false
        val opened = builder.establish() ?: return false
        try {
            android.system.Os.fcntlInt(opened.fileDescriptor, android.system.OsConstants.F_SETFD, android.system.OsConstants.FD_CLOEXEC)
        } catch (_: android.system.ErrnoException) {
            runCatching { opened.close() }
            return false
        }
        runCatching { tunnel?.descriptor?.close() }
        tunnel = Tunnel(request, opened)
        // A new kernel launch owns this tunnel; it is no longer a Kill Switch hold.
        blocking = false
        val accepted = try {
            registerNetworkMonitors()
            BillowVpnBridge.reportFd(request, opened.fd)
        } catch (_: RuntimeException) {
            false
        }
        if (accepted) return true
        // A timed-out start may have completed inside Builder.establish.
        closeTunnel()
        return false
    }

    private fun registerNetworkMonitors() {
        unregisterNetworkMonitors()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        try {
            // Android can assign TRACK_DEFAULT callbacks to our own VPN even
            // though its UID exclusion sends our sockets over the physical uplink.
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            @Suppress("DEPRECATION")
            val physical = cm.allNetworks.filter { network ->
                val caps = cm.getNetworkCapabilities(network)
                caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
            val initial = cm.activeNetwork?.takeIf { it in physical } ?: physical.singleOrNull()
            val callback = DefaultNetworkCallback(initial?.networkHandle)
            if (Build.VERSION.SDK_INT >= 31) {
                cm.registerBestMatchingNetworkCallback(request, callback, mainHandler)
            } else {
                cm.requestNetwork(request, callback)
            }
            networkCallback = callback
            BillowVpnBridge.reportNetworkChanged(if (physical.isEmpty()) UpstreamChange.OFFLINE else UpstreamChange.INITIAL_ONLINE)
        } catch (_: RuntimeException) {
            // Keep the tunnel usable if the system refuses the callback.
        }

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    Intent.ACTION_SCREEN_ON -> BillowVpnBridge.reportScreenInteractive(true)
                    Intent.ACTION_SCREEN_OFF -> BillowVpnBridge.reportScreenInteractive(false)
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        if (Build.VERSION.SDK_INT < 23) return
                        val power = context.getSystemService(PowerManager::class.java) ?: return
                        BillowVpnBridge.reportNetworkChanged(if (power.isDeviceIdleMode) UpstreamChange.SLEEP else UpstreamChange.RESUME)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            if (Build.VERSION.SDK_INT >= 23) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(receiver, filter)
            }
            idleReceiver = receiver
        } catch (_: Throwable) {
        }
        // Capture Doze before reporting the new TUN fd to the kernel launcher.
        val pm = getSystemService(PowerManager::class.java)
        if (pm != null) {
            BillowVpnBridge.reportScreenInteractive(pm.isInteractive)
            BillowVpnBridge.reportNetworkChanged(if (pm.isDeviceIdleMode) UpstreamChange.SLEEP else UpstreamChange.RESUME)
        }
    }

    private fun unregisterNetworkMonitors() {
        val callback = networkCallback
        networkCallback = null
        if (callback != null) {
            mainHandler.removeCallbacks(callback)
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
            } catch (_: Throwable) {
            }
        }
        val receiver = idleReceiver
        idleReceiver = null
        if (receiver != null) {
            try {
                unregisterReceiver(receiver)
            } catch (_: Throwable) {
            }
        }
    }

    private inner class DefaultNetworkCallback(initialNetwork: Long?) :
        ConnectivityManager.NetworkCallback(), Runnable {
        private val changes = UpstreamChanges(initialNetwork)

        override fun onAvailable(network: Network) = update { available(network.networkHandle) }

        override fun onLost(network: Network) = update { lost(network.networkHandle) }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = update {
            validationChanged(
                network.networkHandle,
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                SystemClock.elapsedRealtime(),
            )
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = update {
            linkChanged(
                network.networkHandle,
                linkProperties.linkAddresses.map { it.toString() }.toSet(),
                linkProperties.dnsServers.mapNotNull { it.hostAddress },
                Build.VERSION.SDK_INT >= 28 && linkProperties.isPrivateDnsActive,
                if (Build.VERSION.SDK_INT >= 28) linkProperties.privateDnsServerName else null,
                interfaceName = linkProperties.interfaceName,
                defaultRoutes = linkProperties.routes.asSequence()
                    .filter { it.isDefaultRoute }
                    .map { UpstreamDefaultRoute(
                        it.destination.toString(),
                        it.gateway?.hostAddress,
                        it.`interface`,
                        if (Build.VERSION.SDK_INT >= 33) it.type else null,
                    ) }
                    .toSet(),
            )
        }

        private fun update(event: UpstreamChanges.() -> Boolean) {
            synchronized(this@BillowVpnService) {
                if (networkCallback !== this || !changes.event()) return
                mainHandler.removeCallbacks(this)
                if (changes.pending != null) mainHandler.postDelayed(this, NETWORK_CHANGE_DEBOUNCE_MS)
            }
        }

        override fun run() {
            synchronized(this@BillowVpnService) {
                if (networkCallback !== this) return
                val change = changes.takePending() ?: return
                BillowVpnBridge.reportNetworkChanged(change)
            }
        }
    }

    companion object {
        const val EXTRA_EXCLUDED = "excluded_packages"
        const val EXTRA_ONLY = "only_listed_packages"
        const val EXTRA_CAPTURE_IPV6 = "capture_ipv6"
        const val EXTRA_REQUEST = "tun_request"
        private const val NETWORK_CHANGE_DEBOUNCE_MS = 1200L

        /**
         * A tile or widget can be started in a fresh process while preferences
         * still hold the last "connected" state from before the OS killed the
         * VpnService. Only this process's live service can prove the tunnel is up.
         */
        @JvmStatic
        fun tunnelActive(): Boolean = BillowStatus.service?.hasTunnel() == true
    }
}

class BillowVpnBridge {
    companion object {
        const val REQUEST_CONSENT = 44

        @JvmStatic
        fun processLookupSocket(): String? = BillowStatus.service?.processLookupSocket()

        private var activityRef = java.lang.ref.WeakReference<Activity>(null)

        fun attach(activity: Activity) { activityRef = java.lang.ref.WeakReference(activity) }

        @JvmStatic
        fun prepare(context: Context): Boolean {
            val intent = VpnService.prepare(context)
            if (intent == null) {
                reportConsent(true)
                return true
            }
            val activity = activityRef.get()
            if (activity == null) {
                reportConsent(false)
                return false
            }
            activity.runOnUiThread { activity.startActivityForResult(intent, REQUEST_CONSENT) }
            return false
        }

        /**
         * Whether the system already trusts Billow to start a VPN. `VpnService.prepare`
         * answers without showing the dialog, so a tile tap can tell whether it may
         * connect on its own (R41).
         */
        @JvmStatic
        fun hasConsent(context: Context): Boolean = VpnService.prepare(context) == null

        @JvmStatic
        fun allowStartupConnect(): Boolean = BillowTileService.allowStartupConnect()

        /**
         * One tap on the tile or the widget switch, answered by Rust (R41):
         * 0 = handled, 1 = the app has to show a page, 2 = the runtime is not
         * loaded yet (a tap can start the process before Tauri is up).
         * [allowOpen] false makes the tile-only path avoid page navigation.
         */
        @JvmStatic
        fun tap(inApp: Boolean, allowOpen: Boolean = true): Int = try {
            nativeTap(if (inApp) 1 else 0, if (allowOpen) 1 else 0)
        } catch (_: UnsatisfiedLinkError) {
            BillowShortcuts.NOT_READY
        }

        fun registerApplication(application: Context): Boolean {
            System.loadLibrary("billow_lib")
            return nativeRegisterApplication(application)
        }

        fun tileTap(application: Context): Int = try {
            if (registerApplication(application)) nativeTileTap() else BillowShortcuts.NOT_READY
        } catch (error: UnsatisfiedLinkError) {
            android.util.Log.e("BillowTile", "tile runtime unavailable", error)
            BillowShortcuts.NOT_READY
        }

        @JvmStatic
        fun onActivityResult(resultCode: Int) {
            reportConsent(resultCode == Activity.RESULT_OK)
        }

        @JvmStatic
        fun start(context: Context, packages: List<String>, only: Boolean, captureIpv6: Boolean, request: Long) {
            val intent = Intent(context, BillowVpnService::class.java)
            intent.putStringArrayListExtra(BillowVpnService.EXTRA_EXCLUDED, ArrayList(packages))
            intent.putExtra(BillowVpnService.EXTRA_ONLY, only)
            intent.putExtra(BillowVpnService.EXTRA_CAPTURE_IPV6, captureIpv6)
            intent.putExtra(BillowVpnService.EXTRA_REQUEST, request)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) else context.startService(intent)
        }

        @JvmStatic
        fun stop(context: Context) {
            // Android keeps an established VPN bound after stopService until its fd closes.
            // A user disconnect, turning the Kill Switch off or 恢复网络 always ends here,
            // so a held tunnel is released too (R5).
            BillowStatus.service?.closeTunnel()
            context.stopService(Intent(context, BillowVpnService::class.java))
        }

        @Volatile
        private var killSwitch = false

        /**
         * Device-local Kill Switch (R5), set by Rust. Turning it off while a tunnel
         * is held for a crashed kernel releases the tunnel like a disconnect.
         */
        @JvmStatic
        fun setKillSwitch(context: Context, enabled: Boolean) {
            killSwitch = enabled
            if (!enabled && BillowStatus.service?.isBlocking() == true) stop(context)
        }

        /**
         * The kernel crashed or is reloading (R5). With the Kill Switch on, the
         * service keeps the tunnel fd open and does not stop, so nothing leaks
         * until a kernel adopts the same fd ([resume]) or the user disconnects
         * ([stop]). Returns false when it did not hold; Rust then calls [stop]
         * as before.
         */
        @JvmStatic
        fun hold(context: Context): Boolean {
            if (!killSwitch) return false
            return BillowStatus.service?.holdTunnel() ?: false
        }

        /** The restarted kernel adopted the held tunnel fd (R5). */
        @JvmStatic
        fun resume() {
            BillowStatus.service?.resumeTunnel()
        }

        /**
         * Switch the outbound mode from the widget (R8): `rule`, `global` or
         * `direct`. Rust answers 0 = switched, 2 = not ready (runtime not loaded
         * or not connected); it never starts the kernel for this.
         */
        @JvmStatic
        fun setMode(mode: String): Int {
            if (mode !in BillowStatus.MODES) return 2
            return try {
                nativeSetMode(mode)
            } catch (_: Throwable) {
                2
            }
        }

        @JvmStatic
        fun reportConsent(granted: Boolean) {
            nativeConsent(if (granted) 1 else 0)
        }

        @JvmStatic
        fun expectsTun(request: Long): Boolean = nativeExpectsTun(request)

        @JvmStatic
        fun reportFd(request: Long, fd: Int): Boolean = nativeTunFd(request, fd)

        @JvmStatic
        fun reportClosed(request: Long) {
            nativeTunClosed(request)
        }

        /** `onRevoke` reached Rust: disconnect and republish every surface (R41). */
        @JvmStatic
        fun reportRevoked(request: Long) {
            nativeRevoked(request)
        }

        /** System destroyed the VPN service while its tunnel was still open. */
        @JvmStatic
        fun reportServiceDestroyed(request: Long) {
            nativeServiceDestroyed(request)
        }

        /** A route change invalidates upstream sockets. A DNS-only change preserves them. */
        @JvmStatic
        internal fun reportNetworkChanged(change: UpstreamChange) {
            nativeNetworkChanged(change.code, SystemClock.elapsedRealtimeNanos())
        }

        /** App returned to foreground: verify kernel liveness so UI never shows a stale connected state. */
        @JvmStatic
        fun checkHealthOnResume() {
            try {
                nativeResumeCheck()
            } catch (_: Throwable) {
            }
        }

        /** Screen on/off hint so background polling backs off aggressively while screen is off. */
        @JvmStatic
        fun reportScreenInteractive(interactive: Boolean) {
            try {
                nativeScreenInteractive(if (interactive) 1 else 0)
            } catch (_: Throwable) {
            }
        }

        @JvmStatic
        fun reportActivityVisible(visible: Boolean) {
            try {
                nativeActivityVisible(if (visible) 1 else 0)
            } catch (_: Throwable) {
            }
        }

        fun reportWidgetPresent(present: Boolean) {
            try {
                nativeWidgetPresent(if (present) 1 else 0)
            } catch (_: UnsatisfiedLinkError) {
                // The launcher may start this receiver before Tauri is loaded.
            }
        }

        @JvmStatic
        private external fun nativeConsent(granted: Int)

        @JvmStatic
        private external fun nativeExpectsTun(request: Long): Boolean

        @JvmStatic
        private external fun nativeTunFd(request: Long, fd: Int): Boolean

        @JvmStatic
        private external fun nativeTunClosed(request: Long)

        @JvmStatic
        private external fun nativeTap(inApp: Int, allowOpen: Int): Int

        @JvmStatic
        private external fun nativeRegisterApplication(application: Context): Boolean

        @JvmStatic
        private external fun nativeTileTap(): Int

        @JvmStatic
        private external fun nativeSetMode(mode: String): Int

        @JvmStatic
        private external fun nativeRevoked(request: Long)

        @JvmStatic
        private external fun nativeServiceDestroyed(request: Long)

        @JvmStatic
        private external fun nativeNetworkChanged(kind: Int, elapsedNanos: Long)

        @JvmStatic
        private external fun nativeResumeCheck()

        @JvmStatic
        private external fun nativeScreenInteractive(interactive: Int)

        @JvmStatic
        private external fun nativeActivityVisible(visible: Int)

        @JvmStatic
        private external fun nativeWidgetPresent(present: Int)
    }
}
