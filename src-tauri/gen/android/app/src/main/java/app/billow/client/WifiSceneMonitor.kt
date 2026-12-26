package app.billow.client

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import java.lang.ref.WeakReference

// Accessed under the monitor lock. Only losing the last network confirms departure.
internal class WifiNetworkEvents {
    private val active = mutableMapOf<Long, String?>()
    private var preferred: Long? = null
    private var confirmedLoss = false
    private var sequence = 0L
    fun nextOrder() = ++sequence
    fun clear() {
        active.clear()
        preferred = null
        confirmedLoss = false
    }
    fun ssid(handle: Long) = active[handle]
    fun available(handle: Long, ssid: String?) {
        confirmedLoss = false
        active[handle] = ssid
    }
    // A VPN can hide the physical default. Keep an existing choice among
    // multiple candidates; neither callback nor allNetworks order is priority.
    fun current(primary: Long? = null, enumerated: Collection<Long> = emptyList()): Long {
        val handle = primary ?: preferred ?: enumerated.minOrNull()
            ?: return active.keys.minOrNull() ?: if (confirmedLoss) 0L else UNKNOWN
        preferred = handle
        available(handle, active[handle])
        return handle
    }
    fun lost(handle: Long) {
        if (!active.containsKey(handle)) return
        active.remove(handle)
        if (preferred == handle) preferred = null
        confirmedLoss = active.isEmpty()
    }

    companion object {
        const val UNKNOWN = -1L
    }
}

/**
 * Independent Android Wi-Fi SSID monitor for Wi-Fi scene automation (R5).
 *
 * Lifecycle is decoupled from [BillowVpnService] so leaving a trusted Wi-Fi can
 * still be observed after the scene automatically disconnected the VPN tunnel.
 * Runtime location permission is never requested automatically on app launch;
 * it is requested only when Rust invokes [requestPermission] after user opt-in.
 */
@Keep
object WifiSceneMonitor {
    const val PERMISSION_GRANTED = "granted"
    const val PERMISSION_DENIED = "denied"
    const val PERMISSION_RESTRICTED = "restricted"
    const val PERMISSION_UNKNOWN = "unknown"

    private val lock = Any()
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private var activityRef: WeakReference<MainActivity> = WeakReference(null)

    private var started = false
    private var registeredWithPermission = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var stateReceiver: BroadcastReceiver? = null
    private val networks = WifiNetworkEvents()
    private var generation = 0L

    private data class Sample(val handle: Long, val ssid: String?, val permission: String)
    private var lastReport: Sample? = null

    fun attach(activity: MainActivity) {
        synchronized(lock) {
            activityRef = WeakReference(activity)
        }
    }

    fun detach(activity: MainActivity) {
        synchronized(lock) {
            if (activityRef.get() === activity) {
                activityRef = WeakReference(null)
            }
        }
    }

    /**
     * Called when [MainActivity] resumes (for example after returning from Android
     * App Settings or toggling system Location). Refreshes permission and SSID
     * without prompting for permissions.
     */
    fun onActivityResume(context: Context) {
        val appContext = context.applicationContext
        val permission = permissionState(appContext)
        val report = synchronized(lock) {
            if (!started) return
            val nowGranted = permission == PERMISSION_GRANTED
            var reregistered = false
            if (nowGranted && !registeredWithPermission) {
                reregisterNetworkCallbackLocked(appContext, true)
                reregistered = true
            } else if (!nowGranted) {
                registeredWithPermission = false
            }
            val probe = sampleLocked(appContext, permission)
            if (nowGranted && probe.handle > 0L && probe.ssid == null && !reregistered && Build.VERSION.SDK_INT >= 31) {
                // Joining Wi-Fi while backgrounded caches a redacted null SSID; re-register
                // in foreground so Android replays unredacted WifiInfo via FLAG_INCLUDE_LOCATION_INFO.
                reregisterNetworkCallbackLocked(appContext, true)
                networks.current(probe.handle)
            }
            prepareReportLocked("resume", probe, force = false)
        }
        report?.let(::dispatchNative)
    }

    /**
     * Receives the runtime location permission dialog outcome from [MainActivity].
     * Re-registers the API 31+ callback when permission transitions to granted so
     * Android replays [NetworkCapabilities.getTransportInfo] without redaction.
     */
    fun onPermissionResult(context: Context, granted: Boolean) {
        val appContext = context.applicationContext
        val permission = permissionState(appContext)
        val report = synchronized(lock) {
            val nowGranted = granted && permission == PERMISSION_GRANTED
            if (started && nowGranted) {
                reregisterNetworkCallbackLocked(appContext, true)
            }
            prepareReportLocked("permission", sampleLocked(appContext, permission), force = true)
        }
        report?.let(::dispatchNative)
    }

    /** Starts independent Wi-Fi monitoring. Idempotent; never prompts for permission. */
    @Keep
    @JvmStatic
    fun start(context: Context): Boolean {
        val appContext = context.applicationContext
        val permission = permissionState(appContext)
        val (active, report) = synchronized(lock) {
            if (started) {
                val nowGranted = permission == PERMISSION_GRANTED
                if (nowGranted && !registeredWithPermission) {
                    reregisterNetworkCallbackLocked(appContext, true)
                } else if (!nowGranted) {
                    registeredWithPermission = false
                }
            } else {
                started = registerMonitorsLocked(appContext, permission == PERMISSION_GRANTED)
            }
            started to prepareReportLocked("start", sampleLocked(appContext, permission), force = true)
        }
        report?.let(::dispatchNative)
        return active
    }

    /** Stops independent Wi-Fi monitoring and releases all OS registrations. */
    @Keep
    @JvmStatic
    fun stop(context: Context) {
        val appContext = context.applicationContext
        synchronized(lock) {
            unregisterMonitorsLocked(appContext)
            started = false
            registeredWithPermission = false
            networks.clear()
            lastReport = null
        }
    }

    /**
     * Reads the current physical Wi-Fi SSID synchronously (normalized, quotes stripped,
     * `<unknown ssid>` mapped to `null`), or `null` if not on Wi-Fi or unauthorized.
     */
    @Keep
    @JvmStatic
    fun currentSsid(context: Context): String? {
        val appContext = context.applicationContext
        val permission = permissionState(appContext)
        if (permission != PERMISSION_GRANTED) return null
        return synchronized(lock) {
            sampleLocked(appContext, permission).ssid
        }
    }

    /**
     * Returns one of `granted`, `denied`, `restricted`, or `unknown` matching
     * Rust's cross-platform `PermissionState`.
     */
    @Keep
    @JvmStatic
    fun permissionState(context: Context): String {
        val appContext = context.applicationContext
        return try {
            val pm = appContext.packageManager
            if (!pm.hasSystemFeature(PackageManager.FEATURE_WIFI)) {
                return PERMISSION_RESTRICTED
            }
            if (appContext.checkSelfPermission(Manifest.permission.ACCESS_WIFI_STATE) != PackageManager.PERMISSION_GRANTED) {
                return PERMISSION_RESTRICTED
            }
            if (appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                return PERMISSION_DENIED
            }
            if (!isLocationEnabled(appContext)) {
                return PERMISSION_RESTRICTED
            }
            PERMISSION_GRANTED
        } catch (_: Throwable) {
            PERMISSION_UNKNOWN
        }
    }

    /**
     * Requests `ACCESS_FINE_LOCATION` on demand when the user enables Wi-Fi scene
     * automation. Returns `true` immediately if permission and location are already
     * ready; otherwise triggers the runtime dialog on [MainActivity] and returns
     * `false` (the async result arrives via [nativeWifiSsidChanged]).
     */
    @Keep
    @JvmStatic
    fun requestPermission(context: Context): Boolean {
        val appContext = context.applicationContext
        val fineGranted = try {
            appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
        if (fineGranted) {
            val permission = permissionState(appContext)
            val report = synchronized(lock) {
                if (started && permission == PERMISSION_GRANTED && !registeredWithPermission) {
                    reregisterNetworkCallbackLocked(appContext, true)
                }
                prepareReportLocked("request", sampleLocked(appContext, permission), force = true)
            }
            report?.let(::dispatchNative)
            return permission == PERMISSION_GRANTED
        }

        val activity = synchronized(lock) {
            activityRef.get()?.takeIf { !it.isFinishing && !it.isDestroyed }
        }
        if (activity == null) {
            onPermissionResult(appContext, false)
            return false
        }
        activity.requestWifiSceneLocationPermission()
        return false
    }

    /** Opens App Settings (if location permission is denied) or Location Settings. */
    @Keep
    @JvmStatic
    fun openSettings(context: Context): Boolean {
        val appContext = context.applicationContext
        val fineGranted = try {
            appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
        val intent = if (!fineGranted) {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", appContext.packageName, null),
            )
        } else {
            Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
        }
        val activity = synchronized(lock) {
            activityRef.get()?.takeIf { !it.isFinishing && !it.isDestroyed }
        }
        return try {
            if (activity != null) {
                activity.runOnUiThread {
                    runCatching { activity.startActivity(intent) }
                }
            } else {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                appContext.startActivity(intent)
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun registerMonitorsLocked(appContext: Context, withPermission: Boolean): Boolean {
        unregisterMonitorsLocked(appContext)
        val callbackRegistered = registerNetworkCallbackLocked(appContext, withPermission)
        if (!callbackRegistered) return false
        registerStateReceiverLocked(appContext)
        return true
    }

    private fun reregisterNetworkCallbackLocked(appContext: Context, withPermission: Boolean) {
        unregisterNetworkCallbackLocked(appContext)
        networks.clear()
        registerNetworkCallbackLocked(appContext, withPermission)
    }

    private fun registerNetworkCallbackLocked(appContext: Context, withPermission: Boolean): Boolean {
        val cm = appContext.getSystemService(ConnectivityManager::class.java) ?: return false
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback: ConnectivityManager.NetworkCallback = if (Build.VERSION.SDK_INT >= 31) {
            Api31WifiNetworkCallback(appContext)
        } else {
            LegacyWifiNetworkCallback(appContext)
        }
        return try {
            if (Build.VERSION.SDK_INT >= 26) {
                cm.registerNetworkCallback(request, callback, mainHandler)
            } else {
                cm.registerNetworkCallback(request, callback)
            }
            networkCallback = callback
            generation++
            registeredWithPermission = withPermission
            true
        } catch (_: Throwable) {
            networkCallback = null
            registeredWithPermission = false
            false
        }
    }

    private fun unregisterNetworkCallbackLocked(appContext: Context) {
        val callback = networkCallback ?: return
        networkCallback = null
        try {
            appContext.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
        } catch (_: Throwable) {
        }
    }

    private fun registerStateReceiverLocked(appContext: Context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                handleStateBroadcast(appContext)
            }
        }
        val filter = IntentFilter().apply {
            addAction(LocationManager.PROVIDERS_CHANGED_ACTION)
            if (Build.VERSION.SDK_INT >= 28) {
                addAction(LocationManager.MODE_CHANGED_ACTION)
            }
            if (Build.VERSION.SDK_INT < 31) {
                @Suppress("DEPRECATION")
                addAction(WifiManager.NETWORK_STATE_CHANGED_ACTION)
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                appContext.registerReceiver(receiver, filter)
            }
            stateReceiver = receiver
        } catch (_: Throwable) {
            stateReceiver = null
        }
    }

    private fun unregisterMonitorsLocked(appContext: Context) {
        unregisterNetworkCallbackLocked(appContext)
        val receiver = stateReceiver
        stateReceiver = null
        if (receiver != null) {
            try {
                appContext.unregisterReceiver(receiver)
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleStateBroadcast(appContext: Context) {
        val permission = permissionState(appContext)
        val report = synchronized(lock) {
            if (!started) return
            val nowGranted = permission == PERMISSION_GRANTED
            if (nowGranted && !registeredWithPermission) {
                reregisterNetworkCallbackLocked(appContext, true)
            } else if (!nowGranted) {
                registeredWithPermission = false
            }
            prepareReportLocked("broadcast", sampleLocked(appContext, permission), force = false)
        }
        report?.let(::dispatchNative)
    }

    private fun handleNetworkUpdate(
        appContext: Context,
        callback: ConnectivityManager.NetworkCallback,
        networkHandle: Long,
        ssid: String?,
        present: Boolean,
        preserveExistingOnNull: Boolean = false,
    ) {
        val permission = permissionState(appContext)
        val report = synchronized(lock) {
            if (!started || networkCallback !== callback) return
            if (present) {
                val nextSsid = when {
                    permission != PERMISSION_GRANTED -> null
                    ssid != null -> ssid
                    preserveExistingOnNull -> networks.ssid(networkHandle)
                    else -> null
                }
                networks.available(networkHandle, nextSsid)
            } else {
                networks.lost(networkHandle)
            }
            val sample = sampleLocked(appContext, permission, lost = if (present) null else networkHandle)
            val source = when {
                !present -> "lost"
                preserveExistingOnNull -> "available"
                else -> "capabilities"
            }
            prepareReportLocked(source, sample, force = false, callbackHandle = networkHandle)
        }
        report?.let(::dispatchNative)
    }

    /** Assign the tap and callbacks a single order before either can wait on Rust. */
    @Keep
    @JvmStatic
    fun tileWifiEvent(context: Context): LongArray = synchronized(lock) {
        val handle = sampleLocked(context, PERMISSION_UNKNOWN).handle
        // An already queued report can now be obsolete, even for the same handle.
        lastReport = null
        val order = networks.nextOrder()
        if (Log.isLoggable("BillowWifi", Log.DEBUG)) {
            Log.d("BillowWifi", "tile generation=$generation order=$order handle=$handle identityOnly=true")
        }
        longArrayOf(order, handle)
    }

    private fun sampleLocked(appContext: Context, permission: String, lost: Long? = null): Sample {
        val cm = appContext.getSystemService(ConnectivityManager::class.java)
        val physicalWifi = mutableMapOf<Long, NetworkCapabilities>()
        val primary = cm?.let { findPhysicalWifiNetworks(it, physicalWifi) }
        if (lost != null) physicalWifi.remove(lost)
        // A cold tile without a registered callback cannot observe future losses.
        val events = if (started) networks else WifiNetworkEvents()
        val handle = events.current(primary?.takeUnless { it == lost }, physicalWifi.keys)
        if (permission != PERMISSION_GRANTED) return Sample(handle, null, permission)
        // Never borrow a secondary network's SSID for the primary handle.
        val ssid = events.ssid(handle) ?: extractSsidFromCapabilities(physicalWifi[handle])
            ?: if (physicalWifi.size == 1 && handle in physicalWifi) queryLegacyWifiManagerSsid(appContext) else null
        return Sample(handle, ssid, permission)
    }

    private fun findPhysicalWifiNetworks(cm: ConnectivityManager, result: MutableMap<Long, NetworkCapabilities>): Long? {
        val active = try {
            cm.activeNetwork
        } catch (_: Throwable) {
            null
        }
        if (active != null) {
            val caps = try {
                cm.getNetworkCapabilities(active)
            } catch (_: Throwable) {
                null
            }
            if (caps != null && isPhysicalWifi(caps)) {
                result[active.networkHandle] = caps
            }
        }
        @Suppress("DEPRECATION")
        val all = try {
            cm.allNetworks
        } catch (_: Throwable) {
            emptyArray()
        }
        for (network in all) {
            if (network == active) continue
            val caps = try {
                cm.getNetworkCapabilities(network)
            } catch (_: Throwable) {
                null
            } ?: continue
            if (isPhysicalWifi(caps)) {
                result[network.networkHandle] = caps
            }
        }
        return active?.networkHandle?.takeIf { it in result }
    }

    private fun isPhysicalWifi(caps: NetworkCapabilities): Boolean =
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

    private fun extractSsidFromCapabilities(caps: NetworkCapabilities?): String? {
        if (caps == null || !isPhysicalWifi(caps)) return null
        if (Build.VERSION.SDK_INT < 29) return null
        val info = caps.transportInfo as? WifiInfo ?: return null
        return sanitizeSsid(info.ssid)
    }

    @Suppress("DEPRECATION")
    private fun queryLegacyWifiManagerSsid(appContext: Context): String? {
        if (permissionState(appContext) != PERMISSION_GRANTED) return null
        return try {
            val wm = appContext.getSystemService(WifiManager::class.java) ?: return null
            sanitizeSsid(wm.connectionInfo?.ssid)
        } catch (_: Throwable) {
            null
        }
    }

    private fun isLocationEnabled(appContext: Context): Boolean {
        val lm = appContext.getSystemService(LocationManager::class.java) ?: return false
        return if (Build.VERSION.SDK_INT >= 28) {
            lm.isLocationEnabled
        } else {
            @Suppress("DEPRECATION")
            val mode = try {
                Settings.Secure.getInt(
                    appContext.contentResolver,
                    Settings.Secure.LOCATION_MODE,
                    Settings.Secure.LOCATION_MODE_OFF,
                )
            } catch (_: Throwable) {
                Settings.Secure.LOCATION_MODE_OFF
            }
            mode != Settings.Secure.LOCATION_MODE_OFF
        }
    }

    internal fun sanitizeSsid(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        val unquoted = if (trimmed.length >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        if (unquoted.isBlank()) return null
        if (unquoted.equals("<unknown ssid>", ignoreCase = true)) return null
        if (unquoted.equals("0x", ignoreCase = true)) return null
        return unquoted
    }

    private fun prepareReportLocked(
        source: String, sample: Sample, force: Boolean, callbackHandle: Long? = null,
    ): Pair<Long, Sample>? {
        val order = if (force || sample != lastReport) networks.nextOrder() else null
        if (Log.isLoggable("BillowWifi", Log.DEBUG)) {
            Log.d("BillowWifi", "$source generation=$generation order=${order ?: "duplicate"} callback=$callbackHandle " +
                "handle=${sample.handle} resolved=${sample.ssid != null} permission=${sample.permission}")
        }
        if (order == null) return null
        lastReport = sample
        return order to sample
    }

    private fun dispatchNative(report: Pair<Long, Sample>) {
        val (order, sample) = report
        nativeWifiSsidChanged(order, sample.handle, sample.ssid, sample.permission)
    }

    @RequiresApi(31)
    private class Api31WifiNetworkCallback(
        private val appContext: Context,
    ) : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onAvailable(network: Network) {
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                null,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val ssid = extractSsidFromCapabilities(networkCapabilities)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
            )
        }

        override fun onLost(network: Network) {
            handleNetworkUpdate(appContext, this, network.networkHandle, null, present = false)
        }
    }

    private class LegacyWifiNetworkCallback(
        private val appContext: Context,
    ) : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                null,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val ssid = extractSsidFromCapabilities(networkCapabilities)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
            )
        }

        override fun onLost(network: Network) {
            handleNetworkUpdate(appContext, this, network.networkHandle, null, present = false)
        }
    }

    @JvmStatic
    private external fun nativeWifiSsidChanged(order: Long, handle: Long, ssid: String?, permission: String)
}
