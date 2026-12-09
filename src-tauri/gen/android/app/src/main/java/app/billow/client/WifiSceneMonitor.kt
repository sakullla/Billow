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
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import java.lang.ref.WeakReference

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
    private val activeWifiNetworks = LinkedHashMap<Long, String?>()

    private var lastKnownSsid: String? = null
    private var lastReportedSsid: String? = null
    private var lastReportedPermission: String? = null
    private var hasReported = false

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
        val shouldEmit: Pair<String?, String>? = synchronized(lock) {
            if (!started) return
            val nowGranted = permission == PERMISSION_GRANTED
            var reregistered = false
            if (nowGranted && !registeredWithPermission) {
                reregisterNetworkCallbackLocked(appContext, true)
                reregistered = true
            } else if (!nowGranted) {
                registeredWithPermission = false
            }
            val probe = probeCurrentSsidWithPresenceLocked(appContext, permission, backfillCache = true)
            if (nowGranted && probe.hasPhysicalWifi && probe.ssid == null && !reregistered && Build.VERSION.SDK_INT >= 31) {
                // Joining Wi-Fi while backgrounded caches a redacted null SSID; re-register
                // in foreground so Android replays unredacted WifiInfo via FLAG_INCLUDE_LOCATION_INFO.
                reregisterNetworkCallbackLocked(appContext, true)
            }
            val ssid = probe.ssid
            lastKnownSsid = ssid
            prepareReportLocked(ssid, permission, force = false)
        }
        if (shouldEmit != null) {
            dispatchNative(shouldEmit.first, shouldEmit.second)
        }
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
            val ssid = probeCurrentSsidLocked(appContext, permission)
            lastKnownSsid = ssid
            prepareReportLocked(ssid, permission, force = true)
        }
        if (report != null) {
            dispatchNative(report.first, report.second)
        }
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
                val ssid = probeCurrentSsidLocked(appContext, permission)
                lastKnownSsid = ssid
                true to prepareReportLocked(ssid, permission, force = true)
            } else {
                val nowGranted = permission == PERMISSION_GRANTED
                val registered = registerMonitorsLocked(appContext, nowGranted)
                started = registered
                hasReported = false
                if (registered) {
                    val ssid = probeCurrentSsidLocked(appContext, permission)
                    lastKnownSsid = ssid
                    true to prepareReportLocked(ssid, permission, force = true)
                } else {
                    false to prepareReportLocked(null, permission, force = true)
                }
            }
        }
        if (report != null) {
            dispatchNative(report.first, report.second)
        }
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
            activeWifiNetworks.clear()
            lastKnownSsid = null
            lastReportedSsid = null
            lastReportedPermission = null
            hasReported = false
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
            probeCurrentSsidLocked(appContext, permission)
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
                val ssid = probeCurrentSsidLocked(appContext, permission)
                lastKnownSsid = ssid
                prepareReportLocked(ssid, permission, force = true)
            }
            if (report != null) {
                dispatchNative(report.first, report.second)
            }
            return permission == PERMISSION_GRANTED
        }

        val activity = synchronized(lock) {
            activityRef.get()?.takeIf { !it.isFinishing && !it.isDestroyed }
        }
        if (activity == null) {
            dispatchNative(null, permissionState(appContext))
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
        activeWifiNetworks.clear()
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
            val ssid = probeCurrentSsidLocked(appContext, permission)
            lastKnownSsid = ssid
            prepareReportLocked(ssid, permission, force = false)
        }
        if (report != null) {
            dispatchNative(report.first, report.second)
        }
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
                val previous = activeWifiNetworks.remove(networkHandle)
                val nextSsid = when {
                    permission != PERMISSION_GRANTED -> null
                    ssid != null -> ssid
                    preserveExistingOnNull -> previous
                    else -> null
                }
                activeWifiNetworks[networkHandle] = nextSsid
            } else {
                activeWifiNetworks.remove(networkHandle)
            }
            val resolved = if (permission != PERMISSION_GRANTED) {
                null
            } else if (activeWifiNetworks.isEmpty()) {
                null
            } else {
                resolveEffectiveSsidLocked(appContext) ?: queryLegacyWifiManagerSsid(appContext)
            }
            lastKnownSsid = resolved
            prepareReportLocked(resolved, permission, force = false)
        }
        if (report != null) {
            dispatchNative(report.first, report.second)
        }
    }

    private fun handleNetworksCleared(
        appContext: Context,
        callback: ConnectivityManager.NetworkCallback,
    ) {
        val permission = permissionState(appContext)
        val report = synchronized(lock) {
            if (!started || networkCallback !== callback) return
            activeWifiNetworks.clear()
            lastKnownSsid = null
            prepareReportLocked(null, permission, force = false)
        }
        if (report != null) {
            dispatchNative(report.first, report.second)
        }
    }

    private fun resolveEffectiveSsidLocked(appContext: Context): String? {
        val cm = appContext.getSystemService(ConnectivityManager::class.java)
        val activeHandle = cm?.activeNetwork?.networkHandle
        if (activeHandle != null) {
            val activeSsid = activeWifiNetworks[activeHandle]
            if (activeSsid != null) return activeSsid
        }
        return activeWifiNetworks.values.lastOrNull { it != null }
    }

    private data class WifiProbeResult(val hasPhysicalWifi: Boolean, val ssid: String?)

    private fun probeCurrentSsidLocked(appContext: Context, permission: String): String? =
        probeCurrentSsidWithPresenceLocked(appContext, permission, backfillCache = started).ssid

    private fun probeCurrentSsidWithPresenceLocked(
        appContext: Context,
        permission: String,
        backfillCache: Boolean,
    ): WifiProbeResult {
        val cm = appContext.getSystemService(ConnectivityManager::class.java)
            ?: return WifiProbeResult(hasPhysicalWifi = false, ssid = null)
        val physicalWifi = findPhysicalWifiNetworks(cm)
        if (physicalWifi.isEmpty()) {
            if (backfillCache) activeWifiNetworks.clear()
            return WifiProbeResult(hasPhysicalWifi = false, ssid = null)
        }
        if (permission != PERMISSION_GRANTED) {
            return WifiProbeResult(hasPhysicalWifi = true, ssid = null)
        }

        // Prefer SSID already delivered by the active API 31+ FLAG_INCLUDE_LOCATION_INFO callback.
        if (started && activeWifiNetworks.isNotEmpty()) {
            for ((network, _) in physicalWifi) {
                val cached = activeWifiNetworks[network.networkHandle]
                if (cached != null) {
                    return WifiProbeResult(hasPhysicalWifi = true, ssid = cached)
                }
            }
        }
        for ((network, caps) in physicalWifi) {
            val fromCaps = extractSsidFromCapabilities(caps)
            if (fromCaps != null) {
                if (backfillCache) {
                    activeWifiNetworks.remove(network.networkHandle)
                    activeWifiNetworks[network.networkHandle] = fromCaps
                }
                return WifiProbeResult(hasPhysicalWifi = true, ssid = fromCaps)
            }
        }
        val legacy = queryLegacyWifiManagerSsid(appContext)
        if (legacy != null && backfillCache) {
            val primaryHandle = physicalWifi.first().first.networkHandle
            activeWifiNetworks.remove(primaryHandle)
            activeWifiNetworks[primaryHandle] = legacy
        }
        return WifiProbeResult(hasPhysicalWifi = true, ssid = legacy)
    }

    private fun findPhysicalWifiNetworks(cm: ConnectivityManager): List<Pair<Network, NetworkCapabilities>> {
        val result = mutableListOf<Pair<Network, NetworkCapabilities>>()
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
                result.add(active to caps)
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
                result.add(network to caps)
            }
        }
        return result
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

    private fun prepareReportLocked(ssid: String?, permission: String, force: Boolean): Pair<String?, String>? {
        if (!force && hasReported && ssid == lastReportedSsid && permission == lastReportedPermission) {
            return null
        }
        hasReported = true
        lastReportedSsid = ssid
        lastReportedPermission = permission
        return ssid to permission
    }

    private fun dispatchNative(ssid: String?, permission: String) {
        try {
            nativeWifiSsidChanged(ssid, permission)
        } catch (_: Throwable) {
            // Native library may not be loaded yet during early process startup.
        }
    }

    @RequiresApi(31)
    private class Api31WifiNetworkCallback(
        private val appContext: Context,
    ) : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onAvailable(network: Network) {
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            val caps = try {
                cm?.getNetworkCapabilities(network)
            } catch (_: Throwable) {
                null
            }
            val ssid = extractSsidFromCapabilities(caps)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val ssid = extractSsidFromCapabilities(networkCapabilities)
                ?: queryLegacyWifiManagerSsid(appContext)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onLost(network: Network) {
            handleNetworkUpdate(appContext, this, network.networkHandle, null, present = false)
        }

        override fun onUnavailable() {
            handleNetworksCleared(appContext, this)
        }
    }

    private class LegacyWifiNetworkCallback(
        private val appContext: Context,
    ) : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val ssid = queryLegacyWifiManagerSsid(appContext)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val ssid = extractSsidFromCapabilities(networkCapabilities)
                ?: queryLegacyWifiManagerSsid(appContext)
            handleNetworkUpdate(
                appContext,
                this,
                network.networkHandle,
                ssid,
                present = true,
                preserveExistingOnNull = true,
            )
        }

        override fun onLost(network: Network) {
            handleNetworkUpdate(appContext, this, network.networkHandle, null, present = false)
        }

        override fun onUnavailable() {
            handleNetworksCleared(appContext, this)
        }
    }

    @JvmStatic
    private external fun nativeWifiSsidChanged(ssid: String?, permission: String)
}
