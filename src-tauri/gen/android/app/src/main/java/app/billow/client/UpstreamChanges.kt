package app.billow.client

internal enum class UpstreamChange(val code: Int) { DNS(0), ROUTE(1), OFFLINE(2), RESUME(3), INITIAL_ONLINE(4), SLEEP(5) }

internal data class UpstreamDefaultRoute(
    val destination: String,
    val gateway: String?,
    val interfaceName: String?,
    val type: Int?,
)

/** Tracks the selected non-VPN uplink. Each VPN registration starts with a fresh baseline. */
internal class UpstreamChanges(private var network: Long?) {
    private data class Link(
        val addresses: Set<String>,
        val dns: List<String>,
        val privateDnsActive: Boolean,
        val privateDnsName: String?,
        val interfaceName: String?,
        val defaultRoutes: Set<UpstreamDefaultRoute>,
    ) {
        fun changeFrom(before: Link): UpstreamChange? = when {
            addresses != before.addresses || interfaceName != before.interfaceName ||
                defaultRoutes != before.defaultRoutes -> UpstreamChange.ROUTE
            this != before -> UpstreamChange.DNS
            else -> null
        }
    }

    private var announced: Link? = null
    private var observed: Link? = null
    private var unvalidatedSince: Long? = null
    private var networkChange: UpstreamChange? = null

    val pending: UpstreamChange?
        get() = networkChange ?: announced?.let { observed?.changeFrom(it) }

    fun available(handle: Long): Boolean {
        if (network == handle) return false
        network = handle
        announced = null
        observed = null
        unvalidatedSince = null
        networkChange = UpstreamChange.ROUTE
        return true
    }

    fun lost(handle: Long): Boolean {
        if (network != handle) return false
        network = null
        announced = null
        observed = null
        networkChange = UpstreamChange.OFFLINE
        return true
    }

    fun validationChanged(handle: Long, validated: Boolean, now: Long): Boolean {
        if (network != handle) return false
        if (!validated) {
            if (unvalidatedSince == null) unvalidatedSince = now
            return false
        }
        val since = unvalidatedSince ?: return false
        unvalidatedSince = null
        if (now - since < LONG_OUTAGE_MS) return false
        networkChange = UpstreamChange.ROUTE
        return true
    }

    fun linkChanged(
        handle: Long,
        nextAddresses: Set<String>,
        nextDns: List<String>,
        privateActive: Boolean = false,
        privateName: String? = null,
        interfaceName: String? = null,
        defaultRoutes: Set<UpstreamDefaultRoute> = emptySet(),
    ): Boolean {
        if (network != handle) return false
        val before = pending
        val previous = observed
        val next = Link(nextAddresses, nextDns, privateActive, privateName, interfaceName, defaultRoutes)
        observed = next
        if (announced == null) announced = next
        // Compare with the state the kernel last saw. Reverted link changes
        // cancel their scheduled notification, and lower-priority DNS changes
        // can still survive a transient path change.
        val change = pending
        return change != before || (change == UpstreamChange.DNS && next != previous)
    }

    fun takePending(): UpstreamChange? = pending.also {
        announced = observed
        networkChange = null
    }

    private companion object {
        // Brief validation gaps are common while joining Wi-Fi. Measure on callbacks only.
        const val LONG_OUTAGE_MS = 30_000L
    }
}
