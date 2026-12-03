package app.billow.client

internal enum class UpstreamChange(val code: Int) { DNS(0), ROUTE(1), OFFLINE(2), RESUME(3), INITIAL_ONLINE(4), SLEEP(5) }

/** Tracks the selected non-VPN uplink. Each VPN registration starts with a fresh baseline. */
internal class UpstreamChanges(private var network: Long?) {
    private var addresses: Set<String>? = null
    private var dns: List<String>? = null
    private var privateDnsActive = false
    private var privateDnsName: String? = null
    private var unvalidatedSince: Long? = null
    var pending: UpstreamChange? = null
        private set

    fun available(handle: Long): Boolean {
        if (network == handle) return false
        network = handle
        addresses = null
        dns = null
        unvalidatedSince = null
        pending = UpstreamChange.ROUTE
        return true
    }

    fun lost(handle: Long): Boolean {
        if (network != handle) return false
        network = null
        pending = UpstreamChange.OFFLINE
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
        pending = UpstreamChange.ROUTE
        return true
    }

    fun linkChanged(
        handle: Long,
        nextAddresses: Set<String>,
        nextDns: List<String>,
        privateActive: Boolean = false,
        privateName: String? = null,
    ): Boolean {
        if (network != handle) return false
        val change = when {
            addresses != null && addresses != nextAddresses -> UpstreamChange.ROUTE
            dns != null && (dns != nextDns || privateDnsActive != privateActive || privateDnsName != privateName) -> UpstreamChange.DNS
            else -> null
        }
        addresses = nextAddresses
        dns = nextDns
        privateDnsActive = privateActive
        privateDnsName = privateName
        if (change == null || pending == UpstreamChange.ROUTE) return false
        pending = change
        return true
    }

    fun takePending(): UpstreamChange? = pending.also { pending = null }

    private companion object {
        // Brief validation gaps are common while joining Wi-Fi. Measure on callbacks only.
        const val LONG_OUTAGE_MS = 30_000L
    }
}
