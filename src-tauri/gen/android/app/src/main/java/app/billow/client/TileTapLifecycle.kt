package app.billow.client

/**
 * Separates the quick-settings refresh cycle from delivery of a tile tap.
 *
 * Closing the panel stops [polling], but a cold tap that has not answered yet
 * must still reach [BillowShortcuts.backgroundTapIntent]; otherwise swiping the
 * panel away during the native probe silently drops the connect request. A new
 * tap or service destruction supersedes pending callbacks instead.
 */
internal class TileTapLifecycle {
    class Request internal constructor(internal val token: Int) {
        internal var coldStartDelivered = false
    }

    private var tapToken = 0
    private var pollToken = 0
    var polling = false
        private set

    /** Starts a new tap and its UI polling cycle; older callbacks become stale. */
    fun startTap(): Request {
        tapToken += 1
        pollToken += 1
        polling = true
        return Request(tapToken)
    }

    fun isCurrent(request: Request): Boolean = request.token == tapToken

    /** Stops only UI polling; a pending tap remains valid and can still cold-start. */
    fun stopListening() {
        pollToken += 1
        polling = false
    }

    /** The service is going away: stop polling and invalidate pending callbacks. */
    fun destroy() {
        pollToken += 1
        polling = false
        tapToken += 1
    }

    fun finishPolling() {
        polling = false
    }

    /**
     * Returns false for a superseded request. A current NOT_READY request runs
     * [onColdStart] once, even if listening already stopped and polling is gone.
     */
    fun dispatch(request: Request, notReady: Boolean, onColdStart: () -> Unit): Boolean {
        if (!isCurrent(request)) return false
        if (notReady) {
            if (request.coldStartDelivered) return false
            request.coldStartDelivered = true
            onColdStart()
        }
        return true
    }

    internal val currentPollToken: Int
        get() = pollToken
}