package app.billow.client

/** Main-thread delivery survives service rebinds, but is never saved in a task. */
internal class TileTapLifecycle<T : Any>(private val doubleTapMs: Long) {
    class Request

    private var current: Request? = null
    private var nextTapAt = 0L

    // The guardian makes one startup decision per process. Even a completed
    // tap takes precedence if the guardian thread starts late.
    @Volatile
    var allowStartupConnect = true
        private set

    @Volatile
    var listening: T? = null
        private set

    fun listen(service: T) {
        listening = service
    }

    fun stop(service: T) {
        if (listening === service) listening = null
    }

    fun begin(now: Long): Request? {
        if (current != null || now < nextTapAt) return null
        allowStartupConnect = false
        nextTapAt = now + doubleTapMs
        return Request().also { current = it }
    }

    fun finish(request: Request): Boolean {
        if (current !== request) return false
        current = null
        return true
    }
}

/** A request to listen is not a delivery. Only a live tile can consume the update. */
internal class TileRefresh(
    private val render: () -> Boolean,
    private val requestListening: () -> Unit,
    private val schedule: (Runnable, Long) -> Unit,
    private val cancel: (Runnable) -> Unit,
) : Runnable {
    private var attempts = 0

    fun changed() {
        attempts = 0
        run()
    }

    override fun run() {
        cancel(this)
        if (render()) {
            attempts = 0
            return
        }
        // SystemUI may still be unbinding the old service when the request arrives.
        if (attempts >= 6) return
        attempts++
        requestListening()
        if (attempts < 6) schedule(this, 250L shl (attempts - 1))
    }
}
