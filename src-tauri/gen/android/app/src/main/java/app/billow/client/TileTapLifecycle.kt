package app.billow.client

/** Main-thread delivery survives service rebinds, but is never saved in a task. */
internal class TileTapLifecycle<T : Any>(private val doubleTapMs: Long) {
    class Request

    private var current: Request? = null
    private var nextTapAt = 0L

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
        nextTapAt = now + doubleTapMs
        return Request().also { current = it }
    }

    fun finish(request: Request): Boolean {
        if (current !== request) return false
        current = null
        return true
    }
}
