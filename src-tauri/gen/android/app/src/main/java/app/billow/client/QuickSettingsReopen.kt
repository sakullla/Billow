package app.billow.client

import java.util.concurrent.TimeUnit

/** One cold launch at a time, shared across tile service rebinds. */
internal class QuickSettingsReopen {
    enum class Move { MOVED, CANCELLED, TIMED_OUT }

    private val lock = Object()
    private var generation = 0L
    private var active = false
    private var moved = false
    private var sawStop = false
    private var attemptedAfterStop = false

    fun start(): Long = synchronized(lock) {
        generation++
        active = true
        moved = false
        sawStop = false
        attemptedAfterStop = false
        lock.notifyAll()
        generation
    }

    fun cancel(id: Long? = null) = synchronized(lock) {
        if (id == null || id == generation) {
            active = false
            lock.notifyAll()
        }
    }

    fun moved(id: Long) = synchronized(lock) {
        if (active && id == generation) {
            moved = true
            lock.notifyAll()
        }
    }

    fun awaitMove(id: Long, timeoutMs: Long): Move = synchronized(lock) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (active && id == generation && !moved) {
            val remaining = deadline - System.nanoTime()
            if (remaining <= 0) {
                active = false
                return Move.TIMED_OUT
            }
            TimeUnit.NANOSECONDS.timedWait(lock, remaining)
        }
        if (active && id == generation) Move.MOVED else Move.CANCELLED
    }

    // The commit is the point of no return for this one Binder request.
    // Cancellation can still prevent every subsequent attempt.
    fun commitAttempt(id: Long): Boolean = synchronized(lock) {
        if (!active || id != generation || !moved) return false
        // SystemUI can ignore requests while it is still collapsing the shade.
        attemptedAfterStop = sawStop
        true
    }

    fun stoppedListening() = synchronized(lock) {
        if (active) sawStop = true
    }

    fun listening() = synchronized(lock) {
        // A transient rebind is only a recovery hint after a post-stop attempt.
        if (attemptedAfterStop) active = false
    }
}
