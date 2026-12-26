package app.billow.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TileTapLifecycleTest {
    @Test fun coldTapSurvivesStopListeningAndIsDeliveredExactlyOnce() {
        val lifecycle = TileTapLifecycle()
        val request = lifecycle.startTap()
        assertTrue(lifecycle.polling)
        val pollToken = lifecycle.currentPollToken

        // Panel collapses before the async native probe returns NOT_READY.
        lifecycle.stopListening()

        assertFalse(lifecycle.polling)
        assertNotEquals(pollToken, lifecycle.currentPollToken)
        assertTrue(lifecycle.isCurrent(request))
        var coldStarts = 0
        assertTrue(lifecycle.dispatch(request, notReady = true) { coldStarts += 1 })
        assertEquals(1, coldStarts)
        // A duplicate callback for the same request must not start a second toggle.
        assertFalse(lifecycle.dispatch(request, notReady = true) { coldStarts += 1 })
        assertEquals(1, coldStarts)
    }

    @Test fun staleCallbackCannotCancelNewPollingOrColdStart() {
        val lifecycle = TileTapLifecycle()
        val first = lifecycle.startTap()
        lifecycle.stopListening()
        val second = lifecycle.startTap()

        assertTrue(lifecycle.polling)
        assertFalse(lifecycle.isCurrent(first))
        var firstStarts = 0
        assertFalse(lifecycle.dispatch(first, notReady = true) { firstStarts += 1 })
        assertEquals(0, firstStarts)
        assertTrue(lifecycle.polling)
        assertTrue(lifecycle.isCurrent(second))

        lifecycle.stopListening()
        var secondStarts = 0
        assertTrue(lifecycle.dispatch(second, notReady = true) { secondStarts += 1 })
        assertEquals(1, secondStarts)
    }

    @Test fun destroyInvalidatesPendingTapAndStopsPolling() {
        val lifecycle = TileTapLifecycle()
        val request = lifecycle.startTap()

        lifecycle.destroy()

        assertFalse(lifecycle.polling)
        assertFalse(lifecycle.isCurrent(request))
        var coldStarts = 0
        assertFalse(lifecycle.dispatch(request, notReady = true) { coldStarts += 1 })
        assertEquals(0, coldStarts)
    }

    @Test fun firstColdStartIsDeliveredOnceThenSecondClickStartsFreshRequest() {
        val lifecycle = TileTapLifecycle()
        val first = lifecycle.startTap()
        var coldStarts = 0
        assertTrue(lifecycle.dispatch(first, notReady = true) { coldStarts += 1 })
        assertFalse(lifecycle.dispatch(first, notReady = true) { coldStarts += 1 })
        assertEquals(1, coldStarts)

        val second = lifecycle.startTap()
        assertFalse(lifecycle.isCurrent(first))
        assertTrue(lifecycle.isCurrent(second))
        assertTrue(lifecycle.dispatch(second, notReady = true) { coldStarts += 1 })
        assertEquals(2, coldStarts)
    }
}