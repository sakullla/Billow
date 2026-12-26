package app.billow.client

import org.junit.Assert.*
import org.junit.Test

class TileTapLifecycleTest {
    private val cycle = TileTapLifecycle<Any>(300)
    private val service = Any()
    private val request = cycle.begin(0)!!

    @Test fun coldTapWinsEvenWhenUiChecksAutoConnectBeforeWorkerStarts() {
        val cold = TileTapLifecycle<Any>(300)
        val accepted = cold.begin(0)!!
        val guardian = java.util.concurrent.FutureTask { cold.allowStartupConnect }
        Thread(guardian).start()
        assertFalse(guardian.get())
        assertTrue(cold.finish(accepted))
        assertFalse(cold.allowStartupConnect)
    }

    @Test fun listeningAloneDoesNotSuppressUiStartupInANewProcess() {
        val recreated = TileTapLifecycle<Any>(300)
        recreated.listen(service)
        assertTrue(recreated.allowStartupConnect)
    }

    @Test fun coldTapDispatchesWithoutWaitingForListening() {
        assertNull(cycle.listening)
        assertTrue(cycle.finish(request))
    }

    @Test fun staleCompletionCannotCancelANewerRequest() {
        assertTrue(cycle.finish(request))
        val next = cycle.begin(300)!!
        assertFalse(cycle.finish(request))
        assertNull(cycle.begin(700))
        assertTrue(cycle.finish(next))
    }

    @Test fun failedDispatchIsTerminalAndDoesNotNeedAPanelCallback() {
        cycle.listen(service)
        assertTrue(cycle.finish(request))
        assertFalse(cycle.finish(request))
        assertSame(service, cycle.listening)
        assertNotNull(cycle.begin(300))
    }

    @Test fun transientListeningDoesNotEndDelivery() {
        cycle.listen(service)
        cycle.stop(service)
        cycle.listen(service)
        assertNull(cycle.begin(400))
        assertTrue(cycle.finish(request))
    }

    @Test fun duplicateStopsCannotDetachNewListener() {
        val replacement = Any()
        cycle.listen(service)
        cycle.stop(service)
        cycle.listen(replacement)
        cycle.stop(service)
        assertSame(replacement, cycle.listening)
        assertTrue(cycle.finish(request))
    }

    @Test fun manualCollapseDoesNotCancelOrRestoreThePanel() {
        cycle.listen(service)
        cycle.stop(service)
        cycle.stop(service)
        assertTrue(cycle.finish(request))
        assertNull(cycle.listening)
    }

    @Test fun coldDoubleClickHasOneDispatchEvenWithoutStop() {
        cycle.listen(service)
        assertNull(cycle.begin(100))
        assertTrue(cycle.finish(request))
        assertNotNull(cycle.begin(300))
    }

    @Test fun fastFailureStillDebouncesTheSecondClickAfterRebind() {
        cycle.listen(service)
        assertTrue(cycle.finish(request))
        cycle.stop(service)
        cycle.listen(Any())
        assertNull(cycle.begin(299))
        assertNotNull(cycle.begin(300))
    }

    @Test fun recreatedProcessCannotReplayATapFromRecents() {
        val recreated = TileTapLifecycle<Any>(300)
        recreated.listen(Any())
        assertFalse(recreated.finish(request))
        assertNotNull(recreated.begin(0))
    }
}

class TileRefreshTest {
    private val cycle = TileTapLifecycle<Any>(300)
    private var scheduled: Runnable? = null
    private var requests = 0
    private var available = true
    private var connected = false
    private val renders = mutableListOf<Pair<Any, Boolean>>()
    private val delivery = TileRefresh(
        render = {
            val listener = cycle.listening
            if (listener != null && available) renders.add(listener to connected) else false
        },
        requestListening = { requests++ },
        schedule = { task, _ -> assertNull(scheduled); scheduled = task },
        cancel = { if (scheduled === it) scheduled = null },
    )

    @Test fun coldClickStopsListeningBeforeTunnelAndFinalPublication() {
        val old = Any()
        cycle.listen(old)
        delivery.run()
        val tap = cycle.begin(0)!!
        cycle.stop(old)
        connected = true
        delivery.changed()
        assertTrue(cycle.finish(tap))
        delivery.changed()
        assertNotNull(scheduled)
        val replacement = Any()
        cycle.listen(replacement)
        cycle.stop(old)
        delivery.run()
        assertEquals(listOf(old to false, replacement to true), renders)
        assertNull(scheduled)
        assertFalse(cycle.allowStartupConnect)
    }

    @Test fun delayedRetryReadsLatestStateAfterFailureOrDisconnect() {
        val service = Any()
        cycle.listen(service)
        available = false
        connected = true
        delivery.changed()
        connected = false
        delivery.changed()
        available = true
        scheduled!!.run()
        assertEquals(listOf(service to false), renders)
        assertNull(scheduled)
    }

    @Test fun missedRequestsAreBoundedAndALateBindStillRenders() {
        delivery.changed()
        repeat(10) { scheduled?.run() }
        assertNull(scheduled)
        assertEquals(6, requests)
        val service = Any()
        cycle.listen(service)
        connected = true
        delivery.run()
        assertEquals(listOf(service to true), renders)
    }
}
