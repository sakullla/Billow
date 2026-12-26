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
