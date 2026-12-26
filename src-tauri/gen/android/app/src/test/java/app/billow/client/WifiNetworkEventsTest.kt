package app.billow.client

import org.junit.Assert.assertEquals
import org.junit.Test

class WifiNetworkEventsTest {
    @Test fun emptyEnumerationDoesNotEraseCallbackIdentity() {
        val networks = WifiNetworkEvents()
        assertEquals(WifiNetworkEvents.UNKNOWN, networks.current())
        networks.available(7, null)
        assertEquals(7L, networks.current(7))
        assertEquals(7L, networks.current(null))
        networks.available(7, "Home")
        assertEquals("Home", networks.ssid(networks.current(7)))
        networks.lost(7)
        assertEquals(0L, networks.current(null))
        networks.clear()
        assertEquals(WifiNetworkEvents.UNKNOWN, networks.current(null))
    }

    @Test fun lossOfPreviousNetworkDoesNotClearNewHandle() {
        val networks = WifiNetworkEvents()
        networks.available(6, "Old")
        networks.available(7, null)
        assertEquals(7L, networks.current(primary = 7))
        networks.available(6, "Old")
        assertEquals(7L, networks.current())
        repeat(2) {
            networks.lost(6)
            assertEquals(7L, networks.current())
        }
    }

    @Test fun queuedRegistrationReplayCannotDisplaceSynchronouslyConfirmedTileNetwork() {
        val networks = WifiNetworkEvents()
        // A's replay has not been delivered when the tile confirms B.
        val b = networks.current(primary = 7)
        val tap = networks.nextOrder()
        networks.available(6, null)
        assertEquals(b, networks.current())
        networks.available(6, "Old")
        assertEquals(tap + 1, networks.nextOrder())
        assertEquals(b, networks.current(enumerated = listOf(6)))
        assertEquals(b, networks.current(enumerated = listOf(6, 7)))
        assertEquals(null, networks.ssid(b))
        networks.lost(6)
        assertEquals(b, networks.current())
        networks.available(7, "Home")
        assertEquals("Home", networks.ssid(networks.current()))
    }

    @Test fun defaultWifiWinsAcrossEnumerationAndCallbackOrders() {
        for (order in listOf(listOf(6L, 7L), listOf(7L, 6L))) {
            val networks = WifiNetworkEvents()
            for (handle in order) networks.available(handle, null)
            assertEquals(6L, networks.current(enumerated = order))
            assertEquals(7L, networks.current(primary = 7, enumerated = order))
            assertEquals(7L, networks.current(enumerated = order.reversed()))
            assertEquals(6L, networks.current(primary = 6))
            networks.lost(6)
            assertEquals(7L, networks.current())
        }
    }
}
