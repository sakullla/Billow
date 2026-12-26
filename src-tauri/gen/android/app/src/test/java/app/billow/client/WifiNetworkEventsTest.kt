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
        assertEquals(0L, networks.lost(7))
        assertEquals(0L, networks.current(null))
        networks.clear()
        assertEquals(WifiNetworkEvents.UNKNOWN, networks.current(null))
    }

    @Test fun lossOfPreviousNetworkDoesNotClearNewHandle() {
        val networks = WifiNetworkEvents()
        networks.available(6, "Old")
        networks.available(7, null)
        networks.available(6, "Old")
        assertEquals(7L, networks.current())
        assertEquals(7L, networks.lost(6))
        assertEquals(7L, networks.lost(6))
    }
}
