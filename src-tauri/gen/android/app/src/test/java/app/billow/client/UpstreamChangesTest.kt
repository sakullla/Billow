package app.billow.client

import org.junit.Assert.*
import org.junit.Test

class UpstreamChangesTest {
    private val addresses = setOf("192.0.2.1/24")
    private val dns = listOf("192.0.2.53", "192.0.2.54")

    @Test fun initialReplayAndOldNetworkEventsAreSilent() {
        val changes = UpstreamChanges(1)
        assertFalse(changes.available(1))
        assertFalse(changes.linkChanged(1, addresses, dns))
        assertTrue(changes.available(2))
        assertFalse(changes.linkChanged(2, addresses, dns))
        assertFalse(changes.lost(1))
        assertFalse(changes.linkChanged(1, emptySet(), emptyList()))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
        assertNull(changes.takePending())
    }

    @Test fun offlineStartAndReconnectionRecoverWhenAnUpstreamExists() {
        val changes = UpstreamChanges(null)
        assertTrue(changes.available(1))
        assertTrue(changes.lost(1))
        assertEquals(UpstreamChange.OFFLINE, changes.takePending())
        assertFalse(changes.lost(1))
        assertTrue(changes.available(1))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
    }

    @Test fun dnsOrderChangesPreserveSocketsAndAddressChangesTakePriority() {
        val changes = UpstreamChanges(1)
        changes.linkChanged(1, addresses, dns)
        assertTrue(changes.linkChanged(1, addresses, dns.reversed()))
        assertEquals(UpstreamChange.DNS, changes.takePending())
        assertTrue(changes.linkChanged(1, emptySet(), dns))
        changes.linkChanged(1, emptySet(), dns.reversed())
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
        assertFalse(changes.linkChanged(1, emptySet(), dns.reversed()))
    }

    @Test fun prolongedInternetLossOnTheSameWifiRecoversOnce() {
        val changes = UpstreamChanges(1)
        assertFalse(changes.validationChanged(1, false, 0))
        assertFalse(changes.validationChanged(1, true, 500))
        assertNull(changes.takePending())
        assertFalse(changes.validationChanged(1, false, 1_000))
        assertFalse(changes.validationChanged(1, false, 25_000))
        assertFalse(changes.validationChanged(2, true, 31_000))
        assertTrue(changes.validationChanged(1, true, 31_000))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
        assertFalse(changes.validationChanged(1, true, 32_000))
    }

    @Test fun privateDnsPolicyChangesInvalidateDnsOnTheSameNetwork() {
        val changes = UpstreamChanges(1)
        assertFalse(changes.linkChanged(1, addresses, dns))
        assertTrue(changes.linkChanged(1, addresses, dns, true))
        assertEquals(UpstreamChange.DNS, changes.takePending())
        assertTrue(changes.linkChanged(1, addresses, dns, true, "dns.example"))
        assertFalse(changes.linkChanged(1, addresses, dns, true, "dns.example"))
        assertTrue(changes.linkChanged(1, addresses, dns, true, "other.example"))
        assertTrue(changes.linkChanged(1, addresses, dns))
        assertEquals(UpstreamChange.DNS, changes.takePending())
        assertTrue(changes.available(2))
        assertFalse(changes.linkChanged(1, addresses, dns, true))
        assertFalse(changes.linkChanged(2, addresses, dns, true))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
    }

    @Test fun defaultGatewayAndInterfaceChangesInvalidateThePathWithTheSameAddresses() {
        val changes = UpstreamChanges(1)
        val v4 = UpstreamDefaultRoute("0.0.0.0/0", "192.0.2.254", "wlan0", 1)
        val v6 = UpstreamDefaultRoute("::/0", "fe80::1", "wlan0", 1)
        assertFalse(changes.linkChanged(1, addresses, dns, interfaceName = "wlan0", defaultRoutes = setOf(v4, v6)))
        assertFalse(changes.linkChanged(1, addresses, dns, interfaceName = "wlan0", defaultRoutes = setOf(v6, v4)))
        val updated = setOf(v4.copy(gateway = "192.0.2.253"), v6)
        assertTrue(changes.linkChanged(1, addresses, dns, interfaceName = "wlan0", defaultRoutes = updated))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
        assertFalse(changes.linkChanged(1, addresses, dns, interfaceName = "wlan0", defaultRoutes = updated))
        assertTrue(changes.linkChanged(1, addresses, dns, interfaceName = "wlan1", defaultRoutes = updated))
        assertEquals(UpstreamChange.ROUTE, changes.takePending())
    }

    @Test fun revertedPathChangesCancelRecoveryAndKeepAnyStableDnsChange() {
        val changes = UpstreamChanges(1)
        assertFalse(changes.linkChanged(1, addresses, dns))
        assertTrue(changes.linkChanged(1, emptySet(), dns))
        assertEquals(UpstreamChange.ROUTE, changes.pending)
        assertTrue(changes.linkChanged(1, addresses, dns))
        assertNull(changes.takePending())

        assertTrue(changes.linkChanged(1, emptySet(), dns))
        assertTrue(changes.linkChanged(1, addresses, dns.reversed()))
        assertEquals(UpstreamChange.DNS, changes.takePending())
    }
}
