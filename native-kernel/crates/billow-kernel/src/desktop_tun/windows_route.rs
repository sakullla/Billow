//! Default-route discovery through the IP Helper API.
//!
//! The former PowerShell probe had to start `powershell` and load the NetTCPIP
//! module within three seconds. A cold or busy host missed that deadline and
//! TUN start-up reported that no outbound interface exists.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

use super::route_plan::DefaultRoute;

/// Default routes of connected interfaces: IPv4 first, then by effective metric.
pub(super) fn default_routes() -> io::Result<Vec<DefaultRoute>> {
    let mut found = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success the API stores a table that is freed below.
        let status = unsafe { GetIpForwardTable2(family, &mut table) };
        match status {
            NO_ERROR if !table.is_null() => {}
            // The family is disabled or has no routes at all.
            NO_ERROR | ERROR_NOT_FOUND => continue,
            _ if family == AF_INET6 => continue,
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        // SAFETY: `Table` is the first of `NumEntries` contiguous rows.
        let rows = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*table).NumEntries as usize,
            )
        };
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 || row.Loopback {
                continue;
            }
            let Some(interface_metric) = connected_metric(row, family) else { continue };
            let Some(interface) = alias(row) else { continue };
            let metric = u64::from(row.Metric) + u64::from(interface_metric);
            found.push(((family != AF_INET, metric), DefaultRoute { interface, gateway: address(&row.NextHop) }));
        }
        // SAFETY: allocated by GetIpForwardTable2; `rows` is not used afterwards.
        unsafe { FreeMibTable(table.cast()) };
    }
    found.sort_by_key(|(order, _)| *order);
    Ok(found.into_iter().map(|(_, route)| route).collect())
}

/// Interface metric, or `None` when the interface is gone or disconnected.
fn connected_metric(route: &MIB_IPFORWARD_ROW2, family: u16) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `row` is a valid, exclusively borrowed structure for both calls.
    let status = unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceLuid = route.InterfaceLuid;
        GetIpInterfaceEntry(&mut row)
    };
    (status == NO_ERROR && row.Connected).then_some(row.Metric)
}

fn alias(route: &MIB_IPFORWARD_ROW2) -> Option<String> {
    // IF_MAX_STRING_SIZE plus the terminator.
    let mut name = [0u16; 257];
    // SAFETY: the buffer length is passed in characters.
    let status = unsafe { ConvertInterfaceLuidToAlias(&route.InterfaceLuid, name.as_mut_ptr(), name.len()) };
    if status != NO_ERROR {
        return None;
    }
    let end = name.iter().position(|unit| *unit == 0).unwrap_or(name.len());
    (end > 0).then(|| String::from_utf16_lossy(&name[..end]))
}

fn address(value: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` selects the initialised union member.
    unsafe {
        match value.si_family {
            AF_INET => Some(Ipv4Addr::from(value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(value.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    /// Runs against the live routing table of the Windows CI host.
    #[test]
    fn windows_default_route_matches_a_bindable_interface() {
        let routes = super::default_routes().expect("forward table");
        let first = routes.first().expect("the host has a default route");
        eprintln!("default routes: {routes:?}");
        assert!(first.gateway.is_some());
        crate::outbound::windows_interface_index(&first.interface).expect("alias resolves to an index");
    }
}
