use std::io;
use std::net::IpAddr;

pub(super) fn lan() -> io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    visit_ip_addresses(|address| {
        if let Some(ip) = lan_address(address) {
            addresses.push(ip);
        }
    })?;
    Ok(addresses)
}

fn lan_address(address: IpAddr) -> Option<IpAddr> {
    let ip = address.to_canonical();
    let link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    (!ip.is_loopback() && !link_local).then_some(ip)
}

#[cfg(unix)]
pub(super) fn visit_unix(mut visit: impl FnMut(&libc::ifaddrs)) -> io::Result<()> {
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            // SAFETY: this guard owns the list from a successful getifaddrs.
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let mut head = std::ptr::null_mut();
    // SAFETY: head is a writable output pointer.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let addresses = Addresses(head);
    let mut node = addresses.0;
    // SAFETY: the guard keeps every linked record alive through the visit.
    unsafe {
        while let Some(entry) = node.as_ref() {
            visit(entry);
            node = entry.ifa_next;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn visit_ip_addresses(mut visit: impl FnMut(IpAddr)) -> io::Result<()> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    visit_unix(|entry| {
        if entry.ifa_addr.is_null() {
            return;
        }
        // SAFETY: this sockaddr is part of the live getifaddrs snapshot.
        // Read an IP sockaddr only when the native family tag matches it.
        let ip = unsafe {
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr))
                }
                _ => return,
            }
        };
        visit(ip);
    })
}

#[cfg(windows)]
pub(super) fn visit_ip_addresses(mut visit: impl FnMut(IpAddr)) -> io::Result<()> {
    use super::system::windows::{socket_address, visit_adapters};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    visit_adapters(AF_UNSPEC.into(), 0, |adapter| {
        // SAFETY: the visitor keeps the linked unicast records alive.
        unsafe {
            let mut node = adapter.FirstUnicastAddress;
            while let Some(unicast) = node.as_ref() {
                if let Some(addr) = socket_address(&unicast.Address) {
                    visit(addr.ip());
                }
                node = unicast.Next;
            }
        }
    })
}

#[cfg(not(any(unix, windows)))]
pub(super) fn visit_ip_addresses(_: impl FnMut(IpAddr)) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface address enumeration is unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_local_only_addresses_and_unmaps_ipv4() {
        for input in [
            "127.0.0.20",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.1.2",
            "fe90::3",
        ] {
            assert_eq!(lan_address(input.parse().unwrap()), None, "{input}");
        }
        for (input, output) in [
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("fd00::2", "fd00::2"),
            ("2001:db8::3", "2001:db8::3"),
        ] {
            assert_eq!(
                lan_address(input.parse().unwrap()),
                Some(output.parse().unwrap())
            );
        }
    }
}

/// On-link private networks eligible for explicitly enabled exit-node LAN access.
/// Ignore virtual point-to-point and loopback interfaces. A missing or invalid
/// prefix never expands the set of destinations that may bypass an exit node.
pub(crate) fn private_networks() -> Vec<crate::outbound::ipstack::IpPrefix> {
    use crate::outbound::ipstack::IpPrefix;
    let mut nets = Vec::new();
    let mut add = |addr: IpAddr, bits: u8| {
        let private = match addr {
            IpAddr::V4(v4) => v4.is_private() && (8..=32).contains(&bits),
            IpAddr::V6(v6) => v6.is_unique_local() && (7..=128).contains(&bits),
        };
        if private {
            nets.push(IpPrefix { addr, bits });
        }
    };
    #[cfg(unix)]
    let _ = visit_unix(|entry| {
        let flags = entry.ifa_flags as i32;
        if flags & libc::IFF_UP == 0
            || flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) != 0
            || entry.ifa_addr.is_null()
            || entry.ifa_netmask.is_null()
        {
            return;
        }
        // SAFETY: visit_unix holds the snapshot. Both addresses must be the
        // same IP family before reading the matching sockaddr representation.
        unsafe {
            if (*entry.ifa_addr).sa_family != (*entry.ifa_netmask).sa_family {
                return;
            }
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let addr = (*entry.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr;
                    let mask = (*entry.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr;
                    add(
                        addr.s_addr.to_ne_bytes().into(),
                        u32::from_be(mask.s_addr).leading_ones() as u8,
                    );
                }
                libc::AF_INET6 => {
                    let addr = (*entry.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr;
                    let mask = (*entry.ifa_netmask.cast::<libc::sockaddr_in6>()).sin6_addr;
                    add(
                        addr.s6_addr.into(),
                        u128::from_be_bytes(mask.s6_addr).leading_ones() as u8,
                    );
                }
                _ => {}
            }
        }
    });
    #[cfg(windows)]
    {
        use super::system::windows::{socket_address, visit_adapters};
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        let _ = visit_adapters(0, 0, |adapter| {
            if adapter.OperStatus != IfOperStatusUp || !matches!(adapter.IfType, 6 | 71) {
                return;
            }
            // SAFETY: the visitor holds the linked unicast address snapshot.
            unsafe {
                let mut node = adapter.FirstUnicastAddress;
                while let Some(unicast) = node.as_ref() {
                    if let Some(addr) = socket_address(&unicast.Address) {
                        add(addr.ip(), unicast.OnLinkPrefixLength);
                    }
                    node = unicast.Next;
                }
            }
        });
    }
    nets
}
