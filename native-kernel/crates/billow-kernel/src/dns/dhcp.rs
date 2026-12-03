use std::collections::HashMap;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::collections::{BTreeMap, BTreeSet};
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::net::SocketAddrV4;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use tokio::net::UdpSocket;
use tokio::time::Instant;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{discover, read_link};

pub(super) const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));

#[cfg(any(target_os = "linux", target_os = "macos", test))]
const COOKIE: [u8; 4] = [99, 130, 83, 99];
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::BROADCAST, 67);
const LINK_CHECK: Duration = Duration::from_secs(20);
const DNS_TTL: Duration = Duration::from_secs(3600);
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(5);

type Resolvers = Result<Arc<[SocketAddr]>, String>;

#[derive(Default)]
pub(super) struct Cache {
    interfaces: Mutex<HashMap<String, Arc<tokio::sync::Mutex<InterfaceCache>>>>,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    observed_links: Mutex<Option<BTreeMap<String, Option<Link>>>>,
}

#[derive(Default)]
struct InterfaceCache {
    link: Option<Link>,
    check_after: Option<Instant>,
    refresh_after: Option<Instant>,
    resolvers: Option<Resolvers>,
}

#[derive(Debug, PartialEq, Eq)]
struct Link {
    index: u32,
    address: Ipv4Addr,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mac: [u8; 6],
    #[cfg(windows)]
    adapter_id: String,
    #[cfg(windows)]
    network_id: uuid::Uuid,
    #[cfg(windows)]
    dhcp_server: Option<Ipv4Addr>,
}

impl Cache {
    pub(super) fn reset(&self) {
        self.interfaces
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(super) fn links_changed<'a>(&self, interfaces: impl Iterator<Item = &'a str>) -> bool {
        let links: BTreeMap<_, _> = interfaces
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|interface| (interface.to_owned(), read_link(interface).ok()))
            .collect();
        let mut previous = self
            .observed_links
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let changed = previous.as_ref().is_some_and(|old| old != &links);
        *previous = Some(links);
        changed
    }

    pub(super) async fn servers(&self, interface: &str) -> Resolvers {
        let entry = self
            .interfaces
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(interface.to_owned())
            .or_default()
            .clone();
        // Serialize discovery and cache updates for this interface.
        let mut cache = entry.lock().await;
        let now = Instant::now();
        if cache.check_after.is_none_or(|deadline| now >= deadline) {
            cache.check_after = Some(now + LINK_CHECK);
            match read_link(interface) {
                Ok(link) if cache.link.as_ref() == Some(&link) => {}
                Ok(link) => {
                    cache.link = Some(link);
                    cache.refresh_after = None;
                }
                Err(error) => {
                    cache.link = None;
                    cache.resolvers = Some(Err(format!("dhcp://{interface}: {error}")));
                }
            }
        }
        if let Some(link) = &cache.link {
            if cache.refresh_after.is_none_or(|deadline| now >= deadline) {
                let result = discover(interface, link)
                    .await
                    .map(Arc::from)
                    .map_err(|error| format!("dhcp://{interface}: {error}"));
                let ttl = if result.is_ok() {
                    DNS_TTL
                } else {
                    RETRY_AFTER_FAILURE
                };
                cache.refresh_after = Some(Instant::now() + ttl);
                cache.resolvers = Some(result);
            }
        }
        cache
            .resolvers
            .clone()
            .expect("DHCP link inspection or discovery produced a result")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn discover(interface: &str, link: &Link) -> io::Result<Vec<SocketAddr>> {
    let mac = link.mac;
    let socket = discovery_socket(interface)?;
    let xid: [u8; 4] = rand::random();
    let request = discover_packet(xid, mac);
    let mut response = [0; 1500];
    for _ in 0..3 {
        socket.send_to(&request, SERVER).await?;
        let received = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let (length, source) = socket.recv_from(&mut response).await?;
                if source.port() == SERVER.port() {
                    if let Some(resolvers) = offer_resolvers(&response[..length], xid, mac) {
                        return Ok::<_, io::Error>(resolvers);
                    }
                }
            }
        })
        .await;
        if let Ok(result) = received {
            let resolvers = result?;
            if resolvers.is_empty() {
                return Err(io::Error::other("DHCP offer has no usable DNS option"));
            }
            return Ok(resolvers);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no DHCP offer received",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn discover_packet(xid: [u8; 4], mac: [u8; 6]) -> [u8; 300] {
    let mut packet = [0; 300];
    packet[..3].copy_from_slice(&[1, 1, 6]); // BOOTREQUEST, Ethernet, hardware length
    packet[4..8].copy_from_slice(&xid);
    packet[10] = 0x80; // request a broadcast response
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&COOKIE);
    // Option 53: DISCOVER. Option 55: request subnet mask, router,
    // domain name and DNS servers, following the reference client.
    packet[240..250].copy_from_slice(&[53, 1, 1, 55, 4, 1, 3, 15, 6, 255]);
    packet
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn offer_resolvers(mut packet: &[u8], xid: [u8; 4], mac: [u8; 6]) -> Option<Vec<SocketAddr>> {
    if packet.len() < 240
        || packet[..3] != [2, 1, 6]
        || packet[4..8] != xid
        || packet[28..34] != mac
        || packet[236..240] != COOKIE
    {
        return None;
    }
    packet = &packet[240..];
    let mut offer = false;
    let mut endpoints = Vec::new();
    while let Some((&kind, rest)) = packet.split_first() {
        packet = rest;
        match kind {
            0 => continue,
            255 => return offer.then_some(endpoints),
            _ => {}
        }
        let (&length, rest) = packet.split_first()?;
        let (option, remainder) = rest.split_at_checked(usize::from(length))?;
        packet = remainder;
        match kind {
            53 => offer = option == [2],
            6 => append_resolvers(option, &mut endpoints)?,
            _ => {}
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
fn append_resolvers(option: &[u8], endpoints: &mut Vec<SocketAddr>) -> Option<()> {
    if option.len() % 4 != 0 {
        return None;
    }
    for chunk in option.chunks_exact(4) {
        let address = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let endpoint = SocketAddr::from((address, 53));
        if !address.is_unspecified()
            && !address.is_broadcast()
            && !address.is_multicast()
            && !endpoints.contains(&endpoint)
        {
            endpoints.push(endpoint);
        }
    }
    Some(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discovery_socket(interface: &str) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    // Linux delivers limited broadcasts to a socket bound to the broadcast
    // address. Darwin receives them on a wildcard socket bound to the interface.
    let local = if cfg!(target_os = "linux") {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let local = SocketAddr::from((local, 68));
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "macos")]
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    crate::outbound::apply_interface(&socket, local, Some(interface))?;
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_link(interface: &str) -> io::Result<Link> {
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            // SAFETY: owned list returned by a successful getifaddrs.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let addresses = Addresses(head);
    let mut node = addresses.0;
    let mut address = None;
    let mut hardware = None;
    // SAFETY: getifaddrs supplies live linked nodes, names and sockaddrs until
    // the owned list is freed. Interpret a sockaddr only for its tagged family.
    unsafe {
        while let Some(entry) = node.as_ref() {
            node = entry.ifa_next;
            if entry.ifa_name.is_null()
                || entry.ifa_addr.is_null()
                || entry.ifa_flags & (libc::IFF_UP | libc::IFF_RUNNING) as u32
                    != (libc::IFF_UP | libc::IFF_RUNNING) as u32
                || std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes() != interface.as_bytes()
            {
                continue;
            }
            let family = i32::from((*entry.ifa_addr).sa_family);
            if family == libc::AF_INET && address.is_none() {
                let ip = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                address = Some(Ipv4Addr::from(ip.sin_addr.s_addr.to_ne_bytes()));
            }
            #[cfg(target_os = "linux")]
            if family == libc::AF_PACKET {
                let link = &*entry.ifa_addr.cast::<libc::sockaddr_ll>();
                if link.sll_halen == 6 {
                    hardware = Some((
                        link.sll_ifindex as u32,
                        link.sll_addr[..6].try_into().unwrap(),
                    ));
                }
            }
            #[cfg(target_os = "macos")]
            if family == libc::AF_LINK {
                let link = entry.ifa_addr.cast::<libc::sockaddr_dl>();
                let data = std::mem::offset_of!(libc::sockaddr_dl, sdl_data);
                let length = usize::from((*link).sdl_len);
                if length < data {
                    continue;
                }
                let offset = data + usize::from((*link).sdl_nlen);
                if (*link).sdl_alen == 6 && offset + 6 <= length {
                    let mac =
                        std::slice::from_raw_parts(entry.ifa_addr.cast::<u8>().add(offset), 6);
                    hardware = Some((u32::from((*link).sdl_index), mac.try_into().unwrap()));
                }
            }
        }
    }
    let Some((address, (index, mac))) = address.zip(hardware) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface has no active IPv4 address and Ethernet hardware address",
        ));
    };
    Ok(Link {
        index,
        address,
        mac,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn read_link(_: &str) -> io::Result<Link> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named-interface DHCP is unavailable on this platform",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
async fn discover(_: &str, _: &Link) -> io::Result<Vec<SocketAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named-interface DHCP is unavailable on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_addresses_come_only_from_a_matching_offer() {
        let xid = [1, 2, 3, 4];
        let mac = [2, 0, 0, 0, 0, 1];
        let mut packet = discover_packet(xid, mac)[..240].to_vec();
        packet[0] = 2;
        packet.extend_from_slice(&[53, 1, 2, 0, 6, 8, 192, 0, 2, 53, 192, 0, 2, 54, 255]);
        assert_eq!(
            offer_resolvers(&packet, xid, mac).unwrap(),
            [
                SocketAddr::from(([192, 0, 2, 53], 53)),
                SocketAddr::from(([192, 0, 2, 54], 53))
            ]
        );
        assert!(offer_resolvers(&packet, [4, 3, 2, 1], mac).is_none());
        assert!(offer_resolvers(&packet, xid, [2, 0, 0, 0, 0, 2]).is_none());
        assert!(offer_resolvers(&packet[..packet.len() - 2], xid, mac).is_none());
        packet[242] = 5;
        assert!(offer_resolvers(&packet, xid, mac).is_none());
    }
}
