use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

pub(super) fn discover() -> Vec<SocketAddr> {
    let mut result = Vec::new();
    let _ = visit_adapters(AF_UNSPEC.into(), GAA_FLAG_INCLUDE_GATEWAYS, |current| {
        if current.OperStatus == IfOperStatusUp && !current.FirstGatewayAddress.is_null() {
            let mut dns = current.FirstDnsServerAddress;
            // SAFETY: the visitor keeps the adapter snapshot alive.
            unsafe {
                while let Some(server) = dns.as_ref() {
                    if let Some(addr) = socket_address(&server.Address).filter(|addr| {
                        // Windows' placeholder site-local DNS addresses are not uplinks.
                        !matches!(addr.ip(), IpAddr::V6(ip) if ip.octets().starts_with(&[0xfe, 0xc0]))
                    }) {
                        result.push(addr);
                    }
                    dns = server.Next;
                }
            }
        }
    });
    result
}

pub(in crate::dns) fn visit_adapters(
    family: u32,
    flags: u32,
    mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH),
) -> io::Result<()> {
    // The API writes a linked snapshot into one caller-owned, aligned buffer.
    // Interfaces can change between calls, so use each reported size on retry.
    let mut bytes = 15_000u32;
    for _ in 0..4 {
        let mut buffer = vec![
            IP_ADAPTER_ADDRESSES_LH::default();
            (bytes as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>())
        ];
        let head = buffer.as_mut_ptr();
        let status =
            unsafe { GetAdaptersAddresses(family, flags, std::ptr::null(), head, &mut bytes) };
        match status {
            ERROR_BUFFER_OVERFLOW if bytes > 0 => continue,
            NO_ERROR if bytes > 0 => {}
            NO_ERROR => return Ok(()),
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        let mut adapter = head;
        // On success each non-null node and sockaddr belongs to `buffer`.
        unsafe {
            while let Some(current) = adapter.as_ref() {
                visit(current);
                adapter = current.Next;
            }
        }
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32))
}

// The supplied address is a live node in a successful GetAdaptersAddresses snapshot.
pub(in crate::dns) unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<SocketAddr> {
    let ptr = address.lpSockaddr;
    if ptr.is_null() || address.iSockaddrLength < size_of::<u16>() as i32 {
        return None;
    }
    match unsafe { (*ptr).sa_family } {
        AF_INET if address.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32 => {
            let bytes = unsafe { (*ptr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr }.to_ne_bytes();
            Some(SocketAddr::from((Ipv4Addr::from(bytes), 53)))
        }
        AF_INET6 if address.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32 => {
            let addr = unsafe { &*ptr.cast::<SOCKADDR_IN6>() };
            let bytes = unsafe { addr.sin6_addr.u.Byte };
            Some(
                SocketAddrV6::new(Ipv6Addr::from(bytes), 53, 0, unsafe {
                    addr.Anonymous.sin6_scope_id
                })
                .into(),
            )
        }
        _ => None,
    }
}
