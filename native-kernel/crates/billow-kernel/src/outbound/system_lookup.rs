//! Native single-family lookup for DIRECT. Dual-stack names use Tokio.

use std::io;
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Family {
    V4,
    V6,
}

impl Family {
    pub(super) fn matches(self, addr: &SocketAddr) -> bool {
        match self {
            Self::V4 => addr.is_ipv4(),
            Self::V6 => addr.is_ipv6(),
        }
    }
}

pub(super) async fn lookup(host: &str, port: u16, family: Family) -> io::Result<Vec<SocketAddr>> {
    let host = host.to_owned();
    // As with Tokio's dual-stack lookup, cancellation bounds the caller's
    // wait. An in-progress native lookup still finishes on the blocking pool.
    tokio::task::spawn_blocking(move || lookup_blocking(&host, port, family))
        .await
        .map_err(io::Error::other)?
}

#[cfg(any(unix, windows))]
fn lookup_blocking(host: &str, port: u16, family: Family) -> io::Result<Vec<SocketAddr>> {
    use socket2::{SockAddr, SockAddrStorage};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let hints = hints(family);
    let results = Results(native::query(host, &hints)?);
    let example = match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let address_len = SockAddr::from(SocketAddr::new(example, 0)).len();
    let mut addrs = Vec::new();
    let mut next = results.0;
    // SAFETY: getaddrinfo owns a chain of initialized nodes. Results keeps it
    // alive until iteration is complete and releases the original head.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ai_next;
        if entry.ai_family != hints.ai_family
            || entry.ai_addr.is_null()
            || entry.ai_addrlen as usize != address_len as usize
        {
            continue;
        }
        // SAFETY: the resolver supplied a non-null pointer to a complete
        // sockaddr. Check the sockaddr header too before passing it to socket2.
        if unsafe { native::address_family(entry.ai_addr.cast()) } != hints.ai_family {
            continue;
        }
        let mut storage = SockAddrStorage::zeroed();
        // SAFETY: the checked length is the platform's sockaddr_in or
        // sockaddr_in6 length from socket2, and both fit in SockAddrStorage.
        // The native allocation does not overlap the local storage.
        let addr = unsafe {
            std::ptr::copy_nonoverlapping(
                entry.ai_addr.cast::<u8>(),
                (&mut storage as *mut SockAddrStorage).cast::<u8>(),
                address_len as usize,
            );
            SockAddr::new(storage, address_len)
        };
        if let Some(mut addr) = addr.as_socket().filter(|addr| family.matches(addr)) {
            addr.set_port(port);
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

#[cfg(not(any(unix, windows)))]
fn lookup_blocking(_host: &str, _port: u16, _family: Family) -> io::Result<Vec<SocketAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "single-family system lookup",
    ))
}

#[cfg(any(unix, windows))]
fn hints(family: Family) -> native::AddrInfo {
    use socket2::{Domain, Protocol, Type};

    // SAFETY: all fields are integers or raw pointers. Zero means the
    // default flags and null result fields for the input hints.
    let mut hints: native::AddrInfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match family {
        Family::V4 => Domain::IPV4.into(),
        Family::V6 => Domain::IPV6.into(),
    };
    hints.ai_socktype = Type::STREAM.into();
    hints.ai_protocol = Protocol::TCP.into();
    hints
}

#[cfg(any(unix, windows))]
struct Results(*mut native::AddrInfo);

#[cfg(any(unix, windows))]
impl Drop for Results {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the original head of a successful native lookup.
            unsafe { native::free(self.0) };
        }
    }
}

#[cfg(unix)]
mod native {
    use std::ffi::{c_void, CStr, CString};
    use std::{io, ptr};

    pub(super) type AddrInfo = libc::addrinfo;

    pub(super) fn query(host: &str, hints: &AddrInfo) -> io::Result<*mut AddrInfo> {
        let host =
            CString::new(host).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let mut results = ptr::null_mut();
        // SAFETY: host is NUL-terminated, hints is initialized, and results is
        // a writable output pointer. No service name needs resolution.
        let error = unsafe { libc::getaddrinfo(host.as_ptr(), ptr::null(), hints, &mut results) };
        if error == 0 {
            return Ok(results);
        }
        if error == libc::EAI_SYSTEM {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: gai_strerror returns a static NUL-terminated error string.
        let message = unsafe { CStr::from_ptr(libc::gai_strerror(error)) };
        let kind = if error == libc::EAI_NONAME {
            io::ErrorKind::NotFound
        } else {
            io::ErrorKind::Other
        };
        Err(io::Error::new(kind, message.to_string_lossy().into_owned()))
    }

    pub(super) unsafe fn address_family(address: *const c_void) -> i32 {
        // SAFETY: the caller has checked that address points to a complete
        // sockaddr, whose header contains sa_family on this Unix platform.
        unsafe { i32::from((*address.cast::<libc::sockaddr>()).sa_family) }
    }

    pub(super) unsafe fn free(results: *mut AddrInfo) {
        // SAFETY: the caller owns the original head returned by getaddrinfo.
        unsafe { libc::freeaddrinfo(results) };
    }
}

#[cfg(windows)]
mod native {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use std::{io, ptr};

    // Winsock ADDRINFOW. Only pointers to its sockaddr data cross this boundary.
    #[repr(C)]
    pub(super) struct AddrInfo {
        pub ai_flags: i32,
        pub ai_family: i32,
        pub ai_socktype: i32,
        pub ai_protocol: i32,
        pub ai_addrlen: usize,
        pub ai_canonname: *mut u16,
        pub ai_addr: *mut c_void,
        pub ai_next: *mut Self,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn GetAddrInfoW(
            node: *const u16,
            service: *const u16,
            hints: *const AddrInfo,
            results: *mut *mut AddrInfo,
        ) -> i32;
        fn FreeAddrInfoW(results: *mut AddrInfo);
    }

    pub(super) fn query(host: &str, hints: &AddrInfo) -> io::Result<*mut AddrInfo> {
        if host.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hostname contains NUL",
            ));
        }
        static WINSOCK_READY: OnceLock<()> = OnceLock::new();
        if WINSOCK_READY.get().is_none() {
            // socket2 opens a Winsock socket after initializing Winsock via
            // std. Closing the socket leaves std's initialization in place.
            drop(socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                None,
            )?);
            let _ = WINSOCK_READY.set(());
        }
        let host: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
        let mut results = ptr::null_mut();
        // SAFETY: host is NUL-terminated, hints is initialized, and results
        // is a writable output pointer for the Winsock ADDRINFOW chain.
        let error = unsafe { GetAddrInfoW(host.as_ptr(), ptr::null(), hints, &mut results) };
        if error == 0 {
            Ok(results)
        } else {
            Err(io::Error::from_raw_os_error(error))
        }
    }

    pub(super) unsafe fn address_family(address: *const c_void) -> i32 {
        // SAFETY: the caller has checked that address points to a complete
        // Winsock sockaddr. Its first field is the u16 address family.
        unsafe { i32::from(address.cast::<u16>().read_unaligned()) }
    }

    pub(super) unsafe fn free(results: *mut AddrInfo) {
        // SAFETY: the caller owns the original head returned by GetAddrInfoW.
        unsafe { FreeAddrInfoW(results) };
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Type};

    #[test]
    fn native_hints_request_the_exact_address_family() {
        for (family, domain) in [(Family::V4, Domain::IPV4), (Family::V6, Domain::IPV6)] {
            let hints = hints(family);
            assert_eq!(hints.ai_family, i32::from(domain));
            assert_eq!(hints.ai_socktype, i32::from(Type::STREAM));
            assert_eq!(hints.ai_protocol, i32::from(Protocol::TCP));
            assert_eq!(hints.ai_flags, 0);
        }
    }

    #[tokio::test]
    async fn native_localhost_lookup_preserves_family_and_port() {
        let port = 7139;
        let ordinary: Vec<_> = tokio::net::lookup_host(("localhost", port))
            .await
            .unwrap()
            .collect();
        assert!(!ordinary.is_empty());
        for family in [Family::V4, Family::V6] {
            // Only require data for families this host configured for localhost.
            if ordinary.iter().any(|addr| family.matches(addr)) {
                let addrs = lookup("localhost", port, family).await.unwrap();
                assert!(!addrs.is_empty(), "{family:?}");
                assert!(addrs.iter().all(|addr| {
                    family.matches(addr) && addr.ip().is_loopback() && addr.port() == port
                }));
            }
        }
    }
}
