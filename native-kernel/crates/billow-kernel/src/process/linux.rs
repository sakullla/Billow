use super::{NetworkKind, Owner};
use std::ffi::{c_int, c_void};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

type Visitor = extern "C" fn(*mut c_void, c_int, &[u8; 16], &[u8; 16], u16, u32, u32, c_int);

unsafe extern "C" {
    fn billow_linux_sockets(
        family: c_int,
        protocol: c_int,
        port: u16,
        visit: Visitor,
        context: *mut c_void,
    ) -> c_int;
    fn billow_linux_local_address(family: c_int, ip: *const u8) -> c_int;
}

struct Search {
    source: IpAddr,
    peer: Option<SocketAddr>,
    udp: bool,
    best: Option<Match>,
}

struct Match {
    rank: (bool, bool),
    socket: Option<(u32, u32)>,
}

impl Search {
    fn record(
        &mut self,
        local: IpAddr,
        remote: SocketAddr,
        uid: u32,
        inode: u32,
        dual_stack: bool,
    ) {
        let local_exact = local == self.source;
        let wildcard = self.udp
            && local.is_unspecified()
            && (local.is_ipv4() == self.source.is_ipv4() || dual_stack);
        if !local_exact && !wildcard {
            return;
        }
        let peer_exact = Some(remote) == self.peer;
        let unconnected = remote.port() == 0 && remote.ip().is_unspecified();
        if !peer_exact && !(self.udp && unconnected) {
            return;
        }
        let rank = (peer_exact, local_exact);
        match &mut self.best {
            Some(prev) if prev.rank > rank => {}
            Some(prev) if prev.rank == rank => {
                if prev.socket != Some((uid, inode)) {
                    prev.socket = None;
                }
            }
            best => {
                *best = Some(Match {
                    rank,
                    socket: Some((uid, inode)),
                })
            }
        }
    }
}

extern "C" fn record(
    context: *mut c_void,
    family: c_int,
    local: &[u8; 16],
    remote: &[u8; 16],
    port: u16,
    uid: u32,
    inode: u32,
    v6_only: c_int,
) {
    let address = |addr: &[u8; 16]| {
        if family == libc::AF_INET {
            IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(*addr)).to_canonical()
        }
    };
    // The synchronous visitor borrows the caller's Search for the duration of scan().
    let search = unsafe { &mut *context.cast::<Search>() };
    search.record(
        address(local),
        SocketAddr::new(address(remote), port),
        uid,
        inode,
        family == libc::AF_INET6 && v6_only == 0,
    );
}

pub(super) fn find(
    network: NetworkKind,
    source: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<Owner> {
    let source_ip = source.ip().to_canonical();
    let mut search = Search {
        source: source_ip,
        peer: peer.map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port())),
        udp: network == NetworkKind::Udp,
        best: None,
    };
    let protocol = if search.udp {
        libc::IPPROTO_UDP
    } else {
        libc::IPPROTO_TCP
    };
    let mut scan = |family| unsafe {
        billow_linux_sockets(
            family,
            protocol,
            source.port(),
            record,
            (&mut search as *mut Search).cast(),
        ) != 0
    };
    // AF_INET6 also contains IPv4-mapped connections and dual-stack UDP binds.
    if source_ip.is_ipv4() && !scan(libc::AF_INET) {
        return None;
    }
    if !scan(libc::AF_INET6) {
        return None;
    }
    let best = search.best?;
    if !best.rank.1 && !is_local(source_ip) {
        return None;
    }
    let (uid, inode) = best.socket?;
    let path = executable(uid, inode)?;
    Some(Owner {
        name: path.file_name().map(|s| s.to_string_lossy().into_owned()),
        path: Some(path.to_string_lossy().into_owned()),
        uid: Some(uid),
    })
}

fn is_local(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    unsafe {
        match ip {
            IpAddr::V4(a) => billow_linux_local_address(libc::AF_INET, a.octets().as_ptr()) != 0,
            IpAddr::V6(a) => billow_linux_local_address(libc::AF_INET6, a.octets().as_ptr()) != 0,
        }
    }
}

fn executable(uid: u32, inode: u32) -> Option<PathBuf> {
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    for process in fs::read_dir("/proc").ok()?.flatten() {
        if !process
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
            || !process.metadata().is_ok_and(|m| m.uid() == uid)
        {
            continue;
        }
        let pid = process.path();
        let Ok(fds) = fs::read_dir(pid.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let fd = fd.path();
            if fs::read_link(&fd).ok().as_ref() == Some(&socket) {
                let path = fs::read_link(pid.join("exe")).ok();
                if path.is_some() && fs::read_link(fd).ok().as_ref() == Some(&socket) {
                    return path;
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn endpoint(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn own(network: NetworkKind, source: SocketAddr, peer: SocketAddr) {
        let owner = find(network, source, Some(peer)).expect("local socket has an owner");
        assert_eq!(owner.uid, Some(unsafe { libc::getuid() }));
        assert_eq!(
            owner.path.as_deref(),
            std::env::current_exe().unwrap().to_str()
        );
    }

    #[test]
    fn tcp_matches_both_endpoints_including_ipv4_mapped_sockets() {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 0);
            let server = TcpListener::bind(addr).unwrap();
            let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let source = client.local_addr().unwrap();
            own(NetworkKind::Tcp, source, client.peer_addr().unwrap());
            // A proxy client can finish writing its request before routing starts.
            client.shutdown(std::net::Shutdown::Write).unwrap();
            own(NetworkKind::Tcp, source, client.peer_addr().unwrap());
            assert!(find(NetworkKind::Tcp, source, Some(endpoint("127.0.0.1:1"))).is_none());
        }
    }

    #[test]
    fn udp_checks_connected_peers_and_wildcard_family() {
        let peer = endpoint("127.0.0.1:10000");
        let client = UdpSocket::bind("0.0.0.0:0").unwrap();
        let source = SocketAddr::new(peer.ip(), client.local_addr().unwrap().port());
        own(NetworkKind::Udp, source, peer);
        assert!(
            find(
                NetworkKind::Udp,
                SocketAddr::new("192.0.2.1".parse().unwrap(), source.port()),
                Some(peer)
            )
            .is_none()
        );
        client.connect(peer).unwrap();
        own(NetworkKind::Udp, source, peer);
        assert!(find(NetworkKind::Udp, source, Some(endpoint("127.0.0.1:10001"))).is_none());
        for v6_only in [true, false] {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_only_v6(v6_only).unwrap();
            socket.bind(&endpoint("[::]:0").into()).unwrap();
            let port = socket.local_addr().unwrap().as_socket().unwrap().port();
            own(
                NetworkKind::Udp,
                SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
                endpoint("[::1]:9000"),
            );
            let found = find(
                NetworkKind::Udp,
                SocketAddr::new(peer.ip(), port),
                Some(peer),
            );
            assert_eq!(found.is_some(), !v6_only);
        }
    }

    #[test]
    fn equally_specific_udp_sockets_do_not_select_an_arbitrary_owner() {
        let bind = |addr: SocketAddr| {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket.bind(&addr.into()).unwrap();
            socket
        };
        let first = bind(endpoint("127.0.0.1:0"));
        let source = first.local_addr().unwrap().as_socket().unwrap();
        let peer = endpoint("127.0.0.1:10000");
        let second = bind(source);
        assert!(find(NetworkKind::Udp, source, Some(peer)).is_none());
        second.connect(&peer.into()).unwrap();
        own(NetworkKind::Udp, source, peer);
        drop(second);
        own(NetworkKind::Udp, source, peer);
    }
}
