//! Attribute local internet sockets using the macOS SDK's libproc interfaces.
use super::{NetworkKind, Owner};
use std::collections::HashMap;
use std::ffi::{c_void, CStr, OsStr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

#[derive(Clone, Copy)]
struct Socket {
    pid: i32,
    local: IpAddr,
    remote: SocketAddr,
}
type Sockets = HashMap<(bool, u16), Vec<Socket>>;

struct Snapshot {
    started: Instant,
    sockets: Sockets,
}

extern "C" {
    fn billow_visit_macos_sockets(
        visit: extern "C" fn(
            *mut c_void,
            i32,
            i32,
            i32,
            *const [u8; 16],
            u16,
            *const [u8; 16],
            u16,
        ),
        context: *mut c_void,
    );
}

extern "C" fn record(
    context: *mut c_void,
    pid: i32,
    tcp: i32,
    families: i32,
    local: *const [u8; 16],
    port: u16,
    remote: *const [u8; 16],
    peer_port: u16,
) {
    // The visitor is synchronous. The C caller supplies two 16-byte address
    // fields and the exclusive map pointer from snapshot().
    let entries = unsafe { &mut *context.cast::<Sockets>() }
        .entry((tcp != 0, port))
        .or_default();
    let (local, remote) = unsafe { (*local, *remote) };
    if families & 1 != 0 {
        let v4 = |a: [u8; 16]| IpAddr::V4(Ipv4Addr::new(a[12], a[13], a[14], a[15]));
        entries.push(Socket {
            pid,
            local: v4(local),
            remote: SocketAddr::new(v4(remote), peer_port),
        });
    }
    if families & 2 != 0 {
        let v6 = |a| IpAddr::V6(Ipv6Addr::from(a)).to_canonical();
        entries.push(Socket {
            pid,
            local: v6(local),
            remote: SocketAddr::new(v6(remote), peer_port),
        });
    }
}

fn snapshot() -> Snapshot {
    let started = Instant::now();
    let mut sockets = Sockets::new();
    unsafe { billow_visit_macos_sockets(record, (&mut sockets as *mut Sockets).cast()) };
    Snapshot { started, sockets }
}

fn owner_pid(
    sockets: &Sockets,
    network: NetworkKind,
    source: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<i32> {
    let udp = network == NetworkKind::Udp;
    let mut best = None;
    let mut ambiguous = false;
    for socket in sockets.get(&(!udp, source.port()))? {
        if source.is_ipv4() != socket.local.is_ipv4() {
            continue;
        }
        let local_exact = source.ip() == socket.local;
        if !local_exact && !(udp && socket.local.is_unspecified()) {
            continue;
        }
        let remote_exact = peer.is_some_and(|p| {
            p.ip().to_canonical() == socket.remote.ip() && p.port() == socket.remote.port()
        });
        let unconnected = socket.remote.port() == 0 && socket.remote.ip().is_unspecified();
        if !remote_exact && !(udp && (unconnected || peer.is_none())) {
            continue;
        }
        let rank = 2 * u8::from(remote_exact) + u8::from(local_exact);
        match best {
            Some((old, _)) if old > rank => (),
            Some((old, pid)) if old == rank => ambiguous |= pid != socket.pid,
            _ => {
                best = Some((rank, socket.pid));
                ambiguous = false;
            }
        }
    }
    let (rank, pid) = best?;
    if ambiguous || rank & 1 == 0 && !is_local_address(source.ip()) {
        return None;
    }
    Some(pid)
}

/// The App Sandbox of the Packet Tunnel extension denies listing processes
/// and reading their descriptors, so no flow could ever be attributed there.
/// Probe once instead of scanning, and logging a denial, per connection.
pub(super) fn available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let mut pids = [0 as libc::pid_t; 16];
        let size = std::mem::size_of_val(&pids) as libc::c_int;
        unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) > 0 }
    })
}

pub(super) fn find(
    network: NetworkKind,
    source: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<Owner> {
    // Overlapping lookups may share a scan started after they arrived. Once
    // the last caller leaves, release the system-wide socket table.
    static SCANS: Mutex<Weak<Mutex<Option<Snapshot>>>> = Mutex::new(Weak::new());
    let requested = Instant::now();
    let batch = {
        let mut scans = SCANS.lock().ok()?;
        scans.upgrade().unwrap_or_else(|| {
            let current = Arc::new(Mutex::new(None));
            *scans = Arc::downgrade(&current);
            current
        })
    };
    let pid = {
        let mut current = batch.lock().ok()?;
        if current.as_ref().is_none_or(|scan| scan.started < requested) {
            *current = Some(snapshot());
        }
        owner_pid(&current.as_ref()?.sockets, network, source, peer)?
    };
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let path = Path::new(OsStr::from_bytes(
        CStr::from_bytes_until_nul(&buf).ok()?.to_bytes(),
    ));
    Some(Owner {
        name: Some(path.file_name()?.to_string_lossy().into_owned()),
        path: Some(path.to_string_lossy().into_owned()),
        uid: None,
    })
}

fn is_local_address(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return false;
    }
    let mut cursor = head;
    let mut found = false;
    while !cursor.is_null() {
        // getifaddrs owns this list until freeifaddrs below. The family
        // determines which sockaddr structure the non-null address points to.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        let ptr = entry.ifa_addr;
        if ptr.is_null() {
            continue;
        }
        let addr = match unsafe { (*ptr).sa_family } as i32 {
            libc::AF_INET => IpAddr::V4(Ipv4Addr::from(
                unsafe { (*ptr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }.to_ne_bytes(),
            )),
            libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(unsafe {
                (*ptr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr
            })),
            _ => continue,
        };
        if addr.to_canonical() == ip {
            found = true;
            break;
        }
    }
    unsafe { libc::freeifaddrs(head) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn lookup_is_available_outside_the_app_sandbox() {
        assert!(available());
    }

    #[test]
    fn wildcard_udp_socket_does_not_claim_a_lan_clients_connection() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
        sender.send_to(b"test", peer).unwrap();
        let (_, source) = receiver.recv_from(&mut [0; 4]).unwrap();
        assert!(find(NetworkKind::Udp, source, Some(peer)).is_some());
        let remote = SocketAddr::new("192.0.2.41".parse().unwrap(), source.port());
        assert!(find(NetworkKind::Udp, remote, Some(peer)).is_none());
    }

    #[test]
    fn identifies_live_tcp_and_udp_socket_owners() {
        for ip in ["127.0.0.1", "::1"] {
            let address: IpAddr = ip.parse().unwrap();
            let local = SocketAddr::new(address, 0);
            let listener = TcpListener::bind(local).unwrap();
            let peer = listener.local_addr().unwrap();
            let client = TcpStream::connect(peer).unwrap();
            let (_server, source) = listener.accept().unwrap();
            assert_eq!(source, client.local_addr().unwrap());
            let expected = std::env::current_exe().unwrap().canonicalize().unwrap();
            let owner = find(NetworkKind::Tcp, source, Some(peer)).unwrap();
            assert_eq!(
                Path::new(&owner.path.unwrap()).canonicalize().unwrap(),
                expected
            );
            assert!(find(NetworkKind::Tcp, source, Some(local)).is_none());

            let udp = UdpSocket::bind(local).unwrap();
            udp.connect(peer).unwrap();
            udp.send(b"test").unwrap();
            let owner = find(NetworkKind::Udp, udp.local_addr().unwrap(), Some(peer)).unwrap();
            assert_eq!(
                Path::new(&owner.path.unwrap()).canonicalize().unwrap(),
                expected
            );
        }
    }
}
