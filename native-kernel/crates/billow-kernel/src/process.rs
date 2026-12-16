use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::config::NetworkKind;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum FindProcessMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl FindProcessMode {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        [Self::Strict, Self::Always, Self::Off]
            .into_iter()
            .find(|mode| value.eq_ignore_ascii_case(mode.as_str()))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Always => "always",
            Self::Off => "off",
        }
    }
}

/// Shared by the listener and DNS routing paths of one configuration generation.
pub(crate) struct LiveProcessMode(AtomicU8);

impl LiveProcessMode {
    pub(crate) fn new(mode: FindProcessMode) -> Self {
        Self(AtomicU8::new(mode as u8))
    }

    pub(crate) fn get(&self) -> FindProcessMode {
        match self.0.load(Ordering::Relaxed) {
            n if n == FindProcessMode::Always as u8 => FindProcessMode::Always,
            n if n == FindProcessMode::Off as u8 => FindProcessMode::Off,
            _ => FindProcessMode::Strict,
        }
    }

    pub(crate) fn set(&self, mode: FindProcessMode) {
        self.0.store(mode as u8, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct Owner {
    pub name: Option<String>,
    pub path: Option<String>,
    pub uid: Option<u32>,
}

/// A result observed on one UDP flow, including an unsuccessful OS lookup.
pub(crate) struct OwnerObservation {
    at: tokio::time::Instant,
    owner: Owner,
}

impl OwnerObservation {
    pub(crate) fn from_target(target: &crate::rules::Target) -> Option<Self> {
        target.process_checked.then(|| Self {
            at: tokio::time::Instant::now(),
            owner: Owner {
                name: target.process_name.clone(),
                path: target.process_path.clone(),
                uid: target.uid,
            },
        })
    }

    pub(crate) fn recent(&self) -> Option<&Owner> {
        (self.at.elapsed() < std::time::Duration::from_secs(2)).then_some(&self.owner)
    }
}

pub(crate) fn available() -> bool {
    #[cfg(target_os = "android")]
    { return android::address().is_some(); }
    #[cfg(target_os = "macos")]
    { return macos::available(); }
    #[cfg(not(any(target_os = "android", target_os = "macos")))]
    { cfg!(any(windows, target_os = "linux")) }
}

pub(crate) async fn find(network: Option<NetworkKind>, ip: Option<IpAddr>, port: u16, peer: Option<SocketAddr>) -> Option<Owner> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos", target_os = "android"))]
    {
        let (network, ip) = (network?, ip?.to_canonical());
        if port == 0 || ip.is_unspecified() { return None; }
        let source = SocketAddr::new(ip, port);
        #[cfg(target_os = "android")]
        let peer = Some(peer?);
        static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let permit = LOOKUPS.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            find_blocking(network, source, peer)
        }).await.ok().flatten()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos", target_os = "android")))]
    {
        let _ = (network, ip, port, peer);
        None
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos", target_os = "android"))]
fn find_blocking(network: NetworkKind, source: SocketAddr, peer: Option<SocketAddr>) -> Option<Owner> {
    #[cfg(target_os = "macos")]
    {
        macos::find(network, source, peer)
    }
    #[cfg(target_os = "linux")]
    {
        linux::find(network, source, peer)
    }
    #[cfg(windows)]
    {
        let _ = peer;
        let path = windows::find(network, source.ip(), source.port())?;
        let name = std::path::Path::new(&path).file_name().map(|name| name.to_string_lossy().into_owned());
        Some(Owner { name, path: Some(path), uid: None })
    }
    #[cfg(target_os = "android")]
    {
        android::query(network, source, peer?)
    }
}

#[cfg(target_os = "android")]
mod android {
    use super::*;
    use std::io::{Read, Write};
    use std::os::android::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
    use std::sync::OnceLock;
    use std::time::Duration;

    pub(super) fn address() -> Option<&'static UnixAddr> {
        static ADDRESS: OnceLock<Option<UnixAddr>> = OnceLock::new();
        ADDRESS.get_or_init(|| {
            let name = std::env::var("BILLOW_ANDROID_PROCESS_SOCKET").ok()?;
            UnixAddr::from_abstract_name(name.as_bytes()).ok()
        }).as_ref()
    }

    pub(super) fn query(network: NetworkKind, source: SocketAddr, peer: SocketAddr) -> Option<Owner> {
        let mut socket = UnixStream::connect_addr(address()?).ok()?;
        let timeout = Some(Duration::from_millis(100));
        socket.set_read_timeout(timeout).ok()?;
        socket.set_write_timeout(timeout).ok()?;
        let protocol = if network == NetworkKind::Tcp { 6 } else { 17 };
        writeln!(&mut socket, "{protocol} {} {} {} {}", source.ip(), source.port(), peer.ip().to_canonical(), peer.port()).ok()?;
        let mut answer = String::new();
        socket.take(512).read_to_string(&mut answer).ok()?;
        let (uid, package) = answer.strip_suffix('\n')?.split_once('\t')?;
        let uid = uid.parse::<u32>().ok()?;
        Some(Owner { name: (!package.is_empty()).then(|| package.to_owned()), path: None, uid: Some(uid) })
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;

    type Table = unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(table: *mut c_void, size: *mut u32, sort: i32, family: u32, class: u32, reserved: u32) -> u32;
        fn GetExtendedUdpTable(table: *mut c_void, size: *mut u32, sort: i32, family: u32, class: u32, reserved: u32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn QueryFullProcessImageNameW(handle: *mut c_void, flags: u32, path: *mut u16, size: *mut u32) -> i32;
    }

    pub(super) fn find(network: NetworkKind, ip: IpAddr, port: u16) -> Option<String> {
        let tcp = network == NetworkKind::Tcp;
        let (family, address_len, row_len, state, local_port, pid_offset) = match (ip.is_ipv4(), tcp) {
            (true, true) => (2, 4, 24, Some(0), 8, 20),
            (true, false) => (2, 4, 12, None, 4, 8),
            (false, true) => (23, 16, 56, Some(48), 20, 52),
            (false, false) => (23, 16, 28, None, 20, 24),
        };
        let table = if tcp { GetExtendedTcpTable as Table } else { GetExtendedUdpTable as Table };
        let class = if tcp { 4 } else { 1 }; // TCP_TABLE_OWNER_PID_CONNECTIONS / UDP_TABLE_OWNER_PID
        let rows = read_table(table, family, class)?;
        let (source, address_offset) = match ip {
            IpAddr::V4(address) => {
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&address.octets());
                (bytes, if tcp { 4 } else { 0 })
            }
            IpAddr::V6(address) => (address.octets(), 0),
        };
        let read_dword = |bytes: &[u8]| u32::from_ne_bytes(bytes[..4].try_into().expect("DWORD"));
        let mut exact = None;
        let mut wildcard = None;
        let (mut exact_ambiguous, mut wildcard_ambiguous) = (false, false);
        for row in rows[4..].chunks_exact(row_len).take(read_dword(&rows) as usize) {
            if u16::from_be_bytes([row[local_port], row[local_port + 1]]) != port
                || state.is_some_and(|offset| !matches!(read_dword(&row[offset..]), 3..=5))
            {
                continue;
            }
            let address = &row[address_offset..address_offset + address_len];
            let pid = read_dword(&row[pid_offset..]);
            let (owner, ambiguous) = if address == &source[..address_len] {
                (&mut exact, &mut exact_ambiguous)
            } else if !tcp && address.iter().all(|byte| *byte == 0) {
                (&mut wildcard, &mut wildcard_ambiguous)
            } else {
                continue;
            };
            *ambiguous |= owner.replace(pid).is_some_and(|previous| previous != pid);
        }
        let pid = if exact.is_some() { (!exact_ambiguous).then_some(exact).flatten() }
            else { (!wildcard_ambiguous).then_some(wildcard).flatten() }?;
        image_path(pid)
    }

    fn read_table(table: Table, family: u32, class: u32) -> Option<Vec<u8>> {
        let mut size = 0;
        let mut data: Vec<u8> = Vec::new();
        for _ in 0..3 {
            let ptr = if data.is_empty() { std::ptr::null_mut() } else { data.as_mut_ptr().cast() };
            match unsafe { table(ptr, &mut size, 0, family, class, 0) } {
                0 if data.len() >= 4 => return Some(data),
                122 if (4..=8 * 1024 * 1024).contains(&size) => data.resize(size as usize, 0),
                _ => return None,
            }
        }
        None
    }

    fn image_path(pid: u32) -> Option<String> {
        if pid == 4 { return Some(":System".into()); }
        let handle = unsafe { OpenProcess(0x1000, 0, pid) }; // PROCESS_QUERY_LIMITED_INFORMATION
        if handle.is_null() { return None; }
        let mut path = vec![0u16; 512];
        let mut length = path.len() as u32;
        let mut ok = unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length) };
        if ok == 0 && std::io::Error::last_os_error().raw_os_error() == Some(122) {
            path.resize(32_768, 0);
            length = path.len() as u32;
            ok = unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length) };
        }
        unsafe { CloseHandle(handle); }
        (ok != 0).then(|| String::from_utf16_lossy(&path[..length as usize]))
    }
}

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod transfer_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::process::{Command, Stdio};

    async fn transfer(network: NetworkKind, fd: OwnedFd, source: SocketAddr, peer: SocketAddr) {
        let identify = || find(Some(network), Some(source.ip()), source.port(), Some(peer));
        let parent = identify().await.unwrap().path.unwrap();
        assert_eq!(
            Path::new(&parent).canonicalize().unwrap(),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );

        // A helper now owns the same open socket. Both endpoint addresses stay fixed.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::from(fd))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let owner = identify().await;
        let _ = child.kill();
        child.wait().unwrap();
        let actual = owner
            .and_then(|o| o.path)
            .map(|p| std::fs::canonicalize(p).unwrap());
        assert_eq!(actual, Some(Path::new("/bin/cat").canonicalize().unwrap()));
    }

    #[tokio::test]
    async fn identifies_new_holder_of_udp_socket() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(peer).unwrap();
        let source = client.local_addr().unwrap();
        transfer(NetworkKind::Udp, client.into(), source, peer).await;
    }

    #[tokio::test]
    async fn identifies_new_holder_of_tcp_socket() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = server.local_addr().unwrap();
        let client = TcpStream::connect(peer).unwrap();
        let source = client.local_addr().unwrap();
        transfer(NetworkKind::Tcp, client.into(), source, peer).await;
    }
}
