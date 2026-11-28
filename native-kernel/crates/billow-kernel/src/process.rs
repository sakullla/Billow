use std::net::IpAddr;

use crate::config::NetworkKind;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FindProcessMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl FindProcessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Always => "always",
            Self::Off => "off",
        }
    }
}

pub(crate) async fn find(network: Option<NetworkKind>, ip: Option<IpAddr>, port: u16) -> Option<String> {
    #[cfg(windows)]
    {
        let (network, ip) = (network?, ip?.to_canonical());
        if port == 0 || ip.is_unspecified() { return None; }
        static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let permit = LOOKUPS.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            windows::find(network, ip, port)
        }).await.ok().flatten()
    }
    #[cfg(not(windows))]
    {
        let _ = (network, ip, port);
        None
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
