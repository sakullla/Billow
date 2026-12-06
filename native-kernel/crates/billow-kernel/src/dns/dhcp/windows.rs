use std::collections::HashSet;
use std::ffi::CStr;
use std::io;
use std::net::SocketAddr;
use std::ptr::{null, null_mut};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::Dhcp::{
    DhcpCApiCleanup, DhcpCApiInitialize, DhcpRequestParams, DHCPAPI_PARAMS, DHCPCAPI_PARAMS_ARRAY,
    DHCPCAPI_REQUEST_SYNCHRONOUS, OPTION_DOMAIN_NAME_SERVERS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::AF_INET;

use super::{append_resolvers, Link};
use crate::dns::system::windows::{socket_address, visit_adapters};

pub(super) fn read_link(interface: &str) -> io::Result<Link> {
    let index = crate::outbound::windows_interface_index(interface)?;
    let mut link = None;
    visit_adapters(AF_INET.into(), 0, |adapter| {
        // SAFETY: the IPv4 index is the active member of the Win32 record's
        // first union. The visitor keeps its complete snapshot alive.
        if unsafe { adapter.Anonymous1.Anonymous.IfIndex } == index {
            link = adapter_link(adapter);
        }
    })?;
    link.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "interface has no active IPv4 address",
        )
    })
}

fn adapter_link(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<Link> {
    if adapter.OperStatus != IfOperStatusUp || adapter.AdapterName.is_null() {
        return None;
    }
    // SAFETY: both the name and linked unicast records belong to the live
    // GetAdaptersAddresses snapshot visited by the caller.
    unsafe {
        let id = CStr::from_ptr(adapter.AdapterName.cast()).to_str().ok()?;
        let adapter_id = uuid::Uuid::parse_str(id).ok()?.braced().to_string();
        let mut node = adapter.FirstUnicastAddress;
        let address = loop {
            let unicast = node.as_ref()?;
            if let Some(SocketAddr::V4(addr)) = socket_address(&unicast.Address) {
                if !addr.ip().is_unspecified() && !addr.ip().is_loopback() {
                    break *addr.ip();
                }
            }
            node = unicast.Next;
        };
        let guid = adapter.NetworkGuid;
        Some(Link {
            index: adapter.Anonymous1.Anonymous.IfIndex,
            address,
            adapter_id,
            network_id: uuid::Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4),
            dhcp_server: match socket_address(&adapter.Dhcpv4Server) {
                Some(SocketAddr::V4(server)) => Some(*server.ip()),
                _ => None,
            },
        })
    }
}

const MAX_DISCOVERIES: usize = 4;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
static ACTIVE_DISCOVERIES: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

struct DiscoverySlot(String);

impl DiscoverySlot {
    fn reserve(adapter: &str) -> io::Result<Self> {
        let mut active = ACTIVE_DISCOVERIES
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if active.len() >= MAX_DISCOVERIES || !active.insert(adapter.to_owned()) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Windows DHCP discovery is busy",
            ));
        }
        Ok(Self(adapter.to_owned()))
    }
}

impl Drop for DiscoverySlot {
    fn drop(&mut self) {
        ACTIVE_DISCOVERIES
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.0);
    }
}

pub(super) async fn discover(_: &str, link: &Link) -> io::Result<Vec<SocketAddr>> {
    run_discovery(&link.adapter_id, DISCOVERY_TIMEOUT, request_dns_option).await
}

async fn run_discovery(
    adapter: &str,
    timeout: Duration,
    request: impl FnOnce(&str) -> io::Result<Vec<SocketAddr>> + Send + 'static,
) -> io::Result<Vec<SocketAddr>> {
    let slot = DiscoverySlot::reserve(adapter)?;
    let (sender, receiver) = oneshot::channel();
    // DhcpRequestParams can block for up to two minutes. A detached thread
    // permits the query and Tokio runtime to stop independently. The slot
    // stays occupied until the SDK call returns, even after reload or timeout.
    std::thread::Builder::new()
        .name("billow-dhcp".into())
        .spawn(move || {
            let result = request(&slot.0);
            drop(slot);
            let _ = sender.send(result);
        })?;
    match tokio::time::timeout(timeout, receiver).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(io::Error::other("Windows DHCP discovery worker stopped")),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows DHCP discovery timed out",
        )),
    }
}

static SDK_USERS: Mutex<usize> = Mutex::new(0);

struct DhcpApi;

impl DhcpApi {
    fn open() -> io::Result<Self> {
        let mut users = SDK_USERS.lock().unwrap_or_else(|error| error.into_inner());
        if *users == 0 {
            let mut version = 0;
            // SAFETY: version is writable for the call. A failed initialization
            // does not produce a guard and must not be cleaned up.
            let status = unsafe { DhcpCApiInitialize(&mut version) };
            if status != NO_ERROR {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
        }
        *users += 1;
        Ok(Self)
    }
}

impl Drop for DhcpApi {
    fn drop(&mut self) {
        let mut users = SDK_USERS.lock().unwrap_or_else(|error| error.into_inner());
        *users -= 1;
        if *users == 0 {
            // SAFETY: initialization succeeded and no other request holds the SDK.
            unsafe { DhcpCApiCleanup() };
        }
    }
}

fn request_dns_option(adapter: &str) -> io::Result<Vec<SocketAddr>> {
    let _sdk = DhcpApi::open()?;
    let name: Vec<_> = adapter.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0; 1024];
    for _ in 0..3 {
        let mut parameter = DHCPAPI_PARAMS {
            OptionId: OPTION_DOMAIN_NAME_SERVERS,
            ..Default::default()
        };
        let receive = DHCPCAPI_PARAMS_ARRAY {
            nParams: 1,
            Params: &mut parameter,
        };
        let mut size = buffer.len() as u32;
        // SAFETY: all pointer arguments are null or owned buffers valid for
        // this synchronous request. A returned option is copied before freeing
        // or resizing the output buffer.
        let status = unsafe {
            DhcpRequestParams(
                DHCPCAPI_REQUEST_SYNCHRONOUS,
                null_mut(),
                name.as_ptr(),
                null_mut(),
                DHCPCAPI_PARAMS_ARRAY::default(),
                receive,
                buffer.as_mut_ptr(),
                &mut size,
                null(),
            )
        };
        match status {
            NO_ERROR => {
                let written = buffer.get(..size as usize).ok_or_else(invalid_option)?;
                return read_option(written, parameter);
            }
            ERROR_MORE_DATA if (buffer.len() + 1..=65_536).contains(&(size as usize)) => {
                buffer.resize(size as usize, 0);
            }
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_MORE_DATA as i32))
}

fn invalid_option() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid DNS option from Windows DHCP",
    )
}

fn read_option(buffer: &[u8], parameter: DHCPAPI_PARAMS) -> io::Result<Vec<SocketAddr>> {
    let mut result = Vec::new();
    if parameter.nBytesData > 0 {
        let offset = parameter
            .Data
            .addr()
            .checked_sub(buffer.as_ptr().addr())
            .ok_or_else(invalid_option)?;
        let length = offset
            .checked_add(parameter.nBytesData as usize)
            .ok_or_else(invalid_option)?;
        let payload = buffer.get(offset..length).ok_or_else(invalid_option)?;
        append_resolvers(payload, &mut result).ok_or_else(invalid_option)?;
    }
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Windows DHCP returned no usable DNS option",
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_dns_sdk_dns_option_must_be_inside_the_returned_buffer() {
        let mut buffer = [0, 192, 0, 2, 53, 192, 0, 2, 53, 192, 0, 2, 54, 0];
        let parameter = DHCPAPI_PARAMS {
            OptionId: OPTION_DOMAIN_NAME_SERVERS,
            Data: buffer.as_mut_ptr().wrapping_add(1),
            nBytesData: 12,
            ..Default::default()
        };
        assert_eq!(
            read_option(&buffer, parameter).unwrap(),
            [([192, 0, 2, 53], 53).into(), ([192, 0, 2, 54], 53).into()]
        );
        for (offset, length) in [(0, 0), (1, 7), (8, 8), (14, 4)] {
            let invalid = DHCPAPI_PARAMS {
                Data: buffer.as_mut_ptr().wrapping_add(offset),
                nBytesData: length,
                ..parameter
            };
            assert!(read_option(&buffer, invalid).is_err(), "{offset} {length}");
        }
    }

    #[tokio::test]
    async fn windows_dns_timed_out_request_keeps_the_adapter_slot_until_the_worker_finishes() {
        let adapter = "test-adapter";
        let (release, hold) = std::sync::mpsc::channel();
        let pending = run_discovery(adapter, Duration::from_millis(10), move |_| {
            hold.recv().unwrap();
            Ok(Vec::new())
        })
        .await;
        assert_eq!(pending.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let busy = run_discovery(adapter, Duration::from_secs(1), |_| unreachable!()).await;
        assert_eq!(busy.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let remaining: Vec<_> = (1..MAX_DISCOVERIES)
            .map(|index| {
                DiscoverySlot::reserve(&format!("test-adapter-{index}"))
                    .ok()
                    .unwrap()
            })
            .collect();
        assert!(matches!(
            DiscoverySlot::reserve("test-other-adapter"),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(remaining);
        release.send(()).unwrap();
        let new = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match run_discovery(adapter, Duration::from_secs(1), |_| {
                    Ok(vec![([192, 0, 2, 53], 53).into()])
                })
                .await
                {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    result => break result.unwrap(),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(new, [([192, 0, 2, 53], 53).into()]);
    }

    #[tokio::test]
    async fn windows_dns_missing_windows_adapter_leaves_the_configured_dns_alternative_usable() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alternate = socket.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (size, from) = socket.recv_from(&mut buffer).await.unwrap();
            let mut reply = buffer[..size].to_vec();
            reply[2] |= 0x80;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]);
            socket.send_to(&reply, from).await.unwrap();
        });
        let yaml = serde_json::json!({
            "mixed-port": 0,
            "dns": {
                "enable": true,
                "nameserver": ["dhcp://Billow test adapter which does not exist", format!("udp://{alternate}")],
            },
        }).to_string();
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(&yaml, None, crate::Limits::default()).unwrap();
        let reply = kernel
            .dns()
            .unwrap()
            .query_json("fallback.test", 1)
            .await
            .unwrap();
        assert_eq!(reply["Answer"][0]["data"], "192.0.2.53", "{reply}");
        peer.await.unwrap();
        kernel.stop().unwrap();
    }

    #[tokio::test]
    #[ignore = "uses the Windows runner's live DHCP lease"]
    async fn windows_dns_dhcp_lease_can_resolve_through_the_named_adapter() {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceLuidToAlias, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_DHCP_ENABLED,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IF_MAX_STRING_SIZE;

        let mut active = None;
        visit_adapters(AF_INET.into(), GAA_FLAG_INCLUDE_GATEWAYS, |adapter| {
            // SAFETY: the adapter records and LUID are provided by the
            // running system for the life of this visitor.
            if active.is_some()
                || adapter.FirstGatewayAddress.is_null()
                || unsafe { adapter.Anonymous2.Flags } & IP_ADAPTER_DHCP_ENABLED == 0
                || adapter_link(adapter).is_none_or(|link| link.dhcp_server.is_none())
            {
                return;
            }
            let mut alias = [0; IF_MAX_STRING_SIZE as usize + 1];
            let status = unsafe {
                ConvertInterfaceLuidToAlias(&adapter.Luid, alias.as_mut_ptr(), alias.len())
            };
            if status == NO_ERROR {
                if let Some(end) = alias.iter().position(|&word| word == 0) {
                    active = String::from_utf16(&alias[..end]).ok();
                }
            }
        })
        .unwrap();
        let Some(interface) = active else {
            eprintln!("Windows DHCP live check skipped: no active IPv4 DHCP lease with a gateway");
            return;
        };
        let yaml = serde_json::json!({
            "mixed-port": 0,
            "dns": {
                "enable": true,
                "nameserver": [format!("dhcp://{interface}")],
            },
        })
        .to_string();
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(&yaml, None, crate::Limits::default()).unwrap();
        let dns = kernel.dns().unwrap();
        for name in ["example.com", "example.net"] {
            let response = dns
                .query_json(name, 1)
                .await
                .expect("query through the Windows DHCP-provided nameserver");
            assert_eq!(response["Status"], 0, "{response}");
            assert!(response["Answer"]
                .as_array()
                .is_some_and(|answers| !answers.is_empty()));
            dns.change_resolvers();
        }
        kernel.stop().unwrap();
        eprintln!("Windows DHCP live check passed through the configured adapter");
    }
}
