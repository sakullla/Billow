use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::task::{Context, Poll};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn enable_option(socket: &Socket, level: libc::c_int, option: libc::c_int) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    // SAFETY: the option reads one initialized integer and does not retain it.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&enabled as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if status == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn socket(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn allow_transparent(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    enable_option(socket, libc::SOL_IP, libc::IP_TRANSPARENT)?;
    if addr.is_ipv6() {
        enable_option(socket, libc::SOL_IPV6, libc::IPV6_TRANSPARENT)?;
    }
    Ok(())
}

pub(super) fn bind_tcp(addr: SocketAddr, tproxy: bool) -> io::Result<TcpListener> {
    let socket = socket(addr, Type::STREAM, Protocol::TCP)?;
    socket.set_reuse_address(true)?;
    if tproxy {
        allow_transparent(&socket, addr)?;
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(super) fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = socket(addr, Type::DGRAM, Protocol::UDP)?;
    allow_transparent(&socket, addr)?;
    enable_option(&socket, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?;
    let _ = enable_option(&socket, libc::SOL_IP, libc::IP_RECVTOS);
    if addr.is_ipv6() {
        enable_option(&socket, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
        let _ = enable_option(&socket, libc::SOL_IPV6, libc::IPV6_RECVTCLASS);
    }
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

pub(super) fn tcp_target(
    stream: &TcpStream,
    listener: SocketAddr,
    tproxy: bool,
) -> io::Result<SocketAddr> {
    let local = stream.local_addr()?;
    let target = if tproxy {
        canonical_addr(local)
    } else {
        let (level, option) = if local.ip().to_canonical().is_ipv4() {
            (libc::SOL_IP, libc::SO_ORIGINAL_DST)
        } else {
            (libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST)
        };
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = size_of_val(&address) as libc::socklen_t;
        // SAFETY: address is writable for length bytes and length is writable.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                level,
                option,
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut length,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        storage_address(&address, length)?
    };
    validate_target(target, listener)
}

pub(super) fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(addr) = addr {
        if let Some(ip) = addr.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), addr.port());
        }
    }
    addr
}

pub(super) struct Datagram {
    pub size: usize,
    pub peer: SocketAddr,
    pub target: SocketAddr,
    pub dscp: Option<u8>,
}

pub(super) fn poll_udp(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    bytes: &mut [u8],
) -> Poll<io::Result<Datagram>> {
    loop {
        match socket.poll_recv_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        match socket.try_io(Interest::READABLE, || recv_udp(socket, bytes)) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            result => return Poll::Ready(result),
        }
    }
}

fn recv_udp(socket: &UdpSocket, bytes: &mut [u8]) -> io::Result<Datagram> {
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    // usize ensures the control buffer has cmsghdr alignment on Linux.
    let mut control = [0usize; 24];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&mut address as *mut libc::sockaddr_storage).cast();
    message.msg_namelen = size_of_val(&address) as libc::socklen_t;
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: message points to valid writable address, payload and control buffers.
    let size = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
    if size == -1 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || message.msg_controllen as usize > size_of_val(&control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated transparent datagram",
        ));
    }

    let mut target = None;
    let mut dscp = None;
    // SAFETY: recvmsg filled the aligned control buffer. Validate each
    // payload length against that buffer before decoding it.
    unsafe {
        let end = message
            .msg_control
            .cast::<u8>()
            .add(message.msg_controllen as usize);
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while let Some(cmsg) = header.as_ref() {
            let start = libc::CMSG_DATA(header);
            let length = (cmsg.cmsg_len as usize).checked_sub(libc::CMSG_LEN(0) as usize);
            if start > end || length.is_none_or(|len| len > end.offset_from(start) as usize) {
                break;
            }
            let data = std::slice::from_raw_parts(start, length.unwrap_or_default());
            match (cmsg.cmsg_level, cmsg.cmsg_type) {
                (libc::SOL_IP, libc::IP_ORIGDSTADDR) | (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR) => {
                    target = decode_address(data);
                }
                (libc::SOL_IP, libc::IP_TOS) => dscp = data.first().map(|tos| tos >> 2),
                (libc::SOL_IPV6, libc::IPV6_TCLASS) => {
                    dscp = data
                        .get(..4)
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(|value| (u32::from_ne_bytes(value) as u8) >> 2);
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    let target = target.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing original UDP destination",
        )
    })?;
    Ok(Datagram {
        size: size as usize,
        peer: storage_address(&address, message.msg_namelen)?,
        target: validate_target(target, socket.local_addr()?)?,
        dscp,
    })
}

pub(super) async fn udp_reply(
    source: SocketAddr,
    peer: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let socket = socket(source, Type::DGRAM, Protocol::UDP)?;
    allow_transparent(&socket, source)?;
    socket.set_reuse_address(true)?;
    socket.bind(&source.into())?;
    UdpSocket::from_std(socket.into())?
        .send_to(payload, peer)
        .await?;
    Ok(())
}

fn storage_address(
    address: &libc::sockaddr_storage,
    length: libc::socklen_t,
) -> io::Result<SocketAddr> {
    let length = length as usize;
    if length > size_of_val(address) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: address is initialized and length was checked against its size.
    let data = unsafe {
        std::slice::from_raw_parts((address as *const libc::sockaddr_storage).cast(), length)
    };
    decode_address(data).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn decode_address(data: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(data.get(..2)?.try_into().ok()?);
    match libc::c_int::from(family) {
        libc::AF_INET if data.len() >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: the family and length match sockaddr_in; ancillary data
            // need not be naturally aligned.
            let addr = unsafe { data.as_ptr().cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::new(ip.into(), u16::from_be(addr.sin_port)))
        }
        libc::AF_INET6 if data.len() >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: the family and length match sockaddr_in6.
            let addr = unsafe { data.as_ptr().cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            Some(match ip.to_ipv4_mapped() {
                Some(ip) => SocketAddr::new(ip.into(), port),
                None => SocketAddrV6::new(ip, port, 0, addr.sin6_scope_id).into(),
            })
        }
        _ => None,
    }
}

fn validate_target(target: SocketAddr, listener: SocketAddr) -> io::Result<SocketAddr> {
    let addr = target.ip();
    if addr.is_unspecified()
        || target.port() == 0
        || (target.port() == listener.port()
            && (addr == listener.ip().to_canonical()
                || listener.ip().is_unspecified() && (addr.is_loopback() || local_ip(addr))))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "original destination is the transparent listener",
        ));
    }
    Ok(target)
}

fn local_ip(target: IpAddr) -> bool {
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs owns the returned list until freeifaddrs. Each
    // non-null address has its native size for the recorded family.
    unsafe {
        if libc::getifaddrs(&mut list) == -1 {
            return true;
        }
        let mut next = list;
        let mut found = false;
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let Some(address) = entry.ifa_addr.as_ref() else {
                continue;
            };
            let length = match libc::c_int::from(address.sa_family) {
                libc::AF_INET => size_of::<libc::sockaddr_in>(),
                libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
                _ => continue,
            };
            let bytes = std::slice::from_raw_parts(entry.ifa_addr.cast(), length);
            if decode_address(bytes).is_some_and(|addr| addr.ip() == target) {
                found = true;
                break;
            }
        }
        libc::freeifaddrs(list);
        found
    }
}
