use std::io;
use std::net::{SocketAddr, TcpListener};

use socket2::{Domain, Protocol, Socket, Type};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub fast_open: bool,
    pub multipath: bool,
}

pub(crate) fn bind(addr: SocketAddr, mark: u32, options: Options) -> io::Result<TcpListener> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if options.multipath {
        match bind_socket(
            addr,
            mark,
            options.fast_open,
            Protocol::from(libc::IPPROTO_MPTCP),
        ) {
            Ok(listener) => return Ok(listener),
            Err(error) => {
                tracing::warn!(%addr, %error, "inbound MPTCP unavailable, retrying with TCP");
            }
        }
    }
    if options.fast_open || (mark != 0 && MARK_SUPPORTED) || (addr.is_ipv6() && addr.ip().is_unspecified()) {
        bind_socket(addr, mark, options.fast_open, Protocol::TCP)
    } else {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

const BACKLOG: i32 = 128;
pub(crate) const MARK_SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

pub(crate) fn set_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return socket
        .set_mark(mark)
        .map_err(|error| io::Error::new(error.kind(), format!("routing-mark: {error}")));

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, mark);
        Ok(())
    }
}

fn bind_socket(
    addr: SocketAddr,
    mark: u32,
    fast_open: bool,
    protocol: Protocol,
) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(protocol))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    if mark != 0 {
        set_mark(&socket, mark)?;
    }
    let backlog = if fast_open {
        let backlog = fast_open_backlog();
        set_fast_open_before_listen(&socket, backlog)?;
        backlog
    } else {
        BACKLOG
    };
    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    #[cfg(target_vendor = "apple")]
    if fast_open {
        // Darwin accepts TCP_FASTOPEN only after the socket is listening.
        tcp_option(&socket, libc::TCP_FASTOPEN, 1, "TCP_FASTOPEN")?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn fast_open_backlog() -> i32 {
    static BACKLOG_LIMIT: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *BACKLOG_LIMIT.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/net/core/somaxconn")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .filter(|&value| value > 0)
            .unwrap_or(BACKLOG)
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn fast_open_backlog() -> i32 {
    BACKLOG
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
fn set_fast_open_before_listen(socket: &Socket, backlog: i32) -> io::Result<()> {
    tcp_option(socket, libc::TCP_FASTOPEN, backlog, "TCP_FASTOPEN")
}

#[cfg(target_vendor = "apple")]
fn set_fast_open_before_listen(socket: &Socket, _backlog: i32) -> io::Result<()> {
    const TCP_FASTOPEN_FORCE_ENABLE: libc::c_int = 0x218;
    tcp_option(
        socket,
        TCP_FASTOPEN_FORCE_ENABLE,
        1,
        "TCP_FASTOPEN_FORCE_ENABLE",
    )
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple"
))]
fn tcp_option(
    socket: &Socket,
    option: libc::c_int,
    value: libc::c_int,
    name: &str,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: value supplies the integer operand for the given TCP socket option.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        return Ok(());
    }
    Err(fast_open_error(name, io::Error::last_os_error()))
}

#[cfg(windows)]
fn set_fast_open_before_listen(socket: &Socket, _backlog: i32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, WSAGetLastError, IPPROTO_TCP};
    // WinSock ws2ipdef.h defines TCP_FASTOPEN as 15.
    const TCP_FASTOPEN: i32 = 15;
    let enabled: i32 = 1;
    // SAFETY: enabled supplies the WinSock integer operand for TCP_FASTOPEN.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_TCP,
            TCP_FASTOPEN,
            std::ptr::from_ref(&enabled).cast(),
            std::mem::size_of_val(&enabled) as i32,
        )
    };
    if result == 0 {
        return Ok(());
    }
    Err(fast_open_error(
        "TCP_FASTOPEN",
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() }),
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple",
    windows
)))]
fn set_fast_open_before_listen(_socket: &Socket, _backlog: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "inbound-tfo is unsupported on this platform",
    ))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple",
    windows
))]
fn fast_open_error(option: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("inbound-tfo: {option}: {error}"))
}
