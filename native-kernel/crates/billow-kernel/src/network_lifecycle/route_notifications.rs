//! Local route-change signals only. The monitor rechecks the effective path;
//! a notification on an unrelated interface has no effect on connections.
#[cfg(unix)]
pub(super) use unix::RouteNotifications;
#[cfg(windows)]
pub(super) use windows::RouteNotifications;

#[cfg(unix)]
mod unix {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io;
    use std::os::fd::AsRawFd;
    use tokio::io::unix::AsyncFd;

    pub(in crate::network_lifecycle) struct RouteNotifications(AsyncFd<Socket>);

    impl RouteNotifications {
        pub(in crate::network_lifecycle) fn open() -> io::Result<Self> {
            #[cfg(target_os = "macos")]
            let socket = Socket::new(Domain::from(libc::PF_ROUTE), Type::RAW, None::<Protocol>)?;
            #[cfg(target_os = "linux")]
            let socket = {
                let socket = Socket::new(
                    Domain::from(libc::AF_NETLINK),
                    Type::RAW,
                    Some(Protocol::from(libc::NETLINK_ROUTE)),
                )?;
                // The kernel assigns nl_pid; restrict events to routing, link and addresses.
                let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
                addr.nl_family = libc::AF_NETLINK as _;
                addr.nl_groups = (libc::RTMGRP_LINK
                    | libc::RTMGRP_IPV4_IFADDR
                    | libc::RTMGRP_IPV6_IFADDR
                    | libc::RTMGRP_IPV4_ROUTE
                    | libc::RTMGRP_IPV6_ROUTE) as _;
                let rc = unsafe {
                    libc::bind(
                        socket.as_raw_fd(),
                        (&raw const addr).cast(),
                        size_of_val(&addr) as _,
                    )
                };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                socket
            };
            socket.set_nonblocking(true)?;
            // AsyncFd owns the socket; its descriptor stays open and unchanged until drop.
            Ok(Self(unsafe { AsyncFd::register(socket)? }))
        }

        fn receive(&self) -> io::Result<bool> {
            let mut buf = [0u8; 4096];
            let count =
                unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_os = "macos")]
            {
                if count < 4 {
                    return Ok(false);
                }
                let kind = i32::from(buf[3]);
                if matches!(
                    kind,
                    libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_IFINFO | libc::RTM_IFINFO2
                ) {
                    return Ok(true);
                }
                if !matches!(kind, libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE)
                    || (count as usize) < size_of::<libc::rt_msghdr>()
                {
                    return Ok(false);
                }
                let header = unsafe { buf.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
                Ok(header.rtm_flags & libc::RTF_LLINFO == 0)
            }
            #[cfg(target_os = "linux")]
            Ok(count != 0)
        }

        pub(in crate::network_lifecycle) async fn changed(&self) -> io::Result<()> {
            loop {
                let mut ready = self.0.readable().await?;
                if let Ok(result) = ready.try_io(|_| self.receive()) {
                    if result? {
                        // Drain this batch without allowing a stream of changes to monopolize the runtime.
                        for _ in 0..64 {
                            if self.receive().is_err() {
                                break;
                            }
                        }
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::{ffi::c_void, io};
    use tokio::sync::Notify;

    // One desktop CLI per kernel. The callback uses static storage so shutdown
    // never frees memory still visible to an OS notification thread.
    static ROUTE_CHANGED: Notify = Notify::const_new();

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn NotifyRouteChange2(
            family: u16,
            callback: unsafe extern "system" fn(*const c_void, *const c_void, i32),
            context: *const c_void,
            initial: bool,
            handle: *mut *mut c_void,
        ) -> u32;
        fn CancelMibChangeNotify2(handle: *mut c_void) -> u32;
    }

    unsafe extern "system" fn notify(_: *const c_void, _: *const c_void, _: i32) {
        ROUTE_CHANGED.notify_one();
    }

    pub(in crate::network_lifecycle) struct RouteNotifications(usize);

    impl RouteNotifications {
        pub(in crate::network_lifecycle) fn open() -> io::Result<Self> {
            let mut handle = std::ptr::null_mut();
            let status =
                unsafe { NotifyRouteChange2(0, notify, std::ptr::null(), false, &mut handle) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            Ok(Self(handle as usize))
        }
        pub(in crate::network_lifecycle) async fn changed(&self) -> io::Result<()> {
            ROUTE_CHANGED.notified().await;
            Ok(())
        }
    }

    impl Drop for RouteNotifications {
        fn drop(&mut self) {
            unsafe {
                CancelMibChangeNotify2(self.0 as *mut c_void);
            }
        }
    }
}
