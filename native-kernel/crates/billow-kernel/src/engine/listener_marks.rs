use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tracing::warn;

use super::{InboundListeners, StartError};

const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

pub(super) fn set_mark(socket: &Socket, mark: u32) -> io::Result<()> {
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

pub(super) fn socket(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    mark: u32,
) -> io::Result<Option<Socket>> {
    if !SUPPORTED || mark == 0 {
        return Ok(None);
    }
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    set_mark(&socket, mark)?;
    Ok(Some(socket))
}

/// Reused sockets keep the bound port and established TCP connections. Restore
/// every changed mark if staging another socket or applying the TUN config fails.
#[derive(Default)]
pub(super) struct PendingMarks<'a>(Vec<(SockRef<'a>, u32)>);

impl<'a> PendingMarks<'a> {
    pub(super) fn stage(
        previous: Option<&'a InboundListeners>,
        next: &InboundListeners,
    ) -> Result<Self, StartError> {
        let mut pending = Self::default();
        let Some(previous) = previous.filter(|_| SUPPORTED) else {
            return Ok(pending);
        };
        for (socket, old) in &previous.tcp {
            if let Some((_, new)) = next
                .tcp
                .iter()
                .find(|(other, _)| Arc::ptr_eq(other, socket))
            {
                pending.update(&socket.socket, new.addr, old.routing_mark, new.routing_mark)?;
            }
        }
        for old in &previous.udp {
            if let Some(new) = next
                .udp
                .iter()
                .find(|new| Arc::ptr_eq(&old.socket, &new.socket))
            {
                pending.update(
                    &old.socket.socket,
                    new.entry.addr,
                    old.entry.routing_mark,
                    new.entry.routing_mark,
                )?;
            }
        }
        Ok(pending)
    }

    fn update<S>(
        &mut self,
        socket: &'a S,
        addr: SocketAddr,
        old: u32,
        new: u32,
    ) -> Result<(), StartError>
    where
        SockRef<'a>: From<&'a S>,
    {
        if old != new {
            let socket = SockRef::from(socket);
            set_mark(&socket, new).map_err(|error| StartError::Bind {
                addr,
                source: Arc::new(error),
            })?;
            self.0.push((socket, old));
        }
        Ok(())
    }

    pub(super) fn commit(mut self) {
        self.0.clear();
    }
}

impl Drop for PendingMarks<'_> {
    fn drop(&mut self) {
        for (socket, mark) in self.0.drain(..).rev() {
            if let Err(error) = set_mark(&socket, mark) {
                warn!(%error, "failed to restore the inbound routing mark");
            }
        }
    }
}
