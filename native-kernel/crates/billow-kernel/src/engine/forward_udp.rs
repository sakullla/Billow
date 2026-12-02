use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use super::{route_udp, ExtraInbound, InboundKind, InboundListeners, StartError, UdpSource};

pub(super) struct Listener {
    pub socket: Arc<UdpSocket>,
    pub entry: Arc<ExtraInbound>,
}

pub(super) struct Packet {
    pub payload: Vec<u8>,
    _capacity: OwnedSemaphorePermit,
}

pub(super) fn bind(addr: SocketAddr) -> Result<UdpSocket, StartError> {
    std::net::UdpSocket::bind(addr)
        .and_then(|socket| {
            socket.set_nonblocking(true)?;
            UdpSocket::from_std(socket)
        })
        .map_err(|source| StartError::Bind {
            addr,
            source: Arc::new(source),
        })
}

pub(super) async fn serve(
    mut updates: watch::Receiver<Option<Arc<InboundListeners>>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut buffer = Vec::new();
    let capacity = Arc::new(Semaphore::new(1024 * 1024));
    loop {
        let Some(listeners) = updates.borrow_and_update().clone() else {
            return;
        };
        let max_flows = listeners.context.limits.max_sessions.min(512);
        let mut tasks = JoinSet::new();
        let mut flows: HashMap<_, (u64, mpsc::Sender<Packet>)> = HashMap::new();
        let mut generation = 0u64;
        if !listeners.forward_udp.is_empty() {
            buffer.resize(crate::outbound::udp::MAX_DATAGRAM, 0);
        }
        loop {
            let received = tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = updates.changed() => break,
                done = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Ok((key, id))) = done {
                        if flows.get(&key).is_some_and(|(active, _)| *active == id) {
                            flows.remove(&key);
                        }
                    }
                    continue;
                }
                incoming = receive(&listeners.forward_udp, &mut buffer), if !listeners.forward_udp.is_empty() => incoming,
            };
            let Ok((listener, size, peer)) = received else {
                continue;
            };
            let listener = &listeners.forward_udp[listener];
            let Ok(local) = listener.socket.local_addr() else {
                continue;
            };
            let key = (local, peer);
            let packet = || {
                let permit = capacity
                    .clone()
                    .try_acquire_many_owned(size.max(1) as u32)
                    .ok()?;
                Some(Packet {
                    payload: buffer[..size].to_vec(),
                    _capacity: permit,
                })
            };
            if let Some((_, sender)) = flows.get(&key).filter(|(_, sender)| !sender.is_closed()) {
                if let Ok(permit) = sender.try_reserve() {
                    if let Some(packet) = packet() {
                        permit.send(packet);
                    }
                }
                continue;
            }
            if tasks.len() >= max_flows {
                continue;
            }
            let session = listeners.context.clone();
            if !session.runtime.config.allows_inbound(peer.ip()) {
                continue;
            }
            let InboundKind::Forward { host, port } = &listener.entry.kind else {
                continue;
            };
            let Some(packet) = packet() else { continue };
            let (sender, queue) = mpsc::channel(8);
            let _ = sender.try_send(packet);
            generation = generation.wrapping_add(1);
            let id = generation;
            flows.insert(key, (id, sender));
            let mut source = UdpSource::Forward {
                relay: listener.socket.clone(),
                peer,
                target: crate::outbound::Target {
                    host: host.clone(),
                    port: *port,
                },
                queue,
            };
            let entry = listener.entry.clone();
            let keepalive = session.runtime.config.tcp_keepalive;
            tasks.spawn(crate::outbound::with_tcp_keepalive(keepalive, async move {
                let mut client_state = super::UdpClientState::new(session.limits.udp_idle_timeout);
                let _ = route_udp(None, &mut source, id, &session, local.port(), Some(&entry), &mut client_state).await;
                (key, id)
            }));
        }
        tasks.shutdown().await;
    }
}

async fn receive(
    listeners: &[Listener],
    bytes: &mut [u8],
) -> io::Result<(usize, usize, SocketAddr)> {
    std::future::poll_fn(|cx| {
        for (index, listener) in listeners.iter().enumerate() {
            let mut buffer = tokio::io::ReadBuf::new(bytes);
            if let std::task::Poll::Ready(result) = listener.socket.poll_recv_from(cx, &mut buffer)
            {
                return std::task::Poll::Ready(
                    result.map(|peer| (index, buffer.filled().len(), peer)),
                );
            }
        }
        std::task::Poll::Pending
    })
    .await
}
