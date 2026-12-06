use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use super::{listener_marks, route_udp, ExtraInbound, InboundKind, InboundListeners, InboundSocket, StartError, UdpSource};

#[derive(Clone)]
pub(super) struct Listener {
    pub socket: Arc<InboundSocket<UdpSocket>>,
    pub entry: Arc<ExtraInbound>,
}

impl Listener {
    fn admits(&self, peer: SocketAddr, runtime: &super::RuntimeSnapshot) -> bool {
        // SOCKS datagrams carry no credentials. A client that needs
        // authentication uses the private relay negotiated on its TCP socket.
        matches!(self.entry.kind, InboundKind::Forward { .. })
            || self.entry.kind.is_transparent()
            || runtime.with_inbound_auth(&self.entry, peer.ip(), |auth| auth.is_none()) == Some(true)
    }
}

struct Received {
    size: usize,
    peer: SocketAddr,
    original_destination: Option<SocketAddr>,
    dscp: Option<u8>,
}

struct Flow {
    id: u64,
    sender: mpsc::Sender<Packet>,
    task: tokio::task::AbortHandle,
    listener: usize,
}

pub(super) struct Packet {
    pub payload: Vec<u8>,
    pub dscp: Option<u8>,
    _capacity: OwnedSemaphorePermit,
}

pub(super) fn bind(addr: SocketAddr, _kind: &InboundKind, routing_mark: u32) -> Result<UdpSocket, StartError> {
    let bind = || {
        #[cfg(target_os = "linux")]
        if _kind.is_transparent() {
            return super::transparent::bind_udp(addr);
        }
        let socket = if let Some(socket) = listener_marks::socket(
            addr, socket2::Type::DGRAM, socket2::Protocol::UDP, routing_mark,
        )? {
            socket.bind(&addr.into())?;
            socket.into()
        } else {
            std::net::UdpSocket::bind(addr)?
        };
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    };
    bind().map_err(|source| StartError::Bind { addr, source: Arc::new(source) })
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
        let mut network_reset = listeners.context.connections.subscribe_network_reset();
        let max_flows = listeners.context.limits.max_sessions.min(512);
        let mut tasks = JoinSet::new();
        let mut flows: HashMap<(SocketAddr, SocketAddr, Option<SocketAddr>), Flow> = HashMap::new();
        let mut generation = 0u64;
        let mut next_listener = 0;
        if !listeners.udp.is_empty() {
            buffer.resize(crate::outbound::udp::MAX_DATAGRAM, 0);
        }
        loop {
            let received = tokio::select! {
                biased;
                _ = stop.changed() => return,
                _ = network_reset.changed() => break,
                changed = updates.changed() => {
                    if changed.is_err() { return }
                    let same = updates.borrow_and_update().as_ref().is_some_and(|active| Arc::ptr_eq(active, &listeners));
                    if !same { break }
                    // A live admission change keeps the runtime. Retain the
                    // transport of each peer that still meets admission.
                    flows.retain(|(_, peer, _), flow| {
                        let keep = listeners.udp[flow.listener].admits(*peer, &listeners.context.runtime);
                        if !keep { flow.task.abort(); }
                        keep
                    });
                    continue;
                }
                done = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Ok((key, id))) = done {
                        if flows.get(&key).is_some_and(|flow| flow.id == id) {
                            flows.remove(&key);
                        }
                    }
                    continue;
                }
                incoming = receive(&listeners.udp, &mut next_listener, &mut buffer), if !listeners.udp.is_empty() => incoming,
            };
            let Ok((index, Received { size, peer, original_destination, dscp })) = received else {
                continue;
            };
            let listener = &listeners.udp[index];
            let Ok(local) = listener.socket.local_addr() else {
                continue;
            };
            let key = (local, peer, original_destination);
            let session = &listeners.context;
            if !listener.admits(peer, &session.runtime) {
                continue;
            }
            let packet = || {
                let permit = capacity
                    .clone()
                    .try_acquire_many_owned(size.max(1) as u32)
                    .ok()?;
                Some(Packet {
                    payload: buffer[..size].to_vec(),
                    dscp,
                    _capacity: permit,
                })
            };
            if let Some(flow) = flows.get(&key).filter(|flow| !flow.sender.is_closed()) {
                if let Ok(permit) = flow.sender.try_reserve() {
                    if let Some(packet) = packet() {
                        permit.send(packet);
                    }
                }
                continue;
            }
            if tasks.len() >= max_flows {
                continue;
            }
            let fixed_target = match &listener.entry.kind {
                InboundKind::Forward { host, port } => Some(crate::outbound::Target {
                    host: host.clone(),
                    port: *port,
                }),
                InboundKind::Mixed | InboundKind::Socks => {
                    // A new client needs a valid header before it occupies a flow slot.
                    if crate::outbound::udp::parse_datagram(&buffer[..size]).is_none() {
                        continue;
                    }
                    None
                }
                InboundKind::Redir | InboundKind::Tproxy => {
                    let Some(destination) = original_destination else { continue };
                    Some(crate::outbound::Target {
                        host: destination.ip().to_string(),
                        port: destination.port(),
                    })
                }
                InboundKind::Http => continue,
            };
            let Some(packet) = packet() else { continue };
            let (sender, queue) = mpsc::channel(8);
            let _ = sender.try_send(packet);
            generation = generation.wrapping_add(1);
            let id = generation;
            let mut source = UdpSource::Listener {
                relay: listener.socket.clone(),
                peer,
                fixed_target,
                original_destination,
                dscp,
                queue,
            };
            let config = &session.runtime.config;
            let hosts = session.runtime.hosts.clone();
            let active = session.clone();
            let entry = listener.entry.clone();
            let route = async move {
                let mut client_state = super::UdpClientState::new(active.limits.udp_idle_timeout);
                let _ = route_udp(
                    None,
                    &mut source,
                    id,
                    &active,
                    local.port(),
                    Some(&entry),
                    &mut client_state,
                    None,
                )
                .await;
                (key, id)
            };
            let task = tasks.spawn(session.runtime.groups.egress.scope(crate::outbound::with_tcp_keepalive(
                config.tcp_keepalive,
                crate::outbound::with_dial_ipv6(
                    session.runtime.groups.ipv6.clone(),
                    crate::outbound::with_direct_hosts(hosts, route),
                ),
            )));
            flows.insert(
                key,
                Flow {
                    id,
                    sender,
                    task,
                    listener: index,
                },
            );
        }
        tasks.shutdown().await;
    }
}

async fn receive(
    listeners: &[Listener],
    next: &mut usize,
    bytes: &mut [u8],
) -> io::Result<(usize, Received)> {
    std::future::poll_fn(|cx| {
        for offset in 0..listeners.len() {
            let index = (*next + offset) % listeners.len();
            let listener = &listeners[index];
            #[cfg(target_os = "linux")]
            if listener.entry.kind.is_transparent() {
                if let std::task::Poll::Ready(result) = super::transparent::poll_udp(&listener.socket, cx, bytes) {
                    *next = index + 1;
                    return std::task::Poll::Ready(result.map(|packet| (index, Received {
                        size: packet.size,
                        peer: packet.peer,
                        original_destination: Some(packet.target),
                        dscp: packet.dscp,
                    })));
                }
                continue;
            }
            let mut buffer = tokio::io::ReadBuf::new(bytes);
            if let std::task::Poll::Ready(result) = listener.socket.poll_recv_from(cx, &mut buffer)
            {
                *next = index + 1;
                return std::task::Poll::Ready(
                    result.map(|peer| (index, Received {
                        size: buffer.filled().len(),
                        peer,
                        original_destination: None,
                        dscp: None,
                    })),
                );
            }
        }
        std::task::Poll::Pending
    })
    .await
}
